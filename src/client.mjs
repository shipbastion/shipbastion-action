import { normalizeGrade, scoreToGrade } from './grading.mjs';

const DEFAULT_API_ORIGIN = 'https://api.shipbastion.com';
const DEFAULT_WEB_ORIGIN = 'https://shipbastion.com';
const USER_AGENT = 'shipbastion-action/1.0.1 (+https://github.com/zColdWater/shipbastion-action)';

const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

/**
 * Perform a fetch request with an AbortController timeout.
 */
async function fetchJson(fetchImpl, url, { method = 'GET', headers = {}, body, timeoutMs = 30000 } = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const response = await fetchImpl(url, {
      method,
      headers: {
        Accept: 'application/json',
        'User-Agent': USER_AGENT,
        ...headers,
      },
      body,
      signal: controller.signal,
    });

    const text = await response.text();
    let json = null;
    try {
      json = text ? JSON.parse(text) : null;
    } catch {
      json = null;
    }

    return {
      ok: response.ok,
      status: response.status,
      json,
      text,
    };
  } catch (err) {
    if (err && err.name === 'AbortError') {
      throw new Error(`Request timed out after ${timeoutMs}ms: ${url}`);
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

function emptySeverityCounts() {
  return { critical: 0, high: 0, medium: 0, low: 0, total: 0 };
}

function bucketCategory(finding) {
  const cat = String(finding?.category ?? '').toLowerCase();
  const prod = String(finding?.product ?? '').toLowerCase();
  if (cat === 'email' || prod === 'inboxshield') return 'email';
  if (cat === 'geo' || cat === 'ai' || cat === 'ai-search' || prod === 'citeready') return 'aiSearch';
  return 'security';
}

function normalizeSeverity(sev) {
  const s = String(sev ?? '').toLowerCase();
  if (s === 'critical' || s === 'high' || s === 'medium' || s === 'low') return s;
  return 'low';
}

function finiteScore(val) {
  if (val === null || val === undefined || val === '') return null;
  const n = Number(val);
  return Number.isFinite(n) ? Math.max(0, Math.min(100, Math.round(n))) : null;
}

function cleanDomainCandidate(val) {
  const s = String(val ?? '').trim().toLowerCase();
  if (!s || s.includes('://') || s.includes('/')) return null;
  return s.replace(/^www\./, '') || null;
}

function extractPayloadPillar(payload, scan, keys, category) {
  const normalizedKeys = keys.map((k) => k.toLowerCase());
  const sources = [payload?.pillars, scan?.pillars];
  for (const src of sources) {
    if (Array.isArray(src)) {
      const match = src.find(
        (p) => p && normalizedKeys.includes(String(p.key ?? p.category ?? p.name ?? '').toLowerCase())
      );
      if (match) return match;
    } else if (src && typeof src === 'object') {
      for (const [entryKey, entryVal] of Object.entries(src)) {
        if (entryVal && typeof entryVal === 'object' && normalizedKeys.includes(entryKey.toLowerCase())) {
          return entryVal;
        }
      }
    }
  }

  const subs = Array.isArray(payload?.subscores)
    ? payload.subscores
    : Array.isArray(scan?.subscores)
      ? scan.subscores
      : [];
  if (category) {
    const sub = subs.find((s) => s && String(s.category ?? '').toLowerCase() === category);
    if (sub) return sub;
  }
  return null;
}

function resolvePillarScoreGrade(payloadPillar, quickEngine) {
  const pScore = finiteScore(payloadPillar?.score);
  if (pScore !== null) {
    return {
      score: pScore,
      grade: normalizeGrade(payloadPillar?.grade) ?? scoreToGrade(pScore),
    };
  }
  if (quickEngine?.ok) {
    const qScore = finiteScore(quickEngine.score);
    return {
      score: qScore,
      grade: normalizeGrade(quickEngine.grade) ?? (qScore !== null ? scoreToGrade(qScore) : null),
    };
  }
  return {
    score: null,
    grade: normalizeGrade(payloadPillar?.grade),
  };
}

/**
 * Build a unified audit result object from quick-score + /api/scan (or /api/v10/scan).
 */
export function combineAuditResults({
  target,
  quickScore,
  scan,
  authenticated = false,
  warnings = [],
}) {
  // /api/v10/scan wraps the report under `scan.report`; /api/scan returns fields at top level.
  const payload = scan && typeof scan.report === 'object' && scan.report ? scan.report : scan;

  const findings = Array.isArray(payload?.findings)
    ? payload.findings
    : Array.isArray(scan?.findings)
      ? scan.findings
      : [];

  const secPillar = extractPayloadPillar(payload, scan, ['security', 'vibeshield'], 'security');
  const aiPillar = extractPayloadPillar(
    payload,
    scan,
    ['aiSearch', 'geo', 'ai', 'ai-search', 'citeready'],
    'geo'
  );
  const emailPillar = extractPayloadPillar(payload, scan, ['email', 'inboxshield'], 'email');

  const secRating = resolvePillarScoreGrade(secPillar, quickScore?.engines?.vibeshield);
  const aiRating = resolvePillarScoreGrade(aiPillar, quickScore?.engines?.citeready);
  const emailRating = resolvePillarScoreGrade(emailPillar, quickScore?.engines?.inboxshield);

  const pillars = {
    security: {
      label: 'Security (VibeShield)',
      score: secRating.score,
      grade: secRating.grade,
      observatory: quickScore?.engines?.vibeshield?.observatory ?? secPillar?.observatory ?? null,
      secretsLeaked: quickScore?.engines?.vibeshield?.secretsLeaked ?? secPillar?.secretsLeaked ?? null,
      counts: emptySeverityCounts(),
    },
    aiSearch: {
      label: 'AI Search & llms.txt (CiteReady)',
      score: aiRating.score,
      grade: aiRating.grade,
      counts: emptySeverityCounts(),
    },
    email: {
      label: 'Email DNS & DMARC (InboxShield)',
      score: emailRating.score,
      grade: emailRating.grade,
      counts: emptySeverityCounts(),
    },
  };

  const unlockedFindings = [];
  let lockedCount = 0;

  for (const item of findings) {
    const bucket = bucketCategory(item);
    const sev = normalizeSeverity(item?.severity);
    pillars[bucket].counts[sev] += 1;
    pillars[bucket].counts.total += 1;

    const isLocked = item?.locked === true || (!item?.titleEn && !item?.title);
    if (isLocked) {
      lockedCount += 1;
      continue;
    }

    unlockedFindings.push({
      id: String(item.id ?? ''),
      severity: sev,
      category: bucket,
      title: String(item.titleEn || item.title || '').trim(),
      note: item.noteEn || item.note ? String(item.noteEn || item.note).trim() : null,
      location: item.location ? String(item.location).trim() : null,
      evidence: item.evidence ? String(item.evidence).trim() : null,
      fix: item.fix ? String(item.fix).trim() : null,
      isSample: Boolean(item.isSampleEvidence),
    });
  }

  unlockedFindings.sort((a, b) => {
    const diff = (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9);
    return diff !== 0 ? diff : a.id.localeCompare(b.id);
  });

  // Fallback security counts from quick-score if /api/scan failed or returned no findings
  if (findings.length === 0 && quickScore?.engines?.vibeshield?.ok) {
    const vs = quickScore.engines.vibeshield;
    pillars.security.counts.critical = Number(vs.critical ?? 0);
    pillars.security.counts.high = Number(vs.high ?? 0);
    pillars.security.counts.total = Number(vs.issues ?? 0);
  }

  const payloadScore = finiteScore(payload?.score) ?? finiteScore(scan?.score);
  const quickOverallScore = finiteScore(quickScore?.overall?.score);
  const quickVibeScore = quickScore?.engines?.vibeshield?.ok
    ? finiteScore(quickScore.engines.vibeshield.score)
    : null;

  const score = payloadScore ?? quickOverallScore ?? quickVibeScore ?? 0;

  let grade;
  if (payloadScore !== null) {
    grade = normalizeGrade(payload?.grade) ?? normalizeGrade(scan?.grade) ?? scoreToGrade(score);
  } else if (quickOverallScore !== null) {
    grade = normalizeGrade(quickScore?.overall?.grade) ?? scoreToGrade(score);
  } else if (quickVibeScore !== null) {
    grade = normalizeGrade(quickScore?.engines?.vibeshield?.grade) ?? scoreToGrade(score);
  } else {
    grade =
      normalizeGrade(payload?.grade) ??
      normalizeGrade(scan?.grade) ??
      normalizeGrade(quickScore?.overall?.grade) ??
      normalizeGrade(quickScore?.engines?.vibeshield?.grade) ??
      scoreToGrade(score);
  }

  const summedFromPillars = {
    critical:
      pillars.security.counts.critical +
      pillars.aiSearch.counts.critical +
      pillars.email.counts.critical,
    high:
      pillars.security.counts.high +
      pillars.aiSearch.counts.high +
      pillars.email.counts.high,
    medium:
      pillars.security.counts.medium +
      pillars.aiSearch.counts.medium +
      pillars.email.counts.medium,
    low:
      pillars.security.counts.low +
      pillars.aiSearch.counts.low +
      pillars.email.counts.low,
  };

  const rawCounts =
    payload?.severityCounts ||
    payload?.counts ||
    scan?.severityCounts ||
    scan?.counts ||
    null;

  const counts = {
    critical: Number(rawCounts?.critical ?? summedFromPillars.critical ?? 0),
    high: Number(rawCounts?.high ?? summedFromPillars.high ?? 0),
    medium: Number(rawCounts?.medium ?? summedFromPillars.medium ?? 0),
    low: Number(rawCounts?.low ?? summedFromPillars.low ?? 0),
  };
  counts.total = Number(
    payload?.total ??
      scan?.total ??
      rawCounts?.total ??
      (findings.length > 0 ? findings.length : null) ??
      quickScore?.overall?.totalIssues ??
      counts.critical + counts.high + counts.medium + counts.low
  );

  const hiddenCount = Number(payload?.hidden ?? scan?.hidden ?? lockedCount);

  const explicitEntitled =
    typeof payload?.entitled === 'boolean'
      ? payload.entitled
      : typeof scan?.entitled === 'boolean'
        ? scan.entitled
        : null;

  const explicitProUnlocked =
    typeof payload?.proUnlocked === 'boolean'
      ? payload.proUnlocked
      : typeof scan?.proUnlocked === 'boolean'
        ? scan.proUnlocked
        : null;

  const explicitLocked =
    typeof payload?.locked === 'boolean'
      ? payload.locked
      : typeof scan?.locked === 'boolean'
        ? scan.locked
        : null;

  const proUnlocked =
    explicitEntitled !== null
      ? explicitEntitled
      : explicitProUnlocked !== null
        ? explicitProUnlocked
        : Boolean(
            authenticated ||
              payload?.unlocked === true ||
              scan?.unlocked === true ||
              (explicitLocked === false && hiddenCount === 0)
          );

  const resolvedDomain =
    cleanDomainCandidate(payload?.domain) ||
    cleanDomainCandidate(payload?.target) ||
    cleanDomainCandidate(scan?.domain) ||
    cleanDomainCandidate(scan?.target) ||
    cleanDomainCandidate(quickScore?.domain) ||
    target.domain;

  return {
    domain: resolvedDomain,
    url: target.url,
    score,
    grade,
    counts,
    pillars,
    unlockedFindings,
    unlockedFindingsCount: unlockedFindings.length,
    hiddenCount,
    proUnlocked,
    scannedAt:
      payload?.scannedAt || scan?.scannedAt || quickScore?.checkedAt || new Date().toISOString(),
    reportUrl: target.reportUrl,
    trustPageUrl:
      payload?.trustPageUrl ||
      scan?.trustPageUrl ||
      `https://shipbastion.com/trust/${encodeURIComponent(resolvedDomain)}`,
    badgeUrl:
      quickScore?.badge?.suiteSvgUrl ||
      `https://shipbastion.com/api/badge.svg?url=${encodeURIComponent(resolvedDomain)}`,
    warnings,
  };
}

/**
 * Call live ShipBastion APIs (quick-score + /api/scan or authenticated /api/v10/scan).
 */
export async function runShipBastionAudit({
  target,
  apiKey = '',
  timeoutMs = 30000,
  apiOrigin = DEFAULT_API_ORIGIN,
  webOrigin = DEFAULT_WEB_ORIGIN,
  fetchImpl = globalThis.fetch,
}) {
  if (typeof fetchImpl !== 'function') {
    throw new Error('Global fetch() is unavailable; ShipBastion Action requires Node 20+.');
  }

  const warnings = [];
  const trimmedKey = String(apiKey ?? '').trim();

  const quickScoreUrl = `${apiOrigin.replace(/\/$/, '')}/v1/quick-score?domain=${encodeURIComponent(target.host || target.domain)}`;
  const publicScanUrl = `${webOrigin.replace(/\/$/, '')}/api/scan?url=${encodeURIComponent(target.url)}`;
  const proScanUrl = `${webOrigin.replace(/\/$/, '')}/api/v10/scan`;

  const quickScorePromise = fetchJson(fetchImpl, quickScoreUrl, { timeoutMs }).catch((err) => ({
    ok: false,
    status: 0,
    error: err.message,
    json: null,
  }));

  const scanPromise = (async () => {
    if (trimmedKey) {
      try {
        const proRes = await fetchJson(fetchImpl, proScanUrl, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${trimmedKey}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ url: target.url }),
          timeoutMs,
        });

        if (proRes.ok && proRes.json && proRes.json.ok !== false) {
          return { res: proRes, authenticated: true };
        }

        const reason = proRes.json?.error || `HTTP ${proRes.status}`;
        warnings.push(
          `Authenticated /api/v10/scan returned ${reason}; falling back to public /api/scan summary.`
        );
      } catch (err) {
        warnings.push(
          `Authenticated /api/v10/scan failed (${err.message}); falling back to public /api/scan summary.`
        );
      }
    }

    const pubRes = await fetchJson(fetchImpl, publicScanUrl, { timeoutMs }).catch((err) => ({
      ok: false,
      status: 0,
      error: err.message,
      json: null,
    }));

    return { res: pubRes, authenticated: false };
  })();

  const [quickRes, scanOutcome] = await Promise.all([quickScorePromise, scanPromise]);

  const quickOk = Boolean(quickRes?.ok && quickRes.json && quickRes.json.ok !== false);
  const scanOk = Boolean(scanOutcome?.res?.ok && scanOutcome.res.json && scanOutcome.res.json.ok !== false);

  if (!quickOk) {
    warnings.push(
      `Quick-score endpoint unavailable (${quickRes?.error || `HTTP ${quickRes?.status ?? 0}`}); using /api/scan results.`
    );
  }

  if (!scanOk && !quickOk) {
    const detail = scanOutcome?.res?.error || scanOutcome?.res?.json?.error || `HTTP ${scanOutcome?.res?.status ?? 0}`;
    throw new Error(`ShipBastion API audit failed for ${target.url}: ${detail}`);
  }

  if (!scanOk) {
    warnings.push(
      `Unified /api/scan endpoint unavailable (${scanOutcome?.res?.error || `HTTP ${scanOutcome?.res?.status ?? 0}`}); using quick-score results.`
    );
  }

  return combineAuditResults({
    target,
    quickScore: quickOk ? quickRes.json : null,
    scan: scanOk ? scanOutcome.res.json : null,
    authenticated: scanOk && scanOutcome.authenticated,
    warnings,
  });
}

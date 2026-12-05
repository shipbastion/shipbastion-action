import { normalizeGrade, scoreToGrade } from './grading.mjs';

const DEFAULT_API_ORIGIN = 'https://api.shipbastion.com';
const DEFAULT_WEB_ORIGIN = 'https://shipbastion.com';
const USER_AGENT = 'shipbastion-action/1.0.0 (+https://github.com/zColdWater/shipbastion-action)';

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
  const findings = Array.isArray(scan?.findings) ? scan.findings : [];

  const pillars = {
    security: {
      label: 'Security (VibeShield)',
      score: quickScore?.engines?.vibeshield?.ok ? quickScore.engines.vibeshield.score : null,
      grade: quickScore?.engines?.vibeshield?.ok ? normalizeGrade(quickScore.engines.vibeshield.grade) : null,
      observatory: quickScore?.engines?.vibeshield?.observatory ?? null,
      secretsLeaked: quickScore?.engines?.vibeshield?.secretsLeaked ?? null,
      counts: emptySeverityCounts(),
    },
    aiSearch: {
      label: 'AI Search & llms.txt (CiteReady)',
      score: quickScore?.engines?.citeready?.ok ? quickScore.engines.citeready.score : null,
      grade: quickScore?.engines?.citeready?.ok ? normalizeGrade(quickScore.engines.citeready.grade) : null,
      counts: emptySeverityCounts(),
    },
    email: {
      label: 'Email DNS & DMARC (InboxShield)',
      score: quickScore?.engines?.inboxshield?.ok ? quickScore.engines.inboxshield.score : null,
      grade: quickScore?.engines?.inboxshield?.ok ? normalizeGrade(quickScore.engines.inboxshield.grade) : null,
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
      note: item.noteEn ? String(item.noteEn).trim() : null,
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

  const rawScore =
    scan?.score ??
    quickScore?.overall?.score ??
    quickScore?.engines?.vibeshield?.score ??
    0;
  const score = Math.max(0, Math.min(100, Math.round(Number(rawScore) || 0)));

  const grade =
    normalizeGrade(scan?.grade) ??
    normalizeGrade(quickScore?.overall?.grade) ??
    normalizeGrade(quickScore?.engines?.vibeshield?.grade) ??
    scoreToGrade(score);

  const rawCounts = scan?.severityCounts || scan?.counts || null;
  const counts = {
    critical: Number(rawCounts?.critical ?? pillars.security.counts.critical ?? 0),
    high: Number(rawCounts?.high ?? pillars.security.counts.high ?? 0),
    medium: Number(rawCounts?.medium ?? 0),
    low: Number(rawCounts?.low ?? 0),
  };
  counts.total = Number(
    scan?.total ??
      rawCounts?.total ??
      quickScore?.overall?.totalIssues ??
      counts.critical + counts.high + counts.medium + counts.low
  );

  const hiddenCount = Number(scan?.hidden ?? lockedCount);
  const proUnlocked = Boolean(
    authenticated || scan?.proUnlocked || scan?.unlocked === true || (scan?.locked === false && hiddenCount === 0)
  );

  return {
    domain: scan?.domain || quickScore?.domain || target.domain,
    url: target.url,
    score,
    grade,
    counts,
    pillars,
    unlockedFindings,
    hiddenCount,
    proUnlocked,
    scannedAt: scan?.scannedAt || quickScore?.checkedAt || new Date().toISOString(),
    reportUrl: target.reportUrl,
    trustPageUrl: scan?.trustPageUrl || `https://shipbastion.com/trust/${encodeURIComponent(target.domain)}`,
    badgeUrl: quickScore?.badge?.suiteSvgUrl || `https://shipbastion.com/api/badge.svg?url=${encodeURIComponent(target.domain)}`,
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

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { normalizeTarget } from '../src/url.mjs';
import { compareGrades, evaluateGradeGate, normalizeGrade, scoreToGrade } from '../src/grading.mjs';
import { combineAuditResults, runShipBastionAudit } from '../src/client.mjs';
import { renderMarkdownSummary } from '../src/summary.mjs';
import { run } from '../src/index.mjs';

function makeResponse(body, status = 200) {
  return {
    ok: status >= 200 && status < 300,
    status,
    async text() {
      return typeof body === 'string' ? body : JSON.stringify(body);
    },
    async json() {
      return typeof body === 'string' ? JSON.parse(body) : body;
    },
  };
}

test('normalizeTarget handles bare domains, URLs, www, and rejects invalid inputs', () => {
  const bare = normalizeTarget('shipbastion.com');
  assert.equal(bare.url, 'https://shipbastion.com');
  assert.equal(bare.domain, 'shipbastion.com');
  assert.equal(bare.reportUrl, 'https://shipbastion.com/?scan=shipbastion.com');

  const withWww = normalizeTarget('https://www.example.com/pricing');
  assert.equal(withWww.domain, 'example.com');
  assert.equal(withWww.url, 'https://www.example.com/pricing');
  assert.equal(withWww.reportUrl, 'https://shipbastion.com/?scan=example.com');

  assert.throws(() => normalizeTarget(''), /required/i);
  assert.throws(() => normalizeTarget('ftp://example.com'), /protocol/i);
  assert.throws(() => normalizeTarget('http://localhost:3000'), /public domain/i);
});

test('grade ranking and threshold evaluation work across full A+..F scale and gradeFromScore boundaries', () => {
  assert.equal(normalizeGrade('b+'), 'B+');
  assert.equal(normalizeGrade('invalid'), null);

  // Aligned with ShipBastion server gradeFromScore: A>=90, B>=80, C>=65, D>=50, F<50
  assert.equal(scoreToGrade(96), 'A');
  assert.equal(scoreToGrade(90), 'A');
  assert.equal(scoreToGrade(89), 'B');
  assert.equal(scoreToGrade(80), 'B');
  assert.equal(scoreToGrade(79), 'C');
  assert.equal(scoreToGrade(77), 'C');
  assert.equal(scoreToGrade(65), 'C');
  assert.equal(scoreToGrade(64), 'D');
  assert.equal(scoreToGrade(50), 'D');
  assert.equal(scoreToGrade(49), 'F');
  assert.equal(scoreToGrade(35), 'F');

  assert.ok(compareGrades('A+', 'A') > 0);
  assert.ok(compareGrades('C', 'B-') < 0);
  assert.equal(compareGrades('B', 'b'), 0);

  // Deterministic fail-below-grade: B boundary
  assert.equal(evaluateGradeGate(scoreToGrade(80), 'B').passed, true);
  assert.equal(evaluateGradeGate(scoreToGrade(79), 'B').passed, false);

  assert.equal(evaluateGradeGate('A+', 'C').passed, true);
  assert.equal(evaluateGradeGate('C', 'C').passed, true);
  assert.equal(evaluateGradeGate('C-', 'C').passed, false);
  assert.equal(evaluateGradeGate('D', '').passed, true);
  assert.throws(() => evaluateGradeGate('A', 'Z'), /Invalid "fail-below-grade"/i);
});

test('combineAuditResults separates pillars and strips locked lorem ipsum filler', () => {
  const target = normalizeTarget('https://demo.example.com');
  const audit = combineAuditResults({
    target,
    quickScore: {
      ok: true,
      domain: 'demo.example.com',
      overall: { score: 82, grade: 'B+' },
      engines: {
        vibeshield: { ok: true, score: 88, grade: 'A-', observatory: '8/11', secretsLeaked: 0, critical: 0, high: 1, issues: 2 },
        inboxshield: { ok: false, error: 'unavailable' },
        citeready: { ok: true, score: 74, grade: 'B-' },
      },
    },
    scan: {
      ok: true,
      domain: 'demo.example.com',
      score: 82,
      grade: 'B+',
      counts: { critical: 0, high: 2, medium: 1, low: 1 },
      total: 4,
      hidden: 3,
      locked: true,
      findings: [
        {
          id: 'vs-csp',
          severity: 'high',
          category: 'security',
          product: 'vibeshield',
          titleEn: 'Missing Content-Security-Policy header',
          location: 'https://demo.example.com/',
          evidence: 'CSP: none',
          locked: false,
        },
        {
          id: 'locked-high-1',
          severity: 'high',
          category: 'email',
          product: 'inboxshield',
          locked: true,
          filler: { title: 'lorem ipsum dolor amet', body: 'lorem ipsum' },
        },
        {
          id: 'locked-med-2',
          severity: 'medium',
          category: 'geo',
          product: 'citeready',
          locked: true,
          filler: { title: 'lorem ipsum', body: 'lorem ipsum' },
        },
        {
          id: 'locked-low-3',
          severity: 'low',
          category: 'security',
          product: 'vibeshield',
          locked: true,
          filler: { title: 'lorem ipsum', body: 'lorem ipsum' },
        },
      ],
    },
  });

  assert.equal(audit.score, 82);
  assert.equal(audit.grade, 'B+');
  assert.equal(audit.pillars.security.counts.total, 2);
  assert.equal(audit.pillars.email.counts.high, 1);
  assert.equal(audit.pillars.aiSearch.counts.medium, 1);
  assert.equal(audit.unlockedFindings.length, 1);
  assert.equal(audit.hiddenCount, 3);

  const md = renderMarkdownSummary(audit, evaluateGradeGate(audit.grade, 'B'));
  assert.match(md, /ShipBastion Launch Audit/);
  assert.match(md, /Missing Content-Security-Policy header/);
  assert.match(md, /https:\/\/shipbastion\.com\/\?scan=demo\.example\.com/);
  assert.doesNotMatch(md, /lorem ipsum/i);
});

test('runShipBastionAudit uses Bearer auth on /api/v10/scan when api-key is provided', async () => {
  const calls = [];
  const fetchImpl = async (url, init = {}) => {
    calls.push({ url, method: init.method || 'GET', headers: init.headers || {} });
    if (url.includes('/v1/quick-score')) {
      return makeResponse({
        ok: true,
        domain: 'app.example.com',
        overall: { score: 91, grade: 'A' },
        engines: { vibeshield: { ok: true, score: 91, grade: 'A', observatory: '10/11', secretsLeaked: 0 } },
      });
    }
    if (url.includes('/api/v10/scan')) {
      assert.equal(init.headers.Authorization, 'Bearer sb_live_test_123');
      return makeResponse({
        ok: true,
        domain: 'app.example.com',
        score: 91,
        grade: 'A',
        counts: { critical: 0, high: 0, medium: 1, low: 0 },
        total: 1,
        hidden: 0,
        locked: false,
        proUnlocked: true,
        findings: [
          {
            id: 'cr-llms',
            severity: 'medium',
            category: 'geo',
            product: 'citeready',
            titleEn: 'Missing /llms.txt index file',
            location: 'https://app.example.com/llms.txt',
            evidence: 'HTTP 404',
            locked: false,
          },
        ],
      });
    }
    throw new Error(`Unexpected fetch URL: ${url}`);
  };

  const audit = await runShipBastionAudit({
    target: normalizeTarget('https://app.example.com'),
    apiKey: 'sb_live_test_123',
    fetchImpl,
  });

  assert.equal(audit.proUnlocked, true);
  assert.equal(audit.hiddenCount, 0);
  assert.equal(audit.unlockedFindings.length, 1);
  assert.equal(audit.unlockedFindingsCount, 1);
  assert.ok(calls.some((c) => c.url.includes('/api/v10/scan') && c.method === 'POST'));
});

test('regression: unwraps wrapped /api/v10/scan { ok, entitled, report: {...} } payload for Pro api-key users', async () => {
  const realV10Findings = [
    {
      id: 'vs-csp-missing',
      severity: 'high',
      category: 'security',
      product: 'vibeshield',
      family: 'csp',
      titleEn: 'Missing Content-Security-Policy header',
      title: 'Missing Content-Security-Policy header',
      noteEn: 'No CSP header was returned on the root document.',
      location: 'https://pro.example.com/',
      evidence: 'content-security-policy: (missing)',
      fix: "add_header Content-Security-Policy \"default-src 'self'\" always;",
      locked: false,
    },
    {
      id: 'ib-dmarc-none',
      severity: 'high',
      category: 'email',
      product: 'inboxshield',
      family: 'dmarc',
      titleEn: 'DMARC policy is p=none (monitoring only)',
      title: 'DMARC policy is p=none (monitoring only)',
      noteEn: 'Spoofed messages are not quarantined or rejected.',
      location: '_dmarc.pro.example.com TXT',
      evidence: 'v=DMARC1; p=none;',
      fix: 'v=DMARC1; p=quarantine; pct=100; rua=mailto:dmarc@pro.example.com',
      locked: false,
    },
    {
      id: 'cr-llms-missing',
      severity: 'medium',
      category: 'geo',
      product: 'citeready',
      family: 'llmsTxt',
      titleEn: 'Missing /llms.txt index file',
      title: 'Missing /llms.txt index file',
      noteEn: 'AI search crawlers cannot discover canonical product docs.',
      location: 'https://pro.example.com/llms.txt',
      evidence: 'HTTP 404',
      fix: 'Publish a concise Markdown index at /llms.txt',
      locked: false,
    },
    {
      id: 'vs-referrer-policy',
      severity: 'low',
      category: 'security',
      product: 'vibeshield',
      family: 'headers',
      titleEn: 'Missing Referrer-Policy header',
      title: 'Missing Referrer-Policy header',
      noteEn: 'Full referrer URLs may leak to third-party origins.',
      location: 'https://pro.example.com/',
      evidence: 'referrer-policy: (missing)',
      fix: 'add_header Referrer-Policy "strict-origin-when-cross-origin" always;',
      locked: false,
    },
  ];

  const wrappedV10Response = {
    ok: true,
    product: 'vibe',
    target: 'pro.example.com',
    entitled: true,
    unlockedVia: 'api_token',
    saved: true,
    cached: false,
    viewer: 'paid',
    trialPrompt: false,
    hidden: 0,
    report: {
      product: 'vibe',
      brand: 'vibeshield',
      target: 'pro.example.com',
      domain: 'pro.example.com',
      score: 84,
      grade: 'B',
      counts: { critical: 0, high: 2, medium: 1, low: 1 },
      total: 4,
      findings: realV10Findings,
      subscores: [
        { product: 'citeready', category: 'geo', score: 78, grade: 'C' },
        { product: 'inboxshield', category: 'email', score: 66, grade: 'C' },
      ],
      pillars: [
        { key: 'security', score: 84, grade: 'B', count: 2 },
        { key: 'geo', score: 78, grade: 'C', count: 1 },
        { key: 'email', score: 66, grade: 'C', count: 1 },
        { key: 'tls', score: 100, grade: 'A', count: 0 },
      ],
      partial: false,
      engines: ['VibeShield', 'CiteReady', 'InboxShield'],
      scannedAt: '2026-12-05T21:30:00.000Z',
      locked: false,
      entitled: true,
    },
  };

  const fetchImpl = async (url, init = {}) => {
    if (url.includes('/v1/quick-score')) {
      return makeResponse({
        ok: true,
        domain: 'pro.example.com',
        overall: { score: 84, grade: 'B' },
        engines: {
          vibeshield: { ok: true, score: 84, grade: 'B', observatory: '7/11', secretsLeaked: 0 },
          inboxshield: { ok: false, error: 'unavailable' },
          citeready: { ok: false, error: 'unavailable' },
        },
      });
    }
    if (url.includes('/api/v10/scan')) {
      assert.equal(init.method, 'POST');
      assert.equal(init.headers.Authorization, 'Bearer sb_live_pro_key_999');
      return makeResponse(wrappedV10Response);
    }
    throw new Error(`Unexpected fetch URL: ${url}`);
  };

  const audit = await runShipBastionAudit({
    target: normalizeTarget('https://pro.example.com'),
    apiKey: 'sb_live_pro_key_999',
    fetchImpl,
  });

  assert.equal(audit.proUnlocked, true);
  assert.equal(audit.hiddenCount, 0);
  assert.equal(audit.unlockedFindingsCount, realV10Findings.length);
  assert.equal(audit.unlockedFindings.length, realV10Findings.length);
  assert.equal(audit.domain, 'pro.example.com');
  assert.equal(audit.score, 84);
  assert.equal(audit.grade, 'B');
  assert.deepEqual(audit.counts, { critical: 0, high: 2, medium: 1, low: 1, total: 4 });
  assert.equal(audit.scannedAt, '2026-12-05T21:30:00.000Z');

  // Pillar scores unwrapped from report.pillars even though quick-score reported unavailable engines
  assert.equal(audit.pillars.security.score, 84);
  assert.equal(audit.pillars.security.grade, 'B');
  assert.equal(audit.pillars.security.counts.total, 2);
  assert.equal(audit.pillars.aiSearch.score, 78);
  assert.equal(audit.pillars.aiSearch.grade, 'C');
  assert.equal(audit.pillars.aiSearch.counts.medium, 1);
  assert.equal(audit.pillars.email.score, 66);
  assert.equal(audit.pillars.email.grade, 'C');
  assert.equal(audit.pillars.email.counts.high, 1);

  const gate = evaluateGradeGate(audit.grade, 'B');
  assert.equal(gate.passed, true);

  const md = renderMarkdownSummary(audit, gate);
  assert.match(md, /\| Severity \| Pillar \| Finding \| Location \/ Evidence \|/);
  assert.match(md, /\| 🟠 HIGH \| Security \| Missing Content-Security-Policy header \|/);
  assert.match(md, /\| 🟠 HIGH \| Email DNS \| DMARC policy is p=none \(monitoring only\) \|/);
  assert.match(md, /\| 🟡 MEDIUM \| AI Search \| Missing \/llms\.txt index file \|/);
  assert.match(md, /\| 🔵 LOW \| Security \| Missing Referrer-Policy header \|/);
  assert.doesNotMatch(md, /additional finding/i);
  assert.match(md, /PASS \(min `B`\)/);

  // Also verify wrapped /api/v10/scan when quick-score fails and score is 79 (grade omitted -> C -> fails B gate)
  const belowGateAudit = combineAuditResults({
    target: normalizeTarget('https://borderline.example.com'),
    quickScore: { ok: true, domain: 'borderline.example.com', overall: { score: 85, grade: 'B' }, engines: {} },
    scan: {
      ok: true,
      entitled: true,
      report: {
        target: 'borderline.example.com',
        score: 79,
        counts: { critical: 0, high: 2, medium: 1, low: 0 },
        total: 3,
        findings: realV10Findings.slice(0, 3),
      },
    },
    authenticated: true,
  });

  assert.equal(belowGateAudit.score, 79);
  assert.equal(belowGateAudit.grade, 'C');
  assert.equal(belowGateAudit.proUnlocked, true);
  assert.equal(belowGateAudit.unlockedFindingsCount, 3);
  assert.equal(evaluateGradeGate(belowGateAudit.grade, 'B').passed, false);

  // Also verify wrapped /api/v10/scan for an authenticated non-entitled (free) account preserves locked state
  const freeWrappedAudit = combineAuditResults({
    target: normalizeTarget('https://free.example.com'),
    quickScore: null,
    scan: {
      ok: true,
      entitled: false,
      hidden: 2,
      report: {
        target: 'free.example.com',
        score: 72,
        grade: 'C',
        counts: { critical: 0, high: 1, medium: 1, low: 1 },
        total: 3,
        entitled: false,
        locked: true,
        findings: [
          realV10Findings[0],
          { id: 'locked-medium-1', severity: 'medium', category: 'geo', product: 'citeready', locked: true, filler: { title: 'lorem ipsum', body: 'lorem ipsum' } },
          { id: 'locked-low-2', severity: 'low', category: 'security', product: 'vibeshield', locked: true, filler: { title: 'lorem ipsum', body: 'lorem ipsum' } },
        ],
      },
    },
    authenticated: true,
  });

  assert.equal(freeWrappedAudit.proUnlocked, false);
  assert.equal(freeWrappedAudit.hiddenCount, 2);
  assert.equal(freeWrappedAudit.unlockedFindingsCount, 1);
  const freeMd = renderMarkdownSummary(freeWrappedAudit, evaluateGradeGate(freeWrappedAudit.grade, 'C'));
  assert.match(freeMd, /2 additional findings/);
  assert.doesNotMatch(freeMd, /lorem ipsum/i);
});

test('runShipBastionAudit falls back to /api/scan with warning when /api/v10/scan returns 401', async () => {
  const fetchImpl = async (url) => {
    if (url.includes('/v1/quick-score')) {
      return makeResponse({ ok: true, domain: 'example.com', overall: { score: 58, grade: 'D' }, engines: {} });
    }
    if (url.includes('/api/v10/scan')) {
      return makeResponse({ ok: false, error: 'auth_required' }, 401);
    }
    if (url.includes('/api/scan')) {
      return makeResponse({
        ok: true,
        domain: 'example.com',
        score: 58,
        grade: 'D',
        counts: { critical: 0, high: 3, medium: 5, low: 2 },
        total: 10,
        hidden: 9,
        findings: [],
      });
    }
    throw new Error(`Unexpected URL: ${url}`);
  };

  const audit = await runShipBastionAudit({
    target: normalizeTarget('https://example.com'),
    apiKey: 'sb_live_expired',
    fetchImpl,
  });

  assert.equal(audit.proUnlocked, false);
  assert.equal(audit.grade, 'D');
  assert.equal(audit.warnings.length, 1);
  assert.match(audit.warnings[0], /falling back/i);
});

test('run() writes GITHUB_OUTPUT, GITHUB_STEP_SUMMARY, masks api-key, and posts/updates PR comment', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sb-action-unit-'));
  const outputFile = path.join(tmpDir, 'github_output.txt');
  const summaryFile = path.join(tmpDir, 'github_summary.md');
  const eventFile = path.join(tmpDir, 'event.json');
  fs.writeFileSync(outputFile, '');
  fs.writeFileSync(summaryFile, '');
  fs.writeFileSync(eventFile, JSON.stringify({ pull_request: { number: 42 } }));

  const postedComments = [];
  const fetchImpl = async (url, init = {}) => {
    if (url.includes('/v1/quick-score')) {
      return makeResponse({
        ok: true,
        domain: 'example.com',
        overall: { score: 58, grade: 'D' },
        engines: { vibeshield: { ok: true, score: 58, grade: 'D', observatory: '1/11', secretsLeaked: 0 } },
      });
    }
    if (url.includes('/api/v10/scan')) {
      return makeResponse({ ok: false, error: 'auth_required' }, 401);
    }
    if (url.includes('/api/scan')) {
      return makeResponse({
        ok: true,
        domain: 'example.com',
        score: 58,
        grade: 'D',
        counts: { critical: 1, high: 3, medium: 2, low: 1 },
        total: 7,
        hidden: 6,
        findings: [
          {
            id: 'vs-tls',
            severity: 'high',
            category: 'security',
            titleEn: 'Legacy TLSv1 accepted on port 443',
            location: 'example.com:443',
            evidence: 'TLSv1 accepted',
            locked: false,
          },
        ],
      });
    }
    if (url.endsWith('/repos/acme/web/issues/42/comments?per_page=100')) {
      return makeResponse([]);
    }
    if (url.endsWith('/repos/acme/web/issues/42/comments') && init.method === 'POST') {
      postedComments.push(JSON.parse(init.body));
      return makeResponse({ id: 999 }, 201);
    }
    throw new Error(`Unexpected URL: ${url}`);
  };

  let logs = '';
  const result = await run({
    env: {
      'INPUT_URL': 'https://example.com',
      'INPUT_FAIL-BELOW-GRADE': 'C',
      'INPUT_API-KEY': 'sb_live_secret_value',
      'INPUT_COMMENT-PR': 'true',
      'INPUT_GITHUB-TOKEN': 'ghs_test_token',
      GITHUB_OUTPUT: outputFile,
      GITHUB_STEP_SUMMARY: summaryFile,
      GITHUB_EVENT_PATH: eventFile,
      GITHUB_REPOSITORY: 'acme/web',
    },
    fetchImpl,
    stdout: {
      write(chunk) {
        logs += chunk;
      },
    },
  });

  assert.equal(result.ok, false);
  assert.match(logs, /::add-mask::sb_live_secret_value/);
  assert.match(logs, /::error::ShipBastion audit failed/);

  const outputsText = fs.readFileSync(outputFile, 'utf8');
  assert.match(outputsText, /^score=58$/m);
  assert.match(outputsText, /^grade=D$/m);
  assert.match(outputsText, /^critical-count=1$/m);
  assert.match(outputsText, /^high-count=3$/m);
  assert.match(outputsText, /^report-url=https:\/\/shipbastion\.com\/\?scan=example\.com$/m);

  const summaryText = fs.readFileSync(summaryFile, 'utf8');
  assert.match(summaryText, /Legacy TLSv1 accepted on port 443/);
  assert.match(summaryText, /FAIL \(below `C`\)/);

  assert.equal(postedComments.length, 1);
  assert.match(postedComments[0].body, /<!-- shipbastion-action-summary:example\.com -->/);

  fs.rmSync(tmpDir, { recursive: true, force: true });
});

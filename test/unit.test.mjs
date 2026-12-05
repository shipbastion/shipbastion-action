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

test('grade ranking and threshold evaluation work across full A+..F scale', () => {
  assert.equal(normalizeGrade('b+'), 'B+');
  assert.equal(normalizeGrade('invalid'), null);
  assert.equal(scoreToGrade(96), 'A+');
  assert.equal(scoreToGrade(77), 'B');
  assert.equal(scoreToGrade(35), 'F');

  assert.ok(compareGrades('A+', 'A') > 0);
  assert.ok(compareGrades('C', 'B-') < 0);
  assert.equal(compareGrades('B', 'b'), 0);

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
  assert.ok(calls.some((c) => c.url.includes('/api/v10/scan') && c.method === 'POST'));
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

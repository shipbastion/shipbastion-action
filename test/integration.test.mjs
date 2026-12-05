import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const distEntry = path.resolve(__dirname, '..', 'dist', 'index.js');

function runActionSubprocess(inputs) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sb-action-int-'));
  const outputFile = path.join(tmpDir, 'github_output.txt');
  const summaryFile = path.join(tmpDir, 'github_summary.md');
  fs.writeFileSync(outputFile, '');
  fs.writeFileSync(summaryFile, '');

  const env = {
    ...process.env,
    GITHUB_OUTPUT: outputFile,
    GITHUB_STEP_SUMMARY: summaryFile,
    ...inputs,
  };

  let status = 0;
  let stdout = '';
  let stderr = '';

  try {
    stdout = execFileSync(process.execPath, [distEntry], {
      env,
      encoding: 'utf8',
      timeout: 60000,
    });
  } catch (err) {
    status = err.status ?? 1;
    stdout = String(err.stdout ?? '');
    stderr = String(err.stderr ?? '');
  }

  const outputsRaw = fs.readFileSync(outputFile, 'utf8');
  const outputs = {};
  for (const line of outputsRaw.split('\n')) {
    const idx = line.indexOf('=');
    if (idx > 0) {
      outputs[line.slice(0, idx)] = line.slice(idx + 1);
    }
  }
  const summary = fs.readFileSync(summaryFile, 'utf8');
  fs.rmSync(tmpDir, { recursive: true, force: true });

  return { status, stdout, stderr, outputs, summary };
}

test('LIVE integration: dist/index.js audits https://shipbastion.com and passes C gate', { timeout: 60000 }, () => {
  const res = runActionSubprocess({
    INPUT_URL: 'https://shipbastion.com',
    'INPUT_FAIL-BELOW-GRADE': 'C',
  });

  assert.equal(res.status, 0, `Expected exit 0, got ${res.status}. stdout=${res.stdout} stderr=${res.stderr}`);
  assert.ok(Number(res.outputs.score) >= 70, `Expected score >= 70, got ${res.outputs.score}`);
  assert.match(res.outputs.grade, /^[AB][+-]?$/);
  assert.match(res.outputs['critical-count'], /^\d+$/);
  assert.match(res.outputs['high-count'], /^\d+$/);
  assert.equal(res.outputs['report-url'], 'https://shipbastion.com/?scan=shipbastion.com');

  assert.match(res.summary, /ShipBastion Launch Audit — `shipbastion\.com`/);
  assert.match(res.summary, /Security.*VibeShield/);
  assert.match(res.summary, /AI Search.*CiteReady/);
  assert.match(res.summary, /Email DNS.*InboxShield/);
  assert.match(res.summary, /https:\/\/shipbastion\.com\/\?scan=shipbastion\.com/);
  assert.doesNotMatch(res.summary, /lorem ipsum/i);
});

test('LIVE integration: dist/index.js audits https://example.com in report-only mode and enforces fail-below-grade', { timeout: 60000 }, () => {
  const reportOnly = runActionSubprocess({
    INPUT_URL: 'https://example.com',
  });

  assert.equal(reportOnly.status, 0, `Expected report-only exit 0, got ${reportOnly.status}. stdout=${reportOnly.stdout}`);
  assert.ok(Number.isFinite(Number(reportOnly.outputs.score)));
  assert.match(reportOnly.outputs.grade, /^[A-F][+-]?$/);
  assert.equal(reportOnly.outputs['report-url'], 'https://shipbastion.com/?scan=example.com');
  assert.match(reportOnly.summary, /ShipBastion Launch Audit — `example\.com`/);
  assert.match(reportOnly.summary, /Report Only/);

  const strictGate = runActionSubprocess({
    INPUT_URL: 'https://example.com',
    'INPUT_FAIL-BELOW-GRADE': 'A',
  });

  assert.equal(strictGate.status, 1, 'Expected example.com to fail an A minimum grade gate');
  assert.match(strictGate.stdout, /::error::ShipBastion audit failed/);
  assert.match(strictGate.summary, /FAIL \(below `A`\)/);
  assert.equal(strictGate.outputs['report-url'], 'https://shipbastion.com/?scan=example.com');
});

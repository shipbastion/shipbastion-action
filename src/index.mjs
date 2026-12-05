import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { normalizeTarget } from './url.mjs';
import { evaluateGradeGate } from './grading.mjs';
import { runShipBastionAudit } from './client.mjs';
import { renderMarkdownSummary } from './summary.mjs';
import {
  getInput,
  getBooleanInput,
  maskSecret,
  info,
  warning,
  error,
  writeOutputs,
  writeStepSummary,
  upsertPrComment,
} from './github.mjs';

/**
 * Execute the ShipBastion GitHub Action.
 *
 * @param {object} [options]
 * @param {Record<string, string | undefined>} [options.env]
 * @param {typeof globalThis.fetch} [options.fetchImpl]
 * @param {{ write(chunk: string): void }} [options.stdout]
 * @returns {Promise<{ ok: boolean, audit: object, gate: object, outputs: object, summary: string }>}
 */
export async function run({
  env = process.env,
  fetchImpl = globalThis.fetch,
  stdout = process.stdout,
} = {}) {
  const rawUrl = getInput('url', env);
  const failBelowGrade = getInput('fail-below-grade', env);
  const apiKey = getInput('api-key', env);
  const commentPr = getBooleanInput('comment-pr', env);
  const githubToken = getInput('github-token', env) || String(env.GITHUB_TOKEN ?? '').trim();
  const timeoutRaw = getInput('timeout-ms', env);
  const timeoutMs = timeoutRaw ? Math.max(3000, Math.min(120000, Number(timeoutRaw) || 30000)) : 30000;

  if (apiKey) {
    maskSecret(apiKey, stdout);
  }

  // Validate inputs up front before making network requests
  const target = normalizeTarget(rawUrl);
  if (failBelowGrade) {
    // Throws early if threshold string is invalid
    evaluateGradeGate('A+', failBelowGrade);
  }

  info(`Running ShipBastion Launch Audit for ${target.url} ...`, stdout);

  const audit = await runShipBastionAudit({
    target,
    apiKey,
    timeoutMs,
    apiOrigin: env.SHIPBASTION_API_ORIGIN || 'https://api.shipbastion.com',
    webOrigin: env.SHIPBASTION_WEB_ORIGIN || 'https://shipbastion.com',
    fetchImpl,
  });

  for (const w of audit.warnings) {
    warning(w, stdout);
  }

  const gate = evaluateGradeGate(audit.grade, failBelowGrade);

  const outputs = {
    score: String(audit.score),
    grade: audit.grade,
    'critical-count': String(audit.counts.critical),
    'high-count': String(audit.counts.high),
    'report-url': audit.reportUrl,
  };

  writeOutputs(outputs, env);

  const summary = renderMarkdownSummary(audit, gate, { includeMarker: false });
  writeStepSummary(summary, env);

  info(
    `ShipBastion Audit Complete: ${audit.domain} -> Grade ${audit.grade} (${audit.score}/100) | Critical: ${audit.counts.critical}, High: ${audit.counts.high}, Medium: ${audit.counts.medium}, Low: ${audit.counts.low}`,
    stdout
  );
  info(`Full Report: ${audit.reportUrl}`, stdout);

  if (commentPr) {
    try {
      const prBody = renderMarkdownSummary(audit, gate, { includeMarker: true });
      const res = await upsertPrComment({
        body: prBody,
        domain: audit.domain,
        token: githubToken,
        env,
        fetchImpl,
      });
      if (res.skipped) {
        info(`PR comment skipped: ${res.reason}`, stdout);
      } else {
        info(`PR comment ${res.action} (id: ${res.commentId}).`, stdout);
      }
    } catch (err) {
      warning(`Could not post PR comment: ${err.message}`, stdout);
    }
  }

  if (!gate.passed) {
    error(
      `ShipBastion audit failed: ${audit.domain} received grade ${audit.grade} (${audit.score}/100), below minimum grade ${gate.threshold}. View full fixes: ${audit.reportUrl}`,
      stdout
    );
    return { ok: false, audit, gate, outputs, summary };
  }

  return { ok: true, audit, gate, outputs, summary };
}

const isDirectEntry =
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isDirectEntry) {
  run()
    .then((result) => {
      if (!result.ok) {
        process.exitCode = 1;
      }
    })
    .catch((err) => {
      error(err instanceof Error ? err.message : String(err));
      process.exitCode = 1;
    });
}

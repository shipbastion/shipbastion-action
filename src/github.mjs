import fs from 'node:fs';

/**
 * Read a GitHub Actions input from environment variables (INPUT_<NAME>).
 * GitHub Actions preserves hyphens in INPUT_* names when uppercased, and we
 * also check underscore variants for local convenience.
 *
 * @param {string} name
 * @param {Record<string, string | undefined>} [env]
 * @returns {string}
 */
export function getInput(name, env = process.env) {
  const upper = name.toUpperCase();
  const hyphenKey = `INPUT_${upper.replace(/ /g, '_')}`;
  const underscoreKey = `INPUT_${upper.replace(/[- ]/g, '_')}`;
  const raw = env[hyphenKey] ?? env[underscoreKey] ?? '';
  return String(raw).trim();
}

export function getBooleanInput(name, env = process.env) {
  const val = getInput(name, env).toLowerCase();
  return val === 'true' || val === '1' || val === 'yes';
}

function escapeCommandValue(val) {
  return String(val ?? '')
    .replace(/%/g, '%25')
    .replace(/\r/g, '%0D')
    .replace(/\n/g, '%0A');
}

export function maskSecret(value, stdout = process.stdout) {
  const s = String(value ?? '').trim();
  if (s) {
    stdout.write(`::add-mask::${escapeCommandValue(s)}\n`);
  }
}

export function info(message, stdout = process.stdout) {
  stdout.write(`${message}\n`);
}

export function warning(message, stdout = process.stdout) {
  stdout.write(`::warning::${escapeCommandValue(message)}\n`);
}

export function error(message, stdout = process.stdout) {
  stdout.write(`::error::${escapeCommandValue(message)}\n`);
}

/**
 * Write outputs to $GITHUB_OUTPUT safely.
 *
 * @param {Record<string, string | number>} outputs
 * @param {Record<string, string | undefined>} [env]
 */
export function writeOutputs(outputs, env = process.env) {
  const outputFile = env.GITHUB_OUTPUT;
  if (!outputFile) return;

  const lines = [];
  for (const [key, value] of Object.entries(outputs)) {
    const str = String(value ?? '');
    if (str.includes('\n') || str.includes('\r')) {
      const delimiter = `ghadelim_${Date.now()}_${Math.random().toString(36).slice(2, 10)}`;
      lines.push(`${key}<<${delimiter}\n${str}\n${delimiter}\n`);
    } else {
      lines.push(`${key}=${str}\n`);
    }
  }
  fs.appendFileSync(outputFile, lines.join(''), 'utf8');
}

/**
 * Append Markdown to $GITHUB_STEP_SUMMARY.
 *
 * @param {string} markdown
 * @param {Record<string, string | undefined>} [env]
 */
export function writeStepSummary(markdown, env = process.env) {
  const summaryFile = env.GITHUB_STEP_SUMMARY;
  if (!summaryFile) return;
  fs.appendFileSync(summaryFile, `${markdown}\n`, 'utf8');
}

/**
 * Resolve the current PR number from GITHUB_EVENT_PATH, if running on a PR event.
 *
 * @param {Record<string, string | undefined>} [env]
 * @returns {number | null}
 */
export function resolvePullRequestNumber(env = process.env) {
  const eventPath = env.GITHUB_EVENT_PATH;
  if (!eventPath || !fs.existsSync(eventPath)) return null;

  try {
    const payload = JSON.parse(fs.readFileSync(eventPath, 'utf8'));
    const num = payload?.pull_request?.number ?? (payload?.issue?.pull_request ? payload.issue.number : null);
    return Number.isInteger(num) && num > 0 ? num : null;
  } catch {
    return null;
  }
}

/**
 * Create or update a ShipBastion summary comment on the current PR.
 */
export async function upsertPrComment({
  body,
  domain,
  token,
  env = process.env,
  fetchImpl = globalThis.fetch,
}) {
  const prNumber = resolvePullRequestNumber(env);
  const repository = env.GITHUB_REPOSITORY;

  if (!prNumber || !repository) {
    return { skipped: true, reason: 'Not running in a pull_request context.' };
  }
  if (!token) {
    return { skipped: true, reason: 'No github-token / GITHUB_TOKEN available for PR comments.' };
  }

  const apiBase = (env.GITHUB_API_URL || 'https://api.github.com').replace(/\/$/, '');
  const marker = `<!-- shipbastion-action-summary:${domain} -->`;
  const headers = {
    Accept: 'application/vnd.github+json',
    Authorization: `Bearer ${token}`,
    'X-GitHub-Api-Version': '2022-11-28',
    'User-Agent': 'shipbastion-action/1.0.1',
    'Content-Type': 'application/json',
  };

  const listUrl = `${apiBase}/repos/${repository}/issues/${prNumber}/comments?per_page=100`;
  const listRes = await fetchImpl(listUrl, { method: 'GET', headers });
  if (!listRes.ok) {
    throw new Error(`Failed to list PR comments (HTTP ${listRes.status}). Ensure pull-requests: write permission is granted.`);
  }

  const comments = await listRes.json();
  const existing = Array.isArray(comments)
    ? comments.find((c) => typeof c?.body === 'string' && c.body.includes(marker))
    : null;

  if (existing) {
    const patchUrl = `${apiBase}/repos/${repository}/issues/comments/${existing.id}`;
    const patchRes = await fetchImpl(patchUrl, {
      method: 'PATCH',
      headers,
      body: JSON.stringify({ body }),
    });
    if (!patchRes.ok) {
      throw new Error(`Failed to update PR comment #${existing.id} (HTTP ${patchRes.status}).`);
    }
    return { skipped: false, action: 'updated', commentId: existing.id };
  }

  const createUrl = `${apiBase}/repos/${repository}/issues/${prNumber}/comments`;
  const createRes = await fetchImpl(createUrl, {
    method: 'POST',
    headers,
    body: JSON.stringify({ body }),
  });
  if (!createRes.ok) {
    throw new Error(`Failed to post PR comment (HTTP ${createRes.status}). Ensure pull-requests: write permission is granted.`);
  }
  const created = await createRes.json();
  return { skipped: false, action: 'created', commentId: created?.id ?? null };
}

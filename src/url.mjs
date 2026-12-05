/**
 * Normalize and validate a user-supplied target URL or bare domain.
 *
 * @param {string} rawInput
 * @returns {{ url: string, domain: string, reportUrl: string }}
 */
export function normalizeTarget(rawInput) {
  const trimmed = String(rawInput ?? '').trim();
  if (!trimmed) {
    throw new Error('Input "url" is required (e.g. https://yourapp.com or yourapp.com).');
  }

  const withScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)
    ? trimmed
    : `https://${trimmed}`;

  let parsed;
  try {
    parsed = new URL(withScheme);
  } catch {
    throw new Error(`Invalid target URL: "${trimmed}"`);
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error(`Unsupported protocol "${parsed.protocol}". Only http:// and https:// targets are supported.`);
  }

  const host = parsed.hostname.toLowerCase();
  if (!host || !host.includes('.') || host === 'localhost' || host.endsWith('.local')) {
    throw new Error(`Target host "${host || trimmed}" must be a valid public domain.`);
  }

  const cleanDomain = host.replace(/^www\./, '');
  const normalizedUrl = parsed.toString().replace(/\/$/, '');
  const reportUrl = `https://shipbastion.com/?scan=${encodeURIComponent(cleanDomain)}`;

  return {
    url: normalizedUrl,
    domain: cleanDomain,
    host,
    reportUrl,
  };
}

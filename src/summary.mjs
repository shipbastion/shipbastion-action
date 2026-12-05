function escapeCell(text) {
  return String(text ?? '')
    .replace(/\|/g, '\\|')
    .replace(/\r?\n/g, ' ')
    .trim();
}

function severityBadge(severity) {
  switch (String(severity).toLowerCase()) {
    case 'critical':
      return '🔴 CRITICAL';
    case 'high':
      return '🟠 HIGH';
    case 'medium':
      return '🟡 MEDIUM';
    case 'low':
      return '🔵 LOW';
    default:
      return '⚪ INFO';
  }
}

function formatPillarIssues(counts) {
  if (!counts || counts.total === 0) return '0 issues';
  const parts = [];
  if (counts.critical) parts.push(`${counts.critical} critical`);
  if (counts.high) parts.push(`${counts.high} high`);
  if (counts.medium) parts.push(`${counts.medium} medium`);
  if (counts.low) parts.push(`${counts.low} low`);
  return `${counts.total} (${parts.join(', ')})`;
}

function formatPillarStatus(pillar) {
  if (pillar.score !== null && pillar.grade) {
    return `**${pillar.grade}** (${pillar.score}/100)`;
  }
  if (pillar.counts.critical > 0) return '🔴 Critical findings';
  if (pillar.counts.high > 0) return '🟠 High findings';
  if (pillar.counts.medium > 0) return '🟡 Medium findings';
  if (pillar.counts.low > 0) return '🔵 Low findings';
  return '✅ Clean';
}

/**
 * Render an executive GitHub Actions Job Summary / PR comment in Markdown.
 *
 * @param {object} audit
 * @param {{ passed: boolean, threshold: string | null, reason: string | null }} gate
 * @param {{ includeMarker?: boolean }} [opts]
 * @returns {string}
 */
export function renderMarkdownSummary(audit, gate, { includeMarker = false } = {}) {
  const lines = [];

  if (includeMarker) {
    lines.push(`<!-- shipbastion-action-summary:${audit.domain} -->`);
  }

  const statusText = gate.threshold
    ? gate.passed
      ? `✅ PASS (min \`${gate.threshold}\`)`
      : `❌ FAIL (below \`${gate.threshold}\`)`
    : 'ℹ️ Report Only';

  lines.push(`## 🛡️ ShipBastion Launch Audit — \`${audit.domain}\``);
  lines.push('');
  lines.push(`| Overall Grade | Score | Critical | High | Medium | Low | Gate Status |`);
  lines.push(`| :---: | :---: | :---: | :---: | :---: | :---: | :---: |`);
  lines.push(
    `| **${audit.grade}** | **${audit.score}/100** | ${audit.counts.critical} | ${audit.counts.high} | ${audit.counts.medium} | ${audit.counts.low} | ${statusText} |`
  );
  lines.push('');

  lines.push('### Pillar Breakdown (Security · AI Search · Email DNS)');
  lines.push('');
  lines.push('| Pillar | Score / Status | Findings | Details |');
  lines.push('| :--- | :--- | :--- | :--- |');

  const secDetails = [];
  if (audit.pillars.security.observatory) {
    secDetails.push(`Headers: ${audit.pillars.security.observatory}`);
  }
  if (audit.pillars.security.secretsLeaked !== null) {
    secDetails.push(`Secrets leaked: ${audit.pillars.security.secretsLeaked}`);
  }
  lines.push(
    `| **Security** (VibeShield) | ${formatPillarStatus(audit.pillars.security)} | ${formatPillarIssues(audit.pillars.security.counts)} | ${secDetails.length ? secDetails.join(' · ') : 'TLS, headers, JS secrets & RLS'} |`
  );

  lines.push(
    `| **AI Search** (CiteReady) | ${formatPillarStatus(audit.pillars.aiSearch)} | ${formatPillarIssues(audit.pillars.aiSearch.counts)} | \`/llms.txt\`, AI bots & JSON-LD |`
  );

  lines.push(
    `| **Email DNS** (InboxShield) | ${formatPillarStatus(audit.pillars.email)} | ${formatPillarIssues(audit.pillars.email.counts)} | SPF, DKIM, DMARC & MX |`
  );
  lines.push('');

  lines.push('### Top Findings');
  lines.push('');

  if (audit.unlockedFindings.length > 0) {
    lines.push('| Severity | Pillar | Finding | Location / Evidence |');
    lines.push('| :--- | :--- | :--- | :--- |');

    const shown = audit.unlockedFindings.slice(0, 10);
    for (const f of shown) {
      const pillarName =
        f.category === 'email' ? 'Email DNS' : f.category === 'aiSearch' ? 'AI Search' : 'Security';
      const detail = [f.location, f.evidence].filter(Boolean).join(' — ');
      lines.push(
        `| ${severityBadge(f.severity)} | ${pillarName} | ${escapeCell(f.title)} | ${escapeCell(detail || '—')} |`
      );
    }

    if (audit.unlockedFindings.length > shown.length) {
      lines.push('');
      lines.push(
        `_Showing top ${shown.length} of ${audit.unlockedFindings.length} unlocked findings._`
      );
    }
  } else if (audit.counts.total === 0) {
    lines.push('✅ No launch-blocking issues detected across Security, Email DNS, or AI Search.');
  } else {
    lines.push(
      `Detected **${audit.counts.total}** findings (${audit.counts.critical} critical, ${audit.counts.high} high, ${audit.counts.medium} medium, ${audit.counts.low} low).`
    );
  }

  if (audit.hiddenCount > 0 && !audit.proUnlocked) {
    lines.push('');
    lines.push(
      `> 🔒 **${audit.hiddenCount} additional finding${audit.hiddenCount === 1 ? '' : 's'}** and copy-paste remediation patches are available in the full report — pass \`api-key\` (\`sb_live_*\`) for full CI output or inspect directly online.`
    );
  }

  lines.push('');
  lines.push(
    `🔎 **Full Interactive Report & Copy-Paste Fixes:** [${audit.reportUrl}](${audit.reportUrl}) · **Trust Page:** [${audit.trustPageUrl}](${audit.trustPageUrl})`
  );
  lines.push('');
  lines.push(
    `<sub>Audited at ${audit.scannedAt} via <a href="https://github.com/zColdWater/shipbastion-action">zColdWater/shipbastion-action</a> · Powered by <a href="https://shipbastion.com">ShipBastion</a></sub>`
  );
  lines.push('');

  return lines.join('\n');
}

# ShipBastion Launch Audit — Official GitHub Action

[![ShipBastion Security Score](https://img.shields.io/endpoint?url=https://shipbastion.com/api/badge/shipbastion.com.json)](https://shipbastion.com/trust/shipbastion.com)
[![GitHub Marketplace](https://img.shields.io/badge/GitHub%20Marketplace-ShipBastion%20Launch%20Audit-4f46e5?logo=github)](https://github.com/marketplace/actions/shipbastion-launch-audit)
[![License: MIT](https://img.shields.io/badge/License-MIT-purple.svg)](./LICENSE)
[![Node 20 Zero Dependencies](https://img.shields.io/badge/Node-20%20Zero%20Deps-10b981.svg)](./action.yml)
[![Watch 60s Demo](https://img.shields.io/badge/YouTube_Short-60s_Demo-ef4444?logo=youtube&logoColor=white)](https://youtube.com/shorts/E04E_xEnZP0)

> **ShipBastion — Passive pre-launch security, Supabase RLS, DMARC & AI search (`llms.txt`) audit for indie SaaS & AI-built apps.**  
> Available natively in **8 languages**: `EN · FR · ES · PT · 日本語 · 한국어 · 繁體中文 · 简体中文`

Run an automated **Security, Supabase RLS, Email DNS (`SPF`/`DKIM`/`DMARC`), and AI Search (`/llms.txt`)** launch-readiness audit on every PR, staging preview, or production deploy — in **5 lines of YAML**, with **zero runtime dependencies**.

> 🎬 **Watch the 60-second live demo:** [ShipBastion Pre-Launch Audit in Action (YouTube Short)](https://youtube.com/shorts/E04E_xEnZP0)

Every workflow run writes an executive **GitHub Job Summary** with your overall grade, pillar breakdown, top findings, and a direct link to the interactive [ShipBastion](https://shipbastion.com) report for copy-paste remediation patches.

---

## 5-Line Quickstart

```yaml
- name: ShipBastion Launch Audit
  uses: shipbastion/shipbastion-action@v1
  with:
    url: https://yourapp.com
    fail-below-grade: C
```

### Full Production / Preview Workflow (with PR Comments & Pro Unlock)

```yaml
name: Launch Readiness Gate

on:
  pull_request:
  workflow_dispatch:

permissions:
  contents: read
  pull-requests: write # required only when comment-pr is true

jobs:
  shipbastion:
    runs-on: ubuntu-latest
    steps:
      - name: Audit deployed app with ShipBastion
        id: bastion
        uses: shipbastion/shipbastion-action@v1
        with:
          url: https://yourapp.com
          fail-below-grade: B
          comment-pr: true
          api-key: ${{ secrets.SHIPBASTION_API_KEY }} # optional sb_live_* key

      - name: Print outputs
        if: always()
        run: |
          echo "Score:    ${{ steps.bastion.outputs.score }}"
          echo "Grade:    ${{ steps.bastion.outputs.grade }}"
          echo "Critical: ${{ steps.bastion.outputs.critical-count }}"
          echo "High:     ${{ steps.bastion.outputs.high-count }}"
          echo "Report:   ${{ steps.bastion.outputs.report-url }}"
```

---

## What Gets Audited (Read-Only & Non-Intrusive)

1. **Security (`VibeShield`)**: TLS 443 protocol & certificate checks, dangling CNAME takeover detection, 10 Mozilla Observatory security headers + CSP AST analysis, leaked client-bundle secrets (`NEXT_PUBLIC_`, `VITE_`, Stripe, OpenAI, Supabase `service_role`), exposed `.env`/`.git`/`.js.map` paths, and read-only Supabase RLS / Firebase rule checks.
2. **Email DNS (`InboxShield`)**: Recursive SPF 10-lookup ceiling (`PermError`), DKIM selector coverage, DMARC enforcement (`p=none` vs `p=quarantine`/`p=reject`), MX records, and MTA-STS.
3. **AI Search & GEO (`CiteReady`)**: `/llms.txt` availability (filtering SPA HTML soft-404s), `robots.txt` access for `OAI-SearchBot`, `PerplexityBot`, `ClaudeBot`, and `GPTBot`, plus Schema.org JSON-LD validation.

---

## Inputs

| Input | Required | Default | Description |
| :--- | :---: | :--- | :--- |
| `url` | **Yes** | — | Public URL or domain to audit (e.g. `https://yourapp.com` or `yourapp.com`). |
| `fail-below-grade` | No | `""` | Minimum acceptable grade (`A+`, `A`, `A-`, `B+`, `B`, `B-`, `C+`, `C`, `C-`, `D+`, `D`, `D-`, `F`). Fails the step if the audited grade is strictly below this threshold. Leave empty for report-only mode. |
| `api-key` | No | `""` | Optional ShipBastion Pro API key (`sb_live_*`) sent as `Authorization: Bearer <key>` to `/api/v10/scan` for full unlocked findings in CI. Automatically masked via `::add-mask::`. |
| `comment-pr` | No | `false` | Post or update a single ShipBastion summary comment on the pull request (`true`/`false`). Requires `pull-requests: write`. |
| `github-token` | No | `${{ github.token }}` | GitHub token used when `comment-pr` is `true`. |
| `timeout-ms` | No | `30000` | Per-request HTTP timeout in milliseconds (`3000`–`120000`). |

---

## Outputs

| Output | Example | Description |
| :--- | :--- | :--- |
| `score` | `95` | Overall launch readiness score (`0`–`100`). |
| `grade` | `A+` | Overall letter grade (`A+` through `F`). |
| `critical-count` | `0` | Number of critical findings detected. |
| `high-count` | `2` | Number of high-severity findings detected. |
| `report-url` | `https://shipbastion.com/?scan=yourapp.com` | Direct clickable ShipBastion report URL for full findings and copy-paste fixes. |

---

## Example GitHub Job Summary

```markdown
## 🛡️ ShipBastion Launch Audit — `example.com`

| Overall Grade | Score | Critical | High | Medium | Low | Gate Status |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **D** | **58/100** | 0 | 3 | 11 | 5 | ❌ FAIL (below `C`) |

### Pillar Breakdown (Security · AI Search · Email DNS)

| Pillar | Score / Status | Findings | Details |
| :--- | :--- | :--- | :--- |
| **Security** (VibeShield) | **D** (58/100) | 4 (1 high, 2 medium, 1 low) | Headers: 1/11 · Secrets leaked: 0 |
| **AI Search** (CiteReady) | 🟠 High findings | 9 (1 high, 8 medium) | `/llms.txt`, AI bots & JSON-LD |
| **Email DNS** (InboxShield) | 🟠 High findings | 6 (1 high, 1 medium, 4 low) | SPF, DKIM, DMARC & MX |
```

---

## Add a Live ShipBastion Security Badge to Your README

Display your live audited grade anywhere (GitHub README, docs, or status page) using our native SVG badge or Shields.io JSON endpoint:

```markdown
<!-- Native Trust SVG Badge -->
[![ShipBastion Score](https://shipbastion.com/badge/trust/yourapp.com.svg)](https://shipbastion.com/trust/yourapp.com)

<!-- Shields.io Dynamic Endpoint -->
[![ShipBastion Score](https://img.shields.io/endpoint?url=https://shipbastion.com/api/badge/yourapp.com.json)](https://shipbastion.com/trust/yourapp.com)
```

---

## Also Available via Web, 11 Free Tools, Fix Playbooks, Open Datasets & MCP

- **Full Launch Audit (Free, Zero Signup · 8 Languages: `EN · FR · ES · PT · 日本語 · 한국어 · 繁體中文 · 简体中文`):** [https://shipbastion.com](https://shipbastion.com)
- **2026 100-App Pre-Launch Security, DMARC & AI Search Benchmark (`N = 100`):** [https://shipbastion.com/benchmarks/100-indie-apps](https://shipbastion.com/benchmarks/100-indie-apps) ([CC BY 4.0 Open Dataset](https://github.com/shipbastion/indie-saas-security-dataset))
- **Open-Source Pre-Launch Checklist, `.cursor/rules` & Hardened Templates (MIT):** [shipbastion/vibe-coded-launch-checklist](https://github.com/shipbastion/vibe-coded-launch-checklist) ([Interactive Guide](https://shipbastion.github.io/vibe-coded-launch-checklist/))
- **Stack-Specific Fix Playbooks (16 Guides) & Honest Comparisons:** [https://shipbastion.com/fix](https://shipbastion.com/fix) · [https://shipbastion.com/alternatives](https://shipbastion.com/alternatives)
- **Remote MCP Server (Cursor, Claude Code, Windsurf, Codex, Copilot):** `https://api.shipbastion.com/mcp` ([shipbastion/shipbastion-mcp](https://github.com/shipbastion/shipbastion-mcp))
- **Plans:** Free (`$0` forever) · **Pro (`$19/mo`, 7-day free trial, 10 daily monitored domains + weekly digest + 6-file Fix Packs)** · **Agency (`$49/mo`, 50 domains + Slack/Discord webhooks + white-label PDFs)**
- **YouTube Walkthroughs ([@ShipBastion](https://www.youtube.com/@ShipBastion)):** [Lovable/Cursor Supabase RLS 60s Fix](https://www.youtube.com/watch?v=bFzGzOU51E4) · [Gmail Spam DMARC 3-Min Setup](https://www.youtube.com/watch?v=U2x8mD2yksU) · [Why ChatGPT/Perplexity Skip Your Site](https://www.youtube.com/shorts/OSnK58gWTMk) · [60s Demo](https://youtube.com/shorts/E04E_xEnZP0)

### 11 Free Zero-Signup Developer Tools
- [Vibe App Launch Audit](https://shipbastion.com/tools/vibe-app-audit) — Tailored 5-check audit + `.cursor/rules` for Lovable, Bolt, Cursor & v0
- [Supabase RLS Checker](https://shipbastion.com/tools/supabase-rls-checker) — Passive `anon` key & exposed PostgREST table audit
- [Firebase Rules Checker](https://shipbastion.com/tools/firebase-rules-checker) — Detect public Firestore, Realtime DB & Storage exposure
- [SourceMap & JS Leak Checker](https://shipbastion.com/tools/sourcemap-checker) — Detect public `.js.map` files & client bundle secrets
- [`/llms.txt` & AI `robots.txt` Generator](https://shipbastion.com/tools/llms-txt-generator) — Live sitemap crawl to generate `/llms.txt` & AI crawler rules
- [Next.js / Vercel / Caddy / Nginx CSP Builder](https://shipbastion.com/tools/nextjs-csp-builder) — Grade-A Content-Security-Policy & HSTS generator
- [HTTP Security Headers Checker](https://shipbastion.com/tools/headers) — Grade HSTS, CSP AST, XFO, XCTO, Referrer-Policy & TLS 443
- [AI Crawler & WAF Checker](https://shipbastion.com/tools/ai-crawler-check) — Verify live WAF status for GPTBot, OAI-SearchBot, ClaudeBot & PerplexityBot
- [SPF 10-Lookup Flattener](https://shipbastion.com/tools/spf-flattener) — Solve RFC 7208 `PermError` limits with clean CIDR records
- [DMARC RUA XML Report Analyzer](https://shipbastion.com/tools/dmarc-analyzer) — Pass rates, failing IPs & safe `p=reject` upgrade plan
- [Email Header Analyzer](https://shipbastion.com/tools/header-analyzer) — Trace SMTP hops, SPF/DKIM/DMARC alignment & 20 DNSBLs

---

## Development & Local Testing

This action uses **zero external npm packages** — it runs directly on GitHub's built-in `node20` runtime using `dist/index.js`.

```bash
# Bundle src/*.mjs -> dist/index.js
npm run build

# Verify dist/index.js matches src/*.mjs
npm run build:check

# Run unit + live integration tests (against shipbastion.com & example.com)
npm test
```

## License

[MIT](./LICENSE) © 2026 [ShipBastion](https://shipbastion.com)

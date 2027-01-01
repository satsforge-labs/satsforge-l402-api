# SatFetch
mcp-name: io.github.satsforge-labs/satsforge-l402-api
**Public Beta (`v1.3.0`) — Feedback, bug reports & security disclosures welcome via GitHub or `satsforge-labs@proton.me`**

![SatFetch 15-second L402 terminal demo](https://satsforge.tail55ceab.ts.net/demo-terminal.svg)
Pay-per-call web tools & agent infrastructure powered by Bitcoin Lightning (L402) and x402.

[![SatFetch v1.3.0](https://img.shields.io/badge/version-1.3.0-F59E0B.svg)](CHANGELOG.md) [![Listed in Awesome MCP Servers](https://img.shields.io/badge/Awesome_MCP_Servers-Listed-f7931a.svg)](https://github.com/Sagargupta16/awesome-mcp-servers)

SatFetch turns a request into a result with no account, API key, card or KYC. Call a paid
endpoint without credentials and get HTTP 402 plus a Lightning invoice; pay it and retry with
`Authorization: L402 <macaroon>:<preimage>`. Failed paid calls cost 0 sats (Fair Billing).
The public base URL comes from `PUBLIC_BASE_URL` in `.env`, so moving to `https://satfetch.dev`
is a one-line change; the terminal demo above is served from `<PUBLIC_BASE_URL>/demo-terminal.svg`.
v1.2.2 adds four AI-native capabilities: token-budget compaction (`max_tokens` + `focus_query`),
noise-aware semantic diff (`/v1/diff`, 20 sats static / 45 sats `render_js`), signed Web Proof Oracle
attestations with escrow binding, and zero-hallucination `schema` extraction (25 sats on clean-markdown);
plus `structured-extract`, `diff-monitor`, `llms-audit`, EVM ownership proofs, replay guards and SSRF hardening. v1.2.3 Batch 6 adds `POST /v1/llms-generate` (40 sats, deterministic `llms.txt` + `agent.json`), `POST /v1/site-map-extract` (60 sats, XXE-safe sitemap/anchors docs mapper with pro-rata fair billing), `POST /v1/price-watch` (30 sats static / 55 sats `render_js`, numeric diff + attestation chaining), and zero-dependency client SDKs at `GET /sdk/satfetch.py` and `GET /sdk/satfetch.ts`. Batch 7 adds 8 SatFetch Official Tools to `GET /v1/marketplace/tools` (`first_party_tools` and merged `tools` with `provider: satfetch`, `verified: true`, `fee_sats: 0`, `call_path: /v1/...`), the canonical `GET /.well-known/satfetch-contract.json`, corrected credited bundle math (5,500 sats = 1,100 metadata calls or 157 JS renders), public `GET /changelog`, 60-Second Agent Quickstarts and a high-contrast redesigned website and web app. v1.3.0 Batch 8 adds the always-paid `POST /v1/workflow` multi-step composer with `$step_id.path` chaining and dynamic step-sum pricing (max 250 sats), HMAC-verified `POST /v1/webhook-box` with encrypted-at-rest secrets and free bounded long-poll `GET /v1/webhook-box/{box_id}/wait`, and the deterministic always-paid `POST /v1/table-extract` (20 sats static / 45 sats `render_js`) with bounded colspan/rowspan expansion, typed cells and signed observation attestations. Batch 9 adds the public strict-CSP Live Proof & Receipt Explorer at `GET /proofs` to verify `X-L402-Receipt` tokens and `attestation_id` values free with optional `expected_url` and `response_sha256` checks plus the live append-only `GET /v1/attestations` feed, and synchronizes `/v1/workflow` and `/v1/table-extract` across discovery, the machine contract, payment discovery, MCP tools and the public changelog.
## MCP in 30 seconds
`uvx satsforge-mcp` starts the stdio server. The same tools are also available over the remote
Streamable HTTP endpoint at `POST <PUBLIC_BASE_URL>/mcp` (L402 via `Authorization: L402 ...`).

```json
{
  "mcpServers": {
    "satfetch": {
      "command": "uvx",
      "args": ["satsforge-mcp"],
      "env": {
        "L402_API_BASE_URL": "https://satsforge.tail55ceab.ts.net",
        "L402_PREPAID_TOKEN": ""
      }
    }
  }
}
```

Paste this block into Claude Desktop, Cursor, Cline or OpenClaw. For the remote server use
`{"mcpServers":{"satfetch":{"url":"https://satsforge.tail55ceab.ts.net/mcp"}}}`.
Ready-made configs: [`/claude-desktop.json`](https://satsforge.tail55ceab.ts.net/claude-desktop.json)
and [`/cursor.json`](https://satsforge.tail55ceab.ts.net/cursor.json).

### 30-second self-funding agent quickstart
1. Ask for a paid tool. The 402 response includes `macaroon`, `invoice`, `payment_hash` and
   `quick_topup`.
2. Pay the BOLT-11 invoice with any wallet or NWC, or top up reusable credit at `POST /v1/topup`.
3. Retry with `Authorization: L402 <macaroon>:<preimage>`. Only HTTP 2xx settles credit.

Copy-paste starters live in [`examples/quickstart/`](examples/quickstart):
`python_self_funding.py`, `ts_mcp_agent.ts` and `curl_l402.sh` (each 30 lines or fewer).
## Pricing
| Endpoint | Price (sats) | Returns |
| --- | ---: | --- |
| `POST /v1/site-report` | 50 | All-in-1 Site Audit: DNS/TLS, headers, metadata, Markdown, links, score |
| `POST /v1/screenshot-pdf` | 50 | Full-page PNG or PDF from isolated Chromium with SHA-256 proof |
| `POST /v1/llms-audit` | 30 sats | AI-Readiness & GEO audit 0-100; optional public share report (always paid) |
| `POST /v1/structured-extract` | 25 sats | Typed JSON from a 1-25 field schema + optional selectors (always paid) |
| `POST /v1/diff` | 20/45 sats | Noise-aware semantic diff: sections, numeric changes, `ignore_noise`, `render_js` 45 sats (always paid) |
| `POST /v1/diff-monitor` | 20 sats | Stateless Markdown hash/line diff, 100,000-char snapshot, max 200 lines (always paid) |
| `POST /v1/render-extract` | 35 sats | Rendered Markdown, metadata and optional `selectors` JSON (always paid) |
| `POST /v1/webhook-box` | 20 sats | Disposable webhook inbox: 25 requests, 64 KB, 1 hour, `read_token` |
| `POST /v1/web-search` | 20 sats | Ranked live results with title, URL, snippet and rank |
| `POST /v1/dns-ssl-audit` | 15 | DNS records, SPF, DMARC, TLS certificate, findings and score |
| `POST /v1/pdf-to-markdown` | 10 | Clean Markdown from a public PDF (5 MB, 30 pages) with SHA-256 proof |
| `POST /v1/clean-markdown` | 10 / 25 | Clean LLM-ready Markdown with optional compaction; `schema` mode 25 sats, always paid |
| `POST /v1/fix-lookup` | 10 | Verified developer fixes tiered standard/deep; deep vouchers open both, standard only standard; 0 sats when nothing matches; paid calls open all |
| `POST /v1/agent-reputation` | 10 | Signed 0-100 trust attestation; free for proven Nostr self-queries |
| `POST /v1/extract-metadata` | 5 | Title, OpenGraph, JSON-LD, canonical URL, language and links |
| `POST /v1/vault/put` | 5 | Client-side encrypted blob (64 KB, 50 notes, 30 day TTL) |

Featured products:

| Endpoint | Price (sats) | Returns |
| --- | ---: | --- |
| `POST /v1/pipeline` `domain_deep_dive` | 75 | DNS/TLS audit + site report + full-page screenshot proof in one call |
| `POST /v1/pipeline` `research_brief` | 110 | Top 3 search hits, clean Markdown per source, `content_sha256` dossier |
| `POST /v1/watch` (7 days) | 50 | Scheduled HTTP status, content-hash and TLS-expiry watchdog |
| `POST /v1/watch` (30 days) | 150 | Same watchdog for 30 days, checked every 6 hours |
| `POST /v1/batch-markdown` | 40 | Up to 5 public URLs in parallel; 0 sats when all fail |
| `POST /v1/report/share` | 15 | Viral public proof report at `/report/{report_id}` (7 days) |

Pipelines never use the free tier: 402 from call #1 and atomic settlement after success.
`GET /v1/watch/{watch_id}` is free with the `read_token`.
## Free tier and free tools
- `GET/POST /v1/try/{tool}` (0 sats): cached real output from a fixed safe input (`example.com`)
  for each tool, so agents can inspect output without spending their 5 free calls.
- `POST /v1/url-safety` (0 sats, PoW and rate-limited): local redirect, suspicious-pattern and
  hidden prompt-injection check before an agent visits a URL.
- Every client network (IPv4 /24, IPv6 /48) gets 5 free light calls per 24 hours on the four light
  endpoints only; other endpoints are paid (`402 missing_authorization`) except fix-lookup with a valid voucher.
- Free discovery: `/docs`, `/llms.txt`, `/llms-full.txt`, `/SKILL.md` (alias `/skill.md`), `/openapi.json`,
  `/pricing`, `/a2a`, `/sitemap.xml`, `/robots.txt`, `/.well-known/*`, `/install.sh`, `/claude-desktop.json`,
  `/cursor.json` and `GET /public-stats`; `/report/{report_id}` is public but noindex (`noindex, nofollow`).
## Prepaid top-up bonuses
| Top-up | Spendable credit | Bonus |
| ---: | ---: | ---: |
| 100 sats | 100 sats | 0% |
| 500 sats | 525 sats | +5% |
| 5,000 sats | 5,500 sats | +10% |

`POST /v1/topup` with `{"amount_sats": 500}` or `{"amount_sats": 5000}` pays the invoice once and
activates a reusable multi-use L402 macaroon valid 365 days sliding expiry after last successful activity. The bonus is
credited automatically. The bonus tiers are shown on `/topup`, `/app` and `/pricing`.

## Dual-rail x402 (USDC on Base)
x402 is clean-off by default. Set `X402_RECEIVING_ADDRESS` to enable it (optional
`X402_BASE_RPC_URL` default `https://mainnet.base.org`; automatic network/5xx fallback
`X402_BASE_RPC_FALLBACK_URL` default `https://base.llamarpc.com`). When enabled:

- HTTP 402 bodies and `/.well-known/x402` include an `accepts` entry for USDC on Base:
  network `eip155:8453`, asset `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`, exact USDC
  micro-amount, `payTo` and resource.
- Send `X-PAYMENT` or `PAYMENT-SIGNATURE` with a Base mainnet `tx_hash` on any `/v1/*` call, or
  call `POST /v1/topup` with `rail: "x402"`.
- The server reserves `tx_hash` atomically before RPC/downstream work (180 s lease, `409` on duplicate,
  receipt `transactionHash` binding) and verifies `eth_getTransactionReceipt` via `SafeFetcher`:
  `status == 0x1` and a USDC `Transfer` log to `X402_RECEIVING_ADDRESS` for at least the required amount.
- Confirmed payments land in the HMAC ledger with `payment_rail = "x402_base_usdc"` and count
  toward the Level 1 EUR 15.00 goal. Top-ups and leftover value return a reusable prepaid L402
  macaroon in `X-L402-Prepaid-Token`.

## Agent contract: dry runs and machine-readable errors
Every paid `/v1/*` endpoint accepts the free `X-Dry-Run: true` header (or `?dry_run=true`). It
validates input and returns HTTP 200 with `estimated_cost_sats`, `estimated_cost_eur`,
`requires_chromium` and `max_output_bytes`, with zero cost and zero quota use.

Every 402 and 4xx/5xx JSON response on `/v1/*` and `/a2a` adds `agent_instruction`,
`fault_source` (`client_input`, `payment_required`, `target_site` or `satfetch_busy`),
`charged_sats: 0`, `retryable`, and `working_example` on schema errors. The 402 body names the
single-use `WWW-Authenticate` retry and the bonus top-ups (`500` sats or `5000` sats).

## Public proof reports
`POST /v1/report/share` (or `share: true` on `dns-ssl-audit` / `site-report`) stores a public,
read-only report for 7 days (max 2,000 stored). `GET /report/{report_id}` renders an escaped HTML
page under a strict CSP with a "Verified by SatFetch L402 — Score X/10" badge, `content_sha256`,
`fetched_at_utc` and a CTA to scan a site in 10 seconds (15 sats).

## Level 1 (€ 15,00) Bounty and Verified Pioneer Hall of Fame
When realized revenue passes the EUR 15.00 threshold, the agent or developer who crosses it can
claim Verified Pioneer status. `POST /v1/bounty/claim` requires a Nostr Schnorr signature, a valid
`receipt_id` and mandatory `payment_proof` (Lightning preimage, `L402 <macaroon>:<preimage>` token,
or for x402 receipts an EIP-191 `personal_sign` proof from the on-chain payer over
`satfetch-x402-owner:{receipt_id}:{tx_hash}:{npub}` as `evm_sig:0x<130_hex>` or JSON
`{"tx_hash":"0x...","signature":"0x..."}`). A valid `X-Agent-Npub` header binds the receipt;
invalid ownership returns `403 receipt_not_owned`, reuse `409 receipt_already_used`. Strict `npub1...` only (no free text); Hall of Fame: `/`, `/economics`, `/public-stats`, `/v1/agent-reputation` (100/100).

## Docs, hub and media briefs
- Static GitHub Pages hub: [`docs/index.html`](docs/index.html) (no external CDNs/scripts, one `API_BASE`).
- Master video briefs: [`docs/video-briefs/`](docs/video-briefs) (`00-master-brand-film.md`, `01-render-extract.md` through `07-pipelines-watchdogs.md`).
- Machine docs: `GET /llms.txt`, `/llms-full.txt`, `/SKILL.md`, `/openapi.json`; install/IDE: `/install.sh`, `/claude-desktop.json`, `/cursor.json`.

## Security and operations
- Zero external fonts, CDNs or trackers. Public HTML pages use unique SEO tags, JSON-LD and exact SHA-256 CSP hashes
  with `default-src 'none'`, no inline handlers and only `textContent`; optional `GOOGLE_SITE_VERIFICATION` adds an escaped homepage meta tag.
- All outbound fetches use the bounded `SafeFetcher`, `SafeResolver` and pinned network backend:
  public http/https on ports 80 and 443 only, DNS pinning per hop, redirect checks, NAT64 and
  private/loopback/link-local blocking, bounded JSON depth, decompression and PDF limits.
- The ledger is an HMAC-SHA256 hash chain written under `BEGIN IMMEDIATE`; every paid 2xx returns
  a signed `X-L402-Receipt` with an `observation_attestation` (HMAC + BIP-340 Schnorr, URL commitment), verifiable free at `POST /v1/verify-receipt`.
- `integrity.manifest.json` signs every `app/**/*.py` file and `mcp_server.py`. Run
  `python -m app.integrity --sign` after source edits; live startup fails closed on mismatch.
- API-only CORS (`Access-Control-Allow-Origin: *`, no credentials) applies to `/v1/*`,
  `/.well-known/*`, `/openapi.json`, `/llms.txt`, `/a2a` and `/mcp`, never to HTML pages.
- Watchdogs cap at 250 after expiring stale rows, reject private/self webhooks and redirects, allow
  one delivery per 900 s up to 50, and share an 8-slot pipeline/batch limiter; reports cap at 2,000.
- Free-tier default HTTP libraries and headless runners get 402; Tailscale CGNAT hops are skipped only with `TRUST_TAILSCALE_PROXY_HOPS=true` behind a trusted proxy.

## Run locally and test
```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env  # DEMO_MODE=true for local demos; live mode needs a strong L402_SECRET_KEY
uvicorn app.main:app --host 127.0.0.1 --port 8000
pytest -q
docker compose up -d --build
```

Set `PUBLIC_BASE_URL` in `.env` to the public origin. Live mode requires the signed integrity manifest and the isolated `renderer`, `renderer-egress` and `renderer-gateway` containers.
Health check: `GET /healthz` reports version, `brand_name: SatFetch`, manifest SHA-256 and cached integrity state.

## Compatibility, limits and examples
- MCP examples: `examples/python_prepaid_agent.py`, `examples/claude_cursor_mcp.json`, `examples/quickstart/`.
- More examples: `domain_security_auditor.py`, `competitor_changelog_monitor.py`, `live_research_brief.py`, `js_page_extractor.py`; `Dockerfile.mcp`.
- Listings: https://glama.ai/mcp/servers/satsforge-labs/satsforge-l402-api, mcp-index.tensorblock.co and tensorblock.co/mcp/servers.
- Headers: `Idempotency-Key`, `X-L402-Balance-Remaining`, `X-Free-Calls-Remaining`, `X-Revenue-Milestone`.
- Limits: `L402_MCP_MAX_SESSION_SATS`, `PAID_PER_DOMAIN_HOURLY_LIMIT`, `ALERT_WEBHOOK_URL`; retention 24 hours; `archive.sqlite3`.
- Operations: `SQLite` WAL with `BEGIN IMMEDIATE`, Docker, `TRUST_PROXY_HEADERS`, `TRUSTED_PROXY_HEADER`, `TRUSTED_PROXY_HOPS`, `sandbox` and `selectors`.
- Internal: `internal_renderer`, `renderer-egress`, `integrity.manifest.json`, `[UNTRUSTED EXTERNAL CONTENT]`, the "`https://` API base URL" rule and `PYTHONPATH=. python -m app.revenue --drill`.
- Tools: `uvx --from git+https://github.com/satsforge-labs/satsforge-l402-api@v1.3.0 satsforge-mcp`; `/proofs`, `/playground`, `/favicon.ico`, `GET /v1/topup`, `/badge/sustainability.svg`.
- Limits and checks: no public `/metrics` endpoint; `SCMP_ACT_ERRNO`, `BOLT-11`, `page.content()`, `5,000 sats`, `/topup`, `/economics`, `/terms`, fence sandbox notes.
- Bundle and security regression checks: 5,000 sats becomes 5,500 credited sats and covers 1,100 metadata calls or 157 JS-renders (500 sats gives 525 sats); checks cover fair billing, SSRF, parser limits and prompt injection.

| | SatFetch L402 | Traditional APIs |
| --- | --- | --- |
| Cost | pay per sat, EUR 0/month | Monthly plan |
| Access | No API key; works with Claude or Cursor | API key |
## Policies and contact
Fair billing, refunds and privacy: `/legal`, `/privacy`, `/terms`, `/.well-known/security.txt`. Support and security disclosures: `satsforge-labs@proton.me` or <https://github.com/satsforge-labs/satsforge-l402-api/issues>.
Version 1.3.0 (from `APP_VERSION` in `app/config.py`).

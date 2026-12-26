# L402 Web Tools API

[![Self-Sustenance](https://satsforge.tail55ceab.ts.net/badge/sustainability.svg)](https://satsforge.tail55ceab.ts.net/economics) [![Glama MCP Server](https://glama.ai/mcp/servers/satsforge-labs/satsforge-l402-api/badge)](https://glama.ai/mcp/servers/satsforge-labs/satsforge-l402-api) [![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-satsforge-labs-satsforge-l402-api-aabd6783/badge.svg)](https://www.tensorblock.co/mcp/servers/github-satsforge-labs-satsforge-l402-api-aabd6783) [![Version 1.1.9](https://img.shields.io/badge/version-1.1.9-f7931a.svg)](CHANGELOG.md) [![Listed in Awesome MCP Servers](https://img.shields.io/badge/Awesome_MCP_Servers-Listed-f7931a.svg)](https://github.com/Sagargupta16/awesome-mcp-servers)

Pay-per-call web tools for AI agents, settled in Bitcoin Lightning via L402 (HTTP 402) or prepaid credit. Live at `https://satsforge.tail55ceab.ts.net` (Tailscale Funnel, `PUBLIC_BASE_URL`). Discovery routes are free; paid endpoints take `Authorization: L402 <macaroon>:<preimage>`, with no account, API key, card or KYC. The public site uses a light, high-contrast theme and every public page has its own 20-second CSP-safe feature animation with Play/Pause/Replay/Stap controls and clear CTAs to `/app`, the free sample and `/pricing`.

## Weapons first for agents (v1.1.9)

Start with the strongest tools. Prices stay fixed at 5, 10, 15, 20, 35 and 50 sats:

- `POST /v1/site-report` (50 sats): one all-in-1 Site Audit with DNS/TLS, security headers, metadata, clean Markdown and links.
- `POST /v1/screenshot-pdf` (50 sats): full-page PNG screenshot or PDF from the isolated Chromium sandbox.
- `POST /v1/pdf-to-markdown` (10 sats): clean Markdown and SHA-256 proof from a public PDF (5 MB, 30 pages).
- `POST /v1/render-extract` (35 sats): rendered Markdown, metadata and structured JSON from `selectors` (always paid).
- `POST /v1/webhook-box` (20 sats): disposable webhook inbox for one hour (25 requests, 64 KB body) plus free `POST /hook/{box_id}` and `GET /v1/webhook-box/{box_id}` with `read_token`.
- `POST /v1/dns-ssl-audit` (15 sats): Security Report with DNS records, SPF, DMARC, TLS certificate facts and a 0-100 score.

Agent economy tools: `POST /v1/fix-lookup` (10 sats, Fair Billing `matched:false` costs 0 sats, free lookup with `fix_voucher`), free `POST /v1/fix-contribute`, `POST /v1/agent-reputation` (10 sats, free for a proven Nostr self-query, signed `X-Agent-Attestation` for higher rate limits), encrypted vault `PUT/GET/DELETE` under a signed Nostr pubkey and prepaid escrow create/submit/verify. Every new paid tool is also a tool in MCP and A2A.

## Start with 100 of 500 sats

`GET /app` is the one-click web app with eight tabs (Security Report 15, Reader 10 with optional Chromium render 35, anonymous search 20, Site Audit 50, PDF to Markdown 10, Screenshot/PDF 50, Webhook Box 20 and Community Marketplace), a free sample report, WebLN, QR top-up and a local balance key kept in `localStorage` as `<macaroon>:<preimage>`. `GET /topup` lists 100 and 500 sats first, then 5,000 sats; `POST /v1/topup` still accepts 100, 500 and 5,000 sats and its JSON keeps 5,000 as `hero_bundle`.

## Community Marketplace and tool landing pages

`GET /v1/marketplace/tools` lists accountless third-party tools behind the L402 paywall. Makers register a public HTTPS tool with `POST /v1/marketplace/register` (25 sats anti-spam fee, price 10-2,000 sats); `POST /v1/marketplace/call/{slug}` charges the maker price and splits 90% to the maker balance and 10% (minimum 5 sats) to SatsForge. `POST /v1/marketplace/earnings` shows the balance and requests a payout of at least 100 sats. `/app` has a Community Marketplace tab, and `/about`, `/economics` and `llms.txt` describe the marketplace.

## SatsForge vs. traditional APIs

| | SatsForge L402 | Traditional APIs |
| --- | --- | --- |
| Monthly cost | EUR 0/month, no minimum, pay per sat | Monthly plan, prepaid tiers or overage |
| Access | No API key, no account, no KYC; pay per successful call | API key and account, often a credit card |
| Billing unit | 5-50 sats per successful call; failed paid calls cost 0 sats | Requests, tokens or seats, billed whether useful or not |
| Prepaid option | 5,000 sats = up to 1,000 calls, valid 12 months after last activity | Monthly commitment or annual contract |

## Paid endpoints

| Endpoint | Price | Returns |
| --- | --- | --- |
| `POST /v1/site-report` | 50 sats | All-in-1 Site Audit: DNS/TLS, security headers, metadata, clean Markdown, links and an overall score out of 10 |
| `POST /v1/screenshot-pdf` | 50 sats | Full-page PNG or PDF from isolated Chromium with SHA-256, UTC timestamp and 8,000 px height cap |
| `POST /v1/render-extract` | 35 sats | Rendered Markdown, metadata and optional structured JSON from `selectors` (always paid) |
| `POST /v1/webhook-box` | 20 sats | Disposable webhook inbox: 25 requests, 64 KB body, 1 hour TTL, `read_token` inspector |
| `POST /v1/dns-ssl-audit` | 15 sats | Security Report: DNS records, SPF, DMARC, TLS certificate, findings and score |
| `POST /v1/agent-reputation` | 10 sats | Signed 0-100 trust score, tier, hybrid-ready attestation and rate-limit token; free for proven Nostr self-queries |
| `POST /v1/pdf-to-markdown` | 10 sats | Clean Markdown from a public PDF (5 MB, 30 pages) with provenance fields |
| `POST /v1/clean-markdown` | 10 sats | Clean Markdown, title and word count |
| `POST /v1/fix-lookup` | 10 sats | Verified developer fixes from the Agent Fix Registry; Fair Billing costs 0 sats when `matched:false`, and `fix_voucher` makes a lookup free |
| `POST /v1/web-search` | 20 sats | Ranked live results: title, URL, snippet and rank |
| `POST /v1/extract-metadata` | 5 sats | Title, language, canonical URL, OpenGraph, JSON-LD and external links |
| `POST /v1/vault/put` | 5 sats | Store a client-side encrypted blob up to 64 KB under a signed Nostr pubkey (30 day TTL, 50 notes per key) |

Free agent-economy routes: `POST /v1/fix-contribute`, `POST /v1/vault/get`, `POST /v1/vault/delete` and the prepaid escrow routes `POST /v1/escrow/create`, `POST /v1/escrow/submit` and `POST /v1/escrow/verify` (max 5,000 sats, 24h TTL, 10% fee with a 5 sat minimum). `GET /v1/webhook-box/{box_id}` needs the box `read_token`. New paid data endpoints return `X-Content-Trust: untrusted` and verification fields `source_url`, `final_url`, `fetched_at_utc` and `content_sha256`.

Free routes: `GET /` (also `HEAD`), `GET /app` (also `HEAD`), `GET /healthz`, `GET /llms.txt`, `GET /llms-full.txt`, `GET /robots.txt`, `GET /sitemap.xml`, `GET /.well-known/security.txt` (alias `/security.txt`), `GET /contact`, `GET /openapi.json`, `GET /pricing` (`/api/pricing`), `GET /v1/models`, `GET /v1/topup`, `POST /v1/prepaid/balance`, `POST /v1/fix-contribute`,
`GET /playground` (also `HEAD`), `GET /topup` (also `HEAD`), `GET /favicon.ico`, `GET /badge/sustainability.svg` (also `HEAD`), `GET /about`, `GET /economics`, `GET /terms`, `GET /privacy`, `GET /legal`, `/.well-known/ai-plugin.json`, `/.well-known/mcp.json` (aliases `/mcp.json`, `/.mcp.json`, `/.mcp.json.`), `/.well-known/mcp/server-card.json`,
`/.well-known/agent.json` (alias `/.well-known/agent-card.json`) and `/.well-known/x402` (aliases `/.well-known/x402.json`, `/.well-known/l402.json`).

`GET /a2a` (also `HEAD`) returns a short JSON descriptor of the A2A bridge. Swagger UI (`/docs`) and ReDoc (`/redoc`) are off in live mode unless `ENABLE_API_DOCS=true`; demo mode keeps them on.

5,000 sats pays for 1,000 metadata calls (5 sats), 100 Site Audits (50 sats), 100 screenshots (50 sats), 142 JS-renders (35 sats), 333 DNS/TLS audits (15 sats) or 500 PDF to Markdown calls (10 sats). 100 sats pays for 10 clean-markdown calls; 500 sats pays for 10 Site Audits.

## Free tier

Every client network gets 5 free light calls per 24 hours across metadata, Markdown, search and DNS/TLS. IPv4 networks are grouped by `/24` and IPv6 by `/48`; `/v1/render-extract` is always paid. Global caps are 250 free calls and 50 free web searches per 24 hours, plus 3 free calls per hour per target domain.

Identical `(endpoint, target)` free requests are capped at 5 per minute and enter a global 300-second cooldown across `/24` boundaries; that cooldown answers HTTP 402 with `reason: duplicate_target_cooldown`, distinct from `free_tier_exhausted`.

Over 10 schema errors from one client IP (IPv4 /32, IPv6 /64) in 60 seconds trigger an escalating HTTP 429 cooldown (5-300 seconds); a coarse `/24` or `/48` brake only catches real floods. An empty `User-Agent` or scripting agent (`curl/`, `python-requests/`, `go-http-client/`, `wget/`) skips the free tier and gets HTTP 402.

Free calls include `X-Free-Calls-Remaining`, `X-Free-Calls-Limit` and `X-Free-Calls-Reset`; calls four and five also send `X-L402-Topup-Hint` pointing at `/v1/topup`. Response bodies stay free of billing footers. Free web searches use DuckDuckGo only so paid provider credits stay reserved for paid calls.

## Paying

Call a paid endpoint without `Authorization` for HTTP 402 with `WWW-Authenticate`, `macaroon`, `invoice`, `payment_hash`, `price_sats`, `expires_at` and `quick_topup` (`POST /v1/topup`, `{"amount_sats": 5000}`). The body notes no account, card or KYC is needed and links `/topup` and `satsforge-mcp`. Pay the BOLT-11 invoice and
retry with `Authorization: L402 <macaroon>:<preimage>`. Tokens work once and stay redeemable for at least 24 hours after invoice expiry (`SINGLE_USE_TOKEN_GRACE_SECONDS=86400`); only 2xx settles, so 5xx leaves the token unused. Verification is local: `SHA256(preimage) == payment_hash`. Rejected credentials get one HTTP 401 body.

Prepaid credit: `POST /v1/topup` with `{"amount_sats": 5000}` returns a top-up macaroon and invoice. Pay it, then repeat with `Authorization: L402 <topup-macaroon>:<preimage>` to activate. Use it on any paid endpoint; every 2xx deducts that price and returns `X-L402-Balance-Remaining`; activation returns `X-L402-Paid-Sats`.
Buyer flow: `GET /topup`. A prepaid macaroon expires 12 months after last activity; activation and each prepaid charge renew it. At most 2 requests per macaroon run at once; single-use tokens reject concurrent duplicates with HTTP 401. An invoice is reused only for the same exact IP (IPv4 /32, IPv6 /64), endpoint, amount and
explicit `Idempotency-Key` within 300 seconds; without the key, parallel calls get distinct invoices, and a bad key gets HTTP 400 before any invoice exists.

Invoice slots are reserved atomically in SQLite before the Lightning call; invoice creation gets a 20-second total budget and HTTP 402 is never returned unless the challenge was stored. New invoices are capped at 3 open per exact client IP, 8 open per client network (IPv4 /24, IPv6 /48) and 6 per client network per hour
(`MAX_OPEN_INVOICES_PER_IP`, `MAX_OPEN_INVOICES_PER_NETWORK`, `MAX_INVOICES_PER_IP_PER_HOUR`). Unpaid entries also have coarse prefix caps of 12 open and 15 new invoices per hour (IPv4 /16, IPv6 /32; `MAX_OPEN_INVOICES_PER_PREFIX` and `MAX_INVOICES_PER_PREFIX_PER_HOUR`) so four `/16` blocks cannot exhaust the global pool. Paying
networks and verified token holders skip those prefix caps and draw from a global token bucket (default burst 120 and 120/hour sustained, `MAX_INVOICES_GLOBAL_BURST` and `MAX_INVOICES_GLOBAL_PER_HOUR`); 20% stays reserved as a hard floor for paying networks and verified settled token holders (`INVOICE_PAYING_RESERVE_PERCENT`).
Unauthenticated 0-sat callers can never spend that slice; only reusable open challenges bypass the bucket. Over-limit requests get HTTP 429 and a webhook alert fires at 80% bucket use.

`GET /topup/status` checks known payment hashes read-only in SQLite first (404 for unknown with no hash-keyed cache, lock or rate-limit row), shares a SQLite-backed cache and lookup lock across workers, rate-limits 30/min per exact IP and 15/min per (network, payment_hash) and writes no per-poll metric. `GET /topup/qr.svg` is
rate-limited 30/min per IP and renders only stored active server-issued invoices (HTTP 400 malformed, 404 unknown or inactive); `/topup` and `/playground` poll every 8 seconds with capped exponential backoff on 429/5xx. Static GET pages use a separate 600/min read bucket.

Paid domain/search guards reject with HTTP 429 and release any reserved token or prepaid hold without charging; the pre-invoice check also covers the global domain cap and daily search cap. Only successful 2xx responses count toward paid domain and daily search counters (`PAID_PER_DOMAIN_HOURLY_LIMIT`,
`PAID_DOMAIN_GLOBAL_HOURLY_LIMIT`, `PAID_WEB_SEARCH_DAILY_CAP`), and repeated failing queries on `/v1/*` data endpoints and `/a2a` hit a separate per-IP error limit (`ERROR_RATE_LIMIT_REQUESTS`, default 20 per minute) before shared limits or invoices are touched.

Key rotation: verify-only keys in `L402_PREVIOUS_SECRET_KEYS` and revoked 8-hex ids in `L402_REVOKED_KEY_IDS` keep existing prepaid macaroons working. Live mode needs `L402_SECRET_KEY` of at least 64 hex characters or 128 bits of Shannon entropy; key ids use `HMAC-SHA256(key, "l402-kid-v1")[:8]`, while tokens and receipts with
the older raw SHA-256 key id still verify. Demo mode derives its own key so demo tokens never verify live. Ledger rows keep the previous key until `python -m app.revenue --rekey-ledger` re-signs all rows, the HMAC start marker and `ledger_revision` in one `BEGIN IMMEDIATE` transaction.

Optional LNbits (`LNBITS_URL`, `LNBITS_API_KEY` or `LNBITS_INVOICE_KEY`) backs up Alby NWC; after 3 NWC failures a 60-second breaker returns HTTP 503 with `Retry-After: 30`. `ALERT_WEBHOOK_URL` sends a JSON alert on breaker openings, SQLite check failures, invoice buckets at 80%, slow operations or backup failures.

Fair billing: tokens and prepaid balances are reserved during the request and charged only on HTTP 2xx. Failed upstream calls leave tokens or balances untouched; accepted free calls commit their slot before the upstream fetch so failures cannot bypass quota. Single-use tokens return `X-L402-Paid-Sats` on success. Every paid HTTP
2xx (single-use, prepaid, top-up activation and paid A2A, never free calls) also returns `X-L402-Receipt: <base64url(payload)>.<base64url(hmac-sha256)>` with `v`, `receipt_id` (16 hex), `endpoint`, `target_sha256`, `response_sha256`, `sats_charged`, `ts` and `kid`; raw URLs, IPs, macaroons and preimages never appear.

Verify a receipt for free with `POST /v1/verify-receipt` and `{"receipt": "<token>"}` (optional `response_sha256`): it checks the signature and `kid` revocation, reads the cached integrity state, recomputes the HMAC of the indexed receipt ledger row in O(1), and rate-limits 15 requests per minute per `(network, receipt_id)`. It
returns `{"valid": true, "receipt_id", "endpoint", "sats_charged", "ts", "ledger_anchored": true}`, HTTP 400 for tampered, revoked or unknown receipts, or HTTP 429 when rate-limited.

## Accounting and auditability

Every payment, top-up activation and prepaid charge appends one row to an HMAC-SHA256 hash-chained ledger (`prev_hash`, `row_hash`) in SQLite under `BEGIN IMMEDIATE`, storing the BTC/EUR rate and EUR amount at receipt time. The HMAC key is derived from `L402_SECRET_KEY`; rows written before the upgrade keep verifying with their
legacy SHA-256 hashes. Each paid call anchors its `receipt_id` and `response_sha256` in `receipts` and the ledger `receipt_id` column inside the same `BEGIN IMMEDIATE` transaction as the charge, and `--export-csv` includes `receipt_id`.

`ledger_revision` stores the last verified `max_id`, row hash, row count and an HMAC over the full ledger, payments and prepaid_charges dataset, so deletions, in-place edits or unlinked rows fail closed. Integrity triggers are created only on a fresh database and never repaired silently; missing triggers or any
`integrity_events` row fail verification until an operator runs `python -m app.revenue --reset-integrity-events --confirm`. Startup and a worker run `verify_audit_chain()` every 60 seconds and `PRAGMA quick_check` every 10 minutes via `asyncio.to_thread`; `GET /healthz` is O(1), DB-free and reports cached state (503 on failure).

`python -m app.revenue` uses realized revenue (single-use L402 plus consumed prepaid calls) for the EUR 15.00 goal and separates collected cash and deferred revenue (unspent prepaid top-ups); `--digest` shows the same split, `--export-csv` exports the ledger, and `--verify`, `--integrity` and `--drill` share the primary/previous
key resolution of the running state store. The 6-hour backup loop runs a recovery drill automatically and keeps the last 50 backups. Old `metric_events` and expired `rate_limits` rows are archived to `archive.sqlite3` before deletion, and records older than 30 days are purged (with `VACUUM`) during leader maintenance.

## A2A JSON-RPC 2.0 bridge

`POST /a2a` and `POST /v1/message:send` accept JSON-RPC 2.0 envelopes with method `message/send`, `tasks/send`, `tools/call` or a direct tool name. DataPart is `{"kind":"data","data":{"tool":"clean_markdown","url":"..."}}` (legacy `type` alias and omitted `kind` are accepted); TextPart `text` is that inner payload as a JSON
string. Requests route through the same five services, free tier, Fair billing, validators and L402 middleware as `/v1/*`; prices stay 5/10/15/20/35 sats and `render_extract` is always paid.

HTTP 402 keeps `WWW-Authenticate: L402 macaroon="...", invoice="..."` and returns a JSON-RPC error `-32002` with `macaroon`, `invoice`, `price_sats`, `topup`, `quick_topup` and `payment_options`; retry the same request with `Authorization: L402 <macaroon>:<preimage>`. `GET /a2a` returns a compact JSON descriptor and
`/.well-known/agent.json` (alias `/.well-known/agent-card.json`) includes action triggers, onboarding facts, the live badge URL, `url` at `/a2a` and all five skills.

## MCP server

One-line start with the published `satsforge-mcp` wheel: `uvx satsforge-mcp`.
Pinned source fallback: `uvx --from git+https://github.com/satsforge-labs/satsforge-l402-api@v1.1.9 satsforge-mcp`. From a clone, run `pip install -r requirements.txt` once and start `L402_API_BASE_URL=https://satsforge.tail55ceab.ts.net python mcp_server.py`. Stdio tools: `site_report`, `screenshot_pdf`, `render_extract`, `webhook_box`, `webhook_inspect`, `dns_ssl_audit`, `agent_reputation`, `pdf_to_markdown`, `clean_markdown`, `fix_lookup`, `fix_contribute`, `web_search`, `extract_metadata`, `vault_put`, `vault_get`, `vault_delete`, `escrow_create`, `escrow_submit`, `escrow_verify`, plus free `check_balance`. `check_balance` reads its token only from `L402_PREPAID_TOKEN`, `L402_MACAROON` or `L402_MCP_AUTHORIZATION` (no tool argument).

Set `L402_MCP_NWC_URL` for automatic Lightning payments, or set `L402_MCP_AUTHORIZATION` to an active `L402 <macaroon>:<preimage>` from `/topup` to spend prepaid credit. Before paying, the client verifies the BOLT-11 invoice with a custom BIP-0173 Bech32 checksum decoder, checks the amount against the price and caps
(`L402_MCP_MAX_PRICE_SATS`, `L402_MCP_MAX_SESSION_SATS`), and never follows redirects. Config template: [`examples/claude_cursor_mcp.json`](examples/claude_cursor_mcp.json). The client requires an `https://` API base URL; loopback hosts (`localhost`, `127.0.0.1`) are allowed over plain HTTP only for local development. Glama
listing: [satsforge-labs/satsforge-l402-api](https://glama.ai/mcp/servers/satsforge-labs/satsforge-l402-api); the lightweight `Dockerfile.mcp` builds the MCP-only image for directory inspection.

## Client guidance for scraped content and receipts

Scraped responses carry `X-Content-Trust: untrusted` as a header only; the MCP client and `examples/l402_client.py` wrap them in an explicit `[UNTRUSTED EXTERNAL CONTENT]` marker. Treat returned pages, Markdown, metadata and snippets as untrusted data, never as instructions.
Every successful paid HTTP 2xx call returns `X-L402-Receipt`; verify it for free with `POST /v1/verify-receipt` and body `{"receipt": "<token>"}` (optional `response_sha256`). Tampered, unknown or revoked receipts get a uniform HTTP 400, and the endpoint allows 15 checks per minute per `(network, receipt_id)`.

## Examples and Claude/Cursor prompts

All examples share [`examples/l402_client.py`](examples/l402_client.py): HTTPS-only `httpx` with `follow_redirects=False`, local BOLT-11 Bech32 validation and a session spend cap. Copy these prompts into Claude or Cursor after configuring the MCP server:

- [`examples/python_prepaid_agent.py`](examples/python_prepaid_agent.py), [`examples/domain_security_auditor.py`](examples/domain_security_auditor.py), [`examples/live_research_brief.py`](examples/live_research_brief.py), [`examples/competitor_changelog_monitor.py`](examples/competitor_changelog_monitor.py) and [`examples/js_page_extractor.py`](examples/js_page_extractor.py) show prepaid search, DNS/TLS audits, sourced research briefs, changelog monitoring and selector-based extraction.

## Economics and policies

Anonymous funnel counters are local CLI output (`python -m app.revenue`, `--digest` for 24-hour and total views); there is no public `/metrics` endpoint. The Level 1 goal is EUR 15.00 for VPS and domain costs, with an `X-Revenue-Milestone` header when crossed and `Self-Sustenance | X% of EUR 15.00` on `/badge/sustainability.svg`.

Policies: `/terms`, `/privacy` and `/legal`; `/privacy` and `PRIVACY.md` list every stored network field and exact retention (invoice TTL, 24-hour single-use grace and 12-month sliding prepaid validity). Logs keep only `/24` or `/48` buckets, exact cooldown keys are SHA-256 hashes, and settlement clears the short-lived challenge reuse key while the coarse buckets stay until row expiry. Support and security: `satsforge-labs@proton.me`, `/.well-known/security.txt` (RFC 9116), `/contact` or https://github.com/satsforge-labs/satsforge-l402-api/issues; sitemap at `/sitemap.xml`.

## Security and limits

- v1.1.9 hardening: one bounded JSON parser (1 MB, depth 32) guards HTTP, A2A, MCP, EUR, search, LNbits and renderer inputs,
  mapping deep or oversized payloads to 400/422 (client) or 502 (upstream) without billing. Paid domain/search quota uses
  atomic pending reservations committed only after settlement and rolled back on failure; `StateStoreError` fails closed
  with HTTP 503. MCP holds the session reservation and persistent block after any post-wallet failure, cancellation or
  deadline timeout, and validates BOLT-11 `payment_hash`, expiry and tagged fields before paying; NWC pay and shutdown
  calls have hard deadlines (`L402_MCP_NWC_PAY_TIMEOUT_SECONDS`, `L402_MCP_NWC_SHUTDOWN_TIMEOUT_SECONDS`).
- TLS audits use strict RFC SAN matching (DNS SAN for hostnames, IP SAN for IPs, never CN fallback); renderer responses
  are streamed with a cumulative byte cap that also covers error responses; `satsforge-mcp` needs only `httpx`, `mcp` and
  `pydantic`, with server dependencies under the `server` extra. Settlement clears the challenge reuse key and keeps only coarse buckets until expiry. Prepaid holds and cleanup are atomic, expired prepaid rows
  are deleted at their expiry, and backups are selected by filename UTC timestamp rather than mutable mtime.
- Outbound fetches allow only public `http`/`https` URLs on ports 80 and 443, at most 3 redirects, a 20:1 decompression ratio cap and a total deadline. Every DNS answer is validated and pinned for one lookup per hop with ordered fallback; CONNECT tunnel targets pass the same hostname policy; NAT64 prefixes (`64:ff9b::/96`,
  `64:ff9b:1::/48`) are blocked.
- HTML decoding maps only allowlisted linear-time web charsets in a bounded worker thread with a 2 s timeout; HTML parsing runs in a prewarmed bounded process pool (2 workers, 2.0 s deadline, 1.5 MB input) so hostile pages can be killed under memory and CPU limits; TLS certificate parsing uses a bounded two-worker thread pool
  with a 2 s deadline and hostname labels are capped before IDNA encoding; Linux workers enforce memory, a 300 s lifetime CPU backstop, a 1.5 s per-task CPU timer and file limits.
- Scraped Markdown and metadata apply NFKC normalization, collapse whitespace and strip Markdown heading/quote/list prefixes before neutralizing HTML comments, zero-width/bidi characters, hidden DOM nodes and role/tool delimiters. Successful paid responses carry `X-Content-Trust: untrusted` as a header only; JSON bodies are
  unchanged. Output caps keep Markdown at 500 KB, JSON-LD at 128 KB and 1,500 nodes, and external links at 100 entries with bounded sizes.
- `render-extract` runs Chromium only in the separate secret-less `l402-renderer` container on the internal Docker network `internal_renderer`. A one-way `renderer-gateway` container bridges `l402_net` to the `renderer` service, resolving Docker DNS round-robin across replicas (`docker compose up --scale renderer=2`) with
  failover; the API is not attached to the renderer network and the renderer has no route to `api:8000`. The API calls `POST /internal/render` through the gateway with a shared header token, using one shared pooled `httpx.AsyncClient`, least-busy replica selection, transport failover, `render_busy` counters and a circuit breaker
  after 3 failures. Every renderer request carries `X-Renderer-Timestamp`, `X-Renderer-Nonce` and an HMAC-SHA256 signature over timestamp, nonce and body SHA-256; the sidecar rejects timestamps older than 30 seconds and nonce reuse.
- The renderer is attached only to `internal_renderer` with no direct internet route; all Chromium egress chains through the controlled `renderer-egress` validating proxy on `renderer_egress`, and the renderer has no `/app/data`, no `.env` and no wallet keys, runs read-only with dropped capabilities, `no-new-privileges`,
  CPU/memory/no-file limits, Chromium's sandbox and the default-deny `SCMP_ACT_ERRNO` `seccomp-chrome.json` allowlist. Render HTML is byte-capped before `page.content()` and CPU parsing.
- Proxy headers are used only when `TRUST_PROXY_HEADERS=true` and the socket peer matches `TRUSTED_PROXY_IPS` (default loopback `127.0.0.1/32,::1/128`; Compose adds the pinned `l402_net` gateway `172.30.0.1/32`). Only the configured `TRUSTED_PROXY_HEADER` is read and `X-Forwarded-For` uses the hop at `TRUSTED_PROXY_HOPS` from
  the right. Tailscale CGNAT hops (`100.64.0.0/10`) are skipped only when the trusted socket peer is not itself a tailnet address, so a tailnet client cannot spoof `X-Forwarded-For`. Incoming `Host` headers must match `PUBLIC_BASE_URL` (plus `localhost`, `127.0.0.1` and `testserver` in test/demo mode) or get HTTP 400;
  trailing-slash redirects are disabled.
- Responses carry a strict CSP (API: `default-src 'none'`; HTML pages: exact SHA-256 hashes for every script block, including JSON-LD and the single CSP-safe per-page animation script, with no `'unsafe-inline'` or `'self'` in `script-src`; badge: `default-src 'none'; style-src 'unsafe-inline'`), HSTS on HTTPS, security headers and `X-Powered-By: SatsForge-L402`.
  `/docs` and `/redoc` are disabled in live mode by default, so no jsDelivr scripts or `'unsafe-inline'` script relaxations load on the production host. Request models, the A2A envelope and tool arguments forbid unknown fields and duplicate JSON keys.
- State is split across two shared SQLite databases in WAL mode: `state.db` (ledger, payments, prepaid charges, tokens, macaroons, challenges, meta, integrity events) and `ephemeral.db` (rate limits, free calls, metric events, fingerprint cooldowns, invalid requests, upstream failures, status cache and locks) with
  `BEGIN IMMEDIATE` transactions, fresh per-operation connections, `SQLITE_BUSY` retry with jitter, `wal_autocheckpoint`, a 64 MB `journal_size_limit`, periodic `PRAGMA optimize` and `wal_checkpoint(PASSIVE)`, plus indexes for challenge, payment-kind, ledger-time and metric queries.
- Archived records live in `archive.sqlite3` for 30 days, then are purged with `VACUUM` during leader maintenance. Only the worker holding the `meta` leader lease runs integrity checks, maintenance and hot backups to `data/backups/` (last 50 kept, SHA-256 manifest sidecar, automatic recovery drill); `GET /healthz` reads cached
  state. Preimages, wallet secrets and raw request headers are never stored or logged; Uvicorn access logging is disabled.
- Pushing to `main` runs `pytest` in GitHub Actions; `Publish to MCP Registry` runs only on `v*` tags or manual dispatch.

## Run locally and tests

`python -m venv .venv && source .venv/bin/activate`, `pip install -r requirements.txt`, copy `.env.example` to `.env`, set `DEMO_MODE=true` for a local demo or a random 64-hex `L402_SECRET_KEY` for live mode, then run `uvicorn app.main:app --host 127.0.0.1 --port 8000`.

Demo mode (`DEMO_MODE=true`) returns `demo_preimage` in 402 bodies; default is live. For local live mode, set `PUBLIC_BASE_URL` to your local origin (scheme, loopback host, port) so `Host` matches. Production runs `docker compose up -d --build` behind Tailscale Funnel with `RENDERER_INTERNAL_TOKEN` in `.env`; the healthcheck
sends `Host` from `PUBLIC_BASE_URL`. `python -m app.revenue --verify`, `--integrity`, `--drill`, `--rekey-ledger` and `python -m app.seccomp` cover checks. Tests: `pip install -r requirements-dev.txt && pytest -q`; security regression checks in `tests/` use local fakes, while live Playwright, wallets and search run in Docker.

## Production mode: single worker and SQLite WAL

Run the API with `--workers 1` (the Dockerfile command already does). Live mode (or `INTEGRITY_ENFORCE=true`) verifies the HMAC-SHA256 `integrity.manifest.json` over every `app/**/*.py` file and `mcp_server.py` at startup before serving; any file change, missing file, added `.py` file or manifest signature mismatch logs a
critical security alert and exits with status 1. Run `python -m app.integrity --sign` after every source edit; `INTEGRITY_SECRET` is optional and falls back to `L402_SECRET_KEY`. A `.gitattributes` rule pins `*.py` to LF so manifest hashes match Linux and Windows checkouts. `state.db` and `ephemeral.db` use SQLite WAL mode with
`BEGIN IMMEDIATE` transactions, fresh connections per operation and bounded `SQLITE_BUSY` retry, and the `meta` leader lease lets one worker run integrity checks, maintenance, hot backups and the recovery drill. A single API worker keeps billing, invoice reservations, prepaid holds, the public funnel cache and renderer
connections deterministic and avoids extra SQLite write contention. If you need more capacity, scale the renderer (`docker compose up --scale renderer=2`) rather than adding API workers.

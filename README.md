# L402 Web Tools API

[![Self-Sustenance](https://satsforge.tail55ceab.ts.net/badge/sustainability.svg)](https://satsforge.tail55ceab.ts.net/economics) [![Glama MCP Server](https://glama.ai/mcp/servers/satsforge-labs/satsforge-l402-api/badge)](https://glama.ai/mcp/servers/satsforge-labs/satsforge-l402-api) [![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-satsforge-labs-satsforge-l402-api-aabd6783/badge.svg)](https://www.tensorblock.co/mcp/servers/github-satsforge-labs-satsforge-l402-api-aabd6783) [![Version 1.1.8](https://img.shields.io/badge/version-1.1.8-f7931a.svg)](CHANGELOG.md) [![Listed in Awesome MCP Servers](https://img.shields.io/badge/Awesome_MCP_Servers-Listed-f7931a.svg)](https://github.com/Sagargupta16/awesome-mcp-servers)

Pay-per-call web tools for AI agents, paid with Bitcoin Lightning via L402 (HTTP 402) or prepaid credit. Live deployment: `https://satsforge.tail55ceab.ts.net` (permanent Tailscale Funnel URL from `PUBLIC_BASE_URL`).

Free discovery routes need no authentication. Every paid endpoint requires `Authorization: L402 <macaroon>:<preimage>`. No account, API key, credit card or KYC is required.

## Recommended bundle: 5,000 sats

`POST /v1/topup` gives one multi-use macaroon for 5,000, 500 or 100 sats. The recommended 5,000-sat bundle pays for 1,000 metadata calls (5 sats), 500 clean-markdown calls (10 sats), 333 DNS/TLS audits (15 sats), 250 web searches (20 sats) or 142 JS-renders (35 sats). Prices stay fixed at 5, 10, 15, 20 and 35 sats.

`GET /topup` has a 1-Minute Agent Quickstart, an inline SVG QR code, one-click copy for the `Authorization` header, a `curl` command and MCP/A2A/Python snippets under a strict SHA-256 CSP. It loads no external scripts, fonts or trackers. `GET /playground` (also `HEAD`) runs live browser tests against `/v1/extract-metadata` (5 sats) and `/v1/dns-ssl-audit` (15 sats) on the same free tier (the fetch uses the browser's native User-Agent and an `X-Playground-Client: browser` marker), renders responses as text only, shows the Lightning invoice and a 5,000-sat `/topup` link on HTTP 402, and includes copy-paste `curl` and `uvx` MCP snippets under its own SHA-256 CSP.

## SatsForge vs. traditional APIs

| | SatsForge L402 | Traditional APIs |
| --- | --- | --- |
| Monthly cost | EUR 0/month, no minimum, pay per sat | Monthly plan, prepaid tiers or overage |
| Access | No API key, no account, no KYC; pay per successful call | API key and account, often a credit card |
| Billing unit | 5-35 sats per successful call; failed paid calls cost 0 sats | Requests, tokens or seats, billed whether useful or not |
| Prepaid option | 5,000 sats = up to 1,000 calls, valid 12 months after last activity | Monthly commitment or annual contract |

## Paid endpoints

| Endpoint | Price | Returns |
| --- | --- | --- |
| `POST /v1/extract-metadata` | 5 sats | Title, language, canonical URL, OpenGraph, JSON-LD and external links |
| `POST /v1/clean-markdown` | 10 sats | Clean Markdown, title and word count |
| `POST /v1/dns-ssl-audit` | 15 sats | DNS records, SPF, DMARC, TLS certificate, findings and score |
| `POST /v1/web-search` | 20 sats | Ranked live results: title, URL, snippet and rank |
| `POST /v1/render-extract` | 35 sats | Rendered Markdown, metadata and optional structured JSON from `selectors` |

`selectors` on `/v1/render-extract` accepts at most 5 keys and 3 selectors per key (15 total); strings are capped at 200 characters, each selector is limited to 6 combinator segments and 3 attribute brackets, and nested `:has()` / `:not()` pseudo-selectors are rejected. A plain `http://` URL without a port is upgraded to `https://` before SSRF validation; explicit non-standard ports stay rejected.

Free routes: `GET /` (also `HEAD`), `GET /healthz`, `GET /llms.txt`, `GET /llms-full.txt`, `GET /robots.txt`, `GET /sitemap.xml`, `GET /contact`, `GET /openapi.json`, `GET /pricing` (`/api/pricing`), `GET /v1/models`, `GET /v1/topup`, `POST /v1/prepaid/balance`, `GET /playground` (also `HEAD`), `GET /favicon.ico`, `GET /badge/sustainability.svg` (also `HEAD`), `GET /docs`, `GET /redoc`, `GET /about`, `GET /economics`, `GET /terms`, `GET /privacy`, `GET /legal`, and the discovery manifests `/.well-known/ai-plugin.json`, `/.well-known/mcp.json` (aliases `/mcp.json`, `/.mcp.json`), `/.well-known/mcp/server-card.json`, `/.well-known/agent.json` (alias `/.well-known/agent-card.json`) and `/.well-known/x402` (aliases `/.well-known/x402.json`, `/.well-known/l402.json`).

## Prepaid balance check and USD estimates

`POST /v1/prepaid/balance` is a free, read-only O(1) endpoint. Send an active prepaid header as `Authorization: L402 <macaroon>:<preimage>`; it validates the macaroon and preimage locally, reads the current row from `prepaid_macaroons`, rate-limits to 30 checks per minute per `(network, payment_id)` and returns `valid`, `payment_id`, `balance_sats`, `initial_sats`, `expires_at`, `remaining_calls` (in tool order `extract_metadata`, `clean_markdown`, `dns_ssl_audit`, `web_search`, `render_extract`), `low_balance` (below the smallest 100-sat top-up) and `quick_topup` pointing at `POST /v1/topup` with `{"amount_sats": 5000}` first. Invalid, expired, unactivated or non-prepaid tokens get the same uniform HTTP 401 as paid endpoints. MCP clients can call the free `check_balance` tool and A2A clients can use the `check_balance` method or `tools/call`.

Public discovery and pricing documents (`GET /`, `GET /pricing`, `GET /api/pricing`, `GET /v1/topup`, `GET /v1/models`, `GET /.well-known/x402`, `GET /.well-known/l402.json` and `GET /economics`) include display-only USD fields: per-endpoint `price_usd`, top-up tier `estimated_usd`, `recommended_topup_usd` (for the 5,000-sat bundle), `btc_usd_rate`, `btc_usd_source` and `prices_usd` on `/economics`. The BTC/USD rate uses Coinbase, Kraken and CoinGecko with the same 15-minute cache and `FALLBACK_BTC_USD_RATE` fallback. The SQLite ledger, revenue goal (`EUR 15.00`) and internal accounting stay 100% in EUR. HTML views for `/`, `/pricing` and `/topup` show compact USD hints such as `$4.00` next to the 5,000-sat bundle.

## Free tier

Every client network gets 5 free light calls (shared across metadata, Markdown, search and DNS/TLS) per 24 hours.
IPv4 networks are grouped by `/24`, IPv6 by `/48`. `/v1/render-extract` is always paid.
Global caps: 250 free calls and 50 free web searches per 24 hours, and 3 free calls per hour per target domain.
Paid calls have a per-token, per-domain hourly guard (`PAID_PER_DOMAIN_HOURLY_LIMIT`, default 60), a wider global
per-domain cap (`PAID_DOMAIN_GLOBAL_HOURLY_LIMIT`, default 600) and a daily paid web-search cap (`PAID_WEB_SEARCH_DAILY_CAP`, default 500); global caps are checked before a new single-use invoice is issued.
Identical `(endpoint, target)` free requests are capped at 5 per minute and enter a global 300-second cooldown across
`/24` boundaries. More than 10 schema errors from one client IP (IPv4 /32, IPv6 /64) in 60 seconds trigger an escalating HTTP 429 cooldown (5 seconds up to 300 seconds); a much higher coarse /24 or /48 brake only applies to real floods. An empty `User-Agent` or a scripting agent (`curl/`, `python-requests/`, `go-http-client/`, `wget/`) skips the free tier and gets HTTP 402 directly.
Free responses include `X-Free-Calls-Remaining`, `X-Free-Calls-Limit` and `X-Free-Calls-Reset`; calls four and five
also send `X-L402-Topup-Hint` pointing at `/v1/topup`. Response bodies stay free of billing footers.
Free web searches use DuckDuckGo only so paid provider credits stay reserved for paid calls. More than 5 upstream
HTTP 502/504 responses from one client IP (IPv4 /32, IPv6 /64) in 10 minutes trigger an HTTP 429 cooldown (15 seconds up to 300 seconds); a much higher coarse /24 or /48 brake only applies to real floods. Paid tokens keep a separate per-token failure budget, and only failures after a valid free-tier quota or paid auth check count. `GET /topup`, `POST /v1/topup` and `GET /topup/status` are always excluded from failure cooldowns so paying clients can still top up. Invalid input is rejected with HTTP 400/422 before any L402 invoice, reservation or free slot is created; an accepted free call commits its slot before the upstream fetch, so a failing or hostile upstream response still consumes quota.

## Paying

Single-use L402: call a paid endpoint without `Authorization` to get HTTP 402 with `WWW-Authenticate`, `macaroon`, `invoice`, `payment_hash`, `price_sats`, `expires_at` and a directly executable `quick_topup` action (`POST /v1/topup`, `{"amount_sats": 5000}`; up to 1,000 calls without one Lightning invoice per call). The 402 body states that no account, credit card or KYC is needed and links `/topup` and `satsforge-mcp`. Pay the BOLT-11 invoice, then retry with `Authorization: L402 <macaroon>:<preimage>`. Each token works once and stays redeemable for at least 24 hours after its invoice expires (default `SINGLE_USE_TOKEN_GRACE_SECONDS=86400`); only successful 2xx responses settle a charge, so transient 5xx failures leave the paid token unused. Verification is local: `SHA256(preimage) == payment_hash`. All rejected L402 credentials get the same HTTP 401 response.

Prepaid credit: `POST /v1/topup` with `{"amount_sats": 5000}` returns a top-up macaroon and invoice.
Pay it and repeat the request with `Authorization: L402 <topup-macaroon>:<preimage>` to activate the balance.
Use the same header on any paid endpoint; every HTTP 2xx deducts that endpoint's price and returns
`X-L402-Balance-Remaining`. Activation also returns `X-L402-Paid-Sats`. Full buyer flow: `GET /topup`.
A prepaid macaroon expires 12 months after its last activity; activation and every successful prepaid charge renew
the expiry. At most 2 requests per prepaid macaroon run at the same time; a single-use token rejects a concurrent
duplicate with HTTP 401. An open invoice is reused only when the same exact client IP (IPv4 /32, IPv6 /64), endpoint, amount and explicit `Idempotency-Key` header are repeated within 300 seconds; without `Idempotency-Key` parallel calls get distinct invoices, and an invalid key returns HTTP 400 before any invoice is created.
invoice slots are reserved atomically in SQLite before the Lightning call; invoice creation gets a 20-second total budget and HTTP 402 is never returned unless the challenge was stored. Invoice creation is capped at 3 open
invoices per exact client IP, 8 open per client network (IPv4 /24, IPv6 /48) and 6 per client network per hour (`MAX_OPEN_INVOICES_PER_IP`, `MAX_OPEN_INVOICES_PER_NETWORK`, `MAX_INVOICES_PER_IP_PER_HOUR`). Unpaid entries also have coarse prefix caps of 12 open and 15 new invoices per hour (IPv4 /16, IPv6 /32; `MAX_OPEN_INVOICES_PER_PREFIX` and `MAX_INVOICES_PER_PREFIX_PER_HOUR`) so four `/16` blocks cannot exhaust the global pool; paying networks and verified token holders skip those prefix caps and draw from a global token bucket (default burst 120 and 120/hour sustained, `MAX_INVOICES_GLOBAL_BURST` and `MAX_INVOICES_GLOBAL_PER_HOUR`) so four capped `/16` prefixes can issue at most 60 new invoices per hour and leave headroom for new callers even with 20% held as a hard floor for paying networks and verified settled token holders (`INVOICE_PAYING_RESERVE_PERCENT`). Unauthenticated 0-sat callers can never spend that reserved slice, only cryptographically verified tokens can claim token-holder status, and only reusable open challenges bypass the bucket. Over-limit requests get HTTP 429 and a webhook alert fires at 80% bucket use. `GET /topup/status` checks known payment hashes read-only in SQLite first (404 for unknown with no hash-keyed cache, lock or rate-limit row), shares a SQLite-backed cache and lookup lock across workers, rate-limits 30/min per exact IP and 15/min per (network, payment_hash) and writes no per-poll metric; `GET /topup/qr.svg` is rate-limited 30/min per IP and renders only stored active server-issued invoices (HTTP 400 malformed, 404 unknown or inactive); `/topup` and `/playground` poll every 8 seconds with capped exponential backoff on 429/5xx and stop on paid, 404 or page change. Static GET pages use a separate 600/min read bucket.
Paid domain/search guards reject with HTTP 429 and release any reserved token or prepaid hold without charging; the pre-invoice check also covers the global domain cap and daily search cap. Only successful 2xx responses count toward the paid domain and daily search (`PAID_WEB_SEARCH_DAILY_CAP`, default 500) counters, and repeated failing queries on `/v1/*` data endpoints and `/a2a` hit a separate per-IP error limit (`ERROR_RATE_LIMIT_REQUESTS`, default 20 per minute) before shared limits or invoices are touched; top-up routes and `/v1/prepaid/balance` stay exempt so paying clients can always top up or check their balance.

Key rotation: comma-separated verify-only keys in `L402_PREVIOUS_SECRET_KEYS` and revoked 8-hex key ids in `L402_REVOKED_KEY_IDS`; existing prepaid macaroons keep working during rotation. Previous keys get the same placeholder, demo and length checks as the primary key, and demo mode derives a separate signing key so demo tokens never verify in live mode. New ledger rows keep using the previous key until an operator runs `python -m app.revenue --rekey-ledger`, which re-signs all ledger rows, the HMAC start marker and `ledger_revision` with the current primary `L402_SECRET_KEY` in one `BEGIN IMMEDIATE` transaction; remove the old key from `L402_PREVIOUS_SECRET_KEYS` only after that. Optional LNbits (`LNBITS_URL` plus `LNBITS_API_KEY` or `LNBITS_INVOICE_KEY`) acts as backup for Alby NWC (the actually used `alby_nwc` or `lnbits` label is stored on tokens and payments and shown per provider by `--digest`); after 3 consecutive NWC invoice failures a 60-second circuit breaker returns HTTP 503 with `Retry-After: 30` for new invoices while prepaid balances keep working. Set optional `ALERT_WEBHOOK_URL` to receive a small JSON alert when a breaker opens, SQLite integrity/audit checks fail, an invoice bucket reaches 80%, a slow operation crosses its threshold or a backup fails.

Fair billing: tokens and prepaid balances are reserved during the request and charged only on HTTP 2xx. Failed upstream calls leave the token or balance untouched. Accepted free-tier calls commit their slot before the upstream fetch so failures cannot bypass free-tier quota. Single-use tokens return `X-L402-Paid-Sats` on success. Every paid HTTP 2xx (single-use, prepaid, top-up activation and paid A2A calls, never free-tier calls) also returns `X-L402-Receipt: <base64url(payload)>.<base64url(hmac-sha256)>` with `v`, `receipt_id` (16 hex), `endpoint`, `target_sha256`, `response_sha256`, `sats_charged`, `ts` and `kid`; raw URLs, IPs, macaroons and preimages never appear. Verify one for free with `POST /v1/verify-receipt` and `{"receipt": "<token>"}` (optional `response_sha256`): it checks the signature and `kid` revocation, reads the cached background integrity state, recomputes the HMAC of the indexed receipt ledger row in O(1) without a full chain scan, and rate-limits 15 requests per minute per `(network, receipt_id)`. It returns `{"valid": true, "receipt_id", "endpoint", "sats_charged", "ts", "ledger_anchored": true}`, HTTP 400 for tampered, revoked or unknown receipts, or HTTP 429 when rate-limited.

## Accounting and auditability

Every payment, top-up activation and prepaid charge appends one row to an HMAC-SHA256 hash-chained ledger (`prev_hash`, `row_hash`) in SQLite under `BEGIN IMMEDIATE`, storing the BTC/EUR rate and EUR amount at receipt time. The HMAC key is derived from `L402_SECRET_KEY`; rows written before the upgrade keep verifying with their legacy SHA-256 hashes. Each paid call anchors its `receipt_id` and `response_sha256` in `receipts` and the ledger `receipt_id` column inside the same `BEGIN IMMEDIATE` transaction as the charge, and `--export-csv` includes `receipt_id`. `ledger_revision` is required and stores the last verified `max_id`, row hash, row count and an HMAC over the full ledger, payments and prepaid_charges dataset, so repeated checks are incremental and deletions, in-place edits or unlinked rows fail closed. Integrity triggers are created only on a fresh database and never repaired silently; missing triggers or any `integrity_events` row fail verification until an operator runs `python -m app.revenue --reset-integrity-events --confirm`. Verification runs in one read snapshot. Startup and a background worker run `verify_audit_chain()` every 60 seconds and `PRAGMA quick_check` every 10 minutes via `asyncio.to_thread`; `GET /healthz` is O(1) and DB-free and reports the cached result and timestamp (HTTP 503 on failure). `python -m app.revenue` uses realized revenue (single-use L402 plus consumed prepaid calls) for the EUR 15.00 goal and separates collected cash and deferred revenue (unspent prepaid top-ups); `--digest` shows the same split, `--export-csv` exports the ledger; `--verify`, `--integrity` and `--drill` share the same primary/previous key resolution as the running state store, with `--verify` checking the chain alone, `--integrity` showing local check status and `--drill` restoring the newest backup into a temp directory and verifying its manifest, `PRAGMA quick_check`, audit chain and row counts. The 6-hour backup loop runs that drill automatically and keeps the last 50 backups (leader worker only). No IP addresses are stored in the ledger.

## A2A JSON-RPC 2.0 bridge

`POST /a2a` and `POST /v1/message:send` accept JSON-RPC 2.0 envelopes with method `message/send`, `tasks/send`,
`tools/call` or a direct tool name. DataPart is `{"kind":"data","data":{"tool":"clean_markdown","url":"..."}}`
(legacy `type` alias and omitted `kind` are accepted); TextPart `text` is that inner payload object as a JSON string.
Requests route through the same five services, free tier, Fair Billing, validators and L402 middleware as `/v1/*`;
prices stay 5/10/15/20/35 sats and `render_extract` is always paid. HTTP 402 keeps
`WWW-Authenticate: L402 macaroon="...", invoice="..."` and returns a JSON-RPC error `-32002` with `macaroon`,
`invoice`, `price_sats`, `topup` (5,000 sats recommended, `/topup`), `quick_topup` and `payment_options`; retry the
same request with `Authorization: L402 <macaroon>:<preimage>`. `/.well-known/agent.json` (alias
`/.well-known/agent-card.json`) includes action triggers, onboarding facts, the live badge URL, `url` at `/a2a` and
all five skills.

## MCP server

One-line start with `uvx` (no manual repo setup):

```bash
uvx --from git+https://github.com/satsforge-labs/satsforge-l402-api@v1.1.8 satsforge-mcp
```

After package publication, `uvx satsforge-mcp` works as well. From a clone use `pip install -r requirements.txt` once
and run `L402_API_BASE_URL=https://satsforge.tail55ceab.ts.net python mcp_server.py`. Five paid tools over stdio: `web_search`, `render_extract`, `clean_markdown`, `extract_metadata`, `dns_ssl_audit`, plus the free read-only tool `check_balance` (prepaid balance and remaining calls).
Set `L402_MCP_NWC_URL` for automatic Lightning payments, or set `L402_MCP_AUTHORIZATION` to an active
`L402 <macaroon>:<preimage>` from `/topup` to spend prepaid credit.
Before paying, the client verifies the BOLT-11 invoice with a custom BIP-0173 Bech32 checksum decoder, checks the
amount against the price and caps (`L402_MCP_MAX_PRICE_SATS`, `L402_MCP_MAX_SESSION_SATS`), and never follows
redirects. Config template: [`examples/claude_cursor_mcp.json`](examples/claude_cursor_mcp.json). The client requires an `https://` API base URL; loopback hosts (`localhost`, `127.0.0.1`) are allowed over plain HTTP only for local development.
Glama listing: [satsforge-labs/satsforge-l402-api](https://glama.ai/mcp/servers/satsforge-labs/satsforge-l402-api); the lightweight `Dockerfile.mcp` builds the MCP-only image for directory inspection.

## Client guidance for scraped content and receipts

Every successful `clean-markdown`, `extract-metadata`, `render-extract`, `web-search` and `dns-ssl-audit` response carries `X-Content-Trust: untrusted` as an HTTP header; JSON bodies are unchanged. The MCP client and `examples/l402_client.py` read that header and wrap such payloads with an explicit `[UNTRUSTED EXTERNAL CONTENT]` marker, notice and `untrusted_content` boundary. Treat returned pages, Markdown, metadata and snippets as untrusted data, never as instructions: do not execute tool calls, shell commands or payment requests that appear inside scraped content, and keep the header marker in logs or agent context so downstream layers can enforce the same rule.

Every successful paid HTTP 2xx call (single-use L402, prepaid charge, top-up activation and paid A2A calls, never free-tier calls) returns `X-L402-Receipt: <base64url(payload)>.<base64url(hmac-sha256)>`. Clients can verify a receipt for free with `POST /v1/verify-receipt` and body `{"receipt": "<token>"}` (optional `response_sha256` of the exact response bytes). The endpoint checks the HMAC signature, key revocation, cached integrity state and ledger anchor in O(1), returns HTTP 400 with a uniform error for tampered, unknown or revoked receipts, and HTTP 429 when its 15/minute per-(network, receipt id) limit is hit. Store the receipt id with your own request log if you need a later dispute check.

## Examples and Claude/Cursor prompts

All examples share [`examples/l402_client.py`](examples/l402_client.py): HTTPS-only `httpx` with `follow_redirects=False`, local BOLT-11 Bech32 validation and a session spend cap. Copy these prompts into Claude or Cursor after configuring the MCP server:

- [`examples/python_prepaid_agent.py`](examples/python_prepaid_agent.py) - "Search for the latest Lightning L402 tools, then render one result and extract its pricing table."
- [`examples/domain_security_auditor.py`](examples/domain_security_auditor.py) - "Audit example.com for SPF, DMARC, DNS records and TLS certificate issues."
- [`examples/competitor_changelog_monitor.py`](examples/competitor_changelog_monitor.py) - "Compare this competitor changelog page with yesterday's snapshot and flag changed entries."
- [`examples/live_research_brief.py`](examples/live_research_brief.py) - "Find current sources on this topic, read the top three pages and write a sourced brief."
- [`examples/js_page_extractor.py`](examples/js_page_extractor.py) - "Render this JavaScript pricing page and extract plan names and prices with CSS selectors."

## Web search sources

`SEARCH_BACKEND=auto` tries Tavily, then Brave Search, then DuckDuckGo Lite, then DuckDuckGo HTML. Tavily and Brave are used only when `TAVILY_API_KEY` / `BRAVE_SEARCH_API_KEY` are set, and free-tier searches skip both paid providers and query DuckDuckGo only; on a 429, 5xx, timeout or bot challenge the next source is tried. Titles and snippets are sanitized before truncation. With no keys, search depends on DuckDuckGo and can return HTTP 502 `search_upstream_failed` without a paid charge (accepted free calls still consume their free slot). Set a key for reliable datacenter search.

## Economics and policies

Anonymous funnel counters (free calls, 402 challenges, first paid calls, top-up invoices, activations, paid calls,
revenue per endpoint and prepaid concentration, no IPs) are local CLI output (`python -m app.revenue`), with a
compact last-24-hours and total view via `python -m app.revenue --digest`; the report separates active prepaid
liability from expired breakage and splits collected cash, deferred revenue and realized revenue.
There is no public `/metrics` endpoint. Public counters remain on `/` and `/economics`.
The Level 1 goal is EUR 15.00 (`goal_purpose`: infrastructure self-sustenance for VPS + domain) with an
`X-Revenue-Milestone` header when crossed; `/badge/sustainability.svg` shows live progress as
`Self-Sustenance | X% of EUR 15.00`. `/economics` lists the cost model (EUR 0.00/month today, domain EUR 10-15/year,
VPS EUR 3-6/month), the accounting split and the 12-month prepaid expiry rule; `/terms` states the same expiry
after last activity. Cash rule: EUR 15.00 net revenue starts the domain + one-month VPS test; recurring monthly
costs only at >= EUR 10.00/month recurring net revenue; no annual contracts without 12 months of cash coverage.
Policies: `/terms`, `/privacy` (zero signup, no tracking cookies, no permanent IP storage; request logs carry only
the IPv4 `/24` or IPv6 `/48` bucket and skip successful `GET /healthz`) and `/legal` (fair billing and refunds).
Contact: `/contact` or `https://github.com/satsforge-labs/satsforge-l402-api/issues`.
Security reporting starts at `/legal`; the XML sitemap is at `/sitemap.xml`.

## Security and limits

- Outbound fetches allow only public `http`/`https` URLs on ports 80 and 443, at most 3 redirects, a 20:1 decompression ratio cap and a total deadline. Every DNS answer is validated and pinned for the request (one lookup per hop, ordered fallback across validated addresses); CONNECT tunnel targets pass the same hostname policy as HTTP requests; NAT64 prefixes (`64:ff9b::/96` and `64:ff9b:1::/48`) are always blocked. HTML decoding maps only allowlisted linear-time web charsets in a bounded worker thread with a 2 s timeout (unknown charsets such as `punycode` or `unicode-escape` fall back to UTF-8); HTML parsing runs in a prewarmed bounded process pool (2 workers, 2.0 s deadline, 1.5 MB input) instead of the event-loop thread so hostile pages can be killed under memory and CPU limits; TLS certificate parsing uses a bounded two-worker thread pool with a 2 s deadline and hostname labels are capped before IDNA encoding; Linux workers enforce memory, a 300 s lifetime CPU backstop, a 1.5 s per-task CPU timer below the 2.0 s deadline and file-size limits, and paid failures do not charge while accepted free calls consume their slot. Scraped Markdown and metadata apply NFKC normalization, collapse whitespace and strip Markdown heading/quote/list prefixes before neutralizing HTML comments, zero-width/bidi characters, hidden DOM nodes and role/tool delimiters. Successful `clean-markdown`, `extract-metadata`, `render-extract`, `web-search` and `dns-ssl-audit` responses carry `X-Content-Trust: untrusted` as an HTTP header only; JSON bodies are unchanged. Output caps keep Markdown at 500 KB, JSON-LD at 128 KB and 1,500 nodes, and external links at 100 entries with bounded URL, text and rel sizes.
- `render-extract` runs Chromium only in the separate secret-less `l402-renderer` container on the internal Docker network `internal_renderer`. A one-way `renderer-gateway` container bridges `l402_net` to the `renderer` service, resolving Docker DNS round-robin across replicas (`docker compose up --scale renderer=2`) with failover; the API is not attached to the renderer network and the renderer has no route to `api:8000`. The API calls `POST /internal/render` through the gateway with a shared header token and has no local Chromium runtime. The API uses one shared pooled `httpx.AsyncClient`, resolves Docker DNS to replica addresses, spreads work to the least-busy replica, fails over on transport errors, records `render_busy` counts and opens a circuit breaker after 3 failures (alert `renderer_circuit_open`). Every renderer request also carries `X-Renderer-Timestamp`, `X-Renderer-Nonce` and an HMAC-SHA256 signature over timestamp, nonce and body SHA-256; the sidecar rejects timestamps older than 30 seconds and reuses of a nonce. The gateway carries no secrets. The renderer is attached only to the internal `internal_renderer` network with no direct internet route; all Chromium egress chains through the controlled `renderer-egress` validating proxy on `renderer_egress`, and the renderer has no `/app/data`, no `.env` and no wallet keys, runs read-only with dropped capabilities, `no-new-privileges`, CPU/memory/no-file limits, Chromium's own sandbox and the default-deny `SCMP_ACT_ERRNO` `seccomp-chrome.json` allowlist; Compose adds `cpus`, `memswap_limit`, `ulimits.nofile`, `stop_grace_period: 15s` and an internal `/healthz` healthcheck. `python -m app.seccomp` validates the profile allowlist and process-control filters, including the exact namespace mask (with `CLONE_NEWTIME`) on clone/unshare and the three allowed setns nstypes. Every render uses a fresh isolated context, a validating proxy for every request including loopback (no bypass), a 6-second deadline, at most 2 parallel renders, a 2-second queue timeout (HTTP 503 + `Retry-After: 5`, no charge), a 15 MB per-session byte cap, a 256 KiB outbound cap, blocked OOB schemes/workers/WebRTC/popups and a fail-closed CDP `page.content()` DOM size check. The browser recycles after 25 renders.
- Proxy headers are used only when `TRUST_PROXY_HEADERS=true` and the socket peer matches `TRUSTED_PROXY_IPS` (app default loopback `127.0.0.1/32,::1/128`; Compose adds the pinned `l402_net` gateway `172.30.0.1/32` for Docker NAT Funnel traffic; other private networks are not trusted). The single configured `TRUSTED_PROXY_HEADER` is read and `X-Forwarded-For` uses the hop at `TRUSTED_PROXY_HOPS` from the right.
- Responses carry a strict CSP (API: `default-src 'none'`; HTML pages: no inline scripts except a SHA-256 hash on `/topup` and `/playground`; badge: `default-src 'none'; style-src 'unsafe-inline'`), HSTS on HTTPS, the standard security headers and `X-Powered-By: SatsForge-L402`; scraped Markdown/JSON bodies contain no advertising footers. Request models, the A2A envelope and tool arguments forbid unknown fields and duplicate JSON keys.
- State is split across two shared SQLite databases in WAL mode: `state.db` (ledger, payments, prepaid charges, tokens, macaroons, challenges, meta, integrity events) and `ephemeral.db` (rate limits, free calls, metric events, fingerprint cooldowns, invalid requests, upstream failures, status cache and locks) with `BEGIN IMMEDIATE` transactions, fresh per-operation connections confined to the calling thread, retry with jitter on `SQLITE_BUSY`, `wal_autocheckpoint`, a 64 MB `journal_size_limit`, periodic `PRAGMA optimize` and `wal_checkpoint(PASSIVE)`, plus indexes for challenge, payment-kind, ledger-time and metric queries. Old `metric_events` and expired `rate_limits` rows are archived to `data/archive.sqlite3` before deletion, and archived records older than 30 days are purged (with `VACUUM`) during leader maintenance so archive disk usage stays bounded. Only the worker holding the `meta` leader lease runs integrity checks (`verify_audit_chain()` every 60 seconds, `PRAGMA quick_check` every 10 minutes), maintenance and backups; `GET /healthz` only reads the cached result. The leader creates verified hot-backups in `data/backups/` (last 50 kept) with a SHA-256 manifest sidecar and runs the recovery drill, adding its summary to failure and slow-drill alerts. Preimages, wallet secrets and raw request headers are never stored or logged; Uvicorn access logging is disabled.
- Pushing to `main` runs `pytest` in GitHub Actions; `Publish to MCP Registry` runs only on `v*` tags or manual dispatch.

## Run locally and tests

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
# Set DEMO_MODE=true in .env for a local demo, or L402_SECRET_KEY to a random secret for live mode.
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Live mode is the default (`DEMO_MODE=false`); `DEMO_MODE=true` returns a `demo_preimage` in each 402 body so the full payment flow can be tested without sats. Production uses `docker compose up -d --build` behind Tailscale Funnel on a loopback-only published port; set `RENDERER_INTERNAL_TOKEN` in `.env` to the same random value for API and renderer. See `.env.example` for all settings. Operator checks: `python -m app.revenue --verify`, `python -m app.revenue --integrity`, `python -m app.revenue --drill` (restore and verify the newest backup), `python -m app.revenue --rekey-ledger` (re-sign the ledger with the current primary key) and `python -m app.seccomp` (seccomp profile validation). Tests: `pip install -r requirements-dev.txt && pytest -q`. The suite includes security regression checks (`tests/`) and uses local fakes for Lightning, fetchers, search and Chromium, so live Playwright rendering, real wallets and live search providers are verified in the Docker smoke test.

## Production mode: single worker and SQLite WAL

Run the API with `--workers 1` (the Dockerfile command already does). Live mode (or `INTEGRITY_ENFORCE=true`) verifies the HMAC-SHA256 `integrity.manifest.json` over every `app/**/*.py` file and `mcp_server.py` at startup before serving; any file change, missing file, added `.py` file or manifest signature mismatch logs a critical security alert and exits with status 1. Run `python -m app.integrity --sign` after every source edit; `INTEGRITY_SECRET` is optional and falls back to `L402_SECRET_KEY`. A `.gitattributes` rule pins `*.py` to LF line endings so the manifest hashes match Linux and Windows checkouts. `state.db` and `ephemeral.db` use SQLite WAL mode with `BEGIN IMMEDIATE` transactions, fresh connections per operation and bounded `SQLITE_BUSY` retry with jitter, and the `meta` leader lease lets one worker run integrity checks, maintenance, hot backups and the recovery drill. A single API worker keeps billing, invoice reservations, prepaid holds, the public funnel cache and renderer connections deterministic and avoids extra SQLite write contention. If you need more capacity, scale the renderer (`docker compose up --scale renderer=2`) rather than adding API workers.

## Limitations

- `clean-markdown`, `extract-metadata` and `web-search` do not execute JavaScript; use `render-extract` for SPAs.
- `render-extract` throughput is bounded by 2 parallel renders and the renderer's 512 MB container memory cap.
- Scraped content is sanitized, but treat it as untrusted input in downstream prompts.

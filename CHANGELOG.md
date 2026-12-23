# Changelog

All notable changes to the L402 Web Tools API are documented in this file.

## [1.1.5] - 2026-12-22

### Security and fairness
- Removed the Chromium `<-loopback>` proxy bypass from browser arguments and context proxy settings, so every browser connection including loopback goes through `SafeBrowserProxy` with SSRF checks and IP pinning.
- Browser popups (`window.open`) are blocked at context level and any popup page is closed as soon as it appears. HTML byte limits are aligned at 1,500,000 bytes for fetch, render and parsing (`FETCH_MAX_BYTES`, `RENDER_MAX_HTML_BYTES`, `MAX_PARSE_HTML_BYTES`), and timed-out extraction workers are killed immediately.
- NAT64 IPv6 prefixes (`64:ff9b::/96`, `64:ff9b:1::/48`) are rejected as SSRF targets. `BrowserRequestGuard` and `SafeBrowserProxy` share a per-session validated `(host, port)` IP cache, so the proxy connects to the pinned public IP without a second DNS lookup. Proxied responses strip `Alt-Svc`, and outbound request bytes are capped at 256 KiB per session (`RENDER_MAX_OUTBOUND_BYTES`) on plain HTTP and CONNECT tunnels.
- Scraped Markdown, metadata and search titles/snippets are sanitized. Hidden style detection adds `opacity:0` and transparent text, `_clean_document` uses `is_hidden_element`, and delimiter neutralization covers bracket role tags plus `<context>`, `<instruction>`, `<prompt>` and `<observation>` tags.
- Selector validation rejects more than 6 combinator segments or 3 attribute brackets. DNS/TLS audits drop A/AAAA records that resolve to private, loopback, link-local or CGNAT/Tailscale ranges, and the shared fetch resolver closes after fetcher and renderer shutdown.
- More than 5 upstream HTTP 502/504 responses from one client network in 10 minutes trigger an HTTP 429 cooldown (15 seconds up to 300 seconds, `Retry-After`). Free-tier web search uses DuckDuckGo only, and free-tier calls 4 and 5 carry the `X-L402-Topup-Hint` response header; response bodies stay free of billing footers.

### Billing and accounting
- Invoice slot reservation is atomic in SQLite (`reserve_invoice_slot`): pending rows older than 30 seconds are purged before quota checks, the slot is promoted to `open` in `save_challenge` and deleted when Lightning invoice creation fails. In-memory invoice counters are removed; the `challenges` table migrates to `status IN ('pending', 'open', 'consumed')`. Reusable challenges and invoice open/hour quotas are grouped by client network (IPv4 /24, IPv6 /48); legacy challenge rows are normalized on startup, and a late `save_challenge` whose pending slot expired is not inserted above the quota.
- Prepaid requests are gated to two concurrent handlers per macaroon in-process, and a single-use payment id rejects a concurrent duplicate with the uniform HTTP 401 before touching the SQLite write lock.
- `payments` migrates to add `btc_eur_rate` and `amount_eur`, recorded on single-use settlement and prepaid activation. Reports and `python -m app.revenue` separate `prepaid_active_liability_sats` from `prepaid_expired_breakage_sats`; `GET /topup/status` checks known payment hashes in SQLite first (404 for unknown), caches paid results, coalesces concurrent polls, rate-limits 10/min per network and has a lookup circuit breaker; it no longer writes a per-poll metric row. An expired top-up token whose invoice was settled is still activated once through the normal settlement check.

### Architecture, accounting and growth
- Chromium moved into the separate secret-less `l402-renderer` container on the internal Docker network `internal_renderer`. The API calls `POST /internal/render` with a shared header token, HMAC-SHA256 replay headers (timestamp, nonce, body hash) and one shared pooled `httpx.AsyncClient` with DNS-based least-busy replica selection, failover, a circuit breaker and `render_busy` counts; the sidecar rejects timestamps older than 30 seconds and replayed nonces and runs without a local Chromium runtime. The renderer has no `/app/data` or secrets and runs read-only with dropped capabilities, `no-new-privileges`, CPU/memory/no-file limits, an internal `/healthz` healthcheck and the seccomp allowlist; `python -m app.seccomp` validates the profile allowlist and process-control filters.
- Linux extraction workers enforce memory, CPU and file-size limits; `MemoryError` and worker crashes release the reservation without charging sats or free calls. Base images are pinned to the `python:3.14-slim@sha256:...` digest. The seccomp profile blocks terminal injection ioctls and unsafe process-control options.
- Render URLs using plain `http://` without a port are upgraded to `https://` before SSRF validation; explicit non-standard ports stay rejected.
- SQLite payments, top-ups and prepaid charges append to an HMAC-SHA256 hash-chained ledger (`prev_hash`, `row_hash`, key derived from `L402_SECRET_KEY`, legacy SHA-256 rows keep verifying) under `BEGIN IMMEDIATE`, with `btc_eur_rate` and EUR amount stored at receipt time. Verification reads one snapshot (`BEGIN DEFERRED`), `ledger_revision` is required and stores `max_id`, row hash, row count and an HMAC over the full ledger/payments/prepaid_charges dataset bound to the current key, so deletion, in-place edits and unlinked payment rows fail closed. Missing or changed integrity triggers fail closed without automatic repair on an existing database; any row in `integrity_events` fails verification until an operator runs `python -m app.revenue --reset-integrity-events --confirm`. Startup and a background worker run `verify_audit_chain()` every 60 seconds and `PRAGMA quick_check` every 10 minutes via `asyncio.to_thread`; `GET /healthz` is O(1) and DB-free and returns the cached integrity result and timestamp (HTTP 503 on failure). Local status is available through `python -m app.revenue --integrity` and in `--digest`. `--export-csv` exports timestamp, event type, endpoint, sats, rate, EUR amount and row hash. Reports, `--digest`, the badge, landing page and milestone use realized revenue (single-use plus consumed prepaid calls) as the EUR goal basis, while still separating collected cash and deferred revenue. Prepaid macaroons expire 12 months after the last activity, renewed on every successful charge; `/terms` and `/economics` state the rule.
- Paid calls enforce `PAID_PER_DOMAIN_HOURLY_LIMIT` (default 60; grouped by registrable domain so subdomains share a bucket) and `PAID_WEB_SEARCH_DAILY_CAP` (default 500); a denial releases any reserved token or hold without charging. Invoice creation uses a global token bucket for new pending invoices (burst 60, sustained 120/hour by default) while reusable open challenges pass; reaching 80% emits an alert. Optional `ALERT_WEBHOOK_URL` sends a small JSON alert when a breaker opens, SQLite integrity/audit checks fail, an invoice bucket reaches 80%, a slow operation crosses its threshold or a backup fails, with a 5-minute per-event cooldown so failing health checks cannot flood the webhook. SECURITY.md documents a 15-minute Coinos NWC to LNbits and Tailscale recovery runbook.
- SQLite uses fresh thread-confined connections per operation, retry with jitter on `SQLITE_BUSY`, `wal_autocheckpoint`, a 64 MB `journal_size_limit`, periodic `PRAGMA optimize` and `wal_checkpoint(PASSIVE)`, plus indexes for challenge, payment-kind, ledger-time and metric queries; old `metric_events` and expired `rate_limits` rows archive to `data/archive.sqlite3`. Hot backups have a SHA-256 manifest sidecar, and `python -m app.revenue --drill` restores the newest backup into a temp directory and verifies manifest, quick check, chain and row counts. `funnel_report()` and `compute_accounting()` use SQL aggregates, and the public funnel cache is a 20-second TTL cache invalidated by a write counter. Scraped responses carry `X-Content-Trust: untrusted` as an HTTP header only; Markdown is capped at 500 KB, JSON-LD at 128 KB and 1,500 nodes, external links at 100 entries, and repeated free fingerprints enter a global 300-second cooldown across `/24` boundaries. Example agents share a standalone `CLIENT_VERSION` in `examples/l402_client.py` that matches `app.__version__`.
- Added `pyproject.toml` with the `satsforge-mcp` console script for `uvx`. Added `GET`/`HEAD` `/badge/sustainability.svg` with live `Self-Sustenance | X% of EUR 15.00` progress and strict CSP. The 402 body states that no account, credit card or KYC is required and links `/topup` and `satsforge-mcp`.
- `llms.txt`, the A2A Agent Card and `server.json` carry factual action triggers per tool. README adds the live sustainability badge, Glama and TensorBlock badges, a four-line comparison table, the one-line `uvx` start and Claude/Cursor prompts for the examples.
- Proxy header trust is limited to `TRUSTED_PROXY_IPS` (default loopback `127.0.0.1/32,::1/128`) instead of all RFC1918 peers, so the renderer container cannot spoof `X-Forwarded-For`. A one-way `renderer-gateway` bridges `l402_net` to `renderer:8000`; the API is not attached to `internal_renderer`, so the renderer stays on the internal network without a route to `api:8000` or `l402_net`. The top-up status cache is bounded by 2,048 LRU entries with a 3,600-second paid TTL and 5-second negative TTL. Rate-limit middleware returns HTTP 503 with `Retry-After: 5` when SQLite is temporarily unavailable.

### Discovery and docs
- `GET /` preserves its JSON index and serves a self-contained HTML landing page when `Accept` prefers HTML: fixed prices with EUR equivalents, 5,000-sat bundle CTA to `/topup`, live playground link, Level 1 progress bar, SaaS comparison, and MCP + curl snippets. The page uses no scripts, external assets or trackers.
- Added `GET` and `HEAD` `/playground`: an interactive browser test page for `POST /v1/extract-metadata` (5 sats) and `POST /v1/dns-ssl-audit` (15 sats) with safe defaults `https://example.com` and `example.com`. One click sends the live request through the same atomic `BEGIN IMMEDIATE` free tier (5 light calls per 24 hours per network) with the browser User-Agent and an `X-Playground-Client: browser` header. On quota exhaustion or HTTP 402 the page shows the Lightning invoice, QR code, payment status and a clear 5,000-sat `/topup` link. Responses render through `textContent` only (no `innerHTML`), and matching `curl` and `uvx` MCP snippets are shown. The page uses one inline script covered by a SHA-256 CSP hash (`frame-ancestors 'none'; base-uri 'none'; form-action 'self'`), loads no external assets, and is listed in `/sitemap.xml`, the discovery links, `/`, `/topup`, `llms.txt` and README.
- Version 1.1.5 is synchronized across `server.json`, `glama.json`, `smithery.yaml`, README, SECURITY.md and llms.txt.
- The 5,000-sat prepaid bundle stays the recommended tier: 5,000 sats pays for 1,000 metadata calls (5 sats), 500 clean-markdown calls (10 sats), 333 DNS/TLS audits (15 sats), 250 web searches (20 sats) or 142 JS-renders (35 sats). Prices stay 5/10/15/20/35 sats and top-up tiers stay 5000/500/100 sats.
- Tests cover all items and the additional hardening: unit, concurrency, multiprocessing StateStore stress and schema/manifest parity checks in `tests/test_v115_features.py`, `tests/test_v115_hardening.py`, `tests/test_v115_expansion.py` and `tests/test_ledger_and_scale.py`, including the adversarial HTML corpus in `tests/fixtures/adversarial_html/`.

## [1.1.4] - 2026-12-22

### Crawlers, conversion and operator tooling
- Added `GET` and `HEAD` `/sitemap.xml` (`application/xml`, `Cache-Control: public, max-age=300`) with the public pages and discovery endpoints; `/robots.txt` now lists `Sitemap: <PUBLIC_BASE_URL>/sitemap.xml`.
- Added `GET` and `HEAD` `/contact` with JSON/HTML negotiation, the project issues URL, `/legal` and `SECURITY.md` security links and discovery links.
- HTTP 402 JSON bodies on `/v1/*` (including `/v1/topup` challenges) and `/a2a` / `/v1/message:send` include `quick_topup` with `method: POST`, `url: <PUBLIC_BASE_URL>/v1/topup`, `body: {"amount_sats": 5000}` and a short explanation that 5,000 sats covers up to 1,000 calls without a new Lightning invoice per call. Prices stay 5/10/15/20/35 sats.
- `/topup` adds a 1-Minute Agent Quickstart for QR-scan buyers and MCP/A2A/Python agents, with a one-click copy button for the `Authorization: L402 <macaroon>:<preimage>` header. It keeps the SHA-256 script hash CSP and loads no external assets.
- `python -m app.revenue --digest` prints a compact last-24-hours and total summary: free calls, 402 challenges, top-up invoices, activations, paid calls, revenue in sats and EUR, distance to the EUR 15.00 goal, revenue share per endpoint and active prepaid concentration. There is no public `/metrics` endpoint.
- Added local `metric_events` rows for rolling 24-hour digest counts (7-day retention); totals remain in `daily_metrics`.
- Version 1.1.4 uses `app.__version__` as the central version source. README adds the Glama listing link; SECURITY.md and llms.txt are updated.

### Tests
- The OpenAI-compatible models test checks `abs(created - now) <= 2` to avoid a one-second boundary flake.
- Added tests for `/sitemap.xml`, `/contact`, `quick_topup` on 402 responses, the `/topup` quickstart and CSP, `python -m app.revenue --digest`, and an A2A prepaid macaroon + key-rotation regression.

## [1.1.3] - 2026-12-22

### A2A JSON-RPC 2.0 bridge
- Added `POST /a2a` and `POST /v1/message:send`: custom JSON-RPC 2.0 envelopes (`message/send`, `tasks/send`, `tools/call` or a direct tool name) with DataPart and TextPart inputs route to the same five services, free tier, Fair Billing, validators, fuzzing cooldown and L402 middleware as `/v1/*`. Prices stay 5/10/15/20/35 sats; `render_extract` is never free.
- A2A HTTP 402 keeps `WWW-Authenticate: L402 macaroon="...", invoice="..."` and returns a JSON-RPC error `-32002` with `macaroon`, `invoice`, `price_sats`, the 5,000-sat `/topup` upsell and `payment_options`. Retry the same request with `Authorization: L402 <macaroon>:<preimage>`. All rejected L402 credentials keep the uniform HTTP 401 body.
- Agent card `/.well-known/agent.json` and alias `/.well-known/agent-card.json` now use `"url": "<PUBLIC_BASE_URL>/a2a"`, add `additionalInterfaces` and `endpoints` for `/a2a`, `/v1/message:send` and `/v1/topup`, and state all five skill tool names and prices, the 5 free light calls per 24 hours and the recommended 5,000-sat prepaid bundle in every skill description.
- A2A payloads use strict `extra="forbid"`, reject null bytes, control characters, duplicate keys, non-finite JSON and nesting above 32 levels; invalid requests count toward the fuzzing backoff. Output gets the existing prompt-injection sanitizer. Request logs keep `/24`/`/48` network buckets and never log tool arguments, targets or credentials.
- New Red Team suite `tests/test_a2a_bridge.py`: free tier and shared quota, single-use/prepaid/insufficient prepaid payment, token binding, uniform 401, Fair Billing, SSRF, prompt-injection stripping, schema lockdown, fuzzing backoff, payload limits, privacy-safe logs, parity across `/a2a` and `/v1/message:send`, standard optional A2A fields, `web_search` routing and lone-surrogate rejection without free usage or charge.

### Margin, concurrency and infra
- `/v1/render-extract` never uses the free tier. Rendering blocks image/media/font resource types, has a hard 6-second deadline, limits selectors to 5 keys x 3 (15 total), allows at most 2 parallel renders with a 2-second queue timeout (HTTP 503 + `Retry-After: 5`, 0 sats charged) and recycles the pooled browser every 25 renders. Selector schemas, discovery text and agents match 5x3.
- Rate limiting moved from process memory to a shared SQLite WAL table. Free-tier IPv4 clients are grouped by `/24` (IPv6 `/48`); paid calls and burst limits stay per IPv4 `/32` (IPv6 `/48`). Five free light calls per 24 hours use `BEGIN IMMEDIATE` and are charged only on HTTP 200; calls four and five send `X-L402-Topup-Hint`.
- L402 key rotation: optional `L402_PREVIOUS_SECRET_KEYS` (verify only) and `L402_REVOKED_KEY_IDS` (8-hex `kid` caveat). Primary verification is local (`SHA256(preimage) == payment_hash`); the wallet status poller is only used for `/v1/topup`. All rejected L402 credentials return the same HTTP 401 body.
- Alby NWC circuit breaker: 3 consecutive `make_invoice` failures open a 60-second breaker returning HTTP 503 + `Retry-After: 30` for new invoices while prepaid macaroons keep working. Optional LNbits backup via `LNBITS_URL` + `LNBITS_API_KEY`/`LNBITS_INVOICE_KEY`.
- SQLite `PRAGMA quick_check` runs at startup (fail-fast), on `/healthz`, and on hot-backups. Startup and a 6-hour loop create transactionally consistent backups in `data/backups/` with the last 14 kept.
- One structured request log line per call: `METHOD PATH -> STATUS (XXms) auth=... net=<IPv4 /24 or IPv6 /48> ua=... context=...`. Successful `GET /healthz` is skipped, raw client IPs are never logged, Uvicorn access logs stay off and the `urllib3` DependencyWarning is suppressed. `/privacy` matches this.
- GitHub Actions: `pytest` runs on pushes to `main` (new `ci.yml`); `Publish to MCP Registry` triggers only on `v*` tags or manual dispatch. Dockerfile remains multi-stage with `--no-install-recommends` and cache cleanup.

### Prompt-injection and autonomous-agent defenses
- Extraction strips HTML comments, zero-width/bidi controls, hidden DOM nodes (`hidden`, `aria-hidden`, `display:none`, `visibility:hidden`, `font-size:0`), fake tool/system delimiters and NFC-normalizes all text.
- URLs and domains are NFC-normalized before validation. Mixed-script/homograph IDNs, unzipped format characters, control characters and nested CSS `:has()`/`:not()` selectors are rejected; URLs above 2048 characters and redirect chains above 3 hops are refused.
- Pydantic request models forbid unknown fields. Duplicate JSON keys return 400 `invalid_json`; null bytes and control characters are rejected. Compression ratios above 20:1 are rejected (anti-zip-bomb).
- Free-tier fingerprint cap: identical `(endpoint, normalized target URL/query)` SHA-256 fingerprints are limited to 5 per minute globally. More than 10 schema errors (400/405/422) per network in 60 seconds trigger an escalating HTTP 429 cooldown (5 s up to 300 s).
- Chromium blocks `blob:`, `filesystem:`, `javascript:`, `mailto:` and `tel:` navigations, `navigator.sendBeacon`, prefetch/dns-prefetch/preconnect links, WebSockets and SharedWorker; redirect chains are capped at 3 hops.
- Local L402 verification uses dummy hash/HMAC work on error paths so error responses share one shape and comparable runtime. Unexpected exceptions return only `{"error": "internal_error", "request_id": "<12 hex>"}` and log internally with that id.

### Browser, container and client hardening
- HTML parsing runs in a bounded process pool (2 workers, 4.0 second deadline, 1.5 MB input). A timed-out parse replaces the pool; concurrent workers get one fresh retry. SafeFetcher has one total deadline over DNS, connect, redirects and body, with DNS lookups in a bounded ThreadPoolExecutor(4).
- JSON-LD is capped at 32 levels and 256 KB per block; RecursionError and PydanticSerializationError return 422 instead of 500.
- Invoice creation is limited to 3 open invoices per IP, 6 new invoices per IP per hour and 30 globally per hour; open invoices are reused, concurrent same-key requests share one invoice, and Alby NWC `make_invoice` uses a semaphore of 2. Invoice expiry defaults to 300 seconds.
- Free-tier caps: 5 light calls per network per 24 hours, 250 free calls and 50 free web searches per 24 hours globally, 3 free calls per hour per target domain, and a skip for empty or scripting User-Agents.
- Tailscale Funnel client IP extraction skips 100.64.0.0/10 hops only when the direct socket peer is loopback or a Docker/private bridge. HSTS is sent on HTTPS responses, including unhandled errors.
- Chromium has a 256 MB JS heap cap, a fail-closed CDP DOM size guard, blocked SharedWorker/Worker/service worker and fair billing on every render or upstream failure. Seccomp uses exact NEWUSER/NEWPID/NEWNET flags for setns; Compose adds noexec,nosuid,nodev mounts, 64 MB /dev/shm and `DEMO_MODE=${DEMO_MODE:-false}`.
- BOLT-11 decoding lives in `app/bolt11.py` with BIP-0173 Bech32 checksum and HRP validation (lnbc/lntb/lnbcrt). Brave Search is a fallback between Tavily and DuckDuckGo; auto order is Tavily, Brave, DuckDuckGo Lite, DuckDuckGo HTML.
- MCP server accepts `L402_MCP_AUTHORIZATION` to spend an active prepaid balance and maps HTTP 401 to a payment error with recovery guidance.

### Product, discovery and tests
- 5,000-sat hero bundle listed first everywhere with value breakdown; fixed prices remain 5/10/15/20/35 sats.
- Strict CSP: API/JSON responses use `default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'`; `/topup` uses a SHA-256 script hash without `unsafe-inline`; `/economics`, `/terms`, `/privacy` and `/legal` also render script-free HTML for `Accept: text/html`.
- Local CLI conversion report (`python -m app.revenue`): 3-step funnel (free -> 402 -> first paid -> 5,000-sat top-up), revenue share per endpoint and anonymous prepaid concentration. Payment discovery adds `topup_hint` and keeps `5000` sats first for Satring.
- Four reference agents in `examples/` share `l402_client.py`: domain security auditor, competitor changelog monitor, live research brief and JS page extractor (all HTTPS-only, no redirects, BOLT-11 parsed, spend-capped).
- Regression suites in `tests/`: SSRF, fair billing, concurrent holds, renderer isolation and round-two security (rotation/revocation, backups, CSP, prompt stripping, zip-bomb, schema lockdown, swarm/backoff, uniform 401, circuit breaker, logging, CLI).
- New routes: `GET /topup` with inline SVG QR code, `/topup/qr.svg`, `/topup/status`, `GET /.well-known/mcp/server-card.json`, `/mcp.json`, `/.mcp.json`, `/about`, `/economics`, `/terms`, `/privacy`, `/legal` and version 1.1.3. Rewrote `README.md`, `SECURITY.md`, `CHANGELOG.md` and `llms.txt`.

## [1.1.2] - 2026-12-21

### Deep security hardening
- Constant-time comparisons (`hmac.compare_digest`) for preimage hashes, backend preimage checks and demo payment hash checks.
- `SafeBrowserProxy` now permits HTTP `CONNECT` only to port 443; port 80 and all other ports get HTTP 403 before DNS resolution or any upstream socket is opened.
- Disabled cross-request keep-alive pooling on the DNS-pinned SSRF fetcher (`max_keepalive_connections=0` plus `Connection: close`), so every request binds to a freshly validated public IP.
- Replaced the seccomp blacklist with a strict default-deny `SCMP_ACT_ERRNO` (EPERM) allowlist for x86_64 and aarch64. Socket, namespace and clone flags are restricted to what Python, SQLite and Chromium need; high-risk syscalls for tracing, kernel modules, mounts and device access remain denied.
- MCP client: cumulative session spend cap `L402_MCP_MAX_SESSION_SATS` (default 500, integer >= 0) with atomic reservation for concurrent calls.
- MCP client: custom pure-Python BOLT-11 amount decoder verifies that every invoice has a positive amount, matches both the 402 `price_sats` and the endpoint catalog price, and obeys `L402_MCP_MAX_PRICE_SATS` and `L402_MCP_MAX_SESSION_SATS` before any wallet call.
- Chromium launch flags block local DNS resolution, QUIC/HTTP3, DNS prefetch, non-proxied WebRTC UDP, background networking, component updates and pings.
- Pre-serialization DOM size guard runs before `page.content()`: `page.evaluate` measures `outerHTML.length`, and a CDP isolated-world byte counter prevents page-JS `outerHTML` spoofing and UTF-16 undercounting. DOM bombs abort with HTTP 502 without consuming free-tier, prepaid or single-use billing.

### Payment discovery

- Added free HTTP 402 payment discovery endpoints `GET /.well-known/x402`, `GET /.well-known/x402.json` and `GET /.well-known/l402.json` (L402 over Bitcoin Lightning, 5-call/24h IP free tier, prepaid top-ups, live/cached BTC/EUR rate, all five endpoint prices in sats and euro, and links to the OpenAPI schema, Agent Card, MCP manifest, pricing and `llms.txt`), built from the shared pricing sheet with one canonical `discovery` link map exposed by `GET /`, those documents and HTTP 402 responses (including `l402_discovery`, `x402_discovery` and `pricing`), and referenced in `/llms.txt`, `/robots.txt` and the OpenAPI description.

## [1.1.1] - 2026-12-21

### Permanent public URL and discovery
- Official live deployment on the permanent Tailscale Funnel URL `https://satsforge.tail55ceab.ts.net` (still configurable with `PUBLIC_BASE_URL`).
- Added free crawler and AI-agent discovery endpoints: `HEAD /`, `GET /robots.txt`, `GET /.well-known/agent.json` and `GET /.well-known/agent-card.json` (A2A Agent Card), `GET /pricing` and `GET /api/pricing`, `GET /v1/models` and `GET /api/models`, `GET /v1/topup` (top-up tiers, EUR estimates and instructions), and `GET /favicon.ico` (lightning-bolt SVG icon).
- Added `agent_card` to the `GET /` discovery object and mentioned the Agent Card in `/llms.txt`.

### Browser rendering
- Replaced cold Chromium starts with a pooled warm Chromium browser.
- Each render request gets a fresh, isolated `BrowserContext` (no shared cookies, storage, cache or permissions), always closed in `finally`.
- The browser is recycled after `RENDER_MAX_USES` contexts (default 25) or immediately after a disconnect or crash, and closed during FastAPI lifespan shutdown.
- Added `RENDER_MAX_CONCURRENCY` (default 2) and included semaphore queue wait in the render deadline so queued requests fail fast.
- Narrowed the media abort rule: `resource_type == "media"` is always aborted, and only `fetch`/`xhr`/`other` requests with unambiguous streaming audio/video extensions are aborted; documents and scripts (including `.ts`) are never aborted by extension.
- Added a cumulative per-render byte cap (`RENDER_MAX_SESSION_BYTES`, default 15 MB) with Fair Billing preserved.

### Web search
- Added multi-provider search: Brave Search API, then Tavily, then DuckDuckGo Lite, then DuckDuckGo HTML in `auto` mode (default `SEARCH_BACKEND=auto`).
- Automatic fallback on HTTP 429/5xx, network timeouts and malformed responses.
- Strengthened DuckDuckGo CAPTCHA and bot-challenge detection; blocked pages return a clean HTTP 502 error without charging.
- Every search result URL from every provider is validated with the public http/https SSRF policy.

### Security hardening
- Closed trusted-proxy IP spoofing: added `TRUSTED_PROXY_HEADER` (default `X-Forwarded-For`) and `TRUSTED_PROXY_HOPS` (default 1). Only the configured header is read, only from a loopback/private proxy peer, and `X-Forwarded-For` uses the rightmost proxy-appended hop.
- Plain HTTP (port 80) proxy hardening: strips `Connection`/`Proxy-Connection` headers, rebuilds `Host` from the validated URL, forces `Connection: close`, and closes the upstream socket after the first response to prevent keep-alive pipelining and host-header smuggling.
- Upstream response framing validation: responses with both `Transfer-Encoding` and `Content-Length`, conflicting `Content-Length` headers, or invalid values are rejected with HTTP 502; at most one canonical framing header is forwarded. Chunked relay uses one shared helper for requests and responses.
- IPv6 `/64` subnet normalization for free-tier and rate-limit buckets (IPv4 stays `/32`).
- Hard Alby/NWC timeouts (`NWC_TIMEOUT_SECONDS`, default 10 s); timeouts close the client and return HTTP 503 with `reason: lightning_backend_timeout` without leaking `ALBY_NWC_URL`.
- Security headers on all responses (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`), `Cache-Control: no-store` on `/v1/*` and HTTP 402 responses, and `X-L402-Price-Sats` / `X-L402-Topup-Url` headers on HTTP 402.
- Added SQLite `PRAGMA quick_check` on startup (fail fast on corruption) and `PRAGMA wal_checkpoint(PASSIVE)` on clean shutdown.
- Docker Compose production topology: API published only on loopback `127.0.0.1:8000:8000`, no `cloudflared` service, documented v1.1.1 environment variables with safe defaults.

## [1.1.0]

- Added the Free Tier: 5 successful calls per rolling 24 hours per client IP.
- Added Prepaid Macaroons via `POST /v1/topup` with 100, 500 and 5000 sat tiers and multi-use credit.
- Added Fair Billing: tokens, prepaid holds and free-tier slots are reserved during a request and charged only on HTTP 200.
- Added SQLite WAL revenue tracking with `BEGIN IMMEDIATE` transactions, EUR conversion and the EUR 15.00 Level 1 revenue milestone.
- Added the Official MCP Registry server manifest (`server.json`) and MCP server tools.

## [1.0.0]

- Initial release: L402 pay-per-call web tools API (`/v1/clean-markdown`, `/v1/extract-metadata`, `/v1/render-extract`, `/v1/web-search`, `/v1/dns-ssl-audit`), HTTP 402 Lightning challenges, discovery documents and the MCP stdio server.

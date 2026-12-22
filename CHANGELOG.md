# Changelog

All notable changes to the L402 Web Tools API are documented in this file.

## [1.1.3] - 2026-12-22

### Availability and abuse resistance
- HTML and selector parsing moved to a bounded process pool (2 workers, 4.0 second deadline, 1.5 MB input cap, selectors limited to 10 keys x 5). A timed-out parse replaces the pool; concurrent workers that shared it get one fresh retry.
- SafeFetcher has one total deadline over DNS, connect, redirects and body, with DNS lookups in a bounded ThreadPoolExecutor(4).
- JSON-LD is capped at 32 levels and 256 KB per block; RecursionError and PydanticSerializationError return 422 instead of 500.
- Invoice creation is limited to 3 open invoices per IP, 6 new invoices per IP per hour and 30 globally per hour; open invoices for the same IP, endpoint and amount are reused, concurrent same-key requests share one invoice, and Alby NWC make_invoice uses a semaphore of 2. Invoice expiry defaults to 300 seconds.
- Free tier grouped IPv4 by /32 and IPv6 by /48, with 5 shared light calls and 1 free render per 24 hours per IP, 250 free calls and 50 free web searches per 24 hours globally, 3 free calls per hour per target domain, and a skip for empty or scripting User-Agents. Added free_calls cleanup indexes.
- Tailscale Funnel client IP extraction skips 100.64.0.0/10 hops only when the direct socket peer is loopback or a Docker/private bridge. HSTS is sent on HTTPS responses, including unhandled errors. Uvicorn access logging is disabled.

### Browser, container and client hardening
- Chromium gets a 256 MB JS heap cap, a fail-closed CDP DOM size guard, blocked SharedWorker/Worker/service worker, and fair billing on every render or upstream failure. Removed a request-only CSP header that did not restrict the response.
- Seccomp uses exact NEWUSER/NEWPID/NEWNET flags for setns; Compose adds noexec,nosuid,nodev mounts, 64 MB /dev/shm and `DEMO_MODE=${DEMO_MODE:-false}`.
- BOLT-11 decoding was moved to app/bolt11.py with BIP-0173 Bech32 polymod checksum and HRP validation (lnbc/lntb/lnbcrt). The example agent now uses the shared parser, a spend cap, and HTTPS-only httpx with follow_redirects=False.
- Brave Search is supported as a fallback between Tavily and DuckDuckGo; auto order is Tavily, Brave, DuckDuckGo Lite, DuckDuckGo HTML.
- MCP server accepts `L402_MCP_AUTHORIZATION` to spend an active prepaid balance; descriptions match the 1 render/24h free limit.

### Product and discovery
- 5,000-sat hero bundle listed first everywhere with value breakdown; fixed prices remain 5/10/15/20/35 sats. Auth wording now states that every paid endpoint requires L402.
- New routes: `GET /topup` with a dependency-free inline SVG QR code, `/topup/qr.svg`, `/topup/status`, `GET /.well-known/mcp/server-card.json`, `/mcp.json`, `/.mcp.json`, `/about`, `/economics`, `/terms`, `/privacy` and `/legal` (GET and HEAD where applicable). Version is 1.1.3.
- Anonymous daily funnel metrics: free calls and 402 challenges per endpoint, top-up invoices and activations, paid calls and net revenue per endpoint, plus public counters on `/` and `/economics`. No IP addresses are stored in the aggregates.
- Added `SECURITY.md` and a repository `llms.txt`; rewrote `README.md` in a shorter, factual style.

## [1.1.2] - 2026-12-21

### Deep security hardening
- Constant-time comparisons (`hmac.compare_digest`) for preimage hashes, backend preimage checks and demo payment hash checks.
- `SafeBrowserProxy` now permits HTTP `CONNECT` only to port 443; port 80 and all other ports get HTTP 403 before DNS resolution or any upstream socket is opened.
- Disabled cross-request keep-alive pooling on the DNS-pinned SSRF fetcher (`max_keepalive_connections=0` plus `Connection: close`), so every request binds to a freshly validated public IP.
- Replaced the seccomp blacklist with a strict default-deny `SCMP_ACT_ERRNO` (EPERM) allowlist for x86_64 and aarch64. The profile allowlists the full Debian Bookworm glibc, Python 3.14, Uvicorn, SQLite WAL, Playwright and headless Chromium runtime set (including `arch_prctl` with Docker's `amd64`/`x32` arch filter, `capset`, `futex_waitv`, shared memory and legacy x86 fallbacks), and restricts `socket()` to `AF_UNIX`, `AF_INET` and `AF_INET6` stream/datagram types (no `AF_PACKET`, raw INET or `AF_NETLINK`). `clone`, `unshare` and `setns` allow only user/PID/net namespace flags; `clone3` returns ENOSYS so callers fall back to filtered `clone`; high-risk syscalls such as `ptrace`, `bpf`, `io_uring_*`, `userfaultfd`, `keyctl`, `perf_event_open`, `kexec_load`, `mount`, `umount2`, `pivot_root`, `swapon`, `reboot`, `process_vm_readv`, `process_vm_writev`, `name_to_handle_at`, `personality` and `uselib` are denied.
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

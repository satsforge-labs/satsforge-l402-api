# Changelog

All notable changes to the L402 Web Tools API are documented in this file.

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

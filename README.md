# L402 Web Tools API

[![Version 1.1.2](https://img.shields.io/badge/version-1.1.2-f7931a.svg)](CHANGELOG.md)

## Try It Live (No API Key or Wallet Needed)

Call the live API now. Every client IP gets **5 free calls per rolling 24 hours**. No API key, account or wallet is needed for these calls. Copy this command:

```bash
curl -s -X POST https://satsforge.tail55ceab.ts.net/v1/extract-metadata \
  -H 'Content-Type: application/json' \
  -d '{"url":"https://example.com"}'
```

You get an immediate HTTP 200 JSON response with page metadata fields: `requested_url`, `url`, `title`, `language`, `canonical_url`, `open_graph`, `json_ld` and `external_links`. The response includes `X-Free-Calls-Remaining` so you can see how many free calls are left.

After the 5 free calls are used, the same request returns HTTP 402 with an L402 Lightning challenge instead of the metadata. Add `-i` to see the headers:

```bash
curl -s -i -X POST https://satsforge.tail55ceab.ts.net/v1/extract-metadata \
  -H 'Content-Type: application/json' \
  -d '{"url":"https://example.com"}'
```

Example HTTP 402 response (headers and fields are shortened; some fields are omitted):

```http
HTTP/1.1 402 Payment Required
WWW-Authenticate: L402 macaroon="...", invoice="lnbc..."
X-L402-Price-Sats: 5
X-L402-Topup-Url: https://satsforge.tail55ceab.ts.net/v1/topup
Cache-Control: no-store

{
  "error": "payment_required",
  "reason": "free_tier_exhausted",
  "endpoint": "/v1/extract-metadata",
  "price_sats": 5,
  "currency": "sat",
  "payment_hash": "...",
  "invoice": "lnbc...",
  "macaroon": "...",
  "expires_at": "...",
  "instructions": ["..."]
}
```

Pay the BOLT-11 invoice with any Lightning wallet, then retry with `Authorization: L402 <macaroon>:<preimage>`. You can also buy prepaid credit with `POST /v1/topup`; see the examples below.

Pay-per-call web tools for AI agents, paid with Bitcoin Lightning via **L402** (HTTP 402).

**Official live deployment: `https://satsforge.tail55ceab.ts.net`** (permanent Tailscale Funnel URL).
The public base URL is set with `PUBLIC_BASE_URL` in `.env`; every discovery document, agent card and HTTP 402 challenge uses that value.

Every client IP gets **5 free calls per rolling 24 hours** (IPv4 per address, IPv6 grouped by `/64` network prefix). After that, each call costs a few satoshis, paid with a single-use L402 token or from a prepaid balance. No account, no API key, no monthly subscription.

## The AI-agent workflow

1. **Search** the live web with `POST /v1/web-search` (20 sats). Automatic provider fallback: Brave Search (when configured), Tavily (when configured), DuckDuckGo Lite, DuckDuckGo HTML.
2. **Render** JavaScript pages (React, Next.js, SPAs) in a pooled, sandboxed headless Chromium with `POST /v1/render-extract` (35 sats). Pass an optional `selectors` map to get validated structured JSON.
3. **Extract** clean Markdown (`POST /v1/clean-markdown`, 10 sats) or OpenGraph / JSON-LD metadata (`POST /v1/extract-metadata`, 5 sats) from static pages.
4. **Audit** DNS, SPF, DMARC and TLS for a domain with `POST /v1/dns-ssl-audit` (15 sats).

## Endpoints and prices

| Endpoint | Price | What it returns |
| --- | --- | --- |
| `POST /v1/extract-metadata` | 5 sats | OpenGraph tags, JSON-LD, canonical URL, language, external links |
| `POST /v1/clean-markdown` | 10 sats | Clean LLM-ready Markdown, title, word count |
| `POST /v1/dns-ssl-audit` | 15 sats | DNS (A, AAAA, MX, TXT), SPF, DMARC, TLS certificate, findings, score |
| `POST /v1/web-search` | 20 sats | Ranked live search results: `title`, `url`, `snippet`, `rank` |
| `POST /v1/render-extract` | 35 sats | Rendered Markdown, metadata and optional structured JSON from `selectors` |

Free, no payment and no free-tier usage:

| Endpoint | Purpose |
| --- | --- |
| `GET /` and `HEAD /` | Service index and price list (`HEAD` returns the same headers with an empty body) |
| `GET /healthz` | Health check |
| `GET /llms.txt` | Compact instructions for LLMs and AI agents |
| `GET /robots.txt` | Crawler policy that welcomes all AI crawlers and agents |
| `GET /openapi.json` | OpenAPI 3.1 schema with `x-price-sats` and the `L402` security scheme |
| `GET /.well-known/ai-plugin.json` | AI plugin manifest |
| `GET /.well-known/mcp.json` | MCP server and tool manifest |
| `GET /.well-known/agent.json` and `GET /.well-known/agent-card.json` | A2A (Agent2Agent) Agent Card with skills, schemas and prices |
| `GET /.well-known/x402`, `GET /.well-known/x402.json` and `GET /.well-known/l402.json` | Free HTTP 402 payment discovery: L402 over Bitcoin Lightning, free tier, prepaid top-ups, live satoshi/euro prices and discovery links |
| `GET /pricing` and `GET /api/pricing` | Live satoshi and euro price sheet (endpoints, free tier, top-up tiers) |
| `GET /v1/models` and `GET /api/models` | OpenAI-compatible capability catalog for the five web tools |
| `GET /v1/topup` | Free prepaid top-up information: tiers, EUR estimates, macaroon validity and instructions |
| `GET /favicon.ico` | Lightning-bolt SVG icon (cached for 24 hours) |
| `GET /docs`, `GET /redoc` | Interactive API documentation |

## Quick start (local, demo mode)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m playwright install chromium  # only needed for /v1/render-extract
cp .env.example .env                 # DEMO_MODE=true works out of the box
# PUBLIC_BASE_URL defaults to https://satsforge.tail55ceab.ts.net in .env.example
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

In demo mode, each HTTP 402 JSON body includes `demo_preimage`. Use it as `<preimage>` to test the full payment flow without real sats.

### Example: single-use L402 call

```bash
BASE_URL=https://satsforge.tail55ceab.ts.net

# 1. Call without Authorization. On a fresh IP the first 5 calls are free.
curl -s -X POST "$BASE_URL/v1/clean-markdown" \
  -H 'Content-Type: application/json' \
  -d '{"url":"https://example.com/article"}'

# 2. When the free tier is used up you receive HTTP 402 with macaroon, invoice and
#    payment_hash. Pay the BOLT-11 invoice and keep the 64-hex preimage, then:
curl -s -X POST "$BASE_URL/v1/clean-markdown" \
  -H 'Content-Type: application/json' \
  -H 'Authorization: L402 <macaroon>:<preimage>' \
  -d '{"url":"https://example.com/article"}'
```

### Example: web search and rendered extraction

```bash
curl -s -X POST "$BASE_URL/v1/web-search" \
  -H 'Content-Type: application/json' \
  -d '{"query":"bitcoin lightning l402 api","max_results":5}'

curl -s -X POST "$BASE_URL/v1/render-extract" \
  -H 'Content-Type: application/json' \
  -d '{"url":"https://example.com/app","selectors":{"price":".price","titles":["h2.title"]}}'
```

`selectors` maps an output key to a CSS selector (first match, or `null`) or a list of selectors (every match, in order). At most 20 keys, 200 characters per selector, validated before payment.

### Example: prepaid credit (multi-use macaroon)

```bash
# 1. Request a top-up invoice (100, 500 or 5000 sats)
curl -s -X POST "$BASE_URL/v1/topup" \
  -H 'Content-Type: application/json' \
  -d '{"amount_sats":100}'

# 2. Pay the invoice and activate the balance with the top-up macaroon
curl -s -X POST "$BASE_URL/v1/topup" \
  -H 'Content-Type: application/json' \
  -H 'Authorization: L402 <topup-macaroon>:<preimage>' \
  -d '{"amount_sats":100}'

# 3. Use the same Authorization header on any paid endpoint.
#    Each successful call deducts the endpoint price.
curl -s -X POST "$BASE_URL/v1/web-search" \
  -H 'Content-Type: application/json' \
  -H 'Authorization: L402 <topup-macaroon>:<preimage>' \
  -d '{"query":"l402 protocol"}'
```

Every HTTP 402 response includes `WWW-Authenticate`, `X-L402-Price-Sats` (challenge price in sats) and `X-L402-Topup-Url` (top-up endpoint) headers, plus a JSON body with `macaroon`, `invoice`, `payment_hash`, `price_sats`, `expires_at` and `instructions`.

Responses that spend prepaid credit include `X-L402-Balance-Remaining`. A top-up response includes `X-L402-Balance-Remaining` and, when the invoice was just activated, `X-L402-Paid-Sats`.

## AI crawler and agent discovery

- `HEAD /` returns HTTP 200 with the same `Content-Type: application/json` and security headers as `GET /`, and an empty body.
- `GET /.well-known/x402` (aliases `/.well-known/x402.json` and `/.well-known/l402.json`) returns a free JSON payment discovery document built from the shared pricing sheet: `payment.protocol: "L402"` over Bitcoin Lightning (`BOLT-11` invoices), `base_url`, `currency: "sat"`, the live or cached `btc_eur_rate`, the 5-call/24h IP free tier, prepaid top-up tiers, all five paid endpoints with `method`, `path`, `price_sats`, `estimated_eur` and `description`, and the canonical `discovery` link map (including `/openapi.json`, `/.well-known/agent.json`, `/.well-known/mcp.json`, `/pricing`, `/llms.txt`, `l402_discovery` and `x402_discovery`). `GET /` and HTTP 402 responses expose the same canonical `discovery` link map. These routes never consume free-tier quota.
- `GET /robots.txt` returns `text/plain; charset=utf-8` with `User-agent: *`, `Allow: /` and discovery comments for `/llms.txt`, `/openapi.json`, `/.well-known/mcp.json`, `/.well-known/agent.json`, `/.well-known/x402` and `/.well-known/l402.json`.
- `GET /.well-known/agent.json` (alias `/.well-known/agent-card.json`) returns an A2A Agent Card: name `SatsForge L402 Web Tools API`, version `1.1.2`, the live base URL, provider `SatsForge Labs`, capabilities (`streaming: false`, `pushNotifications: false`, `stateTransitionHistory: false`), authentication details (5-call/24h IP free tier, L402 HTTP 402 Lightning challenges, prepaid multi-use macaroons via `/v1/topup`), `application/json` input/output modes, and all five skills with descriptions, JSON schemas, examples and satoshi prices.
- `GET /pricing` and `GET /api/pricing` return `currency: "sat"`, the live or cached `btc_eur_rate`, all five endpoints with `price_sats` and computed `estimated_eur`, the free tier allowance and the 100 / 500 / 5000 sat top-up tiers.
- `GET /v1/models` and `GET /api/models` return an OpenAI-compatible `{"object": "list", "data": [...]}` catalog with one `model` entry per web tool (`id`, `owned_by: "satsforge-labs"`, `endpoint`, `price_sats`).
- `GET /v1/topup` returns free prepaid top-up information: the 100 / 500 / 5000 sat tiers, live or cached EUR estimates, macaroon validity, the `X-L402-Balance-Remaining` balance header and the steps to start a top-up with `POST /v1/topup`.
- `GET /favicon.ico` returns a small lightning-bolt SVG icon (`image/svg+xml`) cached for 24 hours.

All discovery endpoints are free and never consume free-tier quota.

## Quick Integration Examples

Ready-to-use examples are in [`examples/`](examples/):

- [`examples/python_prepaid_agent.py`](examples/python_prepaid_agent.py): a compact standard-library Python agent that calls `POST /v1/web-search` and `POST /v1/render-extract` using the free tier first, then handles HTTP 402 automatically: it buys prepaid credit with `POST /v1/topup`, activates the macaroon and retries with `Authorization: L402 <macaroon>:<preimage>`. In demo mode it uses `demo_preimage`; for real sats set `L402_NWC_URL` to a Nostr Wallet Connect string (optional NWC support uses `nostr-sdk` from `requirements.txt`).

  ```bash
  python examples/python_prepaid_agent.py                      # defaults to https://satsforge.tail55ceab.ts.net
  L402_SKIP_FREE_TIER=1 python examples/python_prepaid_agent.py  # exercise the top-up path now
  ```

- [`examples/claude_cursor_mcp.json`](examples/claude_cursor_mcp.json): a ready-to-paste stdio MCP configuration (`type: "stdio"` in the `mcpServers` shape) for Claude Desktop (`claude_desktop_config.json`), the MCP client (`.mcp.json`) and Cursor (`.cursor/mcp.json`). Replace `/absolute/path/to/satsforge-l402-api` with your clone path. It points at the official API URL (`https://satsforge.tail55ceab.ts.net`). In demo mode the MCP server uses `demo_preimage`; for live payments set `L402_MCP_NWC_URL` to your NWC connection string.

## Free tier

- **5 successful calls per rolling 24 hours per client IP**, shared across all paid endpoints.
- Free responses include `X-Free-Calls-Remaining`, `X-Free-Calls-Limit` and `X-Free-Calls-Reset` (seconds until a slot frees up).
- Invalid input, blocked URLs and failed upstream calls do **not** use a free call.
- When the quota is used up, the API returns HTTP 402 with `reason: free_tier_exhausted`.
- Proxy headers are trusted **only** when `TRUST_PROXY_HEADERS=true` and the socket peer is a loopback/private proxy. Only the single configured `TRUSTED_PROXY_HEADER` is read (default `X-Forwarded-For` for Tailscale Funnel), so client-supplied `CF-Connecting-IP`, `X-Real-IP` or other headers are ignored. For `X-Forwarded-For`, the hop counted from the right (`TRUSTED_PROXY_HOPS`, default 1) is used; leftmost client-controlled entries are never trusted. Invalid or missing values fall back to the socket peer. Bracketed IPv6 addresses and `ip:port` values are parsed safely.
- IPv4 addresses stay `/32`. IPv6 addresses are normalized to their canonical `/64` network prefix (`2001:db8:abcd:12::/64`), so every address inside one `/64` shares one free-tier quota and one rate-limit bucket. Both the SQLite free-tier store and the in-memory rate limiter use the normalized value.

## Fair billing

- **Single-use token:** reserved in SQLite while the request runs and marked spent only when the response is HTTP 200. If the target fails, times out or returns an upstream error, the token stays unused until it expires.
- **Prepaid macaroon:** the endpoint price is held during the request and deducted only on HTTP 200. A failed call leaves the balance untouched.
- **Free tier:** a slot is reserved during the request and committed only on HTTP 200.
- Input validation (JSON schema, URL policy, SSRF blocklist, selector syntax) runs before any token or balance is touched.
- Pre-serialization DOM size protection, the 15 MB per-session proxy byte cap and search-provider failures return clean upstream errors (HTTP 502/503) and never charge.

## EUR 15.00 Level 1 milestone

Revenue is tracked in satoshis in SQLite and converted to euro with a live BTC/EUR price:

- Sources: Kraken (`XBTEUR`) first, CoinGecko second, cached for 15 minutes.
- Offline fallback: `FALLBACK_BTC_EUR_RATE` (default `75000`).
- The default goal is **EUR 15.00** (`REVENUE_GOAL_EUR`).
- When total revenue exceeds the goal, the API logs
  `REVENUE MILESTONE REACHED: total <sats> sats (EUR <eur> at <rate> EUR/BTC) exceeds the EUR 15.00 goal ...`
  and adds the header `X-Revenue-Milestone: level-1-15.00-eur` to the response that crossed it.
- The milestone is announced once and never reset.

CLI report (sats and EUR per endpoint, prepaid outstanding, free calls, rate source):

```bash
python -m app.revenue   # or: python -m app.cli
```

## Code layout

```text
app/
  main.py            FastAPI app factory, routes, discovery endpoints, OpenAPI customisation
  config.py          Settings (environment variables)
  catalog.py         Endpoint catalog, prices and MCP tool names
  models.py          Pydantic request/response models
  request_validation.py  Shared pre-payment request validation
  security.py        validate_target(), SafeResolver, pinned SafeFetcher, request_json()
  search_service.py  Multi-provider search: Brave, Tavily, DuckDuckGo Lite/HTML
  browser_proxy.py   BrowserRequestGuard and local pinning SafeBrowserProxy
  renderer.py        Pooled PlaywrightRenderer, isolated BrowserContexts, media aborts
  render_service.py  Backward-compatible re-exports
  l402.py            Macaroon challenges, parsing and settlement checks
  billing.py         Settle-on-HTTP-200 / release-otherwise finalizer
  middleware.py      L402 paywall middleware and 402 challenge bodies
  http_guards.py     Security headers, rate limiting, IPv6 /64 normalization, body limits
  eur.py             Live BTC/EUR converter (Kraken, CoinGecko, fallback)
  state_store.py     SQLite StateStore (WAL, BEGIN IMMEDIATE, quick_check)
  cli.py             Revenue CLI report
  discovery.py       llms.txt, robots.txt, Agent Card, pricing, models, manifests
  markdown_service.py, metadata_service.py, dns_ssl_service.py, lightning.py
mcp_server.py        MCP stdio server and L402 client (five tools)
seccomp-chrome.json  Seccomp profile for the Docker deployment
```

## Storage and concurrency

All durable state lives in one SQLite database (`STATE_DB_PATH`, default `data/api_state.db`):

- `tokens`: single-use token reservations and spent tokens
- `prepaid_macaroons`, `prepaid_locks`, `prepaid_holds`, `prepaid_charges`: prepaid balances, activation locks, in-flight holds and charges
- `free_calls`: rolling-window free-tier usage per normalized client IP (`/64` for IPv6)
- `payments`: settled revenue for single-use and top-up payments
- `meta`: the milestone flag

The database uses **WAL mode** (`PRAGMA journal_mode=WAL`) and every write runs in a `BEGIN IMMEDIATE` transaction, so the write lock is taken before any read. Two workers cannot spend the same token or overdraft the same prepaid balance. All SQL uses `?` placeholders.

On startup, `StateStore.initialize()` runs `PRAGMA quick_check` before any schema work. A corrupt database is logged clearly and fails startup fast with a `StateStoreError` instead of serving broken payment state. On clean shutdown the app runs `PRAGMA wal_checkpoint(PASSIVE)` to coalesce the WAL into the main database file.

Preimages, secrets and raw request headers are never stored or logged. Only payment hashes, amounts, endpoints and timestamps go to the database.

## Security model

- **SSRF protection:** only public `http`/`https` URLs on ports 80 and 443. Localhost, loopback, private, link-local, multicast, reserved, IPv4-mapped IPv6 (`::ffff:127.0.0.1`), 6to4 and Teredo addresses are blocked, including cloud metadata (`169.254.169.254`). Every redirect is re-validated and DNS answers are pinned to the validated IP. Cross-request keep-alive pooling is disabled (`max_keepalive_connections=0` and `Connection: close`), so every request opens a fresh connection to its freshly validated public IP and a pooled socket can never survive a DNS rebinding change.
- **Browser isolation (`render-extract`):** one warm sandboxed headless Chromium (`chromium_sandbox=True`, `--js-flags=--max-old-space-size=256`, `--disable-dev-shm-usage`) serves a bounded pool. Chromium launch flags block local DNS resolution (`--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1`), QUIC/HTTP3 (`--disable-quic`), DNS prefetch (`--disable-dns-prefetch`, `--dns-prefetch-disable`), non-proxied WebRTC UDP (`--webrtc-ip-handling-policy=disable_non_proxied_udp`, `--force-webrtc-ip-handling-policy`), background networking, component updates and pings (`--no-pings`). Each request gets a fresh, isolated `BrowserContext` (zero shared cookies, localStorage, sessionStorage, cache or permissions), which is always closed in `finally`. The browser is recycled after `RENDER_MAX_USES` contexts (default 25) or immediately when it disconnects or crashes, and closed cleanly during FastAPI lifespan shutdown. Concurrency is limited with `asyncio.Semaphore(RENDER_MAX_CONCURRENCY)` (default 2). The semaphore wait and the render share the `RENDER_TIMEOUT_SECONDS` deadline, so a queued request fails fast and does not outlive the in-flight reservation TTL.
- **Per-session browser proxy:** every `BrowserContext` is wired to its own local `SafeBrowserProxy` that re-resolves each host, connects only to validated public IPs, and pins the connection. HTTP `CONNECT` tunnels are permitted only to port 443 (HTTPS TLS); `CONNECT` to port 80 or any other port is rejected with HTTP 403 before DNS resolution or any upstream socket is opened. **Plain HTTP (port 80)** is handled only by the inspecting HTTP path: it strips client `Connection` and `Proxy-Connection` headers (and headers named by `Connection`), rebuilds `Host` from the validated URL, forces `Connection: close` upstream and closes the upstream socket as soon as the first response is forwarded, so a page script cannot pipeline a second request with a spoofed `Host` header. Upstream responses with conflicting framing (`Transfer-Encoding` together with `Content-Length`, conflicting `Content-Length` headers, or invalid values) are rejected with HTTP 502, and at most one canonical framing header is forwarded.
- **Chromium OOM protection:** before `await page.content()`, a lightweight `page.evaluate` check measures `document.documentElement ? document.documentElement.outerHTML.length : 0`. Chromium additionally measures exact UTF-8 bytes in a fresh CDP isolated world with pristine DOM prototypes, so page JavaScript cannot spoof `outerHTML` and multibyte DOMs cannot undercount via UTF-16 `.length`; a CDP measurement failure fails closed. When either measurement exceeds `RENDER_MAX_HTML_BYTES` (default 2,000,000), the render aborts without calling `page.content()`, closes the `BrowserContext` cleanly and returns HTTP 502 `upstream_too_large` with Fair Billing preserved (zero sats charged, no free-tier call consumed). The Playwright route guard always aborts requests with `resource_type == "media"`. For `fetch`, `xhr` and `other` requests it also aborts unambiguous streaming audio/video extensions (`.mp4`, `.webm`, `.mkv`, `.avi`, `.mov`, `.m3u8`, `.mpd`, `.mp3`, `.aac`, `.ogg`, `.flac`, `.wav`). Documents and scripts are never aborted by extension, so legitimate `.ts` TypeScript pages and files still load. The proxy counts every proxied byte per render session and aborts the session as soon as `RENDER_MAX_SESSION_BYTES` (default 15,000,000 = 15 MB) is exceeded, returning a clean upstream error without charging.
- **Web search:** providers are called through the SSRF-safe DNS-pinned client (`request_json`). Brave uses `X-Subscription-Token`; Tavily uses its API key. In `auto` mode an HTTP 429/5xx, timeout or malformed provider answer automatically falls back to the next provider. DuckDuckGo CAPTCHA / bot-challenge pages are detected and raise a clean 502 `search_upstream_failed` error with Fair Billing preserved. Control characters are rejected, `uddg` redirect links are decoded, and every result URL from every provider is validated and dropped if private or non-http(s).
- **NWC hard timeouts:** every Alby/NWC `make_invoice` and `lookup_invoice` call is wrapped in `asyncio.wait_for(..., timeout=NWC_TIMEOUT_SECONDS)` (default 10 s, valid 1-60 s). On a timeout the Nostr WebSocket client is shut down and the API returns HTTP 503 with `reason: lightning_backend_timeout`; no part of `ALBY_NWC_URL` is logged or returned.
- **HTTP hardening headers:** every response carries `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` and `Permissions-Policy`. Every `/v1/*` response and every HTTP 402 response carries `Cache-Control: no-store`.
- **Macaroons and crypto comparisons:** HMAC-signed, bound to one endpoint, price and expiry. Prepaid macaroons bind `kind=prepaid`, payment id and hash, amount, `resource=prepaid` and both token and invoice expiry. Forged caveats fail signature verification. Preimage hash checks, backend preimage checks and demo payment hash checks use `hmac.compare_digest`; the macaroon verifier also compares HMAC signatures in constant time.
- **Request limits:** 1 MiB body limit, 60 requests / 60 s per IP rate limit, strict JSON schemas with `additionalProperties: false`.
- **Docker:** non-root user, read-only root filesystem, all Linux capabilities dropped, `no-new-privileges`, loopback-only published port (`127.0.0.1:8000:8000`), explicit environment allowlist.

## MCP server

`mcp_server.py` exposes five tools over stdio: `web_search`, `render_extract`, `clean_markdown`, `extract_metadata` and `dns_ssl_audit`. It validates tool input locally, handles HTTP 402 automatically and never pays above `L402_MCP_MAX_PRICE_SATS` (default 100 sats) per call or `L402_MCP_MAX_SESSION_SATS` (default 500 sats, integer >= 0) cumulatively per running MCP server session. Before any wallet call it decodes the BOLT-11 invoice with a custom pure-Python amount parser (lnbc / lntb / lnbcrt with m, u, n and p multipliers) and rejects malformed, mixed-case, non-alphanumeric data, zero-amount or sub-satoshi invoices. Only an explicit boolean `demo_mode: true` skips invoice verification; a `demo_preimage` string in a real-mode 402 never bypasses it. The decoded satoshi amount must match both the 402 `price_sats` and the endpoint catalog price and must obey both spend caps; a mismatch (bait-and-switch) or session-cap breach is refused before NWC `pay_invoice` is called. Concurrent calls reserve sats atomically so they cannot exceed the session cap together. Its default API base URL is the official deployment (`https://satsforge.tail55ceab.ts.net`).

Ready-to-paste MCP client configuration for Claude Desktop (`claude_desktop_config.json`), the MCP client (`.mcp.json`) and Cursor (`.cursor/mcp.json`): [`examples/claude_cursor_mcp.json`](examples/claude_cursor_mcp.json).

In demo mode the client uses `demo_preimage` from the 402 response. For real payments set `L402_MCP_NWC_URL` to a Nostr Wallet Connect string.

## Docker (production topology)

```bash
cp .env.example .env
# Edit .env: PUBLIC_BASE_URL defaults to https://satsforge.tail55ceab.ts.net.
# Set real wallet settings when DEMO_MODE=false.
docker compose up -d --build
```

The production topology runs the API behind **Tailscale Funnel**:

- Tailscale Funnel terminates TLS for `https://satsforge.tail55ceab.ts.net` and forwards to the loopback listener on `127.0.0.1:8000`.
- `docker-compose.yml` publishes the API **only on loopback** (`127.0.0.1:8000:8000`), never on `0.0.0.0`.
- There is no `cloudflared` service and no tunnel token. Compose sets `TRUST_PROXY_HEADERS=true`, `TRUSTED_PROXY_HEADER=X-Forwarded-For` and `TRUSTED_PROXY_HOPS=1` for Tailscale Funnel. Only the configured header is read, only from a loopback/private proxy peer, and only the rightmost proxy-appended hop is trusted.

The image installs Playwright and Chromium with its system libraries. The Compose stack runs with `mem_limit: 768m`, `pids_limit: 256`, a read-only filesystem and a `tmpfs` `/tmp`. SQLite data lives in the `api_data` volume.

Chromium's sandbox uses unprivileged user namespaces. Docker's default seccomp profile blocks `clone(CLONE_NEWUSER)`, so the repository ships `seccomp-chrome.json`: a strict default-deny allowlist for x86_64 and aarch64 hosts with `defaultAction: SCMP_ACT_ERRNO` and `defaultErrnoRet: 1` (EPERM). Every syscall not explicitly allowlisted fails with EPERM. The profile allowlists the standard Debian Bookworm glibc, Python 3.14, Uvicorn, SQLite WAL, Playwright and headless Chromium runtime syscalls, including `arch_prctl` (filtered with Docker's Go arch names `amd64` and `x32`, not `SCMP_ARCH_*`), `capset` (needed by Chromium's sandbox capability drop), `futex_waitv`, shared memory and legacy x86 fallbacks. `clone`, `unshare` and `setns` carry masked argument constraints that permit only Chromium's user, PID and net namespace flags; `clone3` returns ENOSYS (38) so glibc and Chromium fall back to the argument-filtered `clone` rules. `socket()` is limited to `AF_UNIX`, `AF_INET` and `AF_INET6` (with `AF_INET`/`AF_INET6` restricted to TCP stream and UDP datagram types), so `AF_PACKET` and raw INET sockets are denied; `AF_NETLINK` is not needed by the live Playwright/Chromium render path and is denied; `socketpair()` is limited to `AF_UNIX`. High-risk syscalls are not allowlisted: `ptrace`, `bpf`, `io_uring_setup`, `io_uring_enter`, `io_uring_register`, `userfaultfd`, `keyctl`, `add_key`, `request_key`, `perf_event_open`, `kexec_load`, `kexec_file_load`, `mount`, `umount`, `umount2`, `pivot_root`, `swapon`, `swapoff`, `reboot`, `process_vm_readv`, `process_vm_writev`, `open_by_handle_at`, `name_to_handle_at`, kernel module loading, clock changes, `personality`, `uselib`, `acct`, `quotactl`, `syslog`, `sethostname`, `setdomainname` and more. `chroot` stays allowed for Chromium's namespace sandbox inside its own user namespace; `cap_drop: ALL` and `no-new-privileges` remain enabled. The host kernel must allow unprivileged user namespaces (`kernel.unprivileged_userns_clone=1` on Debian/Ubuntu, usually the default). If the browser cannot start, `/v1/render-extract` returns HTTP 503 `render_unavailable`; the other endpoints keep working. The container health check comes from the image `HEALTHCHECK` in the `Dockerfile`.

## Configuration

See `.env.example` for every variable. Key settings:

| Variable | Default | Purpose |
| --- | --- | --- |
| `DEMO_MODE` | `true` | Simulated payments with a fixed demo preimage |
| `PUBLIC_BASE_URL` | `https://satsforge.tail55ceab.ts.net` | Public URL used in discovery documents, challenges and agent card |
| `STATE_DB_PATH` | `data/api_state.db` | SQLite state database |
| `FREE_CALLS_PER_WINDOW` | `5` | Free calls per IP (IPv4 `/32`, IPv6 `/64`) per rolling window (`0` disables the free tier) |
| `FREE_TIER_WINDOW_SECONDS` | `86400` | Free-tier window length |
| `PREPAID_MACAROON_EXPIRY_SECONDS` | `2592000` | Prepaid macaroon lifetime (30 days) |
| `REVENUE_GOAL_EUR` | `15.00` | Level 1 revenue goal in euro |
| `FALLBACK_BTC_EUR_RATE` | `75000` | Offline BTC/EUR rate |
| `BTC_EUR_CACHE_SECONDS` | `900` | Ticker cache lifetime |
| `TRUST_PROXY_HEADERS` | `false` | Trust proxy IP headers from a loopback/private proxy peer (Compose sets `true` for Tailscale Funnel) |
| `TRUSTED_PROXY_HEADER` | `X-Forwarded-For` | Single header read when proxy headers are trusted: `X-Forwarded-For`, `CF-Connecting-IP` or `X-Real-IP` |
| `TRUSTED_PROXY_HOPS` | `1` | For `X-Forwarded-For`, the hop counted from the right (1 = the hop appended by the local proxy) |
| `NWC_TIMEOUT_SECONDS` | `10` | Hard timeout for Alby/NWC calls (1.0-60.0) |
| `RENDER_TIMEOUT_SECONDS` | `20` | Max render time (3-60) |
| `RENDER_WAIT_UNTIL` | `networkidle` | `domcontentloaded`, `load` or `networkidle` |
| `RENDER_MAX_HTML_BYTES` | `2000000` | Max rendered HTML size |
| `RENDER_MAX_SESSION_BYTES` | `15000000` | Hard cap on bytes relayed by the per-render proxy (15 MB) |
| `RENDER_MAX_CONCURRENCY` | `2` | Max concurrent render sessions on the warm Chromium pool |
| `RENDER_MAX_USES` | `25` | Recycle the Chromium process after this many contexts |
| `SEARCH_BACKEND` | `auto` | `auto` (Brave -> Tavily -> DuckDuckGo Lite -> DuckDuckGo HTML), `duckduckgo_lite` or `duckduckgo_html` |
| `BRAVE_SEARCH_API_KEY` | empty | Optional Brave Search API key (sent as `X-Subscription-Token`) |
| `TAVILY_API_KEY` | empty | Optional Tavily Search API key |
| `L402_MCP_MAX_SESSION_SATS` | `500` | Cumulative MCP session Lightning spend cap in sats (integer >= 0); checked against the decoded BOLT-11 invoice amount before payment |

All keys and wallet secrets are masked in logs and never returned in API responses.

## Tests

```bash
pip install -r requirements-dev.txt
pytest -q
```

The test suite covers the payment flow, free tier, prepaid credit, fair billing, EUR converter, milestone, render/search services and a Red Team section: constant-time digest comparisons, browser SSRF and sandbox checks, CONNECT port-80/8080 rejection, DNS-pinned keep-alive isolation across rebinding, strict seccomp allowlist and namespace constraints, MCP session spend cap concurrency, BOLT-11 malformed/zero/fractional/bait-and-switch invoice rejection, Chromium anti-DNS/QUIC/UDP launch flags, pre-serialization DOM-bomb aborts, port-80 header smuggling, IPv6-mapped IPv4 and redirect chains, browser context isolation and pool recycling, memory exhaustion, search injection and provider fallback, NWC timeout secret leakage, concurrent double-spend attempts, free-tier bypass attempts, macaroon and top-up tampering, SQL injection and secret leakage.

Tests use fakes for the Lightning backend, fetcher, renderer, Playwright and price tickers, so they run fully offline. Real Chromium rendering, live DuckDuckGo/Brave/Tavily responses and live Kraken/CoinGecko ticker calls are not exercised by the tests; verify them on the target host with a manual smoke check before deploying.

## Limitations

- `/v1/clean-markdown`, `/v1/extract-metadata` and `/v1/web-search` do not execute JavaScript; use `/v1/render-extract` for client-side rendered pages.
- Search in `auto` mode with no API keys depends on DuckDuckGo. When a result page is not recognized (bot challenge), the service tries the other DuckDuckGo endpoint. If all configured providers fail, `/v1/web-search` returns HTTP 502 `search_upstream_failed` and does not charge. Set `BRAVE_SEARCH_API_KEY` and/or `TAVILY_API_KEY` for datacenter-resilient search.
- `/v1/render-extract` uses one pooled warm Chromium process; throughput is bounded by `RENDER_MAX_CONCURRENCY`, CPU and the 768 MB container memory cap.
- The in-memory rate limiter is per process; the Docker command uses one worker. Token, prepaid, free-tier and revenue state is in SQLite and safe across workers.

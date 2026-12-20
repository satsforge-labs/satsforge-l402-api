# L402 Web Tools API

Pay-per-call web tools for AI agents, paid with Bitcoin Lightning via **L402** (HTTP 402).

Every client IP gets **5 free calls per rolling 24 hours**. After that, each call costs a few satoshis, paid with a single-use L402 token or from a prepaid balance. No account, no API key, no monthly subscription.

The public base URL is set with `PUBLIC_BASE_URL`; every discovery document and HTTP 402 challenge uses that value.

## The AI-agent workflow

1. **Search** the live web with `POST /v1/web-search` (20 sats).
2. **Render** JavaScript pages (React, Next.js, SPAs) in sandboxed headless Chromium with `POST /v1/render-extract` (35 sats). Pass an optional `selectors` map to get validated structured JSON.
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

Free, no payment: `GET /`, `GET /healthz`, `GET /llms.txt`, `GET /openapi.json`, `GET /.well-known/ai-plugin.json`, `GET /.well-known/mcp.json`, `GET /docs`.

## Quick start (local, demo mode)

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m playwright install chromium  # only needed for /v1/render-extract
cp .env.example .env                 # DEMO_MODE=true works out of the box
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

In demo mode, each HTTP 402 JSON body includes `demo_preimage`. Use it as `<preimage>` to test the full payment flow without real sats.

### Example: single-use L402 call

```bash
# 1. Call without Authorization. On a fresh IP the first 5 calls are free.
curl -s -X POST http://127.0.0.1:8000/v1/clean-markdown \
  -H 'Content-Type: application/json' \
  -d '{"url":"https://example.com/article"}'

# 2. When the free tier is used up you receive HTTP 402 with macaroon, invoice and
#    payment_hash. Pay the BOLT-11 invoice and keep the 64-hex preimage, then:
curl -s -X POST http://127.0.0.1:8000/v1/clean-markdown \
  -H 'Content-Type: application/json' \
  -H 'Authorization: L402 <macaroon>:<preimage>' \
  -d '{"url":"https://example.com/article"}'
```

### Example: web search and rendered extraction

```bash
curl -s -X POST http://127.0.0.1:8000/v1/web-search \
  -H 'Content-Type: application/json' \
  -d '{"query":"bitcoin lightning l402 api","max_results":5}'

curl -s -X POST http://127.0.0.1:8000/v1/render-extract \
  -H 'Content-Type: application/json' \
  -d '{"url":"https://example.com/app","selectors":{"price":".price","titles":["h2.title"]}}'
```

`selectors` maps an output key to a CSS selector (first match, or `null`) or a list of selectors (every match, in order). At most 20 keys, 200 characters per selector, validated before payment.

### Example: prepaid credit (multi-use macaroon)

```bash
# 1. Request a top-up invoice (100, 500 or 5000 sats)
curl -s -X POST http://127.0.0.1:8000/v1/topup \
  -H 'Content-Type: application/json' \
  -d '{"amount_sats":100}'

# 2. Pay the invoice and activate the balance with the top-up macaroon
curl -s -X POST http://127.0.0.1:8000/v1/topup \
  -H 'Content-Type: application/json' \
  -H 'Authorization: L402 <topup-macaroon>:<preimage>' \
  -d '{"amount_sats":100}'

# 3. Use the same Authorization header on any paid endpoint.
#    Each successful call deducts the endpoint price.
curl -s -X POST http://127.0.0.1:8000/v1/web-search \
  -H 'Content-Type: application/json' \
  -H 'Authorization: L402 <topup-macaroon>:<preimage>' \
  -d '{"query":"l402 protocol"}'
```

Responses that spend prepaid credit include `X-L402-Balance-Remaining`. A top-up response includes `X-L402-Balance-Remaining` and, when the invoice was just activated, `X-L402-Paid-Sats`.

## Quick Integration Examples

Ready-to-use examples are in [`examples/`](examples/):

- [`examples/python_prepaid_agent.py`](examples/python_prepaid_agent.py): a compact standard-library Python agent that calls `POST /v1/web-search` and `POST /v1/render-extract` using the free tier first, then handles HTTP 402 automatically: it buys prepaid credit with `POST /v1/topup`, activates the macaroon and retries with `Authorization: L402 <macaroon>:<preimage>`. In demo mode it uses `demo_preimage`; for real sats set `L402_NWC_URL` to a Nostr Wallet Connect string (optional NWC support uses `nostr-sdk` from `requirements.txt`).

  ```bash
  L402_API_BASE_URL=http://127.0.0.1:8000 python examples/python_prepaid_agent.py
  L402_SKIP_FREE_TIER=1 python examples/python_prepaid_agent.py  # exercise the top-up path now
  ```

- [`examples/claude_cursor_mcp.json`](examples/claude_cursor_mcp.json): a ready-to-paste stdio MCP configuration (`type: "stdio"` in the `mcpServers` shape) for Claude Desktop (`claude_desktop_config.json`), the MCP client (`.mcp.json`) and Cursor (`.cursor/mcp.json`). Replace `/absolute/path/to/satsforge-l402-api` with your clone path and set `L402_API_BASE_URL` to your API URL. In demo mode the MCP server uses `demo_preimage`; for live payments set `L402_MCP_NWC_URL` to your NWC connection string.

## Free tier

- **5 successful calls per rolling 24 hours per client IP**, shared across all paid endpoints.
- Free responses include `X-Free-Calls-Remaining`, `X-Free-Calls-Limit` and `X-Free-Calls-Reset` (seconds until a slot frees up).
- Invalid input, blocked URLs and failed upstream calls do **not** use a free call.
- When the quota is used up, the API returns HTTP 402 with `reason: free_tier_exhausted`.
- Proxy headers (`CF-Connecting-IP`, `X-Forwarded-For`, `X-Real-IP`) are trusted **only** when `TRUST_PROXY_HEADERS=true`. IPv6 addresses are canonicalized, so `2001:db8::1` and `2001:0db8:0:0:0:0:0:1` share one quota.

## Fair billing

- **Single-use token:** reserved in SQLite while the request runs and marked spent only when the response is HTTP 200. If the target fails, times out or returns an upstream error, the token stays unused until it expires.
- **Prepaid macaroon:** the endpoint price is held during the request and deducted only on HTTP 200. A failed call leaves the balance untouched.
- **Free tier:** a slot is reserved during the request and committed only on HTTP 200.
- Input validation (JSON schema, URL policy, SSRF blocklist, selector syntax) runs before any token or balance is touched.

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
  main.py            FastAPI app factory, routes, OpenAPI customisation
  config.py          Settings (environment variables)
  catalog.py         Endpoint catalog, prices and MCP tool names
  models.py          Pydantic request/response models
  request_validation.py  Shared pre-payment request validation
  security.py        validate_target(), SafeResolver, pinned SafeFetcher
  search_service.py  DuckDuckGo HTML/Lite search over the SSRF-safe fetcher
  browser_proxy.py   BrowserRequestGuard and local pinning SafeBrowserProxy
  renderer.py        Sandboxed PlaywrightRenderer and structured DOM extraction
  render_service.py  Backward-compatible re-exports
  l402.py            Macaroon challenges, parsing and settlement checks
  billing.py         Settle-on-HTTP-200 / release-otherwise finalizer
  middleware.py      L402 paywall middleware and 402 challenge bodies
  http_guards.py     Security headers, rate limiting and body size limits
  eur.py             Live BTC/EUR converter (Kraken, CoinGecko, fallback)
  state_store.py     SQLite StateStore (WAL, BEGIN IMMEDIATE)
  cli.py             Revenue CLI report
  revenue.py         Backward-compatible re-exports
  discovery.py       llms.txt, OpenAPI description, ai-plugin and MCP manifests
  markdown_service.py, metadata_service.py, dns_ssl_service.py, lightning.py
mcp_server.py        MCP stdio server and L402 client (five tools)
seccomp-chrome.json  Seccomp profile for the Docker deployment
```

## Storage and concurrency

All durable state lives in one SQLite database (`STATE_DB_PATH`, default `data/api_state.db`):

- `tokens`: single-use token reservations and spent tokens
- `prepaid_macaroons`, `prepaid_locks`, `prepaid_holds`, `prepaid_charges`: prepaid balances, activation locks, in-flight holds and charges
- `free_calls`: rolling-window free-tier usage per client IP
- `payments`: settled revenue for single-use and top-up payments
- `meta`: the milestone flag

The database uses **WAL mode** (`PRAGMA journal_mode=WAL`) and every write runs in a `BEGIN IMMEDIATE` transaction, so the write lock is taken before any read. Two workers cannot spend the same token or overdraft the same prepaid balance. All SQL uses `?` placeholders.

Preimages, secrets and raw request headers are never stored or logged. Only payment hashes, amounts, endpoints and timestamps go to the database.

## Security model

- **SSRF protection:** only public `http`/`https` URLs on ports 80 and 443. Localhost, loopback, private, link-local, multicast and reserved IPs are blocked, including cloud metadata (`169.254.169.254`). Every redirect is re-validated and DNS answers are pinned to the validated IP.
- **Browser isolation (`render-extract`):** each request starts a fresh sandboxed headless Chromium (`chromium_sandbox=True`) with a 256 MB V8 heap cap and a 20 s timeout. **All** browser traffic goes through a local validating proxy that re-resolves each host and connects only to validated public IPs on 80/443. A Playwright route guard checks every document, sub-resource, XHR/fetch and redirect; WebSockets, WebRTC (UDP) and `file://` are blocked. The final URL is validated again before extraction.
- **Web search:** queries are sent to DuckDuckGo HTML/Lite through the SSRF-safe fetcher. Control characters are rejected, `uddg` redirect links are decoded, and every result URL is validated and dropped if private or non-http(s).
- **Macaroons:** HMAC-signed, bound to one endpoint, price and expiry. Prepaid macaroons bind `kind=prepaid`, payment id and hash, amount, `resource=prepaid` and both token and invoice expiry. Forged caveats fail signature verification.
- **Request limits:** 1 MiB body limit, 60 requests / 60 s per IP rate limit, strict JSON schemas with `additionalProperties: false`.
- **Docker:** non-root user, read-only root filesystem, all Linux capabilities dropped, `no-new-privileges`, no published host ports, explicit environment allowlist.

## MCP server

`mcp_server.py` exposes five tools over stdio: `web_search`, `render_extract`, `clean_markdown`, `extract_metadata` and `dns_ssl_audit`. It validates tool input locally, handles HTTP 402 automatically and never pays above `L402_MCP_MAX_PRICE_SATS`.

Ready-to-paste MCP client configuration for Claude Desktop (`claude_desktop_config.json`), the MCP client (`.mcp.json`) and Cursor (`.cursor/mcp.json`): [`examples/claude_cursor_mcp.json`](examples/claude_cursor_mcp.json).

In demo mode the client uses `demo_preimage` from the 402 response. For real payments set `L402_MCP_NWC_URL` to a Nostr Wallet Connect string.

## Docker

```bash
cp .env.example .env
# Edit .env: set PUBLIC_BASE_URL, CLOUDFLARED_TUNNEL_TOKEN, and wallet settings for production.
docker compose up -d --build
```

The image installs Playwright and Chromium with its system libraries. The Compose stack runs the API behind a remotely managed Cloudflare Tunnel with no published ports, `mem_limit: 768m`, `pids_limit: 256` and a read-only filesystem. SQLite data lives in the `api_data` volume.

Chromium's sandbox uses unprivileged user namespaces. Docker's default seccomp profile blocks `clone(CLONE_NEWUSER)`, so the repository ships `seccomp-chrome.json`: a minimal hardening profile for x86_64 and aarch64 hosts that allows user namespaces for the sandbox and denies high-risk syscalls (ptrace, bpf, kernel module loading, swap, reboot, clock changes, keyrings, io_uring, userfaultfd, ...). `chroot`, `mount` and `pivot_root` stay allowed because Chromium's namespace sandbox needs them inside its own user namespace; `cap_drop: ALL` and `no-new-privileges` still deny them to the container itself. The stack keeps `cap_drop: ALL`, `no-new-privileges`, a read-only root filesystem and non-root uid 10001. The host kernel must allow unprivileged user namespaces (`kernel.unprivileged_userns_clone=1` on Debian/Ubuntu, usually the default). If the browser cannot start, `/v1/render-extract` returns HTTP 503 `render_unavailable`; the other endpoints keep working. The container health check comes from the image `HEALTHCHECK` in the `Dockerfile`.

## Configuration

See `.env.example` for every variable. Key settings:

| Variable | Default | Purpose |
| --- | --- | --- |
| `DEMO_MODE` | `true` | Simulated payments with a fixed demo preimage |
| `PUBLIC_BASE_URL` | `http://localhost:8000` | Public URL used in discovery documents and challenges |
| `STATE_DB_PATH` | `data/api_state.db` | SQLite state database |
| `FREE_CALLS_PER_WINDOW` | `5` | Free calls per IP per rolling window (`0` disables the free tier) |
| `FREE_TIER_WINDOW_SECONDS` | `86400` | Free-tier window length |
| `PREPAID_MACAROON_EXPIRY_SECONDS` | `2592000` | Prepaid macaroon lifetime (30 days) |
| `REVENUE_GOAL_EUR` | `15.00` | Level 1 revenue goal in euro |
| `FALLBACK_BTC_EUR_RATE` | `75000` | Offline BTC/EUR rate |
| `BTC_EUR_CACHE_SECONDS` | `900` | Ticker cache lifetime |
| `TRUST_PROXY_HEADERS` | `false` | Trust proxy IP headers (enable only behind a trusted proxy) |
| `RENDER_TIMEOUT_SECONDS` | `20` | Max render time (3–60) |
| `RENDER_WAIT_UNTIL` | `networkidle` | `domcontentloaded`, `load` or `networkidle` |
| `RENDER_MAX_HTML_BYTES` | `2000000` | Max rendered HTML size |
| `SEARCH_BACKEND` | `duckduckgo_lite` | Primary DuckDuckGo endpoint (`duckduckgo_lite` or `duckduckgo_html`); the other endpoint is tried when the primary page is not recognized |

## Tests

```bash
pip install -r requirements-dev.txt
pytest -q
```

The test suite covers the payment flow, free tier, prepaid credit, fair billing, EUR converter, milestone, render/search services and a Red Team section: browser SSRF and sandbox checks, search injection fuzzing, concurrent double-spend attempts, free-tier bypass attempts, macaroon and top-up tampering, SQL injection and secret leakage.

Tests use fakes for the Lightning backend, fetcher, renderer and price tickers, so they run fully offline. Real Chromium rendering, live DuckDuckGo responses and live Kraken/CoinGecko ticker calls are not exercised by the tests; verify them on the target host with a manual smoke check before deploying.

## Limitations

- `/v1/clean-markdown`, `/v1/extract-metadata` and `/v1/web-search` do not execute JavaScript; use `/v1/render-extract` for client-side rendered pages.
- Web search depends on DuckDuckGo. The default backend is Lite because the HTML endpoint often answers with a bot challenge. When a result page is not recognized, the service tries the other DuckDuckGo endpoint. If both fail or change their markup, `/v1/web-search` returns HTTP 502 `search_upstream_failed` and does not charge.
- Each render starts a fresh browser process. Throughput is bounded by CPU and memory, not by concurrency tricks.
- The in-memory rate limiter is per process; the Docker command uses one worker. Token, prepaid, free-tier and revenue state is in SQLite and safe across workers.

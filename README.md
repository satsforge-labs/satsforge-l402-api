# L402 Web Tools API

[![Version 1.1.3](https://img.shields.io/badge/version-1.1.3-f7931a.svg)](CHANGELOG.md)

Pay-per-call web tools for AI agents, paid with Bitcoin Lightning via L402 (HTTP 402) or prepaid credit.
Live deployment: `https://satsforge.tail55ceab.ts.net` (permanent Tailscale Funnel URL, set by `PUBLIC_BASE_URL`).

Free discovery routes need no authentication. Every paid endpoint requires `Authorization: L402 <macaroon>:<preimage>`.

## Recommended bundle: 5,000 sats

`POST /v1/topup` gives one multi-use macaroon for 5,000, 500 or 100 sats. The recommended 5,000-sat bundle pays for:
1,000 metadata calls (5 sats), 500 clean-markdown calls (10 sats), 333 DNS/TLS audits (15 sats),
250 web searches (20 sats) or 142 JS-renders (35 sats). Prices stay fixed at 5, 10, 15, 20 and 35 sats.

Open `GET /topup` to pick an amount, scan the Lightning QR code and copy a ready-to-use `Authorization` header,
`curl` command and MCP config. The page loads no external scripts, fonts or trackers.

## Paid endpoints

| Endpoint | Price | Returns |
| --- | --- | --- |
| `POST /v1/extract-metadata` | 5 sats | Title, language, canonical URL, OpenGraph, JSON-LD and external links |
| `POST /v1/clean-markdown` | 10 sats | Clean Markdown, title and word count |
| `POST /v1/dns-ssl-audit` | 15 sats | DNS records, SPF, DMARC, TLS certificate, findings and score |
| `POST /v1/web-search` | 20 sats | Ranked live results: title, URL, snippet and rank |
| `POST /v1/render-extract` | 35 sats | Rendered Markdown, metadata and optional structured JSON from `selectors` |

`selectors` accepts at most 10 keys and 5 selectors per key; strings are capped at 200 characters.

Free routes: `GET /` (also `HEAD`), `GET /healthz`, `GET /llms.txt`, `GET /robots.txt`, `GET /openapi.json`,
`GET /pricing`, `GET /api/pricing`, `GET /v1/models`, `GET /v1/topup`, `GET /favicon.ico`, `GET /docs`, `GET /redoc`,
`GET /about`, `GET /economics`, `GET /terms`, `GET /privacy`, `GET /legal`, and the discovery manifests:
`/.well-known/ai-plugin.json`, `/.well-known/mcp.json` (aliases `/mcp.json`, `/.mcp.json`),
`/.well-known/mcp/server-card.json`, `/.well-known/agent.json` (alias `/.well-known/agent-card.json`),
`/.well-known/x402` (aliases `/.well-known/x402.json`, `/.well-known/l402.json`).

## Free tier

Every client IP gets 5 free light calls (shared across metadata, Markdown, search and DNS/TLS) and
1 free render-extract call per 24 hours. IPv4 is grouped by `/32`, IPv6 by `/48`. Global caps:
250 free calls per 24 hours, 50 free web searches per 24 hours and 3 free calls per hour per target domain.
An empty `User-Agent` or a scripting agent (`curl/`, `python-requests/`, `go-http-client/`, `wget/`) skips
the free tier and gets HTTP 402 directly. Free responses include `X-Free-Calls-Remaining`,
`X-Free-Calls-Limit` and `X-Free-Calls-Reset`. Invalid input and failed upstream calls do not consume a slot.

## Paying

Single-use L402: call a paid endpoint without `Authorization` to get HTTP 402 with `WWW-Authenticate`,
`macaroon`, `invoice`, `payment_hash`, `price_sats` and `expires_at`. Pay the BOLT-11 invoice, then retry with
`Authorization: L402 <macaroon>:<preimage>`. Each token works once and expires with its invoice.

Prepaid credit: `POST /v1/topup` with `{"amount_sats": 5000}` returns a top-up macaroon and invoice. Pay it and
repeat the request with `Authorization: L402 <topup-macaroon>:<preimage>` to activate the balance. Use the same
header on any paid endpoint; every HTTP 200 deducts that endpoint's price and returns `X-L402-Balance-Remaining`.
A top-up activation also returns `X-L402-Paid-Sats`. Full buyer flow: `GET /topup`.
Open invoices for the same IP, endpoint and amount are reused for 300 seconds; invoice creation is capped at
3 open invoices per IP, 6 per IP per hour and 30 per hour globally (HTTP 429 above the cap).

Fair billing: tokens and prepaid balances are reserved during the request and charged only on HTTP 200.
Failed upstream calls leave the token or balance untouched. Single-use tokens return `X-L402-Paid-Sats` on success.

## MCP server

One-command start from a clone (Python 3.11+; the Docker image uses Python 3.14; run `pip install -r requirements.txt` once):

```bash
L402_API_BASE_URL=https://satsforge.tail55ceab.ts.net python mcp_server.py
```

Five tools over stdio: `web_search`, `render_extract`, `clean_markdown`, `extract_metadata`, `dns_ssl_audit`.
Set `L402_MCP_NWC_URL` for automatic Lightning payments, or set `L402_MCP_AUTHORIZATION` to an active
`L402 <macaroon>:<preimage>` from `/topup` to spend prepaid credit. Before paying, the client verifies the
BOLT-11 invoice with a custom BIP-0173 Bech32 checksum decoder, checks the amount against the price and caps
(`L402_MCP_MAX_PRICE_SATS`, `L402_MCP_MAX_SESSION_SATS`), and never follows redirects.
Config templates: [`examples/claude_cursor_mcp.json`](examples/claude_cursor_mcp.json).

## More examples

- [`examples/python_prepaid_agent.py`](examples/python_prepaid_agent.py): HTTPS-only `httpx` agent with the shared
  BOLT-11 parser and spend cap. It uses the free tier first, buys a 5,000-sat bundle on HTTP 402 and reuses the macaroon.
  Run: `python examples/python_prepaid_agent.py`.

## Web search sources

`SEARCH_BACKEND=auto` tries Tavily, then Brave Search, then DuckDuckGo Lite, then DuckDuckGo HTML.
Tavily and Brave are used only when `TAVILY_API_KEY` / `BRAVE_SEARCH_API_KEY` are set; on a 429, 5xx, timeout or
bot challenge the next source is tried. With no keys, search depends on DuckDuckGo and can return HTTP 502
`search_upstream_failed` without charge. Set a key for reliable datacenter search.

## Economics and policies

Revenue and anonymous funnel counters (free calls, 402 challenges, top-up invoices, activations, paid calls and
revenue per endpoint, no IPs) are public on `/` and `/economics`. The Level 1 goal is EUR 15.00
(`goal_purpose`: infrastructure self-sustenance threshold for VPS + domain) with an `X-Revenue-Milestone` header
when crossed. `/economics` lists the cost model (EUR 0.00/month today, domain EUR 10-15/year, VPS EUR 3-6/month)
and the cash rule: EUR 15.00 net revenue starts the domain + one-month VPS test; recurring monthly costs only at
>= EUR 10.00/month recurring net revenue; no annual contracts without 12 months of cash coverage.
Policies: `/terms`, `/privacy` (zero signup, no tracking cookies, no permanent IP storage, IP buckets kept only for
their free-tier/invoice window) and `/legal` (fair billing and refunds). Contact: GitHub Issues
`https://github.com/satsforge-labs/satsforge-l402-api/issues`.

## Security and limits

- Outbound fetches allow only public `http`/`https` URLs on ports 80 and 443; every DNS answer and redirect is
  validated and pinned, with one hard deadline over DNS, connect, redirects and body. HTML parsing runs in a
  bounded process pool (2 workers, 4.0 s deadline, 1.5 MB input). JSON-LD is capped at 32 levels and 256 KB blocks.
- `render-extract` uses a pooled sandboxed headless Chromium with isolated contexts, a per-session proxy byte cap,
  a 256 MB JS heap, worker/SharedWorker/WebRTC/WebSocket blocks and a fail-closed CDP DOM size check before
  `page.content()`.
- Proxy headers are used only when `TRUST_PROXY_HEADERS=true` and the socket peer is loopback/private. The single
  configured `TRUSTED_PROXY_HEADER` is read and `X-Forwarded-For` uses the hop at `TRUSTED_PROXY_HOPS` from the
  right. Tailscale CGNAT hops (`100.64.0.0/10`) are skipped only behind a local/private peer.
- HSTS (`max-age=63072000; includeSubDomains; preload`) is sent on HTTPS responses; every response carries
  `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy` and `Permissions-Policy`; `/v1/*` and 402 responses
  use `Cache-Control: no-store`. Body limit is 1 MiB; default rate limit is 60 requests per 60 seconds per IP.
- State lives in SQLite in WAL mode with `BEGIN IMMEDIATE` transactions. Preimages, wallet secrets and raw request
  headers are never stored or logged; Uvicorn access logging is disabled. Docker runs as non-root with a read-only
  root filesystem, dropped capabilities, `no-new-privileges`, `noexec,nosuid,nodev` mounts and the default-deny
  `SCMP_ACT_ERRNO` allowlist in `seccomp-chrome.json`.

## Run locally and tests

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

`DEMO_MODE=true` returns a `demo_preimage` in each 402 body so the full payment flow can be tested without sats.
Production uses `docker compose up -d --build` behind Tailscale Funnel on a loopback-only published port.
See `.env.example` for all settings. Tests: `pip install -r requirements-dev.txt && pytest -q`. The suite includes
adversarial Red Team checks and uses local fakes for Lightning, fetchers, search and Chromium, so live Playwright
rendering, real wallets and live search providers are verified only on a deployed host.

## Limitations

- `clean-markdown`, `extract-metadata` and `web-search` do not execute JavaScript; use `render-extract` for SPAs.
- `render-extract` throughput is bounded by `RENDER_MAX_CONCURRENCY` (default 2) and the 768 MB container memory cap.
- The in-memory rate limiter is per process; the Docker image runs one worker.

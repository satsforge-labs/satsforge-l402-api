# L402 Web Tools API

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-satsforge-labs-satsforge-l402-api-aabd6783/badge.svg)](https://www.tensorblock.co/mcp/servers/github-satsforge-labs-satsforge-l402-api-aabd6783) [![Version 1.1.5](https://img.shields.io/badge/version-1.1.5-f7931a.svg)](CHANGELOG.md)

Pay-per-call web tools for AI agents, paid with Bitcoin Lightning via L402 (HTTP 402) or prepaid credit. Live deployment: `https://satsforge.tail55ceab.ts.net` (permanent Tailscale Funnel URL from `PUBLIC_BASE_URL`).

Free discovery routes need no authentication. Every paid endpoint requires `Authorization: L402 <macaroon>:<preimage>`.

## Recommended bundle: 5,000 sats

`POST /v1/topup` gives one multi-use macaroon for 5,000, 500 or 100 sats. The recommended 5,000-sat bundle pays for 1,000 metadata calls (5 sats), 500 clean-markdown calls (10 sats), 333 DNS/TLS audits (15 sats), 250 web searches (20 sats) or 142 JS-renders (35 sats). Prices stay fixed at 5, 10, 15, 20 and 35 sats.

`GET /topup` has a 1-Minute Agent Quickstart, an inline SVG QR code, one-click copy for the `Authorization` header, a `curl` command and MCP/A2A/Python snippets under a strict SHA-256 CSP. It loads no external scripts, fonts or trackers.

## Paid endpoints

| Endpoint | Price | Returns |
| --- | --- | --- |
| `POST /v1/extract-metadata` | 5 sats | Title, language, canonical URL, OpenGraph, JSON-LD and external links |
| `POST /v1/clean-markdown` | 10 sats | Clean Markdown, title and word count |
| `POST /v1/dns-ssl-audit` | 15 sats | DNS records, SPF, DMARC, TLS certificate, findings and score |
| `POST /v1/web-search` | 20 sats | Ranked live results: title, URL, snippet and rank |
| `POST /v1/render-extract` | 35 sats | Rendered Markdown, metadata and optional structured JSON from `selectors` |

`selectors` on `/v1/render-extract` accepts at most 5 keys and 3 selectors per key (15 total); strings are capped at 200 characters, each selector is limited to 6 combinator segments and 3 attribute brackets, and nested `:has()` / `:not()` pseudo-selectors are rejected.

Free routes: `GET /` (also `HEAD`), `GET /healthz`, `GET /llms.txt`, `GET /robots.txt`, `GET /sitemap.xml`, `GET /contact`, `GET /openapi.json`, `GET /pricing` (`/api/pricing`), `GET /v1/models`, `GET /v1/topup`, `GET /favicon.ico`, `GET /docs`, `GET /redoc`, `GET /about`, `GET /economics`, `GET /terms`, `GET /privacy`, `GET /legal`, and the discovery manifests `/.well-known/ai-plugin.json`, `/.well-known/mcp.json` (aliases `/mcp.json`, `/.mcp.json`), `/.well-known/mcp/server-card.json`, `/.well-known/agent.json` (alias `/.well-known/agent-card.json`) and `/.well-known/x402` (aliases `/.well-known/x402.json`, `/.well-known/l402.json`).

## Free tier

Every client network gets 5 free light calls (shared across metadata, Markdown, search and DNS/TLS) per 24 hours. IPv4 networks are grouped by `/24`, IPv6 by `/48`. `/v1/render-extract` is always paid. Global caps: 250 free calls and 50 free web searches per 24 hours, and 3 free calls per hour per target domain. Identical `(endpoint, target)` requests are capped at 5 per minute globally; more than 10 schema errors from one network in 60 seconds trigger an escalating HTTP 429 cooldown. An empty `User-Agent` or a scripting agent (`curl/`, `python-requests/`, `go-http-client/`, `wget/`) skips the free tier and gets HTTP 402 directly. Free responses include `X-Free-Calls-Remaining`, `X-Free-Calls-Limit` and `X-Free-Calls-Reset`; calls four and five also send `X-L402-Topup-Hint` pointing at `/v1/topup` and add a `_billing` object to the JSON body (or A2A task artifact `data`) with tier, remaining calls, reset time, the 5,000-sat bundle breakdown and `quick_topup`. Free web searches use DuckDuckGo only so paid provider credits stay reserved for paid calls. More than 5 upstream HTTP 502/504 responses from one network in 10 minutes trigger an HTTP 429 cooldown (15 seconds up to 300 seconds). Invalid input and failed upstream calls consume no slot.

## Paying

Single-use L402: call a paid endpoint without `Authorization` to get HTTP 402 with `WWW-Authenticate`, `macaroon`, `invoice`, `payment_hash`, `price_sats`, `expires_at` and a directly executable `quick_topup` action (`POST /v1/topup`, `{"amount_sats": 5000}`; up to 1,000 calls without one Lightning invoice per call). Pay the BOLT-11 invoice, then retry with `Authorization: L402 <macaroon>:<preimage>`. Each token works once and expires with its invoice. Verification is local: `SHA256(preimage) == payment_hash`. All rejected L402 credentials get the same HTTP 401 response.

Prepaid credit: `POST /v1/topup` with `{"amount_sats": 5000}` returns a top-up macaroon and invoice. Pay it and repeat the request with `Authorization: L402 <topup-macaroon>:<preimage>` to activate the balance. Use the same header on any paid endpoint; every HTTP 200 deducts that endpoint's price and returns `X-L402-Balance-Remaining`. Activation also returns `X-L402-Paid-Sats`. Full buyer flow: `GET /topup`. At most 2 requests per prepaid macaroon run at the same time; a single-use token rejects a concurrent duplicate with HTTP 401. Open invoices for the same client network, endpoint and amount are reused for 300 seconds; invoice slots are reserved atomically in SQLite before the Lightning call, stale pending slots are purged after 30 seconds and failed invoice creation removes its slot. Invoice creation is capped at 3 open invoices per client network, 6 per client network per hour and 30 per hour globally (HTTP 429 above the cap).

Key rotation: comma-separated verify-only keys in `L402_PREVIOUS_SECRET_KEYS` and revoked 8-hex key ids in `L402_REVOKED_KEY_IDS`; existing prepaid macaroons keep working during rotation. Optional LNbits (`LNBITS_URL` plus `LNBITS_API_KEY` or `LNBITS_INVOICE_KEY`) acts as backup for Alby NWC; after 3 consecutive NWC invoice failures a 60-second circuit breaker returns HTTP 503 with `Retry-After: 30` for new invoices while prepaid balances keep working.

Fair billing: tokens and prepaid balances are reserved during the request and charged only on HTTP 200. Failed
upstream calls leave the token or balance untouched. Single-use tokens return `X-L402-Paid-Sats` on success.

## A2A JSON-RPC 2.0 bridge

`POST /a2a` and `POST /v1/message:send` accept JSON-RPC 2.0 envelopes with method `message/send`, `tasks/send`, `tools/call` or a direct tool name. DataPart is `{"kind":"data","data":{"tool":"clean_markdown","url":"..."}}` (legacy `type` alias and omitted `kind` are accepted); TextPart `text` is that inner payload object as a JSON string. Requests route through the same five services, free tier, Fair Billing, validators and L402 middleware as `/v1/*`; prices stay 5/10/15/20/35 sats and `render_extract` is always paid. HTTP 402 keeps `WWW-Authenticate: L402 macaroon="...", invoice="..."` and returns a JSON-RPC error `-32002` with `macaroon`, `invoice`, `price_sats`, `topup` (5,000 sats recommended, `/topup`), `quick_topup` and `payment_options`; retry the same request with `Authorization: L402 <macaroon>:<preimage>`. `/.well-known/agent.json` (alias `/.well-known/agent-card.json`) points `url` at `/a2a` and lists `/v1/message:send` and `/v1/topup` plus all five skills.

## MCP server

One-command start from a clone (Python 3.11+; the Docker image uses Python 3.14; run `pip install -r requirements.txt` once):

```bash
L402_API_BASE_URL=https://satsforge.tail55ceab.ts.net python mcp_server.py
```

Five tools over stdio: `web_search`, `render_extract`, `clean_markdown`, `extract_metadata`, `dns_ssl_audit`. Set
`L402_MCP_NWC_URL` for automatic Lightning payments, or set `L402_MCP_AUTHORIZATION` to an active
`L402 <macaroon>:<preimage>` from `/topup` to spend prepaid credit. Before paying, the client verifies the BOLT-11
invoice with a custom BIP-0173 Bech32 checksum decoder, checks the amount against the price and caps
(`L402_MCP_MAX_PRICE_SATS`, `L402_MCP_MAX_SESSION_SATS`), and never follows redirects. Config template:
[`examples/claude_cursor_mcp.json`](examples/claude_cursor_mcp.json). Glama listing: [satsforge-labs/satsforge-l402-api](https://glama.ai/mcp/servers/satsforge-labs/satsforge-l402-api).

## Reference agents

All agents share [`examples/l402_client.py`](examples/l402_client.py): HTTPS-only `httpx` with `follow_redirects=False`,
local BOLT-11 Bech32 validation and a session spend cap. They use the free tier first, buy the 5,000-sat bundle on
HTTP 402 when prepaid credit is needed and reuse the macaroon.

- [`examples/python_prepaid_agent.py`](examples/python_prepaid_agent.py): basic prepaid agent using search and render.
- [`examples/domain_security_auditor.py`](examples/domain_security_auditor.py): TLS, SPF and DMARC audit via `/v1/dns-ssl-audit`.
- [`examples/competitor_changelog_monitor.py`](examples/competitor_changelog_monitor.py): Markdown diffs and metadata via `/v1/clean-markdown` and `/v1/extract-metadata`.
- [`examples/live_research_brief.py`](examples/live_research_brief.py): search results plus page excerpts via `/v1/web-search` and `/v1/clean-markdown`.
- [`examples/js_page_extractor.py`](examples/js_page_extractor.py): structured extraction from JS/SPA pages via `/v1/render-extract`.

## Web search sources

`SEARCH_BACKEND=auto` tries Tavily, then Brave Search, then DuckDuckGo Lite, then DuckDuckGo HTML. Tavily and Brave
are used only when `TAVILY_API_KEY` / `BRAVE_SEARCH_API_KEY` are set, and free-tier searches skip both paid
providers and query DuckDuckGo only; on a 429, 5xx, timeout or bot challenge the next source is tried. Titles and
snippets are sanitized before truncation. With no keys, search depends on DuckDuckGo and can return HTTP 502
`search_upstream_failed` without charge. Set a key for reliable datacenter search.

## Economics and policies

Anonymous funnel counters (free calls, 402 challenges, first paid calls, top-up invoices, activations, paid calls,
revenue per endpoint and prepaid concentration, no IPs) are local CLI output (`python -m app.revenue`), with a compact
last-24-hours and total view via `python -m app.revenue --digest`; the report separates active prepaid liability from
expired breakage. no public `/metrics` endpoint exists. Public counters
remain on `/` and `/economics`. The Level 1 goal is EUR 15.00 (`goal_purpose`: infrastructure self-sustenance for VPS +
domain) with an `X-Revenue-Milestone` header when crossed. `/economics` lists the cost model (EUR 0.00/month today,
domain EUR 10-15/year, VPS EUR 3-6/month) and the cash rule: EUR 15.00 net revenue starts the domain + one-month VPS
test; recurring monthly costs only at >= EUR 10.00/month recurring net revenue; no annual contracts without 12 months
of cash coverage. Policies: `/terms`, `/privacy` (zero signup, no tracking cookies, no permanent IP storage; request
logs carry only the IPv4 `/24` or IPv6 `/48` bucket and skip successful `GET /healthz`) and `/legal` (fair billing and
refunds). Contact: `/contact` or `https://github.com/satsforge-labs/satsforge-l402-api/issues`. Security reporting
starts at `/legal`; the XML sitemap is at `/sitemap.xml`.

## Security and limits

- Outbound fetches allow only public `http`/`https` URLs on ports 80 and 443, at most 3 redirects, a 20:1
  decompression ratio cap and a total deadline. Every DNS answer is validated and pinned; NAT64 prefixes
  (`64:ff9b::/96` and `64:ff9b:1::/48`) are always blocked. HTML parsing runs in a
  bounded process pool (2 workers, 4.0 s deadline, 1.5 MB input; fetch and render downloads abort at 1,500,000 bytes).
  URLs and domains are NFC-normalized; mixed-script IDNs, homographs and control characters are rejected. Scraped
  Markdown and metadata strip HTML comments, zero-width and bidi characters, hidden DOM nodes (including `opacity:0`
  and transparent text) and fake tool/system delimiters (including bracket role tags and XML-style context/instruction
  tags).
- `render-extract` uses a pooled sandboxed headless Chromium with isolated contexts, a 6-second deadline, at most 2
  parallel renders, a 2-second queue timeout (HTTP 503 + `Retry-After: 5`, no charge), a 15 MB per-session proxy byte
  cap, a 256 KiB outbound request cap (`RENDER_MAX_OUTBOUND_BYTES`), a 256 MB JS heap, image/media/font aborts, blocked
  `blob:`/`filesystem:`/`javascript:`/`mailto:`/`tel:` schemes, window.open/popup creation, worker/SharedWorker/WebRTC/
  WebSocket/sendBeacon/prefetch blocks and a fail-closed CDP `page.content()` DOM size check (1,500,000 bytes). Every
  Chromium request, including loopback, passes through the validating proxy without a proxy bypass list. The request
  guard pins each validated public `(host, port)` IP and the proxy connects to that IP without a second DNS lookup;
  `Alt-Svc` response headers are stripped. Timed-out extraction workers are killed immediately. The browser recycles
  after 25 renders.
- Proxy headers are used only when `TRUST_PROXY_HEADERS=true` and the socket peer is loopback/private. The single
  configured `TRUSTED_PROXY_HEADER` is read and `X-Forwarded-For` uses the hop at `TRUSTED_PROXY_HOPS` from the right.
  Tailscale CGNAT hops (`100.64.0.0/10`) are skipped only behind a local/private peer.
- Responses carry a strict CSP (API: `default-src 'none'`; HTML pages: no inline scripts except a SHA-256 hash on
  `/topup`; `GET /` serves a script-free HTML landing page for browsers with no external assets or trackers), HSTS on
  HTTPS, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy` and `Permissions-Policy`;
  `/v1/*`, `/a2a`, `/v1/message:send` and 402 responses use `Cache-Control: no-store`. Request models, the A2A
  envelope and tool arguments forbid unknown fields and duplicate JSON keys; null bytes and control characters are
  rejected. A2A invalid requests share the fuzzing cooldown, and output is sanitized for indirect prompt injection.
  Unexpected errors return `{"error": "internal_error", "request_id": "..."}`.
- State lives in shared SQLite in WAL mode with `BEGIN IMMEDIATE` transactions, including the rate limiter and free
  tier. Startup runs `PRAGMA quick_check`, takes a verified hot-backup into `data/backups/` and repeats every 6 hours
  (last 14 kept). `/healthz` also runs `PRAGMA quick_check`. Preimages, wallet secrets and raw request headers are
  never stored or logged; Uvicorn access logging is disabled. Docker runs as non-root with a read-only root
  filesystem, dropped capabilities, `no-new-privileges`, `noexec,nosuid,nodev` mounts and the default-deny
  `SCMP_ACT_ERRNO` allowlist in `seccomp-chrome.json`.
- Pushing to `main` runs `pytest` in GitHub Actions; `Publish to MCP Registry` runs only on `v*` tags or manual dispatch.

## Run locally and tests

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

`DEMO_MODE=true` returns a `demo_preimage` in each 402 body so the full payment flow can be tested without sats. Production uses `docker compose up -d --build` behind Tailscale Funnel on a loopback-only published port. See `.env.example` for all settings. Tests: `pip install -r requirements-dev.txt && pytest -q`. The suite includes Red Team and AI-adversary regression checks (`tests/`) and uses local fakes for Lightning, fetchers, search and Chromium, so live Playwright rendering, real wallets and live search providers are verified in the Docker smoke test.

## Limitations

- `clean-markdown`, `extract-metadata` and `web-search` do not execute JavaScript; use `render-extract` for SPAs.
- `render-extract` throughput is bounded by 2 parallel renders and the 768 MB container memory cap.
- Scraped content is sanitized, but treat it as untrusted input in downstream prompts.

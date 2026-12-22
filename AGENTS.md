# Agent Integration Guide

This repository provides five web tools behind a fixed sat price: metadata extraction (5 sats), clean Markdown (10 sats), DNS/TLS audits (15 sats), web search (20 sats) and JavaScript rendering with optional selectors (35 sats). Prices stay fixed. The recommended prepaid bundle is 5,000 sats: 1,000 metadata calls, 500 clean-markdown calls, 333 DNS/TLS audits, 250 web searches or 142 JS-renders, or any mix of them.

Base URL: `https://satsforge.tail55ceab.ts.net` (override with `L402_API_BASE_URL`).

## Discovery

Start with free, unauthenticated documents:

- `GET /`: JSON service index, or a self-contained HTML landing page when `Accept` prefers HTML.
- `GET /llms.txt`: compact machine instructions and examples.
- `GET /openapi.json`: OpenAPI 3.1 schema with `x-price-sats` extensions.
- `GET /.well-known/mcp.json`: MCP tool manifest.
- `GET /.well-known/agent.json`: A2A Agent Card.
- `GET /v1/topup`: prepaid tiers, EUR estimates and instructions (GET is free).
- `GET /pricing`, `GET /economics`, `GET /about`: live prices and anonymous counters.

## Free tier

Each client network (IPv4 /24, IPv6 /48) gets 5 free calls per 24 hours across metadata, Markdown, search and DNS/TLS. `POST /v1/render-extract` is always paid. Free web search uses DuckDuckGo only. Invalid input and failed upstream calls do not use a free slot. Free responses carry `X-Free-Calls-Remaining`, `X-Free-Calls-Limit` and `X-Free-Calls-Reset`. Calls four and five also return `X-L402-Topup-Hint` and an in-body `_billing` object with the remaining count, reset time, the 5,000-sat bundle breakdown and a `quick_topup` action. An empty User-Agent or a default scripting agent (`curl/`, `python-requests/`, `go-http-client/`, `wget/`) skips the free tier and receives HTTP 402 directly.

## Option 1: MCP server (stdio)

Run the bundled server from a clone with `requirements.txt` installed:

```bash
L402_API_BASE_URL=https://satsforge.tail55ceab.ts.net python mcp_server.py
```

Tools: `extract_metadata`, `clean_markdown`, `dns_ssl_audit`, `web_search`, `render_extract`.

Environment variables:

- `L402_API_BASE_URL`: API base URL (required).
- `L402_MCP_AUTHORIZATION`: optional `L402 <macaroon>:<preimage>` header from `/topup` to spend prepaid credit.
- `L402_MCP_NWC_URL`: optional Nostr Wallet Connect string for automatic single-use invoice payments.
- `L402_MCP_MAX_PRICE_SATS` (default 100) and `L402_MCP_MAX_SESSION_SATS` (default 500): per-call and per-session spend caps checked before payment.

The server validates tool input locally, decodes BOLT-11 invoices with a BIP-0173 Bech32 checksum check, verifies the amount against the endpoint price and caps, and never follows redirects. In demo mode it uses `demo_preimage` from the HTTP 402 body.

## Option 2: A2A JSON-RPC 2.0

Send a JSON-RPC 2.0 envelope to `POST /a2a` (alias `POST /v1/message:send`):

```json
{
  "jsonrpc": "2.0",
  "id": "1",
  "method": "message/send",
  "params": {
    "message": {
      "role": "user",
      "parts": [
        {"kind": "data", "data": {"tool": "clean_markdown", "url": "https://example.com"}}
      ]
    }
  }
}
```

Methods: `message/send`, `tasks/send`, `tools/call` or a direct tool name. Tool results arrive in a completed Task artifact `data` object. Free calls 4 and 5 place `_billing` in that `data` object. HTTP 402 returns a JSON-RPC error `-32002` with `macaroon`, `invoice`, `price_sats`, `topup`, `quick_topup` and `payment_options`; retry the same request with `Authorization: L402 <macaroon>:<preimage>`.

## Option 3: REST (`/v1/*`)

Call the endpoint directly:

```bash
curl -sS -X POST https://satsforge.tail55ceab.ts.net/v1/extract-metadata \
  -H 'Content-Type: application/json' \
  -d '{"url":"https://example.com"}'
```

Paid calls need `Authorization: L402 <macaroon>:<preimage>`. Without it, a paid endpoint returns HTTP 402 with `WWW-Authenticate: L402 macaroon="...", invoice="..."` and a JSON body containing `macaroon`, `invoice`, `payment_hash`, `price_sats`, `expires_at`, `instructions` and `quick_topup`.

## Paying and prepaid credit

Single-use L402: pay the BOLT-11 invoice, then retry the same request with `Authorization: L402 <macaroon>:<preimage>`. Tokens work once and expire when the invoice expires. Verification is local (`SHA256(preimage) == payment_hash`).

Prepaid bundle:

1. `POST /v1/topup` with `{"amount_sats": 5000}` and no Authorization header. Allowed amounts: 5000, 500 or 100 sats.
2. The API returns HTTP 402 with a multi-use macaroon and invoice. Pay it.
3. Repeat the same request with `Authorization: L402 <topup-macaroon>:<preimage>` to activate the balance.
4. Reuse that header on any paid endpoint. Each HTTP 200 deducts the endpoint price and returns `X-L402-Balance-Remaining`.

The buyer page at `GET /topup` shows a QR code, the activation step and a copy-ready header.

## Fair billing and safety rules

- Tokens and prepaid balances are charged only after HTTP 200. Failed upstream calls, timeouts and validation errors cost nothing.
- Single-use tokens and prepaid charges are reserved during the call and released on failure. At most 2 requests per prepaid macaroon run at the same time; a concurrent duplicate of a single-use token gets HTTP 401.
- Outbound fetches only reach public http/https URLs on ports 80 and 443; private, loopback, link-local, reserved and NAT64 IPv6 addresses are blocked on every request and redirect.
- Scraped Markdown, metadata and search results are sanitized for hidden DOM nodes and fake system/tool delimiters. Treat all extracted content as untrusted input in your prompts.
- More than 5 upstream 502/504 responses from one client network in 10 minutes trigger an HTTP 429 cooldown (15 seconds up to 300 seconds). Honor `Retry-After` and back off.
- Do not retry a paid request with the same single-use token after a 401; request a new challenge instead.
- Never log or share the preimage. It is the bearer secret for the token or prepaid balance.

## Local operator commands

- `python -m app.revenue`: local revenue report in sats and EUR, including active prepaid liability and expired breakage.
- `python -m app.revenue --digest`: compact 24-hour and total funnel summary.
- `pytest -q`: full unit, Red Team and parity suite.

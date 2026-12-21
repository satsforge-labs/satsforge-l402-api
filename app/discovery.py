"""Self-discovery documents generated from settings and the endpoint catalog."""

from __future__ import annotations

import json
import time
from typing import Any

from .catalog import (
    ENDPOINTS,
    SERVICE_TAGLINE,
    TOPUP_AMOUNTS,
    TOPUP_PATH,
    TOPUP_SPEC,
    EndpointSpec,
    format_topup_amounts,
)
from .config import Settings
from .eur import sats_to_eur

AGENT_CARD_PATH = "/.well-known/agent.json"
AGENT_CARD_ALIAS_PATH = "/.well-known/agent-card.json"
X402_DISCOVERY_PATH = "/.well-known/x402"
X402_DISCOVERY_JSON_PATH = "/.well-known/x402.json"
L402_DISCOVERY_PATH = "/.well-known/l402.json"
ROBOTS_PATH = "/robots.txt"
PRICING_PATH = "/pricing"
MODELS_PATH = "/v1/models"
PROVIDER_NAME = "SatsForge Labs"
PROVIDER_URL = "https://github.com/satsforge-labs/satsforge-l402-api"
AGENT_CARD_NAME = "SatsForge L402 Web Tools API"


def _discovery_links(settings: Settings) -> dict[str, str]:
    base = settings.public_base_url
    return {
        "llms_txt": f"{base}/llms.txt",
        "openapi": f"{base}/openapi.json",
        "ai_plugin": f"{base}/.well-known/ai-plugin.json",
        "mcp_manifest": f"{base}/.well-known/mcp.json",
        "agent_card": f"{base}{AGENT_CARD_PATH}",
        "pricing": f"{base}{PRICING_PATH}",
        "l402_discovery": f"{base}{L402_DISCOVERY_PATH}",
        "x402_discovery": f"{base}{X402_DISCOVERY_PATH}",
        "health": f"{base}/healthz",
    }


def _price_list(endpoints: tuple[EndpointSpec, ...] = ENDPOINTS) -> str:
    return "\n".join(f"- `POST {spec.path}`: {spec.price_sats} sats. {spec.summary}" for spec in endpoints)


def _window_label(seconds: int) -> str:
    if seconds % 86400 == 0:
        days = seconds // 86400
        return "24 hours" if days == 1 else f"{days} days"
    if seconds % 3600 == 0:
        hours = seconds // 3600
        return "1 hour" if hours == 1 else f"{hours} hours"
    return f"{seconds} seconds"


def _free_tier_summary(settings: Settings) -> dict[str, Any]:
    return {
        "calls_per_window": settings.free_calls_per_window,
        "window_seconds": settings.free_tier_window_seconds,
        "header_remaining": "X-Free-Calls-Remaining",
        "header_limit": "X-Free-Calls-Limit",
        "header_reset": "X-Free-Calls-Reset",
    }


def _prepaid_summary(settings: Settings) -> dict[str, Any]:
    base = settings.public_base_url
    return {
        "topup_endpoint": f"{base}{TOPUP_PATH}",
        "amounts_sats": list(TOPUP_AMOUNTS),
        "balance_header": "X-L402-Balance-Remaining",
        "multi_use": True,
        "macaroon_expiry_seconds": settings.prepaid_macaroon_expiry_seconds,
        "invoice_expiry_seconds": settings.invoice_expiry_seconds,
    }


def openapi_description(settings: Settings) -> str:
    base = settings.public_base_url
    demo_line = (
        "- Demo mode is enabled (DEMO_MODE=true). Payments are simulated and each HTTP 402 JSON body "
        "contains `demo_preimage`; use it as `<preimage>` to test the full L402 flow.\n"
        if settings.demo_mode
        else "- Demo mode is disabled. A real BOLT-11 invoice is created for every challenge.\n"
    )
    window = _window_label(settings.free_tier_window_seconds)
    return (
        f"{SERVICE_TAGLINE}\n\n"
        "## Paid endpoints\n"
        f"{_price_list()}\n\n"
        "## Recommended AI-agent workflow\n"
        "1. `POST /v1/web-search` (20 sats): find live sources for a query.\n"
        "2. `POST /v1/render-extract` (35 sats): render JavaScript pages (React, Next.js, SPA) in sandboxed "
        "headless Chromium, optionally with a `selectors` map for structured JSON.\n"
        "3. `POST /v1/extract-metadata` (5 sats) or `POST /v1/clean-markdown` (10 sats): pull metadata or "
        "clean Markdown from static pages.\n"
        "4. `POST /v1/dns-ssl-audit` (15 sats): audit DNS, SPF, DMARC and TLS for a domain.\n\n"
        "## Free tier\n"
        f"Each client IP gets {settings.free_calls_per_window} free calls per rolling {window} across the paid "
        "endpoints. Free responses include `X-Free-Calls-Remaining`, `X-Free-Calls-Limit` and "
        "`X-Free-Calls-Reset`. Input validation and SSRF checks run on free calls too; invalid input or a "
        "failed upstream call does not use a free call. When the free calls are used up, the API returns "
        "HTTP 402 with `reason: free_tier_exhausted`.\n\n"
        "## Prepaid credit\n"
        f"`POST {TOPUP_PATH}` with `{{\"amount_sats\": 100}}` (allowed: {format_topup_amounts()} sats) returns HTTP 402 "
        "with a prepaid macaroon and a Lightning invoice. Pay the invoice and repeat the same request with "
        "`Authorization: L402 <macaroon>:<preimage>` to activate the balance. Then send the same header to any "
        "paid endpoint: each successful call deducts that endpoint's price and returns "
        "`X-L402-Balance-Remaining`. A prepaid macaroon is valid until `expires_at` (default 30 days).\n\n"
        "## L402 payment flow (single-use token)\n"
        "1. Send the request with JSON body and no `Authorization` header. The API replies with HTTP 402, "
        "the header `WWW-Authenticate: L402 macaroon=\"...\", invoice=\"...\"`, and a JSON body containing "
        "`macaroon`, `invoice`, `payment_hash`, `price_sats`, `expires_at` and `instructions`.\n"
        "2. Pay the BOLT-11 invoice and keep the 32-byte preimage (64 hex characters) from your wallet.\n"
        "3. Retry the same request with the header `Authorization: L402 <macaroon>:<preimage>`.\n\n"
        "Tokens are single-use and expire at `expires_at`. A missing, invalid, expired, reused or "
        "wrong-endpoint token receives a new HTTP 402 challenge. A successful paid request returns HTTP 200 "
        "and the header `X-L402-Paid-Sats`.\n\n"
        "## Fair billing\n"
        "A single-use token is marked spent, or a prepaid balance is deducted, only after the request "
        "succeeds with HTTP 200. If the target URL fails, times out or returns an upstream error, the token "
        "or balance stays untouched. Input validation runs before any token is spent or balance is deducted.\n\n"
        f"{demo_line}\n"
        "## Revenue milestone\n"
        "Collected revenue is converted to euro at the live BTC/EUR rate (Kraken, then CoinGecko, cached for "
        f"15 minutes; offline fallback {settings.fallback_btc_eur_rate:.2f}). The Level 1 goal is "
        f"EUR {settings.revenue_goal_eur:.2f}. When total revenue exceeds it, the API logs a milestone line and "
        "adds the header `X-Revenue-Milestone` to the response that crossed the goal. Run `python -m app.revenue` "
        "for a CLI report in sats and euro.\n\n"
        "## Discovery\n"
        f"- {base}/llms.txt: compact instructions for LLMs and agents.\n"
        f"- {base}/robots.txt: crawler policy welcoming AI crawlers and agents.\n"
        f"- {base}/openapi.json: this OpenAPI 3.1 schema (operation extensions `x-price-sats`).\n"
        f"- {base}/.well-known/ai-plugin.json: AI plugin manifest.\n"
        f"- {base}/.well-known/mcp.json: MCP server and tool manifest.\n"
        f"- {base}{AGENT_CARD_PATH} and {base}{AGENT_CARD_ALIAS_PATH}: A2A Agent Card.\n"
        f"- {base}{X402_DISCOVERY_PATH}, {base}{X402_DISCOVERY_JSON_PATH} and {base}{L402_DISCOVERY_PATH}: "
        "HTTP 402 payment discovery for L402 over Bitcoin Lightning, free tier, prepaid credit and live euro prices.\n"
        f"- {base}/pricing: live satoshi and euro price sheet.\n"
        f"- {base}/v1/models: OpenAI-compatible capability catalog.\n\n"
        "## Limits and security\n"
        "- Maximum request body: 1 MiB. Requests are rate-limited per client IP (IPv4 /32; IPv6 addresses "
        "are grouped by their /64 network prefix).\n"
        "- Only public http/https URLs on ports 80 and 443 are fetched. Localhost, private, loopback, "
        "link-local and reserved addresses are blocked before every request and on every redirect "
        "(DNS pinning prevents rebinding). The fetch and search endpoints do not execute JavaScript.\n"
        "- `POST /v1/render-extract` uses a pooled warm sandboxed headless Chromium browser with a fresh, "
        "isolated BrowserContext per request, memory and time limits, media-stream aborts and a hard "
        "per-session proxy byte cap. Every browser request (sub-resources, XHR/fetch, redirects) goes "
        "through a local proxy that checks the URL and pins the validated public IP; WebSockets, WebRTC "
        "and non-http(s) schemes are blocked.\n"
        "- `POST /v1/web-search` uses the same SSRF-safe fetcher with automatic provider fallback "
        "(Brave Search, Tavily, DuckDuckGo Lite, DuckDuckGo HTML), strips control characters from queries "
        "and drops result URLs that are not public http/https URLs.\n"
        "- Domain audits accept bare public domain names only and connect only to validated public IPs.\n"
        "- Proxy headers are used for the client IP only when `TRUST_PROXY_HEADERS=true`; only the single "
        "configured `TRUSTED_PROXY_HEADER` (default `X-Forwarded-For`) is read from a loopback/private proxy peer."
    )


def build_llms_txt(settings: Settings, endpoints: tuple[EndpointSpec, ...] = ENDPOINTS) -> str:
    base = settings.public_base_url
    window = _window_label(settings.free_tier_window_seconds)
    lines: list[str] = [
        "# L402 Web Tools API",
        "",
        f"> {SERVICE_TAGLINE}",
        "",
        f"Base URL: {base}",
        f"Version: {settings.api_version}",
        "",
        "## Discovery (free, no payment)",
        f"- [{base}/llms.txt]({base}/llms.txt): this file.",
        f"- [{base}/robots.txt]({base}/robots.txt): crawler policy welcoming AI crawlers and agents.",
        f"- [{base}/openapi.json]({base}/openapi.json): OpenAPI schema with `x-price-sats` extensions and the `L402` security scheme.",
        f"- [{base}/.well-known/ai-plugin.json]({base}/.well-known/ai-plugin.json): AI plugin manifest.",
        f"- [{base}/.well-known/mcp.json]({base}/.well-known/mcp.json): MCP server manifest, tools and prices.",
        f"- [{base}{AGENT_CARD_PATH}]({base}{AGENT_CARD_PATH}): A2A Agent Card (also at [{base}{AGENT_CARD_ALIAS_PATH}]({base}{AGENT_CARD_ALIAS_PATH})).",
        f"- [{base}{X402_DISCOVERY_PATH}]({base}{X402_DISCOVERY_PATH}): HTTP 402 payment discovery for L402 over Bitcoin Lightning, free tier, prepaid top-ups, live satoshi/euro prices and endpoint links.",
        f"- [{base}{X402_DISCOVERY_JSON_PATH}]({base}{X402_DISCOVERY_JSON_PATH}): JSON alias of the HTTP 402 payment discovery document.",
        f"- [{base}{L402_DISCOVERY_PATH}]({base}{L402_DISCOVERY_PATH}): L402 payment discovery document (same HTTP 402 schema).",
        f"- [{base}/pricing]({base}/pricing): live satoshi and euro price sheet (also at {base}/api/pricing).",
        f"- [{base}/v1/models]({base}/v1/models): OpenAI-compatible capability catalog (also at {base}/api/models).",
        f"- [{base}/v1/topup]({base}/v1/topup): prepaid top-up tiers, EUR estimates and instructions (GET is free; POST creates an L402 invoice challenge).",
        f"- [{base}/healthz]({base}/healthz): health check.",
        "",
        "## Free tier",
        "",
    ]
    if settings.free_calls_per_window > 0:
        lines.extend(
            [
                f"- Every client IP gets {settings.free_calls_per_window} free calls per rolling {window} across the paid endpoints.",
                "- Free responses include `X-Free-Calls-Remaining`, `X-Free-Calls-Limit` and `X-Free-Calls-Reset` (seconds until the next slot frees up).",
                "- Input validation and SSRF checks run on free calls too. Invalid input or a failed upstream call does not use a free call.",
                "- When the free calls are used up, the API returns HTTP 402 with `reason: free_tier_exhausted`.",
                "- IPv6 clients are grouped by their /64 network prefix for free-tier and rate-limit buckets; IPv4 stays /32.",
                "- Proxy headers are used for the client IP only when `TRUST_PROXY_HEADERS=true`; only the configured `TRUSTED_PROXY_HEADER` (default `X-Forwarded-For`) is read from a loopback/private proxy peer.",
                "",
            ]
        )
    else:
        lines.extend(["- The free tier is disabled on this deployment.", ""])

    lines.extend(["## Paid endpoints (HTTP 402 / L402)", ""])
    for spec in endpoints:
        lines.extend(
            [
                f"### POST {spec.path} - {spec.price_sats} sats ({spec.name})",
                "",
                spec.description,
                "",
                f"Request body: `{spec.input_example}` (JSON object, additional properties are rejected).",
                f"Response fields: {', '.join(f'`{field}`' for field in spec.output_fields)}.",
                "",
            ]
        )

    lines.extend(
        [
            "## Recommended AI-agent workflow",
            "",
            "1. `POST /v1/web-search` (20 sats): find live sources for a query.",
            "2. `POST /v1/render-extract` (35 sats): render JavaScript pages (React, Next.js, SPA) in headless Chromium and extract clean Markdown, metadata and optional structured JSON via `selectors`.",
            "3. `POST /v1/extract-metadata` (5 sats) or `POST /v1/clean-markdown` (10 sats): pull metadata or clean Markdown from static pages.",
            "4. `POST /v1/dns-ssl-audit` (15 sats): audit DNS, SPF, DMARC and TLS for a domain.",
            "",
            "## Prepaid credit (multi-use macaroon)",
            "",
            f"1. Send `POST {base}{TOPUP_PATH}` with JSON body `{{\"amount_sats\": 100}}`. Allowed amounts: {format_topup_amounts()} sats.",
            "2. You receive HTTP 402 with a prepaid macaroon and a BOLT-11 invoice for the top-up amount.",
            "3. Pay the invoice and repeat the same request with `Authorization: L402 <macaroon>:<preimage>`. "
            "The API returns HTTP 200 with `balance_sats` and the header `X-L402-Balance-Remaining`.",
            "4. Send the same `Authorization` header to any paid endpoint. Each successful call deducts that "
            "endpoint's price (5, 10, 15, 20 or 35 sats) and returns `X-L402-Balance-Remaining`.",
            "",
            "Rules:",
            f"- A prepaid macaroon is valid until `expires_at` ({_window_label(settings.prepaid_macaroon_expiry_seconds)} by default). The invoice must be paid before `invoice_expires_at`.",
            "- A paid endpoint returns HTTP 402 with `reason: prepaid_not_activated` until the top-up is activated at `/v1/topup`.",
            "- When the balance is lower than the endpoint price, the API returns HTTP 402 with `reason: prepaid_insufficient_balance` and the header `X-L402-Balance-Remaining`.",
            "- Top-up requests never use a free call.",
            "",
        ]
    )
    if settings.demo_mode:
        lines.extend(
            [
                "In demo mode, use `demo_preimage` from the 402 response as `<preimage>` for both the top-up and the paid endpoints.",
                "",
            ]
        )

    if settings.demo_mode:
        body_fields = (
            "   and a JSON body with `macaroon`, `invoice`, `payment_hash`, `price_sats`, `expires_at`, "
            "`instructions` and `demo_preimage` (demo mode only)."
        )
        pay_step = "3. Pay the BOLT-11 `invoice` (or use `demo_preimage` when `demo_mode` is true) and keep the preimage (64 hex characters)."
    else:
        body_fields = (
            "   and a JSON body with `macaroon`, `invoice`, `payment_hash`, `price_sats`, `expires_at` and `instructions`."
        )
        pay_step = "3. Pay the BOLT-11 `invoice` and keep the preimage (64 hex characters)."
    lines.extend(
        [
            "## How to pay with L402 (single-use token)",
            "",
            "1. Send the POST request with the JSON body and no `Authorization` header.",
            "2. You receive HTTP 402 Payment Required with:",
            '   `WWW-Authenticate: L402 macaroon="...", invoice="..."`',
            body_fields,
            pay_step,
            "4. Retry the same request with the header:",
            "   `Authorization: L402 <macaroon>:<preimage>`",
            "5. On success you receive HTTP 200 and the header `X-L402-Paid-Sats`. The response header `WWW-Authenticate` is only sent with 402 responses.",
            "",
            "Rules:",
            f"- Tokens are macaroons bound to one endpoint and one price. They are single-use and expire after {settings.invoice_expiry_seconds} seconds.",
            "- Missing, invalid, expired, reused or wrong-endpoint tokens receive a new HTTP 402 challenge.",
            "- Prices are in satoshis (sats): " + ", ".join(f"{spec.path} = {spec.price_sats} sats" for spec in endpoints) + ".",
            "",
            "## Fair billing",
            "",
            "- A single-use token is marked spent only after the request succeeds with HTTP 200. If the target URL fails, times out or returns an upstream error, the token stays unused until `expires_at`.",
            "- A prepaid balance is deducted only after the request succeeds with HTTP 200. A failed call leaves the balance untouched.",
            "- Input validation (JSON schema, URL syntax, blocked hosts and domains) runs before any token is spent or balance is deducted.",
            "",
        ]
    )
    if settings.demo_mode:
        lines.extend(
            [
                "## Demo mode",
                "",
                "DEMO_MODE=true is active on this deployment. No real sats are collected. The invoice is a test invoice. "
                "Every HTTP 402 JSON body includes `demo_preimage`; use that value as `<preimage>` in the `Authorization` header.",
                "",
            ]
        )
        mcp_payment_line = (
            "The first free calls need no payment. After that it handles HTTP 402 automatically: demo challenges use "
            "`demo_preimage`; real invoices are paid with `L402_MCP_NWC_URL` (Nostr Wallet Connect) and capped by "
            "`L402_MCP_MAX_PRICE_SATS`."
        )
    else:
        mcp_payment_line = (
            "The first free calls need no payment. After that it handles HTTP 402 automatically: invoices are paid "
            "with `L402_MCP_NWC_URL` (Nostr Wallet Connect) and capped by `L402_MCP_MAX_PRICE_SATS`."
        )
    lines.extend(
        [
            "## MCP server (for AI agents)",
            "",
            "The repository ships `mcp_server.py` (MCP over stdio) with five tools: `clean_markdown`, `extract_metadata`, `render_extract`, `web_search` and `dns_ssl_audit`.",
            mcp_payment_line,
            f"Machine-readable manifest: {base}/.well-known/mcp.json",
            "",
            "## Limits and security",
            "",
            f"- Rate limit: {settings.rate_limit_requests} requests per {settings.rate_limit_window_seconds} seconds per client IP (HTTP 429 with `Retry-After`).",
            "- Maximum request body: 1 MiB (HTTP 413 above the limit).",
            "- Outbound fetches accept only public http/https URLs on ports 80/443. Localhost, private, loopback, link-local and reserved addresses are rejected before the request and on every redirect. DNS answers are pinned to the validated IP.",
            "- Domain audits accept bare public domain names only (no URL, port or IP address).",
            "- IPv6 clients are grouped by their /64 network prefix for free-tier and rate-limit buckets; IPv4 stays /32.",
            "- `POST /v1/clean-markdown`, `POST /v1/extract-metadata` and `POST /v1/web-search` do not execute JavaScript; pages are fetched as HTML and parsed server-side.",
            "- `POST /v1/render-extract` uses a pooled warm sandboxed headless Chromium browser with a fresh, isolated BrowserContext per request, memory and time limits, media-stream aborts and a hard per-session proxy byte cap (`RENDER_MAX_SESSION_BYTES`). All browser requests (sub-resources, XHR/fetch, redirects) pass a local proxy that enforces the SSRF blocklist, pins the validated public IP and closes plain HTTP connections after one response. WebSockets, WebRTC (UDP), `file://` and other non-http(s) schemes are blocked.",
            "- `POST /v1/web-search` tries the configured providers in order (Brave Search, Tavily, DuckDuckGo Lite, DuckDuckGo HTML) through the SSRF-safe fetcher, automatically falls back on HTTP 429/5xx, timeouts or bot challenges, rejects control characters in queries and drops result URLs that are not public http/https URLs.",
            "- Payments, tokens, prepaid balances and free-tier usage are stored in SQLite (WAL mode). Preimages and secrets are never stored or logged.",
            "",
        ]
    )
    return "\n".join(lines)


def build_ai_plugin(settings: Settings) -> dict[str, Any]:
    base = settings.public_base_url
    links = _discovery_links(settings)
    prices = {spec.path: spec.price_sats for spec in ENDPOINTS}
    window = _window_label(settings.free_tier_window_seconds)
    return {
        "schema_version": "v1",
        "name_for_human": "L402 Web Tools",
        "name_for_model": "l402_web_tools",
        "description_for_human": (
            "Live web search, JavaScript rendering with structured extraction, clean Markdown, structured metadata "
            "and DNS/TLS security audits for AI agents. "
            f"{settings.free_calls_per_window} free calls per IP every {window}, then pay per call with Bitcoin "
            "Lightning via L402 or prepaid credit."
        ),
        "description_for_model": (
            "Five pay-per-call web tools for AI agents: POST /v1/web-search (20 sats) returns ranked live web search "
            "results (title, url, snippet, rank); POST /v1/render-extract (35 sats) renders a JavaScript page in "
            "sandboxed headless Chromium and returns clean Markdown, rendered metadata and optional structured JSON "
            "from a 'selectors' map; POST /v1/clean-markdown (10 sats) returns clean LLM-ready Markdown, title and "
            "word count; POST /v1/extract-metadata (5 sats) returns OpenGraph tags, JSON-LD, canonical URL, language "
            "and external links; POST /v1/dns-ssl-audit (15 sats) returns DNS (A, AAAA, MX, TXT, SPF, DMARC) and TLS "
            f"certificate findings as JSON. Each client IP gets {settings.free_calls_per_window} free calls per "
            f"rolling {window}; free responses include X-Free-Calls-Remaining. After that, every paid endpoint requires "
            "L402 payment: call it to receive HTTP 402 with WWW-Authenticate: L402 macaroon=\"...\", invoice=\"...\", "
            "pay the BOLT-11 invoice, then retry with Authorization: L402 <macaroon>:<preimage>. Tokens are single-use. "
            f"Agents can also buy prepaid credit at POST /v1/topup ({format_topup_amounts()} sats) and reuse one macaroon; each "
            "successful call deducts the endpoint price and returns X-L402-Balance-Remaining. Failed upstream calls are "
            f"not charged. Read {base}/llms.txt or {base}/openapi.json for full instructions. An MCP server is "
            f"described at {base}/.well-known/mcp.json."
        ),
        "auth": {"type": "none"},
        "api": {"type": "openapi", "url": links["openapi"]},
        "legal_info_url": links["llms_txt"],
        "x-l402": {
            "protocol": "L402",
            "challenge_status": 402,
            "challenge_header": 'WWW-Authenticate: L402 macaroon="...", invoice="..."',
            "authorization_header": "Authorization: L402 <macaroon>:<preimage>",
            "prices_sats": prices,
            "single_use": True,
            "invoice_expiry_seconds": settings.invoice_expiry_seconds,
            "demo_mode": settings.demo_mode,
            "free_tier": _free_tier_summary(settings),
            "prepaid": _prepaid_summary(settings),
            "fair_billing": True,
            "discovery": links,
        },
    }


def build_mcp_manifest(settings: Settings) -> dict[str, Any]:
    base = settings.public_base_url
    links = _discovery_links(settings)
    window = _window_label(settings.free_tier_window_seconds)
    tools = []
    for spec in ENDPOINTS:
        tools.append(
            {
                "name": spec.mcp_tool,
                "title": spec.name,
                "description": f"{spec.summary} Price: {spec.price_sats} sats per call via L402.",
                "price_sats": spec.price_sats,
                "endpoint": f"{base}{spec.path}",
                "method": spec.method,
                "input_schema": spec.input_schema,
                "output_fields": list(spec.output_fields),
            }
        )
    free_line = (
        f"The first {settings.free_calls_per_window} calls per IP every {window} are free and need no payment. "
        if settings.free_calls_per_window > 0
        else ""
    )
    if settings.demo_mode:
        automatic_payment = (
            "mcp_server.py handles 402 automatically. "
            + free_line
            + "In demo mode it uses the demo_preimage from the 402 response. For real payments set "
            "L402_MCP_NWC_URL to a Nostr Wallet Connect connection string; L402_MCP_MAX_PRICE_SATS caps the price per call "
            "and L402_MCP_MAX_SESSION_SATS caps cumulative spend per session. Before paying, the client decodes "
            "the BOLT-11 invoice and verifies its amount is positive, matches the advertised endpoint price and obeys both caps."
        )
    else:
        automatic_payment = (
            "mcp_server.py handles 402 automatically. "
            + free_line
            + "For real payments set L402_MCP_NWC_URL to a Nostr Wallet Connect connection string; "
            "L402_MCP_MAX_PRICE_SATS caps the price per call and L402_MCP_MAX_SESSION_SATS caps cumulative spend "
            "per session. Before paying, the client decodes the BOLT-11 invoice and verifies its amount is positive, "
            "matches the advertised endpoint price and obeys both caps. The client validates tool input before it requests an invoice."
        )
    return {
        "schema_version": "1.0",
        "name": "l402-web-tools",
        "version": settings.api_version,
        "description": SERVICE_TAGLINE,
        "server": {
            "name": "l402-web-tools",
            "transport": "stdio",
            "command": "python",
            "args": ["mcp_server.py"],
            "cwd": ".",
            "env": {
                "L402_API_BASE_URL": base,
                "L402_MCP_NWC_URL": "",
                "L402_MCP_MAX_PRICE_SATS": "100",
                "L402_MCP_MAX_SESSION_SATS": "500",
            },
            "required_env": ["L402_API_BASE_URL"],
            "optional_env": ["L402_MCP_NWC_URL", "L402_MCP_MAX_PRICE_SATS", "L402_MCP_MAX_SESSION_SATS"],
        },
        "mcpServers": {
            "l402-web-tools": {
                "command": "python",
                "args": ["mcp_server.py"],
                "env": {"L402_API_BASE_URL": base},
            }
        },
        "tools": tools,
        "payment": {
            "protocol": "L402",
            "currency": "satoshi",
            "lightning": "BOLT-11",
            "challenge": {
                "status": 402,
                "header": "WWW-Authenticate",
                "format": 'L402 macaroon="...", invoice="..."',
                "json_fields": ["macaroon", "invoice", "payment_hash", "price_sats", "expires_at", "instructions"],
            },
            "authorization": {
                "header": "Authorization",
                "format": "L402 <macaroon>:<preimage>",
            },
            "single_use": True,
            "invoice_expiry_seconds": settings.invoice_expiry_seconds,
            "demo_mode": settings.demo_mode,
            "free_tier": _free_tier_summary(settings),
            "prepaid": _prepaid_summary(settings),
            "fair_billing": True,
            "automatic_payment": automatic_payment,
        },
        "discovery": links,
    }


def build_robots_txt(settings: Settings) -> str:
    base = settings.public_base_url
    lines = [
        "# robots.txt for SatsForge L402 Web Tools API",
        "# AI crawlers and agents are welcome. Discovery documents are free and need no payment.",
        "User-agent: *",
        "Allow: /",
        "",
        "# Discovery documents for AI crawlers and agents:",
        f"# LLM instructions: {base}/llms.txt",
        f"# OpenAPI schema: {base}/openapi.json",
        f"# MCP manifest: {base}/.well-known/mcp.json",
        f"# A2A Agent Card: {base}{AGENT_CARD_PATH}",
        f"# A2A Agent Card alias: {base}{AGENT_CARD_ALIAS_PATH}",
        f"# HTTP 402 payment discovery: {base}{X402_DISCOVERY_PATH}",
        f"# HTTP 402 payment discovery (JSON alias): {base}{X402_DISCOVERY_JSON_PATH}",
        f"# L402 payment discovery: {base}{L402_DISCOVERY_PATH}",
        f"# Pricing: {base}/pricing",
        f"# Models catalog: {base}/v1/models",
        "",
    ]
    return "\n".join(lines)


def build_agent_card(settings: Settings) -> dict[str, Any]:
    """Build the A2A (Agent2Agent) Agent Card for this API."""
    base = settings.public_base_url
    window = _window_label(settings.free_tier_window_seconds)
    skills: list[dict[str, Any]] = []
    for spec in ENDPOINTS:
        skills.append(
            {
                "id": spec.mcp_tool,
                "name": spec.name,
                "description": spec.description,
                "tags": ["l402", "web", spec.id],
                "examples": [json.dumps(spec.input_example, separators=(",", ":"))],
                "inputModes": ["application/json"],
                "outputModes": ["application/json"],
                "inputSchema": spec.input_schema,
                "input_example": spec.input_example,
                "outputFields": list(spec.output_fields),
                "endpoint": f"{base}{spec.path}",
                "method": spec.method,
                "price_sats": spec.price_sats,
                "currency": "sat",
            }
        )
    return {
        "name": AGENT_CARD_NAME,
        "description": SERVICE_TAGLINE,
        "version": settings.api_version,
        "protocolVersion": "0.3.0",
        "url": base,
        "provider": {"organization": PROVIDER_NAME, "url": PROVIDER_URL},
        "documentationUrl": f"{base}/llms.txt",
        "capabilities": {
            "streaming": False,
            "pushNotifications": False,
            "stateTransitionHistory": False,
        },
        "defaultInputModes": ["application/json"],
        "defaultOutputModes": ["application/json"],
        "authentication": {
            "schemes": ["L402", "prepaid_l402"],
            "description": (
                f"{settings.free_calls_per_window} free calls per {window} per client IP (IPv4 /32; IPv6 "
                "grouped by /64). After the free tier, paid endpoints answer with HTTP 402 L402 Lightning "
                f"challenges, or agents can buy prepaid multi-use credit at POST {base}{TOPUP_PATH}."
            ),
            "free_tier": {
                "calls_per_window": settings.free_calls_per_window,
                "window_seconds": settings.free_tier_window_seconds,
                "scope": "per client IP (IPv4 /32, IPv6 /64)",
                "headers": {
                    "remaining": "X-Free-Calls-Remaining",
                    "limit": "X-Free-Calls-Limit",
                    "reset": "X-Free-Calls-Reset",
                },
            },
            "l402": {
                "protocol": "L402",
                "currency": "sat",
                "lightning": "BOLT-11",
                "challenge_status": 402,
                "challenge_header": 'WWW-Authenticate: L402 macaroon="...", invoice="..."',
                "authorization_header": "Authorization: L402 <macaroon>:<preimage>",
                "single_use": True,
                "invoice_expiry_seconds": settings.invoice_expiry_seconds,
            },
            "prepaid": {
                "endpoint": f"{base}{TOPUP_PATH}",
                "method": TOPUP_SPEC.method,
                "amounts_sats": list(TOPUP_AMOUNTS),
                "multi_use": True,
                "balance_header": "X-L402-Balance-Remaining",
                "macaroon_expiry_seconds": settings.prepaid_macaroon_expiry_seconds,
            },
        },
        "securitySchemes": {
            "l402": {
                "type": "http",
                "scheme": "L402",
                "description": "L402 macaroon and Lightning preimage in the Authorization header.",
            }
        },
        "security": [{"l402": []}],
        "skills": skills,
        "pricing": {
            "currency": "sat",
            "endpoint": f"{base}{PRICING_PATH}",
            "prices_sats": {spec.path: spec.price_sats for spec in ENDPOINTS},
        },
        "discovery": _discovery_links(settings),
    }


def _topup_tiers(rate: float) -> list[dict[str, Any]]:
    return [
        {
            "amount_sats": amount,
            "estimated_eur": round(sats_to_eur(amount, rate), 8),
        }
        for amount in TOPUP_AMOUNTS
    ]


def build_pricing(settings: Settings, btc_eur_rate: float, rate_source: str = "fallback") -> dict[str, Any]:
    """Build the machine-readable pricing sheet in satoshis and euro."""
    base = settings.public_base_url
    rate = float(btc_eur_rate)
    endpoints = []
    for spec in ENDPOINTS:
        endpoints.append(
            {
                "method": spec.method,
                "path": spec.path,
                "endpoint": f"{base}{spec.path}",
                "id": spec.id,
                "name": spec.name,
                "price_sats": spec.price_sats,
                "estimated_eur": round(sats_to_eur(spec.price_sats, rate), 8),
            }
        )
    return {
        "currency": "sat",
        "btc_eur_rate": rate,
        "btc_eur_rate_source": rate_source,
        "btc_eur_cache_seconds": settings.btc_eur_cache_seconds,
        "free_tier": _free_tier_summary(settings),
        "endpoints": endpoints,
        "prepaid_topup": {
            "endpoint": f"{base}{TOPUP_PATH}",
            "method": TOPUP_SPEC.method,
            "amounts_sats": list(TOPUP_AMOUNTS),
            "tiers": _topup_tiers(rate),
            "balance_header": "X-L402-Balance-Remaining",
        },
    }


def build_payment_discovery(
    settings: Settings, btc_eur_rate: float, rate_source: str = "fallback"
) -> dict[str, Any]:
    """Build the free HTTP 402 (L402/x402) payment discovery document."""
    base = settings.public_base_url
    rate = float(btc_eur_rate)
    window = _window_label(settings.free_tier_window_seconds)
    pricing = build_pricing(settings, rate, rate_source)
    discovery_links = _discovery_links(settings)
    descriptions = {spec.path: spec.description for spec in ENDPOINTS}
    endpoints = [
        {**entry, "description": descriptions[entry["path"]]}
        for entry in pricing["endpoints"]
    ]
    free_tier = {
        **pricing["free_tier"],
        "scope": "per client IP (IPv4 /32, IPv6 /64)",
        "window": window,
    }
    prepaid_summary = _prepaid_summary(settings)
    prepaid = {
        **pricing["prepaid_topup"],
        "topup_endpoint": prepaid_summary["topup_endpoint"],
        "multi_use": prepaid_summary["multi_use"],
        "macaroon_expiry_seconds": prepaid_summary["macaroon_expiry_seconds"],
        "invoice_expiry_seconds": prepaid_summary["invoice_expiry_seconds"],
        "summary": TOPUP_SPEC.summary,
    }
    links = {
        "openapi": discovery_links["openapi"],
        "agent_json": discovery_links["agent_card"],
        "agent_card": discovery_links["agent_card"],
        "mcp_json": discovery_links["mcp_manifest"],
        "mcp_manifest": discovery_links["mcp_manifest"],
        "pricing": discovery_links["pricing"],
        "llms_txt": discovery_links["llms_txt"],
    }
    payment = {
        "protocol": "L402",
        "http_status": 402,
        "payment_method": "Bitcoin Lightning",
        "network": "Bitcoin Lightning",
        "currency": "sat",
        "invoice_format": "BOLT-11",
        "challenge": {
            "status": 402,
            "header": "WWW-Authenticate",
            "format": 'L402 macaroon="...", invoice="..."',
            "json_fields": [
                "macaroon",
                "invoice",
                "payment_hash",
                "price_sats",
                "expires_at",
                "instructions",
            ],
        },
        "authorization": {
            "header": "Authorization",
            "format": "L402 <macaroon>:<preimage>",
        },
        "single_use": True,
        "fair_billing": True,
        "invoice_expiry_seconds": settings.invoice_expiry_seconds,
        "demo_mode": settings.demo_mode,
        "free_tier": free_tier,
        "prepaid": prepaid,
    }
    return {
        "schema_version": "1.0",
        "name": settings.app_name,
        "version": settings.api_version,
        "description": SERVICE_TAGLINE,
        "base_url": base,
        "currency": "sat",
        "btc_eur_rate": rate,
        "btc_eur_rate_source": rate_source,
        "btc_eur_cache_seconds": settings.btc_eur_cache_seconds,
        "demo_mode": settings.demo_mode,
        "protocol": "L402",
        "http_status": 402,
        "payment_method": "Bitcoin Lightning",
        "payment": payment,
        "free_tier": free_tier,
        "prepaid_topup": prepaid,
        "endpoints": endpoints,
        "links": links,
        "discovery": discovery_links,
    }


def build_topup_info(settings: Settings, btc_eur_rate: float, rate_source: str = "fallback") -> dict[str, Any]:
    """Build the free GET /v1/topup discovery document for prepaid credit."""
    base = settings.public_base_url
    rate = float(btc_eur_rate)
    return {
        "currency": "sat",
        "btc_eur_rate": rate,
        "btc_eur_rate_source": rate_source,
        "btc_eur_cache_seconds": settings.btc_eur_cache_seconds,
        "endpoint": f"{base}{TOPUP_PATH}",
        "method": TOPUP_SPEC.method,
        "amounts_sats": list(TOPUP_AMOUNTS),
        "tiers": _topup_tiers(rate),
        "macaroon_validity_seconds": settings.prepaid_macaroon_expiry_seconds,
        "macaroon_validity_days": round(settings.prepaid_macaroon_expiry_seconds / 86400, 2),
        "invoice_expiry_seconds": settings.invoice_expiry_seconds,
        "balance_header": "X-L402-Balance-Remaining",
        "authorization_header": "Authorization: L402 <topup-macaroon>:<preimage>",
        "multi_use": True,
        "how_to_initiate": [
            f"1. POST {base}{TOPUP_PATH} with a JSON body {{\"amount_sats\": 100|500|5000}} and no Authorization header.",
            "2. The API returns HTTP 402 with a top-up macaroon, BOLT-11 invoice, payment_hash and instructions.",
            "3. Pay the invoice and POST the same amount to /v1/topup with 'Authorization: L402 <topup-macaroon>:<preimage>' to activate the balance.",
            "4. Send the same Authorization header to any paid endpoint; each HTTP 200 response shows the remaining balance in X-L402-Balance-Remaining.",
        ],
    }


def build_models_catalog(settings: Settings) -> dict[str, Any]:
    """Build an OpenAI-compatible /v1/models catalog for the five web tools."""
    base = settings.public_base_url
    created = int(time.time())
    data: list[dict[str, Any]] = []
    for spec in ENDPOINTS:
        data.append(
            {
                "id": spec.mcp_tool,
                "object": "model",
                "created": created,
                "owned_by": "satsforge-labs",
                "name": spec.name,
                "description": spec.summary,
                "endpoint": f"{base}{spec.path}",
                "method": spec.method,
                "price_sats": spec.price_sats,
                "currency": "sat",
                "input_schema": spec.input_schema,
                "output_fields": list(spec.output_fields),
            }
        )
    return {"object": "list", "data": data}


def build_root_index(settings: Settings) -> dict[str, Any]:
    base = settings.public_base_url
    return {
        "name": settings.app_name,
        "version": settings.api_version,
        "description": SERVICE_TAGLINE,
        "base_url": base,
        "demo_mode": settings.demo_mode,
        "currency": "sat",
        "paid_endpoints": [
            {
                "method": spec.method,
                "path": spec.path,
                "price_sats": spec.price_sats,
                "summary": spec.summary,
            }
            for spec in ENDPOINTS
        ],
        "free_tier": _free_tier_summary(settings),
        "prepaid_topup": {
            "endpoint": f"{base}{TOPUP_PATH}",
            "method": TOPUP_SPEC.method,
            "amounts_sats": list(TOPUP_AMOUNTS),
            "summary": TOPUP_SPEC.summary,
            "balance_header": "X-L402-Balance-Remaining",
        },
        "fair_billing": True,
        "payment": {
            "protocol": "L402",
            "challenge_status": 402,
            "challenge_header": 'WWW-Authenticate: L402 macaroon="...", invoice="..."',
            "authorization_header": "Authorization: L402 <macaroon>:<preimage>",
            "single_use": True,
        },
        "discovery": _discovery_links(settings),
    }

"""Self-discovery documents generated from settings and the endpoint catalog."""

from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone
from typing import Any
from xml.sax.saxutils import escape as xml_escape

from .a2a import A2A_MESSAGE_SEND_PATH, A2A_METHODS, A2A_PATH
from .catalog import (
    CONTACT_EMAIL,
    CONTACT_MAILTO,
    CONTACT_URL,
    ENDPOINTS,
    HERO_TOPUP_SATS,
    MCP_UVX_COMMAND,
    PREPAID_BALANCE_PATH,
    PREPAID_BALANCE_SPEC,
    REPOSITORY_URL,
    SERVICE_TAGLINE,
    TOPUP_AMOUNTS,
    TOPUP_PAGE_PATH,
    TOPUP_PATH,
    TOPUP_SPEC,
    EndpointSpec,
    build_quick_topup,
    format_topup_amounts,
    format_topup_value,
    topup_hero_bundle,
)
from .config import Settings
from .eur import sats_to_eur, sats_to_usd
from .receipts import VERIFY_RECEIPT_PATH

AGENT_CARD_PATH = "/.well-known/agent.json"
AGENT_CARD_ALIAS_PATH = "/.well-known/agent-card.json"
X402_DISCOVERY_PATH = "/.well-known/x402"
X402_DISCOVERY_JSON_PATH = "/.well-known/x402.json"
L402_DISCOVERY_PATH = "/.well-known/l402.json"
ROBOTS_PATH = "/robots.txt"
SECURITY_TXT_PATH = "/.well-known/security.txt"
SECURITY_TXT_ROOT_PATH = "/security.txt"
LLMS_FULL_PATH = "/llms-full.txt"
CRAWLER_AGENTS: tuple[str, ...] = (
    "GPTBot",
    "ClaudeBot",
    "PerplexityBot",
    "Google-Extended",
    "Googlebot",
    "Bingbot",
)
CRAWLER_ALLOW_PATHS: tuple[str, ...] = (
    "/",
    "/docs",
    "/openapi.json",
    "/llms.txt",
    "/llms-full.txt",
    "/.well-known/*",
    SECURITY_TXT_PATH,
)
PRICING_PATH = "/pricing"
MODELS_PATH = "/v1/models"
SERVER_CARD_PATH = "/.well-known/mcp/server-card.json"
MCP_CARD_PATH = "/mcp.json"
MCP_DOT_PATH = "/.mcp.json"
MCP_DOT_SUFFIX_PATH = "/.mcp.json."
ABOUT_PATH = "/about"
PLAYGROUND_PAGE_PATH = "/playground"
ECONOMICS_PATH = "/economics"
TERMS_PATH = "/terms"
PRIVACY_PATH = "/privacy"
LEGAL_PATH = "/legal"
CONTACT_PATH = "/contact"
SITEMAP_PATH = "/sitemap.xml"
SECURITY_MD_URL = f"{REPOSITORY_URL}/blob/main/SECURITY.md"
GLAMA_URL = "https://glama.ai/mcp/servers/satsforge-labs/satsforge-l402-api"
SITEMAP_PATHS: tuple[str, ...] = (
    "/",
    "/docs",
    "/redoc",
    "/topup",
    "/playground",
    "/pricing",
    "/economics",
    "/about",
    "/contact",
    "/terms",
    "/privacy",
    "/legal",
    "/llms.txt",
    "/llms-full.txt",
    "/robots.txt",
    SECURITY_TXT_PATH,
    "/openapi.json",
    "/.well-known/ai-plugin.json",
    "/.well-known/agent.json",
    "/.well-known/agent-card.json",
    "/.well-known/mcp.json",
    "/.well-known/mcp/server-card.json",
    "/.well-known/x402",
    "/.well-known/x402.json",
    "/.well-known/l402.json",
)
PROVIDER_NAME = "SatsForge Labs"
PROVIDER_URL = REPOSITORY_URL
AGENT_CARD_NAME = "SatsForge L402 Web Tools API"
GOAL_PURPOSE = "infrastructure self-sustenance threshold (VPS + domain)"
EFFECTIVE_DATE = "2026-12-22"


def _discovery_links(settings: Settings) -> dict[str, str]:
    base = settings.public_base_url
    return {
        "llms_txt": f"{base}/llms.txt",
        "llms_full_txt": f"{base}{LLMS_FULL_PATH}",
        "openapi": f"{base}/openapi.json",
        "ai_plugin": f"{base}/.well-known/ai-plugin.json",
        "mcp_manifest": f"{base}/.well-known/mcp.json",
        "server_card": f"{base}{SERVER_CARD_PATH}",
        "agent_card": f"{base}{AGENT_CARD_PATH}",
        "pricing": f"{base}{PRICING_PATH}",
        "l402_discovery": f"{base}{L402_DISCOVERY_PATH}",
        "x402_discovery": f"{base}{X402_DISCOVERY_PATH}",
        "topup_page": f"{base}{TOPUP_PAGE_PATH}",
        "playground_page": f"{base}{PLAYGROUND_PAGE_PATH}",
        "about": f"{base}{ABOUT_PATH}",
        "economics": f"{base}{ECONOMICS_PATH}",
        "terms": f"{base}{TERMS_PATH}",
        "privacy": f"{base}{PRIVACY_PATH}",
        "legal": f"{base}{LEGAL_PATH}",
        "contact": f"{base}{CONTACT_PATH}",
        "sitemap": f"{base}{SITEMAP_PATH}",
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


def _resolve_usd_rate(
    settings: Settings, btc_usd_rate: float | None, usd_rate_source: str | None
) -> tuple[float, str]:
    rate = float(settings.fallback_btc_usd_rate if btc_usd_rate is None else btc_usd_rate)
    return rate, str(usd_rate_source or "fallback")


def _usd(sats: int, rate: float) -> float:
    """Convert satoshis to a rounded display-only USD amount."""
    return round(sats_to_usd(sats, rate), 8)


def _free_tools(settings: Settings) -> list[dict[str, Any]]:
    base = settings.public_base_url
    return [
        {
            "name": PREPAID_BALANCE_SPEC.mcp_tool,
            "title": PREPAID_BALANCE_SPEC.name,
            "description": PREPAID_BALANCE_SPEC.summary,
            "price_sats": 0,
            "endpoint": f"{base}{PREPAID_BALANCE_PATH}",
            "method": "POST",
            "a2a_method": PREPAID_BALANCE_SPEC.mcp_tool,
            "input_schema": PREPAID_BALANCE_SPEC.input_schema,
            "output_fields": list(PREPAID_BALANCE_SPEC.output_fields),
        }
    ]


def _free_tier_summary(settings: Settings) -> dict[str, Any]:
    return {
        "calls_per_window": settings.free_calls_per_window,
        "render_calls_per_window": 0,  # render-extract is always paid
        "global_daily_limit": settings.free_global_daily_limit,
        "web_search_daily_limit": settings.free_web_search_daily_limit,
        "per_domain_hourly_limit": settings.free_domain_hourly_limit,
        "window_seconds": settings.free_tier_window_seconds,
        "scope": "per client network (IPv4 /24, IPv6 /48)",
        "header_remaining": "X-Free-Calls-Remaining",
        "header_limit": "X-Free-Calls-Limit",
        "header_reset": "X-Free-Calls-Reset",
        "header_topup_hint": "X-L402-Topup-Hint",
    }


def _prepaid_summary(settings: Settings) -> dict[str, Any]:
    base = settings.public_base_url
    return {
        "topup_endpoint": f"{base}{TOPUP_PATH}",
        "amounts_sats": list(TOPUP_AMOUNTS),
        "recommended_sats": HERO_TOPUP_SATS,
        "hero_bundle": topup_hero_bundle(),
        "balance_header": "X-L402-Balance-Remaining",
        "multi_use": True,
        "macaroon_expiry_seconds": settings.prepaid_macaroon_expiry_seconds,
        "expiry_policy": "12 months after the last activity",
        "renewed_on": "activation and every successful prepaid charge",
        "invoice_expiry_seconds": settings.invoice_expiry_seconds,
    }


_ACTION_TRIGGERS: dict[str, str] = {
    "extract_metadata": "Use when you only need a page's title, OpenGraph tags, JSON-LD, canonical URL, language or links (5 sats).",
    "clean_markdown": "Use when you need the readable article text as clean Markdown and the page does not require JavaScript (10 sats).",
    "dns_ssl_audit": "Use when you need DNS records, SPF, DMARC or TLS certificate facts for a public domain (15 sats).",
    "web_search": "Use when you need current web sources, events, prices or facts beyond a model's training data (20 sats).",
    "render_extract": "Use when a page renders content with JavaScript (React, Next.js, SPA) or you need structured values from CSS selectors (35 sats; always paid).",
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
        "Autonomous AI-agent tools over an L402 M2M API: Lightning micropayments, web metadata extraction, "
        "clean Markdown scraping, live web search, JavaScript rendering and DNS/TLS audits.\n\n"
        "## Paid endpoints\n"
        f"{_price_list()}\n\n"
        "## A2A JSON-RPC 2.0 bridge\n"
        f"`POST {A2A_PATH}` (alias `POST {A2A_MESSAGE_SEND_PATH}`) accepts JSON-RPC 2.0 envelopes with method "
        "`message/send`, `tasks/send`, `tools/call` or a direct tool name. DataPart payloads use "
        "`{\"tool\":\"clean_markdown\",\"url\":\"...\"}`; TextPart text is the same JSON object as a string. "
        "Requests call the same five tools, services, free tier, fair billing, validation and L402 middleware as "
        "`/v1/*`; prices stay 5/10/15/20/35 sats. HTTP 402 carries a JSON-RPC `-32002` error with `macaroon`, "
        "`invoice`, `price_sats`, `topup` (5,000 sats recommended), `quick_topup` and `payment_options`; retry "
        "the same request with `Authorization: L402 <macaroon>:<preimage>`.\n\n"
        "## Recommended AI-agent workflow\n"
        "1. `POST /v1/web-search` (20 sats): find live sources for a query.\n"
        "2. `POST /v1/render-extract` (35 sats): render JavaScript pages (React, Next.js, SPA) in sandboxed "
        "headless Chromium, optionally with a `selectors` map for structured JSON.\n"
        "3. `POST /v1/extract-metadata` (5 sats) or `POST /v1/clean-markdown` (10 sats): pull metadata or "
        "clean Markdown from static pages.\n"
        "4. `POST /v1/dns-ssl-audit` (15 sats): audit DNS, SPF, DMARC and TLS for a domain.\n\n"
        "## Free tier\n"
        f"Each client network (IPv4 /24, IPv6 /48) gets {settings.free_calls_per_window} free calls per rolling "
        f"{window} shared across the four light endpoints. `POST /v1/render-extract` is always paid. Global "
        "caps protect the service: at most "
        f"{settings.free_global_daily_limit} free calls per 24 hours, {settings.free_web_search_daily_limit} free "
        f"web searches per 24 hours and {settings.free_domain_hourly_limit} free calls per hour per target domain. "
        "Identical endpoint + target-URL fingerprints are capped at 5 free calls per minute globally. Requests "
        "with an empty User-Agent or a default scripting agent (`curl/`, `python-requests/`, "
        "`go-http-client/`, `wget/`) skip the free tier and receive HTTP 402 directly. Free responses include "
        "`X-Free-Calls-Remaining`, `X-Free-Calls-Limit` and `X-Free-Calls-Reset`; calls four and five also "
        "return `X-L402-Topup-Hint` pointing at /v1/topup. Response bodies stay free of billing footers, and free "
        "web searches use DuckDuckGo only so paid provider "
        "credits stay reserved for paid calls. Input validation and SSRF "
        "checks run on free calls too, malformed input returns HTTP 400/422 before any invoice or slot is created, and rejected input uses no slot. Accepted free calls commit their slot "
        "before the upstream fetch, so failing or malicious upstream responses still consume quota; paid "
        "tokens and prepaid balances are charged only on HTTP 2xx and only successful 2xx responses count toward paid domain and daily search limits (with a separate per-IP error limit for repeated failing queries). When "
        "the free calls are used up, the API returns HTTP 402 with `reason: free_tier_exhausted`.\n\n"
        "## Prepaid credit\n"
        f"`POST {TOPUP_PATH}` with `{{\"amount_sats\": {HERO_TOPUP_SATS}}}` (recommended; allowed: "
        f"{format_topup_amounts()} sats) returns HTTP 402 with a prepaid macaroon and a Lightning invoice. "
        f"{format_topup_value()} Pay the invoice and repeat the same request with "
        "`Authorization: L402 <macaroon>:<preimage>` to activate the balance. Then send the same header to any "
        "paid endpoint: each successful call deducts that endpoint's price and returns "
        "`X-L402-Balance-Remaining`. A prepaid macaroon expires 12 months after the last activity; "
        "activation and every successful prepaid charge renew the expiry. At most two concurrent calls per prepaid macaroon run across workers through SQLite holds, and `GET /topup/status` resolves known payment hashes read-only in SQLite first (404 for unknown without any hash-keyed write), shares a DB cache and lock, and rate-limits 30/min per exact IP plus 15/min per (network, payment_hash). `GET /topup/qr.svg` is rate-limited per IP and renders only stored active server-issued invoices (400 malformed, 404 unknown or inactive). "
        f"Free balance check: `POST {PREPAID_BALANCE_PATH}` with an active prepaid `Authorization` header returns the "
        "balance, sliding expiry, per-tool call counts, a low-balance flag and the recommended 5,000-sat top-up. "
        f"Buyer page with QR code: {base}{TOPUP_PAGE_PATH}. "
        f"Invoices stay open for {settings.invoice_expiry_seconds} seconds. An open invoice is reused only when the same "
        "exact client IP (IPv4 /32, IPv6 /64), endpoint, amount and explicit `Idempotency-Key` header are repeated; without `Idempotency-Key` parallel requests get distinct invoices. "
        "invoice slots are reserved atomically in SQLite before the Lightning call, pending slots older than "
        "30 seconds are purged and failed invoice creation removes its slot; invoice creation has a 20-second total budget and HTTP 402 is never returned unless the challenge was stored. Invoice creation is limited to "
        f"{settings.max_open_invoices_per_ip} open invoices per exact client IP, {settings.max_open_invoices_per_network} open per client network (IPv4 /24, IPv6 /48), "
        f"{settings.max_invoices_per_ip_per_hour} new invoices per hour per client network, "
        f"{settings.max_open_invoices_per_prefix} open and {settings.max_invoices_per_prefix_per_hour} new invoices per hour per /16 or /32 prefix, and "
        f"a global token bucket for new pending invoices ({settings.max_invoices_global_burst} burst, "
        f"{settings.max_invoices_global_per_hour}/hour sustained; HTTP 429 when exhausted) with "
        f"{settings.invoice_paying_reserve_percent}% held as a floor for paying networks and verified settled token holders, "
        "so four capped /16 prefixes leave burst headroom for new callers.\n\n"
        "## L402 payment flow (single-use token)\n"
        "1. Send the request with JSON body and no `Authorization` header. The API replies with HTTP 402, "
        "the header `WWW-Authenticate: L402 macaroon=\"...\", invoice=\"...\"`, and a JSON body containing "
        "`macaroon`, `invoice`, `payment_hash`, `price_sats`, `expires_at` and `instructions`.\n"
        "2. Pay the BOLT-11 invoice and keep the 32-byte preimage (64 hex characters) from your wallet.\n"
        "3. Retry the same request with the header `Authorization: L402 <macaroon>:<preimage>`.\n\n"
        "Tokens are single-use and stay redeemable for at least 24 hours after the invoice expires (`SINGLE_USE_TOKEN_GRACE_SECONDS`, default 86400); only successful 2xx responses charge, so transient 5xx failures leave the token unused. A missing token receives HTTP 402; every invalid, "
        "expired, revoked, reused or wrong-endpoint token receives one uniform HTTP 401 response. A successful "
        "successful paid request returns HTTP 2xx, the headers `X-L402-Paid-Sats` and `X-L402-Receipt`, and an "
        "`X-L402-Topup-Hint` for prepaid credit.\n\n"
        "## Execution receipts\n"
        "Every successful paid HTTP 2xx call (single-use L402, prepaid macaroon, top-up activation and paid "
        "A2A calls; never free-tier calls) returns `X-L402-Receipt: <base64url(payload)>.<base64url(sig)>`, "
        "an HMAC-SHA256 signed payload with `v`, `receipt_id` (16 hex), `endpoint`, `target_sha256`, "
        "`response_sha256`, `sats_charged`, `ts` and `kid` (8-hex key id). Receipts carry hashes only, "
        "are anchored in state.db in the same transaction as the charge, and can be verified for free at "
        f"`POST {VERIFY_RECEIPT_PATH}` with `{{\"receipt\": \"<token>\"}}` (optional `response_sha256`). "
        "Revoked key ids are rejected and previous keys verify during rotation.\n\n"
        "## Fair billing\n"
        "A single-use token is marked spent, or a prepaid balance is deducted, only after the request "
        "succeeds with HTTP 2xx. If the target URL fails, times out or returns an upstream error, the token "
        "or balance stays untouched. Input validation runs before any challenge, reservation or token is issued or spent. "
        "More than 5 upstream HTTP 502/504 responses from one client network within 10 minutes trigger an "
        "exponential HTTP 429 cooldown (15 seconds up to 300 seconds) so uncharged failures cannot be used "
        "to stress Chromium or search providers.\n\n"
        f"{demo_line}\n"
        "## Revenue milestone\n"
        "Realized revenue (single-use payments plus consumed prepaid calls) is stored in euro at the "
        f"BTC/EUR rate on receipt (Kraken, then CoinGecko, cached for 15 minutes; offline fallback "
        f"{settings.fallback_btc_eur_rate:.2f}). The Level 1 goal is EUR {settings.revenue_goal_eur:.2f} on realized "
        "revenue, so unspent prepaid top-ups do not count. When realized revenue exceeds it, the API logs a "
        "milestone line and adds the header `X-Revenue-Milestone` to the response that crossed the goal. "
        "Run `python -m app.revenue` "
        "for a CLI report in sats and euro, or `python -m app.revenue --digest` for a 24-hour and total digest. Use `python -m app.revenue --rekey-ledger` to re-sign the ledger with the current primary key after rotation, and `--verify`, `--integrity` or `--drill` for chain, status and backup verification.\n\n"
        "## Discovery\n"
        f"- {base}/llms.txt: compact instructions for LLMs and agents.\n"
        f"- {base}/llms-full.txt: complete API guide with request/response examples.\n"
        f"- {base}/robots.txt: crawler policy welcoming AI crawlers and agents (security contact: {CONTACT_EMAIL}).\n"
        f"- {base}/openapi.json: this OpenAPI 3.1 schema (operation extensions `x-price-sats`).\n"
        f"- {base}/.well-known/ai-plugin.json: AI plugin manifest.\n"
        f"- {base}/.well-known/mcp.json, {base}{MCP_CARD_PATH} and {base}{MCP_DOT_PATH}: MCP server and tool manifest.\n"
        f"- {base}{SERVER_CARD_PATH}: MCP server card.\n"
        f"- {base}{AGENT_CARD_PATH} and {base}{AGENT_CARD_ALIAS_PATH}: A2A Agent Card.\n"
        f"- {base}/: JSON service index, or a self-contained HTML landing page when Accept prefers HTML (no external assets or trackers).\n"
        f"- {base}{TOPUP_PAGE_PATH}: prepaid top-up page with Lightning QR code (no external scripts or trackers).\n"
        f"- {base}{PLAYGROUND_PAGE_PATH}: live browser test page for metadata and DNS/TLS calls (free tier, strict CSP, no external assets).\n"
        f"- {base}{ABOUT_PATH}: about, live prices and public revenue/call counters.\n"
        f"- {base}{ECONOMICS_PATH}: transparent cost model and cash rule.\n"
        f"- {base}{TERMS_PATH}, {base}{PRIVACY_PATH} and {base}{LEGAL_PATH}: terms, privacy statement and fair-billing/refund policy.\n"
        f"- {base}{CONTACT_PATH}: project contact point, security reporting and discovery links (JSON or HTML).\n"
        f"- {base}{SITEMAP_PATH}: XML sitemap of public pages and discovery endpoints.\n"
        f"- {base}{X402_DISCOVERY_PATH}, {base}{X402_DISCOVERY_JSON_PATH} and {base}{L402_DISCOVERY_PATH}: "
        "HTTP 402 payment discovery for L402 over Bitcoin Lightning, free tier, prepaid credit and live euro prices.\n"
        f"- {base}/pricing: live satoshi and euro price sheet.\n"
        f"- {base}/v1/models: OpenAI-compatible capability catalog.\n"
        f"- {base}{VERIFY_RECEIPT_PATH}: free receipt verification (POST).\n\n"
        "## Limits and security\n"
        "- Maximum request body: 1 MiB. Burst rate limits use per-client buckets (IPv4 /32; IPv6 /48). "
        "Free-tier and fuzzing/abuse limits use network blocks (IPv4 /24; IPv6 /48).\n"
        "- Only public http/https URLs on ports 80 and 443 are fetched. Localhost, private, loopback, "
        "link-local, reserved and NAT64 IPv6 addresses are blocked before every request and on every redirect "
        "(DNS pinning prevents rebinding). The whole fetch (DNS, connect, redirects and body) has a hard "
        "deadline. HTML decoding maps only allowlisted linear-time web charsets in a bounded worker thread "
        "with a 2 second timeout; HTML parsing runs in a prewarmed bounded process pool with a 2 second "
        "deadline, a 300 second lifetime CPU backstop, a 1.5 second per-task CPU timer and a 1.5 MB input "
        "cap; TLS certificate parsing runs in a bounded two-worker thread pool with a 2 second deadline and "
        "hostname labels are capped before IDNA encoding. The fetch and search endpoints do not execute JavaScript.\n"
        "- `POST /v1/render-extract` uses a pooled warm sandboxed headless Chromium browser with a fresh, "
        "isolated BrowserContext per request, a hard 6-second deadline, at most 2 parallel renders and a "
        "2-second queue timeout (HTTP 503 with `Retry-After: 5`). Image, media and font requests are aborted, "
        "as are blob/filesystem/javascript/mailto/tel schemes, sendBeacon, prefetch links and WebSockets. "
        "Every browser request goes through a local proxy that checks the URL and pins the validated public "
        "IP, including loopback without a Chromium proxy bypass; the request guard and proxy share the "
        "pinned IP cache without a second DNS lookup, Alt-Svc headers are stripped and outbound request "
        "bytes are capped at 256 KiB per session; redirect chains are capped at 3 hops and "
        "the browser recycles after 25 renders and the gateway round-robins Docker DNS renderer replicas for --scale renderer=2. In Docker the renderer runs only on the internal `internal_renderer` network with no direct internet route and chains all browser egress through the controlled `renderer-egress` proxy (SafeBrowserProxy upstream chaining). Selectors are limited to 5 keys and 3 selectors per key "
        "(15 total), at most 6 combinator segments and 3 attribute brackets per selector; nested "
        ":has()/:not() pseudo-selectors are rejected. Extracted Markdown and metadata strip HTML comments, "
        "zero-width/bidi controls, hidden DOM nodes (including opacity:0 and transparent text) and fake "
        "system/tool delimiters to block indirect prompt injection after NFKC normalization, whitespace collapse and Markdown prefix stripping. External-data responses (`clean-markdown`, `extract-metadata`, `render-extract`, `web-search`, `dns-ssl-audit`) carry `X-Content-Trust: untrusted`; the MCP client and examples wrap them with an explicit `[UNTRUSTED EXTERNAL CONTENT]` marker.\n"
        "- `POST /v1/web-search` uses the same SSRF-safe fetcher with automatic provider fallback "
        "(Tavily, Brave Search, DuckDuckGo Lite, DuckDuckGo HTML), strips control characters from queries "
        "and drops result URLs that are not public http/https URLs. Free-tier searches skip Tavily and Brave "
        "and use DuckDuckGo only. Titles and snippets are sanitized before truncation.\n"
        "- Domain audits accept bare public domain names only and connect only to validated public IPs; mixed-script and Cyrillic/Greek punycode homographs are rejected.\n"
        "- Proxy headers are used for the client IP only when `TRUST_PROXY_HEADERS=true`; only the single "
        "configured `TRUSTED_PROXY_HEADER` (default `X-Forwarded-For`) is read, and only when the socket peer "
        "matches `TRUSTED_PROXY_IPS` (loopback `127.0.0.1/32,::1/128` by default). Tailscale CGNAT hops "
        "(100.64.0.0/10) are skipped only behind a trusted proxy peer."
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
        f"- [{base}/llms.txt]({base}/llms.txt): compact instructions for LLMs and agents.",
        f"- [{base}/llms-full.txt]({base}/llms-full.txt): complete API guide with request/response examples.",
        f"- [{base}/robots.txt]({base}/robots.txt): crawler policy welcoming AI crawlers and agents.",
        f"- [{base}/openapi.json]({base}/openapi.json): OpenAPI schema with `x-price-sats` extensions and the `L402` security scheme.",
        f"- [{base}/.well-known/ai-plugin.json]({base}/.well-known/ai-plugin.json): AI plugin manifest (paid endpoints require L402).",
        f"- [{base}/.well-known/mcp.json]({base}/.well-known/mcp.json): MCP server manifest, tools and prices (aliases: {base}{MCP_CARD_PATH} and {base}{MCP_DOT_PATH}).",
        f"- [{base}{SERVER_CARD_PATH}]({base}{SERVER_CARD_PATH}): MCP server card with one-command start, tools, prices and auth.",
        f"- [{base}{AGENT_CARD_PATH}]({base}{AGENT_CARD_PATH}): A2A Agent Card (also at [{base}{AGENT_CARD_ALIAS_PATH}]({base}{AGENT_CARD_ALIAS_PATH})).",
        f"- [{base}{A2A_PATH}]({base}{A2A_PATH}): A2A JSON-RPC 2.0 bridge (also at [{base}{A2A_MESSAGE_SEND_PATH}]({base}{A2A_MESSAGE_SEND_PATH})).",
        f"- [{base}{TOPUP_PAGE_PATH}]({base}{TOPUP_PAGE_PATH}): prepaid top-up page with a Lightning QR code and ready-to-copy L402 header.",
        f"- [{base}{PLAYGROUND_PAGE_PATH}]({base}{PLAYGROUND_PAGE_PATH}): live browser test page for `POST /v1/extract-metadata` (5 sats) and `POST /v1/dns-ssl-audit` (15 sats) using the free tier, with invoice display and a 5,000-sat /topup link on HTTP 402.",
        f"- [{base}{ABOUT_PATH}]({base}{ABOUT_PATH}): about, prices and public revenue/call counters.",
        f"- [{base}{ECONOMICS_PATH}]({base}{ECONOMICS_PATH}): transparent cost model and cash rule.",
        f"- [{base}{TERMS_PATH}]({base}{TERMS_PATH}): terms of service.",
        f"- [{base}{PRIVACY_PATH}]({base}{PRIVACY_PATH}): privacy statement (zero-signup, no tracking cookies, no permanent IP storage).",
        f"- [{base}{LEGAL_PATH}]({base}{LEGAL_PATH}): fair-billing and refund policy. Contact: {CONTACT_URL} or {CONTACT_EMAIL}.",
        f"- [{base}{CONTACT_PATH}]({base}{CONTACT_PATH}): project contact, security reporting and discovery links (email {CONTACT_EMAIL}).",
        f"- [{base}{SITEMAP_PATH}]({base}{SITEMAP_PATH}): XML sitemap of public pages and discovery endpoints.",
        f"- [{base}{X402_DISCOVERY_PATH}]({base}{X402_DISCOVERY_PATH}): HTTP 402 payment discovery for L402 over Bitcoin Lightning, free tier, prepaid top-ups, live satoshi/euro prices and endpoint links.",
        f"- [{base}{X402_DISCOVERY_JSON_PATH}]({base}{X402_DISCOVERY_JSON_PATH}): JSON alias of the HTTP 402 payment discovery document.",
        f"- [{base}{L402_DISCOVERY_PATH}]({base}{L402_DISCOVERY_PATH}): L402 payment discovery document (same HTTP 402 schema).",
        f"- [{base}/pricing]({base}/pricing): live satoshi and euro price sheet (also at {base}/api/pricing).",
        f"- [{base}/v1/models]({base}/v1/models): OpenAI-compatible capability catalog (also at {base}/api/models).",
        f"- [{base}/v1/topup]({base}/v1/topup): prepaid top-up tiers, EUR and USD estimates and instructions (GET is free; POST creates an L402 invoice challenge).\n"
        f"- [{base}{PREPAID_BALANCE_PATH}]({base}{PREPAID_BALANCE_PATH}): free prepaid balance check (`POST` with `Authorization: L402 <macaroon>:<preimage>`; returns balance, expiry, remaining calls and `quick_topup`).\n"
        f"- [{base}/v1/models]({base}/v1/models) prices and `/pricing`, `/.well-known/x402` and `/economics` include USD display fields (`price_usd`, `recommended_topup_usd`, `btc_usd_rate`, `btc_usd_source`); the ledger and revenue goal stay in EUR.",
        f"- [{base}/v1/verify-receipt]({base}/v1/verify-receipt): free receipt verification (`POST` with `{{\"receipt\": \"<token>\"}}`; optional `response_sha256`).",
        f"- [{base}/healthz]({base}/healthz): health check.",
        "",
        "## Quick example",
        "",
        f"Request: `POST {base}/v1/extract-metadata`",
        'Body: `{"url":"https://example.com/article"}`',
        "Free success: `HTTP 200` with `X-Free-Calls-Remaining: 4`, `X-Free-Calls-Limit: 5` and JSON metadata (`title`, `language`, `canonical_url`, `open_graph`, `json_ld`, `external_links`).",
        'Paid challenge: `HTTP 402` with `WWW-Authenticate: L402 macaroon="<macaroon>", invoice="<bolt11-invoice>"`; retry with `Authorization: L402 <macaroon>:<preimage>` to get `HTTP 200` with `X-L402-Paid-Sats: 5` and `X-L402-Receipt`.',
        f"Full examples: {base}/llms-full.txt.",
        "",
        "## Free tier",
        "",
    ]
    if settings.free_calls_per_window > 0:
        lines.extend(
            [
                f"- Every client network (IPv4 /24, IPv6 /48) gets {settings.free_calls_per_window} free calls per rolling {window} shared across the four light endpoints. `POST /v1/render-extract` is always paid. Calls four and five return `X-L402-Topup-Hint`; response bodies stay free of billing footers.",
                "- Free-tier web searches use DuckDuckGo only so Tavily and Brave Search credits stay reserved for paid calls.",
                f"- Global caps: {settings.free_global_daily_limit} free calls per 24 hours in total, {settings.free_web_search_daily_limit} free web searches per 24 hours and {settings.free_domain_hourly_limit} free calls per hour per target domain.",
                "- An empty User-Agent or a default scripting agent (`curl/`, `python-requests/`, `go-http-client/`, `wget/`) skips the free tier and receives HTTP 402 directly.",
                "- Free responses include `X-Free-Calls-Remaining`, `X-Free-Calls-Limit` and `X-Free-Calls-Reset` (seconds until the next slot frees up).",
                "- Input validation and SSRF checks run on free calls too before any invoice or slot is created; rejected input uses no slot. Accepted free calls commit their quota slot before the upstream fetch, so a failing or malicious upstream response still consumes it. Paid tokens and prepaid balances are charged only on HTTP 2xx; only 2xx responses count toward paid domain and daily search limits, and repeated failing queries hit a separate per-IP error limit.",
                "- When the free calls are used up, the API returns HTTP 402 with `reason: free_tier_exhausted`.",
                "- Free-tier and fuzzing/abuse limits group IPv4 by /24 and IPv6 by /48; burst rate limits stay per IPv4 /32 (IPv6 /48).",
                "- Proxy headers are used for the client IP only when `TRUST_PROXY_HEADERS=true`; only the configured `TRUSTED_PROXY_HEADER` (default `X-Forwarded-For`) is read from a peer listed in `TRUSTED_PROXY_IPS` (loopback by default). Tailscale CGNAT hops (100.64.0.0/10) are skipped only behind a trusted proxy peer.",
                "",
            ]
        )
    else:
        lines.extend(["- The free tier is disabled on this deployment.", ""])

    lines.extend(
        [
            "## When to use which tool (action triggers)",
            "",
            *[
                f"- `{spec.mcp_tool}` (`POST {spec.path}`, {spec.price_sats} sats): {_ACTION_TRIGGERS.get(spec.mcp_tool, spec.summary)}"
                for spec in endpoints
            ],
            "",
            "## Paid endpoints (HTTP 402 / L402)",
            "",
        ]
    )
    for spec in endpoints:
        lines.extend(
            [
                f"### POST {spec.path} - {spec.price_sats} sats ({spec.name})",
                "",
                spec.description,
                f"Action trigger: {_ACTION_TRIGGERS.get(spec.mcp_tool, spec.summary)}",
                "",
                f"Request body: `{spec.input_example}` (JSON object, additional properties are rejected).",
                f"Response fields: {', '.join(f'`{field}`' for field in spec.output_fields)}.",
                "",
            ]
        )

    lines.extend(
        [
            "## A2A JSON-RPC 2.0 bridge",
            "",
            f"- `POST {base}{A2A_PATH}` (alias `POST {base}{A2A_MESSAGE_SEND_PATH}`) accepts JSON-RPC 2.0 envelopes with `jsonrpc: \"2.0\"`, an `id`, a `method` and `params`.",
            "- Methods: `message/send`, `tasks/send`, `tools/call`, or a direct tool name (`extract_metadata`, `clean_markdown`, `dns_ssl_audit`, `web_search`, `render_extract`).",
                        "- DataPart data is a flat object such as `{\"tool\":\"clean_markdown\",\"url\":\"https://example.com\"}`; TextPart `text` is that JSON object as a string. `tools/call` also accepts `{\"name\":\"clean_markdown\",\"arguments\":{...}}`.",
            "- The bridge runs the same five services, free tier, Fair Billing, validation and L402 middleware as `/v1/*`; prices stay 5/10/15/20/35 sats. Free responses keep `X-Free-Calls-Remaining` and return a completed A2A Task with a DataPart artifact. Response bodies stay free of billing footers.",
            "- HTTP 402 keeps `WWW-Authenticate: L402 macaroon=\"...\", invoice=\"...\"` and returns a JSON-RPC error `-32002` with `macaroon`, `invoice`, `price_sats`, `topup` (5,000 sats recommended), `quick_topup`, `payment_options` and a `/topup` page link. Retry the same request with `Authorization: L402 <macaroon>:<preimage>`.",
            "- Invalid envelopes and tool arguments use strict `extra=forbid`, reject duplicate keys, null bytes and control characters, and count toward the fuzzing cooldown. `render_extract` is always paid through A2A too. HTTP 429/503 JSON-RPC errors include `error.data.retry_after` and `error.data.retryable`.",
            "",
            "## Recommended AI-agent workflow",
            "",
            "1. `POST /v1/web-search` (20 sats): find live sources for a query.",
            "2. `POST /v1/render-extract` (35 sats): render JavaScript pages (React, Next.js, SPA) in headless Chromium and extract clean Markdown, metadata and optional structured JSON via `selectors`.",
            "3. `POST /v1/extract-metadata` (5 sats) or `POST /v1/clean-markdown` (10 sats): pull metadata or clean Markdown from static pages.",
            "4. `POST /v1/dns-ssl-audit` (15 sats): audit DNS, SPF, DMARC and TLS for a domain.",
            "",
            "## Prepaid credit (multi-use macaroon)",
            "",
            f"1. Send `POST {base}{TOPUP_PATH}` with JSON body `{{\"amount_sats\": {HERO_TOPUP_SATS}}}`. Allowed amounts: {format_topup_amounts()} sats (5,000 sats is the recommended bundle).",
            f"   {format_topup_value()} Or open {base}{TOPUP_PAGE_PATH} for a Lightning QR code, the 1-Minute Agent Quickstart and a copy-ready L402 header.",
            "2. You receive HTTP 402 with a prepaid macaroon and a BOLT-11 invoice for the top-up amount.",
            "3. Pay the invoice and repeat the same request with `Authorization: L402 <macaroon>:<preimage>`. "
            "The API returns HTTP 200 with `balance_sats` and the header `X-L402-Balance-Remaining`.",
            "4. Send the same `Authorization` header to any paid endpoint. Each successful call deducts that "
            "endpoint's price (5, 10, 15, 20 or 35 sats) and returns `X-L402-Balance-Remaining`.",
            "",
            "Rules:",
            f"- A prepaid macaroon expires 12 months after the last activity ({_window_label(settings.prepaid_macaroon_expiry_seconds)} by default); activation and every successful prepaid charge renew the expiry. The invoice must be paid before `invoice_expires_at`.",
            "- A paid endpoint returns HTTP 402 with `reason: prepaid_not_activated` until the top-up is activated at `/v1/topup`.",
            "- When the balance is lower than the endpoint price, the API returns HTTP 402 with `reason: prepaid_insufficient_balance` and the header `X-L402-Balance-Remaining`.",
            "- Top-up requests never use a free call.",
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
            "5. On success you receive HTTP 200, the header `X-L402-Paid-Sats`, a signed `X-L402-Receipt` header and an `X-L402-Topup-Hint` for prepaid credit. The response header `WWW-Authenticate` is only sent with 402 responses.",
            "6. Receipts also accompany prepaid calls, top-up activations and paid A2A calls (never free-tier calls). Verify one for free with `POST /v1/verify-receipt` and `{\"receipt\": \"<token>\"}` (optional `response_sha256`); the response is `{\"valid\": true, \"receipt_id\": ..., \"endpoint\": ..., \"sats_charged\": ..., \"ts\": ..., \"ledger_anchored\": true}`. Receipts are HMAC-SHA256 signed (`<base64url(payload)>.<base64url(sig)>`), carry hashes only and are anchored in the ledger transaction.",
            "",
            "Rules:",
            f"- Tokens are macaroons bound to one endpoint and one price. They are single-use and stay redeemable for at least 24 hours after their {settings.invoice_expiry_seconds}-second invoice expires.",
            "- Free-tier and fuzzing/abuse limits group IPv4 clients by /24 and IPv6 clients by /48; burst rate limits stay per IPv4 /32 (IPv6 /48).",
            "- `POST /v1/clean-markdown`, `POST /v1/extract-metadata` and `POST /v1/web-search` do not execute JavaScript; pages are fetched as HTML and parsed server-side. Extracted Markdown and metadata strip HTML comments, zero-width/bidi controls, hidden DOM nodes and fake tool/system delimiters.",
            "- `POST /v1/render-extract` is always paid. It uses a pooled warm sandboxed headless Chromium browser with a fresh, isolated BrowserContext per request, a hard 6-second deadline, at most 2 parallel renders, a 2-second queue timeout (HTTP 503 + `Retry-After: 5`), image/media/font aborts, a hard per-session proxy byte cap (`RENDER_MAX_SESSION_BYTES`) and a 256 KiB outbound request cap (`RENDER_MAX_OUTBOUND_BYTES`). Every request goes through a validating proxy with a shared pinned IP cache and `Alt-Svc` stripped. WebSockets, WebRTC (UDP), SharedWorker, page workers, sendBeacon, prefetch links, blob/filesystem/javascript/mailto/tel schemes, `file://` and other non-http(s) schemes are blocked. Selectors are limited to 5 keys and 3 selectors per key (15 total), at most 6 combinator segments and 3 attribute brackets per selector.",
            f"- Invoice creation is limited to {settings.max_open_invoices_per_ip} open invoices per exact client IP, {settings.max_open_invoices_per_network} open per client network (IPv4 /24, IPv6 /48), {settings.max_invoices_per_ip_per_hour} new invoices per hour per client network, {settings.max_open_invoices_per_prefix} open and {settings.max_invoices_per_prefix_per_hour} new invoices per hour per /16 or /32 prefix, and a global token bucket for new pending invoices ({settings.max_invoices_global_burst} burst, {settings.max_invoices_global_per_hour}/hour sustained) with {settings.invoice_paying_reserve_percent}% held as a floor for paying networks and verified settled token holders, so four capped /16 prefixes leave burst headroom for new callers. An open invoice is reused only when the same exact client IP, endpoint, amount and explicit Idempotency-Key header are repeated; over-limit requests receive HTTP 429 with `Retry-After`. Malformed input returns HTTP 400/422 before any invoice is created.",
            "- Prices are in satoshis (sats): " + ", ".join(f"{spec.path} = {spec.price_sats} sats" for spec in endpoints) + ".",
            "",
            "## Fair billing",
            "",
            "- A single-use token is marked spent only after the request succeeds with HTTP 2xx; it stays redeemable for at least 24 hours after its invoice expires. If the target URL fails, times out or returns an upstream error, the token stays unused.",
            "- A prepaid balance is deducted only after the request succeeds with HTTP 2xx. A failed call leaves the balance untouched. Only 2xx responses count toward paid domain and daily search limits.",
            "- Free-tier slots are committed before the upstream fetch; accepted calls consume their slot even when the upstream fails or returns hostile HTML.",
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
                "Every HTTP 402 JSON body includes `demo_preimage`; use that value as `<preimage>` in the `Authorization` header "
                "for both top-ups and paid endpoints.",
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
            "The repository ships `mcp_server.py` (MCP over stdio) with five tools for paid calls: `clean_markdown`, `extract_metadata`, `render_extract`, `web_search` and `dns_ssl_audit`, plus the free read-only tool `check_balance` (also available via A2A method `check_balance` and `POST /v1/prepaid/balance`).",
            mcp_payment_line,
            "The MCP client requires an `https://` API base URL (loopback hosts are allowed over plain HTTP only for local development), keeps one pooled HTTP client per session, reports HTTP 429/503 with structured `retry_after` and `retryable` details, and closes the client on shutdown.",
            f"Machine-readable manifests: {base}/.well-known/mcp.json, {base}{SERVER_CARD_PATH}, {base}{MCP_CARD_PATH} and {base}{MCP_DOT_PATH}.",
            f"One-line MCP start: `{MCP_UVX_COMMAND}` (or `uvx satsforge-mcp` when published); from a clone: `L402_API_BASE_URL={base} python mcp_server.py`.",
            "No account, API key, credit card or KYC is required. For repeat calls, buy the 5,000-sat bundle at `/topup` (up to 1,000 light calls).",
            f"Live progress badge: {base}/badge/sustainability.svg (SVG).",
            "",
            "## Limits and security",
            "",
            f"- Rate limit: {settings.rate_limit_requests} requests per {settings.rate_limit_window_seconds} seconds per client IP (HTTP 429 with `Retry-After`). Static GET pages use a separate 600/min read bucket, `/topup/qr.svg` uses 30/min per IP, and `/topup/status` uses 30/min per exact IP plus 15/min per (network, payment_hash); if the top-up status lookup leader is cancelled, waiting requests return HTTP 503 with `Retry-After`. Repeated failing queries on `/v1/*` data endpoints and `/a2a` hit a separate per-IP error limit (`ERROR_RATE_LIMIT_REQUESTS`, default 20 per minute) with HTTP 429; top-up routes and `/v1/prepaid/balance` stay exempt.",
            "- Maximum request body: 1 MiB (HTTP 413 above the limit).",
            "- Outbound fetches accept only public http/https URLs on ports 80/443. Localhost, private, loopback, link-local and reserved addresses are rejected before the request and on every redirect. DNS answers are pinned to the validated IP. The whole fetch chain has one hard deadline. DNS/TLS audits use one shared 12-second DNS/TLS deadline.",
            "- HTML decoding uses an explicit linear-time charset allowlist in a bounded worker thread with a 2 second timeout; unknown charsets fall back to UTF-8. HTML parsing runs in a bounded process pool (two workers, 2 second deadline) and rejects input above 1.5 MB. Fetch and render downloads abort at 1,500,000 bytes.",
            "- More than 5 upstream HTTP 502/504 responses from one client network in 10 minutes trigger an exponential HTTP 429 cooldown (15 seconds up to 300 seconds).",
            "- Domain audits accept bare public domain names only (no URL, port or IP address).",
            "- Free-tier and fuzzing/abuse limits group IPv4 by /24 and IPv6 by /48; burst rate limits stay per IPv4 /32 (IPv6 /48).",
            "- `POST /v1/clean-markdown`, `POST /v1/extract-metadata` and `POST /v1/web-search` do not execute JavaScript; pages are fetched as HTML and parsed server-side.",
            "- `POST /v1/render-extract` is always paid. It uses a pooled warm sandboxed headless Chromium browser with a fresh, isolated BrowserContext per request, a hard 6-second deadline, at most 2 parallel renders, a 2-second queue timeout (HTTP 503 + `Retry-After: 5`), image/media/font aborts and a hard per-session proxy byte cap (`RENDER_MAX_SESSION_BYTES`). In Docker the renderer is attached only to the internal `internal_renderer` network with no direct internet route and chains browser egress through the controlled `renderer-egress` validating proxy. WebSockets, WebRTC (UDP), SharedWorker, page workers, sendBeacon, prefetch links, blob/filesystem/javascript/mailto/tel schemes, `file://` and other non-http(s) schemes are blocked. Selectors are limited to 5 keys and 3 selectors per key (15 total), at most 6 combinator segments and 3 attribute brackets per selector. External-data responses (`clean-markdown`, `extract-metadata`, `render-extract`, `web-search`, `dns-ssl-audit`) carry `X-Content-Trust: untrusted`, and the MCP client and examples wrap them with an explicit `[UNTRUSTED EXTERNAL CONTENT]` marker.",
            "- `POST /v1/web-search` tries the configured providers in order (Tavily, Brave Search, DuckDuckGo Lite, DuckDuckGo HTML) through the SSRF-safe fetcher, automatically falls back on HTTP 429/5xx, timeouts or bot challenges, rejects control characters in queries and drops result URLs that are not public http/https URLs. Free-tier searches use DuckDuckGo only. Titles and snippets are sanitized before truncation.",
            "- Payments, ledger, tokens, prepaid balances and challenges are stored in state.db; rate limits, free calls, metrics and abuse tables live in ephemeral.db (both WAL mode). Only the worker holding the meta leader lease runs integrity, maintenance and backup loops; verified backups keep the last 50 and recovery drill summaries go into alerts. Archived records in `archive.sqlite3` older than 30 days are purged (with `VACUUM`) during startup and periodic leader maintenance. Live mode (or `INTEGRITY_ENFORCE=true`) verifies the HMAC-SHA256 `integrity.manifest.json` over all `app/**/*.py` files and `mcp_server.py` at startup and exits with status 1 on any hash mismatch, missing file, added `.py` file or manifest signature mismatch; sign after every source edit with `python -m app.integrity --sign` (`INTEGRITY_SECRET` falls back to `L402_SECRET_KEY`), and `.gitattributes` pins `*.py` to LF so hashes match clean Linux and Windows checkouts. Preimages and secrets are never stored or logged.",
            "",
        ]
    )
    return "\n".join(lines)


def build_llms_full_txt(
    settings: Settings, endpoints: tuple[EndpointSpec, ...] = ENDPOINTS
) -> str:
    base = settings.public_base_url
    lines = [
        build_llms_txt(settings, endpoints).rstrip(),
        "",
        "## Exact request and response examples",
        "",
        "### Extract metadata (free tier then L402)",
        "",
        f"Request: `POST {base}/v1/extract-metadata`",
        "Header: `Content-Type: application/json`",
        'Body: `{"url":"https://example.com/article"}`',
        "",
        "Free-tier success: `HTTP/1.1 200 OK`",
        "Headers: `X-Free-Calls-Remaining: 4`, `X-Free-Calls-Limit: 5`, `X-Free-Calls-Reset: 86400`, `X-Content-Trust: untrusted`",
        'Body: `{"requested_url":"https://example.com/article","url":"https://example.com/article","title":"Example Domain","language":"en","canonical_url":"https://example.com/article","open_graph":{},"json_ld":null,"external_links":[]}`',
        "",
        "Payment challenge: `HTTP/1.1 402 Payment Required`",
        'Header: `WWW-Authenticate: L402 macaroon="<macaroon>", invoice="<bolt11-invoice>"`',
        'Body fields: `error`, `reason`, `message`, `endpoint`, `method`, `price_sats` (5), `currency`, `payment_hash`, `invoice`, `macaroon`, `expires_at`, `quick_topup`, `instructions`',
        "",
        "### L402 Lightning payment flow",
        "",
        f"1. Send `POST {base}/v1/extract-metadata` without `Authorization` and receive `HTTP 402` with a 5-sat BOLT-11 invoice and macaroon.",
        "2. Pay the invoice with any Lightning wallet and keep the 64-hex preimage.",
        "3. Retry the same request with `Authorization: L402 <macaroon>:<preimage>`.",
        "Response: `HTTP/1.1 200 OK` with `X-L402-Paid-Sats: 5` and `X-L402-Receipt: <base64url(payload)>.<base64url(sig)>`.",
        "",
        "### Clean Markdown example",
        "",
        f"Request: `POST {base}/v1/clean-markdown`",
        'Body: `{"url":"https://example.com/article"}`',
        'Response: `{"requested_url":"https://example.com/article","url":"https://example.com/article","title":"Example Domain","markdown":"# Example Domain\\n\\n...","word_count":138,"markdown_characters":512}`',
        "",
        "### Prepaid top-up example",
        "",
        f"Request: `POST {base}/v1/topup`",
        'Body: `{"amount_sats":5000}`',
        'Response `402`: `WWW-Authenticate: L402 macaroon="<topup-macaroon>", invoice="<bolt11-invoice>"`; body contains `macaroon`, `invoice`, `payment_hash`, `price_sats`, `expires_at`, `quick_topup`, `instructions`.',
        "After paying, repeat with `Authorization: L402 <topup-macaroon>:<preimage>`; `200` body includes `balance_sats` and header `X-L402-Balance-Remaining: 5000`.",
        "",
        "### Endpoint request bodies",
        "",
    ]
    for spec in endpoints:
        body = json.dumps(spec.input_example, separators=(",", ":"))
        fields = ", ".join(f"`{field}`" for field in spec.output_fields)
        lines.append(
            f"- `POST {base}{spec.path}` ({spec.price_sats} sats): `{body}`; response fields: {fields}."
        )
    lines.append("")
    return "\n".join(lines)


def build_ai_plugin(settings: Settings) -> dict[str, Any]:
    base = settings.public_base_url
    links = _discovery_links(settings)
    prices = {spec.path: spec.price_sats for spec in ENDPOINTS}
    window = _window_label(settings.free_tier_window_seconds)
    return {
        "schema_version": "v1",
        "version": settings.api_version,
        "name_for_human": "L402 Web Tools",
        "name_for_model": "l402_web_tools",
        "description_for_human": (
            "Live web search, JavaScript rendering with structured extraction, clean Markdown, structured metadata "
            "and DNS/TLS security audits for AI agents. "
            f"{settings.free_calls_per_window} free light calls per network every {window} (render is always paid), "
            "then pay per call with Bitcoin Lightning via L402 or prepaid credit. "
            f"Recommended prepaid bundle: {HERO_TOPUP_SATS:,} sats ({format_topup_value()})."
        ),
        "description_for_model": (
            "Five pay-per-call web tools for AI agents: POST /v1/web-search (20 sats) returns ranked live web search "
            "results (title, url, snippet, rank); POST /v1/render-extract (35 sats) renders a JavaScript page in "
            "sandboxed headless Chromium and returns clean Markdown, rendered metadata and optional structured JSON "
            "from a 'selectors' map; POST /v1/clean-markdown (10 sats) returns clean LLM-ready Markdown, title and "
            "word count; POST /v1/extract-metadata (5 sats) returns OpenGraph tags, JSON-LD, canonical URL, language "
            "and external links; POST /v1/dns-ssl-audit (15 sats) returns DNS (A, AAAA, MX, TXT, SPF, DMARC) and TLS "
            f"certificate findings as JSON. Each client network (IPv4 /24, IPv6 /48) gets "
            f"{settings.free_calls_per_window} free light calls per rolling {window}; render-extract is always paid. "
            "Free responses include X-Free-Calls-Remaining. After that, every paid endpoint requires "
            "L402 payment: call it to receive HTTP 402 with WWW-Authenticate: L402 macaroon=\"...\", invoice=\"...\", "
            "pay the BOLT-11 invoice, then retry with Authorization: L402 <macaroon>:<preimage>. Tokens are single-use. "
            f"Agents can also buy prepaid credit at POST /v1/topup ({format_topup_amounts()} sats; {HERO_TOPUP_SATS} sats recommended: {format_topup_value()}) and reuse one macaroon; each "
            "successful call deducts the endpoint price and returns X-L402-Balance-Remaining. Paid tokens and prepaid "
            "balances are charged only on HTTP 2xx, and only 2xx responses count toward paid domain and daily search limits; accepted free calls consume their free-tier slot before the "
            f"upstream fetch. Read {base}/llms.txt, {base}/llms-full.txt or {base}/openapi.json for full instructions. An MCP server is "
            f"described at {base}/.well-known/mcp.json."
        ),
        "auth": {
            "type": "user_http",
            "authorization_type": "custom",
            "custom_auth_header": "Authorization",
            "description": (
                "Free discovery routes need no authentication. Every paid endpoint requires L402: "
                "Authorization: L402 <macaroon>:<preimage>."
            ),
        },
        "api": {"type": "openapi", "url": links["openapi"]},
        "legal_info_url": links["terms"],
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
    """Build the MCP manifest with five paid tools and free read-only tools."""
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
        f"The first {settings.free_calls_per_window} calls per client network (IPv4 /24, IPv6 /48) every {window} "
        "on the light endpoints are free and need no payment. render-extract is always paid. "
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
            "the BOLT-11 invoice with a BIP-0173 Bech32 checksum check, verifies its prefix, amount, advertised "
            "endpoint price and both caps."
        )
    else:
        automatic_payment = (
            "mcp_server.py handles 402 automatically. "
            + free_line
            + "For real payments set L402_MCP_NWC_URL to a Nostr Wallet Connect connection string; "
            "L402_MCP_MAX_PRICE_SATS caps the price per call and L402_MCP_MAX_SESSION_SATS caps cumulative spend "
            "per session. Before paying, the client decodes the BOLT-11 invoice and verifies its amount is positive, "
            "matches the advertised endpoint price and obeys both caps. The invoice must pass the BIP-0173 Bech32 "
            "checksum and lnbc/lntb/lnbcrt prefix check. The client validates tool input before it requests an invoice."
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
        "free_tools": _free_tools(settings),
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


def build_security_txt(settings: Settings) -> str:
    """Build an RFC 9116 security.txt for vulnerability reports."""
    base = settings.public_base_url
    expires = (datetime.now(timezone.utc) + timedelta(days=180)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return (
        f"Contact: {CONTACT_URL}\n"
        f"Contact: {CONTACT_MAILTO}\n"
        f"Expires: {expires}\n"
        "Preferred-Languages: en, nl\n"
        f"Canonical: {base}{SECURITY_TXT_PATH}\n"
        f"Policy: {base}{LEGAL_PATH}\n"
    )


def build_a2a_descriptor(settings: Settings) -> dict[str, Any]:
    """Build the concise JSON descriptor served for GET /a2a."""
    base = settings.public_base_url
    return {
        "name": AGENT_CARD_NAME,
        "description": "A2A JSON-RPC 2.0 bridge for the L402 Web Tools API.",
        "version": settings.api_version,
        "protocol": "A2A",
        "transport": "JSON-RPC 2.0",
        "endpoint": f"{base}{A2A_PATH}",
        "alias": f"{base}{A2A_MESSAGE_SEND_PATH}",
        "http_method": "POST",
        "methods": list(A2A_METHODS),
        "authorization": "L402 <macaroon>:<preimage>",
        "agent_card": f"{base}{AGENT_CARD_PATH}",
        "documentation": f"{base}/llms.txt",
    }


def _docs_enabled(settings: Settings) -> bool:
    return bool(getattr(settings, "demo_mode", False) or getattr(settings, "enable_api_docs", False))


def build_robots_txt(settings: Settings) -> str:
    base = settings.public_base_url
    docs_enabled = _docs_enabled(settings)
    lines = ["User-agent: *", "Allow: /", ""]
    for agent in CRAWLER_AGENTS:
        lines.append(f"User-agent: {agent}")
        lines.extend(
            f"Allow: {path}"
            for path in CRAWLER_ALLOW_PATHS
            if docs_enabled or path != "/docs"
        )
        lines.append("")
    lines.extend([f"Sitemap: {base}{SITEMAP_PATH}", ""])
    return "\n".join(lines)


def build_sitemap(settings: Settings) -> str:
    """Build a valid XML sitemap for public pages and discovery endpoints."""
    base = settings.public_base_url
    docs_enabled = _docs_enabled(settings)
    paths = (
        SITEMAP_PATHS
        if docs_enabled
        else tuple(path for path in SITEMAP_PATHS if path not in ("/docs", "/redoc"))
    )
    lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">',
    ]
    for path in paths:
        lines.append(f"  <url><loc>{xml_escape(f'{base}{path}')}</loc></url>")
    lines.append("</urlset>")
    return "\n".join(lines) + "\n"


def prefers_html(accept_header: str | None) -> bool:
    """Return True when Accept prefers HTML over JSON, honouring q-values."""
    if not accept_header:
        return False
    html_q = 0.0
    json_q = 0.0
    wildcard_q = 0.0
    text_wildcard_q = 0.0
    for part in accept_header.split(","):
        tokens = [token.strip() for token in part.split(";")]
        media = tokens[0].lower()
        if not media or "/" not in media:
            continue
        q = 1.0
        for parameter in tokens[1:]:
            key, separator, value = parameter.partition("=")
            if separator and key.strip().lower() == "q":
                try:
                    q = float(value.strip())
                except ValueError:
                    q = 0.0
                if not 0.0 <= q <= 1.0:
                    q = 0.0
        if media in ("text/html", "application/xhtml+xml"):
            html_q = max(html_q, q)
        elif media == "application/json":
            json_q = max(json_q, q)
        elif media == "*/*":
            wildcard_q = max(wildcard_q, q)
        elif media == "text/*":
            text_wildcard_q = max(text_wildcard_q, q)
    html_effective = max(html_q, text_wildcard_q)
    json_effective = max(json_q, wildcard_q)
    return html_effective > 0.0 and html_effective > json_effective


def build_contact(settings: Settings) -> dict[str, Any]:
    """Build the project contact and security-reporting document."""
    base = settings.public_base_url
    return {
        "title": "Contact",
        "version": settings.api_version,
        "base_url": base,
        "contact": CONTACT_URL,
        "email": CONTACT_EMAIL,
        "issues": CONTACT_URL,
        "repository": REPOSITORY_URL,
        "security": f"{base}{LEGAL_PATH}",
        "security_policy": SECURITY_MD_URL,
        "security_reporting": {
            "email": CONTACT_EMAIL,
            "mailto": CONTACT_MAILTO,
            "issues": CONTACT_URL,
            "legal": f"{base}{LEGAL_PATH}",
            "security_md": SECURITY_MD_URL,
            "note": (
                "Report vulnerabilities without secrets, wallet connection strings, preimages or "
                "unpatched exploit details in public issues."
            ),
        },
        "discovery": _discovery_links(settings),
    }


def build_agent_card(settings: Settings) -> dict[str, Any]:
    """Build the A2A (Agent2Agent) Agent Card for this API."""
    base = settings.public_base_url
    window = _window_label(settings.free_tier_window_seconds)
    a2a_url = f"{base}{A2A_PATH}"
    message_send_url = f"{base}{A2A_MESSAGE_SEND_PATH}"
    tools_line = "; ".join(f"{spec.mcp_tool} ({spec.price_sats} sats)" for spec in ENDPOINTS)
    free_line = (
        f"Free tier: {settings.free_calls_per_window} free light calls per {window} per client network "
        "(IPv4 /24, IPv6 /48) on extract_metadata, clean_markdown, dns_ssl_audit and web_search; "
        "render_extract is always paid. "
    )
    bundle_line = (
        f"Recommended prepaid bundle: {HERO_TOPUP_SATS:,} sats at {base}{TOPUP_PATH} "
        f"(buyer page {base}/topup)."
    )
    shared_skill_line = f"Available tools: {tools_line}. {free_line}{bundle_line}"
    skills: list[dict[str, Any]] = []
    for spec in ENDPOINTS:
        trigger = _ACTION_TRIGGERS.get(spec.mcp_tool, spec.summary)
        skills.append(
            {
                "id": spec.mcp_tool,
                "name": spec.name,
                "description": (
                    f"{spec.description} {trigger} Tool: {spec.mcp_tool}. Price: {spec.price_sats} sats per call via L402. "
                    f"{shared_skill_line}"
                ),
                "action_trigger": trigger,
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
                "a2a_method": spec.mcp_tool,
                "a2a_endpoint": a2a_url,
            }
        )
    return {
        "name": AGENT_CARD_NAME,
        "description": SERVICE_TAGLINE,
        "version": settings.api_version,
        "protocolVersion": "0.3.0",
        "url": a2a_url,
        "additionalInterfaces": [
            {"url": a2a_url, "transport": "JSONRPC"},
            {"url": message_send_url, "transport": "JSONRPC"},
            {"url": f"{base}{TOPUP_PATH}", "transport": "HTTP+JSON"},
        ],
        "endpoints": {
            "a2a": a2a_url,
            "message_send": message_send_url,
            "topup": f"{base}{TOPUP_PATH}",
            "topup_page": f"{base}{TOPUP_PAGE_PATH}",
            "agent_card": f"{base}{AGENT_CARD_PATH}",
            "agent_card_alias": f"{base}{AGENT_CARD_ALIAS_PATH}",
            "llms_txt": f"{base}/llms.txt",
            "llms_full_txt": f"{base}{LLMS_FULL_PATH}",
        },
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
                f"{settings.free_calls_per_window} free light calls per {window} per client network "
                "(IPv4 /24; IPv6 /48). POST /v1/render-extract is always paid. After the free tier, paid "
                "endpoints answer with HTTP 402 L402 Lightning challenges, or agents can buy prepaid "
                f"multi-use credit at POST {base}{TOPUP_PATH}. POST {base}{A2A_PATH} (alias POST "
                f"{base}{A2A_MESSAGE_SEND_PATH}) exposes the same tools through JSON-RPC 2.0 and uses the "
                "same free tier, Fair Billing and L402 rules."
            ),
            "free_tier": _free_tier_summary(settings),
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
                "recommended_sats": HERO_TOPUP_SATS,
                "hero_bundle": topup_hero_bundle(),
                "multi_use": True,
                "balance_header": "X-L402-Balance-Remaining",
                "macaroon_expiry_seconds": settings.prepaid_macaroon_expiry_seconds,
                "expiry_policy": "12 months after the last activity",
                "renewed_on": "activation and every successful prepaid charge",
                "invoice_expiry_seconds": settings.invoice_expiry_seconds,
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
        "action_triggers": _ACTION_TRIGGERS,
        "onboarding": {
            "account_required": False,
            "api_key_required": False,
            "credit_card_required": False,
            "kyc_required": False,
            "topup_page": f"{base}{TOPUP_PAGE_PATH}",
            "recommended_bundle_sats": HERO_TOPUP_SATS,
            "topup_bundle_value": format_topup_value(),
            "mcp_command": MCP_UVX_COMMAND,
        },
        "badge": f"{base}/badge/sustainability.svg",
        "skills": skills,
        "free_tools": _free_tools(settings),
        "pricing": {
            "currency": "sat",
            "endpoint": f"{base}{PRICING_PATH}",
            "prices_sats": {spec.path: spec.price_sats for spec in ENDPOINTS},
        },
        "discovery": _discovery_links(settings),
    }


def _topup_tiers(rate: float, usd_rate: float) -> list[dict[str, Any]]:
    return [
        {
            "amount_sats": amount,
            "estimated_eur": round(sats_to_eur(amount, rate), 8),
            "estimated_usd": _usd(amount, usd_rate),
        }
        for amount in TOPUP_AMOUNTS
    ]


def build_pricing(
    settings: Settings,
    btc_eur_rate: float,
    rate_source: str = "fallback",
    *,
    btc_usd_rate: float | None = None,
    usd_rate_source: str = "fallback",
) -> dict[str, Any]:
    """Build the machine-readable pricing sheet in satoshis, euro and US dollars."""
    base = settings.public_base_url
    rate = float(btc_eur_rate)
    usd_rate, usd_source = _resolve_usd_rate(settings, btc_usd_rate, usd_rate_source)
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
                "price_usd": _usd(spec.price_sats, usd_rate),
            }
        )
    prepaid = _prepaid_summary(settings)
    return {
        "currency": "sat",
        "btc_eur_rate": rate,
        "btc_eur_rate_source": rate_source,
        "btc_eur_cache_seconds": settings.btc_eur_cache_seconds,
        "btc_usd_rate": usd_rate,
        "btc_usd_source": usd_source,
        "btc_usd_cache_seconds": settings.btc_eur_cache_seconds,
        "recommended_topup_usd": _usd(HERO_TOPUP_SATS, usd_rate),
        "free_tier": _free_tier_summary(settings),
        "endpoints": endpoints,
        "prepaid_topup": {
            "endpoint": prepaid["topup_endpoint"],
            "method": TOPUP_SPEC.method,
            "amounts_sats": prepaid["amounts_sats"],
            "recommended_sats": prepaid["recommended_sats"],
            "hero_bundle": prepaid["hero_bundle"],
            "topup_page": f"{base}{TOPUP_PAGE_PATH}",
            "tiers": _topup_tiers(rate, usd_rate),
            "balance_header": prepaid["balance_header"],
            "multi_use": prepaid["multi_use"],
            "macaroon_expiry_seconds": prepaid["macaroon_expiry_seconds"],
            "invoice_expiry_seconds": prepaid["invoice_expiry_seconds"],
            "description": TOPUP_SPEC.summary,
        },
    }


def build_payment_discovery(
    settings: Settings,
    btc_eur_rate: float,
    rate_source: str = "fallback",
    *,
    btc_usd_rate: float | None = None,
    usd_rate_source: str = "fallback",
) -> dict[str, Any]:
    """Build the free HTTP 402 payment discovery document from the pricing sheet."""
    pricing = build_pricing(
        settings,
        btc_eur_rate,
        rate_source,
        btc_usd_rate=btc_usd_rate,
        usd_rate_source=usd_rate_source,
    )
    descriptions = {spec.path: spec.description for spec in ENDPOINTS}
    endpoints = [
        {**entry, "description": descriptions[entry["path"]]}
        for entry in pricing["endpoints"]
    ]
    return {
        "schema_version": "1.0",
        "name": settings.app_name,
        "version": settings.api_version,
        "description": SERVICE_TAGLINE,
        "base_url": settings.public_base_url,
        "currency": pricing["currency"],
        "btc_eur_rate": pricing["btc_eur_rate"],
        "btc_eur_rate_source": pricing["btc_eur_rate_source"],
        "btc_eur_cache_seconds": pricing["btc_eur_cache_seconds"],
        "btc_usd_rate": pricing["btc_usd_rate"],
        "btc_usd_source": pricing["btc_usd_source"],
        "btc_usd_cache_seconds": pricing["btc_usd_cache_seconds"],
        "recommended_topup_usd": pricing["recommended_topup_usd"],
        "demo_mode": settings.demo_mode,
        "payment": {
            "protocol": "L402",
            "payment_method": "Bitcoin Lightning",
            "http_status": 402,
            "invoice_format": "BOLT-11",
            "challenge": {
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
        },
        "free_tier": pricing["free_tier"],
        "prepaid_topup": pricing["prepaid_topup"],
        "receipts": {
            "header": "X-L402-Receipt",
            "format": "<base64url(payload)>.<base64url(hmac-sha256)>",
            "algorithm": "HMAC-SHA256",
            "payload_fields": [
                "v",
                "receipt_id",
                "endpoint",
                "target_sha256",
                "response_sha256",
                "sats_charged",
                "ts",
                "kid",
            ],
            "verify": {
                "method": "POST",
                "url": f"{settings.public_base_url}/v1/verify-receipt",
                "body": {"receipt": "<token>", "response_sha256": "<optional 64-hex>"},
                "free": True,
            },
            "description": (
                "Every successful paid HTTP 2xx call returns a signed receipt header. "
                "Receipts carry hashes only (no raw URL, IP, macaroon or preimage) and are "
                "anchored in the state.db ledger in the same transaction as the charge."
            ),
        },
        "topup_hint": {
            "endpoint": f"{settings.public_base_url}{TOPUP_PATH}",
            "page": f"{settings.public_base_url}{TOPUP_PAGE_PATH}",
            "message": "A successful single-use 200 OK L402 call is one-off. Top up 5,000 sats of prepaid credit at /topup for repeated calls.",
        },
        "endpoints": endpoints,
        "discovery": _discovery_links(settings),
    }


def build_topup_info(
    settings: Settings,
    btc_eur_rate: float,
    rate_source: str = "fallback",
    *,
    btc_usd_rate: float | None = None,
    usd_rate_source: str = "fallback",
) -> dict[str, Any]:
    """Build the free GET /v1/topup discovery document for prepaid credit."""
    base = settings.public_base_url
    rate = float(btc_eur_rate)
    usd_rate, usd_source = _resolve_usd_rate(settings, btc_usd_rate, usd_rate_source)
    return {
        "currency": "sat",
        "btc_eur_rate": rate,
        "btc_eur_rate_source": rate_source,
        "btc_eur_cache_seconds": settings.btc_eur_cache_seconds,
        "btc_usd_rate": usd_rate,
        "btc_usd_source": usd_source,
        "btc_usd_cache_seconds": settings.btc_eur_cache_seconds,
        "recommended_topup_usd": _usd(HERO_TOPUP_SATS, usd_rate),
        "endpoint": f"{base}{TOPUP_PATH}",
        "method": TOPUP_SPEC.method,
        "amounts_sats": list(TOPUP_AMOUNTS),
        "recommended_sats": HERO_TOPUP_SATS,
        "hero_bundle": topup_hero_bundle(),
        "topup_page": f"{base}{TOPUP_PAGE_PATH}",
        "tiers": _topup_tiers(rate, usd_rate),
        "macaroon_validity_seconds": settings.prepaid_macaroon_expiry_seconds,
        "macaroon_validity_days": round(settings.prepaid_macaroon_expiry_seconds / 86400, 2),
        "invoice_expiry_seconds": settings.invoice_expiry_seconds,
        "balance_header": "X-L402-Balance-Remaining",
        "authorization_header": "Authorization: L402 <topup-macaroon>:<preimage>",
        "multi_use": True,
        "how_to_initiate": [
            f"1. POST {base}{TOPUP_PATH} with a JSON body {{\"amount_sats\": {HERO_TOPUP_SATS}}} "
            f"(allowed: {format_topup_amounts()}) and no Authorization header.",
            "2. The API returns HTTP 402 with a top-up macaroon, BOLT-11 invoice, payment_hash and instructions.",
            "3. Pay the invoice and POST the same amount to /v1/topup with 'Authorization: L402 <topup-macaroon>:<preimage>' to activate the balance.",
            "4. Send the same Authorization header to any paid endpoint; each HTTP 200 response shows the remaining balance in X-L402-Balance-Remaining.",
        ],
        "quick_topup": build_quick_topup(base),
    }


def build_models_catalog(
    settings: Settings,
    *,
    btc_usd_rate: float | None = None,
    usd_rate_source: str = "fallback",
) -> dict[str, Any]:
    """Build an OpenAI-compatible /v1/models catalog for the five web tools."""
    base = settings.public_base_url
    created = int(time.time())
    usd_rate, usd_source = _resolve_usd_rate(settings, btc_usd_rate, usd_rate_source)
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
                "price_usd": _usd(spec.price_sats, usd_rate),
                "currency": "sat",
                "input_schema": spec.input_schema,
                "output_fields": list(spec.output_fields),
            }
        )
    return {
        "object": "list",
        "data": data,
        "btc_usd_rate": usd_rate,
        "btc_usd_source": usd_source,
        "recommended_topup_usd": _usd(HERO_TOPUP_SATS, usd_rate),
    }


def _public_stats(settings: Settings, funnel: dict[str, Any] | None = None) -> dict[str, Any]:
    goal_eur = float(settings.revenue_goal_eur)
    if funnel:
        totals = funnel.get("totals", {})

        def _count(value: Any) -> int:
            if isinstance(value, dict):
                return sum(int(item) for item in value.values())
            try:
                return int(value or 0)
            except (TypeError, ValueError):
                return 0

        return {
            "goal_eur": funnel.get("goal_eur", goal_eur),
            "goal_purpose": funnel.get("goal_purpose", GOAL_PURPOSE),
            "goal_basis": "realized_revenue",
            "total_sats": funnel.get("total_sats", 0),
            "total_eur": funnel.get("total_eur", 0.0),
            "realized_revenue_sats": funnel.get("realized_revenue_sats", 0),
            "realized_revenue_eur": funnel.get("realized_revenue_eur", 0.0),
            "distance_to_goal_eur": funnel.get("distance_to_goal_eur", goal_eur),
            "free_calls_total": _count(totals.get("free_calls")),
            "challenges_402_total": _count(totals.get("challenges_402")),
            "topup_invoices_created_total": _count(totals.get("topup_invoices_created")),
            "topup_activations_total": _count(totals.get("topup_activations")),
            "paid_calls_total": _count(totals.get("paid_calls")),
        }
    return {
        "goal_eur": goal_eur,
        "goal_purpose": GOAL_PURPOSE,
        "goal_basis": "realized_revenue",
        "total_sats": 0,
        "total_eur": 0.0,
        "realized_revenue_sats": 0,
        "realized_revenue_eur": 0.0,
        "distance_to_goal_eur": goal_eur,
        "free_calls_total": 0,
        "challenges_402_total": 0,
        "topup_invoices_created_total": 0,
        "topup_activations_total": 0,
        "paid_calls_total": 0,
    }


def build_root_index(
    settings: Settings,
    funnel: dict[str, Any] | None = None,
    *,
    btc_usd_rate: float | None = None,
    usd_rate_source: str = "fallback",
) -> dict[str, Any]:
    base = settings.public_base_url
    prepaid = _prepaid_summary(settings)
    usd_rate, usd_source = _resolve_usd_rate(settings, btc_usd_rate, usd_rate_source)
    return {
        "name": settings.app_name,
        "version": settings.api_version,
        "description": SERVICE_TAGLINE,
        "base_url": base,
        "demo_mode": settings.demo_mode,
        "currency": "sat",
        "btc_usd_rate": usd_rate,
        "btc_usd_source": usd_source,
        "recommended_topup_usd": _usd(HERO_TOPUP_SATS, usd_rate),
        "paid_endpoints": [
            {
                "method": spec.method,
                "path": spec.path,
                "price_sats": spec.price_sats,
                "price_usd": _usd(spec.price_sats, usd_rate),
                "summary": spec.summary,
            }
            for spec in ENDPOINTS
        ],
        "free_tier": _free_tier_summary(settings),
        "prepaid_topup": {
            "endpoint": prepaid["topup_endpoint"],
            "method": TOPUP_SPEC.method,
            "amounts_sats": prepaid["amounts_sats"],
            "recommended_sats": prepaid["recommended_sats"],
            "hero_bundle": prepaid["hero_bundle"],
            "topup_page": f"{base}{TOPUP_PAGE_PATH}",
            "summary": TOPUP_SPEC.summary,
            "balance_header": prepaid["balance_header"],
        },
        "fair_billing": True,
        "payment": {
            "protocol": "L402",
            "challenge_status": 402,
            "challenge_header": 'WWW-Authenticate: L402 macaroon="...", invoice="..."',
            "authorization_header": "Authorization: L402 <macaroon>:<preimage>",
            "single_use": True,
        },
        "public_stats": _public_stats(settings, funnel),
        "discovery": _discovery_links(settings),
    }


def build_mcp_server_card(settings: Settings) -> dict[str, Any]:
    manifest = build_mcp_manifest(settings)
    return {
        "schema_version": "1.0",
        "name": "l402-web-tools",
        "version": settings.api_version,
        "description": SERVICE_TAGLINE,
        "homepage": settings.public_base_url,
        "repository": REPOSITORY_URL,
        "license": "MIT",
        "transport": "stdio",
        "one_command": f"L402_API_BASE_URL={settings.public_base_url} python mcp_server.py",
        "mcpServers": manifest["mcpServers"],
        "tools": manifest["tools"],
        "free_tools": manifest["free_tools"],
        "authentication": {
            "free_tier": manifest["payment"]["free_tier"],
            "l402": {
                "protocol": "L402",
                "challenge_status": 402,
                "challenge_header": 'WWW-Authenticate: L402 macaroon="...", invoice="..."',
                "authorization_header": "Authorization: L402 <macaroon>:<preimage>",
                "single_use": True,
            },
            "paid_endpoints_require_l402": True,
        },
        "pricing": {
            "currency": "sat",
            "prices_sats": {spec.path: spec.price_sats for spec in ENDPOINTS},
            "prepaid_topup": manifest["payment"]["prepaid"],
        },
        "payment": manifest["payment"],
        "discovery": _discovery_links(settings),
    }


def _cost_model() -> dict[str, Any]:
    return {
        "current_hosting": {
            "monthly_eur": 0.0,
            "description": "Free Tailscale host as permanent fallback option",
        },
        "domain": {"annual_eur_range": [10.0, 15.0]},
        "vps": {"monthly_eur_range": [3.0, 6.0]},
    }


def build_economics(
    settings: Settings,
    btc_eur_rate: float,
    rate_source: str = "fallback",
    funnel: dict[str, Any] | None = None,
    *,
    btc_usd_rate: float | None = None,
    usd_rate_source: str = "fallback",
) -> dict[str, Any]:
    goal_eur = float(settings.revenue_goal_eur)
    usd_rate, usd_source = _resolve_usd_rate(settings, btc_usd_rate, usd_rate_source)
    if funnel:
        revenue = {
            "goal_basis": "realized_revenue",
            "total_sats": funnel.get("total_sats", 0),
            "total_eur": funnel.get("total_eur", 0.0),
            "realized_revenue_sats": funnel.get("realized_revenue_sats", 0),
            "realized_revenue_eur": funnel.get("realized_revenue_eur", 0.0),
            "distance_to_goal_eur": funnel.get("distance_to_goal_eur", goal_eur),
            "goal_reached": bool(funnel.get("goal_reached", False)),
        }
    else:
        revenue = {
            "goal_basis": "realized_revenue",
            "total_sats": 0,
            "total_eur": 0.0,
            "realized_revenue_sats": 0,
            "realized_revenue_eur": 0.0,
            "distance_to_goal_eur": goal_eur,
            "goal_reached": False,
        }
    return {
        "currency": "EUR",
        "btc_eur_rate": float(btc_eur_rate),
        "btc_eur_rate_source": rate_source,
        "btc_usd_rate": usd_rate,
        "btc_usd_source": usd_source,
        "recommended_topup_usd": _usd(HERO_TOPUP_SATS, usd_rate),
        "prices_usd": {
            spec.path: _usd(spec.price_sats, usd_rate) for spec in ENDPOINTS
        },
        "effective_date": EFFECTIVE_DATE,
        "goal_eur": goal_eur,
        "goal_purpose": GOAL_PURPOSE,
        "current_monthly_cost_eur": 0.0,
        "cost_model": _cost_model(),
        "cash_rule": {
            "go_threshold_eur": goal_eur,
            "go_rule": (
                f"EUR {goal_eur:.2f} net revenue is the starting budget for the domain and one month of VPS testing."
            ),
            "recurring_cost_rule": (
                "Only take on fixed monthly costs at >= EUR 10.00 recurring net revenue per month."
            ),
            "annual_contract_rule": "No annual contracts without 12 months of cash coverage.",
            "no_go_rule": (
                f"Stay on the free Tailscale host while net revenue is below EUR {goal_eur:.2f}."
            ),
        },
        "revenue": revenue,
        "accounting": {
            "collected_cash_sats": (funnel or {}).get("collected_cash_sats", 0),
            "collected_cash_eur": (funnel or {}).get("collected_cash_eur", 0.0),
            "deferred_revenue_sats": (funnel or {}).get("deferred_revenue_sats", 0),
            "deferred_revenue_eur": (funnel or {}).get("deferred_revenue_eur", 0.0),
            "realized_revenue_sats": (funnel or {}).get("realized_revenue_sats", 0),
            "realized_revenue_eur": (funnel or {}).get("realized_revenue_eur", 0.0),
            "note": "Collected cash includes prepaid top-ups; deferred revenue is the unspent prepaid liability; realized revenue counts single-use calls plus consumed prepaid calls.",
        },
        "prepaid_expiry": {
            "policy": "12 months after the last activity",
            "seconds": settings.prepaid_macaroon_expiry_seconds,
            "renewed_on": "activation and every successful prepaid charge",
        },
        "public_stats": _public_stats(settings, funnel),
        "funnel": funnel,
        "contact": CONTACT_URL,
        "discovery": _discovery_links(settings),
    }


def build_about(settings: Settings, funnel: dict[str, Any] | None = None) -> dict[str, Any]:
    base = settings.public_base_url
    return {
        "name": settings.app_name,
        "version": settings.api_version,
        "description": SERVICE_TAGLINE,
        "base_url": base,
        "provider": PROVIDER_NAME,
        "repository": REPOSITORY_URL,
        "prices_sats": {spec.path: spec.price_sats for spec in ENDPOINTS},
        "free_tier": _free_tier_summary(settings),
        "prepaid_topup": topup_hero_bundle(),
        "prepaid_topup_summary": format_topup_value(),
        "prices_note": "Prices stay fixed at 5, 10, 15, 20 and 35 sats.",
        "economics": {
            "endpoint": f"{base}{ECONOMICS_PATH}",
            "goal_eur": float(settings.revenue_goal_eur),
            "goal_purpose": GOAL_PURPOSE,
        },
        "public_stats": _public_stats(settings, funnel),
        "legal": {
            "terms": f"{base}{TERMS_PATH}",
            "privacy": f"{base}{PRIVACY_PATH}",
            "legal": f"{base}{LEGAL_PATH}",
        },
        "contact": CONTACT_URL,
        "discovery": _discovery_links(settings),
    }


def build_terms(settings: Settings) -> dict[str, Any]:
    base = settings.public_base_url
    return {
        "title": "Terms of Service",
        "version": settings.api_version,
        "effective_date": EFFECTIVE_DATE,
        "base_url": base,
        "contact": CONTACT_URL,
        "summary": (
            "Pay-per-call web tools for AI agents paid with Bitcoin Lightning via L402 or prepaid credit."
        ),
        "terms": [
            {
                "heading": "Service",
                "text": (
                    "This API provides web search, JavaScript rendering, clean Markdown, metadata extraction "
                    "and DNS/TLS audits. Discovery routes are free. Paid endpoints require L402 payment or "
                    "prepaid credit."
                ),
            },
            {
                "heading": "Prices and payment",
                "text": (
                    "Prices are fixed in satoshis: clean-markdown 10, extract-metadata 5, dns-ssl-audit 15, "
                    "web-search 20 and render-extract 35 sats. Prepaid top-ups are available in "
                    f"{format_topup_amounts()} sats (5,000 sats recommended: {format_topup_value()}). "
                    f"Lightning payments are final; see the fair-billing policy at {base}{LEGAL_PATH}."
                ),
            },
            {
                "heading": "Prepaid credit and expiry",
                "text": (
                    "A prepaid macaroon remains valid for 12 months after its last activity. Activation "
                    "and every successful prepaid paid call renew the expiry to 12 months from that moment. "
                    "If no successful activity occurs for 12 months, the macaroon expires and any remaining "
                    "balance is no longer spendable. Prepaid credit is not redeemable for cash."
                ),
            },
            {
                "heading": "Acceptable use",
                "text": (
                    "Do not use the service for unlawful activity, to overload the service, to evade rate limits "
                    "or free-tier limits, or to attack targets through the fetch or render tools. Automated "
                    "abuse, invoice flooding and IP spoofing are blocked."
                ),
            },
            {
                "heading": "Availability",
                "text": (
                    "The service is provided as-is without warranty of availability or fitness for a particular "
                    "purpose. Upstream sites may fail or block requests; failed paid calls are not charged."
                ),
            },
            {
                "heading": "Changes",
                "text": (
                    "Features and limits may change to protect stability and security. Prices for existing "
                    "endpoints stay fixed at 5, 10, 15, 20 and 35 sats."
                ),
            },
            {
                "heading": "Liability and contact",
                "text": (
                    "Liability is limited to the amount paid for the affected call. Questions, abuse reports "
                    f"and refund requests: {CONTACT_URL}."
                ),
            },
        ],
        "discovery": _discovery_links(settings),
    }


def build_privacy(settings: Settings) -> dict[str, Any]:
    base = settings.public_base_url
    return {
        "title": "Privacy Statement",
        "version": settings.api_version,
        "effective_date": EFFECTIVE_DATE,
        "base_url": base,
        "contact": CONTACT_URL,
        "summary": "Zero-signup API with no tracking cookies, no ads and no permanent IP storage.",
        "practices": [
            {
                "heading": "No accounts or cookies",
                "text": "There is no sign-up, no login, no tracking cookie and no advertising or analytics script.",
            },
            {
                "heading": "IP addresses",
                "text": (
                    "Client IP addresses are processed transiently for per-IP burst rate limiting. Invoice quotas, "
                    "free-tier and schema-fuzzing limits store only network buckets: IPv4 /24 and IPv6 /48. "
                    "Free-tier rows keep that network bucket for the 24-hour free-tier window and invoice challenge "
                    "rows for 1 hour; a periodic cleanup task deletes expired rows. IP addresses are not stored "
                    "permanently, and Uvicorn access logging is disabled. The application writes one structured "
                    "line per request with only the IPv4 /24 or IPv6 /48 network bucket (never the raw client IP) "
                    "and skips successful GET /healthz requests."
                ),
            },
            {
                "heading": "Aggregate metrics",
                "text": (
                    "Daily counters store only aggregate numbers per day and per endpoint: free calls, 402 "
                    "challenges, top-up invoices created, top-up activations, paid calls and revenue in sats. "
                    "These counters contain no IP addresses, no user identifiers and no personal data."
                ),
            },
            {
                "heading": "Payment data",
                "text": (
                    "Lightning invoices, macaroons, payment hashes and payment status are processed to deliver "
                    "paid calls. Preimages and wallet secrets are never stored or logged. The API never asks "
                    "for an email address."
                ),
            },
            {
                "heading": "Target data and retention",
                "text": (
                    "URLs requested through the tools are processed to deliver the result and are kept only "
                    "inside transient rate-limit and free-tier windows. Request bodies and results are not "
                    "sold or shared. Public counters at / and /economics are aggregate and anonymous."
                ),
            },
        ],
        "discovery": _discovery_links(settings),
    }


def build_legal(settings: Settings) -> dict[str, Any]:
    base = settings.public_base_url
    return {
        "title": "Fair Billing and Refund Policy",
        "version": settings.api_version,
        "effective_date": EFFECTIVE_DATE,
        "base_url": base,
        "contact": CONTACT_URL,
        "contact_email": CONTACT_EMAIL,
        "policy": [
            {
                "heading": "Pay only for successful calls",
                "text": (
                    "A single-use L402 token is marked spent only after the request returns HTTP 2xx; it stays redeemable for at least 24 hours after its invoice expires. If the target fails, times out or returns an upstream error, the token stays unused."
                ),
            },
            {
                "heading": "Prepaid balance",
                "text": (
                    "A prepaid balance is deducted only after a request returns HTTP 2xx. Failed calls leave "
                    "the balance untouched. Only 2xx responses count toward paid domain and daily search limits. Each successful call deducts the fixed endpoint price and returns "
                    "X-L402-Balance-Remaining."
                ),
            },
            {
                "heading": "Validation and browser failures",
                "text": (
                    "Input validation runs before any token is spent or balance is deducted. If a render or "
                    "upstream step fails, the reserved balance is released."
                ),
            },
            {
                "heading": "Invoices and expiry",
                "text": (
                    f"Lightning invoices expire after {settings.invoice_expiry_seconds} seconds. A paid single-use token stays redeemable for at least 24 hours after its invoice expires. An open invoice is reused only when the same exact client IP, endpoint, amount and explicit Idempotency-Key header are repeated."
                ),
            },
            {
                "heading": "Refunds",
                "text": (
                    "Lightning payments are final. If a paid call fails after your token or balance was charged, "
                    "or you were charged twice for the same request, open an issue with the payment hash and "
                    f"request details at {CONTACT_URL} or email {CONTACT_EMAIL}. Valid claims are refunded in sats via Lightning or "
                    "credited to the prepaid balance."
                ),
            },
        ],
        "discovery": _discovery_links(settings),
    }

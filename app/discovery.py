"""Self-discovery documents generated from settings and the endpoint catalog."""

from __future__ import annotations

from typing import Any

from .catalog import ENDPOINTS, SERVICE_TAGLINE, EndpointSpec
from .config import Settings


def _discovery_links(settings: Settings) -> dict[str, str]:
    base = settings.public_base_url
    return {
        "llms_txt": f"{base}/llms.txt",
        "openapi": f"{base}/openapi.json",
        "ai_plugin": f"{base}/.well-known/ai-plugin.json",
        "mcp_manifest": f"{base}/.well-known/mcp.json",
        "health": f"{base}/healthz",
    }


def _price_list(endpoints: tuple[EndpointSpec, ...] = ENDPOINTS) -> str:
    return "\n".join(f"- `POST {spec.path}`: {spec.price_sats} sats. {spec.summary}" for spec in endpoints)


def openapi_description(settings: Settings) -> str:
    base = settings.public_base_url
    demo_line = (
        "- Demo mode is enabled (DEMO_MODE=true). Payments are simulated and each HTTP 402 JSON body "
        "contains `demo_preimage`; use it as `<preimage>` to test the full L402 flow.\n"
        if settings.demo_mode
        else "- Demo mode is disabled. A real BOLT-11 invoice is created for every challenge.\n"
    )
    return (
        f"{SERVICE_TAGLINE}\n\n"
        "## Paid endpoints\n"
        f"{_price_list()}\n\n"
        "## L402 payment flow\n"
        "1. Send the request with JSON body and no `Authorization` header. The API replies with HTTP 402, "
        "the header `WWW-Authenticate: L402 macaroon=\"...\", invoice=\"...\"`, and a JSON body containing "
        "`macaroon`, `invoice`, `payment_hash`, `price_sats`, `expires_at` and `instructions`.\n"
        "2. Pay the BOLT-11 invoice and keep the 32-byte preimage (64 hex characters) from your wallet.\n"
        "3. Retry the same request with the header `Authorization: L402 <macaroon>:<preimage>`.\n\n"
        "Tokens are single-use and expire at `expires_at`. A missing, invalid, expired, reused or "
        "wrong-endpoint token receives a new HTTP 402 challenge. A successful paid request returns HTTP 200 "
        "and the header `X-L402-Paid-Sats`.\n\n"
        f"{demo_line}\n"
        "## Discovery\n"
        f"- {base}/llms.txt: compact instructions for LLMs and agents.\n"
        f"- {base}/openapi.json: this OpenAPI 3.1 schema (operation extensions `x-price-sats`).\n"
        f"- {base}/.well-known/ai-plugin.json: AI plugin manifest.\n"
        f"- {base}/.well-known/mcp.json: MCP server and tool manifest.\n\n"
        "## Limits and security\n"
        "- Maximum request body: 1 MiB. Requests are rate-limited per client IP.\n"
        "- Only public http/https URLs on ports 80 and 443 are fetched. Localhost, private, loopback, "
        "link-local and reserved addresses are blocked before every request and on every redirect "
        "(DNS pinning prevents rebinding). Javascript is not executed.\n"
        "- Domain audits accept bare public domain names only and connect only to validated public IPs."
    )


def build_llms_txt(settings: Settings, endpoints: tuple[EndpointSpec, ...] = ENDPOINTS) -> str:
    base = settings.public_base_url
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
        f"- [{base}/openapi.json]({base}/openapi.json): OpenAPI schema with `x-price-sats` extensions and the `L402` security scheme.",
        f"- [{base}/.well-known/ai-plugin.json]({base}/.well-known/ai-plugin.json): AI plugin manifest.",
        f"- [{base}/.well-known/mcp.json]({base}/.well-known/mcp.json): MCP server manifest, tools and prices.",
        f"- [{base}/healthz]({base}/healthz): health check.",
        "",
        "## Paid endpoints (HTTP 402 / L402)",
        "",
    ]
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
            "All paid endpoints use the same L402 payment flow.",
            "",
            "## How to pay with L402",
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
            "It handles HTTP 402 automatically: demo challenges use `demo_preimage`; real invoices are paid with "
            "`L402_MCP_NWC_URL` (Nostr Wallet Connect) and capped by `L402_MCP_MAX_PRICE_SATS`."
        )
    else:
        mcp_payment_line = (
            "It handles HTTP 402 automatically: invoices are paid with `L402_MCP_NWC_URL` (Nostr Wallet Connect) "
            "and capped by `L402_MCP_MAX_PRICE_SATS`."
        )
    lines.extend(
        [
            "## MCP server (for AI agents)",
            "",
            "The repository ships `mcp_server.py` (MCP over stdio) with three tools: `clean_markdown`, `extract_metadata` and `dns_ssl_audit`.",
            mcp_payment_line,
            f"Machine-readable manifest: {base}/.well-known/mcp.json",
            "",
            "## Limits and security",
            "",
            f"- Rate limit: {settings.rate_limit_requests} requests per {settings.rate_limit_window_seconds} seconds per client IP (HTTP 429 with `Retry-After`).",
            "- Maximum request body: 1 MiB (HTTP 413 above the limit).",
            "- Outbound fetches accept only public http/https URLs on ports 80/443. Localhost, private, loopback, link-local and reserved addresses are rejected before the request and on every redirect. DNS answers are pinned to the validated IP.",
            "- Domain audits accept bare public domain names only (no URL, port or IP address).",
            "- JavaScript is not executed; pages are fetched as HTML and parsed server-side.",
            "",
        ]
    )
    return "\n".join(lines)


def build_ai_plugin(settings: Settings) -> dict[str, Any]:
    base = settings.public_base_url
    links = _discovery_links(settings)
    prices = {spec.path: spec.price_sats for spec in ENDPOINTS}
    return {
        "schema_version": "v1",
        "name_for_human": "L402 Web Tools",
        "name_for_model": "l402_web_tools",
        "description_for_human": (
            "Clean Markdown, structured metadata and DNS/TLS security audits for public web pages and domains. "
            "Pay per call with Bitcoin Lightning via L402."
        ),
        "description_for_model": (
            "Three pay-per-call tools for AI agents: POST /v1/clean-markdown (10 sats) returns clean LLM-ready Markdown, "
            "title and word count; POST /v1/extract-metadata (5 sats) returns OpenGraph tags, JSON-LD, canonical URL, "
            "language and external links; POST /v1/dns-ssl-audit (15 sats) returns DNS (A, AAAA, MX, TXT, SPF, DMARC) "
            "and TLS certificate findings as JSON. Every paid endpoint requires L402 payment: call it to receive HTTP 402 "
            "with WWW-Authenticate: L402 macaroon=\"...\", invoice=\"...\", pay the BOLT-11 invoice, then retry with "
            "Authorization: L402 <macaroon>:<preimage>. Tokens are single-use. Read "
            f"{base}/llms.txt or {base}/openapi.json for full instructions. An MCP server is described at {base}/.well-known/mcp.json."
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
            "discovery": links,
        },
    }


def build_mcp_manifest(settings: Settings) -> dict[str, Any]:
    base = settings.public_base_url
    links = _discovery_links(settings)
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
            },
            "required_env": ["L402_API_BASE_URL"],
            "optional_env": ["L402_MCP_NWC_URL", "L402_MCP_MAX_PRICE_SATS"],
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
            "automatic_payment": (
                (
                    "mcp_server.py handles 402 automatically. In demo mode it uses the demo_preimage from the 402 response. "
                    "For real payments set L402_MCP_NWC_URL to a Nostr Wallet Connect connection string; "
                    "L402_MCP_MAX_PRICE_SATS caps the price per call."
                )
                if settings.demo_mode
                else (
                    "mcp_server.py handles 402 automatically. For real payments set L402_MCP_NWC_URL to a "
                    "Nostr Wallet Connect connection string; L402_MCP_MAX_PRICE_SATS caps the price per call. "
                    "The client validates tool input before it requests an invoice."
                )
            ),
        },
        "discovery": links,
    }


def build_root_index(settings: Settings) -> dict[str, Any]:
    return {
        "name": settings.app_name,
        "version": settings.api_version,
        "description": SERVICE_TAGLINE,
        "base_url": settings.public_base_url,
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
        "payment": {
            "protocol": "L402",
            "challenge_status": 402,
            "challenge_header": 'WWW-Authenticate: L402 macaroon="...", invoice="..."',
            "authorization_header": "Authorization: L402 <macaroon>:<preimage>",
            "single_use": True,
        },
        "discovery": _discovery_links(settings),
    }

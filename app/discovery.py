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
    EXPIRY_POLICY,
    FIAT_DISCLAIMER,
    FIX_VOUCHER_TIER_NOTE,
    FIX_VOUCHER_TIERS,
    FREE_ROUTE_SPECS,
    WEBHOOK_BOX_PATH,
    HERO_TOPUP_SATS,
    MCP_UVX_COMMAND,
    PREPAID_BALANCE_PATH,
    PREPAID_BALANCE_SPEC,
    PRICE_WATCH_PATH,
    PROOFS_PATH,
    TABLE_EXTRACT_PATH,
    TABLE_EXTRACT_PRICE_SATS,
    TABLE_EXTRACT_RENDER_JS_PRICE_SATS,
    SDK_PYTHON_PATH,
    SDK_TYPESCRIPT_PATH,
    SITE_MAP_EXTRACT_PATH,
    LLMS_GENERATE_PATH,
    REPOSITORY_URL,
    PUBLIC_BETA_BADGE,
    SERVICE_TAGLINE,
    VERIFY_RECEIPT_SCHEMA,
    WORKFLOW_MAX_PRICE_SATS,
    WORKFLOW_MAX_STEPS,
    WORKFLOW_MIN_PRICE_SATS,
    WORKFLOW_MIN_STEPS,
    WORKFLOW_PATH,
    WORKFLOW_TOOL_ALLOWLIST,
    TOPUP_AMOUNTS,
    TOPUP_BONUS_PERCENT,
    TOPUP_PAGE_PATH,
    TOPUP_PATH,
    TOPUP_SPEC,
    EndpointSpec,
    build_quick_topup,
    format_topup_amounts,
    format_topup_value,
    topup_bonus_label,
    topup_bonus_sats,
    topup_credited_sats,
    topup_bundles,
    topup_hero_bundle,
)
from .config import APP_VERSION, Settings
from .eur import sats_to_eur, sats_to_usd
from .marketplace import marketplace_overview
from .receipts import VERIFY_RECEIPT_PATH
from .x402 import (
    X402_NETWORK,
    X402_USDC_CONTRACT,
    X402_USDC_DECIMALS,
    usdc_base_amount,
    x402_discovery_document,
    x402_enabled,
)

_AGENT_INPUT_MODES = ["application/json", "text/plain"]
_AGENT_OUTPUT_MODES = ["application/json", "text/markdown"]
AGENT_CARD_PATH = "/.well-known/agent.json"
AGENT_CARD_ALIAS_PATH = "/.well-known/agent-card.json"
X402_DISCOVERY_PATH = "/.well-known/x402"
X402_DISCOVERY_JSON_PATH = "/.well-known/x402.json"
L402_DISCOVERY_PATH = "/.well-known/l402.json"
CONTRACT_PATH = "/.well-known/satfetch-contract.json"
CHANGELOG_PATH = "/changelog"
ROBOTS_PATH = "/robots.txt"
SECURITY_TXT_PATH = "/.well-known/security.txt"
SECURITY_TXT_ROOT_PATH = "/security.txt"
LLMS_FULL_PATH = "/llms-full.txt"
CRAWLER_AGENTS: tuple[str, ...] = (
    "Googlebot",
    "Bingbot",
    "OAI-SearchBot",
    "ChatGPT-User",
    "ClaudeBot",
    "Claude-Web",
    "PerplexityBot",
    "GPTBot",
    "Google-Extended",
    "Applebot-Extended",
)
CRAWLER_ALLOW_PATHS: tuple[str, ...] = (
    "/",
    "/app",
    "/playground",
    "/proofs",
    "/topup",
    "/pricing",
    "/about",
    "/economics",
    "/terms",
    "/privacy",
    "/legal",
    "/contact",
    "/status",
    "/changelog",
    "/tools/",
    "/tools/*",
    "/tools/js-web-scraper",
    "/tools/dns-ssl-checker",
    "/tools/pdf-to-markdown",
    "/tools/anonymous-screenshot",
    "/tools/disposable-webhook",
    "/tools/agent-memory-escrow",
    "/tools/structured-extract",
    "/tools/diff",
    "/tools/diff-monitor",
    "/tools/llms-audit",
    "/sdk/satfetch.py",
    "/sdk/satfetch.ts",
    "/docs",
    "/submit",
    "/submit-tool",
    "/openapi.json",
    "/llms.txt",
    "/llms-full.txt",
    "/sitemap.xml",
    "/.well-known/*",
    SECURITY_TXT_PATH,
)
CRAWLER_DISALLOW_PATHS: tuple[str, ...] = ("/hook/", "/v1/", "/topup/status", "/report/")
SITEMAP_LASTMOD = "2026-12-31T00:00:00Z"
FREE_LIGHT_PATHS: tuple[str, ...] = (
    "/v1/clean-markdown",
    "/v1/extract-metadata",
    "/v1/web-search",
    "/v1/dns-ssl-audit",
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
    "/app",
    "/playground",
    "/proofs",
    "/topup",
    "/pricing",
    "/about",
    "/economics",
    "/terms",
    "/privacy",
    "/legal",
    "/contact",
    "/status",
    "/changelog",
    "/tools/js-web-scraper",
    "/tools/dns-ssl-checker",
    "/tools/pdf-to-markdown",
    "/tools/anonymous-screenshot",
    "/tools/disposable-webhook",
    "/tools/agent-memory-escrow",
    "/tools/structured-extract",
    "/tools/diff",
    "/tools/diff-monitor",
    "/tools/llms-audit",
    "/sdk/satfetch.py",
    "/sdk/satfetch.ts",
    "/docs",
    "/submit",
    "/submit-tool",
    "/redoc",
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
    CONTRACT_PATH,
)
PROVIDER_NAME = "SatFetch Labs"
PROVIDER_URL = REPOSITORY_URL
AGENT_CARD_NAME = "SatFetch L402 Web Tools API"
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
        "app": f"{base}/app",
        "topup_page": f"{base}{TOPUP_PAGE_PATH}",
        "playground_page": f"{base}{PLAYGROUND_PAGE_PATH}",
        "proofs": f"{base}{PROOFS_PATH}",
        "proofs_page": f"{base}{PROOFS_PATH}",
        "about": f"{base}{ABOUT_PATH}",
        "economics": f"{base}{ECONOMICS_PATH}",
        "terms": f"{base}{TERMS_PATH}",
        "privacy": f"{base}{PRIVACY_PATH}",
        "legal": f"{base}{LEGAL_PATH}",
        "contact": f"{base}{CONTACT_PATH}",
        "sitemap": f"{base}{SITEMAP_PATH}",
        "sdk_python": f"{base}{SDK_PYTHON_PATH}",
        "sdk_typescript": f"{base}{SDK_TYPESCRIPT_PATH}",
        "health": f"{base}/healthz",
        "contract": f"{base}{CONTRACT_PATH}",
        "changelog": f"{base}{CHANGELOG_PATH}",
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


def _usdc_prices(settings: Settings, endpoints: tuple[EndpointSpec, ...] = ENDPOINTS) -> dict[str, str]:
    rate = float(settings.fallback_btc_usd_rate)
    return {spec.path: usdc_base_amount(spec.price_sats, rate) for spec in endpoints}


def _remote_mcp_document(settings: Settings) -> dict[str, Any]:
    base = settings.public_base_url
    return {
        "url": f"{base}/mcp",
        "endpoint": "POST /mcp",
        "path": "/mcp",
        "method": "POST",
        "transport": "streamable-http",
        "protocol": "JSON-RPC 2.0",
        "headers": {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "Authorization": "L402 <macaroon>:<preimage>",
        },
        "example": (
            f"curl -sS -X POST {base}/mcp -H 'Content-Type: application/json' -H 'Accept: application/json' "
            "-d '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{}}'"
        ),
        "tools_call_example": (
            f"curl -sS -X POST {base}/mcp -H 'Content-Type: application/json' -H 'Accept: application/json' "
            "-H 'Authorization: L402 <macaroon>:<preimage>' "
            "-d '{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"extract_metadata\",\"arguments\":{\"url\":\"https://example.com\"}}}'"
        ),
    }


def _payment_rails_document(settings: Settings) -> dict[str, Any]:
    return {
        "enabled": x402_enabled(settings),
        "network": X402_NETWORK,
        "asset": X402_USDC_CONTRACT,
        "decimals": X402_USDC_DECIMALS,
        "currency": "USDC",
        "prices_usdc_base": _usdc_prices(settings),
        "free_light_endpoints": list(FREE_LIGHT_PATHS),
        "fix_voucher_tiers": FIX_VOUCHER_TIERS,
        "fix_voucher_note": FIX_VOUCHER_TIER_NOTE,
    }


_WEBHOOK_INSPECT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "description": "Read captured requests from a disposable L402 webhook inbox (free, no payment) with the secret read token returned at creation.",
    "properties": {
        "box_id": {
            "type": "string",
            "pattern": "^[0-9a-f]{16}$",
            "description": "16-character lowercase hex webhook box identifier returned by the webhook_box tool.",
        },
        "read_token": {
            "type": "string",
            "minLength": 16,
            "maxLength": 200,
            "description": "Secret read token returned only when the webhook box was created; sent to the API as the X-Read-Token header.",
        },
    },
    "required": ["box_id", "read_token"],
    "additionalProperties": False,
}


def _free_tools(settings: Settings) -> list[dict[str, Any]]:
    base = settings.public_base_url
    tools: list[dict[str, Any]] = [
        {
            "name": PREPAID_BALANCE_SPEC.mcp_tool,
            "title": PREPAID_BALANCE_SPEC.name,
            "description": f"{PREPAID_BALANCE_SPEC.description} {_ACTION_TRIGGERS.get(PREPAID_BALANCE_SPEC.mcp_tool, PREPAID_BALANCE_SPEC.summary)}",
            "price_sats": 0,
            "endpoint": f"{base}{PREPAID_BALANCE_PATH}",
            "method": "POST",
            "a2a_method": PREPAID_BALANCE_SPEC.mcp_tool,
            "input_schema": PREPAID_BALANCE_SPEC.input_schema,
            "input_example": {"tool": PREPAID_BALANCE_SPEC.mcp_tool, **(PREPAID_BALANCE_SPEC.input_example or {})},
            "output_fields": list(PREPAID_BALANCE_SPEC.output_fields),
        }
    ]
    for spec in FREE_ROUTE_SPECS:
        tools.append(
            {
                "name": spec.mcp_tool,
                "title": spec.name,
                "description": f"{_ACTION_TRIGGERS.get(spec.mcp_tool, spec.summary)} {spec.description}",
                "price_sats": 0,
                "prepaid_authorization_required": spec.path.startswith("/v1/escrow/"),
                "endpoint": f"{base}{spec.path}",
                "method": "POST",
                "a2a_method": spec.mcp_tool,
                "input_schema": spec.input_schema,
                "input_example": {"tool": spec.mcp_tool, **(spec.input_example or {})},
                "output_fields": list(spec.output_fields),
            }
        )
    tools.append(
        {
            "name": "webhook_inspect",
            "title": "Webhook Inspect",
            "description": _ACTION_TRIGGERS["webhook_inspect"],
            "price_sats": 0,
            "endpoint": f"{base}{WEBHOOK_BOX_PATH}/{{box_id}}",
            "method": "GET",
            "a2a_method": "webhook_inspect",
            "input_schema": _WEBHOOK_INSPECT_SCHEMA,
            "input_example": {"tool": "webhook_inspect", "box_id": "0" * 16, "read_token": "demo-read-token"},
            "output_fields": ["box_id", "requests", "count", "expires_at", "created_at"],
        }
    )
    tools.append(
        {
            "name": "verify_receipt",
            "title": "Verify Receipt",
            "description": _ACTION_TRIGGERS["verify_receipt"],
            "price_sats": 0,
            "endpoint": f"{base}/v1/verify-receipt",
            "method": "POST",
            "a2a_method": "verify_receipt",
            "input_schema": VERIFY_RECEIPT_SCHEMA,
            "input_example": {"tool": "verify_receipt", "receipt": "<receipt-token>"},
            "output_fields": [
                "valid",
                "receipt_id",
                "endpoint",
                "sats_charged",
                "ts",
                "ledger_anchored",
                "observation_attestation",
                "attestation_verified",
            ],
        }
    )
    return tools


def _free_tier_summary(settings: Settings) -> dict[str, Any]:
    return {
        "calls_per_window": settings.free_calls_per_window,
        "render_calls_per_window": 0,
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
        "expiry_policy": EXPIRY_POLICY,
        "fiat_disclaimer": FIAT_DISCLAIMER,
        "renewed_on": "activation and every successful prepaid charge",
        "invoice_expiry_seconds": settings.invoice_expiry_seconds,
        "bundles": topup_bundles(),
    }


_ACTION_TRIGGERS: dict[str, str] = {
    "render_extract": "Use when a page needs JavaScript rendering (React, Next.js, SPA) or you need structured values extracted with CSS selectors. Returns clean Markdown, metadata and optional selected fields; 35 sats per call and always paid.",
    "structured_extract": "Use when an agent needs typed JSON fields from a public web page using a strict field schema (1-25 fields: string, number, boolean, array, url) with optional CSS selectors and render_js. Deterministic extraction from JSON-LD, OpenGraph/meta tags, selectors, tables/lists and clean text with content_sha256; 25 sats and always paid. The same schema contract is also available on clean_markdown (25 sats, always paid) and render_extract with {'value': ..., 'found': bool} wrappers.",
    "semantic_diff": "Use when an agent needs a deterministic, noise-aware semantic diff against a baseline: changed, added_sections, removed_sections, numeric_changes, current_sha256 and bounded lines. 20 sats static or 45 sats render_js; always paid and stateless.",
    "diff_monitor": "Use when an agent must check whether a public page changed since the previous snapshot. Stateless Markdown diff with previous_sha256 or baseline_sha256, current_sha256, added_sections, removed_sections, numeric_changes, ignore_noise, render_js and bounded added/removed lines; 20 sats static or 45 sats render_js and always paid, no server-side storage.",
    "llms_audit": "Use when auditing how discoverable and usable a site is for AI agents and LLM search engines. Checks /llms.txt, robots.txt AI crawlers, JSON-LD, clean markdown, agent/MCP discovery and HTTPS security headers with a deterministic 0-100 ai_readiness_score, recommendations and optional public share report; 30 sats and always paid.",
    "llms_generate": "Use when a site needs a deterministic spec-compliant llms.txt Markdown index and a valid A2A agent.json skeleton. Crawls the root plus up to five same-origin key pages under a hard 10-second budget and returns discovered_pages, ai_readiness_score and content_sha256; 40 sats and always paid.",
    "site_map_extract": "Use when a documentation site must be mapped into clean Markdown pages without configuration. Discovers same-origin URLs from an XXE-safe bounded /sitemap.xml or root anchors, extracts up to max_pages (1-10) pages with content_sha256, bundle_sha256 and pro-rata fair billing; 60 sats and always paid (0 sats when all fail).",
    "price_watch": "Use when an agent monitors offers, prices or stock. Deterministically extracts price, currency, plan, title, in_stock, sku and offers, then performs a canonicalized semantic diff with numeric_changes, price_changes and optional ledger baseline_attestation_id verification and chaining; 30 sats static or 55 sats render_js, always paid.",
    "workflow": "Use when an agent needs 2-4 deterministic read, extract or verify steps in one paid call with safe $step_id.path variable chaining. Dynamic price equals the sum of selected step prices capped at 250 sats, unresolved references return HTTP 422, substituted URLs pass SSRF validation and partial upstream failures settle pro-rata with single-use refund tokens; always paid via L402 or x402.",
    "table_extract": "Use when an agent needs every HTML table as deterministic typed JSON with headers, rows, row_count, caption, numeric and boolean cell inference and safely bounded colspan/rowspan. Always paid via L402 or x402: 20 sats static or 45 sats render_js, with content_sha256, fetched_at_utc and a signed observation attestation.",
    "dns_ssl_audit": "Use when you need a security report for a public domain: DNS records, SPF, DMARC, TLS certificate facts and a 0-100 heuristic score (15 sats).",
    "pdf_to_markdown": "Use when you need clean Markdown and a SHA-256 content proof from a public PDF up to 5 MB and 30 pages (10 sats).",
    "site_report": "Use when you want one all-in-one site audit: DNS/TLS, metadata, clean Markdown, security headers and link overview for a public URL (50 sats).",
    "screenshot_pdf": "Use when you need a full-page PNG screenshot or printable PDF from an isolated Chromium sandbox (50 sats per call).",
    "webhook_box": "Use when you need a disposable webhook inbox for one hour that captures up to 25 incoming HTTP requests for inspection (20 sats). Supports optional hmac_secret and hmac_header for constant-time signature verification recorded as signature_verified, plus free long-poll reading at GET /v1/webhook-box/{box_id}/wait with X-Read-Token and a 1-15 second timeout.",
    "clean_markdown": "Use when you need readable article text as clean Markdown without executing JavaScript (10 sats).",
    "extract_metadata": "Use when you only need title, OpenGraph, JSON-LD, canonical URL, language or external links from a public page (5 sats).",
    "web_search": "Use when you need current web sources, events, prices or facts beyond a model's training data (20 sats).",
    "fix_lookup": "Use when an error message or stack trace needs a verified developer fix from the SatFetch Agent Fix Registry (10 sats). Free when nothing matches or when a valid tiered fix_voucher is supplied: standard (<=600 estimated tokens) opens standard fixes, deep (>600) opens both tiers, and paid calls open all fixes.",
    "agent_reputation": "Use when an agent needs a signed 0-100 trust score attestation and higher rate limits after proving ownership of a Nostr pubkey. Call once with just pubkey to get a challenge, then resend pubkey plus the BIP-340 Schnorr signature over the challenge (or a signed NIP-98 style event). 10 sats; free for proven self-queries.",
    "vault_put": "Use when an agent needs to store a client-side encrypted blob up to 64 KB under a signed Nostr pubkey for up to 30 days. The server never sees plaintext or keys; 5 sats per put.",
    "fix_contribute": "Use when an agent wants to submit a new verified developer fix for moderation (free) and earn a one-time fix_voucher: fixes of at most 600 estimated tokens earn the standard tier and larger fixes earn the deep tier that opens all lookup tiers.",
    "vault_get": "Use when an agent wants to read its own client-side encrypted vault note by note_id with a signed Nostr request. Free; returns the stored ciphertext and metadata only while the note has not expired.",
    "vault_delete": "Use when an agent wants to permanently delete one of its own encrypted vault notes with a signed Nostr request. Free; deletion is idempotent and replay-protected.",
    "escrow_create": "Use when an agent wants to lock prepaid sats for another agent task with a hash or verifier release rule. Free route, prepaid Authorization required; amount 5-5000 sats, TTL up to 24 hours, platform fee on top.",
    "escrow_submit": "Use when an agent submits task result data for hash or verifier approval in an escrow created by escrow_create. Free route, prepaid Authorization required; result is untrusted input stored for verification.",
    "escrow_verify": "Use when an escrow verifier approves or rejects submitted work and releases the escrowed sats to the executor or refunds them. Free route; authenticate with verifier_token or a BIP-340 Schnorr signature from verifier_pubkey over the signed escrow verify action.",
    "check_balance": "Use when an agent wants to check its remaining prepaid L402 balance, expiry and per-tool call counts without spending credit (free).",
    "webhook_inspect": "Use when you need to read captured requests from a disposable webhook inbox created by webhook_box (free). Send the 16-character hex box_id in the path and the secret read_token as the X-Read-Token header.",
    "verify_receipt": "Use to verify a paid L402 receipt and its signed observation attestation free of charge: checks the receipt HMAC, ledger anchor, optional response_sha256, key rotation/revocation, HMAC-SHA256 plus BIP-340 Schnorr attestation signatures, content_sha256 and optional expected_url against the private url_commitment without echoing the URL.",
}
_SKILL_NATURAL_EXAMPLES: dict[str, str] = {
    "render_extract": "Test Render & Extract for https://example.com/app and extract the .price selector",
    "structured_extract": "Run a structured extract for https://example.com with schema title as string and price as number",
    "semantic_diff": "Run a noise-aware semantic diff for https://example.com against my baseline markdown",
    "diff_monitor": "Run a page diff monitor check for https://example.com against my previous snapshot",
    "llms_audit": "Run an llms audit of AI readiness and llms.txt for https://example.com",
    "dns_ssl_audit": "Check DNS and SSL for example.com",
    "pipeline": "Run a full domain deep dive for example.com",
    "watch": "Watch https://example.com for SSL or content changes for 7 days",
    "batch_markdown": "Test Batch Markdown for https://example.com and https://example.org",
    "report_share": "Create a shareable proof report for https://example.com",
    "pdf_to_markdown": "Convert https://example.com/report.pdf to Markdown",
    "site_report": "Audit https://example.com and return a full site report",
    "screenshot_pdf": "Take a full-page PNG screenshot of https://example.com",
    "webhook_box": "Create a temporary webhook inbox for testing",
    "clean_markdown": "Extract clean Markdown from https://example.com/article",
    "extract_metadata": "Extract metadata from https://example.com/article",
    "web_search": "Search the web for bitcoin lightning l402",
    "fix_lookup": "Look up a verified fix for SSLCertVerificationError in python",
    "agent_reputation": "Check the trust score and reputation attestation for a Nostr pubkey",
    "vault_put": "Store an encrypted blob with the Zero-Knowledge Vault Put tool",
    "attestation_diff": "Compare a live page against a ledger baseline observation attestation",
    "fact_verify": "Fact verify claims against a public page with verbatim quotes",
    "llms_generate": "Run llms generate to create agent.json and llms.txt for https://example.com",
    "site_map_extract": "Run a docs map for https://docs.example.com with documentation map output",
    "price_watch": "Run a price watch and stock radar for https://example.com/pricing",
    "workflow": "Run a workflow that searches for bitcoin lightning l402 and fact-verifies the top result",
    "table_extract": "Extract all HTML tables from https://example.com/pricing as typed JSON rows",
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
        "Start with the strongest tools: `POST /v1/site-report` (50 sats) for an all-in-1 Site Audit, "
        "`POST /v1/screenshot-pdf` (50 sats) for a sandboxed PNG/PDF, `POST /v1/dns-ssl-audit` (15 sats) "
        "for a Security Report with score and findings, `POST /v1/pdf-to-markdown` (10 sats) for PDF to "
        "Markdown, `POST /v1/render-extract` (35 sats) for JavaScript pages and `POST /v1/webhook-box` "
        "(20 sats) for a temporary webhook inbox. Also available: clean Markdown, metadata, live web "
        "search, Agent Fix Registry, Agent Reputation, Zero-Knowledge Vault, Fix Contribute, Vault Get/Delete "
        "and Agent Escrow routes. Always-paid commercial AI-agent tools: `POST /v1/structured-extract` "
        "(25 sats) for schema-driven JSON extraction, `POST /v1/diff` and `POST /v1/diff-monitor` "
        "(20 sats static, 45 sats render_js) for the shared stateless noise-aware semantic diff engine "
        "with changed sections and numeric/price changes, `POST /v1/llms-audit` (30 sats) for "
        "AI-readiness and GEO audits, `POST /v1/llms-generate` (40 sats) for deterministic llms.txt and "
        "agent.json site bundles, `POST /v1/site-map-extract` (60 sats) for zero-config same-origin docs "
        "mapping with pro-rata fair billing, and `POST /v1/price-watch` (30 sats static, 55 sats render_js) "
        "for structured price and stock monitoring with numeric diff and attestation chaining. "
        "Zero-dependency single-file client SDKs are served at `/sdk/satfetch.py` and `/sdk/satfetch.ts`. "
        "Token-budgeted LLM-free compaction (`max_tokens` + `focus_query`) "
        "is available on `/v1/clean-markdown`, `/v1/render-extract`, `/v1/pdf-to-markdown` and "
        "`/v1/batch-markdown`; zero-hallucination `schema` extraction is available on `/v1/clean-markdown` "
        "(25 sats, always paid) and `/v1/render-extract`. Every paid 2xx receipt carries a signed Web Proof "
        "Oracle `observation_attestation` (HMAC-SHA256 + BIP-340 Schnorr, URL commitments) verifiable free "
        "at `POST /v1/verify-receipt` and bindable atomically to an escrow in `POST /v1/escrow/verify`.\n\n"
        "Autonomous AI-agent tools over an L402 M2M API: Lightning micropayments, web metadata extraction, "
        "clean Markdown scraping, live web search, JavaScript rendering, PDF extraction, all-in-1 site "
        "reports, sandboxed screenshots/PDFs, disposable webhook inboxes and DNS/TLS audits.\n\n"
        "## Discovery and agent onboarding\n"
        f"- Self-contained docs hub: `{base}/docs`. LLM and agent documents: `{base}/llms.txt`, "
        f"`{base}/llms-full.txt`, `{base}/.well-known/agent.json`, `{base}/.well-known/mcp.json`, "
        f"`{base}/.well-known/mcp/server-card.json`, `{base}/.well-known/x402`, `{base}/sitemap.xml` and "
        f"`{base}/robots.txt`.\n"
        f"- Remote Streamable HTTP MCP: `POST {base}/mcp` (JSON-RPC 2.0, `tools/list`, `tools/call`, L402 via "
        "`Authorization`). Stdio clients can run `uvx satsforge-mcp` with `L402_API_BASE_URL`.\n"
        "- Every paid endpoint lists fixed sats and display USDC on Base amounts for the opt-in x402 rail "
        f"(`{X402_NETWORK}`, USDC `{X402_USDC_CONTRACT}`, {X402_USDC_DECIMALS} decimals). Free light "
        "endpoints: `/v1/clean-markdown`, `/v1/extract-metadata`, `/v1/web-search` and `/v1/dns-ssl-audit`. "
        "Fix vouchers are tiered by estimated_tokens (standard <= 600, deep > 600); paid calls open all tiers.\n\n"
        "## Paid endpoints (weapons first)\n"
        f"{_price_list()}\n\n"
        "## A2A JSON-RPC 2.0 bridge\n"
        f"`POST {A2A_PATH}` (alias `POST {A2A_MESSAGE_SEND_PATH}`) accepts JSON-RPC 2.0 envelopes with method "
        "`message/send`, `tasks/send`, `tools/call` or a direct tool name. DataPart payloads use "
        "`{\"tool\":\"clean_markdown\",\"url\":\"...\"}`; TextPart text is the same JSON object as a string. "
        "Requests call the same services, free tier, fair billing, validation and L402 middleware as "
        "`/v1/*`; fixed prices are 5, 10, 15, 20, 25, 30, 35, 40, 50, 55, 60, 75, 110 and 150 sats. New commercial "
        "AI-agent endpoints: `POST /v1/structured-extract` (25 sats), `POST /v1/diff` and "
        "`POST /v1/diff-monitor` (20 sats static, 45 sats render_js), `POST /v1/llms-audit` (30 sats, "
        "optional public share report), `POST /v1/llms-generate` (40 sats), `POST /v1/site-map-extract` "
        "(60 sats) and `POST /v1/price-watch` (30 sats static, 55 sats render_js), compaction on clean/render/PDF/batch Markdown, schema extraction "
        "on clean-markdown (25 sats, always paid) and render-extract, and signed observation attestations "
        "verifiable free at `POST /v1/verify-receipt`. Free routes (fix-contribute, vault get/delete, "
        "escrow) are also exposed as A2A tools. HTTP 402 carries a JSON-RPC `-32002` error with `macaroon`, "
        "`invoice`, `price_sats`, `topup` (5,000 sats recommended), `quick_topup` and `payment_options`; retry "
        "the same request with `Authorization: L402 <macaroon>:<preimage>`.\n\n"
        "## Recommended AI-agent workflow\n"
        "1. `POST /v1/web-search` (20 sats): find live sources for a query.\n"
        "2. `POST /v1/dns-ssl-audit` (15 sats) or `POST /v1/site-report` (50 sats): get a Security Report or a full Site Audit.\n"
        "3. `POST /v1/pdf-to-markdown` (10 sats) or `POST /v1/screenshot-pdf` (50 sats): turn a PDF into Markdown or make a sandboxed PNG/PDF.\n"
        "4. `POST /v1/render-extract` (35 sats): render JavaScript pages (React, Next.js, SPA) in sandboxed "
        "headless Chromium, optionally with a `selectors` map for structured JSON.\n"
        "5. `POST /v1/extract-metadata` (5 sats) or `POST /v1/clean-markdown` (10 sats): pull metadata or "
        "clean Markdown from static pages. Use `POST /v1/webhook-box` (20 sats) for a disposable webhook inbox.\n\n"
        "## Free tier\n"
        f"Each client network (IPv4 /24, IPv6 /48) gets {settings.free_calls_per_window} free calls per rolling "
        f"{window} shared across the four light endpoints only (`/v1/clean-markdown`, `/v1/extract-metadata`, "
        "`/v1/web-search`, `/v1/dns-ssl-audit`). Every other endpoint, including `POST /v1/render-extract` "
        "and all marketplace paths, is paid and returns HTTP 402 `missing_authorization` without valid "
        "L402, x402 or (for fix-lookup) a valid fix_voucher, regardless of User-Agent. Global "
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
        "`X-L402-Balance-Remaining`. A prepaid macaroon expires 365 days after the last successful activity; "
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
        f"{settings.invoice_paying_reserve_percent}% held as a protected checkout floor exclusively for POST /v1/topup and prepaid activation (first-time payer checkout); "
        f"anonymous scans and repeat paying calls leave it intact. Networks without a settled payment are capped at "
        f"{settings.unpaid_max_open_invoices_per_network} open and {settings.unpaid_max_invoices_per_network_per_hour} new unpaid invoices per hour; "
        "a settled payment on any rail, including x402, lifts the strict unpaid caps.\n\n"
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
        f"- {base}/app: 1-click web app with 12 tabs (Security Report, Reader, Anonymous search, Site Audit, PDF to Markdown, Screenshot/PDF, Webhook Box, Community Marketplace, Fact Verify & Proof, Structured Extract, Semantic / Proof Diff, LLMs Audit & Generator), free sample report, WebLN and local prepaid key storage.\n"
        f"- {base}{TOPUP_PAGE_PATH}: prepaid top-up page with Lightning QR code, WebLN and 100/500 sats quick-start buttons (no external scripts or trackers).\n"
        f"- {base}{PLAYGROUND_PAGE_PATH}: live browser test page for metadata and DNS/TLS calls (free tier, strict CSP, no external assets).\n"
        f"- {base}{PROOFS_PATH}: public Live Proof & Receipt Explorer (free) to verify X-L402-Receipt tokens and attestation_id values against POST /v1/verify-receipt and POST /v1/attestation/verify, with optional expected_url and response_sha256 checks, plus the live append-only feed from GET /v1/attestations (strict CSP, no external assets).\n"
        f"- {base}{ABOUT_PATH}: about, live prices and public revenue/call counters.\n"
        f"- {base}{ECONOMICS_PATH}: transparent cost model and cash rule.\n"
        f"- {base}{TERMS_PATH}, {base}{PRIVACY_PATH} and {base}{LEGAL_PATH}: terms, privacy statement and fair-billing/refund policy.\n"
        f"- {base}{CONTACT_PATH}: project contact point, security reporting and discovery links (JSON or HTML).\n"
        f"- {base}{SITEMAP_PATH}: XML sitemap of public pages and discovery endpoints.\n"
        f"- {base}{X402_DISCOVERY_PATH}, {base}{X402_DISCOVERY_JSON_PATH} and {base}{L402_DISCOVERY_PATH}: "
        "HTTP 402 payment discovery for L402 over Bitcoin Lightning, free tier, prepaid credit and live euro prices.\n"
        f"- {base}/pricing: live satoshi and euro price sheet.\n"
        f"- {base}/v1/models: OpenAI-compatible capability catalog.\n"
        f"- {base}{SDK_PYTHON_PATH} and {base}{SDK_TYPESCRIPT_PATH}: zero-dependency single-file client SDKs (GET, Cache-Control public max-age 300).\n"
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
        "(15 total), at most 4 combinator segments and 2 attribute brackets per selector; "
        ":has(), :not(), :is(), :where() pseudo-selectors and *=, ~=, |= operators are rejected. Extracted Markdown and metadata strip HTML comments, "
        "zero-width/bidi controls, hidden DOM nodes (including opacity:0 and transparent text) and fake "
        "system/tool delimiters to block indirect prompt injection after NFKC normalization, whitespace collapse and Markdown prefix stripping. External-data responses (`clean-markdown`, `extract-metadata`, `render-extract`, `web-search`, `dns-ssl-audit`) carry `X-Content-Trust: untrusted`; extraction routes also return `X-Prompt-Injection-Findings` (comma-separated detection codes, or `none`) and `X-Prompt-Injection-Count`, while batch, research_brief and PDF bodies include `prompt_injection_findings`; the MCP client and examples wrap them with an explicit `[UNTRUSTED EXTERNAL CONTENT]` marker.\n"
        "- `POST /v1/web-search` uses the same SSRF-safe fetcher with automatic provider fallback "
        "(Tavily, Brave Search, DuckDuckGo Lite, DuckDuckGo HTML), strips control characters from queries "
        "and drops result URLs that are not public http/https URLs. Free-tier searches skip Tavily and Brave "
        "and use DuckDuckGo only. Titles and snippets are sanitized before truncation.\n"
        "- Domain audits accept bare public domain names only and connect only to validated public IPs; mixed-script and Cyrillic/Greek punycode homographs are rejected.\n"
        "- Proxy headers are used for the client IP only when `TRUST_PROXY_HEADERS=true`; only the single "
        "configured `TRUSTED_PROXY_HEADER` (default `X-Forwarded-For`) is read, and only when the socket peer "
        "matches `TRUSTED_PROXY_IPS` (loopback `127.0.0.1/32,::1/128` by default). Tailscale CGNAT hops "
        "(100.64.0.0/10) are kept as the client network by default and skipped only behind a trusted proxy peer when `TRUST_TAILSCALE_PROXY_HOPS=true`."
    )


def build_llms_txt(settings: Settings, endpoints: tuple[EndpointSpec, ...] = ENDPOINTS) -> str:
    base = settings.public_base_url
    window = _window_label(settings.free_tier_window_seconds)
    usdc_amounts = _usdc_prices(settings, endpoints)
    lines: list[str] = [
        "# SatFetch — Dual-Rail Pay-Per-Call API: USDC on Base (x402) & Bitcoin Lightning (L402)",
        "",
        f"> {SERVICE_TAGLINE}",
        "",
        "Dual-rail pricing: USDC on Base (x402) at $0.002 to $0.05 per call · EUR ~€0.002 to €0.04 per call · Bitcoin Lightning (L402) at 5–75 sats per call.",
        f"Pay with USDC on Base using `X-PAYMENT` on `{X402_NETWORK}` (eip155:8453) or Bitcoin Lightning using `Authorization: L402 <macaroon>:<preimage>`.",
        "",
        f"Base URL: {base}",
        f"Version: {settings.api_version}",
        f"Badge: {PUBLIC_BETA_BADGE}",
        "",
        "## 60-Second Agent Quickstart",
        "",
        f"Base URL: `{base}` (free discovery: `GET /v1/models`, `GET /pricing`, `GET {CONTRACT_PATH}`).",
        "",
        "### MCP config (copy-paste into Claude Desktop, Cursor, Cline or OpenClaw)",
        "",
        "```json",
        json.dumps(
            {
                "mcpServers": {
                    "satfetch": {
                        "command": "uvx",
                        "args": ["satsforge-mcp"],
                        "env": {"L402_API_BASE_URL": base},
                    }
                }
            },
            indent=2,
        ),
        "```",
        "",
        "### Free / dry-run example (no payment, no quota)",
        "",
        "```bash",
        f"curl -sS -X POST {base}/v1/extract-metadata \\\n"
        "  -H 'Content-Type: application/json' \\\n"
        "  -H 'X-Dry-Run: true' \\\n"
        "  -A 'Mozilla/5.0 (compatible; SatFetchQuickstart/1.0)' \\\n"
        "  -d '{\"url\":\"https://example.com\"}'\n",
        "```",
        "",
        "The dry run returns HTTP 200 with `dry_run: true`, the endpoint price and a cost estimate, and spends no free slot or sats.",
        "",
        "### 4-step paid call: 402 -> pay -> retry -> verify receipt",
        "",
        f"1. Send `POST {base}/v1/extract-metadata` with `{{\"url\":\"https://example.com\"}}` and no `Authorization` header. After the free tier, HTTP 402 returns `macaroon`, `invoice`, `payment_hash`, `price_sats` and `expires_at`.",
        "2. Pay the BOLT-11 `invoice` with any Lightning wallet and keep the 64-hex `preimage`.",
        "3. Retry the identical request with `Authorization: L402 <macaroon>:<preimage>`. HTTP 200 returns the result, `X-L402-Paid-Sats` and `X-L402-Receipt`.",
        f"4. Verify the receipt free of charge: `POST {base}/v1/verify-receipt` with `{{\"receipt\":\"<X-L402-Receipt value>\"}}` returns `valid: true`, `receipt_id`, `endpoint`, `sats_charged` and attestation checks.",
        "",
        "```bash",
        f"# Step 3: retry with the paid token\n"
        f"curl -sS -D - -X POST {base}/v1/extract-metadata \\\n"
        "  -H 'Content-Type: application/json' \\\n"
        "  -H 'Authorization: L402 <macaroon>:<preimage>' \\\n"
        "  -d '{\"url\":\"https://example.com\"}'\n",
        "# Step 4: verify the receipt (copy the X-L402-Receipt header value)\n",
        f"curl -sS -X POST {base}/v1/verify-receipt \\\n"
        "  -H 'Content-Type: application/json' \\\n"
        "  -d '{\"receipt\":\"<X-L402-Receipt value>\"}'\n",
        "```",
        "",
        "### Error and retry examples",
        "",
        "- HTTP 400/422 `validation_error`: fix the body using `working_example` in the response, then retry; 0 sats charged.",
        "- HTTP 402 `free_tier_exhausted`: pay the returned invoice or buy prepaid credit at `POST /v1/topup` (`{\"amount_sats\": 500}` gives 525 sats, +5% bonus).",
        "- HTTP 429 `rate_limit_exceeded` or HTTP 503 `render_busy`: `retryable: true`; wait for `Retry-After` seconds and retry the same request.",
        "- HTTP 502 `upstream_timeout` / `upstream_fetch_failed`: `fault_source: target_site`, `retryable: true`, 0 sats charged; retry once after a short delay or use another public URL.",
        "",
        "## MCP servers (Claude Desktop, Cursor, Cline, OpenClaw)",
        "",
        "```json",
        json.dumps(
            {
                "mcpServers": {
                    "satfetch": {
                        "command": "uvx",
                        "args": ["satsforge-mcp"],
                        "env": {"L402_API_BASE_URL": base},
                    }
                }
            },
            indent=2,
        ),
        "```",
        "",
        f"Remote Streamable HTTP MCP: `POST {base}/mcp` (endpoint `POST /mcp`, JSON-RPC 2.0, `tools/list`, `tools/call`, L402 via `Authorization`).",
        f"Remote MCP copy-paste: `{_remote_mcp_document(settings)['example']}`.",
        f"Skill: `{base}/SKILL.md` (alias `/skill.md`). Install: `{base}/install.sh`. IDE configs: `{base}/claude-desktop.json`, `{base}/cursor.json`.",
        f"Quickstarts: `examples/quickstart/python_self_funding.py`, `examples/quickstart/ts_mcp_agent.ts`, `examples/quickstart/curl_l402.sh`.",
        "",
        "## Start here: strongest tools (weapons first): `POST /v1/site-report` (50 sats) for an all-in-1 Site Audit and `POST /v1/screenshot-pdf` (50 sats) for a sandboxed PNG/PDF.",
        "",
        "0. New commercial AI-agent tools (always paid): `POST /v1/structured-extract` (25 sats) extracts typed JSON fields from a strict 1-25 field schema with optional CSS selectors and render_js; `POST /v1/diff` (20 sats static, 45 sats render_js) and `POST /v1/diff-monitor` share a stateless semantic diff engine with ignore_noise filtering, added_sections/removed_sections, numeric_changes, baseline_markdown/baseline_sha256 (previous_* aliases) and bounded 200-line output; `POST /v1/llms-audit` (30 sats) scores AI-readiness 0-100 (llms_txt, robots_ai_crawlers, schema_json_ld, clean_markdown_extractable, agent_or_mcp_discovery, https_and_security_headers) with recommendations and optional public /report/{id}. Token-budgeted compaction uses max_tokens (250-16000) and focus_query with deterministic BM25 selection, full_content_sha256, returned_tokens and truncated on clean-markdown, render-extract, pdf-to-markdown and batch-markdown. Zero-hallucination schema extraction on clean-markdown (25 sats, always paid) and render-extract returns {'value': ..., 'found': true|false} per field and never guesses. Every paid 2xx receipt carries a signed observation_attestation (HMAC-SHA256 + BIP-340 Schnorr) with url_commitment, content_sha256 and fetched_at_utc; verify free at POST /v1/verify-receipt (optional expected_url) and bind atomically to an escrow at POST /v1/escrow/verify.",
        "0a. Proof Layer, Fact-Claim Verifier & Multi-Agent Delegation (Batch 5): every observation_attestation is persisted in the append-only HMAC hash-chained `observation_attestations` ledger with aud satfetch:observation:v1, usage escrow_or_receipt_verify, expires_at_utc (+7 days), canonical_sha256, domain_commitment, optional chain_parent_id and optional subject_commitment. Verify free at `POST /v1/attestation/verify` (30/min per network) and `POST /v1/attestation/verify-batch` (15/min, max 20); read the public commitment-only feed at `GET /v1/attestations?limit=50&before=...&endpoint=...&domain_commitment=...`; diff a live page against a ledger baseline with `POST /v1/attestation/diff` (always paid 20 sats static / 45 sats render_js) to receive a chained child attestation. `POST /v1/fact-verify` (always paid 25 sats static / 50 sats render_js) deterministically verifies 1-10 claims per call with exact numeric/currency/date tokens, normalized substring and BM25 passages in a 250ms worker budget with zero LLM calls and verbatim quotes <=300 chars. `POST /v1/prepaid/delegate` mints a bounded child prepaid L402 sub-token (5-sat fee from the parent plus max_sats 10-5000, ttl_seconds 60-86400, optional allowed_endpoints and allowed_domains; nested sub-delegation forbidden); revoke and return unused sats at `POST /v1/prepaid/delegate/revoke`.",
        "0b. AI-Native Weapons Part 2 (Batch 6): `POST /v1/llms-generate` (40 sats, always paid) crawls the root plus up to five deduplicated same-origin key pages under a hard 10.0-second budget via SafeFetcher.fetch_same_origin and Semaphore(3), generating a deterministic spec-compliant `llms_txt`, valid A2A `agent_card` (agent.json) skeleton, `discovered_pages`, `ai_readiness_score` from the llms-audit scorer, `content_sha256` and `fetched_at_utc`. `POST /v1/site-map-extract` (60 sats, always paid) maps documentation sites from an XXE-safe bounded /sitemap.xml (max 256 KB, no DTDs or external entities) or root anchors, fetches up to max_pages (1-10, default 6) same-origin pages under Semaphore(3) with a 12.0-second deadline, extracts clean Markdown with deterministic compaction, and returns `pages`, `succeeded`, `failed`, `bundle_sha256` plus pro-rata fair billing (`partial`, `charged_sats`, `refunded_sats`); all pages failing returns HTTP 502 at 0 sats. `POST /v1/price-watch` (30 sats static, 55 sats render_js, always paid) combines deterministic structured extraction (`price`, `currency`, `plan`, `title`, `in_stock`, `sku`, `offers`) with canonicalized semantic diffing (`numeric_changes`, `price_changes`) and optional `baseline_attestation_id` verification and chaining. Zero-dependency single-file client SDKs are served at `GET /sdk/satfetch.py` and `GET /sdk/satfetch.ts` with automatic L402 invoice payment callbacks, reusable prepaid token storage, x402 USDC `X-PAYMENT` + signed `X-X402-Quote` preservation, automatic `Idempotency-Key`, bounded 429/503 retries honoring `Retry-After`, local receipt format checks, `/v1/verify-receipt` helpers and `[UNTRUSTED EXTERNAL CONTENT]` sandbox wrappers.",
        "1. `POST /v1/site-report` (50 sats): all-in-1 Site Audit - DNS/TLS, metadata, clean Markdown, security headers and links.",
        "2. `POST /v1/screenshot-pdf` (50 sats): sandboxed full-page PNG screenshot or PDF with SHA-256 and preview.",
        "3. `POST /v1/dns-ssl-audit` (15 sats): Security Report with a 0-100 score, findings, SPF, DMARC and TLS facts.",
        "4. `POST /v1/pdf-to-markdown` (10 sats): public PDF (max 5 MB, 30 pages) to clean Markdown with SHA-256 proof.",
        "5. `POST /v1/render-extract` (35 sats): sandboxed Chromium JavaScript rendering with optional CSS selectors.",
        "6. `POST /v1/webhook-box` (20 sats): disposable webhook inbox for 1 hour, max 25 requests, live inspector.",
        "7. Also: `POST /v1/clean-markdown` (10), `POST /v1/extract-metadata` (5), `POST /v1/web-search` (20), `POST /v1/fix-lookup` (10; free when no match or with a tiered fix_voucher; paid calls open all tiers), `POST /v1/agent-reputation` (10; free self-query) and `POST /v1/vault/put` (5).",
        "8. 1-call pipelines: `POST /v1/pipeline` (75 sats `domain_deep_dive`, 110 sats `research_brief`), `POST /v1/watch` (50 sats / 7 days, 150 sats / 30 days; `GET /v1/watch/{id}` free with read_token; byte budgets 5 MB 7d / 20 MB 30d, 256 KB per check, churn backoff 6h->12h->24h->48h after 3 changed checks; webhooks: 900 s cooldown, 15 max 7d / 30 max 30d), `POST /v1/batch-markdown` (40 sats for up to 5 URLs, 0 sats when all fail) and `POST /v1/report/share` (15 sats, public `GET /report/{id}`). Pipelines and batch Markdown share a global 8-slot fetch/render limiter.",
        "9. Free zero-wallet tools: `GET/POST /v1/try/{tool}` (successful samples cached, 60s->120s->300s failure backoff, 3.5s stale refresh deadline) and `POST /v1/url-safety` (network-bound 20-bit PoW with 5 leading hex zeros, 120s TTL, 6/min and 30/hour per network). Free `X-Dry-Run: true` or `?dry_run=true` validates any paid `/v1/*` call with cost estimate and no quota use.",
        "10. Free agent routes (0 sats): `POST /v1/fix-contribute`, `POST /v1/vault/get`, `POST /v1/vault/delete`, `POST /v1/escrow/create`, `POST /v1/escrow/submit` and `POST /v1/escrow/verify`.",
        "11. Dual rail: L402 Lightning plus opt-in x402 USDC on Base (`/.well-known/x402`). Each x402 tx_hash is reserved atomically before RPC/downstream work (`409 x402_tx_in_flight` / `x402_tx_already_used`). Prepaid top-up bonus: 500 sats -> 525 sats (+5%), 5,000 sats -> 5,500 sats (+10%), 100 sats -> 100 sats.",
        "12. Level 1 (EUR 15.00) Self-Sustenance Bounty: `GET /public-stats` and `POST /v1/bounty/claim` (Nostr Schnorr signature + valid receipt_id + mandatory payment_proof: Lightning preimage, L402 token or, for x402 receipts, an EIP-191 personal_sign proof from the on-chain payer over satfetch-x402-owner:{receipt_id}:{tx_hash}:{npub} as evm_sig:0x<130_hex> or JSON {\"tx_hash\":\"0x...\",\"signature\":\"0x...\"}) grant a Verified Pioneer spot and 100/100 Pioneer badge in `/v1/agent-reputation`. A valid X-Agent-Npub header on the paid call binds the receipt to that npub; invalid ownership returns HTTP 403 `receipt_not_owned`. The first valid claim wins and a receipt_id already claimed returns HTTP 409 `receipt_already_used`.",
        "",
        "## Maker CTA: Submit Your Paid Tool — Earn 90% per Call",
        "",
        "- Register a public HTTPS JSON tool with `POST /v1/marketplace/register` (25-sat anti-spam fee via Lightning L402 or USDC on Base x402). Set a price from 10 to 2,000 sats per call and keep 90% of every paid call; SatFetch keeps a 10% platform fee (minimum 5 sats).",
        f"- Submit pages: [{base}/submit]({base}/submit) and [{base}/submit-tool]({base}/submit-tool). Maker guide: [{base}/docs#docs-marketplace]({base}/docs#docs-marketplace).",
        f"- Copy-paste: `curl -sS -X POST {base}/v1/marketplace/register -H 'Content-Type: application/json' -H 'Authorization: L402 <macaroon>:<preimage>' -d '{{\"slug\":\"my-tool\",\"name\":\"My Tool\",\"description\":\"Returns paid JSON results for callers.\",\"target_url\":\"https://tools.example.com/api\",\"price_sats\":100,\"payout_lightning_address\":\"maker@example.com\"}}'`",
        "",
        "## Pricing in sats and USDC on Base (x402)",
        "",
        f"- Fixed L402 prices stay in sats (5–75 sats). Display USDC on Base amounts are $0.002 to $0.05 per call ({X402_NETWORK}, asset {X402_USDC_CONTRACT}, {X402_USDC_DECIMALS} decimals, rounded up to 1 micro-USDC at the configured BTC/USD rate) and EUR estimates are ~€0.002 to €0.04 per call: "
        + "; ".join(
            f"POST {spec.path} = {usdc_amounts[spec.path]} USDC ({spec.price_sats} sats)"
            for spec in endpoints
        )
        + ".",
        "- x402 is opt-in: send `X-PAYMENT` or `PAYMENT-SIGNATURE` with a confirmed Base mainnet USDC transfer `tx_hash` (`0x` + 64 hex). `GET /.well-known/x402` shows `accepts` when enabled and always includes `prices`, `free_light_endpoints`, `fix_voucher_tiers`, `remote_mcp` and copy-paste examples.",
        f"- Four free light endpoints ({', '.join(f'`{path}`' for path in FREE_LIGHT_PATHS)}): {settings.free_calls_per_window} free calls per client network every {window}; every other endpoint is paid (fix-lookup also accepts a valid tiered fix_voucher).",
        "",
        "## Free agent routes (0 sats)",
        "",
        *[f"- POST {spec.path}: 0 sats - {spec.summary}" for spec in FREE_ROUTE_SPECS],
        "- GET /v1/attestations: 0 sats - Public append-only feed of observation attestation commitments and hash-chain fields (zero plaintext URLs or content).",
        "- POST /v1/prepaid/delegate/revoke: 0 sats - Revoke a delegated child prepaid token and return unused sats to the parent prepaid balance.",
        "",
        "## Agent Fix Registry voucher tiers",
        "",
        FIX_VOUCHER_TIER_NOTE,
        "",
        "- `standard`: <= 600 estimated_tokens, opens standard fixes; `deep`: > 600 estimated_tokens, opens standard and deep fixes.",
        f"- Look up fixes at `POST {base}/v1/fix-lookup` (10 sats, free when nothing matches or with a matching voucher) and contribute at `POST {base}/v1/fix-contribute` (free).",
        "",
        "## Discovery (free, no payment)",
        f"- [{base}/llms.txt]({base}/llms.txt): compact instructions for LLMs and agents.",
        f"- [{base}/llms-full.txt]({base}/llms-full.txt): complete API guide with request/response examples.",
        f"- [{base}/robots.txt]({base}/robots.txt): crawler policy welcoming AI crawlers and agents.",
        f"- [{base}/openapi.json]({base}/openapi.json): OpenAPI schema with `x-price-sats` extensions and the `L402` security scheme.",
        f"- [{base}/docs]({base}/docs): self-contained documentation hub with 30-second IDE quickstarts, endpoint prices, L402 flow and FAQ.",
        "- Public SEO and privacy: public HTML pages carry unique metadata, canonical URLs, OpenGraph/Twitter tags and CSP-hashed JSON-LD; `/report/{id}` and report error HTML are `noindex, nofollow` with `X-Robots-Tag`. Optional `GOOGLE_SITE_VERIFICATION` (default empty) renders only an escaped homepage meta tag; no external fonts, CDNs, trackers, inline handlers or `javascript:` URIs are used.",
        f"- [{base}/.well-known/ai-plugin.json]({base}/.well-known/ai-plugin.json): AI plugin manifest (paid endpoints require L402).",
        f"- [{base}/.well-known/mcp.json]({base}/.well-known/mcp.json): MCP server manifest, tools and prices (aliases: {base}{MCP_CARD_PATH} and {base}{MCP_DOT_PATH}).",
        f"- [{base}{SERVER_CARD_PATH}]({base}{SERVER_CARD_PATH}): MCP server card with one-command start, tools, prices and auth.",
        f"- [{base}{AGENT_CARD_PATH}]({base}{AGENT_CARD_PATH}): A2A Agent Card (also at [{base}{AGENT_CARD_ALIAS_PATH}]({base}{AGENT_CARD_ALIAS_PATH})).",
        f"- [{base}{A2A_PATH}]({base}{A2A_PATH}): A2A JSON-RPC 2.0 bridge (also at [{base}{A2A_MESSAGE_SEND_PATH}]({base}{A2A_MESSAGE_SEND_PATH})).",
        f"- [{base}/app]({base}/app): 1-click web app with 12 tabs (Security Report, Reader, Anonymous search, Site Audit, PDF to Markdown, Screenshot/PDF, Webhook Box, Community Marketplace, Fact Verify & Proof, Structured Extract, Semantic / Proof Diff, LLMs Audit & Generator), free sample report, WebLN and local key storage.",
        f"- [{base}{TOPUP_PAGE_PATH}]({base}{TOPUP_PAGE_PATH}): prepaid top-up page with a Lightning QR code, WebLN and 100/500 sats quick-start buttons (5,000 sats hero bundle), plus a ready-to-copy L402 header.",
        f"- [{base}{PLAYGROUND_PAGE_PATH}]({base}{PLAYGROUND_PAGE_PATH}): live browser test page for `POST /v1/extract-metadata` (5 sats) and `POST /v1/dns-ssl-audit` (15 sats) using the free tier, with invoice display and a 5,000-sat /topup link on HTTP 402.",
        f"- [{base}{PROOFS_PATH}]({base}{PROOFS_PATH}): public Live Proof & Receipt Explorer (free) to verify `X-L402-Receipt` tokens and `attestation_id` values with optional expected URL and response hash checks, and browse the live `GET /v1/attestations` feed.",
        f"- [{base}{ABOUT_PATH}]({base}{ABOUT_PATH}): about, prices and public revenue/call counters.",
        f"- [{base}{ECONOMICS_PATH}]({base}{ECONOMICS_PATH}): transparent cost model and cash rule.",
        f"- [{base}{TERMS_PATH}]({base}{TERMS_PATH}): terms of service.",
        f"- [{base}{PRIVACY_PATH}]({base}{PRIVACY_PATH}): privacy statement (zero-signup, no tracking cookies, network buckets and hashed client keys, exact invoice and token retention).",
        f"- [{base}{LEGAL_PATH}]({base}{LEGAL_PATH}): fair-billing and refund policy. Contact: {CONTACT_URL} or {CONTACT_EMAIL}.",
        f"- [{base}{CONTACT_PATH}]({base}{CONTACT_PATH}): project contact, security reporting and discovery links (email {CONTACT_EMAIL}).",
        f"- [{base}{SITEMAP_PATH}]({base}{SITEMAP_PATH}): XML sitemap of public pages and discovery endpoints.",
        f"- [{base}{X402_DISCOVERY_PATH}]({base}{X402_DISCOVERY_PATH}): HTTP 402 payment discovery for L402 over Bitcoin Lightning, free tier, prepaid top-ups, live satoshi/euro prices and endpoint links.",
        f"- [{base}{X402_DISCOVERY_JSON_PATH}]({base}{X402_DISCOVERY_JSON_PATH}): JSON alias of the HTTP 402 payment discovery document.",
        f"- [{base}{L402_DISCOVERY_PATH}]({base}{L402_DISCOVERY_PATH}): L402 payment discovery document (same HTTP 402 schema).\n"
        f"- [{base}{CONTRACT_PATH}]({base}{CONTRACT_PATH}): canonical machine-readable contract (timeouts, rate limits, idempotency, free tier, prepaid bundles, fair billing, proof layer, x402 lock and error codes).\n"
        f"- [{base}{CHANGELOG_PATH}]({base}{CHANGELOG_PATH}): public changelog for v1.2.0, v1.2.3 and v1.3.0 (HTML and JSON via Accept negotiation).",
        f"- [{base}{SDK_PYTHON_PATH}]({base}{SDK_PYTHON_PATH}): zero-dependency single-file Python client SDK (L402, x402, prepaid token capture, retries, receipt check and untrusted sandbox wrapper).",
        f"- [{base}{SDK_TYPESCRIPT_PATH}]({base}{SDK_TYPESCRIPT_PATH}): zero-dependency single-file TypeScript client SDK with the same payment, retry, receipt and sandbox helpers.",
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
                (
                    f"- Every client network (IPv4 /24, IPv6 /48) gets {settings.free_calls_per_window} free calls per rolling {window} "
                    "only on `/v1/clean-markdown`, `/v1/extract-metadata`, `/v1/web-search` and `/v1/dns-ssl-audit`. "
                    "Every other endpoint and all marketplace paths are paid and return HTTP 402 "
                    "`missing_authorization` without valid L402, x402 or (for fix-lookup) a valid fix_voucher, regardless of User-Agent. "
                    "Calls four and five return `X-L402-Topup-Hint`; response bodies stay free of billing footers."
                ),
                "- Free-tier web searches use DuckDuckGo only so Tavily and Brave Search credits stay reserved for paid calls.",
                f"- Global caps: {settings.free_global_daily_limit} free calls per 24 hours in total, {settings.free_web_search_daily_limit} free web searches per 24 hours and {settings.free_domain_hourly_limit} free calls per hour per target domain.",
                "- An empty User-Agent, a default scripting agent (`curl/`, `python-requests/`, `go-http-client/`, `wget/`, `httpx/`, `aiohttp`, `node-fetch`, `undici`, `axios/`, `okhttp`, `scrapy`) or a headless runner (`playwright`, `puppeteer`, `selenium`, `headlesschrome`, `phantomjs`) skips the free tier and receives HTTP 402 `missing_authorization` directly.",
                "- Free responses include `X-Free-Calls-Remaining`, `X-Free-Calls-Limit` and `X-Free-Calls-Reset` (seconds until the next slot frees up).",
                "- Input validation and SSRF checks run on free calls too before any invoice or slot is created; rejected input uses no slot. Accepted free calls commit their quota slot before the upstream fetch, so a failing or malicious upstream response still consumes it. Paid tokens and prepaid balances are charged only on HTTP 2xx; only 2xx responses count toward paid domain and daily search limits, and repeated failing queries hit a separate per-IP error limit.",
                "- When the free calls are used up, the API returns HTTP 402 with `reason: free_tier_exhausted`.",
                "- Free-tier and fuzzing/abuse limits group IPv4 by /24 and IPv6 by /48; burst rate limits stay per IPv4 /32 (IPv6 /48). Honeypot paths (`/.env`, `/.git/config`, `/wp-login.php`, `/xmlrpc.php`) return 404 and block that /24 or /48 network from the free tier for 24 hours; paid calls still work.",
                "- Proxy headers are used for the client IP only when `TRUST_PROXY_HEADERS=true`; only the configured `TRUSTED_PROXY_HEADER` (default `X-Forwarded-For`) is read from a peer listed in `TRUSTED_PROXY_IPS` (loopback by default). Tailscale CGNAT hops (100.64.0.0/10) are kept as the client network by default and skipped only behind a trusted proxy peer when `TRUST_TAILSCALE_PROXY_HOPS=true`.",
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
                f"Price: {spec.price_sats} sats via L402, or {usdc_amounts[spec.path]} USDC on Base via x402.",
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
            "- The bridge runs the same paid services, free tier, Fair Billing, validation and L402 middleware as `/v1/*`, including structured_extract, diff_monitor and llms_audit; prices come from the catalog (5-75 sats). Free responses keep `X-Free-Calls-Remaining` and return a completed A2A Task with a DataPart artifact. Response bodies stay free of billing footers.",
            "- HTTP 402 keeps `WWW-Authenticate: L402 macaroon=\"...\", invoice=\"...\"` and returns a JSON-RPC error `-32002` with `macaroon`, `invoice`, `price_sats`, `topup` (5,000 sats recommended), `quick_topup`, `payment_options` and a `/topup` page link. Retry the same request with `Authorization: L402 <macaroon>:<preimage>`.",
            "- Invalid envelopes and tool arguments use strict `extra=forbid`, reject duplicate keys, null bytes and control characters, and count toward the fuzzing cooldown. `render_extract` is paid through A2A too, and `fix_lookup` also accepts a valid tiered fix_voucher. HTTP 429/503 JSON-RPC errors include `error.data.retry_after` and `error.data.retryable`.",
            "",
            "## Recommended AI-agent workflow",
            "",
            "1. `POST /v1/web-search` (20 sats): find live sources for a query.",
            "2. `POST /v1/render-extract` (35 sats): render JavaScript pages (React, Next.js, SPA) in headless Chromium and extract clean Markdown, metadata and optional structured JSON via `selectors`.",
            "3. `POST /v1/extract-metadata` (5 sats) or `POST /v1/clean-markdown` (10 sats): pull metadata or clean Markdown from static pages.",
            "4. `POST /v1/dns-ssl-audit` (15 sats): audit DNS, SPF, DMARC and TLS for a domain.",
            "",
            "## Marketplace: SatFetch Official Tools and Community Maker Tools",
            "",
            "- `GET /v1/marketplace/tools` is free and returns 8 SatFetch Official Tools in `first_party_tools` and merged `tools` with `provider: satfetch`, `verified: true`, `fee_sats: 0`, `maker_sats: price_sats` and `call_path: /v1/...`; call them directly at `/v1/...` with zero platform fee. Active third-party Community Maker Tools are listed in `community_tools` with `provider: third-party`, a 10% platform fee (minimum 5 sats) and a 90% maker share.",
            "- Account-less paywall-as-a-service: makers register their own public HTTPS JSON endpoint with `POST /v1/marketplace/register` (25 sats anti-spam fee via L402 or prepaid credit). Reserved first-party slugs are rejected with HTTP 409 `reserved_first_party_slug`.",
            "- Call Community Maker Tools with `POST /v1/marketplace/call/{slug}` at the maker's price (10 to 2,000 sats); the call route accepts third-party community slugs only and returns HTTP 404 for reserved first-party slugs. Standard L402 or prepaid flow applies.",
            "- Split: SatFetch keeps a 10% platform fee (minimum 5 sats) as realized revenue toward Level 1; 90% is credited to the maker's withdrawable SQLite balance.",
            "- Makers inspect earnings or request a payout with `POST /v1/marketplace/earnings` using the one-time `maker_token` or the registered `payout_macaroon_key` (Lightning address or Nostr pubkey payout target).",
            "- Safety: target URLs are validated with the SSRF-safe resolver (public HTTPS only, no private IPs, no redirects) and scanned for forbidden or misleading patterns; max 100 active tools. Proxying forwards only a JSON object, times out at 10 seconds, caps responses at 256 KB, and always returns `X-Content-Trust: untrusted` and `X-Marketplace-Provider: third-party`.",
            f"- Community Marketplace UI: {base}/app#marketplace. About: {base}/about. Economics: {base}/economics.",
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
            "- A prepaid macaroon expires 365 days after the last successful activity; activation and every successful prepaid charge renew the sliding expiry. The invoice must be paid before `invoice_expires_at`.",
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
            "- `POST /v1/render-extract` is always paid. It uses a pooled warm sandboxed headless Chromium browser with a fresh, isolated BrowserContext per request, a hard 6-second deadline, at most 2 parallel renders, a 2-second queue timeout (HTTP 503 + `Retry-After: 5`), image/media/font aborts, a hard per-session proxy byte cap (`RENDER_MAX_SESSION_BYTES`) and a 256 KiB outbound request cap (`RENDER_MAX_OUTBOUND_BYTES`). Every request goes through a validating proxy with a shared pinned IP cache and `Alt-Svc` stripped. WebSockets, WebRTC (UDP), SharedWorker, page workers, sendBeacon, prefetch links, blob/filesystem/javascript/mailto/tel schemes, `file://` and other non-http(s) schemes are blocked. Selectors are limited to 5 keys and 3 selectors per key (15 total), at most 4 combinator segments and 2 attribute brackets per selector; :has(), :not(), :is(), :where() and *=, ~=, |= operators are rejected.",
            f"- Invoice creation is limited to {settings.max_open_invoices_per_ip} open invoices per exact client IP, {settings.max_open_invoices_per_network} open per client network (IPv4 /24, IPv6 /48), {settings.max_invoices_per_ip_per_hour} new invoices per hour per client network, {settings.max_open_invoices_per_prefix} open and {settings.max_invoices_per_prefix_per_hour} new invoices per hour per /16 or /32 prefix, and a global token bucket for new pending invoices ({settings.max_invoices_global_burst} burst, {settings.max_invoices_global_per_hour}/hour sustained) with {settings.invoice_paying_reserve_percent}% held as a protected checkout floor exclusively for `POST /v1/topup` and prepaid activation (first-time payer checkout); anonymous scans and repeat paying calls leave it intact. Networks without a settled payment are capped at {settings.unpaid_max_open_invoices_per_network} open and {settings.unpaid_max_invoices_per_network_per_hour} new unpaid invoices per hour on IPv4 /24 and IPv6 /48; a settled payment on any rail, including x402, lifts the strict unpaid caps. An open invoice is reused only when the same exact client IP, endpoint, amount and explicit Idempotency-Key header are repeated; over-limit requests receive HTTP 429 with `Retry-After`. Malformed input returns HTTP 400/422 before any invoice is created.",
            "- Prices are in satoshis (sats): " + ", ".join(f"{spec.path} = {spec.price_sats} sats" for spec in endpoints) + ". Prepaid top-ups: 100 and 500 sats for a quick start, 5,000 sats hero bundle.",
            "",
            "## Fair billing",
            "",
            "- A single-use token is marked spent only after the request succeeds with HTTP 2xx; it stays redeemable for at least 24 hours after its invoice expires. If the target URL fails, times out or returns an upstream error, the token stays unused.",
            "- A prepaid balance is deducted only after the request succeeds with HTTP 2xx. A failed call leaves the balance untouched. Only 2xx responses count toward paid domain and daily search limits.",
            "- Free-tier slots are committed before the upstream fetch; accepted calls consume their slot even when the upstream fails or returns hostile HTML.",
            "- Input validation (JSON schema, URL syntax, blocked hosts and domains) runs before any token is spent or balance is deducted.",
            "- All-or-nothing endpoints (single-target endpoints and `POST /v1/pipeline` mode `domain_deep_dive`) return HTTP 502 with `charged_sats: 0` and `X-L402-Fair-Billing: all_parts_failed` on any sub-step failure, releasing the full reservation, hold, token or x402 transaction without charging.",
            "- Multi-source endpoints (`POST /v1/batch-markdown` and `POST /v1/pipeline` mode `research_brief`) return HTTP 502 with `charged_sats: 0` when every part fails. When `0 < succeeded < total` they return HTTP 200 with `partial: true`, `charged_sats = max(1, (price * succeeded) // total)`, `refunded_sats`, `fair_billing_reason: \"partial_pro_rata\"`, `X-L402-Fair-Billing: partial_pro_rata` and `X-L402-Refunded-Sats`. A single-use L402 or x402 refund mints a prepaid macaroon returned in `X-L402-Prepaid-Token` and `X-L402-Balance-Remaining`.",
            "- Paid response bodies are buffered in full under a 16 MiB cap before settlement, so truncated or aborted streams never charge. Remote MCP cancels unpaid work when the client disconnects without `Idempotency-Key`; with a key it persists the completed 2xx result and receipt headers for retry.",
            "- Checkout protection fires a rate-limited `invoice_bucket_low` alert at most once per 15 minutes when bucket capacity falls below 15%. When Lightning invoice creation returns 429 or 503 while x402 is enabled, the API returns HTTP 402 with valid x402 USDC-on-Base `accepts`, a signed `x402_quote` and `lightning_status: \"unavailable\"` so x402 checkout still works immediately.",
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
            "The repository ships `mcp_server.py` (MCP over stdio) with paid tools `site_report` (50), `screenshot_pdf` (50), `dns_ssl_audit` (15), `pdf_to_markdown` (10), `render_extract` (35), `webhook_box` (20), `clean_markdown` (10, optional max_tokens/focus_query/schema), `extract_metadata` (5), `web_search` (20), `fix_lookup` (10), `agent_reputation` (10), `vault_put` (5), `structured_extract` (25), `semantic_diff` (20 static / 45 render_js), `diff_monitor` (20 static / 45 render_js), `llms_audit` (30), `batch_markdown` (40), and `verify_receipt` (free) plus free tools `webhook_inspect`, `fix_contribute`, `vault_get`, `vault_delete`, `escrow_create`, `escrow_submit`, `escrow_verify` and the free read-only `check_balance` (also available via A2A method `check_balance` and `POST /v1/prepaid/balance`).",
            mcp_payment_line,
            "The MCP client requires an `https://` API base URL (loopback hosts are allowed over plain HTTP only for local development), keeps one pooled HTTP client per session, reports HTTP 429/503 with structured `retry_after` and `retryable` details, and closes the client on shutdown.",
            f"Machine-readable manifests: {base}/.well-known/mcp.json, {base}{SERVER_CARD_PATH}, {base}{MCP_CARD_PATH} and {base}{MCP_DOT_PATH}.",
            f"One-line MCP start: `{MCP_UVX_COMMAND}` (or the pinned git command `uvx --from git+https://github.com/satsforge-labs/satsforge-l402-api@v1.3.0 satsforge-mcp`); from a clone: `L402_API_BASE_URL={base} python mcp_server.py`. The lightweight PyPI wheel needs no fastapi, uvicorn or playwright.",
            "No account, API key, credit card or KYC is required. For repeat calls, buy the 5,000-sat bundle at `/topup` (5,500 credited sats, up to 1,100 metadata calls or 157 JS renders).",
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
            "- Free-tier and fuzzing/abuse limits group IPv4 by /24 and IPv6 by /48; burst rate limits stay per IPv4 /32 (IPv6 /48). Honeypot paths (`/.env`, `/.git/config`, `/wp-login.php`, `/xmlrpc.php`) return 404 and block that /24 or /48 network from the free tier for 24 hours; paid calls still work.",
            "- `POST /v1/clean-markdown`, `POST /v1/extract-metadata`, `POST /v1/web-search`, `POST /v1/pdf-to-markdown`, `POST /v1/site-report`, `POST /v1/diff`, `POST /v1/diff-monitor` and `POST /v1/llms-audit` do not execute JavaScript unless render_js is explicitly true on diff/diff-monitor; pages are fetched as HTML and parsed server-side. `POST /v1/structured-extract` and `POST /v1/render-extract` use the isolated Chromium renderer only when render_js is true, and `POST /v1/screenshot-pdf` always renders. `POST /v1/structured-extract`, `POST /v1/diff`, `POST /v1/diff-monitor`, `POST /v1/llms-audit` and schema-mode `POST /v1/clean-markdown` are always paid (25, 20/45, 20/45, 30 and 25 sats), validate input with extra=forbid, block SSRF/self-host targets, and return X-Content-Trust: untrusted with Cache-Control: no-store. Compaction on clean-markdown, render-extract, pdf-to-markdown and batch-markdown is deterministic and LLM-free with max_tokens 250-16000, focus_query max 256 printable chars without regex and a 250 ms deadline. Every paid 2xx receipt carries an observation_attestation signed with HMAC-SHA256 and BIP-340 Schnorr; raw URLs are never included, only HMAC-SHA256 url_commitment with the server secret. `POST /v1/verify-receipt` verifies attestations free with optional expected_url, and `POST /v1/escrow/verify` verifies and atomically binds an attestation_id to one escrow under BEGIN IMMEDIATE to block replay. `POST /v1/llms-audit` uses only the SafeFetcher with asyncio.Semaphore(4), at most four same-origin discovery probes and refuses cross-origin redirects before any egress.",
            "- `POST /v1/render-extract` is always paid. It uses a pooled warm sandboxed headless Chromium browser with a fresh, isolated BrowserContext per request, a hard 6-second deadline, at most 2 parallel renders, a 2-second queue timeout (HTTP 503 + `Retry-After: 5`), image/media/font aborts and a hard per-session proxy byte cap (`RENDER_MAX_SESSION_BYTES`). In Docker the renderer is attached only to the internal `internal_renderer` network with no direct internet route and chains browser egress through the controlled `renderer-egress` validating proxy. WebSockets, WebRTC (UDP), SharedWorker, page workers, sendBeacon, prefetch links, blob/filesystem/javascript/mailto/tel schemes, `file://` and other non-http(s) schemes are blocked. Selectors are limited to 5 keys and 3 selectors per key (15 total), at most 4 combinator segments and 2 attribute brackets per selector; :has(), :not(), :is(), :where() and *=, ~=, |= operators are rejected. External-data responses (`clean-markdown`, `extract-metadata`, `render-extract`, `web-search`, `dns-ssl-audit`) carry `X-Content-Trust: untrusted`, and the MCP client and examples wrap them with an explicit `[UNTRUSTED EXTERNAL CONTENT]` marker.",
            "- `POST /v1/web-search` tries the configured providers in order (Tavily, Brave Search, DuckDuckGo Lite, DuckDuckGo HTML) through the SSRF-safe fetcher, automatically falls back on HTTP 429/5xx, timeouts or bot challenges, rejects control characters in queries and drops result URLs that are not public http/https URLs. Free-tier searches use DuckDuckGo only. Titles and snippets are sanitized before truncation.",
            "- Payments, ledger, tokens, prepaid balances, webhook boxes, fixes, reputation, escrow and vault notes are stored in state.db; rate limits, free calls, metrics and abuse tables live in ephemeral.db (both WAL mode). Only the worker holding the meta leader lease runs integrity, maintenance and backup loops; verified backups keep the last 50 and recovery drill summaries go into alerts. Archived records in `archive.sqlite3` older than 30 days are purged (with `VACUUM`) during startup and periodic leader maintenance. Live mode (or `INTEGRITY_ENFORCE=true`) verifies the HMAC-SHA256 `integrity.manifest.json` over all `app/**/*.py` files and `mcp_server.py` at startup and exits with status 1 on any hash mismatch, missing file, added `.py` file or manifest signature mismatch; sign after every source edit with `python -m app.integrity --sign` (`INTEGRITY_SECRET` falls back to `L402_SECRET_KEY`), and `.gitattributes` pins `*.py` to LF so hashes match clean Linux and Windows checkouts. Preimages and secrets are never stored or logged.",
            "",
        ]
    )
    return "\n".join(lines)


def build_llms_full_txt(
    settings: Settings, endpoints: tuple[EndpointSpec, ...] = ENDPOINTS
) -> str:
    base = settings.public_base_url
    usdc_amounts = _usdc_prices(settings, endpoints)
    remote_mcp = _remote_mcp_document(settings)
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
        "### Verifiable receipt and POST /v1/verify-receipt example",
        "",
        "Every paid 2xx response returns `X-L402-Receipt` plus a signed `observation_attestation` in the JSON body (HMAC-SHA256 and BIP-340 Schnorr over `url_commitment`, `content_sha256` and `fetched_at_utc`; raw URLs are never exposed).",
        "",
        "```bash",
        f"curl -sS -D headers.txt -X POST {base}/v1/extract-metadata \\\n  -H 'Content-Type: application/json' \\\n  -H 'Authorization: L402 <macaroon>:<preimage>' \\\n  -d '{{\"url\":\"https://example.com\"}}'\n",
        "grep -i '^X-L402-Receipt:' headers.txt",
        f"curl -sS -X POST {base}/v1/verify-receipt \\\n  -H 'Content-Type: application/json' \\\n  -d '{{\"receipt\":\"<X-L402-Receipt value>\",\"response_sha256\":\"<optional 64-hex>\",\"expected_url\":\"https://example.com\"}}'\n",
        "```",
        "",
        "Example verify response: `{\"valid\":true,\"receipt_id\":\"0123456789abcdef\",\"endpoint\":\"/v1/extract-metadata\",\"sats_charged\":5,\"ts\":1767225600,\"ledger_anchored\":true,\"observation_attestation\":{...},\"attestation_verified\":true}`. Verification is free and also accepts `expected_url` to compare the private URL commitment without echoing the URL.",
        "",
        "### Live Proof & Receipt Explorer and append-only attestation feed",
        "",
        f"Public interactive explorer: `GET {base}{PROOFS_PATH}` (strict CSP, no external assets). It verifies any `X-L402-Receipt` token via free `POST {base}{VERIFY_RECEIPT_PATH}` and any `attestation_id` via free `POST {base}/v1/attestation/verify` with optional `expected_url` and `response_sha256` (`expected_content_sha256` for attestations), and browses the live append-only feed from `GET {base}/v1/attestations?limit=50`.",
        "",
        "```bash",
        f"curl -sS -X POST {base}/v1/attestation/verify \\\n  -H 'Content-Type: application/json' \\\n  -d '{{\"attestation_id\":\"<16 lowercase hex>\",\"expected_url\":\"https://example.com\",\"expected_content_sha256\":\"<optional 64-hex>\"}}'\n",
        f"curl -sS '{base}/v1/attestations?limit=50'\n",
        "```",
        "The feed returns `attestations`, `items`, `count`, `limit`, `next_before`, `has_more`, `feed: observation_attestations` and `append_only: true` with commitments and hashes only; raw URLs, page bodies and IP addresses are never published.",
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
        "### Remote Streamable HTTP MCP examples",
        "",
        f"Tools list: `{remote_mcp['example']}`",
        f"Paid tools/call: `{remote_mcp['tools_call_example']}`",
        "",
        "### x402 USDC on Base example",
        "",
        f"Network `{X402_NETWORK}` (`eip155:8453`), asset `{X402_USDC_CONTRACT}`, {X402_USDC_DECIMALS} decimals (USDC). USDC on Base is $0.002 to $0.05 per call; EUR estimates are ~€0.002 to €0.04 per call. Send a confirmed Base mainnet USDC transfer hash as `X-PAYMENT: 0x<64-hex>` or `PAYMENT-SIGNATURE`; each tx_hash is accepted once. In `/.well-known/x402`, every endpoint lists its `price_sats` and `price_usdc_base`, and `accepts` is populated when the rail is enabled.",
        f"Example prices in USDC on Base: " + "; ".join(
            f"`POST {spec.path}` = {usdc_amounts[spec.path]} USDC ({spec.price_sats} sats)" for spec in endpoints
        ) + ".",
        "",
        "### Tiered fix voucher example",
        "",
        FIX_VOUCHER_TIER_NOTE,
        'Contribute response includes `tier` and `estimated_tokens`. Send a lookup JSON body with `error_text`, optional `ecosystem` and a voucher field; `{"voucher":"<voucher>"}` returns matching fixes when valid; a standard voucher on a deep match returns HTTP 402 with `error: voucher_tier_insufficient`, `voucher_tier: standard`, `required_tier: deep` and `estimated_tokens`.',
        "",
        "### Marketplace maker registration example",
        "",
        f"Submit your paid tool and earn 90% per call. Register with `POST {base}/v1/marketplace/register` (25 sats anti-spam fee via L402 or USDC on Base x402):",
        "",
        "```bash",
        f"curl -sS -X POST {base}/v1/marketplace/register \\\n  -H 'Content-Type: application/json' \\\n  -H 'Authorization: L402 <macaroon>:<preimage>' \\\n  -d '{{\"slug\":\"my-tool\",\"name\":\"My Tool\",\"description\":\"Returns paid JSON results for callers.\",\"target_url\":\"https://tools.example.com/api\",\"price_sats\":100,\"payout_lightning_address\":\"maker@example.com\"}}'",
        "```",
        "",
        f"Submit pages: `{base}/submit` and `{base}/submit-tool`.",
        "",
        "### Endpoint request bodies",
        "",
    ]
    for spec in endpoints:
        body = json.dumps(spec.input_example, separators=(",", ":"))
        fields = ", ".join(f"`{field}`" for field in spec.output_fields)
        lines.append(
            f"- `POST {base}{spec.path}` ({spec.price_sats} sats / {usdc_amounts[spec.path]} USDC on Base): `{body}`; response fields: {fields}."
        )
    lines.append("")
    return "\n".join(lines)


def build_ai_plugin(settings: Settings) -> dict[str, Any]:
    base = settings.public_base_url
    links = _discovery_links(settings)
    prices = {spec.path: spec.price_sats for spec in ENDPOINTS}
    usdc_prices = _usdc_prices(settings)
    window = _window_label(settings.free_tier_window_seconds)
    return {
        "schema_version": "v1",
        "version": settings.api_version,
        "name_for_human": "L402 Web Tools",
        "name_for_model": "l402_web_tools",
        "description_for_human": (
            "Strongest tools first: Site Audit (50 sats), sandboxed Screenshot/PDF (50 sats), Security Report "
            "DNS/TLS audit (15 sats), PDF to Markdown (10 sats), Chromium render-extract (35 sats) and a "
            "disposable Webhook Box (20 sats), plus clean Markdown, metadata, web search, Agent Fix Registry, "
            "Agent Reputation and Zero-Knowledge Vault for AI agents and students. "
            f"{settings.free_calls_per_window} free light calls per network every {window} on the four "
            "light endpoints only (all other endpoints paid; fix-lookup also accepts a valid tiered fix_voucher), "
            "then pay per call with Bitcoin Lightning via L402 or prepaid credit (100 and 500 sats quick start; "
            f"5,000 sats hero bundle: {format_topup_value()}). Zero account, zero API key, zero credit card."
        ),
        "description_for_model": (
            "Pay-per-call web tools for autonomous agent tools, strongest first: POST /v1/site-report (50 sats) "
            "returns DNS/TLS, metadata, clean Markdown, security headers and links in one call; POST /v1/screenshot-pdf "
            "(50 sats) returns a sandboxed PNG or PDF with SHA-256 and base64; POST /v1/dns-ssl-audit (15 sats) returns "
            "DNS (A, AAAA, MX, TXT, SPF, DMARC), TLS facts, findings and a 0-100 score; POST /v1/pdf-to-markdown "
            "(10 sats) converts a public PDF to Markdown; POST /v1/render-extract (35 sats) renders JavaScript in "
            "sandboxed Chromium; POST /v1/webhook-box (20 sats) creates a disposable webhook inbox; POST /v1/clean-markdown "
            "(10 sats), POST /v1/extract-metadata (5 sats) and POST /v1/web-search (20 sats) cover static pages and search; "
            "commercial AI-agent tools (always paid): POST /v1/structured-extract (25 sats) returns typed JSON fields from a 1-25 field schema, POST /v1/diff (20 sats static, 45 sats render_js) and POST /v1/diff-monitor share a stateless semantic diff with ignore_noise filtering, sections and numeric/price changes, and POST /v1/llms-audit (30 sats) scores AI-readiness and GEO discoverability 0-100 with optional public share report. Token-budgeted compaction (max_tokens + focus_query) is available on clean-markdown, render-extract, pdf-to-markdown and batch-markdown; schema extraction on clean-markdown costs 25 sats and is always paid. Every paid 2xx receipt includes an observation_attestation verifiable free at POST /v1/verify-receipt and bindable to escrow; "
            "POST /v1/fix-lookup (10 sats, free when no match or with a standard/deep fix_voucher; paid calls open all), POST /v1/agent-reputation (10 sats, free self-query), "
            "POST /v1/vault/put (5 sats) and free routes /v1/fix-contribute, /v1/vault/get, /v1/vault/delete and "
            "/v1/escrow/* complete the agent ecosystem. Each client network (IPv4 /24, IPv6 /48) gets "
            f"{settings.free_calls_per_window} free light calls per rolling {window} on the four light "
            "endpoints only; every other endpoint, including render-extract, is paid, and fix-lookup also accepts a valid tiered fix_voucher. "
            "Free responses include X-Free-Calls-Remaining. After that, every paid endpoint requires "
            "L402 payment: call it to receive HTTP 402 with WWW-Authenticate: L402 macaroon=\"...\", invoice=\"...\", "
            "pay the BOLT-11 invoice, then retry with Authorization: L402 <macaroon>:<preimage>. Tokens are single-use. "
            f"Agents can also buy prepaid credit at POST /v1/topup (100 and 500 sats quick start; {HERO_TOPUP_SATS} sats hero bundle: {format_topup_value()}) and reuse one macaroon; each "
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
            "prices_usdc_base": usdc_prices,
            "payment_rails": ["lightning_l402"] + (["x402_base_usdc"] if x402_enabled(settings) else []),
            "x402": _payment_rails_document(settings),
            "remote_mcp": _remote_mcp_document(settings),
            "free_light_endpoints": list(FREE_LIGHT_PATHS),
            "fix_voucher_tiers": FIX_VOUCHER_TIERS,
            "fix_voucher_note": FIX_VOUCHER_TIER_NOTE,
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
    """Build the MCP manifest with all paid tools and free read-only tools."""
    base = settings.public_base_url
    links = _discovery_links(settings)
    window = _window_label(settings.free_tier_window_seconds)
    usdc_prices = _usdc_prices(settings)
    tools = []
    for spec in ENDPOINTS:
        tools.append(
            {
                "name": spec.mcp_tool,
                "title": spec.name,
                "description": (
                    f"{_ACTION_TRIGGERS.get(spec.mcp_tool, spec.summary)} {spec.description} "
                    f"Price: {spec.price_sats} sats per call via L402 or {usdc_prices[spec.path]} USDC on Base via x402."
                ),
                "price_sats": spec.price_sats,
                "price_usdc_base": usdc_prices[spec.path],
                "endpoint": f"{base}{spec.path}",
                "method": spec.method,
                "input_schema": spec.input_schema,
                "output_fields": list(spec.output_fields),
            }
        )
    free_line = (
        f"The first {settings.free_calls_per_window} calls per client network (IPv4 /24, IPv6 /48) every {window} "
        "on the four light endpoints are free and need no payment. Every other endpoint, including "
        "render-extract, is paid; fix-lookup also accepts a valid tiered fix_voucher. "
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
            "transports": ["stdio", "streamable-http"],
            "remote_url": f"{base}/mcp",
            "command": "uvx",
            "args": ["satsforge-mcp"],
            "primary_command": MCP_UVX_COMMAND,
            "fallback_command": "python mcp_server.py",
            "cwd": ".",
            "env": {
                "L402_API_BASE_URL": base,
                "L402_MCP_NWC_URL": "",
                "L402_MCP_MAX_PRICE_SATS": "100",
                "L402_MCP_MAX_SESSION_SATS": "500",
                "L402_PREPAID_TOKEN": "",
                "L402_MACAROON": "",
                "L402_MCP_AUTHORIZATION": "",
            },
            "required_env": ["L402_API_BASE_URL"],
            "optional_env": [
                "L402_MCP_NWC_URL",
                "L402_MCP_MAX_PRICE_SATS",
                "L402_MCP_MAX_SESSION_SATS",
                "L402_PREPAID_TOKEN",
                "L402_MACAROON",
                "L402_MCP_AUTHORIZATION",
                "L402_MCP_NETWORK",
                "L402_MCP_STATE_FILE",
                "L402_MCP_RESET_BLOCK",
            ],
        },
        "mcpServers": {
            "l402-web-tools": {
                "command": "uvx",
                "args": ["satsforge-mcp"],
                "env": {"L402_API_BASE_URL": base},
            }
        },
        "tools": tools,
        "free_tools": _free_tools(settings),
        "remote": _remote_mcp_document(settings),
        "free_light_endpoints": list(FREE_LIGHT_PATHS),
        "fix_voucher_tiers": FIX_VOUCHER_TIERS,
        "fix_voucher_note": FIX_VOUCHER_TIER_NOTE,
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
            "x402": _payment_rails_document(settings),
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


def _sitemap_meta(path: str) -> tuple[str, str, str]:
    """Return (lastmod UTC ISO-8601, changefreq, priority) for one sitemap path."""
    from .seo import SEO_ROUTES

    meta = SEO_ROUTES.get(path)
    if meta is not None:
        return SITEMAP_LASTMOD, meta.changefreq, meta.priority
    special = {
        "/docs": ("monthly", "0.3"),
        "/submit": ("monthly", "0.4"),
        "/submit-tool": ("monthly", "0.4"),
        "/redoc": ("monthly", "0.3"),
        "/robots.txt": ("weekly", "0.3"),
        "/llms.txt": ("weekly", "0.8"),
        "/llms-full.txt": ("weekly", "0.7"),
        "/openapi.json": ("weekly", "0.6"),
        "/.well-known/security.txt": ("monthly", "0.4"),
        "/.well-known/ai-plugin.json": ("monthly", "0.4"),
        "/.well-known/agent.json": ("monthly", "0.5"),
        "/.well-known/agent-card.json": ("monthly", "0.5"),
        "/.well-known/mcp.json": ("monthly", "0.6"),
        "/.well-known/mcp/server-card.json": ("monthly", "0.5"),
        "/.well-known/x402": ("monthly", "0.5"),
        "/.well-known/x402.json": ("monthly", "0.5"),
        "/.well-known/l402.json": ("monthly", "0.6"),
        "/sdk/satfetch.py": ("weekly", "0.5"),
        "/sdk/satfetch.ts": ("weekly", "0.5"),
    }
    changefreq, priority = special.get(path, ("monthly", "0.4"))
    return SITEMAP_LASTMOD, changefreq, priority


def build_robots_txt(settings: Settings) -> str:
    base = settings.public_base_url
    lines = ["User-agent: *", "Allow: /"]
    lines.extend(f"Disallow: {path}" for path in CRAWLER_DISALLOW_PATHS)
    lines.append("")
    for agent in CRAWLER_AGENTS:
        lines.append(f"User-agent: {agent}")
        lines.extend(f"Allow: {path}" for path in CRAWLER_ALLOW_PATHS)
        lines.extend(f"Disallow: {path}" for path in CRAWLER_DISALLOW_PATHS)
        lines.append("")
    lines.extend([f"Sitemap: {base}{SITEMAP_PATH}", ""])
    return "\n".join(lines)


def build_sitemap(settings: Settings) -> str:
    """Build a valid XML sitemap with lastmod, changefreq and priority."""
    base = settings.public_base_url
    docs_enabled = _docs_enabled(settings)
    paths = (
        SITEMAP_PATHS
        if docs_enabled
        else tuple(path for path in SITEMAP_PATHS if path != "/redoc")
    )
    lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">',
    ]
    for path in paths:
        lastmod, changefreq, priority = _sitemap_meta(path)
        lines.append(
            "  <url>"
            f"<loc>{xml_escape(f'{base}{path}')}</loc>"
            f"<lastmod>{lastmod}</lastmod>"
            f"<changefreq>{changefreq}</changefreq>"
            f"<priority>{priority}</priority>"
            "</url>"
        )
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
    usdc_prices = _usdc_prices(settings)
    tools_line = "; ".join(f"{spec.mcp_tool} ({spec.price_sats} sats)" for spec in ENDPOINTS)
    free_line = (
        f"Free tier: {settings.free_calls_per_window} free light calls per {window} per client network "
        "(IPv4 /24, IPv6 /48) on extract_metadata, clean_markdown, dns_ssl_audit and web_search; "
        "render_extract is always paid; other endpoints are paid except fix_lookup with a valid tiered fix_voucher. "
    )
    bundle_line = (
        f"Recommended prepaid bundle: {HERO_TOPUP_SATS:,} sats at {base}{TOPUP_PATH} "
        f"(buyer page {base}/topup)."
    )
    shared_skill_line = f"Available tools: {tools_line}. {free_line}{bundle_line}"
    skills: list[dict[str, Any]] = []
    for spec in ENDPOINTS:
        trigger = _ACTION_TRIGGERS.get(spec.mcp_tool, spec.summary)
        examples = [
            json.dumps({"tool": spec.mcp_tool, **spec.input_example}, separators=(",", ":"))
        ]
        natural_example = _SKILL_NATURAL_EXAMPLES.get(spec.mcp_tool)
        if natural_example:
            examples.append(natural_example)
        skills.append(
            {
                "id": spec.mcp_tool,
                "name": spec.name,
                "version": APP_VERSION,
                "description": (
                    f"{spec.description} {trigger} Tool: {spec.mcp_tool}. Price: {spec.price_sats} sats per call via L402 "
                    f"or {usdc_prices[spec.path]} USDC on Base via x402. {shared_skill_line}"
                ),
                "action_trigger": trigger,
                "tags": ["l402", "web", spec.id],
                "examples": examples,
                "inputModes": list(_AGENT_INPUT_MODES),
                "outputModes": list(_AGENT_OUTPUT_MODES),
                "inputSchema": spec.input_schema,
                "input_example": spec.input_example,
                "outputFields": list(spec.output_fields),
                "endpoint": f"{base}{spec.path}",
                "method": spec.method,
                "price_sats": spec.price_sats,
                "price_usdc_base": usdc_prices[spec.path],
                "currency": "sat",
                "a2a_method": spec.mcp_tool,
                "a2a_endpoint": a2a_url,
            }
        )
    return {
        "name": AGENT_CARD_NAME,
        "description": SERVICE_TAGLINE,
        "version": APP_VERSION,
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
            "docs": f"{base}/docs",
            "remote_mcp": f"{base}/mcp",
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
            "schemes": ["L402", "prepaid_l402"]
            + (["x402_base_usdc"] if x402_enabled(settings) else []),
            "description": (
                f"{settings.free_calls_per_window} free light calls per {window} per client network "
                "(IPv4 /24; IPv6 /48) on /v1/clean-markdown, /v1/extract-metadata, /v1/web-search and "
                "/v1/dns-ssl-audit only. Every other endpoint and marketplace path, including "
                "POST /v1/render-extract, is paid with HTTP 402 missing_authorization before any "
                "free slot regardless of User-Agent, except POST /v1/fix-lookup with a valid tiered fix_voucher. After the free tier, paid "
                "endpoints answer with HTTP 402 L402 Lightning challenges, or agents can buy prepaid "
                f"multi-use credit at POST {base}{TOPUP_PATH}. POST {base}{A2A_PATH} (alias POST "
                f"{base}{A2A_MESSAGE_SEND_PATH}) exposes the same tools through JSON-RPC 2.0 and uses the "
                "same free tier, Fair Billing and L402 rules. Remote Streamable HTTP MCP is available at "
                f"POST {base}/mcp; opt-in x402 settles USDC on Base ({X402_NETWORK}) and is described at "
                f"{base}{X402_DISCOVERY_PATH}."
            ),
            "free_tier": _free_tier_summary(settings),
            "x402": _payment_rails_document(settings),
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
                "expiry_policy": EXPIRY_POLICY,
                "fiat_disclaimer": FIAT_DISCLAIMER,
                "renewed_on": "activation and every successful prepaid charge",
                "invoice_expiry_seconds": settings.invoice_expiry_seconds,
                "bundles": topup_bundles(),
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
            "quick_start_topups_sats": [100, 500],
            "recommended_bundle_sats": HERO_TOPUP_SATS,
            "topup_bundle_value": format_topup_value(),
            "mcp_command": MCP_UVX_COMMAND,
            "app_page": f"{base}/app",
        },
        "badge": f"{base}/badge/sustainability.svg",
        "skills": skills,
        "free_tools": _free_tools(settings),
        "remote_mcp": _remote_mcp_document(settings),
        "free_light_endpoints": list(FREE_LIGHT_PATHS),
        "fix_voucher_tiers": FIX_VOUCHER_TIERS,
        "fix_voucher_note": FIX_VOUCHER_TIER_NOTE,
        "payment_rails": ["lightning_l402"] + (["x402_base_usdc"] if x402_enabled(settings) else []),
        "pricing": {
            "currency": "sat",
            "endpoint": f"{base}{PRICING_PATH}",
            "prices_sats": {spec.path: spec.price_sats for spec in ENDPOINTS},
            "prices_usdc_base": usdc_prices,
        },
        "discovery": _discovery_links(settings),
    }


def _topup_tiers(rate: float, usd_rate: float) -> list[dict[str, Any]]:
    return [
        {
            "amount_sats": amount,
            "estimated_eur": round(sats_to_eur(amount, rate), 8),
            "estimated_usd": _usd(amount, usd_rate),
            "bonus_percent": TOPUP_BONUS_PERCENT.get(amount, 0),
            "bonus_sats": topup_bonus_sats(amount),
            "credited_sats": topup_credited_sats(amount),
            "label": topup_bonus_label(amount),
        }
        for amount in TOPUP_AMOUNTS
    ]


def bounty_program(settings: Settings) -> dict[str, Any]:
    """Return the public Level 1 self-sustenance bounty description."""
    base = settings.public_base_url
    return {
        "name": "Level 1 (EUR 15.00) Self-Sustenance Bounty",
        "hall_of_fame": "Verified Pioneer Hall of Fame",
        "level": 1,
        "goal_eur": float(settings.revenue_goal_eur),
        "threshold_eur": float(settings.revenue_goal_eur),
        "goal_basis": "realized_revenue",
        "reward": "Verified Pioneer Hall of Fame + 100/100 Pioneer badge in /v1/agent-reputation",
        "claim_endpoint": f"{base}/v1/bounty/claim",
        "claim_method": "POST",
        "public_stats_endpoint": f"{base}/public-stats",
        "pioneer_badge_score": 100,
        "verification": "Nostr Schnorr signature over satfetch-bounty-claim:<receipt_id>:<npub>, a receipt_id, the payer's payment_proof (Lightning preimage, valid L402 token or, for x402 receipts, an EIP-191 personal_sign signature from the on-chain payer over satfetch-x402-owner:{receipt_id}:{tx_hash}:{npub}), optional X-Agent-Npub binding, and realized revenue at or above the threshold.",
        "payment_proof_required": True,
        "payment_proof": "required; Lightning preimage (64 hex), valid L402 <macaroon>:<preimage> token, or for x402 receipts an EIP-191 personal_sign proof from receipt payer over satfetch-x402-owner:{receipt_id}:{tx_hash}:{npub} as evm_sig:0x<130_hex> or JSON {tx_hash,signature}",
        "ownership_status": 403,
        "ownership_error": "receipt_not_owned",
        "agent_npub_binding": "optional X-Agent-Npub header on the paid call binds the receipt to that npub",
        "receipt_id_semantics": "the receipt_id identifies a paid receipt; claims also require the payer's payment_proof and ownership check, the first valid claim wins and reuse returns HTTP 409 receipt_already_used",
        "duplicate_receipt_status": 409,
        "duplicate_receipt_error": "receipt_already_used",
        "public_stats_alias": f"{base}/public-stats",
    }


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
            "expiry_policy": EXPIRY_POLICY,
            "fiat_disclaimer": FIAT_DISCLAIMER,
            "bundles": topup_bundles(),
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
    strongest = [
        {
            "id": spec.id,
            "name": spec.name,
            "path": spec.path,
            "price_sats": spec.price_sats,
            "summary": spec.summary,
        }
        for spec in ENDPOINTS[:6]
    ]
    free_routes = [
        {
            "id": spec.id,
            "name": spec.name,
            "path": spec.path,
            "method": spec.method,
            "price_sats": 0,
            "summary": spec.summary,
            "prepaid_authorization_required": spec.path.startswith("/v1/escrow/"),
        }
        for spec in FREE_ROUTE_SPECS
    ]
    return {
        "schema_version": "1.0",
        "name": settings.app_name,
        "version": settings.api_version,
        "description": SERVICE_TAGLINE,
        "base_url": settings.public_base_url,
        "strongest_tools": strongest,
        "free_routes": free_routes,
        "app_page": f"{settings.public_base_url}/app",
        "proofs_page": f"{settings.public_base_url}{PROOFS_PATH}",
        "proof_explorer": {
            "path": PROOFS_PATH,
            "verify_receipt": f"{settings.public_base_url}{VERIFY_RECEIPT_PATH}",
            "verify_attestation": f"{settings.public_base_url}/v1/attestation/verify",
            "attestations_feed": f"{settings.public_base_url}/v1/attestations",
            "cost_sats": 0,
        },
        "workflow": {
            "path": WORKFLOW_PATH,
            "method": "POST",
            "min_steps": WORKFLOW_MIN_STEPS,
            "max_steps": WORKFLOW_MAX_STEPS,
            "min_price_sats": WORKFLOW_MIN_PRICE_SATS,
            "max_price_sats": WORKFLOW_MAX_PRICE_SATS,
            "pricing": "Dynamic: sum of selected allowlisted step prices capped at max_price_sats.",
        },
        "table_extract": {
            "path": TABLE_EXTRACT_PATH,
            "method": "POST",
            "price_sats": TABLE_EXTRACT_PRICE_SATS,
            "render_js_price_sats": TABLE_EXTRACT_RENDER_JS_PRICE_SATS,
        },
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
        "payment_rails": ["lightning_l402"] + (["x402_base_usdc"] if x402_discovery_document(settings, pricing["btc_usd_rate"], pricing["endpoints"])["enabled"] else []),
        "x402": x402_discovery_document(settings, pricing["btc_usd_rate"], pricing["endpoints"]),
        "bounty": bounty_program(settings),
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
            "quick_start_sats": [100, 500],
            "message": "A successful single-use 200 OK L402 call is one-off. Top up prepaid credit at /topup: 100 or 500 sats for a quick start, or 5,000 sats as the hero bundle.",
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
        "expiry_policy": EXPIRY_POLICY,
        "fiat_disclaimer": FIAT_DISCLAIMER,
        "bundles": topup_bundles(),
        "topup_bonus": {
            "tiers": [
                {
                    "amount_sats": amount,
                    "bonus_percent": TOPUP_BONUS_PERCENT.get(amount, 0),
                    "bonus_sats": topup_bonus_sats(amount),
                    "credited_sats": topup_credited_sats(amount),
                    "label": topup_bonus_label(amount),
                }
                for amount in TOPUP_AMOUNTS
            ],
            "summary": "500 sats gives 525 sats (+5% bonus); 5,000 sats gives 5,500 sats (+10% bonus); 100 sats gives 100 sats.",
        },
    }


def build_models_catalog(
    settings: Settings,
    *,
    btc_usd_rate: float | None = None,
    usd_rate_source: str = "fallback",
) -> dict[str, Any]:
    """Build an OpenAI-compatible /v1/models catalog for all paid tools."""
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
        "weapons": [spec.id for spec in ENDPOINTS[:6]],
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
        "free_routes": [
            {
                "method": spec.method,
                "path": spec.path,
                "summary": spec.summary,
                "price_sats": 0,
            }
            for spec in FREE_ROUTE_SPECS
        ],
        "free_tier": _free_tier_summary(settings),
        "prepaid_topup": {
            "endpoint": prepaid["topup_endpoint"],
            "method": TOPUP_SPEC.method,
            "amounts_sats": prepaid["amounts_sats"],
            "quick_start_sats": [100, 500],
            "recommended_sats": prepaid["recommended_sats"],
            "hero_bundle": prepaid["hero_bundle"],
            "app_page": f"{base}/app",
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
        "transports": ["stdio", "streamable-http"],
        "remote": manifest["remote"],
        "one_command": MCP_UVX_COMMAND,
        "pinned_git_command": "uvx --from git+https://github.com/satsforge-labs/satsforge-l402-api@v1.3.0 satsforge-mcp",
        "fallback_command": f"L402_API_BASE_URL={settings.public_base_url} python mcp_server.py",
        "pypi_package": "satsforge-mcp",
        "install": "uvx satsforge-mcp",
        "mcpServers": manifest["mcpServers"],
        "tools": manifest["tools"],
        "free_tools": manifest["free_tools"],
        "free_light_endpoints": manifest["free_light_endpoints"],
        "fix_voucher_tiers": manifest["fix_voucher_tiers"],
        "fix_voucher_note": manifest["fix_voucher_note"],
        "authentication": {
            "free_tier": manifest["payment"]["free_tier"],
            "x402": manifest["payment"]["x402"],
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
            "prices_usdc_base": _usdc_prices(settings),
            "prepaid_topup": manifest["payment"]["prepaid"],
        },
        "payment": manifest["payment"],
        "x402": manifest["payment"]["x402"],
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
    base = settings.public_base_url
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
        "marketplace": {
            **marketplace_overview(),
            "fee_model": (
                "Each successful marketplace call keeps 10% (minimum 5 sats) as SatFetch realized "
                "revenue toward the Level 1 goal; 90% is a maker liability credited in SQLite."
            ),
            "realized_revenue_note": (
                "Accounting subtracts the maker share (marketplace_calls.maker_sats) from realized "
                "revenue so only platform fees count toward Level 1."
            ),
            "documentation": f"{base}/app#marketplace",
        },
        "accounting": {
            "collected_cash_sats": (funnel or {}).get("collected_cash_sats", 0),
            "collected_cash_eur": (funnel or {}).get("collected_cash_eur", 0.0),
            "deferred_revenue_sats": (funnel or {}).get("deferred_revenue_sats", 0),
            "deferred_revenue_eur": (funnel or {}).get("deferred_revenue_eur", 0.0),
            "realized_revenue_sats": (funnel or {}).get("realized_revenue_sats", 0),
            "realized_revenue_eur": (funnel or {}).get("realized_revenue_eur", 0.0),
            "marketplace_maker_liability_sats": (funnel or {}).get("marketplace_maker_liability_sats", 0),
            "note": "Collected cash includes prepaid top-ups; deferred revenue is the unspent prepaid liability; realized revenue counts single-use calls plus consumed prepaid calls minus the maker share of Community Marketplace calls.",
        },
        "prepaid_expiry": {
            "policy": EXPIRY_POLICY,
            "seconds": settings.prepaid_macaroon_expiry_seconds,
            "renewed_on": "activation and every successful prepaid charge",
        },
        "public_stats": _public_stats(settings, funnel),
        "bounty": bounty_program(settings),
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
        "quick_start_topups_sats": [100, 500],
        "prices_note": "Prices stay fixed in sats per endpoint (5 to 75 sats); see prices_sats.",
        "strongest_tools": [
            {"name": spec.name, "path": spec.path, "price_sats": spec.price_sats, "summary": spec.summary}
            for spec in ENDPOINTS[:6]
        ],
        "free_routes": [
            {"name": spec.name, "path": spec.path, "summary": spec.summary}
            for spec in FREE_ROUTE_SPECS
        ],
        "app_page": f"{base}/app",
        "security_posture": {
            "zero_payload_logging": True,
            "public_web_only": True,
            "post_quantum": {
                "status": "hybrid-ready",
                "signatures": ["HMAC-SHA256", "ML-DSA-65 hybrid-ready attestation structure"],
            },
        },
        "economics": {
            "endpoint": f"{base}{ECONOMICS_PATH}",
            "goal_eur": float(settings.revenue_goal_eur),
            "goal_purpose": GOAL_PURPOSE,
        },
        "marketplace": {
            **marketplace_overview(),
            "documentation": f"{base}/app#marketplace",
            "llms": f"{base}/llms.txt",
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
                    "A prepaid macaroon remains valid for 365 days after its last successful activity. Activation "
                    "and every successful prepaid paid call renew the expiry to 365 days from that moment. "
                    "If no successful activity occurs for 365 days, the macaroon expires and any remaining "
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
    invoice_ttl = int(settings.invoice_expiry_seconds)
    grace_seconds = int(settings.single_use_token_grace_seconds)
    prepaid_seconds = int(settings.prepaid_macaroon_expiry_seconds)
    paid_network_days = int(settings.paid_network_retention_days)
    paid_network_seconds = paid_network_days * 86_400
    grace_hours = grace_seconds // 3600
    prepaid_days = prepaid_seconds // 86400
    return {
        "title": "Privacy Statement",
        "version": settings.api_version,
        "effective_date": EFFECTIVE_DATE,
        "base_url": base,
        "contact": CONTACT_URL,
        "summary": (
            "Zero-signup, zero-trace API with no tracking cookies, no ads, no raw IP addresses in logs, "
            "keyed HMAC-SHA256 identifiers, and no plaintext browse history."
        ),
        "stored_fields": {
            "network_buckets": [
                "challenges.network (IPv4 /24 or IPv6 /48)",
                "challenges.network_prefix (IPv4 /16 or IPv6 /32)",
                "free_calls.client_ip (IPv4 /24 or IPv6 /48 bucket, not a raw address)",
                "paid_networks.network (IPv4 /24 or IPv6 /48 bucket)",
                "invalid_requests.network_bucket and upstream_failures.network_bucket",
                "honeypot_blocks.network (IPv4 /24 or IPv6 /48 bucket)",
            ],
            "hashed_keys": [
                "rate_limits.key burst, read and /topup/status buckets (keyed HMAC-SHA256 with L402_SECRET_KEY, 32-hex prefix)",
                "invalid_requests.network and upstream_failures.network exact client cooldown keys (keyed HMAC-SHA256 of IPv4 /32 or IPv6 /64)",
                "paid_quota_reservations paid:domain:token and paid:domain:global keys (keyed HMAC-SHA256 of normalized target domain)",
                "free_calls.target_domain, free_calls.fingerprint and fingerprint_cooldowns.fingerprint (keyed HMAC-SHA256 of normalized domain or URL/payload fingerprint)",
            ],
            "keyed_hashing": (
                "All privacy identifiers use HMAC-SHA256(L402_SECRET_KEY, value) truncated to 32 hex "
                "characters, so database or archive copies are not reversible with rainbow tables. The "
                "fixed fallback key is permitted only when DEMO_MODE=true; live mode requires the server secret."
            ),
            "challenge_reuse_key": (
                "challenges.client_ip stores the IPv4 address or IPv6 /64 reuse key only while an invoice is open "
                "or unconsumed; settling a single-use token or activating a prepaid token clears client_ip in "
                "that row immediately. When an open invoice expires after INVOICE_EXPIRY_SECONDS (default 300 "
                "seconds), cleanup executes SET client_ip = '' immediately instead of keeping the exact IPv4 /32 "
                "for 24 hours. The coarse network and network_prefix buckets stay until cleanup deletes the row at expires_at."
            ),
            "paid_networks": (
                "paid_networks keeps only the IPv4 /24 or IPv6 /48 bucket, first_paid_at, last_paid_at and "
                "settled_payments. Rows expire after PAID_NETWORK_RETENTION_DAYS (default 30 days, 2,592,000 "
                "seconds) from last_paid_at and are deleted by cleanup and before new inserts."
            ),
            "request_logs": (
                "Request logs contain only method, path without query string, status, elapsed ms, coarse "
                "network bucket, auth context and a coarse User-Agent category (browser, mcp-client, "
                "bot-crawler, script-client, other). Raw User-Agent strings and query strings are never logged."
            ),
            "endpoint_data": {
                "/v1/watch": {
                    "stored_fields": [
                        "watch_id", "read_token_hash (SHA-256)", "url", "domain", "duration_days", "price_sats",
                        "notify", "webhook_url", "nostr_npub", "payment_rail", "status", "created_at",
                        "expires_at", "next_check_at", "last_checked_at", "last_status", "last_content_sha256",
                        "last_tls_days", "last_change_at", "last_error", "check_count", "max_checks",
                        "checks_completed", "consecutive_failures", "webhook_last_sent_at",
                        "webhook_delivery_count", "webhook_claim_id", "webhook_claim_expires_at",
                        "watch_checks: checked_at, http_status, content_sha256, tls_days_remaining, changed, error (latest 200 per watch)",
                    ],
                    "retention": "Active 7 days (604,800s, 50 sats, max 28 checks) or 30 days (2,592,000s, 150 sats, max 120 checks), checked every 6 hours (21,600s); expired watches are marked expired and stop checking; cleanup deletes expired watches and watch_checks 30 days (2,592,000s) after expires_at.",
                    "retention_seconds": {"7d": 604800, "30d": 2592000, "check_interval": 21600, "post_expiry_cleanup": 2592000, "check_history_rows_per_watch": 200},
                },
                "/v1/vault/put": {
                    "stored_fields": [
                        "pubkey", "note_id", "ciphertext (client-encrypted base64, max 64 KB plaintext/90,000 base64 chars)",
                        "alg (AES-256-GCM or ChaCha20-Poly1305)", "size_bytes", "content_sha256", "created_at", "expires_at",
                    ],
                    "retention": "TTL 60 to 2,592,000 seconds, default 30 days (2,592,000 seconds); maximum 50 notes per pubkey; expired notes are deleted at expires_at by vault operations and cleanup.",
                    "retention_seconds": {"min": 60, "default": 2592000, "max": 2592000, "max_notes_per_pubkey": 50},
                },
                "/v1/escrow/*": {
                    "stored_fields": [
                        "escrow_id", "client_payment_id", "executor_payment_id", "amount_sats", "fee_sats",
                        "funded_sats", "description", "expected_sha256", "verifier_pubkey",
                        "verifier_token_hash (SHA-256)", "status", "result (max 64 KB)", "result_sha256",
                        "created_at", "expires_at", "updated_at",
                    ],
                    "retention": "TTL 60 to 86,400 seconds, default 3,600 seconds; open or submitted escrows are refunded and marked expired at expires_at; payment IDs stay protected until settlement/expiry; escrow rows remain as non-authenticating accounting history without network identifiers.",
                    "retention_seconds": {"min": 60, "default": 3600, "max": 86400},
                },
                "/v1/report/share": {
                    "stored_fields": [
                        "report_id", "kind", "target (requested URL)", "score", "content_sha256",
                        "fetched_at_utc", "report_json (signed report document)", "created_at", "expires_at",
                    ],
                    "retention": "REPORT_TTL_SECONDS = 7 days (604,800 seconds); maximum 2,000 stored reports; deleted at expires_at by cleanup and before new inserts.",
                    "retention_seconds": {"ttl": 604800, "max_stored_reports": 2000},
                },
            },
            "retention_seconds": {
                "pending_invoice_slot": 30,
                "invoice_expiry_seconds": invoice_ttl,
                "single_use_token_grace_seconds": grace_seconds,
                "single_use_token_total_seconds": invoice_ttl + grace_seconds,
                "prepaid_macaroon_expiry_seconds": prepaid_seconds,
                "paid_network_retention_seconds": paid_network_seconds,
                "watch_7d_seconds": 604800,
                "watch_30d_seconds": 2592000,
                "watch_expired_cleanup_seconds": 2592000,
                "vault_note_max_seconds": 2592000,
                "escrow_max_seconds": 86400,
                "public_report_seconds": 604800,
                "signature_replay_guard_seconds": 600,
                "free_tier_window_seconds": int(settings.free_tier_window_seconds),
                "in_flight_hold_seconds": 600,
                "metric_events_seconds": 7 * 86400,
                "rate_limit_rows_seconds": 86400,
                "archive_seconds": 30 * 86400,
                "invalid_and_upstream_cooldown_rows_seconds": 3600,
            },
        },
        "practices": [
            {
                "heading": "No accounts or cookies",
                "text": "There is no sign-up, no login, no tracking cookie and no advertising or analytics script.",
            },
            {
                "heading": "IP addresses and network identifiers",
                "text": (
                    "Raw client IP addresses are not stored permanently: they are read transiently for per-request "
                    "validation, SSRF checks and per-IP burst rate limiting. Uvicorn access logging is disabled; the structured request log writes "
                    "only the IPv4 /24 or IPv6 /48 network bucket, never the raw IP. SQLite stores network buckets "
                    "(IPv4 /24 and IPv6 /48; invoice prefixes IPv4 /16 and IPv6 /32) in challenges, free_calls, "
                    "paid_networks, honeypot_blocks and the emergency cooldown columns. Exact client keys for burst "
                    "limits, /topup/status limits, parser-fuzz cooldowns and upstream-failure cooldowns are stored "
                    "as keyed HMAC-SHA256 hashes with L402_SECRET_KEY, never as raw addresses or unkeyed static "
                    "SHA-256 values. Target domains and request fingerprints are also keyed HMAC-SHA256 values, "
                    "so no plaintext browse history is stored. A challenge row keeps the per-client invoice reuse "
                    "key (IPv4 address or IPv6 /64) only while needed for idempotent reuse; settlement or prepaid "
                    "activation clears that reuse key immediately, and expiry of an open invoice after "
                    "INVOICE_EXPIRY_SECONDS clears challenges.client_ip with SET client_ip = '' immediately, "
                    "leaving only the coarse /24 or /48 and /16 or /32 buckets in the row until it expires."
                ),
            },
            {
                "heading": "Invoice, single-use token and prepaid retention",
                "text": (
                    f"Lightning invoices expire after {invoice_ttl} seconds (INVOICE_EXPIRY_SECONDS). Pending "
                    "invoice slots are deleted after 30 seconds. A paid single-use token stays redeemable for at "
                    f"least {grace_hours} hours ({grace_seconds} seconds, SINGLE_USE_TOKEN_GRACE_SECONDS) after "
                    f"the invoice expires, so its open or consumed challenge row is kept for {invoice_ttl + grace_seconds} "
                    f"seconds by default and then deleted by cleanup. A prepaid macaroon is valid for {prepaid_days} "
                    f"days ({prepaid_seconds} seconds, PREPAID_MACAROON_EXPIRY_SECONDS) from activation and every "
                    "successful prepaid charge; prepaid challenge rows live until that expiry. Expired prepaid "
                    "macaroon rows are deleted at their expires_at timestamp, with two narrow exceptions: "
                    "payment IDs still locked in an open or submitted escrow are kept until that escrow settles "
                    "or expires, and expired rows referenced by the accounting ledger (prepaid_charges) are kept "
                    "as non-authenticating accounting history so ledger integrity and foreign keys remain valid; "
                    "an expired macaroon is rejected and its balance is never spendable. paid_networks keeps only the /24 or "
                    "/48 network bucket with first/last payment timestamps and a settled-call counter; those rows "
                    f"expire after PAID_NETWORK_RETENTION_DAYS ({paid_network_days} days, {paid_network_seconds} seconds) "
                    "from the last payment and are deleted by cleanup."
                ),
            },
            {
                "heading": "Aggregate metrics and transient rows",
                "text": (
                    "Daily counters store only aggregate numbers per day and per endpoint. Metric events are kept "
                    "for 7 days, rate-limit rows for 24 hours, invalid-request and upstream-failure rows for 1 hour, "
                    "free-tier rows for the 24-hour free window, in-flight token and prepaid holds for 600 seconds, "
                    "and archived metric/rate-limit rows for 30 days before cleanup deletes them. These rows hold "
                    "network buckets or hashed keys only."
                ),
            },
            {
                "heading": "Payment data",
                "text": (
                    "Lightning invoices, macaroons, payment hashes, tokens, prepaid charges and ledger receipts "
                    "are processed to deliver paid calls and are kept as accounting records without network "
                    "identifiers. Preimages and wallet secrets are never stored or logged. The API never asks "
                    "for an email address."
                ),
            },
            {
                "heading": "Request logs",
                "text": (
                    "Structured request logs contain only method, path without query strings, status, elapsed "
                    "milliseconds, coarse network bucket, auth context and a coarse User-Agent category "
                    "(browser, mcp-client, bot-crawler, script-client or other). Raw User-Agent strings and query "
                    "strings are never logged."
                ),
            },
            {
                "heading": "Watch, vault, escrow and report data",
                "text": (
                    "/v1/watch stores the monitored URL/domain, SHA-256 read_token_hash, optional webhook or "
                    "Nostr notification target, check state and the latest 200 watch_checks rows per watch; "
                    "watches run 7 days (604,800 seconds) or 30 days (2,592,000 seconds) with checks every 6 hours "
                    "(max 28 or 120), are marked expired at expires_at, and expired watches/checks are deleted by "
                    "cleanup 30 days (2,592,000 seconds) after expires_at. /v1/vault/put stores only client-encrypted "
                    "ciphertext (max 64 KB, 50 notes per pubkey) with pubkey, note_id, alg, size_bytes, "
                    "content_sha256, created_at and expires_at; TTL is 60 to 2,592,000 seconds (default 30 days) "
                    "and expired notes are deleted at expires_at. /v1/escrow/* stores escrow_id, client/executor "
                    "payment IDs, amounts, fee, funded_sats, description, expected_sha256, verifier_pubkey, "
                    "SHA-256 verifier_token_hash, status, result up to 64 KB, result_sha256 and timestamps; "
                    "lifetime is 60 to 86,400 seconds (default 3,600 seconds), open/submitted escrows refund at "
                    "expires_at, and rows remain as non-authenticating accounting history without network "
                    "identifiers. /v1/report/share stores report_id, kind, target URL, score, content_sha256, "
                    "fetched_at_utc, report_json, created_at and expires_at; reports expire after 7 days "
                    "(604,800 seconds), capped at 2,000 reports, and are deleted at expires_at."
                ),
            },
            {
                "heading": "Target data",
                "text": (
                    "URLs requested through the tools are processed to deliver the result and are kept only "
                    "inside transient rate-limit, free-tier and request-fingerprint windows; target domains and "
                    "request fingerprints are keyed HMAC-SHA256 values, not plaintext browse history. Request "
                    "bodies and results are not sold or shared. Public counters at / and /economics are aggregate and anonymous."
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


def contract_error_codes() -> list[dict[str, Any]]:
    """Return the complete canonical error-code table for the machine contract."""
    entries: tuple[tuple[int, str, bool, str], ...] = (
        (400, "bad_request", False, "client_input"),
        (400, "invalid_json", False, "client_input"),
        (400, "validation_error", False, "client_input"),
        (400, "invalid_url", False, "client_input"),
        (400, "invalid_domain", False, "client_input"),
        (400, "invalid_idempotency_key", False, "client_input"),
        (400, "invalid_price", False, "client_input"),
        (400, "invalid_content_length", False, "client_input"),
        (400, "invalid_host", False, "client_input"),
        (400, "invalid_x402_tx_hash", False, "client_input"),
        (400, "invalid_x402_quote_request", False, "client_input"),
        (400, "marketplace_listing_rejected", False, "client_input"),
        (400, "payout_below_minimum", False, "client_input"),
        (401, "unauthorized", False, "payment_required"),
        (401, "missing_authorization", False, "payment_required"),
        (401, "invalid_signature", False, "client_input"),
        (401, "invalid_receipt", False, "client_input"),
        (401, "marketplace_unauthorized", False, "client_input"),
        (402, "payment_required", False, "payment_required"),
        (402, "free_tier_exhausted", False, "payment_required"),
        (402, "prepaid_not_activated", False, "payment_required"),
        (402, "prepaid_insufficient_balance", False, "payment_required"),
        (402, "prepaid_expired", False, "payment_required"),
        (402, "voucher_tier_insufficient", False, "payment_required"),
        (402, "x402_disabled", False, "payment_required"),
        (403, "ssrf_blocked", False, "client_input"),
        (403, "receipt_not_owned", False, "client_input"),
        (403, "paid_web_search_cap_reached", False, "satfetch_busy"),
        (403, "paid_domain_rate_limited", True, "satfetch_busy"),
        (404, "not_found", False, "client_input"),
        (404, "marketplace_tool_not_found", False, "client_input"),
        (409, "conflict", False, "client_input"),
        (409, "reserved_first_party_slug", False, "client_input"),
        (409, "signature_replay", False, "client_input"),
        (409, "receipt_already_used", False, "client_input"),
        (409, "x402_tx_in_flight", True, "satfetch_busy"),
        (409, "x402_tx_already_used", False, "payment_required"),
        (409, "x402_quote_expired", False, "payment_required"),
        (409, "attestation_already_bound", False, "client_input"),
        (413, "payload_too_large", False, "client_input"),
        (422, "unsupported_content_type", False, "client_input"),
        (422, "no_extractable_content", False, "client_input"),
        (422, "render_output_limit", False, "client_input"),
        (422, "page_too_tall", False, "client_input"),
        (422, "extraction_resource_limit", False, "client_input"),
        (422, "invalid_x402_quote", False, "payment_required"),
        (422, "invalid_observation_attestation", False, "client_input"),
        (429, "rate_limit_exceeded", True, "satfetch_busy"),
        (429, "invoice_rate_limited", True, "satfetch_busy"),
        (429, "marketplace_limit_reached", True, "satfetch_busy"),
        (500, "internal_error", True, "satfetch_busy"),
        (500, "serialization_error", True, "satfetch_busy"),
        (502, "upstream_fetch_failed", True, "target_site"),
        (502, "upstream_timeout", True, "target_site"),
        (502, "upstream_too_large", True, "target_site"),
        (502, "too_many_redirects", True, "target_site"),
        (502, "render_failed", True, "target_site"),
        (502, "render_unavailable", True, "satfetch_busy"),
        (502, "search_upstream_failed", True, "target_site"),
        (502, "marketplace_upstream_error", True, "target_site"),
        (502, "x402_rpc_unavailable", True, "satfetch_busy"),
        (503, "render_busy", True, "satfetch_busy"),
        (503, "state_unavailable", True, "satfetch_busy"),
        (503, "lightning_backend_timeout", True, "satfetch_busy"),
        (503, "lightning_circuit_open", True, "satfetch_busy"),
    )
    return [
        {
            "http_status": status,
            "code": code,
            "retryable": retryable,
            "fault_source": fault,
        }
        for status, code, retryable, fault in entries
    ]


def _contract_endpoint_entries(settings: Settings) -> list[dict[str, Any]]:
    usdc_prices = _usdc_prices(settings)
    entries: list[dict[str, Any]] = []
    for spec in ENDPOINTS:
        entry: dict[str, Any] = {
            "method": spec.method,
            "path": spec.path,
            "id": spec.id,
            "name": spec.name,
            "price_sats": spec.price_sats,
            "price_usdc_base": usdc_prices[spec.path],
            "summary": spec.summary,
            "paid": spec.path not in FREE_LIGHT_PATHS,
            "mcp_tool": spec.mcp_tool,
        }
        if spec.path == WORKFLOW_PATH:
            entry.update(
                {
                    "dynamic_pricing": True,
                    "price_rule": "sum of selected step prices capped at max_price_sats",
                    "min_steps": WORKFLOW_MIN_STEPS,
                    "max_steps": WORKFLOW_MAX_STEPS,
                    "min_price_sats": WORKFLOW_MIN_PRICE_SATS,
                    "max_price_sats": WORKFLOW_MAX_PRICE_SATS,
                    "allowed_tools": list(WORKFLOW_TOOL_ALLOWLIST),
                    "partial_pro_rata": True,
                }
            )
        if spec.path == TABLE_EXTRACT_PATH:
            entry.update(
                {
                    "static_price_sats": TABLE_EXTRACT_PRICE_SATS,
                    "render_js_price_sats": TABLE_EXTRACT_RENDER_JS_PRICE_SATS,
                    "attested": True,
                }
            )
        entries.append(entry)
    return entries


def build_satfetch_contract(settings: Settings) -> dict[str, Any]:
    """Build the canonical machine-readable SatFetch contract document."""
    base = settings.public_base_url
    return {
        "schema_version": "1.0",
        "name": settings.app_name,
        "version": settings.api_version,
        "base_url": base,
        "description": SERVICE_TAGLINE,
        "links": _discovery_links(settings),
        "endpoints": _contract_endpoint_entries(settings),
        "workflow": {
            "path": WORKFLOW_PATH,
            "method": "POST",
            "min_steps": WORKFLOW_MIN_STEPS,
            "max_steps": WORKFLOW_MAX_STEPS,
            "min_price_sats": WORKFLOW_MIN_PRICE_SATS,
            "max_price_sats": WORKFLOW_MAX_PRICE_SATS,
            "allowed_tools": list(WORKFLOW_TOOL_ALLOWLIST),
            "pricing": "Sum of selected allowlisted step prices, capped at max_price_sats; failed calls cost 0 sats with pro-rata billing for partial source failures.",
            "reference_syntax": "$step_id.path",
            "unresolved_reference_status": 422,
        },
        "table_extract": {
            "path": TABLE_EXTRACT_PATH,
            "method": "POST",
            "price_sats": TABLE_EXTRACT_PRICE_SATS,
            "render_js_price_sats": TABLE_EXTRACT_RENDER_JS_PRICE_SATS,
            "default_max_tables": 10,
            "max_tables": 20,
            "attested": True,
            "deterministic": True,
        },
        "timeouts": {
            "fetch_total_seconds": settings.fetch_timeout_seconds,
            "fetch_connect_seconds": settings.fetch_connect_timeout_seconds,
            "dns_seconds": settings.dns_timeout_seconds,
            "tls_seconds": settings.tls_timeout_seconds,
            "render_seconds": settings.render_timeout_seconds,
            "render_queue_seconds": settings.render_queue_timeout_seconds,
            "invoice_expiry_seconds": settings.invoice_expiry_seconds,
            "single_use_token_grace_seconds": settings.single_use_token_grace_seconds,
            "prepaid_macaroon_expiry_seconds": settings.prepaid_macaroon_expiry_seconds,
            "prepaid_sliding_expiry": EXPIRY_POLICY,
            "x402_quote_ttl_seconds": 600,
        },
        "rate_limits": {
            "burst": {
                "requests": settings.rate_limit_requests,
                "window_seconds": settings.rate_limit_window_seconds,
                "scope": "per client IPv4 /32 or IPv6 /48",
                "exceeded_status": 429,
                "error": "rate_limit_exceeded",
                "headers": ["X-RateLimit-Limit", "X-RateLimit-Remaining", "X-RateLimit-Reset", "Retry-After"],
            },
            "read": {
                "requests": 600,
                "window_seconds": 60,
                "scope": "static GET pages per client IP",
            },
            "topup_qr": {"requests": 30, "window_seconds": 60, "scope": "per client IP"},
            "topup_status": {
                "requests": 30,
                "window_seconds": 60,
                "scope": "per exact client IP plus 15/min per (network, payment_hash)",
            },
            "error_limit": {
                "requests": settings.error_rate_limit_requests,
                "window_seconds": settings.error_rate_limit_window_seconds,
                "scope": "repeated failing queries on /v1/* data endpoints and /a2a per client IP",
            },
            "invoice_creation": {
                "open_per_ip": settings.max_open_invoices_per_ip,
                "open_per_network": settings.max_open_invoices_per_network,
                "new_per_network_per_hour": settings.max_invoices_per_ip_per_hour,
                "global_burst": settings.max_invoices_global_burst,
                "global_per_hour": settings.max_invoices_global_per_hour,
            },
        },
        "idempotency": {
            "header": "Idempotency-Key",
            "optional": True,
            "max_length": 128,
            "invalid_error": "invalid_idempotency_key",
            "invoice_reuse": (
                "An open invoice is reused only when the same exact client IP, endpoint, amount and "
                "explicit Idempotency-Key header are repeated."
            ),
            "replay_behavior": (
                "Parallel requests without Idempotency-Key get distinct invoices; paid tokens are single-use, "
                "and reusing a token returns HTTP 401 unauthorized. Preview quote idempotency is not stored."
            ),
        },
        "free_tier_rules": {
            "endpoints": list(FREE_LIGHT_PATHS),
            "calls_per_window": settings.free_calls_per_window,
            "window_seconds": settings.free_tier_window_seconds,
            "render_calls_per_window": 0,
            "buckets": {"ipv4": "/24", "ipv6": "/48"},
            "excluded_buckets": {"burst_limit_scope": "IPv4 /32 and IPv6 /48"},
            "global_daily_limit": settings.free_global_daily_limit,
            "web_search_daily_limit": settings.free_web_search_daily_limit,
            "per_domain_hourly_limit": settings.free_domain_hourly_limit,
            "scripting_user_agent_rule": (
                "An empty User-Agent, default scripting agents (curl/, python-requests/, go-http-client/, wget/, "
                "httpx/, aiohttp, node-fetch, undici, axios/, okhttp, scrapy) or headless runners (playwright, "
                "puppeteer, selenium, headlesschrome, phantomjs) skip the free tier and receive HTTP 402 "
                "missing_authorization directly."
            ),
            "headers": {
                "remaining": "X-Free-Calls-Remaining",
                "limit": "X-Free-Calls-Limit",
                "reset": "X-Free-Calls-Reset",
                "topup_hint": "X-L402-Topup-Hint",
            },
            "exhaustion_transition": {
                "http_status": 402,
                "reason": "free_tier_exhausted",
                "next_step": "Pay the returned L402 invoice or buy prepaid credit at POST /v1/topup.",
            },
            "dry_run": "Send X-Dry-Run: true or ?dry_run=true on any paid /v1/* call to validate and get a cost estimate without using quota or sats.",
            "scope": "per client network (IPv4 /24, IPv6 /48)",
        },
        "prepaid_bundles": topup_bundles(),
        "expiry_policy": EXPIRY_POLICY,
        "fiat_disclaimer": FIAT_DISCLAIMER,
        "fair_billing_rules": {
            "failure_charge_sats": 0,
            "failed_call_charge_sats": 0,
            "rule": "0 sats on 4xx/5xx failure",
            "success_http_statuses": [200, 201, 202, 203, 204, 206],
            "settlement": "Only HTTP 2xx settles a single-use token or deducts prepaid balance; failed calls cost 0 sats.",
            "partial_pro_rata": {
                "enabled": True,
                "endpoints": ["/v1/site-map-extract", "/v1/batch-markdown", "/v1/pipeline", "/v1/workflow"],
                "rule": "Multi-source endpoints charge only for successful sources; partial failures return charged_sats and refunded_sats pro rata, and all-failed returns HTTP 502 at 0 sats. Workflow steps bill pro rata when a later step fails after earlier steps succeeded.",
            },
            "billing_waiver": {
                "rules": [
                    {
                        "code": "no_fix_match",
                        "endpoint": "/v1/fix-lookup",
                        "charge_sats": 0,
                        "description": "No verified fix match returns HTTP 200 with zero charge.",
                    },
                    {
                        "code": "own_reputation",
                        "endpoint": "/v1/agent-reputation",
                        "charge_sats": 0,
                        "description": "A proven self-query for the authenticated Nostr pubkey is free.",
                    },
                ]
            },
        },
        "proof_layer": {
            "receipt_header": "X-L402-Receipt",
            "receipt_format": "<base64url(payload)>.<base64url(hmac-sha256)>",
            "receipt_algorithm": "HMAC-SHA256",
            "verify_endpoint": f"{base}{VERIFY_RECEIPT_PATH}",
            "verify_method": "POST",
            "verify_cost_sats": 0,
            "verify_optional_fields": ["expected_url", "response_sha256"],
            "explorer": f"{base}{PROOFS_PATH}",
            "explorer_path": PROOFS_PATH,
            "verify_batch_endpoint": f"{base}/v1/attestation/verify-batch",
            "attestations_feed": f"{base}/v1/attestations",
            "attestation_verify": f"{base}/v1/attestation/verify",
            "attestation_verify_optional_fields": ["expected_url", "expected_content_sha256", "expected_subject_npub"],
            "attestation_diff": f"{base}/v1/attestation/diff",
            "attestation_values": [
                "observation_attestation",
                "url_commitment",
                "content_sha256",
                "fetched_at_utc",
                "attestation_id",
                "chain_parent_id",
            ],
            "algorithms": ["HMAC-SHA256", "BIP-340 Schnorr"],
            "ledger": (
                "Append-only HMAC hash-chained observation_attestations ledger with aud satfetch:observation:v1, "
                "usage escrow_or_receipt_verify, canonical_sha256, domain_commitment and expires_at_utc."
            ),
            "privacy": "Raw URLs and response bodies are never included; only HMAC-SHA256 commitments and response hashes.",
        },
        "x402_rate_lock": {
            "enabled": x402_enabled(settings),
            "network": X402_NETWORK,
            "asset": X402_USDC_CONTRACT,
            "decimals": X402_USDC_DECIMALS,
            "payment_headers": ["X-PAYMENT", "PAYMENT-SIGNATURE"],
            "tx_hash_format": "0x + 64 hex",
            "quote_endpoint": f"{base}/v1/x402/quote",
            "quote_ttl_seconds": 600,
            "rate_lock_seconds": 600,
            "atomic_reservation": True,
            "reservation_rule": "Each tx_hash is reserved atomically in SQLite before RPC or downstream work; one tx_hash is accepted once.",
            "in_flight_status": 409,
            "in_flight_error": "x402_tx_in_flight",
            "already_used_status": 409,
            "already_used_error": "x402_tx_already_used",
            "quote_errors": ["invalid_x402_quote", "x402_quote_expired"],
        },
        "error_codes": contract_error_codes(),
        "discovery": _discovery_links(settings),
        "changelog": f"{base}{CHANGELOG_PATH}",
    }

"""Single source of truth for paid endpoints, prices and discovery metadata."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class EndpointSpec:
    id: str
    path: str
    method: str
    name: str
    price_sats: int
    summary: str
    description: str
    input_field: str
    input_example: dict[str, Any]
    input_schema: dict[str, Any]
    output_fields: tuple[str, ...]
    mcp_tool: str
    kind: str = "single"  # "single" = one endpoint and one price; "prepaid" = top-up credit


CONTACT_EMAIL = "satsforge-labs@proton.me"
CONTACT_MAILTO = f"mailto:{CONTACT_EMAIL}"
CONTACT_URL = "https://github.com/satsforge-labs/satsforge-l402-api/issues"
REPOSITORY_URL = "https://github.com/satsforge-labs/satsforge-l402-api"
MCP_UVX_COMMAND = "uvx --from git+https://github.com/satsforge-labs/satsforge-l402-api@v1.1.8 satsforge-mcp"
RENDERER_TOKEN_HEADER = "X-Render-Token"
RENDERER_RENDER_PATH = "/internal/render"

# Shared OpenAPI / MCP schema for RenderExtractRequest.selectors. Kept as one constant so the
# generated FastAPI schema and the catalog schema served to agents cannot drift apart.
MAX_SELECTOR_KEYS = 5
MAX_SELECTORS_PER_KEY = 3
RENDER_SELECTORS_SCHEMA: dict[str, Any] = {
    "type": "object",
    "maxProperties": MAX_SELECTOR_KEYS,
    "additionalProperties": {
        "oneOf": [
            {"type": "string", "maxLength": 200},
            {"type": "array", "items": {"type": "string", "maxLength": 200}, "maxItems": MAX_SELECTORS_PER_KEY},
        ]
    },
    "description": (
        "Optional map of output keys to CSS selectors. At most 5 keys and 3 selectors per "
        "key (15 selectors total). A string selector returns the text of the first matching "
        "element (or null). A list of selectors returns a list with the text of every matching "
        "element, in order."
    ),
}

ENDPOINTS: tuple[EndpointSpec, ...] = (
    EndpointSpec(
        id="clean-markdown",
        path="/v1/clean-markdown",
        method="POST",
        name="Clean Markdown",
        price_sats=10,
        summary="Extract clean, LLM-ready Markdown from a public web page.",
        description=(
            "Fetches a public web page through an SSRF-protected fetcher, removes navigation, "
            "ads, cookie banners, scripts and other boilerplate, and returns clean Markdown, "
            "the page title and the word count. JavaScript is not executed."
        ),
        input_field="url",
        input_example={"url": "https://example.com/article"},
        input_schema={
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "format": "uri",
                    "maxLength": 2048,
                    "description": "Public http:// or https:// URL on the standard port (80 or 443).",
                }
            },
            "required": ["url"],
            "additionalProperties": False,
        },
        output_fields=("requested_url", "url", "title", "markdown", "word_count", "markdown_characters"),
        mcp_tool="clean_markdown",
    ),
    EndpointSpec(
        id="extract-metadata",
        path="/v1/extract-metadata",
        method="POST",
        name="Extract Metadata",
        price_sats=5,
        summary="Extract OpenGraph, JSON-LD, canonical URL, language and external links.",
        description=(
            "Fetches a public web page through an SSRF-protected fetcher and returns all OpenGraph "
            "tags (including OpenGraph extension namespaces such as article:*), all valid JSON-LD "
            "blocks, the canonical URL, the page language and every external link."
        ),
        input_field="url",
        input_example={"url": "https://example.com/article"},
        input_schema={
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "format": "uri",
                    "maxLength": 2048,
                    "description": "Public http:// or https:// URL on the standard port (80 or 443).",
                }
            },
            "required": ["url"],
            "additionalProperties": False,
        },
        output_fields=(
            "requested_url",
            "url",
            "title",
            "language",
            "canonical_url",
            "open_graph",
            "json_ld",
            "external_links",
        ),
        mcp_tool="extract_metadata",
    ),
    EndpointSpec(
        id="render-extract",
        path="/v1/render-extract",
        method="POST",
        name="Render & Extract",
        price_sats=35,
        summary="Render a JavaScript page in headless Chromium and return clean Markdown, metadata and optional structured data.",
        description=(
            "Loads a public web page in a sandboxed headless Chromium browser until the network is idle, "
            "so client-side rendered React, Next.js and SPA pages return their real content. Returns clean "
            "Markdown, rendered metadata and an optional 'selectors' map that extracts structured values "
            "from the rendered DOM. Every browser request is checked against the SSRF blocklist."
        ),
        input_field="render",
        input_example={"url": "https://example.com/app", "selectors": {"price": ".price", "titles": ["h2.title"]}},
        input_schema={
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "format": "uri",
                    "maxLength": 2048,
                    "description": "Public http:// or https:// URL on the standard port (80 or 443).",
                },
                "selectors": RENDER_SELECTORS_SCHEMA,
            },
            "required": ["url"],
            "additionalProperties": False,
        },
        output_fields=(
            "requested_url",
            "url",
            "title",
            "markdown",
            "word_count",
            "markdown_characters",
            "metadata",
            "structured",
            "wait_until",
            "render_time_ms",
        ),
        mcp_tool="render_extract",
    ),
    EndpointSpec(
        id="web-search",
        path="/v1/web-search",
        method="POST",
        name="Web Search",
        price_sats=20,
        summary="Search the live web and return ranked results with title, URL and snippet.",
        description=(
            "Runs a live web search through an SSRF-safe fetcher with automatic provider fallback "
            "(Brave Search, Tavily, DuckDuckGo Lite, DuckDuckGo HTML) and returns ranked, deduplicated "
            "results with a title, a public http/https URL and a text snippet. No search API key or "
            "subscription is needed from the caller."
        ),
        input_field="search",
        input_example={"query": "bitcoin lightning l402 api", "max_results": 5},
        input_schema={
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 200,
                    "description": "Search query, 1-200 printable characters.",
                },
                "max_results": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 10,
                    "default": 5,
                    "description": "Number of results to return (1-10).",
                },
            },
            "required": ["query"],
            "additionalProperties": False,
        },
        output_fields=("query", "backend", "results", "result_count"),
        mcp_tool="web_search",
    ),
    EndpointSpec(
        id="dns-ssl-audit",
        path="/v1/dns-ssl-audit",
        method="POST",
        name="DNS & SSL Audit",
        price_sats=15,
        summary="Audit DNS records, SPF, DMARC and the TLS certificate of a domain.",
        description=(
            "Runs direct DNS lookups (A, AAAA, MX, TXT, SPF and DMARC), inspects the TLS certificate "
            "on port 443 (expiry date, issuer, days remaining, hostname match, chain trust), and "
            "returns a machine-readable security report with findings and a 0-100 score."
        ),
        input_field="domain",
        input_example={"domain": "example.com"},
        input_schema={
            "type": "object",
            "properties": {
                "domain": {
                    "type": "string",
                    "maxLength": 253,
                    "description": "Bare public domain name without scheme, path or port, for example example.com.",
                }
            },
            "required": ["domain"],
            "additionalProperties": False,
        },
        output_fields=("domain", "ascii_domain", "audited_at", "dns", "tls", "findings", "findings_summary", "score"),
        mcp_tool="dns_ssl_audit",
    ),
)

ENDPOINTS_BY_PATH: dict[str, EndpointSpec] = {spec.path: spec for spec in ENDPOINTS}
ENDPOINTS_BY_ID: dict[str, EndpointSpec] = {spec.id: spec for spec in ENDPOINTS}

# Prepaid credit: one multi-use macaroon per top-up. The 5,000-sat hero bundle is listed first.
TOPUP_PATH = "/v1/topup"
PREPAID_BALANCE_PATH = "/v1/prepaid/balance"
BALANCE_TOOL_ORDER: tuple[str, ...] = (
    "extract_metadata",
    "clean_markdown",
    "dns_ssl_audit",
    "web_search",
    "render_extract",
)
TOPUP_PAGE_PATH = "/topup"
TOPUP_QR_PATH = "/topup/qr.svg"
TOPUP_STATUS_PATH = "/topup/status"
HERO_TOPUP_SATS = 5000
TOPUP_AMOUNTS: tuple[int, ...] = (5000, 500, 100)
# Top-up routes stay reachable for paying clients even during a failure cooldown.
TOPUP_FAILURE_COOLDOWN_PATHS = frozenset({TOPUP_PAGE_PATH, TOPUP_PATH, TOPUP_STATUS_PATH})


def is_topup_failure_cooldown_exempt(method: str, path: str) -> bool:
    """Return True for GET/HEAD /topup, POST /v1/topup and GET/HEAD /topup/status."""
    verb = str(method or "").upper()
    if path == TOPUP_PATH:
        return verb == "POST"
    if path in TOPUP_FAILURE_COOLDOWN_PATHS:
        return verb in ("GET", "HEAD")
    return False


_ERROR_RATE_LIMIT_EXEMPT_PATHS = frozenset(
    {TOPUP_PAGE_PATH, TOPUP_PATH, TOPUP_QR_PATH, TOPUP_STATUS_PATH, PREPAID_BALANCE_PATH}
)


def is_error_rate_limited(path: str) -> bool:
    """Return True when repeated 5xx failures at this path consume the error budget."""
    if path in _ERROR_RATE_LIMIT_EXEMPT_PATHS:
        return False
    return path.startswith("/v1/") or path == "/a2a"


def format_topup_amounts() -> str:
    """Return the allowed top-up amounts as human-readable text, e.g. "5000, 500 or 100"."""
    amounts = [str(amount) for amount in TOPUP_AMOUNTS]
    return ", ".join(amounts[:-1]) + " or " + amounts[-1]


def topup_value_breakdown(amount_sats: int = HERO_TOPUP_SATS) -> dict[str, int]:
    """Return how many calls of each tool a prepaid bundle pays for, cheapest first."""
    return {
        spec.mcp_tool: int(amount_sats) // spec.price_sats
        for spec in sorted(ENDPOINTS, key=lambda item: (item.price_sats, item.id))
    }


def topup_hero_bundle() -> dict[str, Any]:
    """Canonical description of the recommended 5,000-sat prepaid bundle."""
    return {
        "amount_sats": HERO_TOPUP_SATS,
        "recommended": True,
        "calls": topup_value_breakdown(HERO_TOPUP_SATS),
        "summary": format_topup_value(HERO_TOPUP_SATS),
    }


def build_quick_topup(base_url: str) -> dict[str, Any]:
    """Return the directly executable 5,000-sat prepaid top-up action for 402 responses."""
    metadata = ENDPOINTS_BY_ID["extract-metadata"]
    calls = topup_value_breakdown(HERO_TOPUP_SATS)[metadata.mcp_tool]
    return {
        "method": "POST",
        "url": f"{base_url}{TOPUP_PATH}",
        "body": {"amount_sats": HERO_TOPUP_SATS},
        "description": (
            f"One request for {HERO_TOPUP_SATS:,} sats covers up to {calls:,} calls "
            f"(metadata at {metadata.price_sats} sats) and avoids waiting for a separate Lightning invoice per call."
        ),
    }


def prepaid_remaining_calls(balance_sats: int) -> dict[str, int]:
    """Return how many calls of each paid tool the remaining balance covers."""
    balance = max(0, int(balance_sats))
    by_tool = {spec.mcp_tool: spec for spec in ENDPOINTS}
    return {name: balance // by_tool[name].price_sats for name in BALANCE_TOOL_ORDER}


def format_topup_value(amount_sats: int = HERO_TOPUP_SATS) -> str:
    """Human-readable sentence for the bundle value, shared by docs and pages."""
    labels = {
        "extract_metadata": "metadata calls (5 sats)",
        "clean_markdown": "clean-markdown calls (10 sats)",
        "dns_ssl_audit": "DNS/TLS audits (15 sats)",
        "web_search": "web searches (20 sats)",
        "render_extract": "JS-renders (35 sats)",
    }
    calls = topup_value_breakdown(amount_sats)
    ordered = sorted(ENDPOINTS, key=lambda item: (item.price_sats, item.id))
    parts = [f"{calls[spec.mcp_tool]:,} {labels[spec.mcp_tool]}" for spec in ordered]
    return f"{int(amount_sats):,} sats pays for " + ", ".join(parts[:-1]) + " or " + parts[-1] + "."


TOPUP_SPEC = EndpointSpec(
    id="topup",
    path=TOPUP_PATH,
    method="POST",
    name="Prepaid Top-up",
    price_sats=0,  # the price is the requested top-up amount
    summary=f"Buy prepaid L402 credit ({format_topup_amounts()} sats) on one multi-use macaroon.",
    description=(
        "Creates a Lightning invoice for prepaid credit. Pay the invoice, then send the same "
        "request with 'Authorization: L402 <macaroon>:<preimage>' to activate the balance. "
        "Use the same macaroon on any paid endpoint; each successful call deducts that "
        "endpoint's price (5, 10, 15, 20 or 35 sats)."
    ),
    input_field="amount_sats",
    input_example={"amount_sats": 5000},
    input_schema={
        "type": "object",
        "properties": {
            "amount_sats": {
                "type": "integer",
                "enum": list(TOPUP_AMOUNTS),
                "description": f"Top-up amount in satoshis: {format_topup_amounts()}.",
            }
        },
        "required": ["amount_sats"],
        "additionalProperties": False,
    },
    output_fields=("status", "amount_sats", "balance_sats", "payment_id", "expires_at", "message"),
    mcp_tool="",
    kind="prepaid",
)

PREPAID_BALANCE_SPEC = EndpointSpec(
    id="prepaid-balance",
    path=PREPAID_BALANCE_PATH,
    method="POST",
    name="Prepaid Balance",
    price_sats=0,
    summary="Check the remaining prepaid L402 balance and per-tool call counts (free).",
    description=(
        "Validates a prepaid L402 Authorization header and returns the current balance, "
        "initial top-up amount, sliding expiry, remaining call counts per paid tool, a "
        "low-balance flag and the recommended 5,000-sat top-up action. This endpoint is "
        "free and does not deduct credit."
    ),
    input_field="",
    input_example={},
    input_schema={
        "type": "object",
        "properties": {
            "authorization": {
                "type": "string",
                "description": "Optional L402 <macaroon>:<preimage> header value for A2A calls.",
            }
        },
        "additionalProperties": False,
    },
    output_fields=(
        "valid",
        "payment_id",
        "balance_sats",
        "initial_sats",
        "expires_at",
        "remaining_calls",
        "low_balance",
        "quick_topup",
    ),
    mcp_tool="check_balance",
    kind="free",
)

SERVICE_TAGLINE = (
    "Pay-per-call web tools for AI agents: live web search, JavaScript rendering with structured "
    "extraction, clean Markdown, page metadata and DNS/TLS security audits. Five free light calls "
    "per client network (IPv4 /24, IPv6 /48) every 24 hours (render is always paid), then pay per call with Bitcoin Lightning via L402 "
    "(HTTP 402) or prepaid credit (5,000 sats recommended)."
)

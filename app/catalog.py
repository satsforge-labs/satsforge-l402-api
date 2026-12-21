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


# Shared OpenAPI / MCP schema for RenderExtractRequest.selectors. Kept as one constant so the
# generated FastAPI schema and the catalog schema served to agents cannot drift apart.
RENDER_SELECTORS_SCHEMA: dict[str, Any] = {
    "type": "object",
    "maxProperties": 20,
    "additionalProperties": {
        "oneOf": [
            {"type": "string", "maxLength": 200},
            {"type": "array", "items": {"type": "string", "maxLength": 200}, "maxItems": 20},
        ]
    },
    "description": (
        "Optional map of output keys to CSS selectors. A string selector returns the text of "
        "the first matching element (or null). A list of selectors returns a list with the "
        "text of every matching element, in order."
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

# Prepaid credit: one multi-use macaroon per top-up.
TOPUP_PATH = "/v1/topup"
TOPUP_AMOUNTS: tuple[int, ...] = (100, 500, 5000)


def format_topup_amounts() -> str:
    """Return the allowed top-up amounts as human-readable text, e.g. "100, 500 or 5000"."""
    amounts = [str(amount) for amount in TOPUP_AMOUNTS]
    return ", ".join(amounts[:-1]) + " or " + amounts[-1]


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
    input_example={"amount_sats": 100},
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

SERVICE_TAGLINE = (
    "Pay-per-call web tools for AI agents: live web search, JavaScript rendering with structured "
    "extraction, clean Markdown, page metadata and DNS/TLS security audits. Five free calls per IP "
    "every 24 hours, then pay per call with Bitcoin Lightning via L402 (HTTP 402) or prepaid credit."
)

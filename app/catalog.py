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

SERVICE_TAGLINE = (
    "Pay-per-call web data tools for AI agents: clean Markdown, structured page metadata, "
    "and DNS/TLS security audits. Paid with Bitcoin Lightning via L402 (HTTP 402)."
)

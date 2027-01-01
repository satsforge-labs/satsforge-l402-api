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
    paid_only: bool = False  # dynamic pricing can force an otherwise free-tier path to always be paid


BRAND_NAME = "SatFetch"
BRAND_TAGLINE = (
    "Dual-rail pay-per-call web tools & agent infrastructure: USDC on Base (x402) and Bitcoin Lightning (L402)."
)
PUBLIC_BETA_BADGE = (
    "Public Beta (v1.3.0) \u2014 Feedback, bug reports & security disclosures welcome via GitHub or "
    "satsforge-labs@proton.me"
)
CONTACT_EMAIL = "satsforge-labs@proton.me"
CONTACT_MAILTO = f"mailto:{CONTACT_EMAIL}"
CONTACT_URL = "https://github.com/satsforge-labs/satsforge-l402-api/issues"
REPOSITORY_URL = "https://github.com/satsforge-labs/satsforge-l402-api"
MCP_UVX_COMMAND = "uvx satsforge-mcp"
MCP_UVX_GIT_COMMAND = "uvx --from git+https://github.com/satsforge-labs/satsforge-l402-api@v1.3.0 satsforge-mcp"
RENDERER_TOKEN_HEADER = "X-Render-Token"
FIX_SOLUTION_MAX_CHARS = 12_000
FIX_VOUCHER_TIERS: dict[str, dict[str, Any]] = {
    "standard": {
        "estimated_tokens_max": 600,
        "opens": ["standard"],
        "how_to_earn": "Contribute an approved fix of at most 600 estimated tokens.",
        "allows": "Free fix-lookup for standard fixes when a voucher is supplied; no match is always free.",
    },
    "deep": {
        "estimated_tokens_min": 601,
        "opens": ["standard", "deep"],
        "how_to_earn": "Contribute an approved fix above 600 estimated tokens.",
        "allows": "Free fix-lookup for standard and deep fixes; paid L402 or x402 calls open all tiers.",
    },
}
FIX_VOUCHER_TIER_NOTE = (
    "Fix vouchers are one-time and tiered by estimated_tokens: standard <= 600 opens standard fixes; "
    "deep > 600 opens both. A standard voucher hitting a deep match returns HTTP 402 with error "
    "voucher_tier_insufficient, voucher_tier, required_tier and estimated_tokens without consuming the voucher. "
    "Paid L402 or x402 fix-lookup calls open every tier."
)
RENDERER_RENDER_PATH = "/internal/render"
RENDERER_SCREENSHOT_PATH = "/internal/screenshot"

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
        "element, in order. Selectors allow at most 4 combinator segments and 2 attribute "
        "brackets; :has(), :not(), :is(), :where() and *=, ~=, |= are rejected. Identical "
        "selectors are evaluated once per call, parsed DOM nodes are capped at 15,000 and "
        "cumulative selector evaluation at 250ms."
    ),
}

_COMPACTION_SCHEMA_PROPERTIES: dict[str, Any] = {
    "max_tokens": {
        "type": "integer",
        "minimum": 250,
        "maximum": 16000,
        "description": "Optional token budget for deterministic LLM-free Markdown compaction (250-16000).",
    },
    "focus_query": {
        "type": "string",
        "maxLength": 256,
        "description": "Optional BM25 relevance hint (max 256 printable characters); no control characters.",
    },
}
_STRUCTURED_SCHEMA_PROPERTY: dict[str, Any] = {
    "type": "object",
    "minProperties": 1,
    "maxProperties": 25,
    "additionalProperties": {"type": "string", "enum": ["string", "number", "boolean", "array", "url"]},
    "description": "Optional 1-25 field schema mapped to string, number, boolean, array or url; each field returns value + found.",
}
_STRUCTURED_SELECTORS_PROPERTY: dict[str, Any] = {
    "type": "object",
    "maxProperties": 25,
    "additionalProperties": {"type": "string", "maxLength": 256},
    "description": (
        "Optional safe CSS selector (max 256 chars, max 4 combinator segments and max 2 "
        "attribute brackets; :has(), :not(), :is(), :where() and *=, ~=, |= are rejected) "
        "per schema field name."
    ),
}
VERIFY_RECEIPT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "description": "Verify a paid L402 receipt and its signed Web Proof Oracle observation attestation for free.",
    "properties": {
        "receipt": {
            "type": "string",
            "minLength": 3,
            "maxLength": 4096,
            "description": "Receipt token from the X-L402-Receipt header of a paid 2xx response.",
        },
        "response_sha256": {
            "type": "string",
            "pattern": "^[0-9a-f]{64}$",
            "description": "Optional SHA-256 of the response body to compare with the receipt.",
        },
        "expected_url": {
            "type": "string",
            "minLength": 8,
            "maxLength": 2048,
            "description": "Optional URL to verify against the signed url_commitment without revealing the URL.",
        },
    },
    "required": ["receipt"],
    "additionalProperties": False,
}
_DIFF_FIELDS_PROPERTIES: dict[str, Any] = {
    "baseline_sha256": {
        "type": "string",
        "pattern": "^[0-9a-f]{64}$",
        "description": "Optional SHA-256 (64 lowercase hex) of the baseline clean markdown snapshot.",
    },
    "baseline_markdown": {
        "type": "string",
        "maxLength": 100000,
        "description": "Optional baseline clean markdown snapshot (maximum 100,000 characters).",
    },
    "ignore_noise": {
        "type": "boolean",
        "default": True,
        "description": "Deterministically filter ISO timestamps, relative times, UUIDs/hex nonces and footer/cookie noise before comparison.",
    },
    "render_js": {
        "type": "boolean",
        "default": False,
        "description": "Render in isolated Chromium first (45 sats instead of 20 sats).",
    },
}
_PRICE_WATCH_FIELDS_PROPERTIES: dict[str, Any] = {
    "baseline_sha256": {
        "type": "string",
        "pattern": "^[0-9a-f]{64}$",
        "description": "Optional SHA-256 (64 lowercase hex) of the baseline clean markdown or page snapshot.",
    },
    "baseline_attestation_id": {
        "type": "string",
        "pattern": "^[0-9a-f]{16}$",
        "description": "Optional ledger observation attestation id from an earlier price-watch or proof-layer call.",
    },
    "baseline_markdown": {
        "type": "string",
        "maxLength": 100000,
        "description": "Optional baseline clean markdown snapshot (maximum 100,000 characters).",
    },
    "render_js": {
        "type": "boolean",
        "default": False,
        "description": "Render in isolated Chromium first (55 sats instead of 30 sats).",
    },
}

_BASE_ENDPOINTS: tuple[EndpointSpec, ...] = (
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
            "the page title and the word count. JavaScript is not executed. Supports optional "
            "token-budgeted context compaction with max_tokens (250-16000) and focus_query "
            "(BM25 section selection; returns full_content_sha256, returned_tokens and truncated). "
            "Supports optional zero-hallucination schema extraction (1-25 typed fields) with "
            "selectors; when schema is supplied the price is 25 sats, always paid, and each field "
            "returns {'value': ..., 'found': true|false} without guessing."
        ),
        input_field="url",
        input_example={"url": "https://example.com/article", "max_tokens": 1000, "focus_query": "pricing API"},
        input_schema={
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "format": "uri",
                    "maxLength": 2048,
                    "description": "Public http:// or https:// URL on the standard port (80 or 443).",
                },
                "schema": _STRUCTURED_SCHEMA_PROPERTY,
                "selectors": _STRUCTURED_SELECTORS_PROPERTY,
                **_COMPACTION_SCHEMA_PROPERTIES,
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
            "full_content_sha256",
            "returned_tokens",
            "truncated",
            "fields",
            "missing_fields",
            "sources",
        ),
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
            "Markdown, rendered metadata and an optional legacy 'selectors' map that extracts structured "
            "values from the rendered DOM. Also supports zero-hallucination schema extraction (1-25 typed "
            "fields with safe selectors, returning {'value': ..., 'found': bool} per field; selectors "
            "cap at 4 combinator segments and 2 attribute brackets, reject :has(), :not(), :is(), "
            ":where() and *=, ~=, |=. Identical selectors are evaluated once per call and cumulative "
            "evaluation is capped at 250ms) and token-budgeted context compaction with max_tokens "
            "(250-16000) and focus_query. Every "
            "browser request is checked against the SSRF blocklist."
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
                "schema": _STRUCTURED_SCHEMA_PROPERTY,
                "selectors": RENDER_SELECTORS_SCHEMA,
                **_COMPACTION_SCHEMA_PROPERTIES,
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
            "full_content_sha256",
            "returned_tokens",
            "truncated",
            "fields",
            "missing_fields",
            "sources",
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

PIPELINE_PATH = "/v1/pipeline"
WATCH_PATH = "/v1/watch"
BATCH_MARKDOWN_PATH = "/v1/batch-markdown"
REPORT_SHARE_PATH = "/v1/report/share"
URL_SAFETY_PATH = "/v1/url-safety"
TRY_PREFIX = "/v1/try/"
BOUNTY_CLAIM_PATH = "/v1/bounty/claim"
PUBLIC_STATS_PATH = "/public-stats"
MCP_REMOTE_PATH = "/mcp"
PIPELINE_PRICES = {"domain_deep_dive": 75, "research_brief": 110}
WATCH_PRICES = {"7d": 50, "30d": 150}
WATCH_DURATIONS = {"7d": 7 * 86_400, "30d": 30 * 86_400}
BATCH_MARKDOWN_PRICE_SATS = 40
BATCH_MARKDOWN_MAX_URLS = 5
REPORT_SHARE_PRICE_SATS = 15
REPORT_MAX_STORED = 2000
REPORT_TTL_SECONDS = 7 * 86_400
WATCH_MAX_ACTIVE = 250
MAX_ACTIVE_WATCHES_PER_DOMAIN = 3
WATCH_MAX_CHECKS = {"7d": 28, "30d": 120}
WATCH_CHECK_INTERVAL_SECONDS = 6 * 3600
WATCH_TLS_EXPIRY_WARN_DAYS = 14
WATCH_WEBHOOK_COOLDOWN_SECONDS = 900
WATCH_WEBHOOK_MAX_DELIVERIES = {"7d": 15, "30d": 30}
WATCH_TOTAL_BYTES_BUDGETS = {"7d": 5_242_880, "30d": 20_971_520}
WATCH_CHECK_BYTES_CAP = 262_144
WATCH_CHURN_BACKOFF_AFTER = 3
WATCH_CHURN_BACKOFF_SECONDS = (6 * 3600, 12 * 3600, 24 * 3600, 48 * 3600)
WATCH_LOOP_DUE_LIMIT = 15
WATCH_CHECK_DEADLINE_SECONDS = 8.0
TRY_NEGATIVE_BACKOFF_SECONDS = (60.0, 120.0, 300.0)
PDF_TO_MARKDOWN_PATH = "/v1/pdf-to-markdown"
SITE_REPORT_PATH = "/v1/site-report"
SCREENSHOT_PDF_PATH = "/v1/screenshot-pdf"
WEBHOOK_BOX_PATH = "/v1/webhook-box"
FIX_LOOKUP_PATH = "/v1/fix-lookup"
FIX_CONTRIBUTE_PATH = "/v1/fix-contribute"
AGENT_REPUTATION_PATH = "/v1/agent-reputation"
ESCROW_CREATE_PATH = "/v1/escrow/create"
ESCROW_SUBMIT_PATH = "/v1/escrow/submit"
ESCROW_VERIFY_PATH = "/v1/escrow/verify"
VAULT_PUT_PATH = "/v1/vault/put"
VAULT_GET_PATH = "/v1/vault/get"
VAULT_DELETE_PATH = "/v1/vault/delete"
STRUCTURED_EXTRACT_PATH = "/v1/structured-extract"
DIFF_PATH = "/v1/diff"
DIFF_MONITOR_PATH = "/v1/diff-monitor"
LLMS_AUDIT_PATH = "/v1/llms-audit"
ATTESTATION_VERIFY_PATH = "/v1/attestation/verify"
ATTESTATION_VERIFY_BATCH_PATH = "/v1/attestation/verify-batch"
ATTESTATION_DIFF_PATH = "/v1/attestation/diff"
ATTESTATIONS_FEED_PATH = "/v1/attestations"
FACT_VERIFY_PATH = "/v1/fact-verify"
LLMS_GENERATE_PATH = "/v1/llms-generate"
SITE_MAP_EXTRACT_PATH = "/v1/site-map-extract"
PRICE_WATCH_PATH = "/v1/price-watch"
WORKFLOW_PATH = "/v1/workflow"
TABLE_EXTRACT_PATH = "/v1/table-extract"
SDK_PYTHON_PATH = "/sdk/satfetch.py"
SDK_TYPESCRIPT_PATH = "/sdk/satfetch.ts"
PREPAID_DELEGATE_PATH = "/v1/prepaid/delegate"
PREPAID_DELEGATE_REVOKE_PATH = "/v1/prepaid/delegate/revoke"
SEMANTIC_DIFF_PRICE_SATS = 20
SEMANTIC_DIFF_RENDER_JS_PRICE_SATS = 45
ATTESTATION_DIFF_PRICE_SATS = 20
ATTESTATION_DIFF_RENDER_JS_PRICE_SATS = 45
FACT_VERIFY_PRICE_SATS = 25
FACT_VERIFY_RENDER_JS_PRICE_SATS = 50
LLMS_GENERATE_PRICE_SATS = 40
SITE_MAP_EXTRACT_PRICE_SATS = 60
PRICE_WATCH_PRICE_SATS = 30
PRICE_WATCH_RENDER_JS_PRICE_SATS = 55
TABLE_EXTRACT_PRICE_SATS = 20
TABLE_EXTRACT_RENDER_JS_PRICE_SATS = 45
WORKFLOW_MIN_STEPS = 2
WORKFLOW_MAX_STEPS = 4
WORKFLOW_MIN_PRICE_SATS = 10  # two extract_metadata steps at 5 sats each
WORKFLOW_MAX_PRICE_SATS = 250
WORKFLOW_TOOL_ALLOWLIST: tuple[str, ...] = (
    "web_search",
    "clean_markdown",
    "extract_metadata",
    "structured_extract",
    "table_extract",
    "fact_verify",
)
PREPAID_DELEGATE_FEE_SATS = 5
PREPAID_DELEGATE_MIN_SATS = 10
PREPAID_DELEGATE_MAX_SATS = 5000
PREPAID_DELEGATE_MIN_TTL_SECONDS = 60
PREPAID_DELEGATE_MAX_TTL_SECONDS = 86400
PREPAID_DELEGATE_DEFAULT_TTL_SECONDS = 3600
CLEAN_MARKDOWN_SCHEMA_PRICE_SATS = 25
HOOK_PATH_PREFIX = "/hook/"


def _url_schema(description: str = "Public http:// or https:// URL on the standard port (80 or 443).") -> dict[str, Any]:
    return {
        "type": "object",
        "properties": {
            "url": {"type": "string", "format": "uri", "maxLength": 2048, "description": description}
        },
        "required": ["url"],
        "additionalProperties": False,
    }


_NEW_ENDPOINTS: tuple[EndpointSpec, ...] = (
    EndpointSpec(
        id="structured-extract",
        path=STRUCTURED_EXTRACT_PATH,
        method="POST",
        name="Structured Extract",
        price_sats=25,
        summary="Extract typed JSON fields from a public web page using a field schema and optional CSS selectors.",
        description=(
            "Fetches a public page through the SSRF-protected SafeFetcher (or the isolated l402-renderer "
            "when render_js is true), validates a strict 1-25 field schema (string, number, boolean, "
            "array, url), and deterministically extracts matching values from JSON-LD, OpenGraph/meta tags, "
            "optional CSS selectors (up to 256 chars, max 4 combinator segments, max 2 attribute "
            "brackets; :has(), :not(), :is(), :where() and *=, ~=, |= rejected), semantic tables/lists "
            "and clean text. Parsed DOM nodes are capped at 15,000 and cumulative selector evaluation "
            "at 250ms. Returns "
            "typed fields, missing_fields, sources, content_sha256 and fetched_at_utc with "
            "X-Content-Trust: untrusted. Always paid (25 sats)."
        ),
        input_field="structured_extract",
        input_example={
            "url": "https://example.com/product",
            "schema": {"title": "string", "price": "number"},
            "selectors": {"price": ".price"},
            "render_js": False,
        },
        input_schema={
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "format": "uri",
                    "maxLength": 2048,
                    "description": "Public http:// or https:// URL on the standard port (80 or 443).",
                },
                "schema": {
                    "type": "object",
                    "minProperties": 1,
                    "maxProperties": 25,
                    "additionalProperties": {"type": "string", "enum": ["string", "number", "boolean", "array", "url"]},
                    "description": "Field schema: 1-25 field names mapped to string, number, boolean, array or url.",
                },
                "selectors": {
                    "type": "object",
                    "maxProperties": 25,
                    "additionalProperties": {"type": "string", "maxLength": 256},
                    "description": "Optional CSS selector per schema field name; maximum 256 characters each, at most 4 combinator segments and 2 attribute brackets, without :has(), :not(), :is(), :where() or *=, ~=, |=.",
                },
                "render_js": {
                    "type": "boolean",
                    "default": False,
                    "description": "Render JavaScript in the isolated l402-renderer before extracting fields.",
                },
            },
            "required": ["url", "schema"],
            "additionalProperties": False,
        },
        output_fields=(
            "requested_url",
            "url",
            "title",
            "render_js",
            "fields",
            "missing_fields",
            "sources",
            "content_sha256",
            "fetched_at_utc",
            "word_count",
        ),
        mcp_tool="structured_extract",
    ),
    EndpointSpec(
        id="diff-monitor",
        path=DIFF_MONITOR_PATH,
        method="POST",
        name="Diff Monitor",
        price_sats=20,
        summary="Statelessly monitor a public page and diff its clean Markdown against your previous snapshot or hash.",
        description=(
            "Fetches the live page through the SSRF-protected SafeFetcher (or the isolated l402-renderer "
            "when render_js is true), converts it to clean Markdown and compares it with an optional "
            "baseline_markdown (or legacy previous_markdown, maximum 100,000 characters) and "
            "baseline_sha256/previous_sha256 using the shared stateless semantic diff engine. When "
            "ignore_noise is true it deterministically filters ISO timestamps, relative times, UUIDs, "
            "hex nonces and footer/cookie boilerplate before comparison. Returns changed, added_sections, "
            "removed_sections, numeric_changes, current_sha256, content_sha256 and bounded line diff "
            "(capped at 200 lines). Fully stateless. Always paid: 20 sats static, 45 sats render_js."
        ),
        input_field="diff_monitor",
        input_example={
            "url": "https://example.com/pricing",
            "baseline_sha256": "0" * 64,
            "ignore_noise": True,
        },
        input_schema={
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "format": "uri",
                    "maxLength": 2048,
                    "description": "Public http:// or https:// URL on the standard port (80 or 443).",
                },
                **_DIFF_FIELDS_PROPERTIES,
            },
            "required": ["url"],
            "additionalProperties": False,
        },
        output_fields=(
            "requested_url",
            "url",
            "title",
            "changed",
            "hash_matched",
            "previous_sha256",
            "baseline_sha256",
            "current_sha256",
            "content_sha256",
            "fetched_at_utc",
            "added_lines",
            "removed_lines",
            "added_count",
            "removed_count",
            "change_ratio",
            "diff_truncated",
            "word_count",
            "cache_hint",
            "added_sections",
            "removed_sections",
            "changed_sections",
            "numeric_changes",
            "ignore_noise",
            "render_js",
        ),
        mcp_tool="diff_monitor",
    ),
    EndpointSpec(
        id="diff",
        path=DIFF_PATH,
        method="POST",
        name="Semantic Diff",
        price_sats=SEMANTIC_DIFF_PRICE_SATS,
        summary="Deterministically diff a live page against a baseline and report changed sections and numeric/price changes.",
        description=(
            "Stateless noise-aware semantic diff for agents. Fetches a public page through the "
            "SSRF-protected SafeFetcher (20 sats) or the isolated l402-renderer when render_js is true "
            "(45 sats, always paid, no free tier). Accepts baseline_sha256 (64 lowercase hex), "
            "baseline_markdown (maximum 100,000 characters), ignore_noise (default true) and render_js. "
            "With ignore_noise=true, ISO timestamps, relative times like '2 hours ago', UUIDs, hex nonces "
            "and standard footer/cookie noise lines are filtered deterministically before comparison. "
            "Returns changed, added_sections, removed_sections, numeric_changes, current_sha256, bounded "
            "line diff and X-Content-Trust: untrusted. Uses the same stateless engine as /v1/diff-monitor."
        ),
        input_field="url",
        input_example={
            "url": "https://example.com/pricing",
            "baseline_markdown": "# Pricing\nStarter plan: $9/month",
            "ignore_noise": True,
            "render_js": False,
        },
        input_schema={
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "format": "uri",
                    "maxLength": 2048,
                    "description": "Public http:// or https:// URL on the standard port (80 or 443).",
                },
                **_DIFF_FIELDS_PROPERTIES,
            },
            "required": ["url"],
            "additionalProperties": False,
        },
        output_fields=(
            "requested_url",
            "url",
            "title",
            "changed",
            "hash_matched",
            "baseline_sha256",
            "current_sha256",
            "content_sha256",
            "fetched_at_utc",
            "added_sections",
            "removed_sections",
            "changed_sections",
            "numeric_changes",
            "added_lines",
            "removed_lines",
            "added_count",
            "removed_count",
            "change_ratio",
            "diff_truncated",
            "word_count",
            "ignore_noise",
            "render_js",
        ),
        mcp_tool="semantic_diff",
    ),
    EndpointSpec(
        id="llms-audit",
        path=LLMS_AUDIT_PATH,
        method="POST",
        name="AI-Readiness & GEO Audit",
        price_sats=30,
        summary="Audit how discoverable and usable a site is for AI agents and LLM search engines, with a 0-100 score.",
        description=(
            "Validates the target URL and uses only the SSRF-protected SafeFetcher (max 4 same-origin "
            "subrequests under asyncio.Semaphore(4), wrapped in one 4.0-second timeout with partial "
            "results) to inspect /, /llms.txt, /robots.txt, "
            "/.well-known/agent.json and /.well-known/mcp.json. Computes a deterministic 0-100 "
            "ai_readiness_score with weighted checks (llms_txt, robots_ai_crawlers, schema_json_ld, "
            "clean_markdown_extractable, agent_or_mcp_discovery, https_and_security_headers), concrete "
            "recommendations and content_sha256. Set share=true to create a public /report/{id} report. "
            "Always paid (30 sats)."
        ),
        input_field="llms_audit",
        input_example={"url": "https://example.com", "share": False},
        input_schema={
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "format": "uri",
                    "maxLength": 2048,
                    "description": "Public http:// or https:// URL on the standard port (80 or 443).",
                },
                "share": {
                    "type": "boolean",
                    "default": False,
                    "description": "Create a public read-only /report/{report_id} page for the audit.",
                },
            },
            "required": ["url"],
            "additionalProperties": False,
        },
        output_fields=(
            "requested_url",
            "url",
            "final_url",
            "title",
            "ai_readiness_score",
            "checks",
            "recommendations",
            "summary",
            "content_sha256",
            "fetched_at_utc",
            "report_id",
            "report_url",
            "expires_at",
            "share",
        ),
        mcp_tool="llms_audit",
    ),
    EndpointSpec(
        id="pdf-to-markdown",
        path=PDF_TO_MARKDOWN_PATH,
        method="POST",
        name="PDF to Markdown",
        price_sats=10,
        summary="Convert a public PDF (up to 5 MB and 30 pages) into clean Markdown with a SHA-256 proof.",
        description=(
            "Fetches a public PDF through the SSRF-protected fetcher, verifies the application/pdf "
            "content type and %PDF- signature, caps the download at 5 MB and 30 pages, and extracts "
            "structured Markdown with pure Python pypdf. Supports deterministic token-budgeted "
            "context compaction (max_tokens 250-16000, focus_query) returning full_content_sha256, "
            "returned_tokens and truncated. Returns source_url, final_url, fetched_at_utc "
            "and content_sha256. L402 Lightning micropayments or prepaid credit; also for autonomous agent tools."
        ),
        input_field="url",
        input_example={"url": "https://example.com/report.pdf", "max_tokens": 1200},
        input_schema={
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "format": "uri",
                    "maxLength": 2048,
                    "description": "Public URL of a PDF file on port 80 or 443.",
                },
                **_COMPACTION_SCHEMA_PROPERTIES,
            },
            "required": ["url"],
            "additionalProperties": False,
        },
        output_fields=(
            "source_url",
            "final_url",
            "fetched_at_utc",
            "content_sha256",
            "title",
            "page_count",
            "markdown",
            "word_count",
            "markdown_characters",
            "full_content_sha256",
            "returned_tokens",
            "truncated",
        ),
        mcp_tool="pdf_to_markdown",
    ),
    EndpointSpec(
        id="site-report",
        path=SITE_REPORT_PATH,
        method="POST",
        name="All-in-1 Site Report",
        price_sats=50,
        summary="Run DNS/TLS audit, metadata, clean Markdown, security headers and link overview in one call.",
        description=(
            "Bundles DNS/TLS audit, metadata extraction, clean Markdown, an HTTP security header audit "
            "(CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy) and an external and "
            "broken link overview for one public URL. Includes source_url, final_url, fetched_at_utc and "
            "content_sha256 proof. L402 Lightning micropayments or prepaid credit; also for autonomous agent tools."
        ),
        input_field="url",
        input_example={"url": "https://example.com"},
        input_schema=_url_schema(),
        output_fields=(
            "source_url",
            "final_url",
            "fetched_at_utc",
            "content_sha256",
            "dns_ssl",
            "metadata",
            "markdown",
            "security_headers",
            "links",
            "score",
            "summary",
        ),
        mcp_tool="site_report",
    ),
    EndpointSpec(
        id="screenshot-pdf",
        path=SCREENSHOT_PDF_PATH,
        method="POST",
        name="Screenshot or PDF",
        price_sats=50,
        summary="Render a public URL to a full-page PNG screenshot or PDF in the isolated Chromium sandbox.",
        description=(
            "Uses the isolated l402-renderer sandbox to capture a PNG screenshot or PDF of a public URL. "
            "Limits: 4 MB output, 8000 px maximum page height with full_page=true, 15 second render timeout. "
            "Returns a SHA-256 proof hash, UTC timestamp, source_url, final_url and base64 content. "
            "L402 Lightning micropayments or prepaid credit; also for autonomous agent tools."
        ),
        input_field="screenshot",
        input_example={"url": "https://example.com", "format": "png", "full_page": False},
        input_schema={
            "type": "object",
            "properties": {
                "url": {"type": "string", "format": "uri", "maxLength": 2048},
                "format": {"type": "string", "enum": ["png", "pdf"], "default": "png"},
                "full_page": {"type": "boolean", "default": False},
            },
            "required": ["url"],
            "additionalProperties": False,
        },
        output_fields=(
            "source_url",
            "final_url",
            "fetched_at_utc",
            "content_sha256",
            "sha256",
            "format",
            "size_bytes",
            "full_page",
            "height_px",
            "content_base64",
        ),
        mcp_tool="screenshot_pdf",
    ),
    EndpointSpec(
        id="webhook-box",
        path=WEBHOOK_BOX_PATH,
        method="POST",
        name="Disposable Webhook Box",
        price_sats=20,
        summary="Create a temporary webhook inbox for one hour that captures up to 25 requests.",
        description=(
            "Creates a disposable webhook inbox in SQLite (1 hour TTL, max 25 captured requests, max 64 KB "
            "body per request, max 500 active boxes). Accepts optional hmac_secret and hmac_header "
            "(default x-hub-signature-256); the secret is encrypted at rest for the 1-hour TTL and incoming "
            "POST /hook/{box_id} payloads are verified in constant time (sha256=<hex> or raw <hex>) with "
            "signature_verified recorded per captured request. GET /v1/webhook-box/{box_id} returns captured "
            "method, query, headers, body, sequence and signature_verified with the read_token; "
            "GET /v1/webhook-box/{box_id}/wait long-polls up to 15 seconds for new requests (20/min per network). "
            "L402 Lightning micropayments or prepaid credit; also for autonomous agent tools."
        ),
        input_field="webhook_box",
        input_example={"hmac_secret": "shared-secret", "hmac_header": "x-hub-signature-256"},
        input_schema={
            "type": "object",
            "properties": {
                "hmac_secret": {"type": "string", "minLength": 1, "maxLength": 256, "description": "Optional shared secret for inbound HMAC verification; stored encrypted at rest for the 1-hour box TTL."},
                "hmac_header": {"type": "string", "pattern": "^[A-Za-z0-9-]{1,64}$", "default": "x-hub-signature-256", "description": "Optional header carrying sha256=<hex> or raw <hex> when hmac_secret is set."},
            },
            "additionalProperties": False,
        },
        output_fields=(
            "box_id",
            "read_token",
            "hook_url",
            "inbox_url",
            "wait_url",
            "hmac_enabled",
            "hmac_header",
            "expires_at",
            "max_requests",
            "max_body_bytes",
        ),
        mcp_tool="webhook_box",
    ),
    EndpointSpec(
        id="fix-lookup",
        path=FIX_LOOKUP_PATH,
        method="POST",
        name="Agent Fix Lookup",
        price_sats=10,
        summary="Look up verified developer fixes for an error message; free when nothing matches.",
        description=(
            "Searches the SatFetch Agent Fix Registry for verified fixes matching error_text and optional "
            "ecosystem. Personal paths and IP addresses are stripped from the query before lookup. Fair billing: "
            "when nothing matches, prepaid credit is not deducted. Fixes are classified by estimated_tokens "
            "(cleaned error_pattern plus solution length / 4): standard <=600 tokens and deep >600 tokens. "
            "A valid fix_voucher opens a lookup without L402 payment: deep vouchers open standard and deep "
            "fixes, while standard vouchers open only standard fixes and return HTTP 402 "
            "voucher_tier_insufficient with L402/x402 payment details when the best match is deep, without "
            "consuming the voucher. Paid L402, x402 or prepaid calls always open every match. "
            "L402 Lightning micropayments or prepaid credit; also for autonomous agent tools."
        ),
        input_field="fix_lookup",
        input_example={"error_text": "SSLCertVerificationError: certificate verify failed", "ecosystem": "python"},
        input_schema={
            "type": "object",
            "properties": {
                "error_text": {"type": "string", "minLength": 3, "maxLength": 4000},
                "ecosystem": {"type": "string", "maxLength": 40},
                "voucher": {"type": "string", "maxLength": 128},
            },
            "required": ["error_text"],
            "additionalProperties": False,
        },
        output_fields=(
            "matched",
            "fixes",
            "query_sanitized",
            "voucher_applied",
            "voucher_error",
            "voucher_tier",
            "required_tier",
            "estimated_tokens",
            "billing_waived",
            "result_count",
        ),
        mcp_tool="fix_lookup",
    ),
    EndpointSpec(
        id="agent-reputation",
        path=AGENT_REPUTATION_PATH,
        method="POST",
        name="Agent Reputation Attestation",
        price_sats=10,
        summary="Verify Nostr Schnorr key ownership and issue a signed 0-100 trust score attestation.",
        description=(
            "Verifies a Nostr Schnorr signature (NIP-98 authorization event or challenge signature) or L402 "
            "payment history, computes a 0-100 trust score from paid calls and accepted fixes, grants higher "
            "rate limits to proven agents, and returns a SatFetch-signed JSON reputation attestation with an "
            "HMAC-SHA256 signature and ML-DSA-65 hybrid-ready structure. Free for proven self-queries. "
            "L402 Lightning micropayments or prepaid credit; also for autonomous agent tools."
        ),
        input_field="reputation",
        input_example={"pubkey": "0" * 64},
        input_schema={
            "type": "object",
            "properties": {
                "pubkey": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                "challenge": {"type": "string", "maxLength": 200},
                "signature": {"type": "string", "pattern": "^[0-9a-f]{128}$"},
                "event": {"type": "object"},
            },
            "required": ["pubkey"],
            "additionalProperties": False,
        },
        output_fields=(
            "pubkey",
            "proven",
            "trust_score",
            "tier",
            "paid_calls",
            "accepted_fixes",
            "self_query",
            "rate_limit",
            "attestation",
        ),
        mcp_tool="agent_reputation",
    ),
    EndpointSpec(
        id="pipeline",
        path=PIPELINE_PATH,
        method="POST",
        name="SatFetch 1-Call Pipeline",
        price_sats=75,
        summary="Run domain_deep_dive (75 sats) or research_brief (110 sats) as one paid call.",
        description=(
            "One paid call runs a full workflow. domain_deep_dive (75 sats) combines dns-ssl-audit, "
            "site-report and a full-page screenshot proof hash for one public domain. research_brief "
            "(110 sats) searches the top 3 results, extracts clean Markdown for every URL and returns "
            "a research dossier with a content_sha256 per source. Always paid from call #1; the "
            "charge settles only after the pipeline succeeds."
        ),
        input_field="pipeline",
        input_example={"mode": "domain_deep_dive", "domain": "example.com"},
        input_schema={
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["domain_deep_dive", "research_brief"]},
                "domain": {"type": "string", "maxLength": 253},
                "url": {"type": "string", "format": "uri", "maxLength": 2048},
                "query": {"type": "string", "minLength": 1, "maxLength": 200},
            },
            "required": ["mode"],
            "additionalProperties": False,
        },
        output_fields=("mode", "price_sats", "results"),
        mcp_tool="pipeline",
    ),
    EndpointSpec(
        id="watch",
        path=WATCH_PATH,
        method="POST",
        name="Site & SSL Watchdog",
        price_sats=50,
        summary="Watch a public https:// URL every 6 hours for HTTP, content or TLS certificate changes.",
        description=(
            "Registers a scheduled monitor for a public https:// URL (50 sats for 7 days or 150 sats "
            "for 30 days). Every 6 hours a background worker checks HTTP status, a SHA-256 content "
            "hash and TLS certificate expiry (< 14 days). Watches enforce a 5 MB (7d) or 20 MB (30d) "
            "cumulative byte budget with a 256 KB per-check cap (status budget_exhausted at the limit), "
            "and 3 or more consecutive content changes trigger 6h -> 12h -> 24h -> 48h churn backoff "
            "(churn_throttled). The worker handles at most 15 due watches per cycle with an 8.0-second "
            "per-check deadline. Optional webhook or Nostr DM notification is sent when something "
            "changes, at one delivery per 900 s and at most 15 (7d) or 30 (30d) deliveries per watch. "
            "Read status with GET /v1/watch/{watch_id} and read_token; it includes bytes_used, "
            "max_total_bytes and churn_throttled."
        ),
        input_field="watch",
        input_example={"url": "https://example.com", "duration": "7d", "notify": "none"},
        input_schema={
            "type": "object",
            "properties": {
                "url": {"type": "string", "format": "uri", "maxLength": 2048},
                "duration": {"type": "string", "enum": ["7d", "30d"]},
                "notify": {"type": "string", "enum": ["none", "webhook", "nostr_dm"]},
                "webhook_url": {"type": "string", "format": "uri", "maxLength": 2048},
                "nostr_npub": {"type": "string", "maxLength": 80},
            },
            "required": ["url"],
            "additionalProperties": False,
        },
        output_fields=("watch_id", "read_token", "duration", "price_sats", "next_check_at"),
        mcp_tool="watch",
    ),
    EndpointSpec(
        id="batch-markdown",
        path=BATCH_MARKDOWN_PATH,
        method="POST",
        name="Batch Markdown",
        price_sats=40,
        summary="Extract clean Markdown and content_sha256 for up to 5 public URLs in parallel with optional token-budget compaction.",
        description=(
            "Fetches up to 5 public URLs concurrently (bounded by FETCH_MAX_CONCURRENCY), extracts "
            "clean Markdown for each and returns content_sha256 per URL. Supports deterministic "
            "LLM-free token-budget compaction with max_tokens (250-16000) and focus_query per URL "
            "(adds full_content_sha256, returned_tokens and truncated per result). Results are "
            "untrusted source content. Charges 0 sats when every URL fails."
        ),
        input_field="batch",
        input_example={"urls": ["https://example.com", "https://example.org"], "max_tokens": 1000},
        input_schema={
            "type": "object",
            "properties": {
                "urls": {
                    "type": "array",
                    "items": {"type": "string", "format": "uri", "maxLength": 2048},
                    "minItems": 1,
                    "maxItems": 5,
                },
                **_COMPACTION_SCHEMA_PROPERTIES,
            },
            "required": ["urls"],
            "additionalProperties": False,
        },
        output_fields=(
            "results",
            "succeeded",
            "failed",
            "charged_sats",
            "full_content_sha256",
            "returned_tokens",
            "truncated",
        ),
        mcp_tool="batch_markdown",
    ),
    EndpointSpec(
        id="report-share",
        path=REPORT_SHARE_PATH,
        method="POST",
        name="Shareable Proof Report",
        price_sats=REPORT_SHARE_PRICE_SATS,
        summary="Create a public read-only proof report for a URL with a verified SatFetch badge.",
        description=(
            "Runs a full site report for a public URL and stores a read-only, shareable proof report "
            "at GET /report/{report_id}. Reports stay valid for 7 days and are capped at 2,000 "
            "stored reports. The page shows the verified SatFetch L402 score, content_sha256 and "
            "fetched_at_utc."
        ),
        input_field="report_share",
        input_example={"url": "https://example.com"},
        input_schema=_url_schema(),
        output_fields=("report_id", "report_url", "score", "content_sha256", "fetched_at_utc", "expires_at"),
        mcp_tool="report_share",
    ),
    EndpointSpec(
        id="vault-put",
        path=VAULT_PUT_PATH,
        method="POST",
        name="Zero-Knowledge Vault Put",
        price_sats=5,
        summary="Store a client-side encrypted blob (max 64 KB) under a signed Nostr pubkey for 30 days.",
        description=(
            "Stores client-side encrypted ciphertext (AES-256-GCM or ChaCha20-Poly1305) under the agent's "
            "cryptographically signed pubkey. The server never sees plaintext or keys. Limits: 64 KB per note, "
            "50 notes per key, 30 day TTL. Retrieve and delete for free with POST /v1/vault/get and "
            "POST /v1/vault/delete. L402 Lightning micropayments or prepaid credit; also for autonomous agent tools."
        ),
        input_field="vault_put",
        input_example={
            "pubkey": "0" * 64,
            "signature": "0" * 128,
            "ciphertext": "AA==",
            "alg": "AES-256-GCM",
        },
        input_schema={
            "type": "object",
            "properties": {
                "pubkey": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                "signature": {"type": "string", "pattern": "^[0-9a-f]{128}$"},
                "note_id": {"type": "string", "maxLength": 64},
                "ciphertext": {"type": "string", "maxLength": 90000},
                "alg": {"type": "string", "enum": ["AES-256-GCM", "ChaCha20-Poly1305"]},
                "ttl_seconds": {"type": "integer", "minimum": 60, "maximum": 2592000},
            },
            "required": ["pubkey", "signature", "ciphertext"],
            "additionalProperties": False,
        },
        output_fields=("note_id", "pubkey", "size_bytes", "alg", "expires_at", "content_sha256"),
        mcp_tool="vault_put",
    ),
    EndpointSpec(
        id="attestation-diff",
        path=ATTESTATION_DIFF_PATH,
        method="POST",
        name="Attestation Diff",
        price_sats=ATTESTATION_DIFF_PRICE_SATS,
        summary=(
            "Diff a live page against a ledger-verified baseline observation attestation "
            "and return a chained observation attestation."
        ),
        description=(
            "Always paid proof-layer diff: verifies the baseline observation attestation against "
            "the append-only ledger, checks the requested URL against its url_commitment and an "
            "optional baseline_markdown against its content_sha256, computes the deterministic "
            "noise-aware semantic diff, and returns a new signed observation_attestation chained "
            "through chain_parent_id. 20 sats static, 45 sats render_js."
        ),
        input_field="attestation_diff",
        input_example={
            "url": "https://example.com/pricing",
            "baseline_attestation_id": "0" * 16,
            "ignore_noise": True,
            "render_js": False,
        },
        input_schema={
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "format": "uri",
                    "maxLength": 2048,
                    "description": "Public http:// or https:// URL on the standard port (80 or 443).",
                },
                "baseline_attestation_id": {
                    "type": "string",
                    "pattern": "^[0-9a-f]{16}$",
                    "description": "16-character lowercase hex observation attestation id from the ledger.",
                },
                "baseline_markdown": {
                    "type": "string",
                    "maxLength": 100000,
                    "description": "Optional baseline clean markdown to authenticate against the baseline attestation content_sha256.",
                },
                "ignore_noise": {
                    "type": "boolean",
                    "default": True,
                    "description": "Deterministically filter dynamic noise before canonicalization and diffing.",
                },
                "render_js": {
                    "type": "boolean",
                    "default": False,
                    "description": "Render in isolated Chromium first (45 sats instead of 20 sats).",
                },
            },
            "required": ["url", "baseline_attestation_id"],
            "additionalProperties": False,
        },
        output_fields=(
            "requested_url",
            "url",
            "changed",
            "baseline_attestation_id",
            "chain_parent_id",
            "current_sha256",
            "canonical_sha256",
            "baseline_sha256",
            "content_sha256",
            "fetched_at_utc",
            "observation_attestation",
            "added_sections",
            "removed_sections",
            "changed_sections",
            "numeric_changes",
        ),
        mcp_tool="attestation_diff",
    ),
    EndpointSpec(
        id="fact-verify",
        path=FACT_VERIFY_PATH,
        method="POST",
        name="Fact Verify",
        price_sats=FACT_VERIFY_PRICE_SATS,
        summary=(
            "Deterministically verify 1-10 factual claims against a public page with verbatim quotes "
            "and zero LLM calls."
        ),
        description=(
            "Always paid citation oracle: extracts clean Markdown and structured sections from a "
            "public URL and verifies each claim with exact numeric, currency and date token matching, "
            "normalized substring matching and BM25 passage scoring inside a strict 250ms worker "
            "budget. Returns supported, contradicted or not_found with confidence, verbatim quote "
            "(at most 300 characters), section_heading, content_sha256 and fetched_at_utc. "
            "25 sats static, 50 sats render_js."
        ),
        input_field="fact_verify",
        input_example={
            "url": "https://example.com/pricing",
            "claims": ["The Pro plan costs $19 per month."],
            "render_js": False,
        },
        input_schema={
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "format": "uri",
                    "maxLength": 2048,
                    "description": "Public http:// or https:// URL on the standard port (80 or 443).",
                },
                "claims": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 10,
                    "items": {"type": "string", "minLength": 1, "maxLength": 300},
                    "description": "1-10 factual claims to verify against the page, each at most 300 characters.",
                },
                "render_js": {
                    "type": "boolean",
                    "default": False,
                    "description": "Render in isolated Chromium first (50 sats instead of 25 sats).",
                },
            },
            "required": ["url", "claims"],
            "additionalProperties": False,
        },
        output_fields=(
            "requested_url",
            "url",
            "title",
            "render_js",
            "claims",
            "content_sha256",
            "canonical_sha256",
            "fetched_at_utc",
            "word_count",
        ),
        mcp_tool="fact_verify",
    ),
    EndpointSpec(
        id="llms-generate",
        path=LLMS_GENERATE_PATH,
        method="POST",
        name="llms.txt & Agent Card Generator",
        price_sats=LLMS_GENERATE_PRICE_SATS,
        summary="Generate a deterministic llms.txt index and A2A agent.json skeleton from a public site.",
        description=(
            "Validates the target URL, fetches the root page and up to five deduplicated same-origin "
            "key pages discovered from navigation links via SafeFetcher.fetch_same_origin under "
            "asyncio.Semaphore(3) with a hard 10.0-second total fetch budget (max 6 pages). Returns "
            "a deterministic spec-compliant Markdown llms_txt, a valid A2A agent_card (agent.json) "
            "skeleton, discovered_pages, ai_readiness_score from the llms-audit scorer, content_sha256 "
            "and fetched_at_utc with X-Content-Trust: untrusted. Always paid (40 sats)."
        ),
        input_field="llms_generate",
        input_example={"url": "https://example.com"},
        input_schema=_url_schema(),
        output_fields=(
            "requested_url",
            "url",
            "title",
            "llms_txt",
            "agent_card",
            "discovered_pages",
            "discovered_urls",
            "page_count",
            "ai_readiness_score",
            "content_sha256",
            "llms_txt_sha256",
            "agent_card_sha256",
            "fetched_at_utc",
        ),
        mcp_tool="llms_generate",
    ),
    EndpointSpec(
        id="site-map-extract",
        path=SITE_MAP_EXTRACT_PATH,
        method="POST",
        name="Site-Map Docs Extractor",
        price_sats=SITE_MAP_EXTRACT_PRICE_SATS,
        summary="Crawl same-origin documentation pages into clean Markdown with deterministic fair billing.",
        description=(
            "Zero-config documentation mapper. Discovers same-origin pages from /sitemap.xml with "
            "bounded XXE-safe XML parsing (max 256 KB, no DTDs or external entities) or internal "
            "anchors on the root page, then fetches up to max_pages (1-10, default 6) pages via "
            "SafeFetcher.fetch_same_origin under asyncio.Semaphore(3) with a 12.0-second total deadline. "
            "Extracts clean Markdown per page with content_sha256, word_count, returned_tokens and "
            "truncated, applies deterministic compact_markdown when max_tokens_per_page or focus_query "
            "is provided, and returns pages, succeeded, failed, bundle_sha256 and pro-rata fair-billing "
            "metadata (partial, charged_sats, refunded_sats). All pages failing returns HTTP 502 at "
            "0 sats. Always paid (60 sats)."
        ),
        input_field="site_map_extract",
        input_example={
            "url": "https://example.com/docs",
            "max_pages": 8,
            "max_tokens_per_page": 1500,
            "focus_query": "pricing api",
        },
        input_schema={
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "format": "uri",
                    "maxLength": 2048,
                    "description": "Public http:// or https:// documentation root URL on the standard port (80 or 443).",
                },
                "max_pages": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 10,
                    "default": 6,
                    "description": "Maximum number of same-origin pages to fetch (1-10, default 6).",
                },
                "max_tokens_per_page": {
                    "type": "integer",
                    "minimum": 250,
                    "maximum": 16000,
                    "description": "Optional per-page compact_markdown token budget (250-16000).",
                },
                "focus_query": {
                    "type": "string",
                    "maxLength": 256,
                    "description": "Optional BM25 focus query for deterministic per-page compaction (max 256 printable characters).",
                },
            },
            "required": ["url"],
            "additionalProperties": False,
        },
        output_fields=(
            "requested_url",
            "url",
            "discovery_method",
            "sitemap_url",
            "pages",
            "total",
            "succeeded",
            "failed",
            "failures",
            "bundle_sha256",
            "max_pages",
            "max_tokens_per_page",
            "focus_query",
            "fetched_at_utc",
            "partial",
            "charged_sats",
            "refunded_sats",
            "fair_billing_reason",
        ),
        mcp_tool="site_map_extract",
    ),
    EndpointSpec(
        id="price-watch",
        path=PRICE_WATCH_PATH,
        method="POST",
        name="Price & Stock Radar",
        price_sats=PRICE_WATCH_PRICE_SATS,
        summary="Extract structured offers, prices and stock, then semantically diff price changes with attestation chaining.",
        description=(
            "Combines deterministic structured extraction (price, currency, plan, title, in_stock, sku "
            "and offers) with the canonicalized noise-aware semantic diff engine. Accepts optional "
            "baseline_sha256, baseline_markdown or a ledger baseline_attestation_id, verifies and "
            "chains baseline attestations, and returns offers, prices, availability, numeric_changes, "
            "price_changes, changed, current_sha256, canonical_sha256, content_sha256 and a signed "
            "observation attestation in X-L402-Receipt. Always paid: 30 sats static, 55 sats render_js."
        ),
        input_field="price_watch",
        input_example={
            "url": "https://example.com/pricing",
            "baseline_markdown": "# Pricing\nPro plan costs $19 per month.",
            "render_js": False,
        },
        input_schema={
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "format": "uri",
                    "maxLength": 2048,
                    "description": "Public http:// or https:// product or pricing URL on the standard port (80 or 443).",
                },
                **_PRICE_WATCH_FIELDS_PROPERTIES,
            },
            "required": ["url"],
            "additionalProperties": False,
        },
        output_fields=(
            "requested_url",
            "url",
            "title",
            "render_js",
            "price",
            "currency",
            "plan",
            "in_stock",
            "sku",
            "availability",
            "offers",
            "prices",
            "structured",
            "numeric_changes",
            "price_changes",
            "changed",
            "baseline_state",
            "hash_matched",
            "baseline_sha256",
            "baseline_attestation_id",
            "chain_parent_id",
            "current_sha256",
            "canonical_sha256",
            "content_sha256",
            "fetched_at_utc",
            "word_count",
            "observation_attestation",
            "ledger_row_hash",
        ),
        mcp_tool="price_watch",
    ),
    EndpointSpec(
        id="workflow",
        path=WORKFLOW_PATH,
        method="POST",
        name="Multi-Step Workflow Composer",
        price_sats=20,
        summary="Run 2-4 allowlisted deterministic read, extract and verify tools sequentially with safe $step_id.path variable chaining.",
        description=(
            "Composes 2 to 4 allowlisted deterministic read, extract and verify tools into one paid call "
            "(web_search, clean_markdown, extract_metadata, structured_extract, table_extract, fact_verify). "
            "The exact dynamic price is the sum of the selected step prices capped at 250 sats; nested "
            "workflow and marketplace calls are rejected. Steps run sequentially with bounded safe "
            "$step_id.path template substitution; unresolved references return HTTP 422 and substituted "
            "URLs pass the same SSRF validation as direct calls. If an earlier step succeeds and a later "
            "step fails upstream, pro-rata fair billing returns HTTP 200 with partial, charged_sats and "
            "refunded_sats plus a single-use X-L402-Prepaid-Token refund; step 1 failing upstream returns "
            "HTTP 502 at 0 sats. Always paid. L402 Lightning micropayments or prepaid credit; also for autonomous agent tools and autonomous agents."
        ),
        input_field="workflow",
        input_example={
            "steps": [
                {"id": "s1", "tool": "extract_metadata", "input": {"url": "https://example.com"}},
                {"id": "s2", "tool": "clean_markdown", "input": {"url": "$s1.url", "max_tokens": 500}},
            ]
        },
        input_schema={
            "type": "object",
            "properties": {
                "steps": {
                    "type": "array",
                    "minItems": WORKFLOW_MIN_STEPS,
                    "maxItems": WORKFLOW_MAX_STEPS,
                    "description": "2 to 4 sequential steps with unique ids and allowlisted tools.",
                    "items": {
                        "type": "object",
                        "properties": {
                            "id": {"type": "string", "pattern": "^[A-Za-z][A-Za-z0-9_-]{0,31}$"},
                            "tool": {"type": "string", "enum": list(WORKFLOW_TOOL_ALLOWLIST)},
                            "input": {"type": "object"},
                        },
                        "required": ["id", "tool", "input"],
                        "additionalProperties": False,
                    },
                }
            },
            "required": ["steps"],
            "additionalProperties": False,
        },
        output_fields=(
            "partial",
            "succeeded",
            "total",
            "total_price_sats",
            "steps",
            "results",
            "failed_step",
            "charged_sats",
            "refunded_sats",
            "fair_billing_reason",
        ),
        mcp_tool="workflow",
        paid_only=True,
    ),
    EndpointSpec(
        id="table-extract",
        path=TABLE_EXTRACT_PATH,
        method="POST",
        name="Deterministic Table Extractor",
        price_sats=TABLE_EXTRACT_PRICE_SATS,
        summary="Extract all HTML tables into typed JSON headers, rows, row_count and caption with safe bounded colspan/rowspan handling.",
        description=(
            "Fetches a public page through the SSRF-protected SafeFetcher (or the isolated l402-renderer "
            "when render_js is true) and deterministically extracts HTML table structures into typed "
            "JSON: normalized thead/tbody headers, rows with inferred numbers and booleans, row_count, "
            "caption, table_count, content_sha256 and fetched_at_utc. Colspan and rowspan are expanded "
            "safely within bounded limits (max 10 columns span, 20 row span, 200 rows, 50 columns and "
            "5,000 cells per table). Every paid receipt carries a signed observation_attestation in "
            "X-L402-Receipt. Always paid: 20 sats static, 45 sats render_js. L402 Lightning micropayments or prepaid credit; also for autonomous agent tools and autonomous agents."
        ),
        input_field="table_extract",
        input_example={"url": "https://example.com/pricing", "render_js": False, "max_tables": 10},
        input_schema={
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "format": "uri",
                    "maxLength": 2048,
                    "description": "Public http:// or https:// URL on the standard port (80 or 443).",
                },
                "render_js": {"type": "boolean", "default": False, "description": "Render JavaScript in the isolated l402-renderer before extraction (45 sats)."},
                "max_tables": {"type": "integer", "minimum": 1, "maximum": 20, "default": 10, "description": "Maximum tables to return (1-20, default 10)."},
            },
            "required": ["url"],
            "additionalProperties": False,
        },
        output_fields=(
            "requested_url",
            "url",
            "render_js",
            "tables",
            "table_count",
            "tables_truncated",
            "content_sha256",
            "fetched_at_utc",
        ),
        mcp_tool="table_extract",
        paid_only=True,
    ),
)

# Unique weapons and new agent tools first, then the original five endpoints.
_WEAPON_ORDER = (
    "/v1/render-extract",
    "/v1/dns-ssl-audit",
    PIPELINE_PATH,
    WATCH_PATH,
    BATCH_MARKDOWN_PATH,
    REPORT_SHARE_PATH,
    PDF_TO_MARKDOWN_PATH,
    SITE_REPORT_PATH,
    SCREENSHOT_PDF_PATH,
    WEBHOOK_BOX_PATH,
    "/v1/clean-markdown",
    "/v1/extract-metadata",
    "/v1/web-search",
    FIX_LOOKUP_PATH,
    AGENT_REPUTATION_PATH,
    VAULT_PUT_PATH,
    STRUCTURED_EXTRACT_PATH,
    DIFF_PATH,
    DIFF_MONITOR_PATH,
    LLMS_AUDIT_PATH,
    ATTESTATION_DIFF_PATH,
    FACT_VERIFY_PATH,
    LLMS_GENERATE_PATH,
    SITE_MAP_EXTRACT_PATH,
    PRICE_WATCH_PATH,
    WORKFLOW_PATH,
    TABLE_EXTRACT_PATH,
)
_ALL_ENDPOINTS: tuple[EndpointSpec, ...] = (*_BASE_ENDPOINTS, *_NEW_ENDPOINTS)
_BY_PATH_FOR_ORDER = {spec.path: spec for spec in _ALL_ENDPOINTS}
ENDPOINTS: tuple[EndpointSpec, ...] = tuple(_BY_PATH_FOR_ORDER[path] for path in _WEAPON_ORDER)
ENDPOINTS_BY_PATH: dict[str, EndpointSpec] = {spec.path: spec for spec in ENDPOINTS}
ENDPOINTS_BY_ID: dict[str, EndpointSpec] = {spec.id: spec for spec in ENDPOINTS}


def _free_route_spec(
    id: str,
    path: str,
    name: str,
    summary: str,
    tool: str,
    input_example: dict[str, Any],
    input_field: str = "",
    input_schema: dict[str, Any] | None = None,
) -> EndpointSpec:
    return EndpointSpec(
        id=id,
        path=path,
        method="POST",
        name=name,
        price_sats=0,
        summary=summary,
        description=summary,
        input_field=input_field,
        input_example=input_example,
        input_schema=input_schema if input_schema is not None else {"type": "object", "properties": {}, "additionalProperties": True},
        output_fields=(),
        mcp_tool=tool,
        kind="free",
    )


_FIX_CONTRIBUTE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "error_pattern": {"type": "string", "minLength": 3, "maxLength": 500, "description": "The error message or short error pattern this fix resolves, for example 'SSL: CERTIFICATE_VERIFY_FAILED'."},
        "ecosystem": {"type": "string", "minLength": 2, "maxLength": 40, "description": "Runtime or package ecosystem, for example 'python', 'node' or 'docker'."},
        "title": {"type": "string", "minLength": 3, "maxLength": 160, "description": "Short human-readable title that summarizes the fix."},
        "solution": {"type": "string", "minLength": 10, "maxLength": FIX_SOLUTION_MAX_CHARS, "description": "Verified step-by-step resolution text. Fixes of at most 600 estimated tokens earn a standard voucher; larger fixes earn a deep voucher."},
        "tags": {"type": "array", "items": {"type": "string", "maxLength": 40}, "maxItems": 6, "description": "Optional list of up to 6 lowercase tags that help agents find the fix."},
    },
    "required": ["error_pattern", "ecosystem", "title", "solution"],
    "additionalProperties": False,
}
_VAULT_ACCESS_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "pubkey": {"type": "string", "pattern": "^[0-9a-f]{64}$", "description": "Owner Nostr x-only public key as 64 lowercase hex characters."},
        "note_id": {"type": "string", "pattern": "^[A-Za-z0-9_.-]{1,64}$", "description": "Identifier of the encrypted vault note to access, 1 to 64 safe characters."},
        "signature": {"type": "string", "pattern": "^[0-9a-f]{128}$", "description": "BIP-340 Schnorr signature over the canonical vault action message, as 128 lowercase hex characters."},
    },
    "required": ["pubkey", "note_id", "signature"],
    "additionalProperties": False,
}
_ESCROW_CREATE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "amount_sats": {"type": "integer", "minimum": 5, "maximum": 5000, "description": "Amount to lock in sats, from 5 to 5000; the platform fee is charged on top."},
        "description": {"type": "string", "minLength": 1, "maxLength": 500, "description": "Human-readable task description shown to the executor and verifier."},
        "expected_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$", "description": "Optional expected SHA-256 of the submitted result for automatic hash verification."},
        "verifier_pubkey": {"type": "string", "pattern": "^[0-9a-f]{64}$", "description": "Optional Nostr public key of the verifier allowed to approve or reject the work."},
        "verifier_token": {"type": "string", "minLength": 8, "maxLength": 200, "description": "Optional shared secret verifier token used on submit and verify calls."},
        "ttl_seconds": {"type": "integer", "minimum": 60, "maximum": 86400, "default": 3600, "description": "Escrow lifetime in seconds, from 60 to 86400; default 3600."},
    },
    "required": ["amount_sats", "description"],
    "additionalProperties": False,
}
_ESCROW_SUBMIT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "escrow_id": {"type": "string", "pattern": "^[0-9a-f]{16}$", "description": "16-character lowercase hex escrow identifier returned by escrow_create."},
        "result": {"description": "Untrusted task result data, such as a string or JSON object up to 64 KB, stored for verification."},
        "result_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$", "description": "Optional lowercase hex SHA-256 of the result for hash-verified escrows."},
    },
    "required": ["escrow_id", "result"],
    "additionalProperties": False,
}
_ESCROW_VERIFY_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "escrow_id": {"type": "string", "pattern": "^[0-9a-f]{16}$", "description": "16-character lowercase hex escrow identifier to approve or reject."},
        "approve": {"type": "boolean", "description": "True releases the escrowed sats to the executor; false refunds the remaining escrow."},
        "verifier_token": {"type": "string", "maxLength": 200, "description": "Shared verifier token supplied at escrow creation; required unless a signed verifier request is used."},
        "signature": {"type": "string", "pattern": "^[0-9a-f]{128}$", "description": "Optional BIP-340 Schnorr signature from the verifier_pubkey over the canonical escrow verify action."},
    },
    "required": ["escrow_id", "approve"],
    "additionalProperties": False,
}


FREE_ROUTE_SPECS: tuple[EndpointSpec, ...] = (
    _free_route_spec(
        "fix-contribute",
        FIX_CONTRIBUTE_PATH,
        "Contribute a Fix",
        "Submit a new fix for review (free) and receive a one-time fix_voucher tiered standard (<=600 estimated tokens) or deep (>600).",
        "fix_contribute",
        {"error_pattern": "SSL: CERTIFICATE_VERIFY_FAILED", "ecosystem": "python", "title": "Trust the CA bundle", "solution": "Set SSL_CERT_FILE to certifi.where()."},
        "fix_contribute",
        _FIX_CONTRIBUTE_SCHEMA,
    ),
    _free_route_spec(
        "vault-get", VAULT_GET_PATH, "Vault Get", "Read an encrypted vault note with a signed request (free).", "vault_get", {"pubkey": "0" * 64, "note_id": "note-1", "signature": "0" * 128}, "vault_access", _VAULT_ACCESS_SCHEMA
    ),
    _free_route_spec(
        "vault-delete", VAULT_DELETE_PATH, "Vault Delete", "Delete an encrypted vault note with a signed request (free).", "vault_delete", {"pubkey": "0" * 64, "note_id": "note-1", "signature": "0" * 128}, "vault_access", _VAULT_ACCESS_SCHEMA
    ),
    _free_route_spec(
        "escrow-create", ESCROW_CREATE_PATH, "Escrow Create", "Lock prepaid sats for an agent task with a verifier rule.", "escrow_create", {"amount_sats": 100, "description": "Extract pricing table", "expected_sha256": "0" * 64}, "", _ESCROW_CREATE_SCHEMA
    ),
    _free_route_spec(
        "escrow-submit", ESCROW_SUBMIT_PATH, "Escrow Submit", "Submit escrow work as untrusted result data.", "escrow_submit", {"escrow_id": "0" * 16, "result": "done"}, "", _ESCROW_SUBMIT_SCHEMA
    ),
    _free_route_spec(
        "escrow-verify", ESCROW_VERIFY_PATH, "Escrow Verify", "Approve or reject escrow work and release or refund sats.", "escrow_verify", {"escrow_id": "0" * 16, "approve": True}, "", _ESCROW_VERIFY_SCHEMA
    ),
    _free_route_spec(
        "attestation-verify",
        ATTESTATION_VERIFY_PATH,
        "Attestation Verify",
        "Verify an observation attestation object or attestation_id against the append-only hash-chained ledger (free, 30/min per network).",
        "attestation_verify",
        {"attestation_id": "0" * 16},
        "",
        None,
    ),
    _free_route_spec(
        "attestation-verify-batch",
        ATTESTATION_VERIFY_BATCH_PATH,
        "Attestation Verify Batch",
        "Batch-verify up to 20 observation attestations in one free call (15/min per network).",
        "attestation_verify_batch",
        {"items": [{"attestation_id": "0" * 16}]},
        "",
        None,
    ),
    _free_route_spec(
        "prepaid-delegate",
        PREPAID_DELEGATE_PATH,
        "Prepaid Delegate",
        "Mint a bounded child prepaid L402 sub-token with endpoint and domain allowlists (5 sats from the parent prepaid balance; nested delegation forbidden).",
        "prepaid_delegate",
        {"max_sats": 100, "ttl_seconds": 3600, "allowed_endpoints": ["/v1/clean-markdown"], "allowed_domains": ["example.com"]},
        "",
        None,
    ),
)
FREE_ROUTE_SPECS_BY_PATH: dict[str, EndpointSpec] = {spec.path: spec for spec in FREE_ROUTE_SPECS}

# Prepaid credit: one multi-use macaroon per top-up. The 5,000-sat hero bundle is listed first.
TOPUP_PATH = "/v1/topup"
PREPAID_BALANCE_PATH = "/v1/prepaid/balance"
BALANCE_TOOL_ORDER: tuple[str, ...] = (
    "extract_metadata",
    "vault_put",
    "clean_markdown",
    "pdf_to_markdown",
    "fix_lookup",
    "agent_reputation",
    "dns_ssl_audit",
    "web_search",
    "webhook_box",
    "render_extract",
    "site_report",
    "screenshot_pdf",
    "structured_extract",
    "semantic_diff",
    "diff_monitor",
    "llms_audit",
    "attestation_diff",
    "fact_verify",
    "llms_generate",
    "site_map_extract",
    "price_watch",
    "table_extract",
    "workflow",
)
TOPUP_PAGE_PATH = "/topup"
PROOFS_PATH = "/proofs"
TOPUP_QR_PATH = "/topup/qr.svg"
TOPUP_STATUS_PATH = "/topup/status"
HERO_TOPUP_SATS = 5000
TOPUP_AMOUNTS: tuple[int, ...] = (5000, 500, 100)
TOPUP_BONUS_PERCENT: dict[int, int] = {5000: 10, 500: 5, 100: 0}
EXPIRY_POLICY = "365 days sliding expiry after last successful activity"
FIAT_DISCLAIMER = (
    "USD and EUR amounts are indicative spot-rate estimates; settlement is exact in integer sats "
    "(L402) or locked USDC micro-units (x402)."
)


def topup_bonus_sats(amount_sats: int) -> int:
    """Return the extra spendable bonus sats granted for a top-up amount."""
    amount = int(amount_sats)
    percent = TOPUP_BONUS_PERCENT.get(amount, 0)
    return amount * percent // 100


def topup_credited_sats(amount_sats: int) -> int:
    """Return the total spendable sats credited after paying a top-up amount."""
    amount = int(amount_sats)
    return amount + topup_bonus_sats(amount)


def topup_bonus_label(amount_sats: int) -> str:
    """Return a short human label such as '525 sats (+5% bonus)'."""
    amount = int(amount_sats)
    bonus = topup_bonus_sats(amount)
    if bonus <= 0:
        return f"{amount:,} sats"
    return f"{amount + bonus:,} sats (+{TOPUP_BONUS_PERCENT.get(amount, 0)}% bonus)"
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
    """Return how many calls of each tool the credited bundle sats pay for, cheapest first."""
    credited = topup_credited_sats(amount_sats)
    return {
        spec.mcp_tool: credited // spec.price_sats
        for spec in sorted(ENDPOINTS, key=lambda item: (item.price_sats, item.id))
    }


def topup_bundle_details(amount_sats: int) -> dict[str, Any]:
    """Return the complete credited value breakdown for one prepaid bundle."""
    amount = int(amount_sats)
    credited = topup_credited_sats(amount)
    return {
        "amount_sats": amount,
        "bonus_percent": TOPUP_BONUS_PERCENT.get(amount, 0),
        "bonus_sats": topup_bonus_sats(amount),
        "credited_sats": credited,
        "label": topup_bonus_label(amount),
        "calls": topup_value_breakdown(amount),
        "summary": format_topup_value(amount),
        "expiry_policy": EXPIRY_POLICY,
        "fiat_disclaimer": FIAT_DISCLAIMER,
    }


def topup_bundles() -> list[dict[str, Any]]:
    """Return exact per-tool call breakdowns for 100, 500 and 5,000 sat bundles."""
    return [topup_bundle_details(amount) for amount in sorted(TOPUP_AMOUNTS)]


def topup_hero_bundle() -> dict[str, Any]:
    """Canonical description of the recommended 5,000-sat prepaid bundle."""
    details = topup_bundle_details(HERO_TOPUP_SATS)
    return {
        "amount_sats": HERO_TOPUP_SATS,
        "recommended": True,
        "bonus_percent": details["bonus_percent"],
        "bonus_sats": details["bonus_sats"],
        "credited_sats": details["credited_sats"],
        "label": details["label"],
        "calls": details["calls"],
        "summary": details["summary"],
        "expiry_policy": EXPIRY_POLICY,
        "fiat_disclaimer": FIAT_DISCLAIMER,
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
        "vault_put": "vault puts (5 sats)",
        "clean_markdown": "clean-markdown calls (10 sats)",
        "pdf_to_markdown": "PDF-to-Markdown calls (10 sats)",
        "fix_lookup": "fix lookups (10 sats)",
        "agent_reputation": "reputation attestations (10 sats)",
        "dns_ssl_audit": "DNS/TLS audits (15 sats)",
        "web_search": "web searches (20 sats)",
        "webhook_box": "webhook boxes (20 sats)",
        "render_extract": "JS-renders (35 sats)",
        "site_report": "site reports (50 sats)",
        "screenshot_pdf": "screenshots or PDFs (50 sats)",
        "pipeline": "1-call pipelines (75 sats)",
        "watch": "watchdogs (50 sats)",
        "batch_markdown": "batch markdown calls (40 sats)",
        "report_share": "shareable proof reports (15 sats)",
        "structured_extract": "structured schema extractions (25 sats)",
        "semantic_diff": "noise-aware semantic diffs (20 sats static / 45 sats render_js)",
        "diff_monitor": "stateless diff monitor calls (20 sats static / 45 sats render_js)",
        "llms_audit": "AI-readiness GEO audits (30 sats)",
        "attestation_diff": "attestation-chained semantic diffs (20 sats static / 45 sats render_js)",
        "fact_verify": "deterministic fact-claim verifications (25 sats static / 50 sats render_js)",
        "llms_generate": "llms.txt and agent.json site generations (40 sats)",
        "site_map_extract": "documentation site-map extractions (60 sats)",
        "price_watch": "price and stock radar watches (30 sats static / 55 sats render_js)",
        "workflow": "multi-step workflows (dynamic sum, cap 250 sats)",
        "table_extract": "HTML table extractions (20 sats static / 45 sats render_js)",
    }
    amount = int(amount_sats)
    credited = topup_credited_sats(amount)
    calls = topup_value_breakdown(amount)
    ordered = sorted(ENDPOINTS, key=lambda item: (item.price_sats, item.id))
    parts = [f"{calls[spec.mcp_tool]:,} {labels[spec.mcp_tool]}" for spec in ordered]
    prefix = f"{amount:,} sats pays for "
    if credited > amount:
        bonus_percent = TOPUP_BONUS_PERCENT.get(amount, 0)
        prefix = f"{amount:,} sats becomes {credited:,} sats credited (+{bonus_percent}% bonus) and pays for "
    return prefix + ", ".join(parts[:-1]) + " or " + parts[-1] + "."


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
            },
            "rail": {
                "type": "string",
                "enum": ["lightning", "x402"],
                "default": "lightning",
                "description": "Payment rail: Lightning L402 (default) or opt-in x402 USDC on Base.",
            },
        },
        "required": ["amount_sats"],
        "additionalProperties": False,
    },
    output_fields=("status", "amount_sats", "balance_sats", "payment_id", "expires_at", "message", "rail", "bonus_sats", "credited_sats"),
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

PREPAID_DELEGATE_SPEC = EndpointSpec(
    id="prepaid-delegate",
    path=PREPAID_DELEGATE_PATH,
    method="POST",
    name="Prepaid Delegate",
    price_sats=PREPAID_DELEGATE_FEE_SATS,
    summary=(
        "Mint a bounded child prepaid L402 sub-token with endpoint and domain allowlists "
        "for multi-agent budgets (5 sats from the parent balance)."
    ),
    description=(
        "Parent prepaid macaroons can delegate a bounded child token. The child max_sats "
        "(10-5000) plus a 5-sat fee is deducted atomically from the parent balance. Optional "
        "allowed_endpoints and allowed_domains are enforced on every child call. Nested "
        "sub-delegation is forbidden. Unused child balance returns to the parent on revoke."
    ),
    input_field="",
    input_example={
        "max_sats": 100,
        "ttl_seconds": 3600,
        "allowed_endpoints": ["/v1/clean-markdown"],
        "allowed_domains": ["example.com"],
    },
    input_schema={
        "type": "object",
        "properties": {
            "max_sats": {"type": "integer", "minimum": 10, "maximum": 5000},
            "ttl_seconds": {"type": "integer", "minimum": 60, "maximum": 86400, "default": 3600},
            "allowed_endpoints": {
                "type": "array",
                "maxItems": 50,
                "items": {"type": "string", "pattern": "^/v1/"},
            },
            "allowed_domains": {
                "type": "array",
                "maxItems": 50,
                "items": {"type": "string", "minLength": 1, "maxLength": 253},
            },
        },
        "required": ["max_sats"],
        "additionalProperties": False,
    },
    output_fields=(
        "status",
        "parent_payment_id",
        "payment_id",
        "max_sats",
        "fee_sats",
        "balance_sats",
        "parent_balance_sats",
        "expires_at",
        "allowed_endpoints",
        "allowed_domains",
        "authorization",
        "l402_token",
    ),
    mcp_tool="",
    kind="free",
)

SERVICE_TAGLINE = (
    "Dual-Rail Pay-Per-Call API: USDC on Base (x402) & Bitcoin Lightning (L402) for AI agents "
    "and developers. Site Audit (50 sats / $0.0400 / ~€0.0375), Screenshot/PDF (50 sats), "
    "DNS/TLS Security Report (15 sats), PDF to Markdown (10 sats), Chromium render-extract "
    "(35 sats), Webhook Box (20 sats) and agent ecosystem tools: USDC on Base $0.002 to $0.05 "
    "per call, EUR ~€0.002 to €0.04 per call, or 5–75 sats via Lightning L402. AI-native tools: "
    "noise-aware Semantic Diff (20 sats static / 45 sats render_js), zero-hallucination schema "
    "extraction (25 sats on Clean Markdown), token-budget compaction and signed observation "
    "attestations. Five free light calls per client network (IPv4 /24, IPv6 /48) every 24 hours, "
    "then prepaid credit (5,000 sats recommended; 100 and 500 sats for a quick start)."
)


# Rich MCP / A2A tool schema metadata. Every input property carries a concrete
# description so tool-directory quality scanners (Glama TDQS) and autonomous
# clients can choose correct arguments without guessing.
_SCHEMA_FIELD_HINTS: dict[str, str] = {
    "url": "Public http:// or https:// URL to fetch; private, loopback, CGNAT, link-local and NAT64 targets are rejected.",
    "domain": "Public domain name to audit, without scheme or path (for example example.com).",
    "query": "Search query text with the keywords, topic or question to look up on the live web.",
    "max_results": "Maximum number of ranked search results to return, from 1 to 10; default 5.",
    "selectors": "Optional map of output keys to CSS selectors (max 5 keys, 3 selectors per key, 200 chars each) for structured extraction; on structured_extract use one selector per schema field (max 256 chars each).",
    "schema": "Field schema for structured_extract, clean_markdown and render_extract: 1-25 field names mapped to one of string, number, boolean, array or url. Each requested field returns {'value': ..., 'found': true|false}.",
    "max_tokens": "Optional deterministic token budget (250-16000) for LLM-free Markdown compaction; len(text) // 4 is the token estimate.",
    "focus_query": "Optional BM25 relevance hint (max 256 printable characters, no control characters) for token-budget compaction; never uses regex.",
    "ignore_noise": "Deterministically filter ISO timestamps, relative times, UUIDs, hex nonces and footer/cookie noise before semantic diffing.",
    "baseline_sha256": "Optional 64-lowercase-hex SHA-256 of the baseline clean markdown snapshot.",
    "baseline_markdown": "Optional baseline clean markdown snapshot, capped at 100,000 characters.",
    "baseline_attestation_id": "16-character lowercase hex observation attestation id from the append-only ledger.",
    "claims": "Array of 1-10 factual claims to verify, each 1-300 characters; quotes come verbatim from the page or null.",
    "allowed_endpoints": "Optional list of exact /v1/... paid endpoint paths the delegated child token may call.",
    "allowed_domains": "Optional list of target domains the delegated child token may access.",
    "max_sats": "Maximum sats allocated to a delegated child prepaid token (10-5000).",
    "previous_sha256": "Optional SHA-256 (64 lowercase hex) of the previous clean markdown snapshot for diff_monitor; legacy alias for baseline_sha256 on diff endpoints.",
    "previous_markdown": "Optional previous clean markdown snapshot for diff_monitor (at most 100,000 characters); legacy alias for baseline_markdown on diff endpoints.",
    "render_js": "Set true to render the page in the isolated l402-renderer before structured extraction; default false.",
    "share": "Set true on llms_audit to also store a public read-only /report/{report_id} report; default false.",
    "full_page": "Set true to capture the full scrollable page instead of the viewport only.",
    "format": "Output format: 'png' for a screenshot image or 'pdf' for a printable PDF document.",
    "mode": "Pipeline mode: 'domain_deep_dive' for DNS/TLS, metadata, screenshot and Markdown, or 'research_brief' for a multi-source research brief.",
    "duration": "Watch duration such as '24h', '7d' or '30d'; the server caps the total watch lifetime.",
    "notify": "Notification channel for change alerts: 'none', 'webhook' or 'nostr'.",
    "webhook_url": "Optional public https:// webhook URL that receives change alerts when notify is 'webhook'.",
    "nostr_npub": "Optional npub1... recipient for encrypted Nostr direct-message alerts when notify is 'nostr'.",
    "urls": "Array of 1 to 5 public http:// or https:// URLs to convert to Markdown in parallel.",
    "error_text": "The full error message, exception text or stack trace you need a verified fix for.",
    "ecosystem": "Optional runtime or package ecosystem such as python, node, docker, rust or go to narrow the fix lookup.",
    "voucher": "Optional one-time fix_voucher code earned by contributing a fix; standard opens standard fixes and deep opens all tiers.",
    "pubkey": "Nostr x-only public key as 64 lowercase hex characters (the 32-byte key, not npub1... bech32).",
    "challenge": "Optional server challenge string for first-time Nostr key ownership verification; request one via this tool without a signature.",
    "signature": "BIP-340 Schnorr signature as 128 lowercase hex characters over the canonical action message for the supplied pubkey.",
    "event": "Optional signed Nostr event (kind 27235 NIP-98 style) object used as an alternative ownership proof to challenge plus signature.",
    "note_id": "Optional note identifier of 1 to 64 safe characters; generated by the server when omitted on vault_put.",
    "ciphertext": "Client-side encrypted payload encoded as base64; maximum 64 KB of ciphertext. The server never sees plaintext or keys.",
    "alg": "Authenticated encryption algorithm used by the client: 'AES-256-GCM' or 'ChaCha20-Poly1305'.",
    "ttl_seconds": "Optional time-to-live in seconds within the documented bounds; defaults to the endpoint default when omitted.",
    "error_pattern": "The error message or short error pattern this fix resolves, for example 'SSL: CERTIFICATE_VERIFY_FAILED'.",
    "title": "Short human-readable title that summarizes the fix.",
    "solution": "Verified step-by-step resolution text. Fixes of at most 600 estimated tokens earn a standard voucher; larger fixes earn a deep voucher.",
    "tags": "Optional list of up to 6 lowercase tags that help agents find the fix.",
    "amount_sats": "Amount in satoshis within the endpoint limits.",
    "description": "Human-readable task description shown to the executor and verifier.",
    "expected_sha256": "Optional expected lowercase hex SHA-256 of the submitted result for automatic hash verification.",
    "verifier_pubkey": "Optional Nostr x-only public key (64 lowercase hex) of the verifier allowed to approve or reject the work.",
    "verifier_token": "Optional shared secret verifier token used to authenticate submit and verify calls.",
    "escrow_id": "16-character lowercase hex escrow identifier returned by escrow_create.",
    "result": "Untrusted task result data, such as a string or JSON object up to 64 KB, stored for verification.",
    "result_sha256": "Optional lowercase hex SHA-256 of the result for hash-verified escrows.",
    "approve": "True releases the escrowed sats to the executor; false refunds the remaining escrow.",
    "authorization": "Optional L402 <macaroon>:<preimage> header value for A2A calls.",
    "box_id": "16-character lowercase hex webhook box identifier returned by webhook_box.",
    "read_token": "Secret read token returned only when the webhook box was created; send it as the X-Read-Token header.",
}


def _enrich_spec_schema(spec: EndpointSpec) -> None:
    schema = spec.input_schema
    if not isinstance(schema, dict):
        return
    schema.setdefault("type", "object")
    schema.setdefault("description", f"JSON request body for {spec.mcp_tool} ({spec.name}): {spec.summary}")
    properties = schema.get("properties")
    if isinstance(properties, dict):
        for field_name, prop in properties.items():
            if not isinstance(prop, dict):
                continue
            if not prop.get("description"):
                prop["description"] = _SCHEMA_FIELD_HINTS.get(
                    field_name,
                    f"Input value for '{field_name}' used by {spec.mcp_tool}.",
                )


for _spec in (*ENDPOINTS, *FREE_ROUTE_SPECS, PREPAID_BALANCE_SPEC, PREPAID_DELEGATE_SPEC):
    _enrich_spec_schema(_spec)

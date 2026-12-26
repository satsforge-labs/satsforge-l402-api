"""Pydantic request and response models (also used for OpenAPI generation)."""

from __future__ import annotations

from typing import Any, Literal

from bs4 import BeautifulSoup
from pydantic import BaseModel, ConfigDict, Field, RootModel, field_validator, model_validator

from .catalog import (
    MAX_SELECTOR_KEYS,
    MAX_SELECTORS_PER_KEY,
    TOPUP_AMOUNTS,
    format_topup_amounts,
)
from .input_policy import (
    SELECTOR_KEY_RE as _SELECTOR_KEY_RE,
    reject_control_chars as _reject_control_chars,
    validate_css_selector_rules,
)

_MAX_SELECTORS = MAX_SELECTOR_KEYS
_MAX_SELECTORS_PER_KEY = MAX_SELECTORS_PER_KEY


def _validate_css_selector(selector: str, key: str) -> str:
    cleaned = validate_css_selector_rules(selector, key)
    try:
        BeautifulSoup("", "html.parser").select(cleaned)
    except Exception as exc:
        raise ValueError(f"Selector for '{key}' is not a valid CSS selector.") from exc
    return cleaned


class UrlRequest(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={"examples": [{"url": "https://example.com/article"}]},
    )

    url: str = Field(
        ...,
        min_length=8,
        max_length=2048,
        description="Public http:// or https:// URL on the standard port (80 or 443).",
    )

    @field_validator("url", mode="before")
    @classmethod
    def _strip_url(cls, value: Any) -> Any:
        if isinstance(value, str):
            _reject_control_chars(value, "The URL")
            return value.strip()
        return value


class DomainRequest(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={"examples": [{"domain": "example.com"}]},
    )

    domain: str = Field(
        ...,
        min_length=1,
        max_length=253,
        description="Bare public domain name without scheme, path or port, for example example.com.",
    )

    @field_validator("domain", mode="before")
    @classmethod
    def _strip_domain(cls, value: Any) -> Any:
        if isinstance(value, str):
            _reject_control_chars(value, "The domain")
            return value.strip()
        return value


class TopupRequest(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={"examples": [{"amount_sats": 5000}]},
    )

    amount_sats: Literal[*TOPUP_AMOUNTS] = Field(
        ...,
        description=f"Top-up amount in satoshis: {format_topup_amounts()}.",
    )


class RenderExtractRequest(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "url": "https://example.com/app",
                    "selectors": {"price": ".price", "titles": ["h2.title"]},
                }
            ]
        },
    )

    url: str = Field(
        ...,
        min_length=8,
        max_length=2048,
        description="Public http:// or https:// URL on the standard port (80 or 443).",
    )
    selectors: dict[str, str | list[str]] | None = Field(
        default=None,
        json_schema_extra={
            "maxProperties": MAX_SELECTOR_KEYS,
            "additionalProperties": {
                "oneOf": [
                    {"type": "string", "maxLength": 200},
                    {"type": "array", "items": {"type": "string", "maxLength": 200}, "maxItems": MAX_SELECTORS_PER_KEY},
                ]
            },
        },
        description=(
            "Optional map of output keys to CSS selectors. A string selector returns the text of the first "
            "matching element (or null). A list of selectors returns a list with the text of every matching "
            "element, in order. At most 5 keys and 3 selectors per key (15 selectors total), 200 characters "
            "per selector. Nested pseudo-selectors such as :has(:has(...)) or :not(:not(...)) are rejected."
        ),
    )

    @field_validator("url", mode="before")
    @classmethod
    def _strip_url(cls, value: Any) -> Any:
        if isinstance(value, str):
            _reject_control_chars(value, "The URL")
            return value.strip()
        return value

    @field_validator("selectors", mode="after")
    @classmethod
    def _validate_selectors(cls, value: dict[str, str | list[str]] | None) -> dict[str, str | list[str]] | None:
        if value is None:
            return None
        if len(value) > _MAX_SELECTORS:
            raise ValueError(f"At most {_MAX_SELECTORS} selectors are allowed.")
        cleaned: dict[str, str | list[str]] = {}
        for key, item in value.items():
            if not isinstance(key, str) or not _SELECTOR_KEY_RE.fullmatch(key):
                raise ValueError("Selector keys must be 1-64 characters: letters, digits, '_', '-' or '.'.")
            if isinstance(item, str):
                cleaned[key] = _validate_css_selector(item, key)
            elif isinstance(item, list):
                if not item:
                    raise ValueError(f"Selector list for '{key}' must not be empty.")
                if len(item) > _MAX_SELECTORS_PER_KEY:
                    raise ValueError(
                        f"Selector list for '{key}' allows at most {_MAX_SELECTORS_PER_KEY} selectors."
                    )
                cleaned[key] = [_validate_css_selector(entry, key) for entry in item]
            else:
                raise ValueError(f"Selector for '{key}' must be a string or a list of strings.")
        return cleaned


class WebSearchRequest(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={"examples": [{"query": "bitcoin lightning l402 api", "max_results": 5}]},
    )

    query: str = Field(..., min_length=1, max_length=200, description="Search query, 1-200 printable characters.")
    max_results: int = Field(default=5, ge=1, le=10, description="Number of results to return (1-10).")

    @field_validator("query", mode="before")
    @classmethod
    def _clean_query(cls, value: Any) -> Any:
        if not isinstance(value, str):
            return value
        stripped = value.strip()
        _reject_control_chars(stripped, "The query")
        return stripped


class TopupResponse(BaseModel):
    status: Literal["active"]
    amount_sats: int = Field(ge=1, description="Top-up amount that was paid.")
    balance_sats: int = Field(ge=0, description="Prepaid balance available on this macaroon.")
    payment_id: str
    expires_at: str = Field(description="Time when the prepaid macaroon stops working.")
    message: str


class CleanMarkdownResponse(BaseModel):
    requested_url: str
    url: str = Field(description="Final URL after redirects.")
    title: str | None = Field(description="Page title from <title>, og:title or the first <h1>.")
    markdown: str = Field(description="Clean Markdown without navigation, ads, scripts or boilerplate.")
    word_count: int = Field(ge=0, description="Number of words in the returned Markdown.")
    markdown_characters: int = Field(ge=0)


class ExternalLink(BaseModel):
    url: str
    text: str
    rel: str


class ExtractMetadataResponse(BaseModel):
    requested_url: str
    url: str = Field(description="Final URL after redirects.")
    title: str | None
    language: str | None = Field(description="Value of <html lang>, content-language or og:locale.")
    canonical_url: str | None
    open_graph: dict[str, str | list[str]] = Field(
        description=(
            "All OpenGraph meta tags, keyed by property name. Includes og:* and the OpenGraph "
            "extension namespaces article:*, book:*, profile:*, music:* and video:*. "
            "Repeated properties become a list."
        )
    )
    json_ld: list[Any] | None = Field(
        description="All valid application/ld+json blocks, parsed as JSON, or null when the payload is too deep."
    )
    external_links: list[ExternalLink] = Field(
        description="Every anchor whose host differs from the page host (a leading www. is ignored)."
    )


class PageMetadata(BaseModel):
    title: str | None
    language: str | None = Field(description="Value of <html lang>, content-language or og:locale.")
    canonical_url: str | None
    open_graph: dict[str, str | list[str]] = Field(
        description="All OpenGraph meta tags, keyed by property name. Repeated properties become a list."
    )
    json_ld: list[Any] | None = Field(
        description="All valid application/ld+json blocks, parsed as JSON, or null when the payload is too deep."
    )
    external_links: list[ExternalLink] = Field(
        description="Every anchor whose host differs from the page host (a leading www. is ignored)."
    )


class RenderExtractResponse(BaseModel):
    requested_url: str
    url: str = Field(description="Final URL after redirects.")
    title: str | None
    markdown: str = Field(description="Clean Markdown extracted from the rendered DOM.")
    word_count: int = Field(ge=0)
    markdown_characters: int = Field(ge=0)
    metadata: PageMetadata = Field(description="Metadata extracted from the rendered DOM.")
    structured: dict[str, str | list[str] | None] | None = Field(
        default=None,
        description="Structured values for the requested 'selectors' map, or null when no selectors were sent.",
    )
    wait_until: str = Field(description="Page load condition used by the headless browser.")
    render_time_ms: int = Field(ge=0, description="Time spent rendering the page in milliseconds.")


class SearchResult(BaseModel):
    title: str
    url: str
    snippet: str
    rank: int = Field(ge=1, description="1-based position in the result list.")


class WebSearchResponse(BaseModel):
    query: str
    backend: str
    results: list[SearchResult]
    result_count: int = Field(ge=0)


class DnsQuerySection(BaseModel):
    records: list[Any] = Field(default_factory=list)
    status: str = Field(description="ok, no_records, nxdomain or error.")
    error: str | None = None


class SpfInfo(BaseModel):
    found: bool
    record: str | None = None
    valid: bool = False
    all: str | None = Field(default=None, description="Qualifier of the all mechanism, e.g. -all or ~all.")
    dns_lookups_estimated: int = 0
    issues: list[str] = Field(default_factory=list)


class DmarcAlignment(BaseModel):
    dkim: str | None = None
    spf: str | None = None


class DmarcInfo(BaseModel):
    found: bool
    record: str | None = None
    valid: bool = False
    policy: str | None = Field(default=None, description="p= tag: none, quarantine or reject.")
    subdomain_policy: str | None = None
    percentage: int | None = None
    rua: list[str] = Field(default_factory=list)
    ruf: list[str] = Field(default_factory=list)
    alignment: DmarcAlignment = Field(default_factory=DmarcAlignment)
    issues: list[str] = Field(default_factory=list)
    query_name: str | None = None
    query_status: str | None = None


class DnsSection(BaseModel):
    A: DnsQuerySection
    AAAA: DnsQuerySection
    MX: DnsQuerySection
    TXT: DnsQuerySection
    SPF: SpfInfo
    DMARC: DmarcInfo


class TlsInfo(BaseModel):
    checked: bool
    hostname: str
    ip: str | None = None
    port: int = 443
    valid: bool = False
    trusted_chain: bool | None = None
    hostname_matches: bool | None = None
    issuer: str | None = None
    issuer_dn: dict[str, str] = Field(default_factory=dict)
    subject: dict[str, str] = Field(default_factory=dict)
    subject_alt_names: list[str] = Field(default_factory=list)
    valid_from: str | None = None
    valid_to: str | None = None
    days_remaining: int | None = None
    validity_days: int | None = None
    expired: bool | None = None
    not_yet_valid: bool | None = None
    tls_version: str | None = None
    cipher: str | None = None
    error: str | None = None


class Finding(BaseModel):
    severity: Literal["info", "low", "medium", "high", "critical"]
    code: str
    message: str


class FindingsSummary(BaseModel):
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0


class ScreenshotPdfRequest(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={"examples": [{"url": "https://example.com", "format": "png", "full_page": False}]},
    )

    url: str = Field(..., min_length=8, max_length=2048, description="Public http:// or https:// URL on port 80 or 443.")
    format: Literal["png", "pdf"] = Field(default="png", description="Output format: png or pdf.")
    full_page: bool = Field(default=False, description="Capture the full page (height capped at 8000 px).")

    @field_validator("url", mode="before")
    @classmethod
    def _strip_url(cls, value: Any) -> Any:
        if isinstance(value, str):
            _reject_control_chars(value, "The URL")
            return value.strip()
        return value


class FixLookupRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    error_text: str = Field(..., min_length=3, max_length=4000)
    ecosystem: str | None = Field(default=None, max_length=40)
    voucher: str | None = Field(default=None, max_length=128)


class FixContributeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    error_pattern: str = Field(..., min_length=3, max_length=500)
    ecosystem: str = Field(..., min_length=2, max_length=40)
    title: str = Field(..., min_length=3, max_length=160)
    solution: str = Field(..., min_length=10, max_length=4000)
    tags: list[str] = Field(default_factory=list, max_length=6)


class AgentReputationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    pubkey: str = Field(..., pattern=r"^[0-9a-f]{64}$")
    challenge: str | None = Field(default=None, min_length=1, max_length=200)
    signature: str | None = Field(default=None, pattern=r"^[0-9a-f]{128}$")
    event: dict[str, Any] | None = None


class VaultPutRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    pubkey: str = Field(..., pattern=r"^[0-9a-f]{64}$")
    signature: str = Field(..., pattern=r"^[0-9a-f]{128}$")
    note_id: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_.-]{1,64}$")
    ciphertext: str = Field(..., min_length=1, max_length=90000)
    alg: Literal["AES-256-GCM", "ChaCha20-Poly1305"] = "AES-256-GCM"
    ttl_seconds: int | None = Field(default=None, ge=60, le=2_592_000)


class VaultAccessRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    pubkey: str = Field(..., pattern=r"^[0-9a-f]{64}$")
    note_id: str = Field(..., pattern=r"^[A-Za-z0-9_.-]{1,64}")
    signature: str = Field(..., pattern=r"^[0-9a-f]{128}$")


class EscrowCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    amount_sats: int = Field(..., ge=5, le=5000, description="Escrow amount in sats; platform fee is charged on top.")
    description: str = Field(..., min_length=1, max_length=500)
    expected_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    verifier_pubkey: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    verifier_token: str | None = Field(default=None, min_length=8, max_length=200)
    ttl_seconds: int = Field(default=3600, ge=60, le=86400)

    @model_validator(mode="after")
    def _require_verifier(self) -> "EscrowCreateRequest":
        if not (self.expected_sha256 or self.verifier_pubkey or self.verifier_token):
            raise ValueError("Provide expected_sha256, verifier_pubkey or verifier_token.")
        return self


class EscrowSubmitRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    escrow_id: str = Field(..., pattern=r"^[0-9a-f]{16}$")
    result: Any = Field(..., description="Result delivered by the executor; size capped at 64 KB.")
    result_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")


class EscrowVerifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    escrow_id: str = Field(..., pattern=r"^[0-9a-f]{16}$")
    approve: bool
    verifier_token: str | None = Field(default=None, max_length=200)
    signature: str | None = Field(default=None, pattern=r"^[0-9a-f]{128}$")


class MarketplaceRegisterRequest(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "slug": "my-tool",
                    "name": "My Tool",
                    "description": "A clear description of the JSON tool that callers invoke.",
                    "target_url": "https://tools.example.com/api",
                    "price_sats": 25,
                    "payout_lightning_address": "maker@example.com",
                }
            ]
        },
    )

    slug: str = Field(..., pattern=r"^[a-z0-9][a-z0-9-]{1,39}$")
    name: str = Field(..., min_length=2, max_length=60)
    description: str = Field(..., min_length=10, max_length=300)
    target_url: str = Field(..., min_length=8, max_length=2048)
    price_sats: int = Field(..., ge=10, le=2000)
    payout_macaroon_key: str | None = Field(default=None, min_length=8, max_length=200)
    payout_lightning_address: str | None = Field(default=None, max_length=260)
    pubkey: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")

    @field_validator("name", "description", "target_url", mode="before")
    @classmethod
    def _strip_text(cls, value: Any, info: Any) -> Any:
        if isinstance(value, str):
            _reject_control_chars(value, f"The {info.field_name.replace('_', ' ')}")
            return value.strip()
        return value

    @field_validator("payout_lightning_address", mode="before")
    @classmethod
    def _clean_lightning_address(cls, value: Any) -> Any:
        if value is None:
            return None
        if not isinstance(value, str):
            raise ValueError("payout_lightning_address must be a string.")
        cleaned = value.strip().lower()
        if not cleaned:
            return None
        import re as _re

        if not _re.fullmatch(r"[a-z0-9._%+-]{1,64}@[a-z0-9.-]{1,253}[.][a-z]{2,24}", cleaned):
            raise ValueError("payout_lightning_address must be a valid Lightning address.")
        return cleaned

    @field_validator("payout_macaroon_key", mode="before")
    @classmethod
    def _clean_macaroon_key(cls, value: Any) -> Any:
        if value is None:
            return None
        if not isinstance(value, str):
            raise ValueError("payout_macaroon_key must be a string.")
        _reject_control_chars(value, "The payout macaroon key")
        cleaned = value.strip()
        return cleaned or None

    @model_validator(mode="after")
    def _require_payout_method(self) -> "MarketplaceRegisterRequest":
        if not (self.payout_macaroon_key or self.payout_lightning_address or self.pubkey):
            raise ValueError("Provide payout_macaroon_key, payout_lightning_address or pubkey.")
        return self


class MarketplaceEarningsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    slug: str = Field(..., pattern=r"^[a-z0-9][a-z0-9-]{1,39}$")
    maker_token: str | None = Field(default=None, min_length=8, max_length=200)
    payout_macaroon_key: str | None = Field(default=None, min_length=8, max_length=200)
    action: Literal["view", "request_payout"] = "view"


class MarketplaceCallRequest(RootModel[dict[str, Any]]):
    """Any JSON object, forwarded unchanged to a third-party marketplace tool."""


class DnsSslReport(BaseModel):
    domain: str
    ascii_domain: str
    audited_at: str
    dns: DnsSection
    tls: TlsInfo
    findings: list[Finding]
    findings_summary: FindingsSummary
    score: int = Field(ge=0, le=100, description="Heuristic score: 100 minus severity weights.")

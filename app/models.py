"""Pydantic request and response models (also used for OpenAPI generation)."""

from __future__ import annotations

import re
from typing import Any, Literal

from bs4 import BeautifulSoup
from pydantic import BaseModel, ConfigDict, Field, field_validator

from .catalog import (
    MAX_SELECTOR_KEYS,
    MAX_SELECTORS_PER_KEY,
    TOPUP_AMOUNTS,
    format_topup_amounts,
)

_SELECTOR_KEY_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_MAX_SELECTORS = MAX_SELECTOR_KEYS
_MAX_SELECTORS_PER_KEY = MAX_SELECTORS_PER_KEY
_MAX_SELECTOR_LENGTH = 200
_MAX_SELECTOR_SEGMENTS = 6
_MAX_ATTRIBUTE_BRACKETS = 3


def _exclude_none(value: Any) -> bool:
    return value is None


def _selector_segment_count(selector: str) -> int:
    """Count segment starts separated by whitespace, combinators or comma lists.

    Combinators inside :not()/:has() and comma-separated selector lists count too,
    so complex pseudo arguments cannot bypass the complexity bound.
    """
    segments = 0
    in_segment = False
    square_depth = 0
    for char in selector:
        if char == "[":
            square_depth += 1
        elif char == "]" and square_depth > 0:
            square_depth -= 1
        if square_depth == 0 and (char.isspace() or char in ">+~,"):
            in_segment = False
            continue
        if not in_segment:
            segments += 1
            in_segment = True
    return segments


def _reject_control_chars(value: str, label: str) -> None:
    if "\x00" in value:
        raise ValueError(f"{label} must not contain null bytes.")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise ValueError(f"{label} must not contain control characters.")
    if any(0x202A <= ord(ch) <= 0x202E or 0x2066 <= ord(ch) <= 0x2069 for ch in value):
        raise ValueError(f"{label} must not contain Unicode bidi control characters.")


def _validate_css_selector(selector: str, key: str) -> str:
    cleaned = selector.strip()
    if not cleaned:
        raise ValueError(f"Selector for '{key}' must not be empty.")
    if len(cleaned) > _MAX_SELECTOR_LENGTH:
        raise ValueError(f"Selector for '{key}' is too long (maximum {_MAX_SELECTOR_LENGTH} characters).")
    _reject_control_chars(cleaned, f"Selector for '{key}'")
    if _selector_segment_count(cleaned) > _MAX_SELECTOR_SEGMENTS:
        raise ValueError(
            f"Selector for '{key}' has too many combinator segments (maximum {_MAX_SELECTOR_SEGMENTS})."
        )
    if cleaned.count("[") > _MAX_ATTRIBUTE_BRACKETS:
        raise ValueError(
            f"Selector for '{key}' has too many attribute selectors (maximum {_MAX_ATTRIBUTE_BRACKETS})."
        )
    lowered = cleaned.lower().replace(" ", "")
    if lowered.count(":has(") > 1 or lowered.count(":not(") > 1:
        raise ValueError(f"Selector for '{key}' must not use nested :has() or :not() pseudo-selectors.")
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
    billing: dict[str, Any] | None = Field(
        default=None,
        alias="_billing",
        serialization_alias="_billing",
        exclude_if=_exclude_none,
        description="Free-tier top-up nudge on calls 4 and 5; omitted on other responses.",
    )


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
    billing: dict[str, Any] | None = Field(
        default=None,
        alias="_billing",
        serialization_alias="_billing",
        exclude_if=_exclude_none,
        description="Free-tier top-up nudge on calls 4 and 5; omitted on other responses.",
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
    billing: dict[str, Any] | None = Field(
        default=None,
        alias="_billing",
        serialization_alias="_billing",
        exclude_if=_exclude_none,
        description="Free-tier top-up nudge; render-extract is always paid so this is omitted.",
    )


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
    billing: dict[str, Any] | None = Field(
        default=None,
        alias="_billing",
        serialization_alias="_billing",
        exclude_if=_exclude_none,
        description="Free-tier top-up nudge on calls 4 and 5; omitted on other responses.",
    )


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


class DnsSslReport(BaseModel):
    domain: str
    ascii_domain: str
    audited_at: str
    dns: DnsSection
    tls: TlsInfo
    findings: list[Finding]
    findings_summary: FindingsSummary
    score: int = Field(ge=0, le=100, description="Heuristic score: 100 minus severity weights.")
    billing: dict[str, Any] | None = Field(
        default=None,
        alias="_billing",
        serialization_alias="_billing",
        exclude_if=_exclude_none,
        description="Free-tier top-up nudge on calls 4 and 5; omitted on other responses.",
    )

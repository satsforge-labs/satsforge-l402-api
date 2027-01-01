"""Pydantic request and response models (also used for OpenAPI generation)."""

from __future__ import annotations

import re
from typing import Any, Literal

from bs4 import BeautifulSoup
from pydantic import BaseModel, ConfigDict, Field, RootModel, ValidationInfo, field_validator, model_validator

from .catalog import (
    FIX_SOLUTION_MAX_CHARS,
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


def _validate_css_selector(selector: str, key: str, *, max_length: int = 200) -> str:
    cleaned = validate_css_selector_rules(selector, key, max_length=max_length)
    try:
        BeautifulSoup("", "html.parser").select(cleaned)
    except Exception as exc:
        raise ValueError(f"Selector for '{key}' is not a valid CSS selector.") from exc
    return cleaned


def _valid_schema_field_name(key: Any) -> bool:
    return (
        isinstance(key, str)
        and 1 <= len(key) <= 64
        and key == key.strip()
        and all(ord(ch) >= 32 and ord(ch) != 127 for ch in key)
    )


def _validate_schema_map(value: dict[str, str] | None) -> dict[str, str] | None:
    if value is None:
        return None
    if not 1 <= len(value) <= 25:
        raise ValueError("schema must contain 1 to 25 fields.")
    for key, field_type in value.items():
        if not _valid_schema_field_name(key):
            raise ValueError(
                "schema field names must be 1-64 printable characters without leading or trailing whitespace."
            )
        if field_type not in ("string", "number", "boolean", "array", "url"):
            raise ValueError("schema field types must be string, number, boolean, array or url.")
    return value


def _validate_structured_selectors(value: dict[str, Any] | None) -> dict[str, str] | None:
    if value is None:
        return None
    if len(value) > 25:
        raise ValueError("selectors may contain at most 25 entries.")
    cleaned: dict[str, str] = {}
    for key, selector in value.items():
        if not _valid_schema_field_name(key):
            raise ValueError(
                "Selector keys must be 1-64 printable characters without leading or trailing whitespace."
            )
        if not isinstance(selector, str):
            raise ValueError("Structured schema selectors must be single CSS selector strings.")
        cleaned[key] = _validate_css_selector(selector, key, max_length=256)
    return cleaned


def _check_selectors_subset(schema: dict[str, str] | None, selectors: dict[str, Any] | None) -> None:
    if schema is not None and selectors:
        unknown = sorted(set(selectors) - set(schema))
        if unknown:
            raise ValueError(
                "selectors keys must also be present in schema: " + ", ".join(unknown[:5])
            )
    if schema is None and selectors:
        raise ValueError("selectors requires schema.")


class _CompactionFieldsMixin(BaseModel):
    """Optional deterministic context-compaction controls shared by four endpoints."""

    max_tokens: int | None = Field(
        default=None,
        strict=True,
        ge=250,
        le=16_000,
        description=(
            "Optional token budget for deterministic Markdown compaction (250-16000 tokens, "
            "estimated as len(text) // 4). Omit to return the full Markdown."
        ),
    )
    focus_query: str | None = Field(
        default=None,
        max_length=256,
        description=(
            "Optional relevance hint (maximum 256 characters, no control characters) used by "
            "deterministic BM25 section selection when max_tokens is set."
        ),
    )

    @field_validator("focus_query", mode="before")
    @classmethod
    def _strip_focus_query(cls, value: Any) -> Any:
        if value is None:
            return None
        if isinstance(value, str):
            _reject_control_chars(value, "The focus_query")
            return value.strip()
        return value


class CleanMarkdownRequest(_CompactionFieldsMixin):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "url": "https://example.com/article",
                    "max_tokens": 1000,
                    "focus_query": "pricing API",
                    "schema": {"title": "string", "price": "number"},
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
    share: bool = Field(default=False, description="Reserved compatibility flag; clean-markdown does not store share reports.")
    schema_: dict[str, Literal["string", "number", "boolean", "array", "url"]] | None = Field(
        default=None,
        alias="schema",
        min_length=1,
        max_length=25,
        description=(
            "Optional typed field schema (1-25 fields: string, number, boolean, array or url). "
            "When supplied, clean-markdown costs 25 sats, is always paid (no free tier), and returns "
            "each field as {'value': ..., 'found': true|false} without guessing."
        ),
    )
    selectors: dict[str, str] | None = Field(
        default=None,
        description="Optional map of schema field names to safe CSS selectors (max 256 chars each).",
        json_schema_extra={"maxProperties": 25, "additionalProperties": {"type": "string", "maxLength": 256}},
    )

    @field_validator("url", mode="before")
    @classmethod
    def _strip_url(cls, value: Any) -> Any:
        if isinstance(value, str):
            _reject_control_chars(value, "The URL")
            return value.strip()
        return value

    @field_validator("schema_", mode="after")
    @classmethod
    def _validate_schema(cls, value: dict[str, str] | None) -> dict[str, str] | None:
        return _validate_schema_map(value)

    @field_validator("selectors", mode="after")
    @classmethod
    def _validate_selectors(cls, value: dict[str, Any] | None) -> dict[str, str] | None:
        return _validate_structured_selectors(value)

    @model_validator(mode="after")
    def _selectors_match_schema(self) -> "CleanMarkdownRequest":
        _check_selectors_subset(self.schema_, self.selectors)
        return self


class PdfToMarkdownRequest(_CompactionFieldsMixin):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={"examples": [{"url": "https://example.com/document.pdf", "max_tokens": 1200}]},
    )

    url: str = Field(
        ...,
        min_length=8,
        max_length=2048,
        description="Public http:// or https:// URL of a PDF file on port 80 or 443.",
    )
    share: bool = Field(default=False, description="Reserved compatibility flag; PDF conversion does not store share reports.")

    @field_validator("url", mode="before")
    @classmethod
    def _strip_url(cls, value: Any) -> Any:
        if isinstance(value, str):
            _reject_control_chars(value, "The URL")
            return value.strip()
        return value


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
    share: bool = Field(
        default=False,
        description="For site-report: also store a public proof report at GET /report/{report_id}.",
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
    share: bool = Field(
        default=False,
        description="For dns-ssl-audit: also store a public proof report at GET /report/{report_id}.",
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
    rail: Literal["lightning", "x402"] = Field(
        default="lightning",
        description="Payment rail: lightning (L402 top-up invoice) or x402 (USDC on Base).",
    )


class RenderExtractRequest(_CompactionFieldsMixin):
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
    schema_: dict[str, Literal["string", "number", "boolean", "array", "url"]] | None = Field(
        default=None,
        alias="schema",
        min_length=1,
        max_length=25,
        description=(
            "Optional typed field schema (1-25 fields: string, number, boolean, array or url) with the "
            "same strict contract as /v1/structured-extract. Each field returns {'value': ..., 'found': bool}."
        ),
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
            "per selector, 4 combinator segments and 2 attribute brackets. :has(), :not(), :is(), "
            ":where() and *=/~=/|= attribute operators are rejected."
        ),
    )

    @field_validator("url", mode="before")
    @classmethod
    def _strip_url(cls, value: Any) -> Any:
        if isinstance(value, str):
            _reject_control_chars(value, "The URL")
            return value.strip()
        return value

    @field_validator("schema_", mode="after")
    @classmethod
    def _validate_schema(cls, value: dict[str, str] | None) -> dict[str, str] | None:
        return _validate_schema_map(value)

    @field_validator("selectors", mode="after")
    @classmethod
    def _validate_selectors(
        cls, value: dict[str, str | list[str]] | None, info: ValidationInfo
    ) -> dict[str, str | list[str]] | None:
        if value is None:
            return None
        if info.data.get("schema_") is not None:
            return _validate_structured_selectors(value)  # type: ignore[return-value]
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

    @model_validator(mode="after")
    def _validate_render_schema_selectors(self) -> "RenderExtractRequest":
        if self.schema_ is not None:
            # Re-validate selectors under the stricter schema contract when schema is present.
            if self.selectors is not None:
                for value in self.selectors.values():
                    if isinstance(value, list):
                        raise ValueError("When schema is supplied, selectors must map field names to single selector strings.")
                _validate_structured_selectors(self.selectors)
            _check_selectors_subset(self.schema_, self.selectors)
        return self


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
    full_content_sha256: str | None = Field(
        default=None, description="SHA-256 of the full uncompacted Markdown before token-budget compaction."
    )
    returned_tokens: int = Field(default=0, ge=0, description="Estimated tokens in the returned Markdown (len // 4).")
    truncated: bool = Field(default=False, description="True when token-budget compaction shortened the Markdown.")
    fields: dict[str, dict[str, Any]] | None = Field(
        default=None, description="Schema extraction wrappers {'value': ..., 'found': bool} when schema was requested."
    )
    missing_fields: list[str] | None = Field(default=None, description="Requested schema fields with no verified value.")
    sources: dict[str, str] | None = Field(default=None, description="Evidence layer for each found schema field.")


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
        description="Structured values for the legacy 'selectors' map, or null when no selectors were sent.",
    )
    full_content_sha256: str | None = Field(
        default=None, description="SHA-256 of the full uncompacted Markdown before token-budget compaction."
    )
    returned_tokens: int = Field(default=0, ge=0, description="Estimated tokens in the returned Markdown (len // 4).")
    truncated: bool = Field(default=False, description="True when token-budget compaction shortened the Markdown.")
    fields: dict[str, dict[str, Any]] | None = Field(
        default=None, description="Schema extraction wrappers {'value': ..., 'found': bool} when schema was requested."
    )
    missing_fields: list[str] | None = Field(default=None, description="Requested schema fields with no verified value.")
    sources: dict[str, str] | None = Field(default=None, description="Evidence layer for each found schema field.")
    wait_until: str = Field(description="Page load condition used by the headless browser.")
    render_time_ms: int = Field(ge=0, description="Time spent rendering the page in milliseconds.")


class StructuredExtractRequest(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "url": "https://example.com/product",
                    "schema": {"title": "string", "price": "number", "in_stock": "boolean"},
                    "selectors": {"price": ".price"},
                    "render_js": False,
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
    schema_: dict[str, Literal["string", "number", "boolean", "array", "url"]] = Field(
        ...,
        alias="schema",
        min_length=1,
        max_length=25,
        description=(
            "Map of 1 to 25 printable field names to expected types: string, number, boolean, array or url. "
            "Field names are 1-64 printable characters without leading or trailing whitespace."
        ),
    )
    selectors: dict[str, str] | None = Field(
        default=None,
        description=(
            "Optional CSS selector per schema field name (maximum 256 characters per selector, "
            "same safe selector policy as /v1/render-extract)."
        ),
        json_schema_extra={
            "maxProperties": 25,
            "additionalProperties": {"type": "string", "maxLength": 256},
        },
    )
    render_js: bool = Field(
        default=False,
        description="Render the page in the isolated l402-renderer before extraction (slower, for JS-heavy pages).",
    )

    @field_validator("url", mode="before")
    @classmethod
    def _strip_url(cls, value: Any) -> Any:
        if isinstance(value, str):
            _reject_control_chars(value, "The URL")
            return value.strip()
        return value

    @field_validator("render_js", mode="before")
    @classmethod
    def _strict_render_js(cls, value: Any) -> Any:
        if not isinstance(value, bool):
            raise ValueError("render_js must be a JSON boolean.")
        return value

    @staticmethod
    def _valid_field_name(key: Any) -> bool:
        return (
            isinstance(key, str)
            and 1 <= len(key) <= 64
            and key == key.strip()
            and all(ord(ch) >= 32 and ord(ch) != 127 for ch in key)
        )

    @field_validator("schema_", mode="after")
    @classmethod
    def _validate_schema_keys(cls, value: dict[str, str]) -> dict[str, str]:
        if not 1 <= len(value) <= 25:
            raise ValueError("schema must contain 1 to 25 fields.")
        for key in value:
            if not cls._valid_field_name(key):
                raise ValueError(
                    "schema field names must be 1-64 printable characters without leading or trailing whitespace."
                )
        return value

    @field_validator("selectors", mode="after")
    @classmethod
    def _validate_selectors(cls, value: dict[str, str] | None) -> dict[str, str] | None:
        if value is None:
            return None
        if len(value) > 25:
            raise ValueError("selectors may contain at most 25 entries.")
        cleaned: dict[str, str] = {}
        for key, selector in value.items():
            if not cls._valid_field_name(key):
                raise ValueError(
                    "Selector keys must be 1-64 printable characters without leading or trailing whitespace."
                )
            cleaned[key] = _validate_css_selector(selector, key, max_length=256)
        return cleaned

    @model_validator(mode="after")
    def _selectors_match_schema(self) -> "StructuredExtractRequest":
        if self.selectors:
            unknown = sorted(set(self.selectors) - set(self.schema_))
            if unknown:
                raise ValueError(
                    "selectors keys must also be present in schema: " + ", ".join(unknown[:5])
                )
        return self


class _DiffFieldsMixin(BaseModel):
    url: str = Field(
        ...,
        min_length=8,
        max_length=2048,
        description="Public http:// or https:// URL on the standard port (80 or 443).",
    )
    previous_sha256: str | None = Field(
        default=None,
        pattern=r"^[0-9a-f]{64}$",
        max_length=64,
        description="Optional SHA-256 (64 lowercase hex chars) of the previous clean markdown snapshot.",
    )
    previous_markdown: str | None = Field(
        default=None,
        max_length=100_000,
        description="Optional previous clean markdown snapshot (maximum 100,000 characters).",
    )
    baseline_sha256: str | None = Field(
        default=None,
        pattern=r"^[0-9a-f]{64}$",
        max_length=64,
        description="Optional SHA-256 (64 lowercase hex chars) of the baseline clean markdown snapshot.",
    )
    baseline_markdown: str | None = Field(
        default=None,
        max_length=100_000,
        description="Optional baseline clean markdown snapshot (maximum 100,000 characters).",
    )

    @field_validator("url", mode="before")
    @classmethod
    def _strip_url(cls, value: Any) -> Any:
        if isinstance(value, str):
            _reject_control_chars(value, "The URL")
            return value.strip()
        return value

    @field_validator("previous_markdown", "baseline_markdown", mode="after")
    @classmethod
    def _validate_baseline_markdown(cls, value: str | None) -> str | None:
        if value is not None and "\x00" in value:
            raise ValueError("markdown snapshot must not contain NUL characters.")
        return value

    @model_validator(mode="after")
    def _sync_diff_aliases(self) -> "_DiffFieldsMixin":
        if self.previous_sha256 is None and self.baseline_sha256 is not None:
            self.previous_sha256 = self.baseline_sha256
        elif self.baseline_sha256 is None and self.previous_sha256 is not None:
            self.baseline_sha256 = self.previous_sha256
        if self.previous_markdown is None and self.baseline_markdown is not None:
            self.previous_markdown = self.baseline_markdown
        elif self.baseline_markdown is None and self.previous_markdown is not None:
            self.baseline_markdown = self.previous_markdown
        return self


class DiffMonitorRequest(_DiffFieldsMixin):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "url": "https://example.com/pricing",
                    "baseline_markdown": "# Old pricing\nStarter plan: $9/month",
                    "ignore_noise": True,
                    "render_js": False,
                }
            ]
        },
    )

    ignore_noise: bool = Field(default=False, description="Filter dynamic noise before comparison when true.")
    render_js: bool = Field(default=False, description="Render JavaScript in isolated Chromium before diffing (45 sats).")

    @field_validator("ignore_noise", "render_js", mode="before")
    @classmethod
    def _strict_diff_bools(cls, value: Any) -> Any:
        if not isinstance(value, bool):
            raise ValueError("ignore_noise and render_js must be JSON booleans.")
        return value


class DiffRequest(_DiffFieldsMixin):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "url": "https://example.com/pricing",
                    "baseline_sha256": "0" * 64,
                    "baseline_markdown": "# Old pricing\nStarter plan: $9/month",
                    "ignore_noise": True,
                    "render_js": False,
                }
            ]
        },
    )

    ignore_noise: bool = Field(default=True, description="Filter dynamic noise before comparison (default true for /v1/diff).")
    render_js: bool = Field(default=False, description="Render JavaScript in isolated Chromium before diffing (45 sats).")

    @field_validator("ignore_noise", "render_js", mode="before")
    @classmethod
    def _strict_diff_bools(cls, value: Any) -> Any:
        if not isinstance(value, bool):
            raise ValueError("ignore_noise and render_js must be JSON booleans.")
        return value


class LlmsAuditRequest(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {"url": "https://example.com", "share": False}
            ]
        },
    )

    url: str = Field(
        ...,
        min_length=8,
        max_length=2048,
        description="Public http:// or https:// URL on the standard port (80 or 443).",
    )
    share: bool = Field(
        default=False,
        description="Store a public read-only AI-readiness report at GET /report/{report_id}.",
    )

    @field_validator("url", mode="before")
    @classmethod
    def _strip_url(cls, value: Any) -> Any:
        if isinstance(value, str):
            _reject_control_chars(value, "The URL")
            return value.strip()
        return value

    @field_validator("share", mode="before")
    @classmethod
    def _strict_share(cls, value: Any) -> Any:
        if not isinstance(value, bool):
            raise ValueError("share must be a JSON boolean.")
        return value


class StructuredExtractResponse(BaseModel):
    requested_url: str
    url: str = Field(description="Final URL after redirects.")
    title: str | None = Field(default=None)
    render_js: bool = Field(description="Whether the isolated JS renderer supplied the HTML.")
    fields: dict[str, Any] = Field(description="Extracted values that matched the requested schema.")
    missing_fields: list[str] = Field(description="Schema fields that could not be extracted with the requested type.")
    sources: dict[str, str] = Field(description="Which evidence layer supplied each extracted field.")
    content_sha256: str = Field(description="SHA-256 of the fetched or rendered source HTML.")
    fetched_at_utc: str
    word_count: int = Field(ge=0)


class DiffMonitorResponse(BaseModel):
    requested_url: str
    url: str = Field(description="Final URL after redirects.")
    title: str | None = Field(default=None)
    changed: bool = Field(description="True when current markdown differs from the baseline snapshot or hash.")
    hash_matched: bool = Field(description="True when the baseline hash equals current_sha256.")
    previous_sha256: str | None = Field(default=None)
    baseline_sha256: str | None = Field(default=None)
    current_sha256: str = Field(description="SHA-256 of the current raw clean markdown.")
    canonical_sha256: str | None = Field(
        default=None, description="SHA-256 of the canonicalized clean markdown used for deterministic hashing and diffing."
    )
    baseline_canonical_sha256: str | None = Field(
        default=None, description="SHA-256 of the canonicalized baseline markdown when baseline_markdown is supplied."
    )
    content_sha256: str = Field(description="SHA-256 of the fetched source HTML.")
    fetched_at_utc: str
    added_lines: list[str] = Field(description="Added lines from the unified diff, capped at 200 total diff lines.")
    removed_lines: list[str] = Field(description="Removed lines from the unified diff, capped at 200 total diff lines.")
    added_count: int = Field(ge=0)
    removed_count: int = Field(ge=0)
    change_ratio: float = Field(ge=0.0, le=1.0, description="SequenceMatcher similarity ratio between baseline and current lines.")
    diff_truncated: bool = Field(description="True when more than 200 diff lines were available.")
    word_count: int = Field(ge=0)
    cache_hint: str = Field(description="Stateless recomputation hint for the next diff call.")
    baseline_state: str = Field(default="missing", description="missing, hash_only or provided.")
    baseline_sha256_matched: bool | None = Field(default=None)
    ignore_noise: bool = Field(default=False, description="True when deterministic dynamic-noise filtering was applied.")
    render_js: bool = Field(default=False, description="True when isolated Chromium rendered the page.")
    added_sections: list[str] = Field(default_factory=list, description="Section headings present only in the current page.")
    removed_sections: list[str] = Field(default_factory=list, description="Section headings present only in the baseline.")
    changed_sections: list[str] = Field(default_factory=list, description="Sections present on both sides with changed content.")
    numeric_changes: list[dict[str, Any]] = Field(
        default_factory=list, description="Structured numeric and price changes between baseline and current markdown."
    )


class LlmsAuditResponse(BaseModel):
    requested_url: str
    url: str = Field(description="Final URL after redirects of the audited root page.")
    final_url: str = Field(description="Final URL after redirects.")
    title: str | None = Field(default=None)
    ai_readiness_score: int = Field(ge=0, le=100, description="Deterministic weighted AI-readiness score (0-100).")
    checks: dict[str, Any] = Field(description="Weighted checks with passed, weight, score and detail.")
    recommendations: list[str] = Field(description="Concrete prioritized remediation steps.")
    summary: str
    content_sha256: str = Field(description="SHA-256 of the audited root HTML.")
    fetched_at_utc: str
    report_id: str | None = Field(default=None)
    report_url: str | None = Field(default=None)
    expires_at: str | None = Field(default=None)
    share: dict[str, Any] | bool = Field(default=False)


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
    solution: str = Field(..., min_length=10, max_length=FIX_SOLUTION_MAX_CHARS)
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
    observation_attestation: dict[str, Any] | None = Field(
        default=None, description="Signed Web Proof Oracle observation attestation to verify and bind to this escrow."
    )
    expected_url: str | None = Field(
        default=None, min_length=8, max_length=2048, description="Optional URL to verify against the attestation url_commitment."
    )
    expected_content_sha256: str | None = Field(
        default=None, pattern=r"^[0-9a-f]{64}$", description="Optional expected SHA-256 of observed content."
    )

    @field_validator("expected_url", mode="before")
    @classmethod
    def _clean_escrow_expected_url(cls, value: Any) -> Any:
        if value is None:
            return None
        if isinstance(value, str):
            _reject_control_chars(value, "The expected_url")
            return value.strip()
        return value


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
    pubkey: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    signature: str | None = Field(default=None, pattern=r"^[0-9a-f]{128}$")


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


_NPUB_RE = "^npub1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{58}$"
_HEX64_RE = r"^[0-9a-f]{64}$"
_HEX128_RE = r"^[0-9a-f]{128}$"


class PipelineRequest(BaseModel):
    """One paid call that runs a full SatFetch workflow."""

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {"mode": "domain_deep_dive", "domain": "example.com"},
                {"mode": "research_brief", "query": "lightning network payments for ai agents"},
            ]
        },
    )

    mode: Literal["domain_deep_dive", "research_brief"]
    domain: str | None = Field(default=None, min_length=1, max_length=253)
    url: str | None = Field(default=None, min_length=8, max_length=2048)
    query: str | None = Field(default=None, min_length=1, max_length=200)

    @field_validator("domain", "url", "query", mode="before")
    @classmethod
    def _strip_pipeline_text(cls, value: Any, info: Any) -> Any:
        if value is None:
            return None
        if isinstance(value, str):
            _reject_control_chars(value, f"The {info.field_name}")
            return value.strip()
        return value

    @model_validator(mode="after")
    def _check_pipeline_fields(self) -> "PipelineRequest":
        if self.mode == "domain_deep_dive":
            if (self.domain is None) == (self.url is None):
                raise ValueError("domain_deep_dive needs exactly one of domain or url.")
            if self.query is not None:
                raise ValueError("query is only valid for research_brief.")
        else:
            if not self.query:
                raise ValueError("research_brief requires a query.")
            if self.domain is not None or self.url is not None:
                raise ValueError("domain and url are only valid for domain_deep_dive.")
        return self


class WatchRequest(BaseModel):
    """Register a public https:// URL for 6-hourly HTTP, content and TLS checks."""

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={"examples": [{"url": "https://example.com", "duration": "7d", "notify": "none"}]},
    )

    url: str = Field(..., min_length=8, max_length=2048)
    duration: Literal["7d", "30d"] = "7d"
    notify: Literal["none", "webhook", "nostr_dm"] = "none"
    webhook_url: str | None = Field(default=None, min_length=8, max_length=2048)
    nostr_npub: str | None = Field(default=None, min_length=63, max_length=63)

    @field_validator("url", "webhook_url", "nostr_npub", mode="before")
    @classmethod
    def _strip_watch_text(cls, value: Any, info: Any) -> Any:
        if value is None:
            return None
        if isinstance(value, str):
            _reject_control_chars(value, f"The {info.field_name.replace('_', ' ')}")
            return value.strip()
        return value

    @model_validator(mode="after")
    def _check_watch_notify(self) -> "WatchRequest":
        if self.notify == "webhook":
            if not self.webhook_url:
                raise ValueError("notify=webhook requires webhook_url.")
            if self.nostr_npub is not None:
                raise ValueError("Set only one notification target.")
        elif self.notify == "nostr_dm":
            if not self.nostr_npub:
                raise ValueError("notify=nostr_dm requires nostr_npub.")
            if self.nostr_npub.startswith("npub1") is False or not all(
                ch in "qpzry9x8gf2tvdw0s3jn54khce6mua7l" for ch in self.nostr_npub[5:]
            ):
                raise ValueError("nostr_npub must be a strict npub1... Bech32 string.")
            if self.webhook_url is not None:
                raise ValueError("Set only one notification target.")
        else:
            if self.webhook_url is not None or self.nostr_npub is not None:
                raise ValueError("webhook_url and nostr_npub need notify=webhook or notify=nostr_dm.")
        return self


class BatchMarkdownRequest(_CompactionFieldsMixin):
    """Extract clean Markdown for up to 5 public URLs."""

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={"examples": [{"urls": ["https://example.com", "https://example.org"]}]},
    )

    urls: list[str] = Field(..., min_length=1, max_length=5)

    @field_validator("urls", mode="before")
    @classmethod
    def _strip_batch_urls(cls, value: Any) -> Any:
        if isinstance(value, list):
            cleaned: list[Any] = []
            for item in value:
                if isinstance(item, str):
                    _reject_control_chars(item, "Each URL")
                    cleaned.append(item.strip())
                else:
                    cleaned.append(item)
            return cleaned
        return value

    @field_validator("urls")
    @classmethod
    def _check_batch_lengths(cls, value: list[str]) -> list[str]:
        for item in value:
            if len(item) < 8 or len(item) > 2048:
                raise ValueError("Each URL must be 8-2048 characters.")
        return value


class UrlSafetyRequest(BaseModel):
    """Free URL safety pre-check with a proof-of-work gate."""

    model_config = ConfigDict(extra="forbid")

    url: str = Field(..., min_length=8, max_length=2048)
    pow_challenge: str = Field(..., min_length=16, max_length=512)
    pow_nonce: str = Field(..., min_length=1, max_length=128)

    @field_validator("url", "pow_challenge", "pow_nonce", mode="before")
    @classmethod
    def _strip_safety_text(cls, value: Any, info: Any) -> Any:
        if isinstance(value, str):
            _reject_control_chars(value, f"The {info.field_name.replace('_', ' ')}")
            return value.strip()
        return value


class BountyClaimRequest(BaseModel):
    """Claim the Level 1 self-sustenance bounty as the verified payer of a receipt."""

    model_config = ConfigDict(extra="forbid")

    npub: str = Field(..., pattern=_NPUB_RE)
    pubkey: str | None = Field(default=None, pattern=_HEX64_RE)
    receipt_id: str = Field(..., min_length=8, max_length=128)
    payment_proof: str = Field(
        ...,
        min_length=1,
        max_length=1024,
        description=(
            "Proof of payment ownership: Lightning preimage (64 hex), a valid "
            "L402 <macaroon>:<preimage> token, or for x402 receipts an EIP-191 personal_sign "
            "signature from the on-chain payer over satfetch-x402-owner:{receipt_id}:{tx_hash}:{npub} "
            "as evm_sig:0x<130_hex> or JSON {\"tx_hash\":\"0x...\",\"signature\":\"0x...\"}."
        ),
    )
    timestamp: int | None = Field(default=None, ge=1_700_000_000, le=4_102_444_800)
    signature: str = Field(..., pattern=_HEX128_RE)

    @field_validator("payment_proof", mode="before")
    @classmethod
    def _clean_payment_proof(cls, value: Any) -> Any:
        if isinstance(value, str):
            _reject_control_chars(value, "The payment proof")
            return value.strip()
        return value


class AttestationDiffRequest(BaseModel):
    """Request for the paid proof-layer diff against a ledger attestation."""

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "url": "https://example.com/pricing",
                    "baseline_attestation_id": "0" * 16,
                    "ignore_noise": True,
                    "render_js": False,
                }
            ]
        },
    )

    url: str = Field(..., min_length=8, max_length=2048)
    baseline_attestation_id: str = Field(..., pattern=r"^[0-9a-f]{16}$")
    baseline_markdown: str | None = Field(default=None, max_length=100_000)
    ignore_noise: bool = Field(default=True)
    render_js: bool = Field(default=False)

    @field_validator("url", mode="before")
    @classmethod
    def _strip_url(cls, value: Any) -> Any:
        if isinstance(value, str):
            _reject_control_chars(value, "The URL")
            return value.strip()
        return value

    @field_validator("baseline_markdown", mode="after")
    @classmethod
    def _validate_baseline_markdown(cls, value: str | None) -> str | None:
        if value is not None and "\x00" in value:
            raise ValueError("baseline_markdown must not contain NUL characters.")
        return value

    @field_validator("ignore_noise", "render_js", mode="before")
    @classmethod
    def _strict_bools(cls, value: Any) -> Any:
        if not isinstance(value, bool):
            raise ValueError("ignore_noise and render_js must be JSON booleans.")
        return value


class FactVerifyRequest(BaseModel):
    """Request for deterministic fact-claim verification."""

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "url": "https://example.com/pricing",
                    "claims": ["The Pro plan costs $19 per month."],
                    "render_js": False,
                }
            ]
        },
    )

    url: str = Field(..., min_length=8, max_length=2048)
    claims: list[str] = Field(..., min_length=1, max_length=10)
    render_js: bool = Field(default=False)

    @field_validator("url", mode="before")
    @classmethod
    def _strip_url(cls, value: Any) -> Any:
        if isinstance(value, str):
            _reject_control_chars(value, "The URL")
            return value.strip()
        return value

    @field_validator("claims", mode="before")
    @classmethod
    def _clean_claims(cls, value: Any) -> Any:
        if not isinstance(value, list):
            return value
        cleaned: list[Any] = []
        for item in value:
            if isinstance(item, str):
                _reject_control_chars(item, "Each claim")
                cleaned.append(item.strip())
            else:
                cleaned.append(item)
        return cleaned

    @field_validator("claims")
    @classmethod
    def _validate_claims(cls, value: list[str]) -> list[str]:
        if len(value) > 10:
            raise ValueError("claims may contain at most 10 items.")
        for claim in value:
            if not isinstance(claim, str) or not claim.strip():
                raise ValueError("Each claim must be a non-empty string.")
            if len(claim) > 300:
                raise ValueError("Each claim must be at most 300 characters.")
        return value

    @field_validator("render_js", mode="before")
    @classmethod
    def _strict_render_js(cls, value: Any) -> Any:
        if not isinstance(value, bool):
            raise ValueError("render_js must be a JSON boolean.")
        return value


class PrepaidDelegateRequest(BaseModel):
    """Request for minting a bounded child prepaid sub-token."""

    model_config = ConfigDict(extra="forbid")

    max_sats: int = Field(..., strict=True, ge=10, le=5000)
    ttl_seconds: int = Field(default=3600, strict=True, ge=60, le=86400)
    allowed_endpoints: list[str] | None = Field(default=None, max_length=50)
    allowed_domains: list[str] | None = Field(default=None, max_length=50)

    @field_validator("allowed_endpoints", mode="before")
    @classmethod
    def _clean_endpoints(cls, value: Any) -> Any:
        if value is None or not isinstance(value, list):
            return value
        cleaned: list[str] = []
        for item in value:
            if not isinstance(item, str):
                return value
            endpoint = item.strip()
            if not endpoint.startswith("/v1/") or len(endpoint) > 128:
                raise ValueError("allowed_endpoints entries must be /v1/... paths.")
            if any(ch.isspace() or ord(ch) < 32 for ch in endpoint) or ".." in endpoint or "?" in endpoint or "#" in endpoint:
                raise ValueError("allowed_endpoints entries must be clean /v1/... paths.")
            if endpoint not in cleaned:
                cleaned.append(endpoint)
        if len(cleaned) > 50:
            raise ValueError("allowed_endpoints may contain at most 50 entries.")
        return cleaned

    @field_validator("allowed_domains", mode="before")
    @classmethod
    def _clean_domains(cls, value: Any) -> Any:
        if value is None or not isinstance(value, list):
            return value
        cleaned: list[str] = []
        for item in value:
            if not isinstance(item, str):
                return value
            _reject_control_chars(item, "Each allowed domain")
            domain = item.strip().lower().rstrip(".")
            if not domain or len(domain) > 253:
                raise ValueError("allowed_domains entries must be 1-253 characters.")
            if "/" in domain or "://" in domain or any(ch.isspace() for ch in domain):
                raise ValueError("allowed_domains entries must be bare domain names.")
            if domain not in cleaned:
                cleaned.append(domain)
        if len(cleaned) > 50:
            raise ValueError("allowed_domains may contain at most 50 entries.")
        return cleaned


class PrepaidDelegateRevokeRequest(BaseModel):
    """Request for revoking a delegated child token and returning unused sats."""

    model_config = ConfigDict(extra="forbid")

    child_payment_id: str | None = Field(default=None, pattern=r"^[0-9a-f]{32}$")
    authorization: str | None = Field(default=None, max_length=4096)


class LlmsGenerateRequest(BaseModel):
    """Request for the paid site-wide llms.txt and agent.json generator."""

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={"examples": [{"url": "https://example.com"}]},
    )

    url: str = Field(..., min_length=8, max_length=2048)

    @field_validator("url", mode="before")
    @classmethod
    def _strip_url(cls, value: Any) -> Any:
        if isinstance(value, str):
            _reject_control_chars(value, "The URL")
            return value.strip()
        return value


class SiteMapExtractRequest(BaseModel):
    """Request for the zero-config same-origin documentation mapper."""

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "url": "https://docs.example.com",
                    "max_pages": 8,
                    "max_tokens_per_page": 1500,
                    "focus_query": "authentication api",
                }
            ]
        },
    )

    url: str = Field(..., min_length=8, max_length=2048)
    max_pages: int = Field(default=6, strict=True, ge=1, le=10)
    max_tokens_per_page: int | None = Field(default=None, strict=True, ge=250, le=16_000)
    focus_query: str | None = Field(default=None, max_length=256)

    @field_validator("url", mode="before")
    @classmethod
    def _strip_url(cls, value: Any) -> Any:
        if isinstance(value, str):
            _reject_control_chars(value, "The URL")
            return value.strip()
        return value

    @field_validator("focus_query", mode="before")
    @classmethod
    def _strip_focus_query(cls, value: Any) -> Any:
        if value is None:
            return None
        if isinstance(value, str):
            _reject_control_chars(value, "The focus_query")
            return value.strip()
        return value


class PriceWatchRequest(BaseModel):
    """Request for deterministic price, offer and stock change monitoring."""

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "url": "https://example.com/pricing",
                    "baseline_sha256": "0" * 64,
                    "baseline_attestation_id": "0" * 16,
                    "baseline_markdown": "# Pricing\nPro plan costs $19 per month.",
                    "render_js": False,
                }
            ]
        },
    )

    url: str = Field(..., min_length=8, max_length=2048)
    baseline_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    baseline_attestation_id: str | None = Field(default=None, pattern=r"^[0-9a-f]{16}$")
    baseline_markdown: str | None = Field(default=None, max_length=100_000)
    render_js: bool = Field(default=False)

    @field_validator("url", mode="before")
    @classmethod
    def _strip_url(cls, value: Any) -> Any:
        if isinstance(value, str):
            _reject_control_chars(value, "The URL")
            return value.strip()
        return value

    @field_validator("baseline_sha256", "baseline_attestation_id", mode="before")
    @classmethod
    def _strip_optional_hex(cls, value: Any) -> Any:
        if isinstance(value, str):
            return value.strip().lower()
        return value

    @field_validator("baseline_markdown", mode="after")
    @classmethod
    def _validate_baseline_markdown(cls, value: str | None) -> str | None:
        if value is not None and "\x00" in value:
            raise ValueError("baseline_markdown must not contain NUL characters.")
        return value

    @field_validator("render_js", mode="before")
    @classmethod
    def _strict_render_js(cls, value: Any) -> Any:
        if not isinstance(value, bool):
            raise ValueError("render_js must be a JSON boolean.")
        return value


class WebhookBoxRequest(BaseModel):
    """Optional HMAC verification settings when creating a disposable webhook box."""

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [{"hmac_secret": "shared-secret", "hmac_header": "x-hub-signature-256"}]
        },
    )

    hmac_secret: str | None = Field(default=None, min_length=1, max_length=256)
    hmac_header: str | None = Field(default=None, min_length=1, max_length=64)

    @field_validator("hmac_secret", mode="before")
    @classmethod
    def _clean_hmac_secret(cls, value: Any) -> Any:
        if value is None:
            return None
        if isinstance(value, str):
            _reject_control_chars(value, "The hmac_secret")
            return value
        return value

    @field_validator("hmac_header", mode="before")
    @classmethod
    def _clean_hmac_header(cls, value: Any) -> Any:
        if value is None:
            return None
        if isinstance(value, str):
            cleaned = value.strip().lower()
            if not cleaned or not all(ch.isalnum() or ch == "-" for ch in cleaned):
                raise ValueError("hmac_header must contain only letters, digits and hyphens.")
            return cleaned
        return value

    @model_validator(mode="after")
    def _check_hmac_pair(self) -> "WebhookBoxRequest":
        if self.hmac_header is not None and self.hmac_secret is None:
            raise ValueError("hmac_header requires hmac_secret.")
        if self.hmac_secret is not None and self.hmac_header is None:
            self.hmac_header = "x-hub-signature-256"
        return self


class TableExtractRequest(BaseModel):
    """Request for deterministic bounded HTML table extraction."""

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [{"url": "https://example.com/pricing", "render_js": False, "max_tables": 10}]
        },
    )

    url: str = Field(..., min_length=8, max_length=2048)
    render_js: bool = Field(default=False)
    max_tables: int = Field(default=10, strict=True, ge=1, le=20)

    @field_validator("url", mode="before")
    @classmethod
    def _strip_url(cls, value: Any) -> Any:
        if isinstance(value, str):
            _reject_control_chars(value, "The URL")
            return value.strip()
        return value

    @field_validator("render_js", mode="before")
    @classmethod
    def _strict_render_js(cls, value: Any) -> Any:
        if not isinstance(value, bool):
            raise ValueError("render_js must be a JSON boolean.")
        return value


class WorkflowStep(BaseModel):
    """One step in a multi-step workflow."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(..., pattern=r"^[A-Za-z][A-Za-z0-9_-]{0,31}$")
    tool: str = Field(..., min_length=1, max_length=64)
    input: dict[str, Any] = Field(default_factory=dict)

    @field_validator("tool", mode="before")
    @classmethod
    def _clean_tool(cls, value: Any) -> Any:
        return value.strip().lower() if isinstance(value, str) else value


class WorkflowRequest(BaseModel):
    """Request for the sequential multi-step workflow composer."""

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "steps": [
                        {"id": "s1", "tool": "web_search", "input": {"query": "bitcoin lightning l402"}},
                        {
                            "id": "s2",
                            "tool": "fact_verify",
                            "input": {"url": "$s1.results[0].url", "claims": ["Lightning payments settle instantly."]},
                        },
                    ]
                }
            ]
        },
    )

    steps: list[WorkflowStep] = Field(..., min_length=2, max_length=4)

    @model_validator(mode="after")
    def _validate_steps(self) -> "WorkflowRequest":
        from .catalog import WORKFLOW_TOOL_ALLOWLIST

        seen: set[str] = set()
        allowed = set(WORKFLOW_TOOL_ALLOWLIST)
        for index, step in enumerate(self.steps):
            if step.id in seen:
                raise ValueError(f"Workflow step ids must be unique: {step.id}.")
            seen.add(step.id)
            if step.tool in ("workflow", "marketplace") or step.tool.startswith(("/v1/workflow", "/v1/marketplace")):
                raise ValueError("Nested workflow or marketplace calls are not allowed.")
            if step.tool not in allowed:
                raise ValueError(
                    f"Tool {step.tool!r} is not allowlisted; allowed tools: "
                    + ", ".join(WORKFLOW_TOOL_ALLOWLIST)
                )
            if not isinstance(step.input, dict):
                raise ValueError("Each workflow step input must be a JSON object.")
            prior_ids = {item.id for item in self.steps[:index]}
            _validate_workflow_references(step.input, prior_ids)
        return self


def _validate_workflow_references(value: Any, prior_ids: set[str], depth: int = 0) -> None:
    if depth > 12:
        raise ValueError("Workflow step input is too deeply nested.")
    if isinstance(value, str):
        from .workflow_service import validate_workflow_template_string

        validate_workflow_template_string(value, prior_ids)
        return
    if isinstance(value, list):
        if len(value) > 100:
            raise ValueError("Workflow step lists may contain at most 100 items.")
        for item in value:
            _validate_workflow_references(item, prior_ids, depth + 1)
        return
    if isinstance(value, dict):
        if len(value) > 50:
            raise ValueError("Workflow step objects may contain at most 50 keys.")
        for item in value.values():
            _validate_workflow_references(item, prior_ids, depth + 1)


class EmptyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

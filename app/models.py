"""Pydantic request and response models (also used for OpenAPI generation)."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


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
        return value.strip() if isinstance(value, str) else value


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
        return value.strip() if isinstance(value, str) else value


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
    json_ld: list[Any] = Field(description="All valid application/ld+json blocks, parsed as JSON.")
    external_links: list[ExternalLink] = Field(
        description="Every anchor whose host differs from the page host (a leading www. is ignored)."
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

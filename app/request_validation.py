"""Shared request validation helpers for the paywall and the API layer.

The L402 middleware validates paid request bodies before a token is redeemed, so a
client that sends invalid input does not lose its token. The FastAPI validation
handler reuses the same error payload builder for responses produced after the
paywall.
"""

from __future__ import annotations

import json
import math
from typing import Any

from pydantic import BaseModel, ConfigDict

from .bounded_json import MAX_JSON_BYTES, MAX_JSON_DEPTH, BoundedJSONError, loads_bounded
from dataclasses import replace

from .catalog import (
    ATTESTATION_DIFF_PATH,
    ATTESTATION_DIFF_PRICE_SATS,
    ATTESTATION_DIFF_RENDER_JS_PRICE_SATS,
    CLEAN_MARKDOWN_SCHEMA_PRICE_SATS,
    DIFF_MONITOR_PATH,
    DIFF_PATH,
    FACT_VERIFY_PATH,
    FACT_VERIFY_PRICE_SATS,
    FACT_VERIFY_RENDER_JS_PRICE_SATS,
    LLMS_GENERATE_PATH,
    PRICE_WATCH_PATH,
    PRICE_WATCH_PRICE_SATS,
    PRICE_WATCH_RENDER_JS_PRICE_SATS,
    SITE_MAP_EXTRACT_PATH,
    PDF_TO_MARKDOWN_PATH,
    PIPELINE_PATH,
    PIPELINE_PRICES,
    SEMANTIC_DIFF_PRICE_SATS,
    SEMANTIC_DIFF_RENDER_JS_PRICE_SATS,
    WATCH_PATH,
    WATCH_PRICES,
    EndpointSpec,
)
from .dns_ssl_service import validate_domain
from .errors import InvalidURLError, PayloadTooLargeError
from .marketplace import MARKETPLACE_MAX_REQUEST_BYTES
from .security import ensure_not_self_host, parse_and_validate_url, validate_target
from .models import (
    AgentReputationRequest,
    AttestationDiffRequest,
    BatchMarkdownRequest,
    CleanMarkdownRequest,
    DiffRequest,
    DomainRequest,
    PdfToMarkdownRequest,
    PipelineRequest,
    WatchRequest,
    FixLookupRequest,
    MarketplaceCallRequest,
    MarketplaceRegisterRequest,
    DiffMonitorRequest,
    FactVerifyRequest,
    LlmsAuditRequest,
    LlmsGenerateRequest,
    PriceWatchRequest,
    SiteMapExtractRequest,
    RenderExtractRequest,
    ScreenshotPdfRequest,
    StructuredExtractRequest,
    TopupRequest,
    UrlRequest,
    VaultPutRequest,
    WebSearchRequest,
)


class _EmptyObjectRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")


def _json_safe(value: Any) -> Any:
    """Make validation details safe for UTF-8 JSON (lone surrogates, NaN/Infinity)."""
    if isinstance(value, str):
        try:
            value.encode("utf-8")
        except UnicodeEncodeError:
            return value.encode("utf-8", errors="replace").decode("utf-8")
        return value
    if isinstance(value, float) and not math.isfinite(value):
        return str(value)
    if isinstance(value, dict):
        return {_json_safe(key): _json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(item) for item in value]
    return value


def validation_error_payload(exc: Any, *, prefix_body: bool = False) -> dict[str, Any]:
    """Build the machine-readable 422 payload from a Pydantic/FastAPI validation error.

    Set prefix_body=True when validating a raw request body outside FastAPI so the
    error locations match FastAPI's (``["body", ...]``).
    """
    details: list[dict[str, Any]] = []
    for error in exc.errors():
        location = list(error.get("loc", []))
        if prefix_body:
            location = ["body", *location]
        item: dict[str, Any] = {
            "type": error.get("type", "value_error"),
            "loc": location,
            "msg": error.get("msg", "Invalid value."),
        }
        input_value = error.get("input")
        if input_value is None or isinstance(input_value, (str, int, float, bool)):
            if len(str(input_value)) <= 200:
                item["input"] = input_value
        details.append(item)
    return _json_safe(
        {
            "error": "validation_error",
            "message": "Request validation failed.",
            "details": details,
        }
    )


def _check_semantics(
    spec: EndpointSpec,
    parsed: UrlRequest | DomainRequest | RenderExtractRequest | WebSearchRequest | TopupRequest,
) -> None:
    if spec.input_field == "url" and isinstance(parsed, UrlRequest):
        parse_and_validate_url(parsed.url)
        return
    if spec.input_field == "domain" and isinstance(parsed, DomainRequest):
        validate_domain(parsed.domain)
        return
    if spec.input_field == "render" and isinstance(parsed, RenderExtractRequest):
        parse_and_validate_url(parsed.url)
        return
    if spec.input_field == "search" and isinstance(parsed, WebSearchRequest):
        return
    if spec.input_field == "amount_sats" and isinstance(parsed, TopupRequest):
        return
    raise ValueError(f"Endpoint {spec.path} has no request validator.")


class DuplicateJSONKeyError(ValueError):
    """The JSON request body contains the same object key more than once."""


def reject_duplicate_json_keys(body: bytes) -> None:
    """Reject duplicate keys, oversized JSON and excessive nesting before decoding."""
    try:
        loads_bounded(
            body,
            max_bytes=MAX_JSON_BYTES,
            max_depth=MAX_JSON_DEPTH,
            reject_duplicate_keys=True,
        )
    except BoundedJSONError as exc:
        if exc.reason == "duplicate_key":
            raise DuplicateJSONKeyError("Duplicate JSON keys are not allowed.") from exc
        if exc.reason == "invalid_json":
            # Malformed JSON is reported by Pydantic's normal 422 validation path.
            return
        raise


def prevalidate_paid_request(spec: EndpointSpec, body: bytes) -> None:
    """Validate a raw JSON request body for a paid endpoint before token redemption.

    Raises pydantic.ValidationError for malformed JSON or schema violations and
    AppError subclasses (InvalidURLError, SSRFBlockedError, InvalidDomainError) for
    invalid or blocked targets. No network access is performed here.
    """
    if spec.input_field == "webhook_box" and not body.strip():
        return
    try:
        loads_bounded(body, max_bytes=MAX_JSON_BYTES, max_depth=MAX_JSON_DEPTH)
    except BoundedJSONError as exc:
        # Malformed syntax and invalid constants keep the existing 422 validation path.
        if exc.reason not in ("invalid_json", "invalid_constant"):
            raise
    if spec.path == "/v1/clean-markdown":
        parsed_clean = CleanMarkdownRequest.model_validate_json(body)
        parse_and_validate_url(parsed_clean.url)
        return
    if spec.path == PDF_TO_MARKDOWN_PATH:
        parsed_pdf = PdfToMarkdownRequest.model_validate_json(body)
        parse_and_validate_url(parsed_pdf.url)
        return
    if spec.path == DIFF_PATH:
        parsed_diff_new = DiffRequest.model_validate_json(body)
        parse_and_validate_url(parsed_diff_new.url)
        return
    if spec.input_field == "url":
        _check_semantics(spec, UrlRequest.model_validate_json(body))
        return
    if spec.input_field == "domain":
        _check_semantics(spec, DomainRequest.model_validate_json(body))
        return
    if spec.input_field == "render":
        _check_semantics(spec, RenderExtractRequest.model_validate_json(body))
        return
    if spec.input_field == "structured_extract":
        parsed_structured = StructuredExtractRequest.model_validate_json(body)
        parse_and_validate_url(parsed_structured.url)
        return
    if spec.input_field == "diff_monitor":
        parsed_diff = DiffMonitorRequest.model_validate_json(body)
        parse_and_validate_url(parsed_diff.url)
        return
    if spec.input_field == "llms_audit":
        parsed_llms = LlmsAuditRequest.model_validate_json(body)
        parse_and_validate_url(parsed_llms.url)
        return
    if spec.path == ATTESTATION_DIFF_PATH or spec.input_field == "attestation_diff":
        parsed_attestation_diff = AttestationDiffRequest.model_validate_json(body)
        parse_and_validate_url(parsed_attestation_diff.url)
        return
    if spec.path == FACT_VERIFY_PATH or spec.input_field == "fact_verify":
        parsed_fact = FactVerifyRequest.model_validate_json(body)
        parse_and_validate_url(parsed_fact.url)
        return
    if spec.path == LLMS_GENERATE_PATH or spec.input_field == "llms_generate":
        parsed_llms_generate = LlmsGenerateRequest.model_validate_json(body)
        parse_and_validate_url(parsed_llms_generate.url)
        return
    if spec.path == SITE_MAP_EXTRACT_PATH or spec.input_field == "site_map_extract":
        parsed_site_map = SiteMapExtractRequest.model_validate_json(body)
        parse_and_validate_url(parsed_site_map.url)
        return
    if spec.path == PRICE_WATCH_PATH or spec.input_field == "price_watch":
        parsed_price_watch = PriceWatchRequest.model_validate_json(body)
        parse_and_validate_url(parsed_price_watch.url)
        return
    if spec.input_field == "search":
        _check_semantics(spec, WebSearchRequest.model_validate_json(body))
        return
    if spec.input_field == "amount_sats":
        _check_semantics(spec, TopupRequest.model_validate_json(body))
        return
    if spec.input_field == "screenshot":
        parsed_screenshot = ScreenshotPdfRequest.model_validate_json(body)
        parse_and_validate_url(parsed_screenshot.url)
        return
    if spec.input_field == "webhook_box":
        if body.strip():
            _EmptyObjectRequest.model_validate_json(body)
        return
    if spec.input_field == "fix_lookup":
        FixLookupRequest.model_validate_json(body)
        return
    if spec.input_field == "reputation":
        AgentReputationRequest.model_validate_json(body)
        return
    if spec.input_field == "vault_put":
        VaultPutRequest.model_validate_json(body)
        return
    if spec.input_field == "marketplace_register":
        parsed_register = MarketplaceRegisterRequest.model_validate_json(body)
        # The marketplace route applies its own self-target rejection with
        # rejection_reason=self_target after public-IP resolution.
        target = validate_target(parsed_register.target_url, block_self_host=False)
        if target.scheme != "https":
            raise InvalidURLError("Marketplace target_url must use https://.")
        return
    if spec.input_field == "marketplace_call":
        if len(body) > MARKETPLACE_MAX_REQUEST_BYTES:
            raise PayloadTooLargeError("Marketplace call payloads are limited to 65536 bytes.")
        MarketplaceCallRequest.model_validate_json(body)
        return
    if spec.input_field == "report_share":
        _check_semantics(_ReportShareSpecProxy, UrlRequest.model_validate_json(body))
        return
    if spec.input_field == "pipeline":
        parsed_pipeline = PipelineRequest.model_validate_json(body)
        if parsed_pipeline.mode == "domain_deep_dive":
            if parsed_pipeline.domain:
                _, ascii_domain = validate_domain(parsed_pipeline.domain)
                ensure_not_self_host(ascii_domain)
            else:
                parse_and_validate_url(parsed_pipeline.url or "")
        return
    if spec.input_field == "watch":
        parsed_watch = WatchRequest.model_validate_json(body)
        target = parse_and_validate_url(parsed_watch.url)
        if target.scheme != "https":
            raise InvalidURLError("Watch URLs must use https://.")
        if parsed_watch.notify == "webhook":
            hook = parse_and_validate_url(parsed_watch.webhook_url or "")
            if hook.scheme != "https":
                raise InvalidURLError("webhook_url must use https://.")
        return
    if spec.input_field == "batch":
        parsed_batch = BatchMarkdownRequest.model_validate_json(body)
        for item in parsed_batch.urls:
            parse_and_validate_url(item)
        return
    raise ValueError(f"Endpoint {spec.path} has no request validator.")


class _ReportShareSpecProxy:
    input_field = "url"


def resolve_priced_spec(spec: EndpointSpec, body: bytes) -> EndpointSpec:
    """Clone a dynamic-price endpoint spec with the price selected by the request body."""
    if spec.path == PIPELINE_PATH:
        parsed = PipelineRequest.model_validate_json(body)
        price = PIPELINE_PRICES[parsed.mode]
        return replace(spec, price_sats=price, name=f"{spec.name} ({parsed.mode})")
    if spec.path == WATCH_PATH:
        parsed_watch = WatchRequest.model_validate_json(body)
        price = WATCH_PRICES[parsed_watch.duration]
        return replace(spec, price_sats=price, name=f"{spec.name} ({parsed_watch.duration})")
    if spec.path == "/v1/clean-markdown":
        parsed_clean = CleanMarkdownRequest.model_validate_json(body)
        if parsed_clean.schema_ is not None:
            return replace(
                spec,
                price_sats=CLEAN_MARKDOWN_SCHEMA_PRICE_SATS,
                name=f"{spec.name} (schema)",
                paid_only=True,
            )
        return spec
    if spec.path == DIFF_PATH:
        parsed_diff = DiffRequest.model_validate_json(body)
        price = SEMANTIC_DIFF_RENDER_JS_PRICE_SATS if parsed_diff.render_js else SEMANTIC_DIFF_PRICE_SATS
        return replace(spec, price_sats=price, name=f"{spec.name} ({'render_js' if parsed_diff.render_js else 'static'})")
    if spec.path == DIFF_MONITOR_PATH:
        parsed_monitor = DiffMonitorRequest.model_validate_json(body)
        if parsed_monitor.render_js:
            return replace(spec, price_sats=SEMANTIC_DIFF_RENDER_JS_PRICE_SATS, name=f"{spec.name} (render_js)")
        return spec
    if spec.path == ATTESTATION_DIFF_PATH:
        parsed_attestation = AttestationDiffRequest.model_validate_json(body)
        price = (
            ATTESTATION_DIFF_RENDER_JS_PRICE_SATS
            if parsed_attestation.render_js
            else ATTESTATION_DIFF_PRICE_SATS
        )
        return replace(
            spec,
            price_sats=price,
            name=f"{spec.name} ({'render_js' if parsed_attestation.render_js else 'static'})",
            paid_only=True,
        )
    if spec.path == FACT_VERIFY_PATH:
        parsed_fact = FactVerifyRequest.model_validate_json(body)
        price = (
            FACT_VERIFY_RENDER_JS_PRICE_SATS
            if parsed_fact.render_js
            else FACT_VERIFY_PRICE_SATS
        )
        return replace(
            spec,
            price_sats=price,
            name=f"{spec.name} ({'render_js' if parsed_fact.render_js else 'static'})",
            paid_only=True,
        )
    if spec.path == PRICE_WATCH_PATH:
        parsed_price = PriceWatchRequest.model_validate_json(body)
        price = (
            PRICE_WATCH_RENDER_JS_PRICE_SATS
            if parsed_price.render_js
            else PRICE_WATCH_PRICE_SATS
        )
        return replace(
            spec,
            price_sats=price,
            name=f"{spec.name} ({'render_js' if parsed_price.render_js else 'static'})",
            paid_only=True,
        )
    return spec

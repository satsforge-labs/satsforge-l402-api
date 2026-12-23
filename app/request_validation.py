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

from .catalog import EndpointSpec
from .dns_ssl_service import validate_domain
from .models import DomainRequest, RenderExtractRequest, TopupRequest, UrlRequest, WebSearchRequest
from .security import parse_and_validate_url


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
    """Reject JSON objects with duplicate keys before Pydantic or FastAPI parses them."""

    def hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise DuplicateJSONKeyError("Duplicate JSON keys are not allowed.")
            result[key] = value
        return result

    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DuplicateJSONKeyError("The request body is not valid UTF-8 JSON.") from exc
    try:
        json.loads(text, object_pairs_hook=hook)
    except DuplicateJSONKeyError:
        raise
    except json.JSONDecodeError:
        # Malformed JSON is reported by Pydantic's normal 422 validation path.
        return


def prevalidate_paid_request(spec: EndpointSpec, body: bytes) -> None:
    """Validate a raw JSON request body for a paid endpoint before token redemption.

    Raises pydantic.ValidationError for malformed JSON or schema violations and
    AppError subclasses (InvalidURLError, SSRFBlockedError, InvalidDomainError) for
    invalid or blocked targets. No network access is performed here.
    """
    if spec.input_field == "url":
        _check_semantics(spec, UrlRequest.model_validate_json(body))
        return
    if spec.input_field == "domain":
        _check_semantics(spec, DomainRequest.model_validate_json(body))
        return
    if spec.input_field == "render":
        _check_semantics(spec, RenderExtractRequest.model_validate_json(body))
        return
    if spec.input_field == "search":
        _check_semantics(spec, WebSearchRequest.model_validate_json(body))
        return
    if spec.input_field == "amount_sats":
        _check_semantics(spec, TopupRequest.model_validate_json(body))
        return
    raise ValueError(f"Endpoint {spec.path} has no request validator.")


def prevalidate_paid_payload(spec: EndpointSpec, payload: Any) -> None:
    """Validate an already-parsed JSON payload (used by the MCP client before paying)."""
    if spec.input_field == "url":
        _check_semantics(spec, UrlRequest.model_validate(payload))
        return
    if spec.input_field == "domain":
        _check_semantics(spec, DomainRequest.model_validate(payload))
        return
    if spec.input_field == "render":
        _check_semantics(spec, RenderExtractRequest.model_validate(payload))
        return
    if spec.input_field == "search":
        _check_semantics(spec, WebSearchRequest.model_validate(payload))
        return
    if spec.input_field == "amount_sats":
        _check_semantics(spec, TopupRequest.model_validate(payload))
        return
    raise ValueError(f"Endpoint {spec.path} has no request validator.")

"""Central machine-readable error contract for /v1/* and /a2a JSON errors.

Every 4xx/5xx JSON response on the machine API carries:

- ``agent_instruction``: the exact next step for an LLM agent
- ``fault_source``: client_input | payment_required | target_site | satfetch_busy
- ``charged_sats``: always 0 on an error
- ``retryable``: whether the identical request can be retried
- ``working_example``: a valid request body for validation/schema errors
"""

from __future__ import annotations

import json
from typing import Any

from .bounded_json import BoundedJSONError, loads_bounded
from .catalog import ENDPOINTS_BY_PATH, HERO_TOPUP_SATS, TOPUP_PATH
from .config import BRAND_NAME

MAX_ERROR_BODY_BYTES = 262_144

FAULT_CLIENT_INPUT = "client_input"
FAULT_PAYMENT_REQUIRED = "payment_required"
FAULT_TARGET_SITE = "target_site"
FAULT_SATFETCH_BUSY = "satfetch_busy"

_AGENT_PATH_PREFIXES = ("/v1/", "/a2a", "/mcp")


def is_agent_error_path(path: str) -> bool:
    """Return True for machine-facing API paths covered by the error contract."""
    raw = str(path or "")
    return raw == "/v1" or any(raw.startswith(prefix) if prefix.endswith("/") else raw == prefix or raw.startswith(prefix + "/") for prefix in _AGENT_PATH_PREFIXES)


def payment_instruction(*, include_x402: bool = False) -> str:
    """Return the canonical next-step instruction for a payment challenge."""
    base = (
        "Pay the BOLT-11 invoice in 'invoice', then retry the same request once with header "
        "'Authorization: L402 <macaroon>:<preimage>' (single-use). For repeat calls, POST "
        f"{TOPUP_PATH} with {{\"amount_sats\": 500}} (525 sats, +5% bonus) or "
        "{\"amount_sats\": 5000} (5,500 sats, +10% bonus) to get a reusable prepaid L402 macaroon."
    )
    if include_x402:
        base += (
            " Or pay USDC on Base (eip155:8453) and send the confirmed tx_hash in the X-PAYMENT header."
        )
    return base


def _fault_source(status: int, payload: dict[str, Any]) -> str:
    error = str(payload.get("error") or "")
    if status in (401, 402):
        return FAULT_PAYMENT_REQUIRED
    if status in (429, 500, 503):
        return FAULT_SATFETCH_BUSY
    if status in (502, 504):
        return FAULT_TARGET_SITE
    if error in ("upstream_timeout", "upstream_too_large", "fetch_error", "target_unreachable"):
        return FAULT_TARGET_SITE
    if status >= 500:
        return FAULT_SATFETCH_BUSY
    return FAULT_CLIENT_INPUT


def _retryable(status: int, fault: str) -> bool:
    if fault == FAULT_PAYMENT_REQUIRED:
        return False
    if status == 429 or status >= 500:
        return True
    return False


def _instruction_for(status: int, payload: dict[str, Any], fault: str, *, x402: bool) -> str:
    if status == 402 or fault == FAULT_PAYMENT_REQUIRED:
        return payment_instruction(include_x402=x402)
    if fault == FAULT_TARGET_SITE:
        return (
            "The upstream target website failed or timed out. A failed paid call costs 0 sats. "
            "Retry once after a short delay, or try a different public URL."
        )
    if fault == FAULT_SATFETCH_BUSY:
        retry_after = payload.get("retry_after_seconds")
        suffix = f" after {int(retry_after)} seconds" if isinstance(retry_after, (int, float)) else " shortly"
        instruction = f"The service is busy. Retry the same request{suffix}."
        if status == 429:
            instruction += " Do not open new invoices in parallel."
        return instruction
    error = str(payload.get("error") or "invalid_request")
    if status == 404:
        return "Check the endpoint path and request fields, then send a corrected request with a valid body."
    if status in (400, 422):
        return (
            "Fix the request body to match 'working_example' and the endpoint schema, then retry. "
            "No sats were charged."
        )
    if status == 413:
        return "Send a smaller request body within the documented size limit, then retry."
    return f"Correct the input for error '{error}' and retry the request. No sats were charged."


def working_example_for(path: str, payload: dict[str, Any]) -> Any:
    """Return a valid example body for the endpoint that produced a schema error."""
    raw_path = str(path or "").split("?", 1)[0]
    had_body = isinstance(payload.get("working_example"), (dict, list))
    if had_body:
        return payload["working_example"]
    spec = ENDPOINTS_BY_PATH.get(raw_path)
    if spec is not None and isinstance(spec.input_example, dict):
        return dict(spec.input_example)
    if raw_path == TOPUP_PATH:
        return {"amount_sats": HERO_TOPUP_SATS}
    if raw_path.startswith("/v1/try/"):
        return {}
    return {"url": "https://example.com"}


def payment_required_body(raw: bytes) -> dict[str, Any] | None:
    """Best-effort parse of a JSON response body for error-field enrichment."""
    if not raw or len(raw) > MAX_ERROR_BODY_BYTES:
        return None
    try:
        payload = loads_bounded(raw, max_bytes=MAX_ERROR_BODY_BYTES, max_depth=24)
    except (BoundedJSONError, ValueError):
        return None
    return payload if isinstance(payload, dict) else None


def enrich_error_payload(
    payload: dict[str, Any],
    *,
    status: int,
    path: str,
    x402_enabled: bool = False,
) -> dict[str, Any]:
    """Return a copy of an error payload with the complete agent error contract."""
    enriched = dict(payload)
    fault = str(enriched.get("fault_source") or _fault_source(status, enriched))
    if fault not in (FAULT_CLIENT_INPUT, FAULT_PAYMENT_REQUIRED, FAULT_TARGET_SITE, FAULT_SATFETCH_BUSY):
        fault = FAULT_CLIENT_INPUT
    if status == 402 or status == 401:
        fault = FAULT_PAYMENT_REQUIRED
    is_validation = status in (400, 422) and (
        enriched.get("error") in ("validation_error", "invalid_json", "bad_request")
        or "details" in enriched
        or "loc" in enriched
    )
    example = working_example_for(path, enriched) if is_validation else enriched.get("working_example")
    instruction = str(enriched.get("agent_instruction") or "").strip()
    if not instruction:
        instruction = _instruction_for(status, enriched, fault, x402=x402_enabled)
    enriched["agent_instruction"] = instruction
    enriched["fault_source"] = fault
    enriched["charged_sats"] = 0
    enriched["retryable"] = bool(enriched.get("retryable")) if "retryable" in enriched else _retryable(status, fault)
    if is_validation and example is not None:
        enriched["working_example"] = example
    # A2A JSON-RPC errors carry their fields inside the nested error object as well.
    nested = enriched.get("error")
    if isinstance(nested, dict):
        nested = dict(nested)
        nested.setdefault("agent_instruction", instruction)
        nested.setdefault("fault_source", fault)
        nested.setdefault("charged_sats", 0)
        nested.setdefault("retryable", enriched["retryable"])
        if is_validation and example is not None:
            nested.setdefault("working_example", example)
        enriched["error"] = nested
    if is_validation and example is not None:
        enriched.setdefault("working_example", example)
    return enriched


class AgentErrorFieldsMiddleware:
    """ASGI middleware that enriches every /v1/*, /a2a and /mcp error JSON body."""

    def __init__(self, app: Any, *, x402_enabled: bool = False) -> None:
        self.app = app
        self._x402_enabled = bool(x402_enabled)

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http" or not is_agent_error_path(str(scope.get("path", ""))):
            await self.app(scope, receive, send)
            return
        path = str(scope.get("path", ""))
        start_message: dict[str, Any] | None = None
        chunks: list[bytes] = []
        total = 0
        passthrough = False

        async def send_wrapper(message: dict[str, Any]) -> None:
            nonlocal start_message, total, passthrough
            kind = message.get("type")
            if kind == "http.response.start":
                status = int(message.get("status", 0))
                headers = message.get("headers") or []
                content_type = ""
                for raw_name, raw_value in headers:
                    if raw_name.lower() == b"content-type":
                        content_type = raw_value.decode("latin-1", errors="replace").lower()
                        break
                if status < 400 or not content_type.startswith("application/json"):
                    passthrough = True
                    await send(message)
                    return
                start_message = dict(message)
                return
            if kind == "http.response.body":
                if passthrough:
                    await send(message)
                    return
                body = message.get("body", b"") or b""
                more = bool(message.get("more_body", False))
                total += len(body)
                if total > MAX_ERROR_BODY_BYTES:
                    # Oversized error body: release what we buffered unchanged.
                    passthrough = True
                    if start_message is not None:
                        await send(start_message)
                        start_message = None
                    if chunks:
                        await send({"type": "http.response.body", "body": b"".join(chunks), "more_body": True})
                        chunks.clear()
                    await send(message)
                    return
                chunks.append(body)
                if more:
                    return
                raw = b"".join(chunks)
                chunks.clear()
                payload = payment_required_body(raw)
                if payload is None or start_message is None:
                    if start_message is not None:
                        await send(start_message)
                        start_message = None
                    await send({"type": "http.response.body", "body": raw, "more_body": False})
                    return
                enriched = enrich_error_payload(
                    payload,
                    status=int(start_message.get("status", 0)),
                    path=path,
                    x402_enabled=self._x402_enabled,
                )
                new_body = json.dumps(enriched, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")
                start = dict(start_message)
                headers = [
                    (name, value)
                    for name, value in (start.get("headers") or [])
                    if name.lower() != b"content-length"
                ]
                headers.append((b"content-length", str(len(new_body)).encode("ascii")))
                start["headers"] = headers
                start_message = None
                await send(start)
                await send({"type": "http.response.body", "body": new_body, "more_body": False})
                return
            await send(message)

        await self.app(scope, receive, send_wrapper)

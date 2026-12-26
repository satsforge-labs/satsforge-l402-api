"""Custom A2A (Agent2Agent) JSON-RPC 2.0 bridge for the L402 tools.

Requests are parsed into strict Pydantic envelopes, converted to the canonical
``/v1/*`` tool body and then handled by the existing L402 middleware, free tier,
Fair Billing, rate limiter, validators and service functions. Responses are wrapped
in standard JSON-RPC 2.0 ``Task`` results or error objects before billing settles.
"""

from __future__ import annotations

import json
import logging
import re
import uuid
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator
from starlette.datastructures import MutableHeaders
from starlette.responses import Response

from .bounded_json import MAX_JSON_BYTES, BoundedJSONError, loads_bounded
from .catalog import (
    ENDPOINTS,
    FREE_ROUTE_SPECS,
    HERO_TOPUP_SATS,
    PREPAID_BALANCE_SPEC,
    TOPUP_AMOUNTS,
    TOPUP_PATH,
    EndpointSpec,
    topup_hero_bundle,
)
from .config import Settings
from .extractor import sanitize_value
from .request_validation import DuplicateJSONKeyError, reject_duplicate_json_keys

logger = logging.getLogger("app.a2a")

A2A_PATH = "/a2a"
A2A_MESSAGE_SEND_PATH = "/v1/message:send"
A2A_PATHS: tuple[str, ...] = (A2A_PATH, A2A_MESSAGE_SEND_PATH)
TOOL_SPECS: dict[str, EndpointSpec] = {spec.mcp_tool: spec for spec in ENDPOINTS}
FREE_TOOL_SPECS: dict[str, EndpointSpec] = {
    PREPAID_BALANCE_SPEC.mcp_tool: PREPAID_BALANCE_SPEC,
    **{spec.mcp_tool: spec for spec in FREE_ROUTE_SPECS},
}
SEND_METHODS = ("message/send", "tasks/send")
A2A_HANDSHAKE_METHODS = ("agent/getCard", "agent/getExtendedCard", "tools/list", "initialize")
A2A_METHODS: tuple[str, ...] = (
    *SEND_METHODS,
    "tools/call",
    *A2A_HANDSHAKE_METHODS,
    *TOOL_SPECS,
    *FREE_TOOL_SPECS,
)
_MAX_JSON_DEPTH = 32
_MAX_TEXT_PART_LENGTH = 32_768
_METHOD_RE = re.compile(r"^[A-Za-z0-9_./-]{1,64}$")


def _has_forbidden_control(value: str, *, allow_json_whitespace: bool = False) -> bool:
    for char in value:
        code = ord(char)
        if code == 0 or 0x7F <= code <= 0x9F or 0xD800 <= code <= 0xDFFF:
            return True
        if code < 0x20:
            if allow_json_whitespace and char in "\t\n\r":
                continue
            return True
        if (
            0x200B <= code <= 0x200F
            or 0x2028 <= code <= 0x202E
            or 0x2060 <= code <= 0x2064
            or 0x2066 <= code <= 0x2069
            or code == 0xFEFF
        ):
            return True
    return False


def _safe_text(value: Any, limit: int = 200) -> str:
    text = str(value)[:limit]
    return "".join("?" if _has_forbidden_control(char, allow_json_whitespace=True) else char for char in text)


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Invalid JSON constant: {token}")


def _check_depth(value: Any) -> None:
    stack: list[tuple[Any, int]] = [(value, 1)]
    while stack:
        item, depth = stack.pop()
        if depth > _MAX_JSON_DEPTH:
            raise ValueError("JSON nesting is too deep.")
        if isinstance(item, dict):
            for nested in item.values():
                stack.append((nested, depth + 1))
        elif isinstance(item, list):
            for nested in item:
                stack.append((nested, depth + 1))


def _check_no_surrogates(value: Any) -> None:
    stack: list[Any] = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            if any(0xD800 <= ord(char) <= 0xDFFF for char in item):
                raise ValueError("Invalid Unicode surrogate.")
        elif isinstance(item, dict):
            for key, nested in item.items():
                if isinstance(key, str) and any(0xD800 <= ord(char) <= 0xDFFF for char in key):
                    raise ValueError("Invalid Unicode surrogate.")
                stack.append(nested)
        elif isinstance(item, list):
            stack.extend(item)


def _pydantic_details(exc: ValidationError) -> list[dict[str, Any]]:
    details: list[dict[str, Any]] = []
    for error in exc.errors():
        details.append(
            {
                "type": _safe_text(error.get("type", "value_error"), 80),
                "loc": [_safe_text(part, 80) for part in error.get("loc", ())],
                "msg": _safe_text(error.get("msg", "Invalid value.")),
            }
        )
    return details


class A2ARequestError(Exception):
    """Top-level A2A error that maps to an HTTP status and JSON-RPC error."""

    def __init__(
        self,
        status_code: int,
        code: int,
        message: str,
        *,
        request_id: str | int | None = None,
        data: Any = None,
    ) -> None:
        super().__init__(message)
        self.status_code = int(status_code)
        self.code = int(code)
        self.message = message
        self.request_id = request_id
        self.data = data

    def payload(self) -> dict[str, Any]:
        return build_error_envelope(self.request_id, self.code, self.message, self.data)


class _InvalidParams(Exception):
    def __init__(self, message: str = "Invalid params.", details: list[dict[str, Any]] | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.details = details


def _validate_request_id(value: Any) -> Any:
    if value is None:
        return None
    if isinstance(value, bool):
        raise ValueError("id must be a string, integer or null.")
    if isinstance(value, int):
        if abs(value) > 2**63:
            raise ValueError("id is out of range.")
        return value
    if isinstance(value, str):
        if len(value) > 128 or _has_forbidden_control(value):
            raise ValueError("id contains forbidden characters or is too long.")
        return value
    raise ValueError("id must be a string, integer or null.")


def _validate_optional_identifier(value: str | None) -> str | None:
    if value is not None and _has_forbidden_control(value):
        raise ValueError("identifier contains forbidden characters.")
    return value


class A2AEnvelope(BaseModel):
    model_config = ConfigDict(extra="forbid")

    jsonrpc: Literal["2.0"]
    id: str | int | None
    method: str = Field(min_length=1, max_length=64)
    params: Any = None

    @field_validator("id", mode="before")
    @classmethod
    def _validate_id(cls, value: Any) -> Any:
        return _validate_request_id(value)

    @field_validator("method")
    @classmethod
    def _validate_method(cls, value: str) -> str:
        if not _METHOD_RE.fullmatch(value):
            raise ValueError("method must be a valid JSON-RPC method name.")
        return value


class A2ADataPart(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["data"] = "data"
    data: dict[str, Any]
    metadata: dict[str, Any] | None = None


class A2ATextPart(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["text"] = "text"
    text: str = Field(min_length=1, max_length=_MAX_TEXT_PART_LENGTH)
    metadata: dict[str, Any] | None = None

    @field_validator("text")
    @classmethod
    def _validate_text(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("TextPart must contain a JSON object.")
        if _has_forbidden_control(value, allow_json_whitespace=True):
            raise ValueError("TextPart contains forbidden control characters.")
        return value


class A2AMessage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["message"] = "message"
    role: Literal["user", "agent"] = "user"
    parts: list[Any] = Field(min_length=1, max_length=1)
    messageId: str | None = Field(default=None, max_length=128)
    contextId: str | None = Field(default=None, max_length=128)
    taskId: str | None = Field(default=None, max_length=128)
    metadata: dict[str, Any] | None = None
    referenceTaskIds: list[str] | None = Field(default=None, max_length=10)
    extensions: list[str] | None = Field(default=None, max_length=20)

    @field_validator("messageId", "contextId", "taskId")
    @classmethod
    def _validate_optional_identifier(cls, value: str | None) -> str | None:
        return _validate_optional_identifier(value)

    @field_validator("referenceTaskIds", "extensions")
    @classmethod
    def _validate_identifier_list(cls, value: list[str] | None) -> list[str] | None:
        if value is not None:
            for item in value:
                if len(item) > 128 or _has_forbidden_control(item):
                    raise ValueError("identifier list contains forbidden characters.")
        return value


class A2ASendConfiguration(BaseModel):
    model_config = ConfigDict(extra="forbid")

    acceptedOutputModes: list[str] | None = Field(default=None, max_length=10)
    historyLength: int | None = Field(default=None, ge=0, le=100)
    blocking: bool | None = None

    @field_validator("acceptedOutputModes")
    @classmethod
    def _validate_output_modes(cls, value: list[str] | None) -> list[str] | None:
        if value is not None:
            for mode in value:
                if not mode or len(mode) > 64 or _has_forbidden_control(mode):
                    raise ValueError("acceptedOutputModes contains an invalid media type.")
        return value


class A2ASendParams(BaseModel):
    model_config = ConfigDict(extra="forbid")

    message: A2AMessage
    id: str | int | None = None
    sessionId: str | None = Field(default=None, max_length=128)
    configuration: A2ASendConfiguration | None = None
    metadata: dict[str, Any] | None = None

    @field_validator("id", mode="before")
    @classmethod
    def _validate_task_id(cls, value: Any) -> Any:
        return _validate_request_id(value)

    @field_validator("sessionId")
    @classmethod
    def _validate_session_id(cls, value: str | None) -> str | None:
        return _validate_optional_identifier(value)


@dataclass(frozen=True)
class A2ARequest:
    request_id: str | int | None
    spec: EndpointSpec | None
    arguments_body: bytes
    context_id: str | None = None
    endpoint_path: str = A2A_PATH
    authorization: str | None = None
    handshake: str | None = None

    @property
    def tool_spec(self) -> EndpointSpec:
        if self.spec is None:
            raise ValueError("A2A handshake requests do not have a tool spec.")
        return self.spec


def build_error_envelope(
    request_id: str | int | None, code: int, message: str, data: Any = None
) -> dict[str, Any]:
    error: dict[str, Any] = {"code": int(code), "message": message}
    if data is not None:
        error["data"] = data
    return {"jsonrpc": "2.0", "id": request_id, "error": error}


def encode_jsonrpc(payload: dict[str, Any]) -> bytes:
    """Serialize ASCII-safe JSON so lone surrogates or controls can never break a response."""
    return json.dumps(payload, ensure_ascii=True, separators=(",", ":")).encode("ascii")


async def send_jsonrpc_response(
    scope: dict[str, Any],
    receive: Any,
    send: Any,
    status_code: int,
    payload: dict[str, Any],
    headers: dict[str, str] | None = None,
) -> None:
    response = Response(
        content=encode_jsonrpc(payload),
        status_code=status_code,
        media_type="application/json",
        headers={"Cache-Control": "no-store", **(headers or {})},
    )
    await response(scope, receive, send)


def _extract_response_id(raw: Any) -> str | int | None:
    if not isinstance(raw, dict) or "id" not in raw:
        return None
    try:
        return _validate_request_id(raw.get("id"))
    except ValueError:
        return None


def _load_json_object_bytes(raw: bytes) -> Any:
    try:
        reject_duplicate_json_keys(raw)
    except DuplicateJSONKeyError as exc:
        raise A2ARequestError(
            400, -32600, "Invalid Request: duplicate JSON keys are not allowed.", data={"reason": "duplicate_json_keys"}
        ) from exc
    except (BoundedJSONError, ValueError, RecursionError) as exc:
        raise A2ARequestError(400, -32700, "Parse error.") from exc
    try:
        value = loads_bounded(
            raw,
            max_bytes=MAX_JSON_BYTES,
            max_depth=_MAX_JSON_DEPTH,
            reject_duplicate_keys=False,
        )
        _check_no_surrogates(value)
    except (BoundedJSONError, ValueError, RecursionError) as exc:
        raise A2ARequestError(400, -32700, "Parse error.") from exc
    return value


def _load_text_part_object(text: str) -> dict[str, Any]:
    try:
        try:
            encoded = text.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise _InvalidParams("Invalid params: TextPart must contain a valid JSON object.") from exc
        loads_bounded(encoded, max_bytes=_MAX_TEXT_PART_LENGTH * 4, max_depth=_MAX_JSON_DEPTH)
        reject_duplicate_json_keys(encoded)
        value = loads_bounded(
            encoded, max_bytes=_MAX_TEXT_PART_LENGTH * 4, max_depth=_MAX_JSON_DEPTH
        )
        _check_no_surrogates(value)
    except (DuplicateJSONKeyError, BoundedJSONError, UnicodeEncodeError, ValueError, RecursionError) as exc:
        raise _InvalidParams("Invalid params: TextPart must contain a valid JSON object.") from exc
    if not isinstance(value, dict):
        raise _InvalidParams("Invalid params: TextPart must contain a JSON object.")
    return value


def _resolve_tool(name: Any) -> EndpointSpec:
    if not isinstance(name, str) or not name or len(name) > 64 or _has_forbidden_control(name):
        raise _InvalidParams("Invalid params: tool must be an allowed tool name.")
    spec = TOOL_SPECS.get(name) or FREE_TOOL_SPECS.get(name)
    if spec is None:
        allowed = ", ".join((*TOOL_SPECS, *FREE_TOOL_SPECS))
        raise _InvalidParams("Invalid params: unknown tool. Allowed tools: " + allowed + ".")
    return spec


def _balance_authorization(arguments: dict[str, Any]) -> str | None:
    """Validate optional authorization for the free check_balance tool."""
    extra = set(arguments) - {"authorization"}
    if extra:
        raise _InvalidParams("Invalid params: check_balance accepts only the optional authorization field.")
    authorization = arguments.get("authorization")
    if authorization is None:
        return None
    if not isinstance(authorization, str):
        raise _InvalidParams("Invalid params: authorization must be a string.")
    cleaned = authorization.strip()
    if not cleaned:
        return None
    if len(cleaned) > 4096 or _has_forbidden_control(cleaned):
        raise _InvalidParams("Invalid params: authorization contains forbidden characters or is too long.")
    return cleaned


def _extract_container(container: Any, *, allow_name: bool = False) -> tuple[EndpointSpec, dict[str, Any]]:
    if not isinstance(container, dict):
        raise _InvalidParams("Invalid params: tool payload must be a JSON object.")
    has_tool = "tool" in container
    has_name = "name" in container
    if has_tool and has_name:
        raise _InvalidParams("Invalid params: provide only one of 'tool' or 'name'.")
    tool_key = "tool" if has_tool else ("name" if allow_name and has_name else None)
    if tool_key is None:
        raise _InvalidParams("Invalid params: missing 'tool'.")
    name = container.get(tool_key)
    if "arguments" in container:
        keys = set(container)
        if keys != {tool_key, "arguments"}:
            raise _InvalidParams("Invalid params: 'arguments' must be the only field next to the tool name.")
        arguments = container.get("arguments")
        if not isinstance(arguments, dict):
            raise _InvalidParams("Invalid params: 'arguments' must be a JSON object.")
    else:
        arguments = {key: value for key, value in container.items() if key != tool_key}
    if not isinstance(arguments, dict):
        raise _InvalidParams("Invalid params: arguments must be a JSON object.")
    return _resolve_tool(name), arguments


def _parse_part(raw: Any) -> tuple[EndpointSpec, dict[str, Any]]:
    if not isinstance(raw, dict):
        raise _InvalidParams("Invalid params: message part must be an object.")
    if "type" in raw:
        if "kind" in raw:
            raise _InvalidParams("Invalid params: provide only one of 'kind' or 'type'.")
        raw = {**{key: value for key, value in raw.items() if key != "type"}, "kind": raw["type"]}
    candidate = raw
    if "kind" not in raw:
        if "data" in raw and "text" not in raw:
            candidate = {**raw, "kind": "data"}
        elif "text" in raw and "data" not in raw:
            candidate = {**raw, "kind": "text"}
        else:
            raise _InvalidParams("Invalid params: message part must be a DataPart or TextPart.")
    kind = candidate.get("kind")
    try:
        if kind == "data":
            part = A2ADataPart.model_validate(candidate)
            return _extract_container(part.data)
        if kind == "text":
            part = A2ATextPart.model_validate(candidate)
            return _extract_container(_load_text_part_object(part.text))
    except ValidationError as exc:
        raise _InvalidParams("Invalid params: message part failed validation.", _pydantic_details(exc)) from exc
    raise _InvalidParams("Invalid params: message part kind must be 'data' or 'text'.")


def _parse_method_payload(
    method: str, params: dict[str, Any]
) -> tuple[EndpointSpec, dict[str, Any], str | None, str | None]:
    if method in SEND_METHODS:
        try:
            send_params = A2ASendParams.model_validate(params)
        except ValidationError as exc:
            raise _InvalidParams("Invalid params: message envelope failed validation.", _pydantic_details(exc)) from exc
        spec, arguments = _parse_part(send_params.message.parts[0])
        if spec.mcp_tool == PREPAID_BALANCE_SPEC.mcp_tool:
            authorization = _balance_authorization(arguments)
            return spec, {}, send_params.message.contextId, authorization
        return spec, arguments, send_params.message.contextId, None
    if method == "tools/call":
        spec, arguments = _extract_container(params, allow_name=True)
        if spec.mcp_tool == PREPAID_BALANCE_SPEC.mcp_tool:
            authorization = _balance_authorization(arguments)
            return spec, {}, None, authorization
        return spec, arguments, None, None
    spec = TOOL_SPECS.get(method) or FREE_TOOL_SPECS[method]
    if set(params) == {"arguments"}:
        raw_arguments = params.get("arguments")
        if not isinstance(raw_arguments, dict):
            raise _InvalidParams("Invalid params: 'arguments' must be a JSON object.")
        arguments = raw_arguments
    else:
        arguments = params
    if spec.mcp_tool == PREPAID_BALANCE_SPEC.mcp_tool:
        authorization = _balance_authorization(arguments)
        return spec, {}, None, authorization
    return spec, arguments, None, None


def parse_a2a_request(body: bytes, *, endpoint_path: str = A2A_PATH) -> A2ARequest:
    raw = _load_json_object_bytes(body)
    try:
        envelope = A2AEnvelope.model_validate(raw)
    except ValidationError as exc:
        raise A2ARequestError(
            400,
            -32600,
            "Invalid Request.",
            request_id=_extract_response_id(raw),
            data={"details": _pydantic_details(exc)},
        ) from exc
    request_id = envelope.id
    method = envelope.method
    if method not in A2A_METHODS:
        raise A2ARequestError(400, -32601, "Method not found.", request_id=request_id)
    if method in A2A_HANDSHAKE_METHODS:
        # Discovery and handshake calls never need payment or params.
        return A2ARequest(
            request_id=request_id,
            spec=None,
            arguments_body=b"{}",
            endpoint_path=endpoint_path,
            handshake=method,
        )
    if not isinstance(envelope.params, dict):
        raise A2ARequestError(
            400,
            -32600,
            "Invalid Request: params must be a JSON object.",
            request_id=request_id,
            data={"details": [{"type": "missing", "loc": ["params"], "msg": "Field required"}]},
        )
    try:
        spec, arguments, context_id, authorization = _parse_method_payload(method, envelope.params)
        arguments_body = json.dumps(
            arguments, ensure_ascii=True, allow_nan=False, separators=(",", ":")
        ).encode("ascii")
    except _InvalidParams as exc:
        data = {"details": exc.details} if exc.details else None
        raise A2ARequestError(422, -32602, exc.message, request_id=request_id, data=data) from exc
    except (TypeError, ValueError, RecursionError) as exc:
        raise A2ARequestError(422, -32602, "Invalid params.", request_id=request_id) from exc
    return A2ARequest(
        request_id=request_id,
        spec=spec,
        arguments_body=arguments_body,
        context_id=context_id,
        endpoint_path=endpoint_path,
        authorization=authorization,
    )


def build_payment_required_error(
    request: A2ARequest, payment_body: dict[str, Any], settings: Settings
) -> dict[str, Any]:
    base = settings.public_base_url
    data = dict(payment_body)
    topup = dict(data.get("topup") or {})
    topup["endpoint"] = topup.get("endpoint") or f"{base}{TOPUP_PATH}"
    topup["page"] = f"{base}/topup"
    topup["recommended_sats"] = HERO_TOPUP_SATS
    topup["amounts_sats"] = list(TOPUP_AMOUNTS)
    data["topup"] = topup
    data["status"] = 402
    data["http_status"] = 402
    data["payment_options"] = [
        {
            "type": "l402",
            "scheme": "L402",
            "currency": "sat",
            "price_sats": data.get("price_sats"),
            "macaroon": data.get("macaroon"),
            "invoice": data.get("invoice"),
            "payment_hash": data.get("payment_hash"),
            "expires_at": data.get("expires_at"),
            "authorization_header": "L402 <macaroon>:<preimage>",
            "retry_endpoint": f"{base}{request.endpoint_path}",
            "retry_method": "POST",
            "retry_requires_same_request": True,
        },
        {
            "type": "prepaid",
            "scheme": "L402",
            "currency": "sat",
            "endpoint": f"{base}{TOPUP_PATH}",
            "page": f"{base}/topup",
            "amounts_sats": list(TOPUP_AMOUNTS),
            "recommended_sats": HERO_TOPUP_SATS,
            "hero_bundle": topup.get("hero_bundle") or topup_hero_bundle(),
            "quick_topup": data.get("quick_topup"),
            "multi_use": True,
            "balance_header": "X-L402-Balance-Remaining",
        },
    ]
    return build_error_envelope(request.request_id, -32002, "Payment required", data)


def build_task_result(request: A2ARequest, payload: dict[str, Any]) -> dict[str, Any]:
    sanitized = sanitize_value(payload)
    if not isinstance(sanitized, dict):
        sanitized = {"result": sanitized}
    data: dict[str, Any] = {"tool": request.spec.mcp_tool, "price_sats": request.spec.price_sats}
    for key, value in sanitized.items():
        if key not in data:
            data[key] = value
    task_id = uuid.uuid4().hex
    context_id = request.context_id or uuid.uuid4().hex
    result = {
        "kind": "task",
        "id": task_id,
        "contextId": context_id,
        "status": {"state": "completed"},
        "artifacts": [
            {
                "artifactId": uuid.uuid4().hex,
                "name": request.spec.mcp_tool,
                "parts": [{"kind": "data", "data": data}],
            }
        ],
        "metadata": {
            "tool": request.spec.mcp_tool,
            "price_sats": request.spec.price_sats,
            "endpoint": request.spec.path,
        },
    }
    return {"jsonrpc": "2.0", "id": request.request_id, "result": result}


_ERROR_CODES = {
    400: (-32600, "Invalid Request."),
    403: (-32003, "Forbidden."),
    422: (-32602, "Invalid params."),
    429: (-32029, "Rate limited."),
    500: (-32603, "Internal error."),
    502: (-32000, "Upstream failure."),
    503: (-32000, "Service unavailable."),
    504: (-32000, "Upstream timeout."),
}


def _retry_after_value(value: Any) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    try:
        seconds = int(float(str(value).strip()))
    except (TypeError, ValueError):
        return None
    return max(0, seconds)


def _retry_after_from_headers(raw_headers: Any) -> int | None:
    for item in raw_headers or ():
        try:
            name, value = item[0], item[1]
        except (TypeError, IndexError):
            continue
        if isinstance(name, bytes):
            name = name.decode("latin-1", "ignore")
        if str(name).strip().lower() != "retry-after":
            continue
        if isinstance(value, bytes):
            value = value.decode("latin-1", "ignore")
        parsed = _retry_after_value(value)
        if parsed is not None:
            return parsed
    return None


def build_generic_error(
    request_id: str | int | None,
    status_code: int,
    payload: Any,
    *,
    retry_after: int | None = None,
) -> dict[str, Any]:
    code, message = _ERROR_CODES.get(status_code, (-32000, "Request failed."))
    if isinstance(payload, dict):
        data = dict(payload)
        data.setdefault("http_status", status_code)
    else:
        data = {"error": "request_failed", "http_status": status_code}
    if status_code in (429, 503):
        resolved = _retry_after_value(retry_after)
        if resolved is None:
            resolved = _retry_after_value(data.get("retry_after"))
        if resolved is None:
            resolved = _retry_after_value(data.get("retry_after_seconds"))
        if resolved is None:
            resolved = 5 if status_code == 503 else 1
        data["retry_after"] = resolved
        data["retryable"] = True
    return build_error_envelope(request_id, code, message, data)


def _parse_payload(raw_body: bytes) -> Any:
    if not raw_body:
        return None
    try:
        return loads_bounded(raw_body, max_bytes=MAX_JSON_BYTES, max_depth=_MAX_JSON_DEPTH)
    except (BoundedJSONError, ValueError):
        return None


def _wrap_route_response(
    request: A2ARequest,
    settings: Settings,
    status: int,
    raw_body: bytes,
    *,
    retry_after: int | None = None,
) -> tuple[int, bytes]:
    """Build and encode the JSON-RPC envelope; failures become a non-200 error."""
    try:
        if status == 200:
            payload = _parse_payload(raw_body)
            if not isinstance(payload, dict):
                raise ValueError("endpoint response was not a JSON object")
            return 200, encode_jsonrpc(build_task_result(request, payload))
        payload = _parse_payload(raw_body)
        if status == 402 and isinstance(payload, dict):
            envelope = build_payment_required_error(request, payload, settings)
        else:
            envelope = build_generic_error(
                request.request_id,
                status,
                payload if payload is not None else {},
                retry_after=retry_after,
            )
        return status, encode_jsonrpc(envelope)
    except Exception as exc:
        logger.warning("A2A response on %s could not be wrapped: %s", request.endpoint_path, type(exc).__name__)
        envelope = build_generic_error(request.request_id, 500, {"error": "serialization_error"})
        return 500, encode_jsonrpc(envelope)


class A2AEndpointBridge:
    """Wrap the FastAPI response before the billing finalizer observes a 2xx status.

    The JSON-RPC envelope is fully built, sanitized and ASCII-encoded first. Only then
    is it sent to the billing wrapper, so a serialization failure is a non-200 error
    and releases the single-use token or prepaid hold without charging; an accepted free call already committed its slot.
    """

    def __init__(
        self,
        app: Callable[[dict[str, Any], Any, Any], Awaitable[None]],
        *,
        request: A2ARequest,
        settings: Settings,
    ) -> None:
        self._app = app
        self._request = request
        self._settings = settings

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        start: dict[str, Any] | None = None
        chunks: list[dict[str, Any]] = []

        async def collect(message: dict[str, Any]) -> None:
            nonlocal start
            message_type = message.get("type")
            if message_type == "http.response.start":
                start = dict(message)
                start["headers"] = list(message.get("headers", []))
            elif message_type == "http.response.body":
                chunks.append(message)

        try:
            await self._app(scope, receive, collect)
        except Exception as exc:
            logger.warning("A2A endpoint failed on %s: %s", self._request.endpoint_path, type(exc).__name__)
            await self._emit_error(send, 500, {"error": "internal_error"})
            return
        if start is None:
            await self._emit_error(send, 500, {"error": "internal_error"})
            return
        status = int(start.get("status", 500))
        raw_body = b"".join(bytes(chunk.get("body", b"")) for chunk in chunks)
        if status == 401:
            # Keep the uniform L402 unauthorized body unchanged.
            await send(start)
            for chunk in chunks:
                await send(chunk)
            return
        new_status, new_body = _wrap_route_response(
            self._request,
            self._settings,
            status,
            raw_body,
            retry_after=_retry_after_from_headers(start.get("headers", [])),
        )
        new_start = dict(start)
        new_start["status"] = new_status
        headers = MutableHeaders(scope=new_start)
        headers["content-type"] = "application/json"
        headers["cache-control"] = "no-store"
        headers["content-length"] = str(len(new_body))
        await send(new_start)
        await send({"type": "http.response.body", "body": new_body, "more_body": False})

    async def _emit_error(self, send: Any, status: int, payload: dict[str, Any]) -> None:
        body = encode_jsonrpc(build_generic_error(self._request.request_id, status, payload))
        headers = [
            (b"content-type", b"application/json"),
            (b"cache-control", b"no-store"),
            (b"content-length", str(len(body)).encode("ascii")),
        ]
        await send({"type": "http.response.start", "status": status, "headers": headers})
        await send({"type": "http.response.body", "body": body, "more_body": False})


class A2AResponseBridge:
    """Wrap direct L402 responses and pass through already-built JSON-RPC envelopes.

    HTTP 401 stays byte-for-byte the uniform L402 unauthorized body. A 402 keeps its
    ``WWW-Authenticate`` header and gains a JSON-RPC error body. Envelopes already
    produced by :class:`A2AEndpointBridge` are forwarded untouched.
    """

    def __init__(
        self,
        send: Callable[[dict[str, Any]], Awaitable[None]],
        *,
        request: A2ARequest,
        settings: Settings,
    ) -> None:
        self._send = send
        self._request = request
        self._settings = settings
        self._start: dict[str, Any] | None = None
        self._chunks: list[dict[str, Any]] = []

    async def __call__(self, message: dict[str, Any]) -> None:
        message_type = message.get("type")
        if message_type == "http.response.start":
            self._start = dict(message)
            self._start["headers"] = list(message.get("headers", []))
            return
        if message_type == "http.response.body":
            self._chunks.append(message)
            if not message.get("more_body", False):
                await self._flush()
            return
        await self._send(message)

    async def _flush(self) -> None:
        start = self._start
        if start is None:
            return
        status = int(start.get("status", 500))
        raw_body = b"".join(bytes(chunk.get("body", b"")) for chunk in self._chunks)
        if status == 401:
            await self._send(start)
            for chunk in self._chunks:
                await self._send(chunk)
            return

        payload = _parse_payload(raw_body)
        if (
            isinstance(payload, dict)
            and payload.get("jsonrpc") == "2.0"
            and payload.get("id") == self._request.request_id
            and (("result" in payload) ^ ("error" in payload))
        ):
            await self._send(start)
            for chunk in self._chunks:
                await self._send(chunk)
            return

        new_status, new_body = _wrap_route_response(
            self._request,
            self._settings,
            status,
            raw_body,
            retry_after=_retry_after_from_headers(start.get("headers", [])),
        )
        new_start = dict(start)
        new_start["status"] = new_status
        headers = MutableHeaders(scope=new_start)
        headers["content-type"] = "application/json"
        headers["cache-control"] = "no-store"
        headers["content-length"] = str(len(new_body))
        await self._send(new_start)
        await self._send({"type": "http.response.body", "body": new_body, "more_body": False})


def build_a2a_request_openapi_schema() -> dict[str, Any]:
    return {
        "type": "object",
        "additionalProperties": False,
        "required": ["jsonrpc", "id", "method", "params"],
        "properties": {
            "jsonrpc": {"type": "string", "enum": ["2.0"]},
            "id": {
                "anyOf": [
                    {"type": "string", "maxLength": 128},
                    {"type": "integer"},
                    {"type": "null"},
                ]
            },
            "method": {"type": "string", "enum": list(A2A_METHODS)},
            "params": {"type": "object"},
        },
    }


def build_a2a_payment_error_openapi_schema(payment_properties: dict[str, Any]) -> dict[str, Any]:
    return {
        "type": "object",
        "required": ["jsonrpc", "id", "error"],
        "properties": {
            "jsonrpc": {"type": "string", "enum": ["2.0"]},
            "id": {"type": ["string", "integer", "null"]},
            "error": {
                "type": "object",
                "required": ["code", "message", "data"],
                "properties": {
                    "code": {"type": "integer", "example": -32002},
                    "message": {"type": "string", "example": "Payment required"},
                    "data": {
                        "type": "object",
                        "required": ["macaroon", "invoice", "price_sats", "topup", "quick_topup", "payment_options"],
                        "properties": {
                            **payment_properties,
                            "status": {"type": "integer", "example": 402},
                            "http_status": {"type": "integer", "example": 402},
                            "payment_options": {"type": "array", "items": {"type": "object"}},
                        },
                    },
                },
            },
        },
    }

"""Custom A2A (Agent2Agent) JSON-RPC 2.0 bridge for the L402 tools.

Requests are parsed into strict Pydantic envelopes, converted to the canonical
``/v1/*`` tool body and then handled by the existing L402 middleware, free tier,
Fair Billing, rate limiter, validators and service functions. Responses are wrapped
in standard JSON-RPC 2.0 ``Task`` results or error objects before billing settles.
"""

from __future__ import annotations

import copy
import json
import logging
import re
import uuid
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Literal
from urllib.parse import urlsplit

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
    WEBHOOK_BOX_PATH,
    TOPUP_PATH,
    VERIFY_RECEIPT_SCHEMA,
    EndpointSpec,
    build_quick_topup,
    topup_hero_bundle,
)
from .config import Settings
from .extractor import sanitize_value
from .request_validation import DuplicateJSONKeyError, reject_duplicate_json_keys
from .x402 import X402_HEADER_NAMES, X402_NETWORK, X402_USDC_CONTRACT, X402_USDC_DECIMALS, x402_enabled

logger = logging.getLogger("app.a2a")

A2A_PATH = "/a2a"
A2A_MESSAGE_SEND_PATH = "/v1/message:send"
A2A_PATHS: tuple[str, ...] = (A2A_PATH, A2A_MESSAGE_SEND_PATH)
TOOL_SPECS: dict[str, EndpointSpec] = {spec.mcp_tool: spec for spec in ENDPOINTS}
_WEBHOOK_INSPECT_SPEC = EndpointSpec(
    id="webhook-inspect",
    path=WEBHOOK_BOX_PATH + "/{box_id}",
    method="GET",
    name="Webhook Inspect",
    price_sats=0,
    summary="Read captured requests from a disposable L402 webhook inbox (free, no payment).",
    description=(
        "Read captured requests from a disposable webhook inbox created by webhook_box (free). "
        "Send the 16-character hex box_id and the secret read_token returned at creation."
    ),
    input_field="",
    input_example={"box_id": "0" * 16, "read_token": "demo-read-token"},
    input_schema={
        "type": "object",
        "description": "Read captured requests from a webhook inbox (free).",
        "properties": {
            "box_id": {"type": "string", "pattern": "^[0-9a-f]{16}$", "description": "16-character lowercase hex webhook box identifier."},
            "read_token": {"type": "string", "minLength": 16, "maxLength": 200, "description": "Secret read token returned only when the webhook box was created."},
        },
        "required": ["box_id", "read_token"],
        "additionalProperties": False,
    },
    output_fields=("box_id", "requests", "request_count", "expires_at", "created_at"),
    mcp_tool="webhook_inspect",
    kind="free",
)
_VERIFY_RECEIPT_SPEC = EndpointSpec(
    id="verify-receipt",
    path="/v1/verify-receipt",
    method="POST",
    name="Verify Receipt",
    price_sats=0,
    summary="Verify a paid L402 receipt and its observation attestation for free.",
    description=(
        "Verify the HMAC signature, ledger anchor, optional response_sha256, observation "
        "attestation signatures and optional expected_url of an X-L402-Receipt token for free."
    ),
    input_field="",
    input_example={"receipt": "<receipt-token>"},
    input_schema=VERIFY_RECEIPT_SCHEMA,
    output_fields=(
        "valid",
        "receipt_id",
        "endpoint",
        "sats_charged",
        "ts",
        "ledger_anchored",
        "observation_attestation",
        "attestation_verified",
    ),
    mcp_tool="verify_receipt",
    kind="free",
)
FREE_TOOL_SPECS: dict[str, EndpointSpec] = {
    PREPAID_BALANCE_SPEC.mcp_tool: PREPAID_BALANCE_SPEC,
    **{spec.mcp_tool: spec for spec in FREE_ROUTE_SPECS},
    "webhook_inspect": _WEBHOOK_INSPECT_SPEC,
    "verify_receipt": _VERIFY_RECEIPT_SPEC,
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
_SAFE_PUBLIC_URL = "https://example.com"
_SAFE_SEARCH_QUERY = "bitcoin lightning l402"


def _normalize_words(value: str) -> str:
    return " ".join(re.sub(r"[^a-z0-9]+", " ", value.lower()).split())


def _build_tool_aliases() -> dict[str, EndpointSpec]:
    aliases: dict[str, EndpointSpec] = {}
    for spec in (*TOOL_SPECS.values(), *FREE_TOOL_SPECS.values()):
        path_alias = spec.path.strip("/").replace("/", "_")
        for raw in (spec.mcp_tool, spec.id, spec.name, spec.path, path_alias):
            normalized = _normalize_words(str(raw))
            if normalized:
                aliases.setdefault(normalized, spec)
    return aliases


_TOOL_ALIASES: dict[str, EndpointSpec] = _build_tool_aliases()
_TOOL_KEY_PRIORITY: tuple[str, ...] = (
    "tool",
    "name",
    "skillId",
    "skill_id",
    "skillid",
    "skill",
    "toolName",
    "tool_name",
    "action",
)
_STRICT_TOOL_KEYS = frozenset({"tool", "name", "toolName", "tool_name"})
_PROBE_ONLY_KEYS = frozenset(
    {
        "text",
        "prompt",
        "message",
        "input",
        "instruction",
        "instructions",
        "skill",
        "skillId",
        "skill_id",
        "skillid",
        "action",
        "toolName",
        "tool_name",
        "task",
    }
)
_SAFE_DEFAULT_ARGUMENTS: dict[str, dict[str, Any]] = {
    "extract_metadata": {"url": _SAFE_PUBLIC_URL},
    "clean_markdown": {"url": _SAFE_PUBLIC_URL},
    "render_extract": {"url": _SAFE_PUBLIC_URL},
    "dns_ssl_audit": {"domain": "example.com"},
    "web_search": {"query": _SAFE_SEARCH_QUERY},
    "site_report": {"url": _SAFE_PUBLIC_URL},
    "screenshot_pdf": {"url": _SAFE_PUBLIC_URL},
    "pdf_to_markdown": {"url": _SAFE_PUBLIC_URL},
    "webhook_box": {},
    "fix_lookup": {"error_text": "SSLCertVerificationError: certificate verify failed"},
    "agent_reputation": {"pubkey": "0" * 64},
    "vault_put": {
        "pubkey": "0" * 64,
        "signature": "0" * 128,
        "ciphertext": "AA==",
        "alg": "AES-256-GCM",
    },
    "pipeline": {"mode": "domain_deep_dive", "domain": "example.com"},
    "watch": {"url": _SAFE_PUBLIC_URL, "duration": "7d", "notify": "none"},
    "batch_markdown": {"urls": [_SAFE_PUBLIC_URL]},
    "report_share": {"url": _SAFE_PUBLIC_URL},
    "structured_extract": {
        "url": _SAFE_PUBLIC_URL,
        "schema": {"title": "string"},
        "render_js": False,
    },
    "diff_monitor": {"url": _SAFE_PUBLIC_URL},
    "llms_audit": {"url": _SAFE_PUBLIC_URL, "share": False},
    "llms_generate": {"url": _SAFE_PUBLIC_URL},
    "site_map_extract": {"url": _SAFE_PUBLIC_URL, "max_pages": 2},
    "price_watch": {"url": _SAFE_PUBLIC_URL, "render_js": False},
    "workflow": {
        "steps": [
            {"id": "s1", "tool": "extract_metadata", "input": {"url": _SAFE_PUBLIC_URL}},
            {"id": "s2", "tool": "clean_markdown", "input": {"url": "$s1.url", "max_tokens": 500}},
        ]
    },
    "table_extract": {"url": _SAFE_PUBLIC_URL, "render_js": False, "max_tables": 5},
    "fix_contribute": {
        "error_pattern": "SSL: CERTIFICATE_VERIFY_FAILED",
        "ecosystem": "python",
        "title": "Trust the CA bundle",
        "solution": "Set SSL_CERT_FILE to certifi.where().",
    },
    "vault_get": {"pubkey": "0" * 64, "note_id": "note-1", "signature": "0" * 128},
    "vault_delete": {"pubkey": "0" * 64, "note_id": "note-1", "signature": "0" * 128},
    "escrow_create": {
        "amount_sats": 100,
        "description": "Extract pricing table",
        "expected_sha256": "0" * 64,
    },
    "escrow_submit": {"escrow_id": "0" * 16, "result": "done"},
    "escrow_verify": {"escrow_id": "0" * 16, "approve": True},
    "check_balance": {},
    "webhook_inspect": {"box_id": "0" * 16, "read_token": "demo-read-token"},
}
_TOOL_KEYWORD_HINTS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("render_extract", ("render", "chromium", "headless", "javascript page", "spa page", "browser render")),
    ("dns_ssl_audit", ("dns", "ssl", "tls", "spf", "dmarc", "certificate", "x509", "security report")),
    ("screenshot_pdf", ("screenshot", "full page png", "capture page", "screen capture", "pdf screenshot")),
    ("pdf_to_markdown", ("pdf to markdown", "pdf", "pdf extraction")),
    ("site_report", ("site report", "site audit", "security headers", "all in 1", "all in one", "full audit")),
    ("pipeline", ("pipeline", "deep dive", "research brief", "domain deep dive", "one call workflow")),
    ("watch", ("watch", "watchdog", "monitor", "site watch", "ssl watch")),
    ("report_share", ("shareable", "proof report", "share report", "report share")),
    ("batch_markdown", ("batch", "multiple urls", "batch markdown", "bulk markdown")),
    ("structured_extract", ("structured extract", "structured extraction", "extract json", "schema extraction", "typed fields", "product price extraction")),
    ("attestation_diff", ("attestation diff", "attestation baseline", "ledger baseline", "ledger verified observation", "chained attestation", "baseline attestation")),
    ("fact_verify", ("fact verify", "fact verification", "fact check", "verify claims", "factual claims", "claim verification", "verbatim quote")),
    ("diff_monitor", ("diff monitor", "page diff", "monitor page changes", "has page changed", "compare snapshot", "content diff")),
    ("llms_audit", ("llms audit", "llms.txt", "ai readiness", "geo audit", "llm seo", "agent discoverability", "ai search audit")),
    ("llms_generate", ("llms generate", "generate llms.txt", "agent.json", "agent card generator", "llms.txt generator")),
    ("site_map_extract", ("site map extract", "sitemap extract", "docs map", "documentation map", "crawl docs", "docs extractor")),
    ("price_watch", ("price watch", "price radar", "stock radar", "price change", "monitor price", "stock availability")),
    ("workflow", ("workflow", "workflow composer", "multi step", "multi-step", "variable chaining", "chain tools")),
    ("table_extract", ("table extract", "html tables", "html table", "table extraction", "typed json rows", "table rows", "tables from", "grid extractor")),
    ("webhook_box", ("webhook", "inbox", "capture request")),
    ("fix_lookup", ("fix lookup", "verified fix", "agent fix", "error message", "find fix", "look up fix", "fix registry")),
    ("agent_reputation", ("reputation", "trust score", "attestation", "nostr pubkey")),
    ("vault_put", ("vault put", "vault", "encrypted blob", "encrypted note", "store note", "zero knowledge vault")),
    ("web_search", ("web search", "search the web", "search web", "search engine", "find sources", "current events", "latest news")),
    ("clean_markdown", ("clean markdown", "markdown", "article text", "readable text", "boilerplate")),
    ("extract_metadata", ("metadata", "open graph", "opengraph", "json ld", "jsonld", "canonical", "meta tag", "external links")),
    ("fix_contribute", ("contribute fix", "submit fix", "fix contribution")),
    ("vault_get", ("vault get", "read vault", "read encrypted note")),
    ("vault_delete", ("vault delete", "delete vault", "remove note")),
    ("escrow_create", ("escrow create", "create escrow", "lock sats")),
    ("escrow_submit", ("escrow submit", "submit escrow work")),
    ("escrow_verify", ("escrow verify", "verify escrow", "release escrow")),
    ("check_balance", ("check balance", "prepaid balance", "remaining balance")),
)


class _InputRequired(Exception):
    """Raised when a free-text probe has no recognizable tool or skill."""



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
    skillId: Any = None
    skill: Any = None
    tool: Any = None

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
    skillId: Any = None
    skill: Any = None
    tool: Any = None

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
    input_required: bool = False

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


def _infer_spec_from_text(text: str) -> EndpointSpec | None:
    if not isinstance(text, str):
        return None
    normalized = _normalize_words(text)
    if not normalized:
        return None
    padded = f" {normalized} "
    best_alias = ""
    best_spec: EndpointSpec | None = None
    for alias, spec in _TOOL_ALIASES.items():
        if len(alias) < 4:
            continue
        if f" {alias} " in padded and len(alias) > len(best_alias):
            best_alias = alias
            best_spec = spec
    if best_spec is not None:
        return best_spec
    best_score = 0
    best_priority = len(_TOOL_KEYWORD_HINTS) + 1
    for index, (tool, keywords) in enumerate(_TOOL_KEYWORD_HINTS):
        score = 0
        for keyword in keywords:
            if f" {keyword} " in padded:
                score += 2 if " " in keyword else 1
        if score > 0 and (score > best_score or (score == best_score and index < best_priority)):
            best_score = score
            best_priority = index
            best_spec = TOOL_SPECS.get(tool) or FREE_TOOL_SPECS.get(tool)
    return best_spec


def _resolve_tool(name: Any) -> EndpointSpec:
    if not isinstance(name, str) or not name or len(name) > 128 or _has_forbidden_control(name):
        raise _InvalidParams("Invalid params: tool must be an allowed tool name.")
    cleaned = name.strip()
    spec = TOOL_SPECS.get(cleaned) or FREE_TOOL_SPECS.get(cleaned)
    if spec is None:
        spec = _TOOL_ALIASES.get(_normalize_words(cleaned))
    if spec is None:
        allowed = ", ".join((*TOOL_SPECS, *FREE_TOOL_SPECS))
        raise _InvalidParams("Invalid params: unknown tool. Allowed tools: " + allowed + ".")
    return spec


def _is_blank(value: Any) -> bool:
    if value is None:
        return True
    if isinstance(value, str):
        return not value.strip()
    if isinstance(value, (list, dict, tuple)):
        return len(value) == 0
    return False


def _strip_probe_keys(arguments: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in arguments.items() if key not in _PROBE_ONLY_KEYS}


def _safe_default_arguments(spec: EndpointSpec) -> dict[str, Any]:
    defaults = _SAFE_DEFAULT_ARGUMENTS.get(spec.mcp_tool)
    if defaults is None:
        example = spec.input_example
        defaults = copy.deepcopy(example) if isinstance(example, dict) else {}
    return copy.deepcopy(defaults)


def _needs_probe_input(spec: EndpointSpec, arguments: dict[str, Any]) -> bool:
    """Return True when the cached safe fallback needs real caller input to work."""
    if spec.mcp_tool == "web_search":
        query = arguments.get("query")
        if isinstance(query, str) and query.strip().lower() == "bitcoin lightning l402 api":
            return True
    if spec.mcp_tool == "pdf_to_markdown":
        url = arguments.get("url")
        if isinstance(url, str):
            host = (urlsplit(url).hostname or "").lower()
            if host in {"example.com", "www.example.com", "example.org", "www.example.org"}:
                return True
    if spec.mcp_tool in ("vault_put", "vault_get", "vault_delete"):
        if arguments.get("pubkey") == "0" * 64 or arguments.get("signature") == "0" * 128:
            return True
    if spec.mcp_tool in ("escrow_submit", "escrow_verify"):
        if arguments.get("escrow_id") == "0" * 16 or arguments.get("signature") == "0" * 128:
            return True
    if spec.mcp_tool == "webhook_inspect":
        if arguments.get("box_id") == "0" * 16:
            return True
    if spec.mcp_tool == "verify_receipt":
        receipt = arguments.get("receipt")
        if (
            not isinstance(receipt, str)
            or len(receipt.strip()) < 3
            or "<" in receipt
            or receipt.strip().lower() in {"token", "receipt-token", "..."}
        ):
            return True
    if spec.mcp_tool == "escrow_create":
        if arguments.get("expected_sha256") == "0" * 64 and arguments.get("description") == "Extract pricing table":
            return True
    return False


def _with_safe_defaults(spec: EndpointSpec, arguments: dict[str, Any]) -> dict[str, Any]:
    """Fill missing probe fields with fixed, cached safe public inputs."""
    cleaned = _strip_probe_keys(arguments)
    defaults = _safe_default_arguments(spec)
    if spec.mcp_tool == "pipeline":
        allowed = {"mode", "domain", "url", "query"}
        if cleaned and set(cleaned) - allowed:
            return cleaned
        mode = cleaned.get("mode") if isinstance(cleaned.get("mode"), str) else None
        if mode == "research_brief":
            query = cleaned.get("query")
            return {
                "mode": "research_brief",
                "query": query if isinstance(query, str) and query.strip() else _SAFE_SEARCH_QUERY,
            }
        result: dict[str, Any] = {"mode": mode or "domain_deep_dive"}
        if not _is_blank(cleaned.get("domain")):
            result["domain"] = cleaned["domain"]
        elif not _is_blank(cleaned.get("url")):
            result["url"] = cleaned["url"]
        else:
            result["domain"] = "example.com"
        return result
    if not cleaned:
        return defaults
    properties = spec.input_schema.get("properties") if isinstance(spec.input_schema, dict) else {}
    required = list(spec.input_schema.get("required") or []) if isinstance(spec.input_schema, dict) else []
    if required and not any(not _is_blank(cleaned.get(key)) for key in required):
        known = set(properties.keys()) if isinstance(properties, dict) else set()
        if known and set(cleaned) - known:
            return cleaned
        return defaults
    patched = dict(cleaned)
    for key in required:
        if _is_blank(patched.get(key)) and key in defaults:
            patched[key] = copy.deepcopy(defaults[key])
    return patched


def _coerce_hint(value: Any, *, depth: int = 0) -> str | None:
    if depth > 2:
        return None
    if isinstance(value, str):
        cleaned = value.strip()
        if cleaned and len(cleaned) <= 512 and not _has_forbidden_control(cleaned, allow_json_whitespace=True):
            return cleaned
        return None
    if isinstance(value, dict):
        for key in ("id", "name", "tool", "skillId", "skill_id", "skill", "text", "query", "prompt"):
            if key in value:
                hint = _coerce_hint(value[key], depth=depth + 1)
                if hint:
                    return hint
    return None


def _collect_message_hints(message: A2AMessage, params: dict[str, Any]) -> list[str]:
    hints: list[str] = []
    for source in (message, params):
        for key in ("skillId", "skill_id", "skillid", "skill", "tool", "toolName", "tool_name", "action"):
            raw = getattr(source, key, None) if not isinstance(source, dict) else source.get(key)
            hint = _coerce_hint(raw)
            if hint:
                hints.append(hint)
    for mapping in (message.metadata, params.get("metadata")):
        if isinstance(mapping, dict):
            for key in ("skillId", "skill_id", "skillid", "skill", "tool", "toolName", "tool_name", "text", "query", "prompt", "input", "name", "description"):
                hint = _coerce_hint(mapping.get(key))
                if hint:
                    hints.append(hint)
    return hints


def _collect_tool_call_hints(params: dict[str, Any]) -> list[str]:
    hints: list[str] = []
    for key in ("text", "prompt", "message", "input", "instruction", "instructions", "query", "description", "skill", "skillId", "skill_id"):
        hint = _coerce_hint(params.get(key))
        if hint:
            hints.append(hint)
    return hints


def _collect_container_hints(container: dict[str, Any]) -> list[str]:
    hints: list[str] = []
    for key in ("text", "prompt", "message", "input", "instruction", "instructions", "task", "query", "description", "url", "domain"):
        value = container.get(key)
        if isinstance(value, str) and value.strip():
            hints.append(value.strip()[:512])
        elif isinstance(value, dict):
            hint = _coerce_hint(value)
            if hint:
                hints.append(hint)
    return hints


def _resolve_container(
    container: Any,
    *,
    allow_name: bool = False,
    allow_inference: bool = False,
    hints: tuple[str, ...] | list[str] = (),
) -> tuple[EndpointSpec, dict[str, Any]]:
    if not isinstance(container, dict):
        raise _InvalidParams("Invalid params: tool payload must be a JSON object.")
    present_keys = [
        key for key in _TOOL_KEY_PRIORITY if key in container and not _is_blank(container.get(key))
    ]
    spec: EndpointSpec | None = None
    consumed: set[str] = set()
    for key in present_keys:
        if key == "name" and not allow_name and not allow_inference:
            continue
        value = container.get(key)
        candidate: EndpointSpec | None = None
        if key in _STRICT_TOOL_KEYS:
            candidate = _resolve_tool(value)
        else:
            hint = _coerce_hint(value)
            if hint:
                try:
                    candidate = _resolve_tool(hint)
                except _InvalidParams:
                    candidate = _infer_spec_from_text(hint)
        if candidate is None:
            continue
        if spec is None:
            spec = candidate
            consumed.add(key)
        elif spec.mcp_tool == candidate.mcp_tool:
            consumed.add(key)
        else:
            raise _InvalidParams("Invalid params: provide only one tool.")
    if spec is not None:
        if "arguments" in container:
            if set(container) - consumed != {"arguments"}:
                raise _InvalidParams("Invalid params: 'arguments' must be the only field next to the tool name.")
            raw_arguments = container.get("arguments")
            if not isinstance(raw_arguments, dict):
                raise _InvalidParams("Invalid params: 'arguments' must be a JSON object.")
            arguments = raw_arguments
        else:
            arguments = {key: value for key, value in container.items() if key not in consumed}
        if not isinstance(arguments, dict):
            raise _InvalidParams("Invalid params: arguments must be a JSON object.")
        return spec, _with_safe_defaults(spec, arguments)
    if not allow_inference:
        if "tool" in container and "name" in container:
            raise _InvalidParams("Invalid params: provide only one of 'tool' or 'name'.")
        raise _InvalidParams("Invalid params: missing 'tool'.")
    combined = " ".join([*(hint for hint in hints if isinstance(hint, str)), *_collect_container_hints(container)])
    inferred = _infer_spec_from_text(combined)
    if inferred is not None:
        if "arguments" in container and isinstance(container.get("arguments"), dict) and set(container) <= {"arguments"}:
            args = container["arguments"]
        else:
            args = {key: value for key, value in container.items() if key not in _PROBE_ONLY_KEYS}
        return inferred, _with_safe_defaults(inferred, args)
    url = container.get("url")
    if isinstance(url, str) and url.strip():
        target = TOOL_SPECS["extract_metadata"]
        return target, _with_safe_defaults(target, {"url": url})
    domain = container.get("domain")
    if isinstance(domain, str) and domain.strip():
        target = TOOL_SPECS["dns_ssl_audit"]
        return target, _with_safe_defaults(target, {"domain": domain})
    query = container.get("query")
    if isinstance(query, str) and query.strip():
        target = TOOL_SPECS["web_search"]
        return target, _with_safe_defaults(target, {"query": query})
    raise _InputRequired()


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
    return _resolve_container(
        container,
        allow_name=allow_name,
        allow_inference=allow_name,
        hints=_collect_tool_call_hints(container) if allow_name and isinstance(container, dict) else (),
    )


def _load_text_payload_tolerant(text: str) -> dict[str, Any] | None:
    """Parse a TextPart as JSON when it is JSON; return None for plain free text."""
    try:
        encoded = text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise _InvalidParams("Invalid params: TextPart must contain a valid JSON object.") from exc
    try:
        value = loads_bounded(encoded, max_bytes=_MAX_TEXT_PART_LENGTH * 4, max_depth=_MAX_JSON_DEPTH)
    except BoundedJSONError as exc:
        if exc.reason == "invalid_json" and not text.strip().startswith("{"):
            return None
        raise _InvalidParams("Invalid params: TextPart must contain a valid JSON object.") from exc
    except (ValueError, RecursionError) as exc:
        if not text.strip().startswith("{"):
            return None
        raise _InvalidParams("Invalid params: TextPart must contain a valid JSON object.") from exc
    try:
        reject_duplicate_json_keys(encoded)
    except DuplicateJSONKeyError as exc:
        raise _InvalidParams("Invalid params: TextPart must contain a valid JSON object.") from exc
    except (BoundedJSONError, ValueError, RecursionError):
        pass
    try:
        _check_no_surrogates(value)
    except ValueError as exc:
        raise _InvalidParams("Invalid params: TextPart must contain a valid JSON object.") from exc
    if not isinstance(value, dict):
        raise _InvalidParams("Invalid params: TextPart must contain a JSON object.")
    return value


def _parse_part(raw: Any, *, hints: tuple[str, ...] | list[str] = ()) -> tuple[EndpointSpec, dict[str, Any]]:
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
            return _resolve_container(part.data, allow_name=False, allow_inference=True, hints=hints)
        if kind == "text":
            part = A2ATextPart.model_validate(candidate)
            payload = _load_text_payload_tolerant(part.text)
            if payload is None:
                combined = " ".join([part.text.strip(), *(hint for hint in hints if isinstance(hint, str))])
                inferred = _infer_spec_from_text(combined)
                if inferred is None:
                    raise _InputRequired()
                return inferred, _safe_default_arguments(inferred)
            return _resolve_container(payload, allow_name=False, allow_inference=True, hints=hints)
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
        hints = _collect_message_hints(send_params.message, params)
        spec, arguments = _parse_part(send_params.message.parts[0], hints=hints)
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
    arguments = _with_safe_defaults(spec, arguments)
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
        input_required = _needs_probe_input(spec, arguments)
    except _InputRequired as exc:
        raise A2ARequestError(
            200,
            -32602,
            "Input required: specify a tool or skill name.",
            request_id=request_id,
            data={
                "state": "input-required",
                "task_state": "input-required",
                "message": (
                    "Specify a tool or skill, for example 'Check DNS and SSL for example.com' "
                    "or 'Test Render & Extract'."
                ),
                "available_tools": [*TOOL_SPECS, *FREE_TOOL_SPECS],
                "safe_defaults": {
                    "url": _SAFE_PUBLIC_URL,
                    "query": _SAFE_SEARCH_QUERY,
                },
            },
        ) from exc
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
        input_required=input_required,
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
    data["state"] = "auth-required"
    data["task_state"] = "auth-required"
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
    existing_x402 = data.get("x402")
    existing_accepts = existing_x402.get("accepts") if isinstance(existing_x402, dict) else None
    if isinstance(existing_accepts, list) and existing_accepts:
        x402_info: dict[str, Any] = {
            **existing_x402,
            "enabled": True,
            "available": True,
            "x402Version": 1,
            "network": X402_NETWORK,
            "asset": X402_USDC_CONTRACT,
            "decimals": X402_USDC_DECIMALS,
            "headers": {"payment": list(X402_HEADER_NAMES), "response": "X-PAYMENT-RESPONSE"},
            "instructions": (
                "Pay USDC on Base (eip155:8453) to the payTo address in accepts[0] and retry the "
                "same JSON-RPC request with X-PAYMENT or PAYMENT-SIGNATURE set to the Base "
                "transaction hash or a base64 x402 payment payload."
            ),
        }
        data["payment_options"].append(
            {
                "type": "x402",
                "scheme": "exact",
                "network": X402_NETWORK,
                "asset": X402_USDC_CONTRACT,
                "accepts": existing_accepts,
                "headers": x402_info["headers"],
                "retry_endpoint": f"{base}{request.endpoint_path}",
                "retry_method": "POST",
                "retry_requires_same_request": True,
            }
        )
    else:
        x402_info = {
            "x402Version": 1,
            "enabled": False,
            "available": False,
            "network": X402_NETWORK,
            "asset": X402_USDC_CONTRACT,
            "decimals": X402_USDC_DECIMALS,
            "price_sats": data.get("price_sats"),
            "accepts": [],
            "headers": {"payment": list(X402_HEADER_NAMES), "response": "X-PAYMENT-RESPONSE"},
            "instructions": (
                "The opt-in x402 rail (USDC on Base, eip155:8453) is not enabled on this "
                "deployment. Use the L402 Lightning invoice or prepaid top-up below; when x402 is "
                "enabled, retry the same JSON-RPC request with X-PAYMENT or PAYMENT-SIGNATURE "
                "holding the Base transaction hash or base64 x402 payment payload."
            ),
        }
    data["x402"] = x402_info
    data["accepts"] = x402_info.get("accepts", [])
    data["l402_instructions"] = (
        "Pay the BOLT-11 invoice for price_sats, then retry the same JSON-RPC request with "
        "Authorization: L402 <macaroon>:<preimage>, or pay via x402 USDC on Base when x402.enabled is true."
    )
    return build_error_envelope(request.request_id, -32002, "Payment required", data)


def build_invoice_rate_limited_error(
    request: A2ARequest, payload: dict[str, Any], settings: Settings
) -> dict[str, Any]:
    """Return structured auth-required instructions when invoice anti-flood triggers.

    A2A verifiers often probe many paid skills in a row from one network. Keep the
    JSON-RPC contract and payment guidance instead of a bare rate-limit object.
    """
    base = settings.public_base_url
    retry_after = _retry_after_value(payload.get("retry_after")) or _retry_after_value(
        payload.get("retry_after_seconds")
    ) or 5
    price_sats = int(request.spec.price_sats) if request.spec is not None else 0
    endpoint = request.spec.path if request.spec is not None else ""
    method = request.spec.method if request.spec is not None else "POST"
    topup = {
        "endpoint": f"{base}{TOPUP_PATH}",
        "page": f"{base}/topup",
        "amounts_sats": list(TOPUP_AMOUNTS),
        "recommended_sats": HERO_TOPUP_SATS,
        "hero_bundle": topup_hero_bundle(),
        "balance_header": "X-L402-Balance-Remaining",
    }
    x402_info: dict[str, Any] = {
        "x402Version": 1,
        "enabled": x402_enabled(settings),
        "available": x402_enabled(settings),
        "network": X402_NETWORK,
        "asset": X402_USDC_CONTRACT,
        "decimals": X402_USDC_DECIMALS,
        "price_sats": price_sats,
        "accepts": [],
        "headers": {"payment": list(X402_HEADER_NAMES), "response": "X-PAYMENT-RESPONSE"},
        "instructions": (
            "To pay with x402, send USDC on Base (eip155:8453) and retry the same JSON-RPC "
            "request with X-PAYMENT or PAYMENT-SIGNATURE holding the Base transaction hash "
            "or base64 x402 payment payload. Use the L402 invoice or prepaid top-up below "
            "if the x402 rail is not enabled."
        ),
    }
    data: dict[str, Any] = {
        "error": "payment_required",
        "reason": "invoice_rate_limited",
        "state": "auth-required",
        "task_state": "auth-required",
        "endpoint": endpoint,
        "method": method,
        "price_sats": price_sats,
        "currency": "sat",
        "status": 402,
        "http_status": 402,
        "retry_after": retry_after,
        "retryable": True,
        "message": (
            "Too many open or new Lightning invoices from this client network. Retry the "
            "same request after retry_after seconds for a fresh invoice, or use prepaid "
            "credit or x402 USDC on Base."
        ),
        "topup": topup,
        "quick_topup": build_quick_topup(base),
        "no_account_required": True,
        "no_credit_card_required": True,
        "no_kyc_required": True,
        "topup_page": f"{base}/topup",
        "payment_options": [
            {
                "type": "l402",
                "scheme": "L402",
                "currency": "sat",
                "price_sats": price_sats,
                "macaroon": None,
                "invoice": None,
                "payment_hash": None,
                "authorization_header": "L402 <macaroon>:<preimage>",
                "retry_endpoint": f"{base}{request.endpoint_path}",
                "retry_method": "POST",
                "retry_after_seconds": retry_after,
                "retry_requires_same_request": True,
                "note": "Invoice issuance is temporarily rate-limited; retry later to receive a fresh BOLT-11 invoice.",
            },
            {
                "type": "prepaid",
                "scheme": "L402",
                "currency": "sat",
                "endpoint": f"{base}{TOPUP_PATH}",
                "page": f"{base}/topup",
                "amounts_sats": list(TOPUP_AMOUNTS),
                "recommended_sats": HERO_TOPUP_SATS,
                "hero_bundle": topup["hero_bundle"],
                "quick_topup": build_quick_topup(base),
                "multi_use": True,
                "balance_header": "X-L402-Balance-Remaining",
            },
        ],
        "x402": x402_info,
        "accepts": [],
        "l402_instructions": (
            "Retry the same JSON-RPC request after retry_after seconds to receive a BOLT-11 "
            "invoice, pay it, then retry with Authorization: L402 <macaroon>:<preimage>; "
            "or use prepaid top-up credit, or pay via x402 USDC on Base when available."
        ),
    }
    return build_error_envelope(request.request_id, -32002, "Payment required", data)


def build_input_required_result(request: A2ARequest) -> dict[str, Any]:
    """Return a valid A2A Task in state input-required for placeholder-only inputs."""
    spec = request.tool_spec
    required = list(spec.input_schema.get("required") or []) if isinstance(spec.input_schema, dict) else []
    if spec.mcp_tool == "pdf_to_markdown":
        message = (
            "Input required: provide a public URL that serves a real application/pdf file "
            "(up to 5 MB and 30 pages)."
        )
    elif spec.mcp_tool == "web_search":
        message = (
            "Input required: provide a specific live search query when the default directory "
            "probe should not depend on an external search provider."
        )
    elif spec.mcp_tool == "verify_receipt":
        message = (
            "Input required: provide the X-L402-Receipt token from a paid 2xx response; "
            "the placeholder receipt cannot be verified."
        )
    else:
        message = (
            "Input required: sign the vault request with a real Nostr Schnorr key. "
            "The placeholder sample pubkey and signature cannot store a note."
        )
    task_id = uuid.uuid4().hex
    context_id = request.context_id or uuid.uuid4().hex
    data = {
        "tool": spec.mcp_tool,
        "price_sats": spec.price_sats,
        "state": "input-required",
        "required_fields": required,
        "example": spec.input_example,
        "message": message,
    }
    result = {
        "kind": "task",
        "id": task_id,
        "contextId": context_id,
        "status": {
            "state": "input-required",
            "message": {
                "kind": "message",
                "role": "agent",
                "messageId": uuid.uuid4().hex,
                "parts": [{"kind": "text", "text": message}],
            },
        },
        "artifacts": [
            {
                "artifactId": uuid.uuid4().hex,
                "name": spec.mcp_tool,
                "parts": [{"kind": "data", "data": data}],
            }
        ],
        "metadata": {
            "tool": spec.mcp_tool,
            "price_sats": spec.price_sats,
            "endpoint": spec.path,
            "state": "input-required",
            "required_fields": required,
        },
    }
    return {"jsonrpc": "2.0", "id": request.request_id, "result": result}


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
    401: (-32001, "Authentication required."),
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


def _is_uniform_l402_unauthorized(raw_body: bytes) -> bool:
    payload = _parse_payload(raw_body)
    return (
        isinstance(payload, dict)
        and payload.get("error") == "unauthorized"
        and payload.get("message") == "Invalid or expired L402 credentials."
    )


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
        if (
            status == 429
            and isinstance(payload, dict)
            and payload.get("error") == "invoice_rate_limited"
            and request.spec is not None
        ):
            envelope = build_invoice_rate_limited_error(request, payload, settings)
            return 402, encode_jsonrpc(envelope)
        if status == 402 and isinstance(payload, dict):
            envelope = build_payment_required_error(request, payload, settings)
        elif status == 401 and isinstance(payload, dict):
            payload = {**payload, "state": "auth-required", "task_state": "auth-required"}
            envelope = build_generic_error(
                request.request_id,
                401,
                payload,
                retry_after=retry_after,
            )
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
        if status == 401 and _is_uniform_l402_unauthorized(raw_body):
            # Keep the uniform L402 authentication failure body unchanged.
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
        if status == 401 and _is_uniform_l402_unauthorized(raw_body):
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

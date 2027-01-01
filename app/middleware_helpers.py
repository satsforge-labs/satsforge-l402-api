"""L402 paywall middleware (free tier, single-use tokens, prepaid credit) and 402 challenge bodies.

Rate limiting, security headers and body size limits live in ``app.http_guards``.
Billing finalization (settle on HTTP 2xx, release otherwise) lives in ``app.billing``.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable
from urllib.parse import urlsplit

from pydantic import ValidationError
from starlette.datastructures import Headers

from .catalog import (
    HERO_TOPUP_SATS,
    MCP_UVX_COMMAND,
    TOPUP_AMOUNTS,
    TOPUP_PATH,
    EndpointSpec,
    build_quick_topup,
    topup_hero_bundle,
)
from .bounded_json import MAX_JSON_BYTES, BoundedJSONError, loads_bounded
from .config import Settings
from .discovery import _discovery_links
from .errors import AppError
from .l402 import PaymentChallenge
from .receipts import normalized_request_target
from .reputation import decode_nostr_npub
from .request_validation import (
    DuplicateJSONKeyError,
    prevalidate_paid_request,
    reject_duplicate_json_keys,
    validation_error_payload,
)

logger = logging.getLogger("app.api")


def request_agent_npub(scope: dict[str, Any]) -> str:
    """Return a valid X-Agent-Npub header value, or an empty string."""
    headers = scope.get("headers")
    if not headers:
        return ""
    raw = Headers(raw=list(headers)).get("x-agent-npub")
    if not raw:
        return ""
    candidate = str(raw).strip()
    if not candidate or decode_nostr_npub(candidate) is None:
        return ""
    return candidate


def _iso_epoch(epoch_seconds: int) -> str:
    return datetime.fromtimestamp(epoch_seconds, tz=timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def build_payment_required_body(
    challenge: PaymentChallenge,
    spec: EndpointSpec,
    settings: Settings,
    reason: str,
    *,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    base = settings.public_base_url
    discovery_links = _discovery_links(settings)
    body: dict[str, Any] = {
        "error": "payment_required",
        "reason": reason,
        "endpoint": spec.path,
        "method": spec.method,
        "price_sats": challenge.price_sats,
        "currency": "sat",
        "payment_hash": challenge.payment_hash,
        "invoice": challenge.invoice,
        "macaroon": challenge.macaroon,
        "expires_at": _iso_epoch(
            challenge.expires_at
            if challenge.kind == "prepaid"
            else (challenge.invoice_expires_at or challenge.expires_at)
        ),
        "expires_in_seconds": (
            challenge.expires_in_seconds
            if challenge.kind == "prepaid"
            else (challenge.invoice_expires_in_seconds or challenge.expires_in_seconds)
        ),
        "token_expires_at": _iso_epoch(challenge.expires_at),
        "token_expires_in_seconds": challenge.expires_in_seconds,
        "demo_mode": settings.demo_mode,
        "discovery": discovery_links,
        "topup": {
            "endpoint": f"{base}{TOPUP_PATH}",
            "amounts_sats": list(TOPUP_AMOUNTS),
            "recommended_sats": HERO_TOPUP_SATS,
            "hero_bundle": topup_hero_bundle(),
            "balance_header": "X-L402-Balance-Remaining",
        },
        "quick_topup": build_quick_topup(base),
        "no_account_required": True,
        "no_credit_card_required": True,
        "no_kyc_required": True,
        "mcp_command": MCP_UVX_COMMAND,
        "topup_page": f"{base}/topup",
    }
    onboarding = (
        f" No account, credit card or KYC is required. For repeat calls, buy the {HERO_TOPUP_SATS:,}-sat "
        f"bundle at {base}/topup (5,500 credited sats, up to 1,100 metadata calls or 157 JS renders) or run the satsforge-mcp MCP server via "
        f"{MCP_UVX_COMMAND}."
    )
    if challenge.kind == "prepaid":
        body["token_kind"] = "prepaid"
        body["invoice_expires_at"] = _iso_epoch(challenge.invoice_expires_at or challenge.expires_at)
        body["invoice_expires_in_seconds"] = challenge.invoice_expires_in_seconds or challenge.expires_in_seconds
    if extra:
        body.update(extra)

    if challenge.kind == "prepaid":
        if settings.demo_mode:
            demo_preimage = settings.demo_preimage.get_secret_value()
            body["message"] = (
                "Payment required (DEMO MODE). Pay the top-up invoice with demo_preimage and retry with "
                "'Authorization: L402 <macaroon>:<preimage>' to activate the prepaid balance."
                + onboarding
            )
            body["demo_preimage"] = demo_preimage
            body["instructions"] = [
                (
                    f"1. DEMO MODE is enabled: the invoice is a test invoice for {challenge.price_sats} sats and cannot be paid. "
                    "Use demo_preimage from this response as <preimage>."
                ),
                (
                    f"2. Retry {spec.method} {base}{spec.path} with this header to activate the balance: "
                    f"Authorization: L402 {challenge.macaroon}:{demo_preimage}"
                ),
                (
                    "3. Send the same Authorization header to any paid endpoint. Each successful call deducts "
                    "that endpoint's price and returns X-L402-Balance-Remaining."
                ),
                f"4. No account, credit card or KYC is required. The {HERO_TOPUP_SATS:,}-sat bundle at {base}/topup credits 5,500 sats, up to 1,100 metadata calls or 157 JS renders; MCP clients can run {MCP_UVX_COMMAND}.",
            ]
        else:
            body["message"] = (
                "Payment required. Pay the Lightning invoice, then retry with "
                "'Authorization: L402 <macaroon>:<preimage>' to activate the prepaid balance."
                + onboarding
            )
            body["instructions"] = [
                f"1. Pay the BOLT-11 invoice in the 'invoice' field for {challenge.price_sats} sats and keep the preimage returned by your wallet.",
                (
                    f"2. Retry {spec.method} {base}{spec.path} with this header to activate the balance: "
                    f"Authorization: L402 {challenge.macaroon}:<preimage>"
                ),
                (
                    "3. Send the same Authorization header to any paid endpoint. Each successful call deducts "
                    "that endpoint's price and returns X-L402-Balance-Remaining."
                ),
                f"4. No account, credit card or KYC is required. The {HERO_TOPUP_SATS:,}-sat bundle at {base}/topup credits 5,500 sats, up to 1,100 metadata calls or 157 JS renders; MCP clients can run {MCP_UVX_COMMAND}.",
            ]
        return body

    if settings.demo_mode:
        demo_preimage = settings.demo_preimage.get_secret_value()
        body["message"] = (
            "Payment required (DEMO MODE). Use demo_preimage as the preimage and retry with "
            "'Authorization: L402 <macaroon>:<preimage>'."
            + onboarding
        )
        body["demo_preimage"] = demo_preimage
        body["instructions"] = [
            (
                f"1. DEMO MODE is enabled: the invoice is a test invoice for {challenge.price_sats} sats and cannot be paid. "
                "Use demo_preimage from this response as <preimage>."
            ),
            f"2. Retry {spec.method} {base}{spec.path} with this header: Authorization: L402 {challenge.macaroon}:{demo_preimage}",
            (
                "3. Every 402 challenge creates a single-use token. After it is used or expires, "
                "call the endpoint without a token to get a new challenge."
            ),
        ]
    else:
        body["message"] = (
            "Payment required. Pay the Lightning invoice, then retry with "
            "'Authorization: L402 <macaroon>:<preimage>'."
            + onboarding
        )
        body["instructions"] = [
            f"1. Pay the BOLT-11 invoice in the 'invoice' field for {challenge.price_sats} sats and keep the preimage returned by your wallet.",
            f"2. Retry {spec.method} {base}{spec.path} with this header: Authorization: L402 {challenge.macaroon}:<preimage>",
            (
                "3. Each L402 token is single-use and remains redeemable for at least 24 hours after "
                "its invoice expires. When a token is missing, invalid, expired or already used, the "
                "API returns a new HTTP 402 challenge."
            ),
        ]
    return body


async def _read_request_body(receive: Any) -> bytes | None:
    """Read the (already size-limited) request body. Returns None if the client disconnected."""
    chunks: list[bytes] = []
    while True:
        message = await receive()
        message_type = message.get("type")
        if message_type == "http.disconnect":
            return None
        if message_type != "http.request":
            continue
        chunks.append(message.get("body", b"") or b"")
        if not message.get("more_body", False):
            return b"".join(chunks)


def _replay_body(body: bytes) -> Callable[[], Awaitable[dict[str, Any]]]:
    delivered = False

    async def replay_receive() -> dict[str, Any]:
        nonlocal delivered
        if not delivered:
            delivered = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.disconnect"}

    return replay_receive


def _prevalidation_error(spec: EndpointSpec, body: bytes) -> tuple[int, dict[str, Any], dict[str, str]] | None:
    """Validate paid input before token redemption. Returns (status, body, headers) on error."""
    try:
        reject_duplicate_json_keys(body)
    except DuplicateJSONKeyError as exc:
        return 400, {"error": "invalid_json", "message": str(exc)}, {}
    except BoundedJSONError as exc:
        return 400, {"error": "invalid_json", "message": str(exc)}, {}
    try:
        prevalidate_paid_request(spec, body)
    except ValidationError as exc:
        return 422, validation_error_payload(exc, prefix_body=True), {}
    except BoundedJSONError as exc:
        return 400, {"error": "invalid_json", "message": str(exc)}, {}
    except RecursionError:
        return 400, {
            "error": "invalid_json",
            "message": "The document is too deeply nested to process.",
        }, {}
    except AppError as exc:
        payload: dict[str, Any] = dict(exc.details)
        payload["error"] = exc.error_code
        payload["message"] = exc.message
        return exc.status_code, payload, dict(exc.headers)
    return None


def _service_unavailable(error: str, message: str) -> dict[str, Any]:
    return {"error": error, "message": message, "retry_after_seconds": 5}


_SCRIPTING_UA_PREFIXES = ("curl/", "python-requests/", "go-http-client/", "wget/")
_SCRIPTING_UA_MARKERS = (
    "python-httpx",
    "httpx/",
    "aiohttp",
    "python-urllib",
    "urllib3",
    "node-fetch",
    "undici",
    "axios/",
    "got/",
    "superagent",
    "okhttp",
    "java/",
    "apache-httpclient",
    "ruby",
    "php/",
    "guzzle",
    "perl",
    "libwww-perl",
    "powershell",
    "invoke-webrequest",
    "scrapy",
    "headlesschrome",
    "phantomjs",
    "playwright",
    "puppeteer",
    "selenium",
)


def _is_scripting_user_agent(user_agent: str | None) -> bool:
    """Return True when the User-Agent is empty, a bare HTTP library or a headless runner."""
    value = (user_agent or "").strip().lower()
    if not value:
        return True
    if value.startswith(_SCRIPTING_UA_PREFIXES):
        return True
    return any(marker in value for marker in _SCRIPTING_UA_MARKERS)


def _request_fingerprint(spec: EndpointSpec, body: bytes) -> str:
    """SHA-256 fingerprint of endpoint + normalized target URL/domain/query."""
    target = normalized_request_target(spec, body)
    if not target:
        return ""
    return hashlib.sha256(f"{spec.path}|{target}".encode("utf-8")).hexdigest()


def _target_domain(spec: EndpointSpec, body: bytes) -> str:
    """Extract the normalized target domain from a prevalidated request body."""
    try:
        payload = loads_bounded(body, max_bytes=MAX_JSON_BYTES)
    except (BoundedJSONError, ValueError):
        return ""
    if not isinstance(payload, dict):
        return ""
    if spec.input_field in (
        "url",
        "render",
        "structured_extract",
        "diff_monitor",
        "llms_audit",
        "attestation_diff",
        "fact_verify",
        "llms_generate",
        "site_map_extract",
        "price_watch",
        "table_extract",
    ) and isinstance(payload.get("url"), str):
        try:
            host = urlsplit(payload["url"]).hostname or ""
        except ValueError:
            return ""
    elif spec.input_field == "domain" and isinstance(payload.get("domain"), str):
        host = payload["domain"]
    else:
        return ""
    host = host.strip().lower().rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    if host and not host.isascii():
        try:
            host = host.encode("idna").decode("ascii").lower().rstrip(".")
        except UnicodeError:
            pass
    return host


_MULTI_LABEL_PUBLIC_SUFFIXES = frozenset(
    {
        "ac.uk",
        "co.jp",
        "co.nz",
        "co.uk",
        "co.za",
        "com.au",
        "com.br",
        "com.cn",
        "com.mx",
        "com.sg",
        "com.tr",
        "edu.au",
        "gov.uk",
        "net.au",
        "org.au",
        "org.uk",
    }
)


def _registrable_domain(host: str) -> str:
    """Group subdomains under their registrable domain for the paid domain guard.

    IP literals stay exact. A compact public-suffix list covers common two-label
    suffixes without adding a dependency; unknown TLDs fall back to the last two labels.
    """
    host = host.strip().lower().rstrip(".")
    if not host:
        return ""
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    labels = [label for label in host.split(".") if label]
    if len(labels) <= 2:
        return ".".join(labels)
    last_two = ".".join(labels[-2:])
    if last_two in _MULTI_LABEL_PUBLIC_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last_two

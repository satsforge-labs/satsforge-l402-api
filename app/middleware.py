"""L402 paywall middleware (free tier, single-use tokens, prepaid credit) and 402 challenge bodies.

Rate limiting, security headers and body size limits live in ``app.http_guards``.
Billing finalization (settle on HTTP 200, release otherwise) lives in ``app.billing``.
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import logging
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable
from urllib.parse import urlsplit

from pydantic import ValidationError
from pymacaroons import Macaroon
from starlette.datastructures import Headers

from .a2a import (
    A2A_PATHS,
    A2AEndpointBridge,
    A2ARequestError,
    A2AResponseBridge,
    parse_a2a_request,
    send_jsonrpc_response,
)
from .billing import BillingState, build_billing_send_wrapper
from .catalog import (
    ENDPOINTS_BY_PATH,
    HERO_TOPUP_SATS,
    MCP_UVX_COMMAND,
    TOPUP_AMOUNTS,
    TOPUP_PATH,
    TOPUP_SPEC,
    EndpointSpec,
    build_quick_topup,
    topup_hero_bundle,
)
from .config import Settings
from .discovery import _discovery_links
from .errors import AppError, LightningError, StateStoreError
from .eur import SatsEurConverter
from .http_guards import (
    SECURITY_HEADERS,
    BodySizeLimitMiddleware,
    RateLimitMiddleware,
    SecurityHeadersMiddleware,
    _send_json,
    encode_json_response,
    get_client_ip,
    l402_failure_token_id,
)
from .receipts import (
    RECEIPT_HEADER,
    ReceiptService,
    build_receipt,
    normalized_request_target,
    receipt_store_fields,
)
from .l402 import L402Service, ParsedToken, PaymentChallenge, build_www_authenticate
from .lightning import FallbackLightningBackend
from .models import TopupRequest
from .request_validation import (
    DuplicateJSONKeyError,
    prevalidate_paid_request,
    reject_duplicate_json_keys,
    validation_error_payload,
)
from .state_store import StateStore

logger = logging.getLogger("app.api")

__all__ = [
    "SECURITY_HEADERS",
    "BodySizeLimitMiddleware",
    "L402Middleware",
    "RateLimitMiddleware",
    "SecurityHeadersMiddleware",
    "build_payment_required_body",
    "get_client_ip",
]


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
        "expires_at": _iso_epoch(challenge.expires_at),
        "expires_in_seconds": challenge.expires_in_seconds,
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
        f"bundle at {base}/topup (up to 1,000 calls) or run the satsforge-mcp MCP server via "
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
                f"4. No account, credit card or KYC is required. The {HERO_TOPUP_SATS:,}-sat bundle at {base}/topup pays for up to 1,000 calls; MCP clients can run {MCP_UVX_COMMAND}.",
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
                f"4. No account, credit card or KYC is required. The {HERO_TOPUP_SATS:,}-sat bundle at {base}/topup pays for up to 1,000 calls; MCP clients can run {MCP_UVX_COMMAND}.",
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
                "3. Each L402 token is single-use and valid until expires_at. When a token is missing, "
                "invalid, expired or already used, the API returns a new HTTP 402 challenge."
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
    try:
        prevalidate_paid_request(spec, body)
    except ValidationError as exc:
        return 422, validation_error_payload(exc, prefix_body=True), {}
    except AppError as exc:
        payload: dict[str, Any] = dict(exc.details)
        payload["error"] = exc.error_code
        payload["message"] = exc.message
        return exc.status_code, payload, dict(exc.headers)
    return None


def _service_unavailable(error: str, message: str) -> dict[str, Any]:
    return {"error": error, "message": message, "retry_after_seconds": 5}


_SCRIPTING_UA_PREFIXES = ("curl/", "python-requests/", "go-http-client/", "wget/")


def _is_scripting_user_agent(user_agent: str | None) -> bool:
    """Return True when the User-Agent is empty or a default scripting client."""
    value = (user_agent or "").strip().lower()
    if not value:
        return True
    return value.startswith(_SCRIPTING_UA_PREFIXES)


def _request_fingerprint(spec: EndpointSpec, body: bytes) -> str:
    """SHA-256 fingerprint of endpoint + normalized target URL/domain/query."""
    target = normalized_request_target(spec, body)
    if not target:
        return ""
    return hashlib.sha256(f"{spec.path}|{target}".encode("utf-8")).hexdigest()


def _target_domain(spec: EndpointSpec, body: bytes) -> str:
    """Extract the normalized target domain from a prevalidated request body."""
    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return ""
    if not isinstance(payload, dict):
        return ""
    if spec.input_field in ("url", "render") and isinstance(payload.get("url"), str):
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


class L402Middleware:
    """HTTP 402 / L402 paywall with a free tier, single-use tokens and prepaid credit.

    Billing rules:
    - Free tier: the first ``FREE_CALLS_PER_WINDOW`` successful calls per client network (IPv4 /24, IPv6 /48) in the
      rolling window are free. Invalid input and failed upstream calls do not use a slot.
    - Single-use token: reserved while the request runs and marked spent only when the
      response is HTTP 200. A failed upstream fetch leaves the token unused.
    - Prepaid macaroon: the endpoint price is held during the request and deducted only
      when the response is HTTP 200. A failed upstream fetch leaves the balance untouched.
    """

    def __init__(
        self,
        app: Any,
        *,
        service: L402Service,
        store: StateStore,
        converter: SatsEurConverter,
        receipts: ReceiptService | None = None,
    ) -> None:
        self.app = app
        self._service = service
        self._store = store
        self._converter = converter
        self._receipts = receipts or ReceiptService(self._service.settings)
        # All invoice coalescing, token reservations and prepaid holds live in SQLite,
        # so multiple API workers and replicas coordinate without in-process state.

    # ------------------------------------------------------------------
    # Small helpers
    # ------------------------------------------------------------------

    async def _send_unavailable(
        self,
        scope: dict[str, Any],
        receive: Any,
        send: Any,
        error: str,
        message: str,
        *,
        reason: str | None = None,
        retry_after: int = 5,
    ) -> None:
        retry = max(1, int(retry_after))
        payload = _service_unavailable(error, message)
        payload["retry_after_seconds"] = retry
        if reason:
            payload["reason"] = reason
        await _send_json(
            scope,
            receive,
            send,
            503,
            payload,
            headers={"Retry-After": str(retry), "Cache-Control": "no-store"},
        )

    async def _send_unauthorized(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        """One uniform 401 body for every L402 authentication failure."""
        scope["l402_auth"] = "invalid"
        scope["l402_context"] = "invalid_credentials"
        await _send_json(
            scope,
            receive,
            send,
            401,
            {"error": "unauthorized", "message": "Invalid or expired L402 credentials."},
            headers={"WWW-Authenticate": "L402", "Cache-Control": "no-store"},
        )

    @staticmethod
    def _lightning_failure_reason(exc: LightningError) -> str | None:
        reason = getattr(exc, "reason", None)
        return reason if reason in ("lightning_backend_timeout", "lightning_circuit_open") else None

    async def _send_paid_guard_rejection(
        self,
        scope: dict[str, Any],
        receive: Any,
        send: Any,
        error: str,
        retry_after: int,
    ) -> None:
        retry = max(1, int(retry_after))
        if error == "paid_web_search_cap_reached":
            payload = {
                "error": "paid_web_search_cap_reached",
                "message": "The daily paid web-search cap is reached. Retry after the window resets.",
                "retry_after_seconds": retry,
            }
        else:
            payload = {
                "error": "paid_domain_rate_limited",
                "message": "This target domain reached its hourly paid-call limit. Retry later.",
                "retry_after_seconds": retry,
            }
        await _send_json(
            scope,
            receive,
            send,
            429,
            payload,
            headers={"Retry-After": str(retry), "Cache-Control": "no-store"},
        )

    async def _check_paid_cost_guards(
        self,
        scope: dict[str, Any],
        receive: Any,
        send: Any,
        spec: EndpointSpec,
        body: bytes,
        *,
        token_id: str | None,
        consume: bool,
    ) -> bool:
        settings = self._service.settings
        domain = _registrable_domain(_target_domain(spec, body))
        is_search = spec.path == "/v1/web-search"
        try:
            result = await asyncio.to_thread(
                self._store.check_paid_guards,
                token_id=token_id,
                target_domain=domain,
                domain_limit=settings.paid_per_domain_hourly_limit,
                domain_global_limit=settings.paid_domain_global_hourly_limit,
                search_cap=settings.paid_web_search_daily_cap,
                is_search=is_search,
                consume=consume,
            )
        except StateStoreError as exc:
            logger.error("State store error on %s: %s", spec.path, exc)
            await self._send_unavailable(
                scope,
                receive,
                send,
                "state_store_unavailable",
                "The rate-limit state could not be updated. Try again shortly.",
            )
            return False
        if not result.allowed:
            await self._send_paid_guard_rejection(
                scope,
                receive,
                send,
                str(result.error or "paid_domain_rate_limited"),
                result.retry_after,
            )
            return False
        return True

    async def _enforce_paid_cost_guards(
        self,
        scope: dict[str, Any],
        receive: Any,
        send: Any,
        spec: EndpointSpec,
        body: bytes,
        *,
        token_id: str | None = None,
    ) -> bool:
        """Apply per-token domain and global search caps after reservation and before the call."""
        return await self._check_paid_cost_guards(
            scope, receive, send, spec, body, token_id=token_id, consume=True
        )

    async def _precheck_paid_cost_guards(
        self,
        scope: dict[str, Any],
        receive: Any,
        send: Any,
        spec: EndpointSpec,
        body: bytes,
    ) -> bool:
        """Check global domain and search caps before issuing a single-use 402 invoice."""
        return await self._check_paid_cost_guards(
            scope, receive, send, spec, body, token_id=None, consume=False
        )

    async def _reject_demo_token_in_live(
        self, scope: dict[str, Any], receive: Any, send: Any, payment_id: str
    ) -> bool:
        """Return True when a demo-provider token must be rejected in live mode."""
        if self._service.settings.demo_mode or not payment_id:
            return False
        try:
            is_demo = await asyncio.to_thread(
                self._store.token_uses_demo_provider, payment_id
            )
        except StateStoreError as exc:
            logger.error("State store error while checking the token provider: %s", exc)
            await self._send_unavailable(
                scope,
                receive,
                send,
                "state_store_unavailable",
                "The payment state could not be read. Try again shortly.",
            )
            return True
        if is_demo:
            await self._send_unauthorized(scope, receive, send)
            return True
        return False

    async def _release_token_safely(self, payment_id: str) -> None:
        try:
            await asyncio.to_thread(self._store.release_token, payment_id)
        except StateStoreError as exc:
            logger.warning("Could not release the token reservation: %s", exc)

    async def _release_free_safely(self, reservation_id: int) -> None:
        try:
            await asyncio.to_thread(self._store.release_free_call, reservation_id)
        except StateStoreError as exc:
            logger.warning("Could not release the free-call reservation: %s", exc)

    async def _release_prepaid_lock_safely(self, payment_id: str) -> None:
        try:
            await asyncio.to_thread(self._store.release_prepaid_lock, payment_id)
        except StateStoreError as exc:
            logger.warning("Could not release the prepaid activation lock: %s", exc)

    async def _release_prepaid_hold_safely(self, hold_id: str) -> None:
        try:
            await asyncio.to_thread(self._store.release_prepaid_hold, hold_id)
        except StateStoreError as exc:
            logger.warning("Could not release the prepaid hold: %s", exc)

    async def _delete_challenge_safely(self, payment_id: str | None) -> None:
        if not payment_id:
            return
        try:
            await asyncio.to_thread(self._store.delete_challenge, payment_id)
        except StateStoreError as exc:
            logger.warning("Could not delete the pending invoice slot: %s", exc)

    async def _send_invoice_limited(
        self, scope: dict[str, Any], receive: Any, send: Any, retry_after: int
    ) -> None:
        retry = max(1, int(retry_after))
        await _send_json(
            scope,
            receive,
            send,
            429,
            {
                "error": "invoice_rate_limited",
                "message": "Too many open or new Lightning invoices from this client network. Retry later.",
                "retry_after_seconds": retry,
            },
            headers={"Retry-After": str(retry), "Cache-Control": "no-store"},
        )

    def _build_receipt(
        self,
        *,
        endpoint: str,
        target_text: str,
        response_body: bytes,
        sats_charged: int,
    ) -> tuple[dict[str, Any], str]:
        return build_receipt(
            self._receipts,
            endpoint=endpoint,
            target_text=target_text,
            response_body=response_body,
            sats_charged=sats_charged,
            ts=self._service.now(),
        )

    @staticmethod
    def _payment_id_from_macaroon(macaroon: str) -> str:
        try:
            identifier = Macaroon.deserialize(macaroon).identifier
            if isinstance(identifier, bytes):
                identifier = identifier.decode("utf-8", errors="replace")
            return str(identifier).split(":", 1)[1]
        except Exception:
            return ""

    @staticmethod
    def _challenge_from_record(record: dict[str, Any], now_epoch: int) -> PaymentChallenge:
        kind = str(record.get("kind") or "single")
        expires_at = int(record["expires_at"])
        invoice_expires_at = int(record["invoice_expires_at"])
        return PaymentChallenge(
            macaroon=str(record["macaroon"]),
            invoice=str(record["invoice"]),
            payment_hash=str(record["payment_hash"]),
            price_sats=int(record["amount_sats"]),
            resource=str(record["endpoint"]),
            expires_at=expires_at,
            expires_in_seconds=max(1, expires_at - now_epoch),
            kind=kind,
            invoice_expires_at=invoice_expires_at if kind == "prepaid" else None,
            invoice_expires_in_seconds=max(1, invoice_expires_at - now_epoch) if kind == "prepaid" else None,
            provider=str(record.get("provider") or ""),
        )

    async def _record_metric_safely(self, metric: str, endpoint: str) -> None:
        try:
            await asyncio.to_thread(self._store.record_metric, metric, endpoint)
        except StateStoreError as exc:
            logger.warning("Could not record the %s metric: %s", metric, exc)

    async def _issue_challenge(
        self,
        scope: dict[str, Any],
        receive: Any,
        send: Any,
        *,
        spec: EndpointSpec,
        reason: str,
        amount_sats: int | None = None,
        extra_headers: dict[str, str] | None = None,
        extra_body: dict[str, Any] | None = None,
    ) -> None:
        settings = self._service.settings
        # Invoice reuse uses the exact client IP (IPv4 /32, IPv6 /64); the store keeps
        # the /24 and /48 network buckets for quota accounting.
        client_ip = get_client_ip(
            scope,
            settings.trust_proxy_headers,
            trusted_proxy_header=settings.trusted_proxy_header,
            trusted_proxy_hops=settings.trusted_proxy_hops,
            trusted_proxy_ips=settings.trusted_proxy_ips,
            ipv6_prefix=64,
        )
        request_headers = Headers(scope=scope)
        token_id = l402_failure_token_id(request_headers.get("authorization"))
        is_prepaid = spec.kind == "prepaid"
        amount = int(amount_sats or 0) if is_prepaid else spec.price_sats
        kind = "prepaid" if is_prepaid else "single"
        reused = False
        challenge: PaymentChallenge | None = None
        pending_id: str | None = None
        quota_limits = {
            "max_open": settings.max_open_invoices_per_ip,
            "max_per_ip_hour": settings.max_invoices_per_ip_per_hour,
            "max_global_hour": settings.max_invoices_global_per_hour,
            "global_burst": settings.max_invoices_global_burst,
            "global_refill_per_hour": settings.max_invoices_global_per_hour,
            "max_open_prefix": settings.max_open_invoices_per_prefix,
            "max_prefix_per_hour": settings.max_invoices_per_prefix_per_hour,
            "paying_reserve_fraction": settings.invoice_paying_reserve_percent / 100.0,
            "token_id": token_id,
        }
        loop = asyncio.get_running_loop()
        wait_deadline = loop.time() + 25.0
        try:
            while challenge is None and pending_id is None:
                slot = await asyncio.to_thread(
                    self._store.reserve_invoice_slot,
                    client_ip=client_ip,
                    endpoint=spec.path,
                    amount_sats=amount,
                    kind=kind,
                    exclude_demo=not settings.demo_mode,
                    **quota_limits,
                )
                if not slot.allowed:
                    await self._send_invoice_limited(scope, receive, send, slot.retry_after)
                    return
                if slot.challenge is not None:
                    challenge = self._challenge_from_record(slot.challenge, self._service.now())
                    reused = True
                    break
                if slot.pending_id is not None:
                    pending_id = slot.pending_id
                    break
                if slot.wait_pending:
                    # Another worker (in this or another process) owns the pending slot.
                    if loop.time() >= wait_deadline:
                        await self._send_unavailable(
                            scope,
                            receive,
                            send,
                            "invoice_in_progress",
                            "Another request is still creating this invoice. Try again shortly.",
                            retry_after=5,
                        )
                        return
                    await asyncio.sleep(0.1)
                    continue
                await self._send_unavailable(
                    scope,
                    receive,
                    send,
                    "invoice_slot_unavailable",
                    "The invoice slot could not be reserved. Try again shortly.",
                )
                return
        except StateStoreError as exc:
            logger.error("State store error on %s: %s", spec.path, exc)
            await self._send_unavailable(
                scope,
                receive,
                send,
                "state_store_unavailable",
                "The payment state could not be read. Try again shortly.",
            )
            return

        if challenge is None and pending_id is not None:
            lightning_error: LightningError | None = None
            try:
                if is_prepaid:
                    challenge = await self._service.create_topup_challenge(amount)
                else:
                    challenge = await self._service.create_challenge(spec)
                if not settings.demo_mode and str(challenge.provider or "").strip().lower() == "demo":
                    raise LightningError("Demo Lightning provider is disabled when DEMO_MODE=false.")
                payment_id = self._payment_id_from_macaroon(challenge.macaroon)
                try:
                    saved = await asyncio.to_thread(
                        self._store.save_challenge,
                        {
                            "payment_id": payment_id or f"unknown-{challenge.payment_hash}",
                            "client_ip": client_ip,
                            "endpoint": spec.path,
                            "amount_sats": amount,
                            "kind": kind,
                            "macaroon": challenge.macaroon,
                            "invoice": challenge.invoice,
                            "payment_hash": challenge.payment_hash,
                            "expires_at": challenge.expires_at,
                            "invoice_expires_at": challenge.invoice_expires_at or challenge.expires_at,
                            "provider": challenge.provider,
                        },
                        pending_id=pending_id,
                        **quota_limits,
                    )
                except StateStoreError as exc:
                    logger.warning("Could not persist the invoice challenge: %s", exc)
                    await self._delete_challenge_safely(pending_id)
                    await self._send_unavailable(
                        scope,
                        receive,
                        send,
                        "state_store_unavailable",
                        "The invoice challenge could not be recorded. Try again shortly.",
                    )
                    return
                if not saved:
                    # Never return HTTP 402 with an invoice that is not stored.
                    logger.warning("Invoice challenge was not stored for %s; quota full.", spec.path)
                    await self._delete_challenge_safely(pending_id)
                    await self._send_invoice_limited(scope, receive, send, 30)
                    return
                provider_label = (
                    str(challenge.provider or "").strip()
                    or str(getattr(self._service.backend, "provider_name", "") or "").strip()
                )
                if provider_label:
                    await self._record_metric_safely("provider_invoice", provider_label)
                    backend = self._service.backend
                    if isinstance(backend, FallbackLightningBackend) and provider_label != str(
                        getattr(backend, "provider_name", "") or ""
                    ):
                        await self._record_metric_safely("provider_fallback", provider_label)
                if is_prepaid:
                    await self._record_metric_safely("topup_invoice", TOPUP_PATH)
            except LightningError as exc:
                lightning_error = exc
            except BaseException:
                await self._delete_challenge_safely(pending_id)
                raise
            if lightning_error is not None:
                await self._delete_challenge_safely(pending_id)
                logger.error("Lightning invoice creation failed on %s: %s", spec.path, lightning_error)
                await self._send_unavailable(
                    scope,
                    receive,
                    send,
                    "lightning_unavailable",
                    "Could not create a Lightning invoice. Try again shortly.",
                    reason=self._lightning_failure_reason(lightning_error),
                    retry_after=getattr(lightning_error, "retry_after_seconds", None) or 5,
                )
                return
        if challenge is None:  # pragma: no cover - defensive
            await self._send_unavailable(
                scope,
                receive,
                send,
                "invoice_unavailable",
                "Could not prepare a Lightning invoice. Try again shortly.",
            )
            return
        await self._record_metric_safely("challenge_402", spec.path)

        scope["l402_auth"] = "none"
        scope["l402_context"] = f"challenge:{reason}"
        body = build_payment_required_body(challenge, spec, settings, reason, extra=extra_body)
        logger.info(
            "HTTP 402 issued: endpoint=%s price_sats=%d reason=%s reused=%s",
            spec.path,
            challenge.price_sats,
            reason,
            reused,
        )
        headers = {
            "WWW-Authenticate": build_www_authenticate(challenge),
            "Cache-Control": "no-store",
            "X-L402-Price-Sats": str(challenge.price_sats),
            "X-L402-Topup-Url": f"{settings.public_base_url}{TOPUP_PATH}",
        }
        if extra_headers:
            headers.update(extra_headers)
        await _send_json(scope, receive, send, 402, body, headers=headers)

    # ------------------------------------------------------------------
    # Entry point
    # ------------------------------------------------------------------

    async def _call_downstream_app(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        bridge = scope.get("a2a_endpoint_bridge")
        if bridge is not None:
            await bridge(scope, receive, send)
            return
        await self.app(scope, receive, send)

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        method = str(scope.get("method", "GET")).upper()
        path = str(scope.get("path", ""))
        if method == "POST" and path in A2A_PATHS:
            await self._handle_a2a(scope, receive, send, path)
            return
        if method == TOPUP_SPEC.method and path == TOPUP_SPEC.path:
            await self._handle_topup(scope, receive, send)
            return
        spec = ENDPOINTS_BY_PATH.get(path)
        if spec is None or method != spec.method:
            await self.app(scope, receive, send)
            return
        await self._handle_paid(scope, receive, send, spec)

    # ------------------------------------------------------------------
    # A2A JSON-RPC 2.0 bridge: POST /a2a and POST /v1/message:send
    # ------------------------------------------------------------------

    async def _handle_a2a(
        self, scope: dict[str, Any], receive: Any, send: Any, path: str
    ) -> None:
        body = await _read_request_body(receive)
        if body is None:
            return
        try:
            a2a_request = parse_a2a_request(body, endpoint_path=path)
        except A2ARequestError as exc:
            scope["l402_auth"] = "a2a"
            scope["l402_context"] = f"a2a_error:{exc.code}"
            await send_jsonrpc_response(
                scope, receive, send, exc.status_code, exc.payload(), headers={"Cache-Control": "no-store"}
            )
            return
        settings = self._service.settings
        bridge = A2AResponseBridge(send, request=a2a_request, settings=settings)
        endpoint_bridge = A2AEndpointBridge(self.app, request=a2a_request, settings=settings)
        # Route the canonical tool body through the same paid endpoint, free tier,
        # Fair Billing wrapper, validators and service function as POST /v1/*.
        # The inner scope keeps the outer request path intact for logs and errors.
        inner_scope = dict(scope)
        inner_scope["path"] = a2a_request.spec.path
        inner_scope["raw_path"] = a2a_request.spec.path.encode("ascii")
        inner_scope["a2a_original_path"] = path
        inner_scope["a2a_endpoint_bridge"] = endpoint_bridge
        try:
            await self._handle_paid(
                inner_scope, _replay_body(a2a_request.arguments_body), bridge, a2a_request.spec
            )
        finally:
            for key in ("l402_auth", "l402_context"):
                if key in inner_scope:
                    scope[key] = inner_scope[key]

    # ------------------------------------------------------------------
    # Prepaid top-up: POST /v1/topup
    # ------------------------------------------------------------------

    async def _activate_topup(
        self,
        scope: dict[str, Any],
        receive: Any,
        send: Any,
        *,
        token: ParsedToken,
        amount_sats: int,
        settlement_checked: bool = False,
    ) -> None:
        payment_id = token.payment_id or ""
        try:
            lock_state = await asyncio.to_thread(self._store.lock_prepaid_activation, payment_id)
        except StateStoreError as exc:
            logger.error("State store error on %s: %s", TOPUP_SPEC.path, exc)
            await self._send_unavailable(
                scope,
                receive,
                send,
                "state_store_unavailable",
                "The payment state could not be updated. Try again shortly.",
            )
            return
        if lock_state == "already_active":
            try:
                balance = await asyncio.to_thread(self._store.prepaid_balance, payment_id) or 0
            except StateStoreError as exc:
                logger.error("State store error on %s: %s", TOPUP_SPEC.path, exc)
                await self._send_unavailable(
                    scope,
                    receive,
                    send,
                    "state_store_unavailable",
                    "The payment state could not be read. Try again shortly.",
                )
                return
            await self._send_topup_active(
                scope, receive, send, token=token, balance_sats=balance, activated_now=False
            )
            return
        if lock_state == "in_flight":
            await self._issue_challenge(
                scope, receive, send, spec=TOPUP_SPEC, reason="token_in_use", amount_sats=amount_sats
            )
            return
        if not settlement_checked:
            try:
                check = await self._service.check_settlement(token)
            except LightningError as exc:
                logger.error("Lightning verification error on %s: %s", TOPUP_SPEC.path, exc)
                await self._release_prepaid_lock_safely(payment_id)
                await self._send_unavailable(
                    scope,
                    receive,
                    send,
                    "lightning_unavailable",
                    "Payment verification is temporarily unavailable. Try again shortly.",
                    reason=self._lightning_failure_reason(exc),
                    retry_after=getattr(exc, "retry_after_seconds", None) or 5,
                )
                return
            if not check.ok:
                await self._release_prepaid_lock_safely(payment_id)
                await self._issue_challenge(
                    scope,
                    receive,
                    send,
                    spec=TOPUP_SPEC,
                    reason=check.reason or "payment_not_settled",
                    amount_sats=amount_sats,
                )
                return
        btc_eur_rate = await self._converter.get_rate()
        # The activation response body is fully determined before the database write,
        # so the receipt can commit to its exact SHA-256 inside the same transaction.
        response_payload = self._topup_payload(token, amount_sats)
        receipt_payload, receipt_token = self._build_receipt(
            endpoint=TOPUP_PATH,
            target_text=f"amount_sats={amount_sats}",
            response_body=encode_json_response(response_payload),
            sats_charged=amount_sats,
        )
        try:
            activation = await asyncio.to_thread(
                self._store.activate_prepaid,
                payment_id=payment_id,
                payment_hash=token.payment_hash or "",
                amount_sats=amount_sats,
                expires_at=token.expires_at,
                provider=self._service.backend.provider_name,
                btc_eur_rate=btc_eur_rate,
                extend_from_now=True,
                receipt=receipt_store_fields(receipt_payload),
            )
        except StateStoreError as exc:
            logger.error("State store error on %s: %s", TOPUP_SPEC.path, exc)
            await self._release_prepaid_lock_safely(payment_id)
            await self._send_unavailable(
                scope,
                receive,
                send,
                "state_store_unavailable",
                "The payment was verified but could not be recorded. Try again shortly.",
            )
            return
        anchored_receipt = (
            receipt_token
            if activation.activated_now and activation.balance_sats == amount_sats
            else None
        )
        await self._send_topup_active(
            scope,
            receive,
            send,
            token=token,
            balance_sats=activation.balance_sats,
            activated_now=activation.activated_now,
            milestone=activation.milestone_reached_now,
            receipt_token=anchored_receipt,
        )

    async def _reject_prevalidation(
        self,
        scope: dict[str, Any],
        receive: Any,
        send: Any,
        spec: EndpointSpec,
        body: bytes,
        rejection: tuple[int, dict[str, Any], dict[str, str]],
    ) -> None:
        """Reject invalid input and apply a global cooldown to repeated fuzzed payloads."""
        status_code, payload, extra_headers = rejection
        fingerprint = "invalid:" + hashlib.sha256(
            spec.path.encode("utf-8") + b"\x00" + body
        ).hexdigest()
        retry = 0
        recorder = getattr(self._store, "record_invalid_payload", None)
        if callable(recorder):
            try:
                retry = await asyncio.to_thread(recorder, fingerprint)
            except StateStoreError:
                retry = 0
        if retry > 0:
            await _send_json(
                scope,
                receive,
                send,
                429,
                {
                    "error": "rate_limit_exceeded",
                    "message": "Too many invalid requests. Slow down and retry later.",
                    "retry_after_seconds": int(retry),
                },
                headers={"Retry-After": str(int(retry)), "Cache-Control": "no-store"},
            )
            return
        await _send_json(
            scope,
            receive,
            send,
            status_code,
            payload,
            headers={**extra_headers, "Cache-Control": "no-store"},
        )

    async def _handle_topup(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        headers = Headers(scope=scope)
        authorization = headers.get("authorization")
        body = await _read_request_body(receive)
        if body is None:
            return
        rejection = _prevalidation_error(TOPUP_SPEC, body)
        if rejection is not None:
            await self._reject_prevalidation(scope, receive, send, TOPUP_SPEC, body, rejection)
            return
        try:
            request_model = TopupRequest.model_validate_json(body)
        except ValidationError:  # pragma: no cover - already handled by _prevalidation_error
            return
        amount_sats = int(request_model.amount_sats)

        if not authorization:
            await self._issue_challenge(
                scope, receive, send, spec=TOPUP_SPEC, reason="missing_authorization", amount_sats=amount_sats
            )
            return

        token = self._service.parse_authorization(authorization, for_activation=True)
        if not token.valid and token.reason == "token_expired":
            # A prepaid macaroon that was already activated stays valid for paid endpoints.
            # Retrying POST /v1/topup with it after the invoice expiry returns the active
            # balance. If no prepaid row exists yet, check settlement once more: an invoice
            # paid before expiry is still credited through the normal activation path.
            existing = self._service.parse_authorization(authorization)
            if existing.valid and existing.kind == "prepaid" and existing.amount_sats == amount_sats:
                payment_id = existing.payment_id or ""
                if await self._reject_demo_token_in_live(scope, receive, send, payment_id):
                    return
                try:
                    status = await asyncio.to_thread(self._store.prepaid_status, payment_id)
                    balance: int | None = None
                    if status == "active":
                        balance = await asyncio.to_thread(self._store.prepaid_balance, payment_id) or 0
                except StateStoreError as exc:
                    logger.error("State store error on %s: %s", TOPUP_SPEC.path, exc)
                    await self._send_unavailable(
                        scope,
                        receive,
                        send,
                        "state_store_unavailable",
                        "The payment state could not be read. Try again shortly.",
                    )
                    return
                if balance is not None:
                    await self._send_topup_active(
                        scope, receive, send, token=existing, balance_sats=balance, activated_now=False
                    )
                    return
                if status is None:
                    try:
                        settled_check = await self._service.check_settlement(existing)
                    except LightningError as exc:
                        logger.error("Lightning verification error on %s: %s", TOPUP_SPEC.path, exc)
                        await self._send_unavailable(
                            scope,
                            receive,
                            send,
                            "lightning_unavailable",
                            "Payment verification is temporarily unavailable. Try again shortly.",
                            reason=self._lightning_failure_reason(exc),
                            retry_after=getattr(exc, "retry_after_seconds", None) or 5,
                        )
                        return
                    if settled_check.ok:
                        await self._activate_topup(
                            scope,
                            receive,
                            send,
                            token=existing,
                            amount_sats=amount_sats,
                            settlement_checked=True,
                        )
                        return
        if not token.valid:
            await self._send_unauthorized(scope, receive, send)
            return
        if token.kind != "prepaid":
            await self._send_unauthorized(scope, receive, send)
            return
        if token.amount_sats != amount_sats:
            await self._send_unauthorized(scope, receive, send)
            return
        if await self._reject_demo_token_in_live(scope, receive, send, token.payment_id or ""):
            return
        await self._activate_topup(
            scope, receive, send, token=token, amount_sats=amount_sats
        )

    @staticmethod
    def _topup_payload(token: ParsedToken, balance_sats: int) -> dict[str, Any]:
        return {
            "status": "active",
            "amount_sats": token.amount_sats,
            "balance_sats": balance_sats,
            "payment_id": token.payment_id,
            "expires_at": _iso_epoch(token.expires_at or 0),
            "message": (
                "Prepaid balance is active. Send this macaroon and preimage as "
                "'Authorization: L402 <macaroon>:<preimage>' to any paid endpoint. "
                "Each successful call deducts that endpoint's price."
            ),
        }

    async def _send_topup_active(
        self,
        scope: dict[str, Any],
        receive: Any,
        send: Any,
        *,
        token: ParsedToken,
        balance_sats: int,
        activated_now: bool,
        milestone: bool = False,
        receipt_token: str | None = None,
    ) -> None:
        settings = self._service.settings
        payload = self._topup_payload(token, balance_sats)
        response_headers = {
            "X-L402-Balance-Remaining": str(balance_sats),
            "Cache-Control": "no-store",
        }
        if activated_now:
            response_headers["X-L402-Paid-Sats"] = str(token.amount_sats)
        if milestone:
            response_headers["X-Revenue-Milestone"] = f"level-1-{settings.revenue_goal_eur:.2f}-eur"
        if receipt_token:
            response_headers[RECEIPT_HEADER] = receipt_token
        await _send_json(scope, receive, send, 200, payload, headers=response_headers)

    # ------------------------------------------------------------------
    # Paid endpoints
    # ------------------------------------------------------------------

    async def _handle_paid(self, scope: dict[str, Any], receive: Any, send: Any, spec: EndpointSpec) -> None:
        headers = Headers(scope=scope)
        authorization = headers.get("authorization")
        if authorization:
            await self._handle_authorized_paid(scope, receive, send, spec, authorization)
            return
        await self._handle_free_or_challenge(scope, receive, send, spec)

    async def _handle_free_or_challenge(
        self, scope: dict[str, Any], receive: Any, send: Any, spec: EndpointSpec
    ) -> None:
        settings = self._service.settings
        headers = Headers(scope=scope)
        client_ip = get_client_ip(
            scope,
            settings.trust_proxy_headers,
            trusted_proxy_header=settings.trusted_proxy_header,
            trusted_proxy_hops=settings.trusted_proxy_hops,
            trusted_proxy_ips=settings.trusted_proxy_ips,
        )
        body = await _read_request_body(receive)
        if body is None:
            return
        rejection = _prevalidation_error(spec, body)
        # Scripting clients with an empty or default User-Agent skip the free tier.
        if _is_scripting_user_agent(headers.get("user-agent")):
            if not await self._precheck_paid_cost_guards(scope, receive, send, spec, body):
                return
            await self._issue_challenge(scope, receive, send, spec=spec, reason="missing_authorization")
            return
        if settings.free_calls_per_window <= 0 or spec.path == "/v1/render-extract":
            if not await self._precheck_paid_cost_guards(scope, receive, send, spec, body):
                return
            await self._issue_challenge(scope, receive, send, spec=spec, reason="missing_authorization")
            return

        try:
            quota = await asyncio.to_thread(self._store.free_quota, client_ip, spec.path)
        except StateStoreError as exc:
            logger.error("State store error on %s: %s", spec.path, exc)
            await self._send_unavailable(
                scope,
                receive,
                send,
                "state_store_unavailable",
                "The free-tier state could not be read. Try again shortly.",
            )
            return
        if not quota.allowed:
            if not await self._precheck_paid_cost_guards(scope, receive, send, spec, body):
                return
            await self._issue_challenge(
                scope,
                receive,
                send,
                spec=spec,
                reason="free_tier_exhausted",
                extra_headers={
                    "X-Free-Calls-Remaining": "0",
                    "X-Free-Calls-Reset": str(max(1, quota.reset_after_seconds)),
                },
            )
            return

        if rejection is not None:
            logger.info(
                "Free request rejected before execution: endpoint=%s status=%d",
                spec.path,
                rejection[0],
            )
            await self._reject_prevalidation(scope, receive, send, spec, body, rejection)
            return

        target_domain = _target_domain(spec, body)
        fingerprint = _request_fingerprint(spec, body)
        try:
            reservation = await asyncio.to_thread(
                self._store.reserve_free_call,
                client_ip,
                spec.path,
                target_domain,
                fingerprint=fingerprint,
            )
        except StateStoreError as exc:
            logger.error("State store error on %s: %s", spec.path, exc)
            await self._send_unavailable(
                scope,
                receive,
                send,
                "state_store_unavailable",
                "The free-tier state could not be updated. Try again shortly.",
            )
            return
        if reservation is None:
            try:
                quota = await asyncio.to_thread(self._store.free_quota, client_ip, spec.path)
                reset_seconds = max(1, quota.reset_after_seconds)
            except StateStoreError:
                reset_seconds = 1
            if not await self._precheck_paid_cost_guards(scope, receive, send, spec, body):
                return
            await self._issue_challenge(
                scope,
                receive,
                send,
                spec=spec,
                reason="free_tier_exhausted",
                extra_headers={
                    "X-Free-Calls-Remaining": "0",
                    "X-Free-Calls-Reset": str(reset_seconds),
                },
            )
            return

        # Mark the request as free before the route runs so services can reserve paid
        # provider credits and downstream code can see the billing tier.
        scope["l402_auth"] = "free"
        scope["l402_context"] = "free_call"
        state = BillingState()

        async def settle(_response_body: bytes) -> dict[str, str] | None:
            try:
                result = await asyncio.to_thread(
                    self._store.commit_free_call, reservation.reservation_id
                )
            except StateStoreError as exc:
                logger.error("State store error on %s: %s", spec.path, exc)
                return None
            headers = {
                "X-Free-Calls-Remaining": str(result.remaining),
                "X-Free-Calls-Limit": str(result.limit),
                "X-Free-Calls-Reset": str(result.reset_after_seconds),
            }
            if result.limit == 5 and result.remaining in (0, 1):
                headers["X-L402-Topup-Hint"] = f"{settings.public_base_url}{TOPUP_PATH}"
            scope["l402_auth"] = "free"
            scope["l402_context"] = f"free_remaining:{result.remaining}"
            return headers

        async def send_state_error() -> None:
            await self._send_unavailable(
                scope,
                receive,
                send,
                "state_store_unavailable",
                "The free call could not be recorded. Try again shortly.",
            )

        send_wrapper = build_billing_send_wrapper(
            scope=scope,
            send=send,
            state=state,
            settle=settle,
            release=lambda: self._release_free_safely(reservation.reservation_id),
            send_state_error=send_state_error,
            on_failed=lambda status: logger.info(
                "Free request failed with HTTP %d; free call not used: endpoint=%s", status, spec.path
            ),
        )
        try:
            await self._call_downstream_app(scope, _replay_body(body), send_wrapper)
        finally:
            if not state.finalized:
                await self._release_free_safely(reservation.reservation_id)

    async def _handle_authorized_paid(
        self, scope: dict[str, Any], receive: Any, send: Any, spec: EndpointSpec, authorization: str
    ) -> None:
        token = self._service.parse_authorization(authorization)
        if not token.valid:
            await self._send_unauthorized(scope, receive, send)
            return
        if await self._reject_demo_token_in_live(scope, receive, send, token.payment_id or ""):
            return
        if token.kind == "prepaid":
            await self._handle_prepaid_paid(scope, receive, send, spec, token)
            return
        await self._handle_single_use_paid(scope, receive, send, spec, token)

    async def _handle_single_use_paid(
        self, scope: dict[str, Any], receive: Any, send: Any, spec: EndpointSpec, token: ParsedToken
    ) -> None:
        settings = self._service.settings
        scope["l402_auth"] = "single"
        scope["l402_context"] = "paid_call"
        if token.resource != spec.path:
            await self._send_unauthorized(scope, receive, send)
            return
        if token.amount_sats != spec.price_sats:
            await self._send_unauthorized(scope, receive, send)
            return

        payment_id = token.payment_id or ""
        try:
            if await asyncio.to_thread(self._store.is_consumed, payment_id):
                await self._send_unauthorized(scope, receive, send)
                return
        except StateStoreError as exc:
            logger.error("State store error on %s: %s", spec.path, exc)
            await self._send_unavailable(
                scope,
                receive,
                send,
                "state_store_unavailable",
                "The payment state could not be read. Try again shortly.",
            )
            return

        body = await _read_request_body(receive)
        if body is None:
            return
        rejection = _prevalidation_error(spec, body)
        if rejection is not None:
            logger.info(
                "Paid request rejected before redemption: endpoint=%s status=%d",
                spec.path,
                rejection[0],
            )
            await self._reject_prevalidation(scope, receive, send, spec, body, rejection)
            return

        try:
            reservation = await asyncio.to_thread(
                self._store.reserve_token,
                payment_id=payment_id,
                payment_hash=token.payment_hash or "",
                endpoint=spec.path,
                amount_sats=spec.price_sats,
                provider=self._service.backend.provider_name,
            )
        except StateStoreError as exc:
            logger.error("State store error on %s: %s", spec.path, exc)
            await self._send_unavailable(
                scope,
                receive,
                send,
                "state_store_unavailable",
                "The payment state could not be updated. Try again shortly.",
            )
            return
        if reservation == "already_used":
            await self._send_unauthorized(scope, receive, send)
            return
        if reservation == "in_flight":
            await self._send_unauthorized(scope, receive, send)
            return
        # Guard after a successful token reservation so replayed credentials cannot burn
        # a domain's hourly quota; a 429 releases the reservation without charging.
        if not await self._enforce_paid_cost_guards(
            scope, receive, send, spec, body, token_id=payment_id
        ):
            await self._release_token_safely(payment_id)
            return

        # Primary verification is fully local and cryptographic: parse_authorization()
        # already checked SHA256(preimage) == payment_hash. No backend lookup is needed here.
        target_text = normalized_request_target(spec, body)
        state = BillingState()

        async def settle(response_body: bytes) -> dict[str, str] | None:
            receipt_payload, receipt_token = self._build_receipt(
                endpoint=spec.path,
                target_text=target_text,
                response_body=response_body,
                sats_charged=spec.price_sats,
            )
            btc_eur_rate = await self._converter.get_rate()
            try:
                settled = await asyncio.to_thread(
                    self._store.settle_token,
                    payment_id,
                    btc_eur_rate=btc_eur_rate,
                    receipt=receipt_store_fields(receipt_payload),
                )
            except StateStoreError as exc:
                logger.error("State store error on %s: %s", spec.path, exc)
                settled = None
            if settled is None:
                return None
            headers = {
                "X-L402-Paid-Sats": str(spec.price_sats),
                "X-L402-Topup-Hint": f"{settings.public_base_url}{TOPUP_PATH}",
                RECEIPT_HEADER: receipt_token,
            }
            if settled.milestone_reached_now:
                headers["X-Revenue-Milestone"] = f"level-1-{settings.revenue_goal_eur:.2f}-eur"
            logger.info(
                "L402 payment accepted: endpoint=%s amount_sats=%d provider=%s total_sats=%d",
                spec.path,
                spec.price_sats,
                self._service.backend.provider_name,
                settled.total_sats,
            )
            return headers

        async def send_state_error() -> None:
            await self._send_unavailable(
                scope,
                receive,
                send,
                "state_store_unavailable",
                "The payment was verified but could not be recorded. Try again shortly.",
            )

        send_wrapper = build_billing_send_wrapper(
            scope=scope,
            send=send,
            state=state,
            settle=settle,
            release=lambda: self._release_token_safely(payment_id),
            send_state_error=send_state_error,
            on_failed=lambda status: logger.info(
                "Paid request failed with HTTP %d; token left unused: endpoint=%s", status, spec.path
            ),
        )
        try:
            await self._call_downstream_app(scope, _replay_body(body), send_wrapper)
        finally:
            if not state.finalized:
                await self._release_token_safely(payment_id)

    async def _handle_prepaid_paid(
        self, scope: dict[str, Any], receive: Any, send: Any, spec: EndpointSpec, token: ParsedToken
    ) -> None:
        scope["l402_auth"] = "prepaid"
        scope["l402_context"] = "paid_call"
        payment_id = token.payment_id or ""
        try:
            status = await asyncio.to_thread(self._store.prepaid_status, payment_id)
        except StateStoreError as exc:
            logger.error("State store error on %s: %s", spec.path, exc)
            await self._send_unavailable(
                scope,
                receive,
                send,
                "state_store_unavailable",
                "The prepaid state could not be read. Try again shortly.",
            )
            return
        if status == "expired":
            await self._send_unauthorized(scope, receive, send)
            return
        if status is None:
            await self._issue_challenge(scope, receive, send, spec=spec, reason="prepaid_not_activated")
            return
        if status != "active":
            await self._issue_challenge(scope, receive, send, spec=spec, reason="prepaid_not_activated")
            return

        body = await _read_request_body(receive)
        if body is None:
            return
        rejection = _prevalidation_error(spec, body)
        if rejection is not None:
            await self._reject_prevalidation(scope, receive, send, spec, body, rejection)
            return

        loop = asyncio.get_running_loop()
        wait_deadline = loop.time() + 60.0
        while True:
            try:
                reservation = await asyncio.to_thread(
                    self._store.reserve_prepaid_hold,
                    payment_id=payment_id,
                    endpoint=spec.path,
                    amount_sats=spec.price_sats,
                )
            except StateStoreError as exc:
                logger.error("State store error on %s: %s", spec.path, exc)
                await self._send_unavailable(
                    scope,
                    receive,
                    send,
                    "state_store_unavailable",
                    "The prepaid balance could not be reserved. Try again shortly.",
                )
                return
            if reservation.wait and loop.time() < wait_deadline:
                await asyncio.sleep(0.02)
                continue
            break
        if reservation.wait:
            await self._send_unavailable(
                scope,
                receive,
                send,
                "prepaid_concurrency_limited",
                "This prepaid token already has two calls in progress. Try again shortly.",
                retry_after=1,
            )
            return
        if not reservation.allowed:
            await self._issue_challenge(
                scope,
                receive,
                send,
                spec=spec,
                reason="prepaid_insufficient_balance",
                extra_headers={"X-L402-Balance-Remaining": str(reservation.balance_sats)},
                extra_body={"prepaid_balance_sats": reservation.balance_sats},
            )
            return

        hold_id = reservation.hold_id or ""
        if not await self._enforce_paid_cost_guards(
            scope, receive, send, spec, body, token_id=payment_id
        ):
            await self._release_prepaid_hold_safely(hold_id)
            return
        target_text = normalized_request_target(spec, body)
        state = BillingState()

        async def settle(response_body: bytes) -> dict[str, str] | None:
            receipt_payload, receipt_token = self._build_receipt(
                endpoint=spec.path,
                target_text=target_text,
                response_body=response_body,
                sats_charged=spec.price_sats,
            )
            btc_eur_rate = await self._converter.get_rate()
            try:
                charge = await asyncio.to_thread(
                    self._store.settle_prepaid_hold,
                    hold_id,
                    btc_eur_rate=btc_eur_rate,
                    receipt=receipt_store_fields(receipt_payload),
                )
            except StateStoreError as exc:
                logger.error("State store error on %s: %s", spec.path, exc)
                charge = None
            if charge is None:
                return None
            logger.info(
                "Prepaid L402 charge accepted: endpoint=%s amount_sats=%d balance_sats=%d",
                spec.path,
                spec.price_sats,
                charge.balance_sats,
            )
            headers = {
                "X-L402-Paid-Sats": str(spec.price_sats),
                "X-L402-Balance-Remaining": str(charge.balance_sats),
                RECEIPT_HEADER: receipt_token,
            }
            if charge.milestone_reached_now:
                headers["X-Revenue-Milestone"] = (
                    f"level-1-{self._service.settings.revenue_goal_eur:.2f}-eur"
                )
            return headers

        async def send_state_error() -> None:
            await self._send_unavailable(
                scope,
                receive,
                send,
                "state_store_unavailable",
                "The prepaid charge could not be recorded. Try again shortly.",
            )

        send_wrapper = build_billing_send_wrapper(
            scope=scope,
            send=send,
            state=state,
            settle=settle,
            release=lambda: self._release_prepaid_hold_safely(hold_id),
            send_state_error=send_state_error,
            on_failed=lambda status: logger.info(
                "Prepaid request failed with HTTP %d; balance left untouched: endpoint=%s", status, spec.path
            ),
        )
        try:
            await self._call_downstream_app(scope, _replay_body(body), send_wrapper)
        finally:
            if not state.finalized:
                await self._release_prepaid_hold_safely(hold_id)

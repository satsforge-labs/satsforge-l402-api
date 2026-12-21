"""L402 paywall middleware (free tier, single-use tokens, prepaid credit) and 402 challenge bodies.

Rate limiting, security headers and body size limits live in ``app.http_guards``.
Billing finalization (settle on HTTP 200, release otherwise) lives in ``app.billing``.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable

from pydantic import ValidationError
from starlette.datastructures import Headers, MutableHeaders
from starlette.responses import JSONResponse

from .billing import BillingState, build_billing_send_wrapper
from .catalog import ENDPOINTS_BY_PATH, TOPUP_AMOUNTS, TOPUP_PATH, TOPUP_SPEC, EndpointSpec
from .config import Settings
from .discovery import _discovery_links
from .errors import AppError, LightningError, StateStoreError
from .eur import SatsEurConverter
from .http_guards import (
    SECURITY_HEADERS,
    BodySizeLimitMiddleware,
    RateLimitMiddleware,
    RateLimitResult,
    SecurityHeadersMiddleware,
    SlidingWindowRateLimiter,
    _send_json,
    get_client_ip,
)
from .l402 import L402Service, ParsedToken, PaymentChallenge, build_www_authenticate
from .models import TopupRequest
from .request_validation import prevalidate_paid_request, validation_error_payload
from .state_store import StateStore

logger = logging.getLogger("app.api")

__all__ = [
    "SECURITY_HEADERS",
    "BodySizeLimitMiddleware",
    "L402Middleware",
    "RateLimitMiddleware",
    "RateLimitResult",
    "SecurityHeadersMiddleware",
    "SlidingWindowRateLimiter",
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
        "discovery": {
            "llms_txt": discovery_links["llms_txt"],
            "openapi": discovery_links["openapi"],
            "mcp_manifest": discovery_links["mcp_manifest"],
            "agent_card": discovery_links["agent_card"],
        },
        "topup": {
            "endpoint": f"{base}{TOPUP_PATH}",
            "amounts_sats": list(TOPUP_AMOUNTS),
            "balance_header": "X-L402-Balance-Remaining",
        },
    }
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
            ]
        else:
            body["message"] = (
                "Payment required. Pay the Lightning invoice, then retry with "
                "'Authorization: L402 <macaroon>:<preimage>' to activate the prepaid balance."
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
            ]
        return body

    if settings.demo_mode:
        demo_preimage = settings.demo_preimage.get_secret_value()
        body["message"] = (
            "Payment required (DEMO MODE). Use demo_preimage as the preimage and retry with "
            "'Authorization: L402 <macaroon>:<preimage>'."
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


class L402Middleware:
    """HTTP 402 / L402 paywall with a free tier, single-use tokens and prepaid credit.

    Billing rules:
    - Free tier: the first ``FREE_CALLS_PER_WINDOW`` successful calls per client IP in the
      rolling window are free. Invalid input and failed upstream calls do not use a slot.
    - Single-use token: reserved while the request runs and marked spent only when the
      response is HTTP 200. A failed upstream fetch leaves the token unused.
    - Prepaid macaroon: the endpoint price is held during the request and deducted only
      when the response is HTTP 200. A failed upstream fetch leaves the balance untouched.
    """

    def __init__(self, app: Any, *, service: L402Service, store: StateStore, converter: SatsEurConverter) -> None:
        self.app = app
        self._service = service
        self._store = store
        self._converter = converter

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
    ) -> None:
        payload = _service_unavailable(error, message)
        if reason:
            payload["reason"] = reason
        await _send_json(
            scope,
            receive,
            send,
            503,
            payload,
            headers={"Retry-After": "5", "Cache-Control": "no-store"},
        )

    @staticmethod
    def _lightning_failure_reason(exc: LightningError) -> str | None:
        reason = getattr(exc, "reason", None)
        return reason if reason == "lightning_backend_timeout" else None

    def _release_token_safely(self, payment_id: str) -> None:
        try:
            self._store.release_token(payment_id)
        except StateStoreError as exc:
            logger.warning("Could not release the token reservation: %s", exc)

    def _release_free_safely(self, reservation_id: int) -> None:
        try:
            self._store.release_free_call(reservation_id)
        except StateStoreError as exc:
            logger.warning("Could not release the free-call reservation: %s", exc)

    def _release_prepaid_lock_safely(self, payment_id: str) -> None:
        try:
            self._store.release_prepaid_lock(payment_id)
        except StateStoreError as exc:
            logger.warning("Could not release the prepaid activation lock: %s", exc)

    def _release_prepaid_hold_safely(self, hold_id: str) -> None:
        try:
            self._store.release_prepaid_hold(hold_id)
        except StateStoreError as exc:
            logger.warning("Could not release the prepaid hold: %s", exc)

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
        try:
            if spec.kind == "prepaid":
                challenge = await self._service.create_topup_challenge(int(amount_sats or 0))
            else:
                challenge = await self._service.create_challenge(spec)
        except LightningError as exc:
            logger.error("Lightning invoice creation failed on %s: %s", spec.path, exc)
            await self._send_unavailable(
                scope,
                receive,
                send,
                "lightning_unavailable",
                "Could not create a Lightning invoice. Try again shortly.",
                reason=self._lightning_failure_reason(exc),
            )
            return
        body = build_payment_required_body(challenge, spec, settings, reason, extra=extra_body)
        client_ip = get_client_ip(
            scope,
            settings.trust_proxy_headers,
            trusted_proxy_header=settings.trusted_proxy_header,
            trusted_proxy_hops=settings.trusted_proxy_hops,
        )
        logger.info(
            "HTTP 402 issued: endpoint=%s price_sats=%d reason=%s ip=%s",
            spec.path,
            challenge.price_sats,
            reason,
            client_ip,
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

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        method = str(scope.get("method", "GET")).upper()
        path = str(scope.get("path", ""))
        if method == TOPUP_SPEC.method and path == TOPUP_SPEC.path:
            await self._handle_topup(scope, receive, send)
            return
        spec = ENDPOINTS_BY_PATH.get(path)
        if spec is None or method != spec.method:
            await self.app(scope, receive, send)
            return
        await self._handle_paid(scope, receive, send, spec)

    # ------------------------------------------------------------------
    # Prepaid top-up: POST /v1/topup
    # ------------------------------------------------------------------

    async def _handle_topup(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        headers = Headers(scope=scope)
        authorization = headers.get("authorization")
        body = await _read_request_body(receive)
        if body is None:
            return
        rejection = _prevalidation_error(TOPUP_SPEC, body)
        if rejection is not None:
            status_code, payload, extra_headers = rejection
            await _send_json(
                scope,
                receive,
                send,
                status_code,
                payload,
                headers={**extra_headers, "Cache-Control": "no-store"},
            )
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
            # Retrying POST /v1/topup with it after the invoice expiry must return the active
            # balance again instead of a fresh invoice.
            existing = self._service.parse_authorization(authorization)
            if existing.valid and existing.kind == "prepaid" and existing.amount_sats == amount_sats:
                payment_id = existing.payment_id or ""
                try:
                    status = self._store.prepaid_status(payment_id)
                    balance: int | None = None
                    if status == "active":
                        balance = self._store.prepaid_balance(payment_id) or 0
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
        if not token.valid:
            await self._issue_challenge(
                scope,
                receive,
                send,
                spec=TOPUP_SPEC,
                reason=token.reason or "invalid_macaroon",
                amount_sats=amount_sats,
            )
            return
        if token.kind != "prepaid":
            await self._issue_challenge(
                scope, receive, send, spec=TOPUP_SPEC, reason="token_wrong_resource", amount_sats=amount_sats
            )
            return
        if token.amount_sats != amount_sats:
            await self._issue_challenge(
                scope, receive, send, spec=TOPUP_SPEC, reason="token_wrong_amount", amount_sats=amount_sats
            )
            return

        payment_id = token.payment_id or ""
        try:
            lock_state = self._store.lock_prepaid_activation(payment_id)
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
                balance = self._store.prepaid_balance(payment_id) or 0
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

        # This worker holds the activation lock. Verify the payment with the Lightning backend.
        try:
            check = await self._service.check_settlement(token)
        except LightningError as exc:
            logger.error("Lightning verification error on %s: %s", TOPUP_SPEC.path, exc)
            self._release_prepaid_lock_safely(payment_id)
            await self._send_unavailable(
                scope,
                receive,
                send,
                "lightning_unavailable",
                "Payment verification is temporarily unavailable. Try again shortly.",
                reason=self._lightning_failure_reason(exc),
            )
            return
        if not check.ok:
            self._release_prepaid_lock_safely(payment_id)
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
        try:
            activation = self._store.activate_prepaid(
                payment_id=payment_id,
                payment_hash=token.payment_hash or "",
                amount_sats=amount_sats,
                provider=self._service.backend.provider_name,
                btc_eur_rate=btc_eur_rate,
            )
        except StateStoreError as exc:
            logger.error("State store error on %s: %s", TOPUP_SPEC.path, exc)
            self._release_prepaid_lock_safely(payment_id)
            await self._send_unavailable(
                scope,
                receive,
                send,
                "state_store_unavailable",
                "The payment was verified but could not be recorded. Try again shortly.",
            )
            return

        await self._send_topup_active(
            scope,
            receive,
            send,
            token=token,
            balance_sats=activation.balance_sats,
            activated_now=activation.activated_now,
            milestone=activation.milestone_reached_now,
        )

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
    ) -> None:
        settings = self._service.settings
        payload = {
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
        response_headers = {
            "X-L402-Balance-Remaining": str(balance_sats),
            "Cache-Control": "no-store",
        }
        if activated_now:
            response_headers["X-L402-Paid-Sats"] = str(token.amount_sats)
        if milestone:
            response_headers["X-Revenue-Milestone"] = f"level-1-{settings.revenue_goal_eur:.2f}-eur"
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
        if settings.free_calls_per_window <= 0:
            await self._issue_challenge(scope, receive, send, spec=spec, reason="missing_authorization")
            return

        client_ip = get_client_ip(
            scope,
            settings.trust_proxy_headers,
            trusted_proxy_header=settings.trusted_proxy_header,
            trusted_proxy_hops=settings.trusted_proxy_hops,
        )
        try:
            quota = self._store.free_quota(client_ip)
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

        body = await _read_request_body(receive)
        if body is None:
            return
        rejection = _prevalidation_error(spec, body)
        if rejection is not None:
            status_code, payload, extra_headers = rejection
            logger.info(
                "Free request rejected before execution: endpoint=%s status=%d ip=%s",
                spec.path,
                status_code,
                client_ip,
            )
            await _send_json(
                scope,
                receive,
                send,
                status_code,
                payload,
                headers={**extra_headers, "Cache-Control": "no-store"},
            )
            return

        try:
            reservation = self._store.reserve_free_call(client_ip)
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
                quota = self._store.free_quota(client_ip)
                reset_seconds = max(1, quota.reset_after_seconds)
            except StateStoreError:
                reset_seconds = 1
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

        state = BillingState()

        async def settle() -> dict[str, str] | None:
            try:
                result = self._store.commit_free_call(reservation.reservation_id)
            except StateStoreError as exc:
                logger.error("State store error on %s: %s", spec.path, exc)
                return None
            return {
                "X-Free-Calls-Remaining": str(result.remaining),
                "X-Free-Calls-Limit": str(result.limit),
                "X-Free-Calls-Reset": str(result.reset_after_seconds),
            }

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
            await self.app(scope, _replay_body(body), send_wrapper)
        finally:
            if not state.finalized:
                self._release_free_safely(reservation.reservation_id)

    async def _handle_authorized_paid(
        self, scope: dict[str, Any], receive: Any, send: Any, spec: EndpointSpec, authorization: str
    ) -> None:
        token = self._service.parse_authorization(authorization)
        if not token.valid:
            await self._issue_challenge(scope, receive, send, spec=spec, reason=token.reason or "invalid_macaroon")
            return
        if token.kind == "prepaid":
            await self._handle_prepaid_paid(scope, receive, send, spec, token)
            return
        await self._handle_single_use_paid(scope, receive, send, spec, token)

    async def _handle_single_use_paid(
        self, scope: dict[str, Any], receive: Any, send: Any, spec: EndpointSpec, token: ParsedToken
    ) -> None:
        settings = self._service.settings
        if token.resource != spec.path:
            await self._issue_challenge(scope, receive, send, spec=spec, reason="token_wrong_resource")
            return
        if token.amount_sats != spec.price_sats:
            await self._issue_challenge(scope, receive, send, spec=spec, reason="token_wrong_price")
            return

        payment_id = token.payment_id or ""
        try:
            if self._store.is_consumed(payment_id):
                await self._issue_challenge(scope, receive, send, spec=spec, reason="token_already_used")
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
            status_code, payload, extra_headers = rejection
            client_ip = get_client_ip(
            scope,
            settings.trust_proxy_headers,
            trusted_proxy_header=settings.trusted_proxy_header,
            trusted_proxy_hops=settings.trusted_proxy_hops,
        )
            logger.info(
                "Paid request rejected before redemption: endpoint=%s status=%d ip=%s",
                spec.path,
                status_code,
                client_ip,
            )
            await _send_json(
                scope,
                receive,
                send,
                status_code,
                payload,
                headers={**extra_headers, "Cache-Control": "no-store"},
            )
            return

        try:
            reservation = self._store.reserve_token(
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
            await self._issue_challenge(scope, receive, send, spec=spec, reason="token_already_used")
            return
        if reservation == "in_flight":
            await self._issue_challenge(scope, receive, send, spec=spec, reason="token_in_use")
            return

        # The token is locked for this request. Verify the payment with the Lightning backend.
        try:
            check = await self._service.check_settlement(token)
        except LightningError as exc:
            logger.error("Lightning verification error on %s: %s", spec.path, exc)
            self._release_token_safely(payment_id)
            await self._send_unavailable(
                scope,
                receive,
                send,
                "lightning_unavailable",
                "Payment verification is temporarily unavailable. Try again shortly.",
                reason=self._lightning_failure_reason(exc),
            )
            return
        if not check.ok:
            self._release_token_safely(payment_id)
            await self._issue_challenge(scope, receive, send, spec=spec, reason=check.reason or "payment_not_settled")
            return

        state = BillingState()

        async def settle() -> dict[str, str] | None:
            btc_eur_rate = await self._converter.get_rate()
            try:
                settled = self._store.settle_token(payment_id, btc_eur_rate=btc_eur_rate)
            except StateStoreError as exc:
                logger.error("State store error on %s: %s", spec.path, exc)
                settled = None
            if settled is None:
                return None
            headers = {"X-L402-Paid-Sats": str(spec.price_sats)}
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
            await self.app(scope, _replay_body(body), send_wrapper)
        finally:
            if not state.finalized:
                self._release_token_safely(payment_id)

    async def _handle_prepaid_paid(
        self, scope: dict[str, Any], receive: Any, send: Any, spec: EndpointSpec, token: ParsedToken
    ) -> None:
        payment_id = token.payment_id or ""
        try:
            status = self._store.prepaid_status(payment_id)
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
            status_code, payload, extra_headers = rejection
            await _send_json(
                scope,
                receive,
                send,
                status_code,
                payload,
                headers={**extra_headers, "Cache-Control": "no-store"},
            )
            return

        try:
            reservation = self._store.reserve_prepaid_hold(
                payment_id=payment_id, endpoint=spec.path, amount_sats=spec.price_sats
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
        state = BillingState()

        async def settle() -> dict[str, str] | None:
            try:
                charge = self._store.settle_prepaid_hold(hold_id)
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
            return {
                "X-L402-Paid-Sats": str(spec.price_sats),
                "X-L402-Balance-Remaining": str(charge.balance_sats),
            }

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
            await self.app(scope, _replay_body(body), send_wrapper)
        finally:
            if not state.finalized:
                self._release_prepaid_hold_safely(hold_id)

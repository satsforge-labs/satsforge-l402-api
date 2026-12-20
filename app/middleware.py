"""ASGI middlewares: security headers, per-IP rate limiting, body limit and L402 paywall."""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import math
import time
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable

from pydantic import ValidationError
from starlette.datastructures import Headers, MutableHeaders
from starlette.responses import JSONResponse

from .catalog import ENDPOINTS_BY_PATH, EndpointSpec
from .config import Settings
from .errors import AppError, LightningError, RevenueStoreError
from .l402 import L402Service, PaymentChallenge, PaymentVerification, build_www_authenticate
from .request_validation import prevalidate_paid_request, validation_error_payload

logger = logging.getLogger("app.api")

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}


async def _send_json(
    scope: dict[str, Any],
    receive: Callable[..., Any],
    send: Callable[..., Any],
    status_code: int,
    payload: dict[str, Any],
    headers: dict[str, str] | None = None,
) -> None:
    response = JSONResponse(status_code=status_code, content=payload, headers=headers)
    await response(scope, receive, send)


def _canonical_ip(value: str | None) -> str | None:
    if not value:
        return None
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def get_client_ip(scope: dict[str, Any], trust_proxy_headers: bool) -> str:
    """Return the client IP. Proxy headers are used only when explicitly trusted."""
    if trust_proxy_headers:
        headers = Headers(scope=scope)
        forwarded = _canonical_ip(headers.get("cf-connecting-ip"))
        if forwarded:
            return forwarded
        x_forwarded_for = headers.get("x-forwarded-for")
        if x_forwarded_for:
            first = _canonical_ip(x_forwarded_for.split(",", 1)[0])
            if first:
                return first
        real_ip = _canonical_ip(headers.get("x-real-ip"))
        if real_ip:
            return real_ip
    client = scope.get("client")
    if client and client[0]:
        return _canonical_ip(str(client[0])) or str(client[0])
    return "unknown"


@dataclass(frozen=True)
class RateLimitResult:
    allowed: bool
    limit: int
    remaining: int
    retry_after_seconds: float
    reset_after_seconds: float


class SlidingWindowRateLimiter:
    """In-memory sliding-window rate limiter keyed by client IP."""

    def __init__(
        self,
        limit: int,
        window_seconds: int,
        *,
        clock: Callable[[], float] | None = None,
        max_tracked_ips: int = 100_000,
    ) -> None:
        self._limit = int(limit)
        self._window = float(window_seconds)
        self._clock = clock or time.monotonic
        self._max_tracked_ips = int(max_tracked_ips)
        self._hits: dict[str, deque[float]] = {}
        self._lock = asyncio.Lock()

    def _cleanup(self, cutoff: float, *, force: bool = False) -> None:
        if not force and len(self._hits) < self._max_tracked_ips:
            return
        stale = [key for key, hits in self._hits.items() if not hits or hits[-1] <= cutoff]
        for key in stale:
            self._hits.pop(key, None)
        while len(self._hits) >= self._max_tracked_ips:
            oldest = next(iter(self._hits), None)
            if oldest is None:
                break
            self._hits.pop(oldest, None)

    async def check(self, key: str) -> RateLimitResult:
        async with self._lock:
            now = self._clock()
            cutoff = now - self._window
            hits = self._hits.get(key)
            if hits is None:
                self._cleanup(cutoff, force=len(self._hits) >= self._max_tracked_ips)
                hits = deque()
                self._hits[key] = hits
            while hits and hits[0] <= cutoff:
                hits.popleft()
            if len(hits) >= self._limit:
                retry_after = max(0.001, hits[0] + self._window - now)
                return RateLimitResult(False, self._limit, 0, retry_after, retry_after)
            hits.append(now)
            remaining = self._limit - len(hits)
            reset_after = max(0.0, hits[0] + self._window - now)
            return RateLimitResult(True, self._limit, remaining, 0.0, reset_after)


class SecurityHeadersMiddleware:
    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_wrapper(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                for name, value in SECURITY_HEADERS.items():
                    if name not in headers:
                        headers[name] = value
            await send(message)

        await self.app(scope, receive, send_wrapper)


class RateLimitMiddleware:
    def __init__(
        self,
        app: Any,
        *,
        limiter: SlidingWindowRateLimiter,
        trust_proxy_headers: bool = False,
    ) -> None:
        self.app = app
        self._limiter = limiter
        self._trust_proxy_headers = trust_proxy_headers

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        client_ip = get_client_ip(scope, self._trust_proxy_headers)
        result = await self._limiter.check(client_ip)
        rate_headers = {
            "X-RateLimit-Limit": str(result.limit),
            "X-RateLimit-Remaining": str(result.remaining),
            "X-RateLimit-Reset": str(max(1, math.ceil(result.reset_after_seconds))),
        }
        if not result.allowed:
            retry_after = max(1, math.ceil(result.retry_after_seconds))
            await _send_json(
                scope,
                receive,
                send,
                429,
                {
                    "error": "rate_limit_exceeded",
                    "message": "Too many requests from this IP address. Retry later.",
                    "retry_after_seconds": retry_after,
                },
                headers={**rate_headers, "Retry-After": str(retry_after)},
            )
            return

        async def send_wrapper(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                for name, value in rate_headers.items():
                    headers[name] = value
            await send(message)

        await self.app(scope, receive, send_wrapper)


class BodySizeLimitMiddleware:
    """Reject request bodies larger than max_bytes (checked by header and by actual bytes)."""

    def __init__(self, app: Any, *, max_bytes: int) -> None:
        self.app = app
        self._max_bytes = int(max_bytes)

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        method = str(scope.get("method", "GET")).upper()
        headers = Headers(scope=scope)
        raw_length = headers.get("content-length")
        if raw_length is not None:
            try:
                declared = int(raw_length.strip())
            except ValueError:
                await _send_json(
                    scope,
                    receive,
                    send,
                    400,
                    {"error": "invalid_content_length", "message": "The Content-Length header is not valid."},
                )
                return
            if declared < 0:
                await _send_json(
                    scope,
                    receive,
                    send,
                    400,
                    {"error": "invalid_content_length", "message": "The Content-Length header is not valid."},
                )
                return
            if declared > self._max_bytes:
                await _send_json(
                    scope,
                    receive,
                    send,
                    413,
                    {
                        "error": "payload_too_large",
                        "message": f"Request body exceeds the maximum size of {self._max_bytes} bytes.",
                        "max_bytes": self._max_bytes,
                    },
                )
                return

        if method not in ("POST", "PUT", "PATCH", "DELETE"):
            await self.app(scope, receive, send)
            return

        chunks: list[bytes] = []
        total = 0
        while True:
            message = await receive()
            message_type = message.get("type")
            if message_type == "http.disconnect":
                return
            if message_type != "http.request":
                continue
            chunk = message.get("body", b"") or b""
            total += len(chunk)
            if total > self._max_bytes:
                await _send_json(
                    scope,
                    receive,
                    send,
                    413,
                    {
                        "error": "payload_too_large",
                        "message": f"Request body exceeds the maximum size of {self._max_bytes} bytes.",
                        "max_bytes": self._max_bytes,
                    },
                )
                return
            chunks.append(chunk)
            if not message.get("more_body", False):
                break

        body = b"".join(chunks)
        delivered = False

        async def replay_receive() -> dict[str, Any]:
            nonlocal delivered
            if not delivered:
                delivered = True
                return {"type": "http.request", "body": body, "more_body": False}
            return {"type": "http.disconnect"}

        await self.app(scope, replay_receive, send)


def _iso_epoch(epoch_seconds: int) -> str:
    return datetime.fromtimestamp(epoch_seconds, tz=timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def build_payment_required_body(
    challenge: PaymentChallenge,
    spec: EndpointSpec,
    settings: Settings,
    reason: str,
) -> dict[str, Any]:
    base = settings.public_base_url
    body: dict[str, Any] = {
        "error": "payment_required",
        "reason": reason,
        "endpoint": spec.path,
        "method": spec.method,
        "price_sats": spec.price_sats,
        "currency": "sat",
        "payment_hash": challenge.payment_hash,
        "invoice": challenge.invoice,
        "macaroon": challenge.macaroon,
        "expires_at": _iso_epoch(challenge.expires_at),
        "expires_in_seconds": challenge.expires_in_seconds,
        "demo_mode": settings.demo_mode,
        "discovery": {
            "llms_txt": f"{base}/llms.txt",
            "openapi": f"{base}/openapi.json",
            "mcp_manifest": f"{base}/.well-known/mcp.json",
        },
    }
    if settings.demo_mode:
        demo_preimage = settings.demo_preimage.get_secret_value()
        body["message"] = (
            "Payment required (DEMO MODE). Use demo_preimage as the preimage and retry with "
            "'Authorization: L402 <macaroon>:<preimage>'."
        )
        body["demo_preimage"] = demo_preimage
        body["instructions"] = [
            (
                f"1. DEMO MODE is enabled: the invoice is a test invoice for {spec.price_sats} sats and cannot be paid. "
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
            f"1. Pay the BOLT-11 invoice in the 'invoice' field for {spec.price_sats} sats and keep the preimage returned by your wallet.",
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
    """HTTP 402 / L402 paywall for all endpoints listed in the catalog.

    A token is only redeemed (and revenue only booked) after the request input has
    passed schema, URL and domain validation. A valid token sent with invalid input
    therefore stays unused and can be retried with corrected input until it expires.
    """

    def __init__(self, app: Any, *, service: L402Service) -> None:
        self.app = app
        self._service = service

    async def _send_unavailable(self, scope: dict[str, Any], receive: Any, send: Any, error: str, message: str) -> None:
        await _send_json(
            scope,
            receive,
            send,
            503,
            _service_unavailable(error, message),
            headers={"Retry-After": "5", "Cache-Control": "no-store"},
        )

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        method = str(scope.get("method", "GET")).upper()
        path = str(scope.get("path", ""))
        spec = ENDPOINTS_BY_PATH.get(path)
        if spec is None or method != spec.method:
            await self.app(scope, receive, send)
            return

        settings = self._service.settings
        headers = Headers(scope=scope)
        authorization = headers.get("authorization")
        verification: PaymentVerification | None = None
        downstream_receive = receive

        if authorization:
            # Phase 1: local token checks only (signature, caveats, expiry, preimage hash, replay).
            try:
                verification = await self._service.verify_authorization(authorization, spec, redeem=False)
            except LightningError as exc:
                logger.error("Lightning verification error on %s: %s", spec.path, exc)
                await self._send_unavailable(
                    scope, receive, send, "lightning_unavailable",
                    "Payment verification is temporarily unavailable. Try again shortly.",
                )
                return
            except RevenueStoreError as exc:
                logger.error("Revenue ledger error on %s: %s", spec.path, exc)
                await self._send_unavailable(
                    scope, receive, send, "revenue_store_unavailable",
                    "The payment was verified but could not be logged. Try again shortly.",
                )
                return

            if verification.valid:
                # Phase 2: validate the request before consuming the paid token.
                body = await _read_request_body(receive)
                if body is None:
                    return
                rejection = _prevalidation_error(spec, body)
                if rejection is not None:
                    status_code, payload, extra_headers = rejection
                    client_ip = get_client_ip(scope, settings.trust_proxy_headers)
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
                # Phase 3: settle with the Lightning backend and redeem exactly once.
                try:
                    verification = await self._service.redeem_authorization(verification, spec)
                except LightningError as exc:
                    logger.error("Lightning verification error on %s: %s", spec.path, exc)
                    await self._send_unavailable(
                        scope, receive, send, "lightning_unavailable",
                        "Payment verification is temporarily unavailable. Try again shortly.",
                    )
                    return
                except RevenueStoreError as exc:
                    logger.error("Revenue ledger error on %s: %s", spec.path, exc)
                    await self._send_unavailable(
                        scope, receive, send, "revenue_store_unavailable",
                        "The payment was verified but could not be logged. Try again shortly.",
                    )
                    return
                downstream_receive = _replay_body(body)

        if verification is None or not verification.valid:
            reason = verification.reason if verification is not None and verification.reason else "missing_authorization"
            try:
                challenge = await self._service.create_challenge(spec)
            except LightningError as exc:
                logger.error("Lightning invoice creation failed on %s: %s", spec.path, exc)
                await self._send_unavailable(
                    scope, receive, send, "lightning_unavailable",
                    "Could not create a Lightning invoice. Try again shortly.",
                )
                return
            body = build_payment_required_body(challenge, spec, settings, reason)
            client_ip = get_client_ip(scope, settings.trust_proxy_headers)
            logger.info(
                "HTTP 402 issued: endpoint=%s price_sats=%d reason=%s ip=%s",
                spec.path,
                spec.price_sats,
                reason,
                client_ip,
            )
            await _send_json(
                scope,
                receive,
                send,
                402,
                body,
                headers={
                    "WWW-Authenticate": build_www_authenticate(challenge),
                    "Cache-Control": "no-store",
                },
            )
            return

        logger.info(
            "L402 payment accepted: endpoint=%s amount_sats=%d provider=%s total_sats=%s",
            spec.path,
            spec.price_sats,
            self._service.backend.provider_name,
            verification.total_sats,
        )

        paid_headers = {
            "X-L402-Paid-Sats": str(spec.price_sats),
            "Cache-Control": "no-store",
        }
        if verification.milestone_reached_now:
            paid_headers["X-Revenue-Milestone"] = f"level-1-{settings.revenue_goal_sats}-sats"

        async def send_wrapper(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                response_headers = MutableHeaders(scope=message)
                for name, value in paid_headers.items():
                    response_headers[name] = value
            await send(message)

        await self.app(scope, downstream_receive, send_wrapper)

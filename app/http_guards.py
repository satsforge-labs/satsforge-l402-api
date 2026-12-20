"""ASGI guards: security headers, per-IP rate limiting and request body size limits."""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import math
import time
from collections import deque
from dataclasses import dataclass
from typing import Any, Callable

from starlette.datastructures import Headers, MutableHeaders
from starlette.responses import JSONResponse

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

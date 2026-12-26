"""HTTP client for the isolated renderer sidecar.

The API keeps billing, validation and SQLite state. Chromium and the browser proxy run in
the separate ``l402-renderer`` container and are reached only over the internal Docker
network with a shared header token, HMAC replay headers and least-busy replica selection.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import ipaddress
import json
import logging
import secrets
import socket
import time
from contextlib import suppress
from typing import Any, Callable
from urllib.parse import urlsplit

import httpx

from .bounded_json import MAX_JSON_DEPTH, BoundedJSONError, loads_bounded
from .catalog import RENDERER_RENDER_PATH, RENDERER_SCREENSHOT_PATH, RENDERER_TOKEN_HEADER
from .config import Settings
from .errors import (
    AppError,
    ContentExtractionError,
    FetchError,
    InvalidURLError,
    PageTooTallError,
    RenderBusyError,
    RenderError,
    RenderOutputLimitError,
    RenderUnavailableError,
    SSRFBlockedError,
    TooManyRedirectsError,
    UnsupportedContentTypeError,
    UpstreamTimeoutError,
    UpstreamTooLargeError,
)
from .renderer import (
    SCREENSHOT_MAX_BYTES,
    SCREENSHOT_MAX_HEIGHT_PX,
    SCREENSHOT_TIMEOUT_SECONDS,
    RenderedPage,
    ScreenshotResult,
    _RENDER_HARD_GRACE_SECONDS,
)
from .renderer_auth import (
    HEADER_NONCE,
    HEADER_SIGNATURE,
    HEADER_TIMESTAMP,
    sign_render_request,
)
from .security import upgrade_render_url

logger = logging.getLogger("app.renderer")

_ERROR_TYPES: dict[str, type[AppError]] = {
    "render_busy": RenderBusyError,
    "render_unavailable": RenderUnavailableError,
    "render_failed": RenderError,
    "upstream_timeout": UpstreamTimeoutError,
    "upstream_too_large": UpstreamTooLargeError,
    "too_many_redirects": TooManyRedirectsError,
    "ssrf_blocked": SSRFBlockedError,
    "invalid_url": InvalidURLError,
    "upstream_fetch_failed": FetchError,
    "unsupported_content_type": UnsupportedContentTypeError,
    "no_extractable_content": ContentExtractionError,
    "page_too_tall": PageTooTallError,
    "render_output_limit": RenderOutputLimitError,
}
CIRCUIT_FAILURE_THRESHOLD = 3
CIRCUIT_COOLDOWN_SECONDS = 30.0
ENDPOINT_CACHE_SECONDS = 15.0
MAX_RENDERER_REPLICAS = 8
RENDERER_JSON_OVERHEAD_BYTES = 65_536
RENDERER_JSON_PARSE_LIMIT_BYTES = 16_000_000


class RemoteRenderer:
    """RenderedPage-compatible client for ``POST /internal/render`` on the sidecar."""

    def __init__(
        self,
        settings: Settings,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        alert_callback: Callable[[str, str, dict[str, Any]], Any] | None = None,
        busy_callback: Callable[[], Any] | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._settings = settings
        self._transport = transport
        self._alert_callback = alert_callback
        self._busy_callback = busy_callback
        self._clock = clock or time.monotonic
        self._client: httpx.AsyncClient | None = None
        self._client_loop: asyncio.AbstractEventLoop | None = None
        self._endpoint_cache: dict[str, tuple[float, list[str]]] = {}
        self._last_endpoints: list[str] = []
        self._active: dict[str, int] = {}
        self._consecutive_failures = 0
        self._circuit_open_until = 0.0
        self._busy_count = 0
        self._failover_count = 0

    @property
    def configured(self) -> bool:
        return bool(self._settings.renderer_url.strip()) and bool(
            self._settings.renderer_internal_token.get_secret_value()
        )

    @property
    def busy_count(self) -> int:
        return self._busy_count

    @property
    def consecutive_failures(self) -> int:
        return self._consecutive_failures

    @property
    def circuit_open_until(self) -> float:
        return self._circuit_open_until

    def set_alert_callback(self, callback: Callable[[str, str, dict[str, Any]], Any] | None) -> None:
        self._alert_callback = callback

    def set_busy_callback(self, callback: Callable[[], Any] | None) -> None:
        self._busy_callback = callback

    def stats(self) -> dict[str, Any]:
        """Snapshot of queue and circuit state for observability without API fields."""
        return {
            "active_requests": dict(self._active),
            "replicas": list(self._last_endpoints),
            "render_busy_total": self._busy_count,
            "failover_total": self._failover_count,
            "consecutive_failures": self._consecutive_failures,
            "circuit_open": self._clock() < self._circuit_open_until,
        }

    def _emit_alert(self, event: str, message: str, details: dict[str, Any]) -> None:
        if self._alert_callback is None:
            return
        try:
            self._alert_callback(event, message, details)
        except Exception:
            logger.debug("Renderer alert callback failed.", exc_info=True)

    def _emit_busy(self) -> None:
        self._busy_count += 1
        if self._busy_callback is None:
            return
        try:
            result = self._busy_callback()
            if asyncio.iscoroutine(result):
                asyncio.get_running_loop().create_task(result)
        except Exception:
            logger.debug("Renderer busy callback failed.", exc_info=True)

    def _record_failure(self) -> None:
        self._consecutive_failures += 1
        now = self._clock()
        if self._consecutive_failures >= CIRCUIT_FAILURE_THRESHOLD and now >= self._circuit_open_until:
            self._circuit_open_until = now + CIRCUIT_COOLDOWN_SECONDS
            self._emit_alert(
                "renderer_circuit_open",
                "Renderer client circuit breaker opened.",
                {
                    "failures": self._consecutive_failures,
                    "retry_after_seconds": int(CIRCUIT_COOLDOWN_SECONDS),
                },
            )

    def _record_success(self) -> None:
        self._consecutive_failures = 0
        self._circuit_open_until = 0.0

    async def _get_client(self, timeout_seconds: float) -> httpx.AsyncClient:
        loop = asyncio.get_running_loop()
        if self._client is not None and (
            self._client_loop is not loop or self._client.is_closed
        ):
            old_client = self._client
            old_loop = self._client_loop
            self._client = None
            self._client_loop = None
            if old_loop is loop and not old_client.is_closed:
                with suppress(Exception):
                    await old_client.aclose()
        if self._client is None:
            self._client = httpx.AsyncClient(
                timeout=httpx.Timeout(timeout_seconds, connect=min(3.0, timeout_seconds)),
                follow_redirects=False,
                trust_env=False,
                transport=self._transport,
                limits=httpx.Limits(
                    max_connections=64,
                    max_keepalive_connections=20,
                    keepalive_expiry=30.0,
                ),
            )
            self._client_loop = loop
        return self._client

    async def resolve_endpoints(self, base: str) -> list[str]:
        """Resolve Docker DNS to replica IPs and cache them briefly.

        Docker's embedded DNS returns one A/AAAA record per replica for a service name.
        Least-busy selection then spreads requests over the individual replica addresses.
        """
        if self._transport is not None:
            return [base]
        parsed = urlsplit(base)
        host = parsed.hostname or ""
        if parsed.scheme != "http" or not host or host == "localhost":
            return [base]
        try:
            ipaddress.ip_address(host)
            return [base]
        except ValueError:
            pass
        now = self._clock()
        cached = self._endpoint_cache.get(base)
        if cached is not None and now < cached[0]:
            return cached[1]
        port = parsed.port or 80
        endpoints: list[str] = []
        try:
            infos = await asyncio.get_running_loop().getaddrinfo(
                host, port, type=socket.SOCK_STREAM
            )
            for info in infos:
                address = info[4][0]
                if not address:
                    continue
                endpoint_host = f"[{address}]" if ":" in address else address
                candidate = f"{parsed.scheme}://{endpoint_host}:{port}"
                if candidate not in endpoints:
                    endpoints.append(candidate)
                if len(endpoints) >= MAX_RENDERER_REPLICAS:
                    break
        except (OSError, UnicodeError):
            endpoints = []
        if not endpoints:
            endpoints = [base]
        self._endpoint_cache[base] = (now + ENDPOINT_CACHE_SECONDS, endpoints)
        self._last_endpoints = list(endpoints)
        return endpoints

    def _response_byte_limit(self, path: str) -> int:
        """Return the maximum sidecar response size for one endpoint call."""
        if path == RENDERER_SCREENSHOT_PATH:
            base64_limit = (SCREENSHOT_MAX_BYTES * 4) // 3 + 16
            return base64_limit + RENDERER_JSON_OVERHEAD_BYTES
        html_limit = int(self._settings.render_max_html_bytes)
        # JSON escaping can double quotes/backslashes; leave a small envelope margin.
        return html_limit * 2 + RENDERER_JSON_OVERHEAD_BYTES

    async def _post_once(
        self,
        client: httpx.AsyncClient,
        endpoint: str,
        body: bytes,
        token: str,
        timeout_seconds: float,
        *,
        path: str = RENDERER_RENDER_PATH,
    ) -> httpx.Response:
        timestamp = str(int(time.time()))
        nonce = secrets.token_hex(16)
        signature = sign_render_request(token, timestamp, nonce, body)
        headers = {
            RENDERER_TOKEN_HEADER: token,
            "Content-Type": "application/json",
            HEADER_TIMESTAMP: timestamp,
            HEADER_NONCE: nonce,
            HEADER_SIGNATURE: signature,
        }
        url = f"{endpoint}{path}"
        max_bytes = self._response_byte_limit(path)
        timeout = httpx.Timeout(timeout_seconds, connect=min(3.0, timeout_seconds))
        async with client.stream(
            "POST", url, content=body, headers=headers, timeout=timeout
        ) as streamed:
            status_code = streamed.status_code
            response_headers = list(streamed.headers.items())
            declared_raw = streamed.headers.get("content-length")
            if declared_raw is not None:
                try:
                    declared = int(declared_raw.strip())
                except ValueError:
                    declared = None
                if declared is not None and declared > max_bytes:
                    raise UpstreamTooLargeError(
                        f"The render service response exceeds the {max_bytes} byte limit."
                    )
            chunks: list[bytes] = []
            total = 0
            async for chunk in streamed.aiter_bytes():
                if not chunk:
                    continue
                total += len(chunk)
                if total > max_bytes:
                    raise UpstreamTooLargeError(
                        f"The render service response exceeds the {max_bytes} byte limit."
                    )
                chunks.append(chunk)
            content = b"".join(chunks)
            request = httpx.Request("POST", url)
            return httpx.Response(
                status_code=status_code,
                headers=response_headers,
                content=content,
                request=request,
            )

    async def render(
        self,
        url: str,
        selectors: dict[str, str | list[str]] | None = None,
    ) -> RenderedPage:
        base = self._settings.renderer_url.strip().rstrip("/")
        token = self._settings.renderer_internal_token.get_secret_value()
        if not base or not token:
            raise RenderUnavailableError("The render service is not configured.")
        now = self._clock()
        if now < self._circuit_open_until:
            retry_after = max(1, int(round(self._circuit_open_until - now)))
            raise RenderUnavailableError(
                "The rendering engine is temporarily unavailable. Try again shortly.",
                headers={"Retry-After": str(retry_after)},
            )
        upgraded = upgrade_render_url(url)
        payload: dict[str, Any] = {"url": upgraded}
        if selectors:
            payload["selectors"] = selectors
        body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        timeout_seconds = (
            min(float(self._settings.render_timeout_seconds), 6.0)
            + min(2.0, max(0.1, float(self._settings.render_queue_timeout_seconds)))
            + _RENDER_HARD_GRACE_SECONDS
            + 4.0
        )
        client = await self._get_client(timeout_seconds)
        endpoints = await self.resolve_endpoints(base)
        ordered = sorted(
            enumerate(endpoints),
            key=lambda item: (self._active.get(item[1], 0), item[0]),
        )
        ordered_endpoints = [endpoint for _, endpoint in ordered]
        transport_failures = 0
        timed_out = False
        busy_seen = 0
        last_transport_error: Exception | None = None
        for index, endpoint in enumerate(ordered_endpoints):
            self._active[endpoint] = self._active.get(endpoint, 0) + 1
            try:
                response = await self._post_once(
                    client, endpoint, body, token, timeout_seconds
                )
            except httpx.TimeoutException as exc:
                timed_out = True
                last_transport_error = exc
                continue
            except httpx.HTTPError as exc:
                transport_failures += 1
                last_transport_error = exc
                if index + 1 < len(ordered_endpoints):
                    self._failover_count += 1
                continue
            finally:
                remaining = self._active.get(endpoint, 1) - 1
                if remaining <= 0:
                    self._active.pop(endpoint, None)
                else:
                    self._active[endpoint] = remaining

            if response.status_code == 200:
                self._record_success()
                return self._parse_success(response)
            code, message, details = self._remote_error_parts(response)
            if code == "render_busy":
                busy_seen += 1
                self._emit_busy()
                if index + 1 < len(ordered_endpoints):
                    self._failover_count += 1
                continue
            if code == "render_unavailable" or (not code and response.status_code == 503):
                transport_failures += 1
                if index + 1 < len(ordered_endpoints):
                    self._failover_count += 1
                continue
            self._record_success()
            self._raise_remote_error(response, code, message, details)

        if busy_seen:
            raise RenderBusyError()
        if timed_out and transport_failures == 0 and last_transport_error is not None:
            self._record_failure()
            raise UpstreamTimeoutError("The page did not finish rendering in time.") from last_transport_error
        if transport_failures:
            self._record_failure()
            logger.warning(
                "Render sidecar request failed: %s",
                type(last_transport_error).__name__ if last_transport_error else "HTTPError",
            )
            headers: dict[str, str] = {}
            if self._clock() < self._circuit_open_until:
                headers["Retry-After"] = str(max(1, int(round(self._circuit_open_until - self._clock()))))
            raise RenderUnavailableError(
                "The rendering engine is not available. Try again shortly.", headers=headers
            ) from last_transport_error
        raise RenderUnavailableError("The rendering engine is not available. Try again shortly.")

    async def screenshot(self, url: str, fmt: str = "png", full_page: bool = False) -> ScreenshotResult:
        """Capture a PNG or PDF through the isolated sidecar with failover and hard limits."""
        if fmt not in ("png", "pdf"):
            raise InvalidURLError("format must be png or pdf.")
        base = self._settings.renderer_url.strip().rstrip("/")
        token = self._settings.renderer_internal_token.get_secret_value()
        if not base or not token:
            raise RenderUnavailableError("The render service is not configured.")
        now = self._clock()
        if now < self._circuit_open_until:
            retry_after = max(1, int(round(self._circuit_open_until - now)))
            raise RenderUnavailableError(
                "The rendering engine is temporarily unavailable. Try again shortly.",
                headers={"Retry-After": str(retry_after)},
            )
        upgraded = upgrade_render_url(url)
        payload = {"url": upgraded, "format": fmt, "full_page": bool(full_page)}
        body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        timeout_seconds = (
            SCREENSHOT_TIMEOUT_SECONDS
            + min(2.0, max(0.1, float(self._settings.render_queue_timeout_seconds)))
            + _RENDER_HARD_GRACE_SECONDS
            + 4.0
        )
        client = await self._get_client(timeout_seconds)
        endpoints = await self.resolve_endpoints(base)
        ordered = sorted(enumerate(endpoints), key=lambda item: (self._active.get(item[1], 0), item[0]))
        ordered_endpoints = [endpoint for _, endpoint in ordered]
        transport_failures = 0
        timed_out = False
        busy_seen = 0
        last_transport_error: Exception | None = None
        for index, endpoint in enumerate(ordered_endpoints):
            self._active[endpoint] = self._active.get(endpoint, 0) + 1
            try:
                response = await self._post_once(
                    client,
                    endpoint,
                    body,
                    token,
                    timeout_seconds,
                    path=RENDERER_SCREENSHOT_PATH,
                )
            except httpx.TimeoutException as exc:
                timed_out = True
                last_transport_error = exc
                continue
            except httpx.HTTPError as exc:
                transport_failures += 1
                last_transport_error = exc
                if index + 1 < len(ordered_endpoints):
                    self._failover_count += 1
                continue
            finally:
                remaining = self._active.get(endpoint, 1) - 1
                if remaining <= 0:
                    self._active.pop(endpoint, None)
                else:
                    self._active[endpoint] = remaining
            if response.status_code == 200:
                self._record_success()
                return self._parse_screenshot_success(response)
            code, message, details = self._remote_error_parts(response)
            if code == "render_busy":
                busy_seen += 1
                self._emit_busy()
                if index + 1 < len(ordered_endpoints):
                    self._failover_count += 1
                continue
            if code == "render_unavailable" or (not code and response.status_code == 503):
                transport_failures += 1
                if index + 1 < len(ordered_endpoints):
                    self._failover_count += 1
                continue
            self._record_success()
            self._raise_remote_error(response, code, message, details)
        if busy_seen:
            raise RenderBusyError()
        if timed_out and transport_failures == 0 and last_transport_error is not None:
            self._record_failure()
            raise UpstreamTimeoutError("The page did not finish rendering in time.") from last_transport_error
        if transport_failures:
            self._record_failure()
            raise RenderUnavailableError(
                "The rendering engine is not available. Try again shortly."
            ) from last_transport_error
        raise RenderUnavailableError("The rendering engine is not available. Try again shortly.")

    def _parse_screenshot_success(self, response: httpx.Response) -> ScreenshotResult:
        try:
            data = loads_bounded(
                response.content,
                max_bytes=RENDERER_JSON_PARSE_LIMIT_BYTES,
                max_depth=MAX_JSON_DEPTH,
            )
        except (BoundedJSONError, ValueError, json.JSONDecodeError) as exc:
            raise RenderError("The render service returned an invalid response.") from exc
        if not isinstance(data, dict):
            raise RenderError("The render service returned an invalid response.")
        requested_url = data.get("requested_url")
        final_url = data.get("url")
        status_code = data.get("status_code")
        fmt = data.get("format")
        full_page = data.get("full_page")
        height_px = data.get("height_px")
        render_time_ms = data.get("render_time_ms", 0)
        content_b64 = data.get("content_base64")
        if (
            not isinstance(requested_url, str)
            or not isinstance(final_url, str)
            or not isinstance(fmt, str)
            or fmt not in ("png", "pdf")
            or not isinstance(full_page, bool)
            or isinstance(status_code, bool)
            or not isinstance(status_code, int)
            or isinstance(height_px, bool)
            or not isinstance(height_px, int)
            or height_px < 1
            or height_px > SCREENSHOT_MAX_HEIGHT_PX
            or isinstance(render_time_ms, bool)
            or not isinstance(render_time_ms, (int, float))
            or not isinstance(content_b64, str)
            or len(content_b64) > (SCREENSHOT_MAX_BYTES * 4) // 3 + 16
        ):
            raise RenderError("The render service returned an invalid response.")
        try:
            content = base64.b64decode(content_b64.encode("ascii"), validate=True)
        except (binascii.Error, ValueError, UnicodeEncodeError) as exc:
            raise RenderError("The render service returned invalid screenshot data.") from exc
        if len(content) > SCREENSHOT_MAX_BYTES:
            raise RenderOutputLimitError(
                f"The rendered output exceeds the {SCREENSHOT_MAX_BYTES} byte limit."
            )
        if not content:
            raise RenderError("The render service returned no screenshot data.")
        return ScreenshotResult(
            requested_url=requested_url,
            url=final_url,
            status_code=int(status_code),
            format=fmt,
            full_page=full_page,
            height_px=int(height_px),
            render_time_ms=int(render_time_ms),
            content=content,
        )

    def _parse_success(self, response: httpx.Response) -> RenderedPage:
        try:
            data = loads_bounded(
                response.content,
                max_bytes=RENDERER_JSON_PARSE_LIMIT_BYTES,
                max_depth=MAX_JSON_DEPTH,
            )
        except (BoundedJSONError, ValueError, json.JSONDecodeError) as exc:
            raise RenderError("The render service returned an invalid response.") from exc
        if not isinstance(data, dict):
            raise RenderError("The render service returned an invalid response.")
        html = data.get("html")
        final_url = data.get("url")
        requested_url = data.get("requested_url")
        status_code = data.get("status_code")
        render_time_ms = data.get("render_time_ms", 0)
        structured = data.get("structured")
        if (
            not isinstance(html, str)
            or not isinstance(final_url, str)
            or not isinstance(requested_url, str)
            or isinstance(status_code, bool)
            or not isinstance(status_code, int)
            or isinstance(render_time_ms, bool)
            or not isinstance(render_time_ms, (int, float))
            or (structured is not None and not isinstance(structured, dict))
        ):
            raise RenderError("The render service returned an invalid response.")
        if len(html.encode("utf-8", errors="ignore")) > self._settings.render_max_html_bytes:
            raise UpstreamTooLargeError(
                f"The rendered page exceeds the {self._settings.render_max_html_bytes} byte limit."
            )
        return RenderedPage(
            requested_url=requested_url,
            url=final_url,
            status_code=int(status_code),
            html=html,
            structured=structured,
            render_time_ms=int(render_time_ms),
        )

    @staticmethod
    def _remote_error_parts(response: httpx.Response) -> tuple[str, str, dict[str, Any] | None]:
        try:
            data = loads_bounded(
                response.content,
                max_bytes=RENDERER_JSON_PARSE_LIMIT_BYTES,
                max_depth=MAX_JSON_DEPTH,
            )
        except (BoundedJSONError, ValueError, json.JSONDecodeError):
            data = {}
        if not isinstance(data, dict):
            data = {}
        code = str(data.get("error") or "")
        message = str(data.get("message") or "The render service could not render the page.")
        details = data.get("details") if isinstance(data.get("details"), dict) else None
        return code, message, details

    def _raise_remote_error(
        self,
        response: httpx.Response,
        code: str,
        message: str,
        details: dict[str, Any] | None,
    ) -> None:
        error_type = _ERROR_TYPES.get(code)
        if error_type is RenderBusyError:
            raise RenderBusyError()
        if error_type is not None:
            raise error_type(message, details=details)
        if response.status_code in (401, 403):
            logger.error("Render sidecar rejected the internal token or replay headers.")
            raise RenderUnavailableError("The rendering engine is not available. Try again shortly.")
        if response.status_code == 503:
            raise RenderUnavailableError(message)
        raise RenderError(message)

    async def close(self) -> None:
        client = self._client
        self._client = None
        self._client_loop = None
        if client is not None and not client.is_closed:
            with suppress(Exception):
                await client.aclose()

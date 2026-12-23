"""HTTP client for the isolated renderer sidecar.

The API keeps billing, validation and SQLite state. Chromium and the browser proxy run in
the separate ``l402-renderer`` container and are reached only over the internal Docker
network with a shared header token.
"""

from __future__ import annotations

import json
import logging
from typing import Any

import httpx

from .config import Settings
from .errors import (
    AppError,
    ContentExtractionError,
    FetchError,
    InvalidURLError,
    RenderBusyError,
    RenderError,
    RenderUnavailableError,
    SSRFBlockedError,
    TooManyRedirectsError,
    UnsupportedContentTypeError,
    UpstreamTimeoutError,
    UpstreamTooLargeError,
)
from .catalog import RENDERER_RENDER_PATH, RENDERER_TOKEN_HEADER
from .renderer import RenderedPage, _RENDER_HARD_GRACE_SECONDS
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
}


class RemoteRenderer:
    """RenderedPage-compatible client for ``POST /internal/render`` on the sidecar."""

    def __init__(
        self,
        settings: Settings,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._settings = settings
        self._transport = transport

    @property
    def configured(self) -> bool:
        return bool(self._settings.renderer_url.strip()) and bool(
            self._settings.renderer_internal_token.get_secret_value()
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
        upgraded = upgrade_render_url(url)
        payload: dict[str, Any] = {"url": upgraded}
        if selectors:
            payload["selectors"] = selectors
        timeout_seconds = (
            min(float(self._settings.render_timeout_seconds), 6.0)
            + min(2.0, max(0.1, float(self._settings.render_queue_timeout_seconds)))
            + _RENDER_HARD_GRACE_SECONDS
            + 4.0
        )
        client = httpx.AsyncClient(
            timeout=httpx.Timeout(timeout_seconds, connect=min(3.0, timeout_seconds)),
            follow_redirects=False,
            trust_env=False,
            transport=self._transport,
        )
        try:
            response = await client.post(
                f"{base}{RENDERER_RENDER_PATH}",
                json=payload,
                headers={RENDERER_TOKEN_HEADER: token, "Content-Type": "application/json"},
            )
        except httpx.TimeoutException as exc:
            raise UpstreamTimeoutError("The page did not finish rendering in time.") from exc
        except httpx.HTTPError as exc:
            logger.warning("Render sidecar request failed: %s", type(exc).__name__)
            raise RenderUnavailableError("The rendering engine is not available. Try again shortly.") from exc
        finally:
            await client.aclose()

        if response.status_code != 200:
            self._raise_remote_error(response)
        try:
            data = response.json()
        except (ValueError, json.JSONDecodeError) as exc:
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
    def _raise_remote_error(response: httpx.Response) -> None:
        try:
            data = response.json()
        except (ValueError, json.JSONDecodeError):
            data = {}
        if not isinstance(data, dict):
            data = {}
        code = str(data.get("error") or "")
        message = str(data.get("message") or "The render service could not render the page.")
        error_type = _ERROR_TYPES.get(code)
        if error_type is RenderBusyError:
            raise RenderBusyError()
        if error_type is not None:
            details = data.get("details") if isinstance(data.get("details"), dict) else None
            raise error_type(message, details=details)
        if response.status_code in (401, 403):
            logger.error("Render sidecar rejected the internal token.")
            raise RenderUnavailableError("The rendering engine is not available. Try again shortly.")
        if response.status_code == 503:
            raise RenderUnavailableError(message)
        raise RenderError(message)

    async def close(self) -> None:
        return None

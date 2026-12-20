"""Sandboxed headless Chromium renderer and structured DOM extraction.

Security layers
---------------
1. The target URL is validated with the shared SSRF URL policy (``security.validate_target``)
   and all its DNS answers must be public before a browser starts.
2. Chromium runs with its own sandbox enabled, a fresh browser process per request and
   strict wall-clock, navigation and memory limits.
3. Every browser connection goes through the local validating proxy in ``browser_proxy``:
   it re-resolves each CONNECT/HTTP target and connects only to a validated public IP on
   port 80 or 443, which closes the DNS rebinding window.
4. A Playwright route guard checks every document, sub-resource and redirect request
   against the same blocklist before it leaves the browser. WebSockets and WebRTC are
   blocked during rendering.
5. The final URL after redirects is validated again before content is extracted.
"""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass
from typing import Any, Callable

from .browser_proxy import BrowserRequestGuard, SafeBrowserProxy
from .config import Settings
from .errors import (
    AppError,
    FetchError,
    HostResolutionError,
    RenderError,
    RenderUnavailableError,
    SSRFBlockedError,
    UpstreamTimeoutError,
    UpstreamTooLargeError,
)
from .html_utils import make_soup, normalize_whitespace
from .security import SafeResolver, validate_target

logger = logging.getLogger("app.render")

MAX_MATCHES_PER_SELECTOR = 20
MAX_VALUES_PER_KEY = 50
MAX_VALUE_LENGTH = 2000
_BROWSER_ARGS_TAIL = (
    "--proxy-bypass-list=<-loopback>",
    "--disable-dev-shm-usage",
    "--disable-gpu",
    "--disable-extensions",
    "--disable-background-networking",
    "--disable-component-update",
    "--disable-default-apps",
    "--disable-sync",
    "--metrics-recording-only",
    "--mute-audio",
    "--no-first-run",
    "--js-flags=--max-old-space-size=256",
    # WebRTC uses UDP and does not pass through the HTTP proxy, so it is disabled completely.
    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
    "--webrtc-ip-handling-policy=disable_non_proxied_udp",
)

_BROWSER_LOCKDOWN_SCRIPT = "".join(
    [
        # WebSockets and WebRTC are not needed for rendering and bypass the HTTP proxy.
        "try { Object.defineProperty(window, 'WebSocket', { value: function () { "
        "throw new Error('WebSocket is blocked during rendering'); }, writable: false, configurable: false }); } catch (e) {}",
        "for (const name of ['RTCPeerConnection', 'webkitRTCPeerConnection', 'RTCDataChannel']) {",
        " try { Object.defineProperty(window, name, { value: function () {",
        " throw new Error(name + ' is blocked during rendering'); },",
        " writable: false, configurable: false }); } catch (e) {}",
        "}",
    ]
)


@dataclass(frozen=True)
class RenderedPage:
    requested_url: str
    url: str
    status_code: int
    html: str
    structured: dict[str, str | list[str] | None] | None
    render_time_ms: int


# ---------------------------------------------------------------------------
# Structured extraction from the rendered DOM
# ---------------------------------------------------------------------------


def _element_text(tag: Any) -> str:
    text = normalize_whitespace(tag.get_text(" ", strip=True))
    if len(text) > MAX_VALUE_LENGTH:
        return text[:MAX_VALUE_LENGTH]
    return text


def extract_structured_data(html: str, selectors: dict[str, str | list[str]]) -> dict[str, str | list[str] | None]:
    """Extract values for a selectors map from rendered HTML.

    A string selector returns the text of the first matching element (or None).
    A list of selectors returns the text of every matching element, in order.
    """
    soup = make_soup(html)
    structured: dict[str, str | list[str] | None] = {}
    for key, spec in selectors.items():
        if isinstance(spec, str):
            try:
                nodes = soup.select(spec)
            except Exception:
                nodes = []
            text = _element_text(nodes[0]) if nodes else ""
            structured[key] = text or None
            continue
        values: list[str] = []
        for selector in spec:
            try:
                nodes = soup.select(selector)
            except Exception:
                continue
            for node in nodes[:MAX_MATCHES_PER_SELECTOR]:
                text = _element_text(node)
                if text:
                    values.append(text)
                if len(values) >= MAX_VALUES_PER_KEY:
                    break
            if len(values) >= MAX_VALUES_PER_KEY:
                break
        structured[key] = values
    return structured


# ---------------------------------------------------------------------------
# Headless Chromium renderer
# ---------------------------------------------------------------------------


class PlaywrightRenderer:
    """Render JavaScript pages in sandboxed headless Chromium with SSRF guards."""

    def __init__(
        self,
        settings: Settings,
        resolver: SafeResolver,
        *,
        playwright_factory: Callable[[], Any] | None = None,
        proxy_factory: Callable[[SafeResolver], SafeBrowserProxy] | None = None,
    ) -> None:
        self._settings = settings
        self._resolver = resolver
        self._playwright_factory = playwright_factory
        self._proxy_factory = proxy_factory or (
            lambda r: SafeBrowserProxy(r, connect_timeout=settings.fetch_connect_timeout_seconds)
        )

    async def _validate_target(self, url: str) -> str:
        target = validate_target(url)
        try:
            await self._resolver.resolve_public_ips(target.host, target.port)
        except HostResolutionError as exc:
            raise FetchError("Could not resolve the upstream hostname.") from exc
        return target.normalized

    def _create_playwright(self) -> Any:
        if self._playwright_factory is not None:
            return self._playwright_factory()
        try:
            from playwright.async_api import async_playwright
        except ImportError as exc:
            raise RenderUnavailableError("The rendering engine is not installed on this server.") from exc
        return async_playwright()

    def _browser_args(self, proxy_port: int) -> list[str]:
        return [f"--proxy-server=http://127.0.0.1:{proxy_port}", *_BROWSER_ARGS_TAIL]

    async def _install_guards(self, context: Any, guard: BrowserRequestGuard) -> None:
        async def route_handler(route: Any) -> None:
            allowed, _reason = await guard.check_http_url(route.request.url)
            if allowed:
                await route.continue_()
            else:
                await route.abort("blockedbyclient")

        await context.route("**/*", route_handler)
        if hasattr(context, "route_web_socket"):
            async def websocket_handler(websocket: Any) -> None:
                # WebSocket traffic is not needed for rendering and is blocked entirely.
                await websocket.close()

            await context.route_web_socket("**", websocket_handler)
        await context.add_init_script(_BROWSER_LOCKDOWN_SCRIPT)

    async def render(
        self,
        url: str,
        selectors: dict[str, str | list[str]] | None = None,
    ) -> RenderedPage:
        requested_url = url.strip()
        normalized = await self._validate_target(requested_url)
        timeout = float(self._settings.render_timeout_seconds)
        try:
            return await asyncio.wait_for(
                self._render_with_browser(requested_url, normalized, selectors, timeout),
                timeout=timeout + 15.0,
            )
        except asyncio.TimeoutError as exc:
            raise UpstreamTimeoutError("The page did not finish rendering in time.") from exc

    async def _render_with_browser(
        self,
        requested_url: str,
        normalized: str,
        selectors: dict[str, str | list[str]] | None,
        timeout: float,
    ) -> RenderedPage:
        started = time.monotonic()
        guard = BrowserRequestGuard(self._resolver)
        proxy = self._proxy_factory(self._resolver)
        await proxy.start()
        playwright_cm: Any = None
        browser: Any = None
        try:
            playwright_cm = self._create_playwright()
            try:
                playwright = await playwright_cm.__aenter__()
                launcher = playwright.chromium
            except AppError:
                raise
            except Exception as exc:
                logger.error("Headless browser start failed: %s", type(exc).__name__)
                raise RenderUnavailableError("The rendering engine is not available. Try again shortly.") from exc
            try:
                browser = await launcher.launch(
                    headless=True,
                    chromium_sandbox=True,
                    args=self._browser_args(proxy.port),
                )
            except Exception as exc:
                logger.error("Chromium launch failed: %s", type(exc).__name__)
                raise RenderUnavailableError("The rendering engine could not start. Try again shortly.") from exc

            try:
                context = await browser.new_context(
                    service_workers="block",
                    accept_downloads=False,
                    ignore_https_errors=False,
                    java_script_enabled=True,
                    viewport={"width": 1280, "height": 720},
                    user_agent=self._settings.resolved_user_agent,
                    locale="en-US",
                    timezone_id="UTC",
                    permissions=[],
                )
            except AppError:
                raise
            except Exception as exc:
                logger.error("Headless browser context creation failed: %s", type(exc).__name__)
                raise RenderUnavailableError("The rendering engine could not start. Try again shortly.") from exc
            try:
                try:
                    await self._install_guards(context, guard)
                    page = await context.new_page()
                except AppError:
                    raise
                except Exception as exc:
                    logger.error("Headless browser page setup failed: %s", type(exc).__name__)
                    raise RenderUnavailableError("The rendering engine could not start. Try again shortly.") from exc
                try:
                    response = await page.goto(
                        normalized,
                        wait_until=self._settings.render_wait_until,
                        timeout=int(timeout * 1000),
                    )
                except AppError:
                    raise
                except Exception as exc:
                    if type(exc).__name__ == "TimeoutError":
                        raise UpstreamTimeoutError("The page did not finish rendering in time.") from exc
                    logger.warning("Page navigation failed: %s", type(exc).__name__)
                    raise RenderError("Could not render the upstream page.") from exc
                if response is None:
                    raise RenderError("The upstream server did not return a response.")
                status = int(response.status)
                if status >= 400:
                    raise FetchError(
                        f"The upstream server returned HTTP {status}.",
                        details={"upstream_status": status},
                    )
                final_url = str(getattr(page, "url", "") or normalized)
                try:
                    final_target = validate_target(final_url)
                except AppError as exc:
                    raise SSRFBlockedError("The page ended on a blocked URL.") from exc
                try:
                    await self._resolver.resolve_public_ips(final_target.host, final_target.port)
                except AppError as exc:
                    raise SSRFBlockedError("The page ended on a blocked URL.") from exc
                except HostResolutionError as exc:
                    raise FetchError("Could not resolve the upstream hostname.") from exc
                try:
                    html = await page.content()
                except Exception as exc:
                    logger.warning("Reading the rendered page failed: %s", type(exc).__name__)
                    raise RenderError("Could not read the rendered page.") from exc
                if not isinstance(html, str):
                    raise RenderError("The browser returned no page content.")
                if len(html.encode("utf-8", errors="ignore")) > self._settings.render_max_html_bytes:
                    raise UpstreamTooLargeError(
                        f"The rendered page exceeds the {self._settings.render_max_html_bytes} byte limit."
                    )
                structured = extract_structured_data(html, selectors) if selectors else None
                elapsed_ms = int((time.monotonic() - started) * 1000)
                return RenderedPage(
                    requested_url=requested_url,
                    url=final_target.normalized,
                    status_code=status,
                    html=html,
                    structured=structured,
                    render_time_ms=elapsed_ms,
                )
            finally:
                try:
                    await context.close()
                except Exception:
                    pass
        finally:
            if browser is not None:
                try:
                    await browser.close()
                except Exception:
                    pass
            if playwright_cm is not None:
                try:
                    await playwright_cm.__aexit__(None, None, None)
                except Exception:
                    pass
            await proxy.close()

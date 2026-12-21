"""Sandboxed headless Chromium renderer with a warm browser pool and structured extraction.

Security layers
---------------
1. The target URL is validated with the shared SSRF URL policy (``security.validate_target``)
   and all its DNS answers must be public before a browser is touched.
2. One warm Chromium browser process is shared by a bounded number of concurrent render
   sessions (``RENDER_MAX_CONCURRENCY``). Each request gets a fresh, isolated
   ``BrowserContext`` with zero shared cookies, storage, cache or permissions. The context
   is always closed in ``finally``. The browser is recycled after ``RENDER_MAX_USES``
   contexts, or immediately when it disconnects or crashes.
3. Chromium runs with its own sandbox enabled, a 256 MB V8 heap cap, strict wall-clock
   limits, no local DNS resolution, no QUIC/HTTP3, no DNS prefetch, no background
   networking and no non-proxied WebRTC UDP traffic.
4. Every render session gets its own local validating proxy (``SafeBrowserProxy``) wired
   to its ``BrowserContext``: it re-resolves each CONNECT/HTTP target, connects only to a
   validated public IP on port 80 or 443, forces ``Connection: close`` for plain HTTP and
   caps the total bytes relayed for that session (``RENDER_MAX_SESSION_BYTES``).
5. A Playwright route guard checks every document, sub-resource and redirect request
   against the same blocklist before it leaves the browser. Media streams and obvious
   streaming audio/video extensions are aborted immediately to protect the 768 MB
   container memory budget. WebSockets and WebRTC are blocked during rendering.
6. The final URL after redirects is validated again before content is extracted. Before
   calling ``page.content()``, a lightweight DOM size check rejects DOM bombs so a huge
   serialized document cannot exhaust the 768 MB container.
"""

from __future__ import annotations

import asyncio
import logging
import math
import time
from dataclasses import dataclass
from typing import Any, Callable
from urllib.parse import urlsplit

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
_DOM_OUTER_HTML_LENGTH_JS = "document.documentElement ? document.documentElement.outerHTML.length : 0"
# Runs in a fresh CDP isolated world with pristine DOM prototypes, so hostile page JS
# cannot shadow outerHTML/document.documentElement to spoof the guard. It returns the
# exact UTF-8 byte length without allocating a second encoded buffer.
_DOM_UTF8_BYTE_LENGTH_JS = (
    "(() => { const root = document.documentElement; if (!root) return 0; "
    "const html = root.outerHTML; let bytes = 0; "
    "for (let i = 0; i < html.length; i++) { "
    "const code = html.charCodeAt(i); "
    "if (code < 0x80) { bytes += 1; } "
    "else if (code < 0x800) { bytes += 2; } "
    "else if (code >= 0xD800 && code <= 0xDBFF && i + 1 < html.length) { "
    "const next = html.charCodeAt(i + 1); "
    "if (next >= 0xDC00 && next <= 0xDFFF) { bytes += 4; i += 1; } else { bytes += 3; } "
    "} else { bytes += 3; } } return bytes; })()"
)
_BROWSER_ARGS_TAIL = (
    "--proxy-bypass-list=<-loopback>",
    "--disable-dev-shm-usage",
    "--disable-gpu",
    "--disable-extensions",
    # Force all hostname resolution through the validating proxy; never use local DNS.
    "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
    # No QUIC/HTTP3 or UDP bypasses of the HTTP proxy.
    "--disable-quic",
    "--disable-dns-prefetch",
    "--dns-prefetch-disable",
    "--webrtc-ip-handling-policy=disable_non_proxied_udp",
    "--force-webrtc-ip-handling-policy",
    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
    "--disable-background-networking",
    "--disable-component-update",
    "--no-pings",
    "--disable-default-apps",
    "--disable-sync",
    "--metrics-recording-only",
    "--mute-audio",
    "--no-first-run",
    "--js-flags=--max-old-space-size=256",
)

# Unambiguous streaming audio/video extensions aborted only for fetch/xhr/other requests.
# Type "media" is always aborted; documents and scripts are never aborted by extension.
_MEDIA_EXTENSIONS = frozenset(
    {
        ".mp4",
        ".webm",
        ".mkv",
        ".avi",
        ".mov",
        ".m3u8",
        ".mpd",
        ".mp3",
        ".aac",
        ".ogg",
        ".flac",
        ".wav",
    }
)

_RENDER_HARD_GRACE_SECONDS = 15.0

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


def is_media_request(url: str, resource_type: str) -> bool:
    """Return True for media streams and unambiguous streaming audio/video fetches."""
    kind = (resource_type or "").strip().lower()
    if kind == "media":
        return True
    # Only fetch/xhr/other sub-resources are filtered by extension. Documents and
    # scripts are never aborted here (for example a TypeScript docs page ending in .ts).
    if kind not in ("fetch", "xhr", "other"):
        return False
    try:
        path = urlsplit(url or "").path.lower()
    except ValueError:
        return False
    if not path:
        return False
    name = path.rsplit("/", 1)[-1]
    return any(name.endswith(extension) for extension in _MEDIA_EXTENSIONS)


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
# Pooled headless Chromium renderer
# ---------------------------------------------------------------------------


class PlaywrightRenderer:
    """Render JavaScript pages in a pooled, sandboxed headless Chromium browser."""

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
            lambda r: SafeBrowserProxy(
                r,
                connect_timeout=settings.fetch_connect_timeout_seconds,
                max_session_bytes=settings.render_max_session_bytes,
            )
        )
        self._pool_lock = asyncio.Lock()
        self._semaphore = asyncio.Semaphore(max(1, int(settings.render_max_concurrency)))
        self._playwright_cm: Any = None
        self._browser: Any = None
        self._browser_uses = 0
        self._generation = 0
        self._disconnected_generation = 0

    # ------------------------------------------------------------------
    # Warm browser pool lifecycle
    # ------------------------------------------------------------------

    @property
    def browser_uses(self) -> int:
        return self._browser_uses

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

    def _browser_args(self) -> list[str]:
        # Each BrowserContext is wired to its own per-session SafeBrowserProxy via the
        # context "proxy" option. The hardened process flags stay identical for the pool.
        return list(_BROWSER_ARGS_TAIL)

    @staticmethod
    def _browser_connected(browser: Any) -> bool:
        checker = getattr(browser, "is_connected", None)
        if callable(checker):
            try:
                return bool(checker())
            except Exception:
                return False
        return True

    def _attach_disconnect_listener(self, browser: Any, generation: int) -> None:
        register = getattr(browser, "on", None)
        if not callable(register):
            return

        def _on_disconnect(*_args: Any) -> None:
            if self._generation == generation:
                self._disconnected_generation = generation
                logger.warning("Pooled Chromium browser disconnected; it will be respawned.")

        try:
            register("disconnected", _on_disconnect)
        except Exception:
            logger.debug("Could not register the Chromium disconnect listener.", exc_info=True)

    async def _start_browser_locked(self) -> None:
        playwright_cm = self._create_playwright()
        try:
            playwright = await playwright_cm.__aenter__()
            launcher = playwright.chromium
        except AppError:
            raise
        except Exception as exc:
            logger.error("Headless browser start failed: %s", type(exc).__name__)
            try:
                await playwright_cm.__aexit__(None, None, None)
            except Exception:
                pass
            raise RenderUnavailableError("The rendering engine is not available. Try again shortly.") from exc
        try:
            browser = await launcher.launch(
                headless=True,
                chromium_sandbox=True,
                args=self._browser_args(),
            )
        except Exception as exc:
            logger.error("Chromium launch failed: %s", type(exc).__name__)
            try:
                await playwright_cm.__aexit__(None, None, None)
            except Exception:
                pass
            raise RenderUnavailableError("The rendering engine could not start. Try again shortly.") from exc
        self._playwright_cm = playwright_cm
        self._browser = browser
        self._browser_uses = 0
        self._generation += 1
        self._attach_disconnect_listener(browser, self._generation)

    async def _close_browser_locked(self) -> None:
        browser = self._browser
        playwright_cm = self._playwright_cm
        self._browser = None
        self._playwright_cm = None
        self._browser_uses = 0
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

    async def _acquire_browser(self) -> tuple[Any, int]:
        """Return a connected warm browser and reserve one context use on it."""
        max_uses = max(1, int(self._settings.render_max_uses))
        async with self._pool_lock:
            browser = self._browser
            stale = (
                browser is None
                or self._disconnected_generation == self._generation
                or not self._browser_connected(browser)
                or self._browser_uses >= max_uses
            )
            if stale:
                await self._close_browser_locked()
                await self._start_browser_locked()
                browser = self._browser
            self._browser_uses += 1
            return browser, self._generation

    async def _drop_browser_if_broken(self, generation: int) -> None:
        """Recycle the browser immediately if its process died or disconnected."""
        async with self._pool_lock:
            if self._generation != generation:
                return
            browser = self._browser
            broken = (
                browser is None
                or self._disconnected_generation == generation
                or not self._browser_connected(browser)
            )
            if broken:
                await self._close_browser_locked()

    async def close(self) -> None:
        """Close the pooled browser and Playwright driver cleanly."""
        async with self._pool_lock:
            await self._close_browser_locked()

    # ------------------------------------------------------------------
    # Per-request guards and rendering
    # ------------------------------------------------------------------

    async def _install_guards(self, context: Any, guard: BrowserRequestGuard, proxy: SafeBrowserProxy) -> None:
        async def route_handler(route: Any) -> None:
            request = getattr(route, "request", None)
            url = str(getattr(request, "url", "") or "")
            resource_type = str(getattr(request, "resource_type", "") or "")
            if proxy.exceeded or is_media_request(url, resource_type):
                await route.abort("blockedbyclient")
                return
            allowed, _reason = await guard.check_http_url(url)
            if allowed and not proxy.exceeded:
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

    def _session_limit_message(self) -> str:
        return f"The render session exceeded the {self._settings.render_max_session_bytes} byte limit."

    async def _measure_dom_utf8_bytes_isolated(self, page: Any) -> int | None:
        """Measure the real DOM in UTF-8 bytes from a CDP isolated world.

        Returns None only when the page object has no CDP session support (for
        example a lightweight test double). When CDP is available, a failure is
        fail-closed instead of falling back to page-world JavaScript.
        """
        context = getattr(page, "context", None)
        new_cdp_session = getattr(context, "new_cdp_session", None)
        if not callable(new_cdp_session):
            return None
        session: Any = None
        try:
            session = await new_cdp_session(page)
            frame_tree = await session.send("Page.getFrameTree")
            frame_id = str(frame_tree["frameTree"]["frame"]["id"])
            world = await session.send(
                "Page.createIsolatedWorld",
                {"frameId": frame_id, "worldName": "l402-dom-size-guard"},
            )
            world_id = world["executionContextId"]
            evaluation = await session.send(
                "Runtime.evaluate",
                {
                    "expression": _DOM_UTF8_BYTE_LENGTH_JS,
                    "contextId": world_id,
                    "returnByValue": True,
                },
            )
            if evaluation.get("exceptionDetails"):
                raise RenderError("Could not measure the rendered page.")
            value = (evaluation.get("result") or {}).get("value")
            if (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or not math.isfinite(float(value))
                or value < 0
            ):
                raise RenderError("The browser returned an invalid rendered page size.")
            return int(value)
        except RenderError:
            raise
        except Exception as exc:
            logger.warning("Isolated-world DOM measurement failed: %s", type(exc).__name__)
            raise RenderError("Could not measure the rendered page.") from exc
        finally:
            if session is not None:
                detach = getattr(session, "detach", None)
                if callable(detach):
                    try:
                        await detach()
                    except Exception:
                        pass

    async def render(
        self,
        url: str,
        selectors: dict[str, str | list[str]] | None = None,
    ) -> RenderedPage:
        requested_url = url.strip()
        normalized = await self._validate_target(requested_url)
        timeout = float(self._settings.render_timeout_seconds)
        deadline = time.monotonic() + timeout

        async def _render_in_slot() -> RenderedPage:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise UpstreamTimeoutError("The page did not finish rendering in time.")
            try:
                await asyncio.wait_for(self._semaphore.acquire(), timeout=remaining)
            except asyncio.TimeoutError as exc:
                raise UpstreamTimeoutError("The page did not finish rendering in time.") from exc
            try:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise UpstreamTimeoutError("The page did not finish rendering in time.")
                try:
                    return await asyncio.wait_for(
                        self._render_with_browser(requested_url, normalized, selectors, remaining),
                        timeout=remaining,
                    )
                except asyncio.TimeoutError as exc:
                    raise UpstreamTimeoutError("The page did not finish rendering in time.") from exc
            finally:
                self._semaphore.release()

        # The semaphore wait and the render share the render_timeout_seconds budget, so
        # queued requests fail fast and never outlive the in-flight reservation TTL. The
        # outer wait_for adds cleanup grace without extending the queue deadline.
        try:
            return await asyncio.wait_for(_render_in_slot(), timeout=timeout + _RENDER_HARD_GRACE_SECONDS)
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
        context: Any = None
        browser: Any = None
        generation: int | None = None
        try:
            browser, generation = await self._acquire_browser()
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
                    proxy={
                        "server": f"http://127.0.0.1:{proxy.port}",
                        "bypass": "<-loopback>",
                    },
                )
            except AppError:
                raise
            except Exception as exc:
                logger.error("Headless browser context creation failed: %s", type(exc).__name__)
                await self._drop_browser_if_broken(generation)
                raise RenderUnavailableError("The rendering engine could not start. Try again shortly.") from exc
            try:
                try:
                    await self._install_guards(context, guard, proxy)
                    page = await context.new_page()
                except AppError:
                    raise
                except Exception as exc:
                    logger.error("Headless browser page setup failed: %s", type(exc).__name__)
                    await self._drop_browser_if_broken(generation)
                    raise RenderUnavailableError("The rendering engine could not start. Try again shortly.") from exc
                try:
                    response = await page.goto(
                        normalized,
                        wait_until=self._settings.render_wait_until,
                        timeout=max(1, int(timeout * 1000)),
                    )
                except AppError:
                    raise
                except Exception as exc:
                    if proxy.exceeded:
                        raise UpstreamTooLargeError(self._session_limit_message()) from exc
                    if type(exc).__name__ == "TimeoutError":
                        raise UpstreamTimeoutError("The page did not finish rendering in time.") from exc
                    logger.warning("Page navigation failed: %s", type(exc).__name__)
                    await self._drop_browser_if_broken(generation)
                    raise RenderError("Could not render the upstream page.") from exc
                if proxy.exceeded:
                    raise UpstreamTooLargeError(self._session_limit_message())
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
                # Measure the DOM before serializing it. A JS DOM bomb must not reach
                # page.content(), which would allocate a huge string inside the container.
                try:
                    dom_length = await page.evaluate(_DOM_OUTER_HTML_LENGTH_JS)
                except Exception as exc:
                    if proxy.exceeded:
                        raise UpstreamTooLargeError(self._session_limit_message()) from exc
                    logger.warning("Measuring the rendered DOM failed: %s", type(exc).__name__)
                    await self._drop_browser_if_broken(generation)
                    raise RenderError("Could not measure the rendered page.") from exc
                if (
                    isinstance(dom_length, bool)
                    or not isinstance(dom_length, (int, float))
                    or not math.isfinite(float(dom_length))
                    or dom_length < 0
                ):
                    raise RenderError("The browser returned an invalid rendered page size.")
                if proxy.exceeded:
                    raise UpstreamTooLargeError(self._session_limit_message())
                if dom_length > self._settings.render_max_html_bytes:
                    raise UpstreamTooLargeError(
                        f"The rendered page exceeds the {self._settings.render_max_html_bytes} byte limit."
                    )
                # Trusted byte-aware check: page JS can spoof outerHTML in its own world,
                # and UTF-16 .length undercounts multibyte DOMs. In Chromium this measures
                # real UTF-8 bytes in an isolated CDP world before page.content() can run.
                trusted_bytes = await self._measure_dom_utf8_bytes_isolated(page)
                if proxy.exceeded:
                    raise UpstreamTooLargeError(self._session_limit_message())
                if trusted_bytes is not None and trusted_bytes > self._settings.render_max_html_bytes:
                    raise UpstreamTooLargeError(
                        f"The rendered page exceeds the {self._settings.render_max_html_bytes} byte limit."
                    )
                try:
                    html = await page.content()
                except Exception as exc:
                    logger.warning("Reading the rendered page failed: %s", type(exc).__name__)
                    await self._drop_browser_if_broken(generation)
                    raise RenderError("Could not read the rendered page.") from exc
                if proxy.exceeded:
                    raise UpstreamTooLargeError(self._session_limit_message())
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
                if context is not None:
                    try:
                        await context.close()
                    except Exception:
                        pass
        finally:
            await proxy.close()
            if generation is not None:
                try:
                    await self._drop_browser_if_broken(generation)
                except Exception:
                    pass

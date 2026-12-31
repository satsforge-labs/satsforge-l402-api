"""SSRF-safe URL validation, DNS pinning, and bounded outbound HTTP fetching.

Every outbound connection:
1. Accepts only http/https URLs on the standard port (80 or 443) without credentials.
2. Rejects localhost names, single-label hosts and internal suffixes.
3. Resolves DNS and rejects the target if ANY returned address is not globally routable.
4. Shares the validated IP list with the pinned httpcore network backend for the current
   request, so the hostname cannot be re-resolved between validation and connection (DNS
   rebinding) and every hop performs one DNS lookup. Connections try each validated
   address in order until one succeeds. Cross-request keep-alive pooling is disabled
   (max_keepalive_connections=0 plus Connection: close) so a pooled socket can never be
   reused after a DNS change.
5. Validates every redirect target again and limits redirects, response size and time.
"""

from __future__ import annotations

import asyncio
import inspect
import ipaddress
import json
import re
import socket
import ssl
import zlib
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any, Callable, Iterator
from urllib.parse import urlencode, urljoin, urlsplit, urlunsplit

import certifi
import httpcore

from .errors import (
    AppError,
    FetchError,
    HostResolutionError,
    SSRFBlockedError,
    TooManyRedirectsError,
    UnsupportedContentTypeError,
    UpstreamTimeoutError,
    UpstreamTooLargeError,
)

from .offload import make_executor, run_bounded
from .input_policy import (
    TargetURL as UrlTarget,
    _is_blocked_ip,
    _to_ascii_hostname,
    is_ip_blocked,
    validate_url_target,
)

REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
HTML_CONTENT_TYPES = frozenset({"text/html", "application/xhtml+xml"})
HTML_CHARSET_ALLOWLIST = frozenset(
    {
        "utf-8",
        "utf8",
        "ascii",
        "us-ascii",
        "iso-8859-1",
        "latin-1",
        "latin1",
        "windows-1252",
        "cp1252",
        "iso-8859-2",
        "iso-8859-15",
        "windows-1250",
        "windows-1251",
        "koi8-r",
        "shift_jis",
        "shift-jis",
        "euc-jp",
        "iso-2022-jp",
        "gbk",
        "gb2312",
        "gb18030",
        "big5",
        "euc-kr",
    }
)
_HTML_CHARSET_CODECS = {
    "utf-8": "utf-8",
    "utf8": "utf-8",
    "ascii": "ascii",
    "us-ascii": "ascii",
    "iso-8859-1": "iso-8859-1",
    "latin-1": "iso-8859-1",
    "latin1": "iso-8859-1",
    "windows-1252": "cp1252",
    "cp1252": "cp1252",
    "iso-8859-2": "iso-8859-2",
    "iso-8859-15": "iso-8859-15",
    "windows-1250": "cp1250",
    "windows-1251": "cp1251",
    "koi8-r": "koi8-r",
    "shift_jis": "shift_jis",
    "shift-jis": "shift_jis",
    "euc-jp": "euc_jp",
    "iso-2022-jp": "iso2022_jp",
    "gbk": "gbk",
    "gb2312": "gb2312",
    "gb18030": "gb18030",
    "big5": "big5",
    "euc-kr": "euc_kr",
}
HTML_DECODE_TIMEOUT_SECONDS = 2.0
_HTML_DECODE_EXECUTOR = make_executor(4, "l402-html-decode")


_DEFAULT_SELF_HOSTS = frozenset({"satsforge.tail55ceab.ts.net"})
_ACTIVE_SELF_HOSTS: set[str] = set(_DEFAULT_SELF_HOSTS)
_REQUEST_SELF_HOSTS: ContextVar[frozenset[str] | None] = ContextVar(
    "satfetch_request_self_hosts", default=None
)


def _normalize_self_host(value: str) -> str:
    text = str(value or "").strip().lower()
    if not text:
        return ""
    try:
        host = urlsplit(text).hostname if "://" in text else urlsplit("//" + text).hostname
    except ValueError:
        return ""
    host = (host or "").strip().rstrip(".").lower()
    if host and ":" not in host:
        try:
            host = host.encode("idna").decode("ascii").lower()
        except UnicodeError:
            return ""
    return host if re.fullmatch(r"[a-z0-9.:-]+", host) else ""


def self_hosts_for(public_base_url: str, extra_hosts: str = "") -> frozenset[str]:
    """Return the normalized public hosts that must never be fetched."""
    hosts: set[str] = set(_DEFAULT_SELF_HOSTS)
    for raw in (public_base_url, *str(extra_hosts or "").split(",")):
        host = _normalize_self_host(raw)
        if host:
            hosts.add(host)
    return frozenset(hosts)


def register_self_hosts(public_base_url: str, extra_hosts: str = "") -> frozenset[str]:
    """Register one app's public hosts for checks outside a request context."""
    hosts = self_hosts_for(public_base_url, extra_hosts)
    _ACTIVE_SELF_HOSTS.clear()
    _ACTIVE_SELF_HOSTS.update(hosts)
    return hosts


def active_self_hosts() -> frozenset[str]:
    """Return the request-scoped self hosts, or the registered process hosts."""
    scoped = _REQUEST_SELF_HOSTS.get()
    return scoped if scoped is not None else frozenset(_ACTIVE_SELF_HOSTS)


def ensure_not_self_host(host: str) -> None:
    """Raise when a target host is the service's own public host (SSRF self-target)."""
    normalized = (host or "").strip().rstrip(".").lower()
    if normalized and normalized in active_self_hosts():
        raise SSRFBlockedError(
            "Self-target requests to the service's own public host are blocked (SSRF policy)."
        )


@contextmanager
def self_host_scope(public_base_url: str, extra_hosts: str = "") -> Iterator[None]:
    """Bind the active app's public hosts for background work outside HTTP requests."""
    token = _REQUEST_SELF_HOSTS.set(self_hosts_for(public_base_url, extra_hosts))
    try:
        yield
    finally:
        _REQUEST_SELF_HOSTS.reset(token)


class SelfTargetGuardMiddleware:
    """Bind the app's own public hosts to every HTTP request for URL validation."""

    def __init__(self, app: Any, *, public_base_url: str, extra_hosts: str = "") -> None:
        self.app = app
        self._hosts = self_hosts_for(public_base_url, extra_hosts)

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return
        token = _REQUEST_SELF_HOSTS.set(self._hosts)
        try:
            await self.app(scope, receive, send)
        finally:
            _REQUEST_SELF_HOSTS.reset(token)


def validate_target(url: str, *, block_self_host: bool = True) -> UrlTarget:
    """Canonical outbound URL policy shared by fetchers, search, browser guard and browser proxy.

    Validates URL syntax, scheme, standard port, credentials and hostname without doing DNS.
    """
    target = validate_url_target(url)
    if block_self_host:
        ensure_not_self_host(target.host)
    return target


def parse_and_validate_url(url: str, *, block_self_host: bool = True) -> UrlTarget:
    """Backward-compatible alias for validate_target()."""
    return validate_target(url, block_self_host=block_self_host)


def upgrade_render_url(url: str) -> str:
    """Upgrade a plain http:// render URL without an explicit port to https://.

    Runs before SSRF and proxy validation. URLs with an explicit port (including :8080)
    are left untouched so the normal standard-port policy still rejects them.
    """
    if not isinstance(url, str):
        return url
    raw = url.strip()
    try:
        parts = urlsplit(raw)
        port = parts.port
    except ValueError:
        return raw
    if parts.scheme.lower() != "http" or port is not None:
        return raw
    if parts.netloc.endswith(":"):
        return raw
    return urlunsplit(("https", parts.netloc, parts.path, parts.query, parts.fragment))


class SafeResolver:
    """Resolve hostnames and reject any result that is not a public unicast address."""

    def __init__(
        self,
        timeout: float = 5.0,
        resolve_fn: Callable[[str, int], Any] | None = None,
        *,
        max_workers: int = 4,
    ) -> None:
        self._timeout = timeout
        self._resolve_fn = resolve_fn
        # Bounded DNS worker pool: a burst of lookups can never spawn unbounded
        # default-executor threads or block the event loop.
        self._dns_executor = ThreadPoolExecutor(
            max_workers=max(1, int(max_workers)), thread_name_prefix="l402-dns"
        )

    def close(self) -> None:
        self._dns_executor.shutdown(wait=False, cancel_futures=True)

    @staticmethod
    def _system_getaddrinfo(host: str, port: int) -> list[Any]:
        return socket.getaddrinfo(host, port, family=socket.AF_UNSPEC, type=socket.SOCK_STREAM)

    async def _lookup(self, host: str, port: int) -> list[str]:
        if self._resolve_fn is not None:
            try:
                result = self._resolve_fn(host, port)
                if inspect.isawaitable(result):
                    result = await result
            except (socket.gaierror, OSError) as exc:
                raise HostResolutionError(str(exc)) from exc
            ips: list[str] = []
            for item in result or []:
                if isinstance(item, str):
                    ips.append(item)
                else:
                    try:
                        ips.append(str(item[4][0]))
                    except (IndexError, TypeError):
                        continue
            return ips

        loop = asyncio.get_running_loop()
        try:
            infos = await asyncio.wait_for(
                loop.run_in_executor(self._dns_executor, self._system_getaddrinfo, host, port),
                timeout=self._timeout,
            )
        except (asyncio.TimeoutError, TimeoutError) as exc:
            raise HostResolutionError("DNS lookup timed out.") from exc
        except (socket.gaierror, OSError) as exc:
            raise HostResolutionError(str(exc)) from exc
        # Prefer IPv4 addresses so a broken IPv6 route does not break every fetch.
        infos = sorted(infos, key=lambda info: 0 if info[0] == socket.AF_INET else 1)
        return [str(info[4][0]) for info in infos]

    async def resolve_public_ips(self, host: str, port: int) -> list[str]:
        """Return validated public IP addresses for host, or raise SSRFBlockedError."""
        raw_host = host.strip().lower()
        if raw_host.startswith("[") and raw_host.endswith("]"):
            raw_host = raw_host[1:-1]
        if not raw_host:
            raise SSRFBlockedError("The hostname is empty.")
        if "%" in raw_host:
            raise SSRFBlockedError("IPv6 zone identifiers are not allowed.")

        try:
            literal = ipaddress.ip_address(raw_host.rstrip("."))
        except ValueError:
            literal = None
        if literal is not None:
            if _is_blocked_ip(literal):
                raise SSRFBlockedError("The target is a private, loopback, link-local or reserved IP address.")
            return [str(literal)]

        ascii_host = _to_ascii_hostname(raw_host)
        raw_ips = await self._lookup(ascii_host, port)
        if not raw_ips:
            raise HostResolutionError("No IP addresses were returned for the hostname.")

        validated: list[str] = []
        for raw_ip in raw_ips:
            text = str(raw_ip).strip()
            if "%" in text:
                text = text.split("%", 1)[0]
            try:
                ip = ipaddress.ip_address(text)
            except ValueError as exc:
                raise SSRFBlockedError("The DNS resolver returned an invalid IP address.") from exc
            if _is_blocked_ip(ip):
                raise SSRFBlockedError(
                    "The target resolves to a private, loopback, link-local or reserved IP address."
                )
            ip_text = str(ip)
            if ip_text not in validated:
                validated.append(ip_text)
        if not validated:
            raise HostResolutionError("No usable IP addresses were returned for the hostname.")
        return validated

    async def resolve_public_ip(self, host: str, port: int) -> str:
        return (await self.resolve_public_ips(host, port))[0]


_PINNED_HOST_ADDRESSES: ContextVar[dict[tuple[str, int], tuple[str, ...]] | None] = ContextVar(
    "l402_pinned_host_addresses", default=None
)


def _host_cache_key(host: str, port: int) -> tuple[str, int]:
    normalized = host.strip().lower()
    if normalized.startswith("[") and normalized.endswith("]"):
        normalized = normalized[1:-1]
    return normalized.rstrip("."), int(port)


@contextmanager
def _pinned_resolution(host: str, port: int, addresses: list[str]) -> Iterator[None]:
    """Share one validated DNS answer list with PinnedNetworkBackend in this task."""
    current = _PINNED_HOST_ADDRESSES.get()
    pinned = dict(current) if current else {}
    pinned[_host_cache_key(host, port)] = tuple(addresses)
    token = _PINNED_HOST_ADDRESSES.set(pinned)
    try:
        yield
    finally:
        _PINNED_HOST_ADDRESSES.reset(token)


def pinned_host_resolution(host: str, port: int, addresses: list[str]) -> Any:
    """Public wrapper to pin already validated IP addresses for a task scope."""
    return _pinned_resolution(host, port, [str(address) for address in addresses])


class PinnedNetworkBackend(httpcore.AsyncNetworkBackend):
    """httpcore backend that validates DNS and connects only to the validated IP.

    The URL hostname is still used by httpcore for the Host header and TLS SNI, so
    certificate validation is unchanged while DNS rebinding is prevented.
    """

    def __init__(self, resolver: SafeResolver, inner: httpcore.AsyncNetworkBackend | None = None) -> None:
        self._resolver = resolver
        self._inner = inner or httpcore.AnyIOBackend()

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any = None,
    ) -> httpcore.AsyncNetworkStream:
        host_text = host.decode("ascii") if isinstance(host, bytes) else str(host)
        key = _host_cache_key(host_text, port)
        pinned = _PINNED_HOST_ADDRESSES.get()
        if pinned and pinned.get(key):
            resolved_ips: tuple[str, ...] | list[str] = pinned[key]
        else:
            resolved_ips = await self._resolver.resolve_public_ips(host_text, port)
        if not resolved_ips:
            raise HostResolutionError("No IP addresses were returned for the hostname.")
        last_error: Exception | None = None
        for address in resolved_ips:
            try:
                return await self._inner.connect_tcp(
                    host=address,
                    port=port,
                    timeout=timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except (OSError, httpcore.NetworkError, httpcore.TimeoutException) as exc:
                last_error = exc
        if last_error is not None:
            raise last_error
        raise HostResolutionError("No usable IP addresses were returned for the hostname.")

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Any = None,
    ) -> httpcore.AsyncNetworkStream:
        raise SSRFBlockedError("Unix domain sockets are not allowed for outbound requests.")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


@dataclass
class RawResponse:
    status: int
    headers: dict[str, str]
    body: bytes
    url: str = ""


@dataclass
class FetchedPage:
    requested_url: str
    url: str
    status_code: int
    content_type: str
    text: str
    size_bytes: int
    headers: dict[str, str] = field(default_factory=dict)


@dataclass
class BinaryResponse:
    requested_url: str
    final_url: str
    status_code: int
    content_type: str
    headers: dict[str, str]
    body: bytes
    size_bytes: int


class _ZlibDecodeError(Exception):
    pass


MAX_DECOMPRESSION_RATIO = 20


def _check_decompression_ratio(compressed_size: int, output_size: int) -> None:
    if output_size > compressed_size * MAX_DECOMPRESSION_RATIO:
        raise UpstreamTooLargeError("The upstream response exceeds the 20:1 decompression ratio limit.")


def _inflate_limited(raw: bytes, wbits: int, max_bytes: int) -> bytes:
    try:
        decompressor = zlib.decompressobj(wbits)
        output = decompressor.decompress(raw, max_bytes + 1)
        if len(output) <= max_bytes:
            output += decompressor.flush(max_bytes + 1 - len(output))
    except zlib.error as exc:
        raise _ZlibDecodeError(str(exc)) from exc
    if len(output) > max_bytes:
        raise UpstreamTooLargeError(
            f"The upstream response exceeds the {max_bytes} byte limit after decompression."
        )
    if not decompressor.eof:
        raise _ZlibDecodeError("Compressed stream is incomplete.")
    _check_decompression_ratio(len(raw), len(output))
    return output


def _brotli_limited(raw: bytes, max_bytes: int) -> bytes:
    try:
        import brotli  # type: ignore[import-not-found]
    except ImportError as exc:
        raise FetchError("Unsupported upstream Content-Encoding: br.") from exc
    try:
        decompressor = brotli.Decompressor()
        chunks: list[bytes] = []
        total = 0
        # Feed small slices so a brotli bomb cannot allocate unbounded memory before the cap.
        for offset in range(0, len(raw), 16_384):
            piece = decompressor.process(raw[offset : offset + 16_384])
            total += len(piece)
            if total > max_bytes:
                raise UpstreamTooLargeError(
                    f"The upstream response exceeds the {max_bytes} byte limit after decompression."
                )
            _check_decompression_ratio(len(raw), total)
            if piece:
                chunks.append(piece)
        output = b"".join(chunks)
    except UpstreamTooLargeError:
        raise
    except Exception as exc:
        raise FetchError("The upstream response could not be decompressed.") from exc
    if len(output) > max_bytes:
        raise UpstreamTooLargeError(
            f"The upstream response exceeds the {max_bytes} byte limit after decompression."
        )
    _check_decompression_ratio(len(raw), len(output))
    return output


def _decompress_body(raw: bytes, encoding: str, max_bytes: int) -> bytes:
    encoding = encoding.strip().lower()
    if not encoding or encoding == "identity":
        return raw
    if encoding in ("gzip", "x-gzip"):
        try:
            return _inflate_limited(raw, 16 + zlib.MAX_WBITS, max_bytes)
        except _ZlibDecodeError as exc:
            raise FetchError("The upstream response could not be decompressed.") from exc
    if encoding == "deflate":
        try:
            return _inflate_limited(raw, zlib.MAX_WBITS, max_bytes)
        except _ZlibDecodeError:
            try:
                return _inflate_limited(raw, -zlib.MAX_WBITS, max_bytes)
            except _ZlibDecodeError as exc:
                raise FetchError("The upstream response could not be decompressed.") from exc
    if encoding == "br":
        return _brotli_limited(raw, max_bytes)
    raise FetchError(f"Unsupported upstream Content-Encoding: {encoding}.")


def _normalize_charset(value: str) -> str:
    return value.strip().strip("\"'").strip().lower()


def _declared_charset(body: bytes, content_type: str) -> str:
    match = re.search(
        r"charset\s*=\s*['\"]?\s*([A-Za-z0-9_.:-]+)", content_type or "", re.IGNORECASE
    )
    if match:
        return _normalize_charset(match.group(1))
    head = body[:8192].decode("ascii", errors="ignore")
    match = re.search(
        r"<meta[^>]+charset\s*=\s*['\"]?\s*([A-Za-z0-9_.:-]+)", head, re.IGNORECASE
    )
    if not match:
        match = re.search(
            r"<meta[^>]+content\s*=\s*['\"][^'\"]*charset\s*=\s*([A-Za-z0-9_.:-]+)",
            head,
            re.IGNORECASE,
        )
    return _normalize_charset(match.group(1)) if match else ""


def _decode_html(body: bytes, content_type: str) -> str:
    """Decode HTML bytes only with an allowlisted linear-time web codec."""
    if body.startswith(b"\xef\xbb\xbf"):
        return body.decode("utf-8-sig", errors="replace")
    charset = _declared_charset(body, content_type)
    codec = _HTML_CHARSET_CODECS[charset] if charset in HTML_CHARSET_ALLOWLIST else "utf-8"
    return body.decode(codec, errors="replace")


async def _decode_html_bounded(body: bytes, content_type: str) -> str:
    try:
        return await run_bounded(
            _HTML_DECODE_EXECUTOR,
            HTML_DECODE_TIMEOUT_SECONDS,
            _decode_html,
            body,
            content_type,
        )
    except TimeoutError as exc:
        raise FetchError("The upstream HTML document took too long to decode.") from exc


class SafeFetcher:
    """Bounded HTTP fetcher with DNS pinning and redirect-by-redirect SSRF validation."""

    def __init__(
        self,
        *,
        max_bytes: int = 2_000_000,
        max_redirects: int = 3,
        timeout_seconds: float = 15.0,
        connect_timeout_seconds: float = 5.0,
        user_agent: str = "L402 Web Tools API/1.0",
        resolver: SafeResolver | None = None,
    ) -> None:
        self._max_bytes = int(max_bytes)
        self._max_redirects = min(3, max(0, int(max_redirects)))
        self._timeout = float(timeout_seconds)
        self._connect_timeout = float(connect_timeout_seconds)
        self._user_agent = user_agent
        # An injected resolver is shared with the renderer and owned by the app
        # lifespan, which closes it after fetcher and renderer shutdown.
        self._owns_resolver = resolver is None
        self._resolver = resolver or SafeResolver(timeout=self._connect_timeout)
        self._ssl_context = ssl.create_default_context(cafile=certifi.where())
        # No cross-request keep-alive: every request opens a fresh connection that is
        # DNS-validated and pinned to its public IP at connect time. Connection: close is
        # also sent upstream, so sockets cannot be reused across a DNS rebinding change.
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=self._ssl_context,
            max_connections=10,
            max_keepalive_connections=0,
            keepalive_expiry=30.0,
            http1=True,
            http2=False,
            network_backend=PinnedNetworkBackend(self._resolver),
        )

    async def _fetch_once(
        self,
        target: UrlTarget,
        *,
        method: str = "GET",
        body: bytes | None = None,
        extra_headers: dict[str, str] | None = None,
        max_bytes: int | None = None,
    ) -> RawResponse:
        limit = self._max_bytes if max_bytes is None else int(max_bytes)
        headers = {
            "User-Agent": self._user_agent,
            "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.1",
            "Accept-Encoding": "identity",
            "Accept-Language": "en-US,en;q=0.9,nl;q=0.8",
            "Connection": "close",
        }
        if extra_headers:
            headers.update(extra_headers)
        if body is not None:
            headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
            headers["Content-Length"] = str(len(body))
        headers["Connection"] = "close"
        extensions = {
            "timeout": {
                "connect": self._connect_timeout,
                "read": self._timeout,
                "write": self._timeout,
                "pool": self._timeout,
            }
        }
        try:
            async with self._pool.stream(
                method, target.normalized, headers=headers, content=body, extensions=extensions
            ) as response:
                status = int(response.status)
                response_headers: dict[str, str] = {}
                for raw_name, raw_value in response.headers:
                    name = raw_name.decode("latin-1").lower() if isinstance(raw_name, bytes) else str(raw_name).lower()
                    value = raw_value.decode("latin-1") if isinstance(raw_value, bytes) else str(raw_value)
                    if name in response_headers:
                        response_headers[name] = f"{response_headers[name]}, {value}"
                    else:
                        response_headers[name] = value

                if status in REDIRECT_STATUSES or not (200 <= status < 300):
                    return RawResponse(status=status, headers=response_headers, body=b"", url=target.normalized)

                encoding = response_headers.get("content-encoding", "").strip().lower()
                content_length = response_headers.get("content-length", "").strip()
                if (
                    encoding in ("", "identity")
                    and content_length.isdigit()
                    and int(content_length) > limit
                ):
                    raise UpstreamTooLargeError(
                        f"The upstream response exceeds the {limit} byte limit."
                    )

                chunks: list[bytes] = []
                total = 0
                async for chunk in response.aiter_stream():
                    total += len(chunk)
                    if total > limit:
                        raise UpstreamTooLargeError(
                            f"The upstream response exceeds the {limit} byte limit."
                        )
                    chunks.append(chunk)
                body = _decompress_body(b"".join(chunks), encoding, limit)
                return RawResponse(status=status, headers=response_headers, body=body, url=target.normalized)
        except AppError:
            raise
        except HostResolutionError as exc:
            raise FetchError("Could not resolve the upstream hostname.") from exc
        except httpcore.TimeoutException as exc:
            raise UpstreamTimeoutError("The upstream server did not respond in time.") from exc
        except httpcore.NetworkError as exc:
            raise FetchError("Could not connect to the upstream server.") from exc
        except httpcore.ProtocolError as exc:
            raise FetchError("The upstream server sent an invalid HTTP response.") from exc
        except httpcore.HTTPError as exc:
            raise FetchError("The upstream request failed.") from exc
        except OSError as exc:
            raise FetchError("The upstream request failed.") from exc

    async def request_json(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        payload: dict[str, Any] | None = None,
    ) -> RawResponse:
        """Call a public JSON API through the same DNS-pinned, SSRF-validated pool."""
        try:
            async with asyncio.timeout(self._timeout):
                return await self._request_json_once(method, url, headers=headers, payload=payload)
        except TimeoutError as exc:
            raise UpstreamTimeoutError("The upstream server did not respond in time.") from exc

    async def _request_json_once(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        payload: dict[str, Any] | None = None,
    ) -> RawResponse:
        """Perform one bounded JSON request. Redirects are not followed."""
        verb = method.upper()
        if verb not in ("GET", "POST"):
            raise FetchError("Unsupported upstream request method.")
        target = parse_and_validate_url(url)
        existing_pins = _PINNED_HOST_ADDRESSES.get()
        pinned_key = _host_cache_key(target.host, target.port)
        if existing_pins and existing_pins.get(pinned_key):
            resolved_ips = list(existing_pins[pinned_key])
        else:
            try:
                resolved_ips = await self._resolver.resolve_public_ips(target.host, target.port)
            except HostResolutionError as exc:
                raise FetchError("Could not resolve the upstream hostname.") from exc

        request_headers = {
            "User-Agent": self._user_agent,
            "Accept": "application/json",
            "Accept-Encoding": "identity",
        }
        if headers:
            request_headers.update(headers)
        # Never let caller headers keep a pinned connection alive across DNS changes.
        request_headers["Connection"] = "close"
        body: bytes | None = None
        if payload is not None:
            body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            request_headers.setdefault("Content-Type", "application/json")
        extensions = {
            "timeout": {
                "connect": self._connect_timeout,
                "read": self._timeout,
                "write": self._timeout,
                "pool": self._timeout,
            }
        }
        with _pinned_resolution(target.host, target.port, resolved_ips):
            return await self._stream_json_once(verb, target, request_headers, body, extensions)

    async def _stream_json_once(
        self,
        verb: str,
        target: UrlTarget,
        request_headers: dict[str, str],
        body: bytes | None,
        extensions: dict[str, Any],
    ) -> RawResponse:
        try:
            async with self._pool.stream(
                verb, target.normalized, headers=request_headers, content=body, extensions=extensions
            ) as response:
                status = int(response.status)
                response_headers: dict[str, str] = {}
                for raw_name, raw_value in response.headers:
                    name = raw_name.decode("latin-1").lower() if isinstance(raw_name, bytes) else str(raw_name).lower()
                    value = raw_value.decode("latin-1") if isinstance(raw_value, bytes) else str(raw_value)
                    response_headers[name] = f"{response_headers[name]}, {value}" if name in response_headers else value
                chunks: list[bytes] = []
                total = 0
                async for chunk in response.aiter_stream():
                    total += len(chunk)
                    if total > self._max_bytes:
                        raise UpstreamTooLargeError(
                            f"The upstream response exceeds the {self._max_bytes} byte limit."
                        )
                    chunks.append(chunk)
                raw_body = b"".join(chunks)
                encoding = response_headers.get("content-encoding", "").strip().lower()
                if encoding and encoding != "identity":
                    raw_body = _decompress_body(raw_body, encoding, self._max_bytes)
                return RawResponse(status=status, headers=response_headers, body=raw_body)
        except AppError:
            raise
        except HostResolutionError as exc:
            raise FetchError("Could not resolve the upstream hostname.") from exc
        except httpcore.TimeoutException as exc:
            raise UpstreamTimeoutError("The upstream server did not respond in time.") from exc
        except httpcore.NetworkError as exc:
            raise FetchError("Could not connect to the upstream server.") from exc
        except httpcore.ProtocolError as exc:
            raise FetchError("The upstream server sent an invalid HTTP response.") from exc
        except httpcore.HTTPError as exc:
            raise FetchError("The upstream request failed.") from exc
        except OSError as exc:
            raise FetchError("The upstream request failed.") from exc

    async def fetch(
        self, url: str, *, require_html: bool = True, max_bytes: int | None = None
    ) -> FetchedPage:
        """Fetch a page with one hard deadline covering DNS, connect, redirects and body."""
        return await self._fetch_with_deadline(
            url, require_html=require_html, max_bytes=max_bytes
        )

    async def fetch_same_origin(
        self,
        url: str,
        *,
        origin: str,
        require_html: bool = True,
    ) -> FetchedPage:
        """Fetch a bounded probe and refuse any initial or redirected cross-origin hop before egress."""
        allowed = parse_and_validate_url(origin)
        allowed_origin = (allowed.scheme.lower(), allowed.host.lower(), int(allowed.port))
        return await self._fetch_with_deadline(
            url,
            require_html=require_html,
            allowed_origin=allowed_origin,
        )

    async def fetch_binary(
        self,
        url: str,
        *,
        max_bytes: int = 5_000_000,
        allowed_media_types: tuple[str, ...] = ("application/pdf",),
        timeout_seconds: float = 30.0,
    ) -> BinaryResponse:
        """Fetch a binary resource with DNS pinning, redirect checks and a hard byte cap."""
        try:
            async with asyncio.timeout(float(timeout_seconds)):
                raw = await self._fetch_follow(
                    url,
                    require_html=False,
                    max_bytes=int(max_bytes),
                    allowed_media_types=allowed_media_types,
                )
        except TimeoutError as exc:
            raise UpstreamTimeoutError("The upstream server did not respond in time.") from exc
        if not isinstance(raw, RawResponse):
            raise FetchError("The upstream binary response could not be read.")
        media_type = raw.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        return BinaryResponse(
            requested_url=url.strip(),
            final_url=raw.url,
            status_code=raw.status,
            content_type=media_type,
            headers=raw.headers,
            body=raw.body,
            size_bytes=len(raw.body),
        )

    async def fetch_form(
        self,
        url: str,
        data: dict[str, str],
        *,
        headers: dict[str, str] | None = None,
        require_html: bool = True,
    ) -> FetchedPage:
        """POST an HTML form with one hard deadline and the same SSRF/DNS pinning as fetch."""
        body = urlencode(data).encode("utf-8")
        if len(body) > 16_384:
            raise FetchError("The form request exceeds the maximum size of 16384 bytes.")
        return await self._fetch_with_deadline(
            url,
            require_html=require_html,
            method="POST",
            body=body,
            extra_headers=headers,
        )

    async def _fetch_with_deadline(
        self,
        url: str,
        *,
        require_html: bool = True,
        method: str = "GET",
        body: bytes | None = None,
        extra_headers: dict[str, str] | None = None,
        max_bytes: int | None = None,
        allowed_origin: tuple[str, str, int] | None = None,
    ) -> FetchedPage:
        try:
            async with asyncio.timeout(self._timeout):
                return await self._fetch_follow(
                    url,
                    require_html=require_html,
                    method=method,
                    body=body,
                    extra_headers=extra_headers,
                    max_bytes=max_bytes,
                    allowed_origin=allowed_origin,
                )
        except TimeoutError as exc:
            raise UpstreamTimeoutError("The upstream server did not respond in time.") from exc

    async def _fetch_follow(
        self,
        url: str,
        *,
        require_html: bool = True,
        method: str = "GET",
        body: bytes | None = None,
        extra_headers: dict[str, str] | None = None,
        max_bytes: int | None = None,
        allowed_media_types: tuple[str, ...] | None = None,
        allowed_origin: tuple[str, str, int] | None = None,
    ) -> FetchedPage | RawResponse:
        target = parse_and_validate_url(url)
        if allowed_origin is not None and (
            target.scheme.lower(), target.host.lower(), int(target.port)
        ) != allowed_origin:
            raise FetchError(
                "Cross-origin request refused for a same-origin probe.",
                details={"reason": "cross_origin_redirect"},
            )
        redirects = 0
        while True:
            try:
                # One DNS lookup per hop; the pinned backend reuses this validated list.
                resolved_ips = await self._resolver.resolve_public_ips(target.host, target.port)
            except HostResolutionError as exc:
                raise FetchError("Could not resolve the upstream hostname.") from exc

            with _pinned_resolution(target.host, target.port, resolved_ips):
                extra: dict[str, Any] = {}
                if max_bytes is not None:
                    extra["max_bytes"] = max_bytes
                if method == "GET" and body is None and extra_headers is None:
                    raw = await self._fetch_once(target, **extra)
                else:
                    raw = await self._fetch_once(
                        target, method=method, body=body, extra_headers=extra_headers, **extra
                    )

            if raw.status in REDIRECT_STATUSES:
                if redirects >= self._max_redirects:
                    raise TooManyRedirectsError(f"Too many redirects (maximum {self._max_redirects}).")
                location = raw.headers.get("location", "").strip()
                if not location:
                    raise FetchError("The upstream server sent a redirect without a Location header.")
                next_url = urljoin(target.normalized, location)
                next_target = parse_and_validate_url(next_url)
                if allowed_origin is not None and (
                    next_target.scheme.lower(), next_target.host.lower(), int(next_target.port)
                ) != allowed_origin:
                    raise FetchError(
                        "Cross-origin redirect refused for a same-origin probe.",
                        details={"reason": "cross_origin_redirect"},
                    )
                target = next_target
                if raw.status in (301, 302, 303) and method != "GET":
                    method = "GET"
                    body = None
                    extra_headers = None
                redirects += 1
                continue

            if not (200 <= raw.status < 300):
                raise FetchError(
                    f"The upstream server returned HTTP {raw.status}.",
                    details={"upstream_status": raw.status},
                )

            content_type_header = raw.headers.get("content-type", "")
            media_type = content_type_header.split(";", 1)[0].strip().lower()
            if allowed_media_types is not None:
                if media_type not in allowed_media_types:
                    raise UnsupportedContentTypeError(
                        f"The upstream resource has an unsupported type (Content-Type: {media_type or 'missing'})."
                    )
                return raw
            if require_html and media_type and media_type not in HTML_CONTENT_TYPES:
                raise UnsupportedContentTypeError(
                    f"The upstream resource is not HTML (Content-Type: {media_type})."
                )

            text = await _decode_html_bounded(raw.body, content_type_header)
            return FetchedPage(
                requested_url=url.strip(),
                url=target.normalized,
                status_code=raw.status,
                content_type=media_type,
                text=text,
                size_bytes=len(raw.body),
                headers=raw.headers,
            )

    async def close(self) -> None:
        await self._pool.aclose()
        if not self._owns_resolver:
            return
        close_resolver = getattr(self._resolver, "close", None)
        if callable(close_resolver):
            close_resolver()

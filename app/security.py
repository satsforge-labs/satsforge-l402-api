"""SSRF-safe URL validation, DNS pinning, and bounded outbound HTTP fetching.

Every outbound connection:
1. Accepts only http/https URLs on the standard port (80 or 443) without credentials.
2. Rejects localhost names, single-label hosts and internal suffixes.
3. Resolves DNS and rejects the target if ANY returned address is not globally routable.
4. Connects to the validated IP through a pinned httpcore network backend, so the hostname
   cannot be re-resolved to an internal address between validation and connection (DNS rebinding).
   Cross-request keep-alive pooling is disabled (max_keepalive_connections=0 plus
   Connection: close) so a pooled socket can never be reused after a DNS change.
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
import unicodedata
import zlib
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any, Callable
from urllib.parse import quote, urljoin, urlsplit, urlunsplit

import certifi
import httpcore

from .errors import (
    AppError,
    FetchError,
    HostResolutionError,
    InvalidURLError,
    SSRFBlockedError,
    TooManyRedirectsError,
    UnsupportedContentTypeError,
    UpstreamTimeoutError,
    UpstreamTooLargeError,
)

ALLOWED_SCHEMES_PORTS: dict[str, int] = {"http": 80, "https": 443}
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
NAT64_WELL_KNOWN_NETWORK = ipaddress.IPv6Network("64:ff9b::/96")
NAT64_LOCAL_USE_NETWORK = ipaddress.IPv6Network("64:ff9b:1::/48")
HTML_CONTENT_TYPES = frozenset({"text/html", "application/xhtml+xml"})

BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata.google.internal",
    }
)
BLOCKED_SUFFIXES = (
    ".localhost",
    ".local",
    ".localdomain",
    ".internal",
    ".home.arpa",
    ".lan",
    ".home",
    ".intranet",
    ".corp",
)
_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def _is_blocked_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True unless the address is a normal, globally routable unicast address."""
    if isinstance(ip, ipaddress.IPv6Address):
        # NAT64 translates IPv4 destinations, including private ones, inside IPv6 space.
        # RFC 6052 well-known and RFC 8215 local-use prefixes are never valid outbound targets.
        if ip in NAT64_WELL_KNOWN_NETWORK or ip in NAT64_LOCAL_USE_NETWORK:
            return True
        mapped = ip.ipv4_mapped
        if mapped is not None:
            return _is_blocked_ip(mapped)
        # 6to4 and Teredo can tunnel private IPv4 addresses inside a global-looking IPv6 address.
        if ip.sixtofour is not None or ip.teredo is not None:
            return True
        if getattr(ip, "is_site_local", False):
            return True
    if (
        ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_private
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return True
    return not ip.is_global


def is_ip_blocked(value: str | ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Public helper: return True if value is not a public unicast IP address."""
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return True
    return _is_blocked_ip(ip)


_SCRIPT_RANGES: tuple[tuple[str, tuple[tuple[int, int], ...]], ...] = (
    ("latin", ((0x0041, 0x024F), (0x1E00, 0x1EFF))),
    ("greek", ((0x0370, 0x03FF), (0x1F00, 0x1FFF))),
    ("cyrillic", ((0x0400, 0x052F), (0x2DE0, 0x2DFF), (0xA640, 0xA69F))),
    ("hebrew", ((0x0590, 0x05FF),)),
    ("arabic", ((0x0600, 0x06FF), (0x0750, 0x077F))),
    ("han", ((0x4E00, 0x9FFF), (0x3400, 0x4DBF))),
    ("kana", ((0x3040, 0x30FF),)),
    ("hangul", ((0xAC00, 0xD7AF),)),
)
_CONFUSABLE_SCRIPTS = frozenset({"latin", "greek", "cyrillic"})


def _script_of(ch: str) -> str | None:
    code = ord(ch)
    if code < 0x80:
        return "latin" if ch.isalpha() else None
    for name, ranges in _SCRIPT_RANGES:
        if any(start <= code <= end for start, end in ranges):
            return name
    return None


def _check_label_scripts(label: str, *, decoded_punycode: bool = False) -> None:
    scripts = {script for ch in label if (script := _script_of(ch)) is not None}
    if len(scripts & _CONFUSABLE_SCRIPTS) > 1:
        raise SSRFBlockedError("Mixed-script (homograph) hostnames are not allowed.")
    if decoded_punycode:
        # Reject punycode labels that decode to a confusable script (Cyrillic/Greek),
        # even when the label uses only that script, e.g. xn--80ak6aa92e.com.
        if scripts & {"cyrillic", "greek"}:
            raise SSRFBlockedError("Punycode homograph hostnames are not allowed.")
        # Reject control/format characters hidden inside punycode labels.
        if any(unicodedata.category(ch) in ("Cf", "Cs", "Co", "Cn") for ch in label):
            raise SSRFBlockedError("Punycode hostnames with hidden Unicode characters are not allowed.")
    if any(unicodedata.category(ch) == "Mn" and ord(ch) < 0x0300 for ch in label):
        raise SSRFBlockedError("Hostname contains suspicious combining characters.")


def _to_ascii_hostname(hostname: str) -> str:
    """Normalize a hostname or IP literal to lower-case ASCII, enforcing hostname policy."""
    try:
        host = unicodedata.normalize("NFC", hostname).strip().lower()
    except (TypeError, ValueError) as exc:
        raise InvalidURLError("The hostname is not valid.") from exc
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    host = host.rstrip(".")
    if not host:
        raise InvalidURLError("The URL hostname is empty.")
    if "%" in host or "\\" in host:
        raise SSRFBlockedError("Hostnames with zone identifiers or backslashes are not allowed.")

    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None:
        if _is_blocked_ip(literal):
            raise SSRFBlockedError("The target is a private, loopback, link-local or reserved IP address.")
        return str(literal).lower()

    if host in BLOCKED_HOSTNAMES or host.endswith(BLOCKED_SUFFIXES):
        raise SSRFBlockedError("Local and internal hostnames are not allowed.")

    if not host.isascii():
        for label in host.split("."):
            if not label:
                continue
            if any(unicodedata.category(ch) in ("Cf", "Cs", "Co", "Cn") for ch in label):
                raise InvalidURLError("The hostname contains hidden or invalid Unicode characters.")
            _check_label_scripts(label)
    try:
        ascii_host = host.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError as exc:
        raise InvalidURLError("The hostname is not valid.") from exc
    for label in ascii_host.split("."):
        if label.startswith("xn--"):
            try:
                decoded = label[4:].encode("ascii").decode("punycode")
            except UnicodeError as exc:
                raise InvalidURLError("The hostname contains an invalid punycode label.") from exc
            _check_label_scripts(unicodedata.normalize("NFC", decoded), decoded_punycode=True)
        else:
            _check_label_scripts(label)

    if not ascii_host or len(ascii_host) > 253:
        raise InvalidURLError("The hostname is empty or too long.")
    if ascii_host in BLOCKED_HOSTNAMES or ascii_host.endswith(BLOCKED_SUFFIXES):
        raise SSRFBlockedError("Local and internal hostnames are not allowed.")
    if "." not in ascii_host:
        raise SSRFBlockedError("Single-label and local hostnames are not allowed.")
    labels = ascii_host.split(".")
    for label in labels:
        if not _LABEL_RE.fullmatch(label):
            raise InvalidURLError("The hostname contains an invalid label.")
    # Block shorthand numeric hosts such as 127.1 or 0177.0.0.1 before any resolver sees them.
    if labels[-1].isdigit():
        raise SSRFBlockedError("Hostnames with a numeric top-level label are not allowed.")
    return ascii_host


@dataclass(frozen=True)
class UrlTarget:
    original: str
    normalized: str
    scheme: str
    host: str
    port: int


def validate_target(url: str) -> UrlTarget:
    """Canonical outbound URL policy shared by fetchers, search, browser guard and browser proxy.

    Validates URL syntax, scheme, standard port, credentials and hostname without doing DNS.
    """
    if not isinstance(url, str):
        raise InvalidURLError("The URL must be a string.")
    raw = unicodedata.normalize("NFC", url.strip())
    if not raw:
        raise InvalidURLError("The URL must not be empty.")
    if len(raw) > 2048:
        raise InvalidURLError("The URL is too long (maximum 2048 characters).")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise InvalidURLError("The URL must not contain whitespace or control characters.")
    if "\\" in raw:
        raise InvalidURLError("Backslashes are not allowed in URLs.")

    try:
        parts = urlsplit(raw)
        hostname = parts.hostname
        port = parts.port
    except ValueError as exc:
        raise InvalidURLError("The URL is not valid.") from exc

    scheme = parts.scheme.lower()
    if scheme not in ALLOWED_SCHEMES_PORTS:
        raise InvalidURLError("Only http:// and https:// URLs are allowed.")
    if not hostname or not parts.netloc:
        raise InvalidURLError("The URL must include a hostname.")
    if parts.username is not None or parts.password is not None:
        raise InvalidURLError("URLs with embedded credentials are not allowed.")

    expected_port = ALLOWED_SCHEMES_PORTS[scheme]
    if port is None:
        port = expected_port
    if port != expected_port:
        raise SSRFBlockedError(
            "Only the standard port is allowed for this scheme (80 for http, 443 for https)."
        )

    ascii_host = _to_ascii_hostname(hostname)
    host_for_netloc = f"[{ascii_host}]" if ":" in ascii_host else ascii_host
    path = quote(parts.path or "/", safe="/%:@!$&'()*+,;=-._~")
    query = quote(parts.query, safe="=&?/:;+,%@!$'()*-._~[]")
    normalized = urlunsplit((scheme, host_for_netloc, path, query, ""))
    return UrlTarget(original=raw, normalized=normalized, scheme=scheme, host=ascii_host, port=port)


def parse_and_validate_url(url: str) -> UrlTarget:
    """Backward-compatible alias for validate_target()."""
    return validate_target(url)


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
        resolved_ips = await self._resolver.resolve_public_ips(host_text, port)
        return await self._inner.connect_tcp(
            host=resolved_ips[0],
            port=port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )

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


@dataclass
class FetchedPage:
    requested_url: str
    url: str
    status_code: int
    content_type: str
    text: str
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


def _decode_html(body: bytes, content_type: str) -> str:
    """Decode HTML bytes using the HTTP charset, a meta charset, or UTF-8."""
    if body.startswith(b"\xef\xbb\xbf"):
        return body.decode("utf-8-sig", errors="replace")
    charset: str | None = None
    match = re.search(r"charset\s*=\s*['\"]?\s*([A-Za-z0-9_.:-]+)", content_type or "", re.IGNORECASE)
    if match:
        charset = match.group(1)
    if not charset:
        head = body[:8192].decode("ascii", errors="ignore")
        match = re.search(r"<meta[^>]+charset\s*=\s*['\"]?\s*([A-Za-z0-9_.:-]+)", head, re.IGNORECASE)
        if not match:
            match = re.search(
                r"<meta[^>]+content\s*=\s*['\"][^'\"]*charset\s*=\s*([A-Za-z0-9_.:-]+)",
                head,
                re.IGNORECASE,
            )
        if match:
            charset = match.group(1)
    if charset:
        try:
            return body.decode(charset, errors="replace")
        except (LookupError, UnicodeError):
            pass
    return body.decode("utf-8", errors="replace")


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

    async def _fetch_once(self, target: UrlTarget) -> RawResponse:
        headers = {
            "User-Agent": self._user_agent,
            "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.1",
            "Accept-Encoding": "identity",
            "Accept-Language": "en-US,en;q=0.9,nl;q=0.8",
            "Connection": "close",
        }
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
                "GET", target.normalized, headers=headers, extensions=extensions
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
                    return RawResponse(status=status, headers=response_headers, body=b"")

                encoding = response_headers.get("content-encoding", "").strip().lower()
                content_length = response_headers.get("content-length", "").strip()
                if (
                    encoding in ("", "identity")
                    and content_length.isdigit()
                    and int(content_length) > self._max_bytes
                ):
                    raise UpstreamTooLargeError(
                        f"The upstream response exceeds the {self._max_bytes} byte limit."
                    )

                chunks: list[bytes] = []
                total = 0
                async for chunk in response.aiter_stream():
                    total += len(chunk)
                    if total > self._max_bytes:
                        raise UpstreamTooLargeError(
                            f"The upstream response exceeds the {self._max_bytes} byte limit."
                        )
                    chunks.append(chunk)
                body = _decompress_body(b"".join(chunks), encoding, self._max_bytes)
                return RawResponse(status=status, headers=response_headers, body=body)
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
        try:
            await self._resolver.resolve_public_ips(target.host, target.port)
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

    async def fetch(self, url: str, *, require_html: bool = True) -> FetchedPage:
        """Fetch a page with one hard deadline covering DNS, connect, redirects and body."""
        try:
            async with asyncio.timeout(self._timeout):
                return await self._fetch_follow(url, require_html=require_html)
        except TimeoutError as exc:
            raise UpstreamTimeoutError("The upstream server did not respond in time.") from exc

    async def _fetch_follow(self, url: str, *, require_html: bool = True) -> FetchedPage:
        target = parse_and_validate_url(url)
        redirects = 0
        while True:
            try:
                # Validate and resolve before the request; the pinned backend resolves again at connect time.
                await self._resolver.resolve_public_ips(target.host, target.port)
            except HostResolutionError as exc:
                raise FetchError("Could not resolve the upstream hostname.") from exc

            raw = await self._fetch_once(target)

            if raw.status in REDIRECT_STATUSES:
                if redirects >= self._max_redirects:
                    raise TooManyRedirectsError(f"Too many redirects (maximum {self._max_redirects}).")
                location = raw.headers.get("location", "").strip()
                if not location:
                    raise FetchError("The upstream server sent a redirect without a Location header.")
                next_url = urljoin(target.normalized, location)
                target = parse_and_validate_url(next_url)
                redirects += 1
                continue

            if not (200 <= raw.status < 300):
                raise FetchError(
                    f"The upstream server returned HTTP {raw.status}.",
                    details={"upstream_status": raw.status},
                )

            content_type_header = raw.headers.get("content-type", "")
            media_type = content_type_header.split(";", 1)[0].strip().lower()
            if require_html and media_type and media_type not in HTML_CONTENT_TYPES:
                raise UnsupportedContentTypeError(
                    f"The upstream resource is not HTML (Content-Type: {media_type})."
                )

            text = _decode_html(raw.body, content_type_header)
            return FetchedPage(
                requested_url=url.strip(),
                url=target.normalized,
                status_code=raw.status,
                content_type=media_type,
                text=text,
                size_bytes=len(raw.body),
            )

    async def close(self) -> None:
        await self._pool.aclose()
        if not self._owns_resolver:
            return
        close_resolver = getattr(self._resolver, "close", None)
        if callable(close_resolver):
            close_resolver()

"""Request guard and local pinning proxy for the headless browser.

Every browser network request is checked twice:

1. ``BrowserRequestGuard`` runs inside a Playwright route handler and validates the
   request URL and its DNS answers before the request can leave the browser.
2. ``SafeBrowserProxy`` is the local HTTP/CONNECT proxy a browser context is pointed
   at. It connects only to validated public IPs, reusing the request guard's per-session
   pinned IP cache for targets that were already checked and falling back to the
   validating resolver only for uncached targets. Plain HTTP port 80 is forwarded only
   through the inspecting HTTP handler. CONNECT tunnels are allowed only to port 443
   (HTTPS), never to port 80 or any other port.

Hardening added in v1.1.1:

- Plain HTTP (port 80) upstream requests always use ``Connection: close``. Client
  ``Connection``/``Proxy-Connection`` headers (and any header named by Connection) are
  stripped, the Host header is rebuilt from the validated URL, and the upstream socket
  is closed as soon as the first HTTP response has been forwarded. A page script can
  therefore never reuse a keep-alive socket to pipeline a request with a spoofed Host
  header that bypasses SSRF validation.
- Every byte relayed for one render session (both directions) is counted. When the
  cumulative total exceeds ``max_session_bytes`` (``RENDER_MAX_SESSION_BYTES``) the
  proxy marks the session as exceeded and closes the sockets immediately.
- Outbound request bytes are also capped separately at ``max_outbound_bytes``
  (``RENDER_MAX_OUTBOUND_BYTES``, 256 KiB by default) on plain HTTP and CONNECT.
- The request guard and proxy share a per-session ``(host, port) -> IP`` pin cache so
  the proxy connects to the exact public address validated for that request instead
  of resolving the hostname a second time.

Hardening added in v1.1.2:

- CONNECT is permitted only for port 443. CONNECT to port 80 or any other port is
  rejected with HTTP 403 before DNS resolution or any upstream TCP socket is opened.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any
from urllib.parse import urlsplit

from .errors import AppError, HostResolutionError
from .security import SafeResolver, is_ip_blocked, validate_target

logger = logging.getLogger("app.render")

_PROXY_HEADER_LIMIT = 16_384
_PROXY_IO_TIMEOUT = 10.0
_PROXY_ALLOWED_PORTS = frozenset({80, 443})
_CONNECT_ALLOWED_PORTS = frozenset({443})
_STREAM_CHUNK = 65_536
DEFAULT_MAX_SESSION_BYTES = 15_000_000
DEFAULT_MAX_OUTBOUND_BYTES = 262_144

# Hop-by-hop headers that are never forwarded to a plain HTTP upstream. Headers named in
# the client's Connection header are removed as well.
_HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "proxy-connection",
        "keep-alive",
        "proxy-authorization",
        "te",
        "trailer",
        "upgrade",
        "expect",
    }
)
# Response-only hop-by-hop headers plus HTTP/3 discovery, which Chromium would otherwise
# try to upgrade to over UDP outside the validated TCP proxy path.
_STRIPPED_RESPONSE_HEADERS = _HOP_BY_HOP_HEADERS | frozenset({"alt-svc"})


# ---------------------------------------------------------------------------
# Request guard shared by the browser route handler
# ---------------------------------------------------------------------------


def _validated_cache_key(host: str, port: int) -> tuple[str, int]:
    normalized = host.strip().lower()
    if normalized.startswith("[") and normalized.endswith("]"):
        normalized = normalized[1:-1]
    return normalized.rstrip("."), int(port)


class BrowserRequestGuard:
    """Validate every browser request URL against the SSRF host and IP blocklist."""

    def __init__(
        self,
        resolver: SafeResolver,
        validated_ips: dict[tuple[str, int], str] | None = None,
    ) -> None:
        self._resolver = resolver
        self._validated_ips = validated_ips if validated_ips is not None else {}

    async def check_http_url(self, url: str) -> tuple[bool, str]:
        """Return (allowed, reason) for a document, sub-resource, XHR or redirect URL."""
        try:
            parts = urlsplit(url)
        except ValueError:
            return False, "invalid_url"
        if parts.scheme.lower() not in ("http", "https"):
            return False, "blocked_scheme"
        try:
            target = validate_target(url)
        except AppError as exc:
            return False, exc.error_code
        try:
            ip = await self._resolver.resolve_public_ip(target.host, target.port)
        except AppError as exc:
            return False, exc.error_code
        except HostResolutionError:
            return False, "host_unresolved"
        if is_ip_blocked(ip):
            return False, "ssrf_blocked"
        self._validated_ips[_validated_cache_key(target.host, target.port)] = ip
        return True, "ok"


# ---------------------------------------------------------------------------
# Local validating proxy: pins every browser connection to a public IP
# ---------------------------------------------------------------------------


class _PlainHttpError(Exception):
    """Malformed or timed-out upstream response while forwarding plain HTTP."""


class _RelayBudget:
    """Per-connection relay accounting with independent session and outbound caps."""

    __slots__ = ("proxy", "max_session_bytes", "max_outbound_bytes", "bytes_relayed", "outbound_bytes_relayed", "exceeded")

    def __init__(self, proxy: "SafeBrowserProxy", max_session_bytes: int, max_outbound_bytes: int) -> None:
        self.proxy = proxy
        self.max_session_bytes = int(max_session_bytes)
        self.max_outbound_bytes = int(max_outbound_bytes)
        self.bytes_relayed = 0
        self.outbound_bytes_relayed = 0
        self.exceeded = False

    def account(self, size: int) -> bool:
        if size <= 0:
            return not self.exceeded
        if self.exceeded:
            return False
        self.bytes_relayed += size
        if self.bytes_relayed > self.max_session_bytes:
            self.exceeded = True
            self.proxy._exceeded = True
            return False
        return True

    def account_outbound(self, size: int) -> bool:
        if size <= 0:
            return not self.exceeded
        if self.exceeded:
            return False
        self.outbound_bytes_relayed += size
        if self.outbound_bytes_relayed > self.max_outbound_bytes:
            self.exceeded = True
            self.proxy._exceeded = True
            return False
        return True


class SafeBrowserProxy:
    """HTTP/CONNECT proxy bound to 127.0.0.1 that only reaches validated public IPs."""

    def __init__(
        self,
        resolver: SafeResolver,
        *,
        connect_timeout: float = 5.0,
        max_session_bytes: int = DEFAULT_MAX_SESSION_BYTES,
        max_outbound_bytes: int = DEFAULT_MAX_OUTBOUND_BYTES,
        validated_ips: dict[tuple[str, int], str] | None = None,
        bind_host: str = "127.0.0.1",
        bind_port: int = 0,
        upstream_proxy_host: str = "",
        upstream_proxy_port: int = 8888,
    ) -> None:
        self._resolver = resolver
        self._connect_timeout = float(connect_timeout)
        self._bind_host = (bind_host or "127.0.0.1").strip()
        self._bind_port = max(0, int(bind_port))
        self._upstream_proxy_host = (upstream_proxy_host or "").strip()
        self._upstream_proxy_port = int(upstream_proxy_port)
        limit = int(max_session_bytes)
        if limit <= 0:
            raise ValueError("max_session_bytes must be positive.")
        outbound_limit = int(max_outbound_bytes)
        if outbound_limit <= 0:
            raise ValueError("max_outbound_bytes must be positive.")
        self._max_session_bytes = limit
        self._max_outbound_bytes = outbound_limit
        self._exceeded = False
        self._last_budget = _RelayBudget(self, limit, outbound_limit)
        self._validated_ips = validated_ips if validated_ips is not None else {}
        self._server: asyncio.AbstractServer | None = None
        self._port: int | None = None
        self._tasks: set[asyncio.Task[Any]] = set()

    @property
    def port(self) -> int:
        if self._port is None:
            raise RuntimeError("Proxy is not started.")
        return self._port

    @property
    def exceeded(self) -> bool:
        """True once this session relayed more than max_session_bytes."""
        return self._exceeded

    @property
    def bytes_relayed(self) -> int:
        """Bytes relayed by the current or most recent connection."""
        return self._last_budget.bytes_relayed

    @property
    def max_session_bytes(self) -> int:
        return self._max_session_bytes

    @property
    def max_outbound_bytes(self) -> int:
        return self._max_outbound_bytes

    @property
    def outbound_bytes_relayed(self) -> int:
        """Client-to-upstream bytes sent by the current or most recent connection."""
        return self._last_budget.outbound_bytes_relayed

    def set_validated_ips(self, validated_ips: dict[tuple[str, int], str]) -> None:
        """Share the request guard's per-session (host, port) -> public IP pin cache."""
        self._validated_ips = validated_ips

    @property
    def uses_upstream_proxy(self) -> bool:
        return bool(self._upstream_proxy_host)

    async def start(self) -> int:
        self._server = await asyncio.start_server(
            self._handle_client,
            self._bind_host,
            self._bind_port,
            limit=_PROXY_HEADER_LIMIT,
        )
        sockets = self._server.sockets or []
        if not sockets:
            raise OSError("Could not bind the browser proxy.")
        self._port = int(sockets[0].getsockname()[1])
        return self._port

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
            try:
                await self._server.wait_closed()
            except Exception:
                pass
            self._server = None
        for task in list(self._tasks):
            task.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)

    def _new_budget(self) -> _RelayBudget:
        """Create a fresh per-connection byte budget; one exhausted connection never blocks the next."""
        budget = _RelayBudget(self, self._max_session_bytes, self._max_outbound_bytes)
        self._last_budget = budget
        return budget

    def _account(self, size: int) -> bool:
        """Count bytes against the current/most recent connection budget."""
        return self._last_budget.account(size)

    def _account_outbound(self, size: int) -> bool:
        """Count outbound bytes against the current/most recent connection budget."""
        return self._last_budget.account_outbound(size)

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        if task is not None:
            self._tasks.add(task)
        try:
            await self._process(reader, writer, self._new_budget())
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.debug("Browser proxy connection failed.", exc_info=True)
        finally:
            if task is not None:
                self._tasks.discard(task)
            try:
                writer.close()
            except Exception:
                pass

    async def _open_upstream(self, ip: str, port: int) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        return await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=self._connect_timeout)

    async def _open_upstream_proxy(self) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        return await asyncio.wait_for(
            asyncio.open_connection(self._upstream_proxy_host, self._upstream_proxy_port),
            timeout=self._connect_timeout,
        )

    async def _open_connect_tunnel(
        self, host: str, port: int
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        reader, writer = await self._open_upstream_proxy()
        target = f"{self._host_header_value(host)}:{port}"
        head = f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode("latin-1")
        try:
            writer.write(head)
            await writer.drain()
            response_head = await asyncio.wait_for(
                reader.readuntil(b"\r\n\r\n"), timeout=_PROXY_IO_TIMEOUT
            )
            status_line = response_head.decode("latin-1").split("\r\n", 1)[0]
            parts = status_line.split(" ", 2)
            if len(parts) < 2 or not parts[0].upper().startswith("HTTP/") or not parts[1].isdigit() or int(parts[1]) != 200:
                raise OSError("Upstream proxy rejected the tunnel.")
            return reader, writer
        except BaseException:
            self._close_writer(writer)
            raise

    async def _resolve_public(self, host: str, port: int) -> str | None:
        if port not in _PROXY_ALLOWED_PORTS:
            return None
        key = _validated_cache_key(host, port)
        cached = self._validated_ips.get(key)
        if cached is not None:
            if isinstance(cached, str) and not is_ip_blocked(cached):
                return cached
            # Fail closed on a malformed or private cache entry; resolve again safely.
            self._validated_ips.pop(key, None)
        try:
            return await self._resolver.resolve_public_ip(host, port)
        except (AppError, HostResolutionError):
            return None

    @staticmethod
    def _parse_connect_host(target: str) -> tuple[str, int] | None:
        if not target:
            return None
        if any(ch.isspace() or ord(ch) < 0x21 or ord(ch) > 0x7E for ch in target):
            return None
        if any(ch in target for ch in ("/", "@", "?", "#", "\\")):
            return None
        if target.startswith("["):
            end = target.find("]")
            if end == -1 or target[end + 1 : end + 2] != ":":
                return None
            host = target[1:end]
            port_text = target[end + 2 :]
        else:
            host, separator, port_text = target.rpartition(":")
            if not separator or ":" in host:
                return None
        # Reject control characters, leading zeros and anything except a canonical port 443.
        if not host or not port_text.isdigit() or (len(port_text) > 1 and port_text.startswith("0")):
            return None
        port = int(port_text)
        if port not in _CONNECT_ALLOWED_PORTS:
            return None
        return host, port

    @staticmethod
    async def _send_error(writer: asyncio.StreamWriter, code: int, reason: str) -> None:
        body = f"{code} {reason}\n".encode("utf-8")
        head = (
            f"HTTP/1.1 {code} {reason}\r\n"
            "Content-Type: text/plain; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Connection: close\r\n\r\n"
        ).encode("latin-1")
        try:
            writer.write(head + body)
            await writer.drain()
        except (ConnectionError, OSError):
            pass

    @staticmethod
    def _close_writer(writer: Any) -> None:
        try:
            writer.close()
        except Exception:
            pass

    @classmethod
    def _half_close_writer(cls, writer: Any) -> None:
        """Send TCP FIN on one direction while keeping the reverse direction open."""
        try:
            can_eof = getattr(writer, "can_write_eof", None)
            write_eof = getattr(writer, "write_eof", None)
            if callable(write_eof) and (not callable(can_eof) or bool(can_eof())):
                write_eof()
                return
        except (AttributeError, NotImplementedError, OSError, RuntimeError, ValueError):
            pass
        cls._close_writer(writer)

    async def _pump(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        *,
        outbound: bool = False,
        budget: _RelayBudget | None = None,
    ) -> bool:
        """Relay one direction; clean EOF half-closes the destination and returns True."""
        active = budget if budget is not None else self._last_budget
        graceful_eof = False
        try:
            while True:
                chunk = await asyncio.wait_for(
                    reader.read(_STREAM_CHUNK), timeout=_PROXY_IO_TIMEOUT
                )
                if not chunk:
                    graceful_eof = True
                    break
                if not active.account(len(chunk)):
                    break
                if outbound and not active.account_outbound(len(chunk)):
                    break
                writer.write(chunk)
                await writer.drain()
        except asyncio.CancelledError:
            raise
        except (ConnectionError, OSError, TimeoutError, asyncio.TimeoutError):
            pass
        if graceful_eof:
            self._half_close_writer(writer)
        else:
            self._close_writer(writer)
        return graceful_eof

    async def _relay_both(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        upstream_reader: asyncio.StreamReader,
        upstream_writer: asyncio.StreamWriter,
        budget: _RelayBudget | None = None,
    ) -> None:
        active = budget if budget is not None else self._new_budget()
        tasks: list[asyncio.Task[bool]] = []

        async def relay_direction(
            reader: asyncio.StreamReader,
            writer: asyncio.StreamWriter,
            *,
            outbound: bool,
        ) -> bool:
            try:
                graceful = await self._pump(
                    reader, writer, outbound=outbound, budget=active
                )
            except asyncio.CancelledError:
                raise
            except Exception:
                graceful = False
            if not graceful:
                # A budget/error/timeout abort closes the opposite direction too.
                # Clean EOF returns True after write_eof(), so the reverse direction
                # is allowed to finish and deliver its remaining data.
                for sibling in tasks:
                    if sibling is not asyncio.current_task() and not sibling.done():
                        sibling.cancel()
            return graceful

        tasks.append(
            asyncio.create_task(
                relay_direction(client_reader, upstream_writer, outbound=True)
            )
        )
        tasks.append(
            asyncio.create_task(
                relay_direction(upstream_reader, client_writer, outbound=False)
            )
        )
        try:
            # Each direction runs until its own EOF/error; clean EOF only half-closes
            # that direction (write_eof), so a one-sided close never truncates the other.
            await asyncio.gather(*tasks, return_exceptions=True)
        finally:
            for task in tasks:
                if not task.done():
                    task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            self._close_writer(upstream_writer)
            self._close_writer(client_writer)

    # ------------------------------------------------------------------
    # Plain HTTP (port 80): one request, one response, Connection: close
    # ------------------------------------------------------------------

    @staticmethod
    def _has_control_chars(value: str) -> bool:
        """Reject CR, LF, NUL and other control characters (tab is allowed)."""
        return any((ord(ch) < 0x20 and ch != "\t") or ord(ch) == 0x7F for ch in value)

    @staticmethod
    def _host_header_value(host: str) -> str:
        return f"[{host}]" if ":" in host and not host.startswith("[") else host

    def _build_upstream_request(
        self,
        *,
        method: str,
        version: str,
        path: str,
        host: str,
        header_lines: list[str],
        absolute_target: str | None = None,
    ) -> tuple[bytes, str | None, int | None]:
        """Rebuild a safe upstream request head (Host from URL, Connection: close)."""
        connection_tokens: set[str] = set()
        parsed_headers: list[tuple[str, str]] = []
        for line in header_lines:
            if not line or "\r" in line or "\n" in line:
                continue
            if ":" not in line:
                continue
            name, value = line.split(":", 1)
            normalized_name = name.strip().lower()
            if normalized_name == "connection":
                for token in value.split(","):
                    token = token.strip().lower()
                    if token:
                        connection_tokens.add(token)
                continue
            parsed_headers.append((normalized_name, line))

        strip_names = _HOP_BY_HOP_HEADERS | connection_tokens
        request_target = absolute_target or path
        forwarded: list[str] = [f"{method} {request_target} {version}", f"Host: {self._host_header_value(host)}"]
        content_length: int | None = None
        content_length_seen = False
        chunked = False
        for normalized_name, line in parsed_headers:
            if normalized_name in strip_names:
                continue
            if normalized_name == "host":
                # Never trust the client Host header; it is rebuilt from the validated URL.
                continue
            if normalized_name == "content-length":
                raw_value = line.split(":", 1)[1].strip()
                if not raw_value.isdigit():
                    raise _PlainHttpError("Invalid Content-Length.")
                if content_length_seen:
                    raise _PlainHttpError("Duplicate Content-Length.")
                content_length_seen = True
                content_length = int(raw_value)
            elif normalized_name == "transfer-encoding":
                if "chunked" in line.split(":", 1)[1].lower():
                    chunked = True
            forwarded.append(line)
        if chunked and content_length is not None:
            raise _PlainHttpError("Conflicting framing headers.")
        forwarded.append("Connection: close")
        head = ("\r\n".join(forwarded) + "\r\n\r\n").encode("latin-1")
        return head, ("chunked" if chunked else None), content_length

    async def _read_chunked_body(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        *,
        size_error: str,
        incomplete_error: str,
        outbound: bool = False,
        budget: _RelayBudget | None = None,
    ) -> bool:
        """Relay one chunked HTTP body (request or response). False when over budget."""
        active = budget if budget is not None else self._last_budget
        while True:
            line = await asyncio.wait_for(reader.readuntil(b"\r\n"), timeout=_PROXY_IO_TIMEOUT)
            if not active.account(len(line)) or (outbound and not active.account_outbound(len(line))):
                return False
            writer.write(line)
            await writer.drain()
            size_text = line.split(b";", 1)[0].strip()
            try:
                size = int(size_text, 16)
            except ValueError as exc:
                raise _PlainHttpError(size_error) from exc
            if size < 0:
                raise _PlainHttpError(size_error)
            if size == 0:
                while True:
                    trailer = await asyncio.wait_for(reader.readuntil(b"\r\n"), timeout=_PROXY_IO_TIMEOUT)
                    if not active.account(len(trailer)) or (
                        outbound and not active.account_outbound(len(trailer))
                    ):
                        return False
                    writer.write(trailer)
                    await writer.drain()
                    if trailer == b"\r\n":
                        return True
            remaining = size + 2
            while remaining > 0:
                chunk = await asyncio.wait_for(reader.read(min(_STREAM_CHUNK, remaining)), timeout=_PROXY_IO_TIMEOUT)
                if not chunk:
                    raise _PlainHttpError(incomplete_error)
                if not active.account(len(chunk)) or (outbound and not active.account_outbound(len(chunk))):
                    return False
                writer.write(chunk)
                await writer.drain()
                remaining -= len(chunk)

    async def _forward_request_body(
        self,
        client_reader: asyncio.StreamReader,
        upstream_writer: asyncio.StreamWriter,
        *,
        chunked: bool,
        content_length: int | None,
        budget: _RelayBudget | None = None,
    ) -> bool:
        """Forward a bounded request body. Returns False when the connection is over budget."""
        active = budget if budget is not None else self._last_budget
        if chunked:
            return await self._read_chunked_body(
                client_reader,
                upstream_writer,
                size_error="Invalid chunk size.",
                incomplete_error="Incomplete request body.",
                outbound=True,
                budget=active,
            )
        if content_length is not None and content_length > 0:
            remaining = content_length
            while remaining > 0:
                chunk = await asyncio.wait_for(
                    client_reader.read(min(_STREAM_CHUNK, remaining)), timeout=_PROXY_IO_TIMEOUT
                )
                if not chunk:
                    raise _PlainHttpError("Incomplete request body.")
                if not active.account(len(chunk)) or not active.account_outbound(len(chunk)):
                    return False
                upstream_writer.write(chunk)
                await upstream_writer.drain()
                remaining -= len(chunk)
        return True

    async def _forward_one_response(
        self,
        upstream_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        *,
        method: str,
        budget: _RelayBudget | None = None,
    ) -> None:
        """Forward exactly one HTTP response, then return so the sockets can close."""
        active = budget if budget is not None else self._last_budget
        header_bytes = await asyncio.wait_for(
            upstream_reader.readuntil(b"\r\n\r\n"), timeout=_PROXY_IO_TIMEOUT
        )
        if not active.account(len(header_bytes)):
            return
        text = header_bytes.decode("latin-1")
        lines = text.split("\r\n")
        status_line = lines[0]
        parts = status_line.split(" ", 2)
        # Parse and validate framing before a single byte of the response is forwarded.
        try:
            if self._has_control_chars(status_line):
                raise _PlainHttpError("Invalid upstream status line.")
            if len(parts) < 2 or not parts[0].upper().startswith("HTTP/"):
                raise _PlainHttpError("Invalid upstream status line.")
            try:
                status = int(parts[1])
            except ValueError as exc:
                raise _PlainHttpError("Invalid upstream status code.") from exc

            response_headers: dict[str, str] = {}
            forwarded_lines = [status_line]
            content_lengths: list[int] = []
            transfer_encodings: list[str] = []
            connection_tokens: set[str] = set()
            for line in lines[1:]:
                if not line or ":" not in line:
                    continue
                if self._has_control_chars(line):
                    raise _PlainHttpError("Invalid upstream response header.")
                name, value = line.split(":", 1)
                if name.strip().lower() == "connection":
                    connection_tokens.update(
                        token.strip().lower() for token in value.split(",") if token.strip()
                    )
            for line in lines[1:]:
                if not line or ":" not in line:
                    continue
                name, value = line.split(":", 1)
                normalized = name.strip().lower()
                if not normalized:
                    continue
                if normalized in _STRIPPED_RESPONSE_HEADERS or normalized in connection_tokens:
                    continue
                if normalized == "content-length":
                    for token in value.split(","):
                        token = token.strip()
                        if not token.isdigit():
                            raise _PlainHttpError("Invalid upstream Content-Length.")
                        content_lengths.append(int(token))
                    continue
                if normalized == "transfer-encoding":
                    transfer_encodings.append(value.strip().lower())
                    continue
                response_headers[normalized] = value.strip().lower()
                forwarded_lines.append(line)
            if len(set(content_lengths)) > 1:
                raise _PlainHttpError("Conflicting upstream Content-Length headers.")
            if transfer_encodings:
                encodings = [
                    token.strip()
                    for value in transfer_encodings
                    for token in value.split(",")
                    if token.strip()
                ]
                if encodings != ["chunked"]:
                    raise _PlainHttpError("Unsupported upstream Transfer-Encoding.")
                if content_lengths:
                    raise _PlainHttpError("Conflicting upstream framing headers.")
                response_headers["transfer-encoding"] = "chunked"
                forwarded_lines.append("Transfer-Encoding: chunked")
            elif content_lengths:
                response_headers["content-length"] = str(content_lengths[0])
                forwarded_lines.append(f"Content-Length: {content_lengths[0]}")
            forwarded_lines.append("Connection: close")
        except _PlainHttpError:
            await self._send_error(client_writer, 502, "Bad Gateway")
            return
        response_head = ("\r\n".join(forwarded_lines) + "\r\n\r\n").encode("latin-1")
        client_writer.write(response_head)
        await client_writer.drain()

        if method == "HEAD" or status in (204, 304) or 100 <= status < 200:
            return

        transfer_encoding = response_headers.get("transfer-encoding", "")
        if transfer_encoding == "chunked":
            await self._read_chunked_body(
                upstream_reader,
                client_writer,
                size_error="Invalid upstream chunk size.",
                incomplete_error="Incomplete upstream chunk.",
                budget=active,
            )
            return

        raw_length = response_headers.get("content-length", "")
        if raw_length.isdigit():
            remaining = int(raw_length)
            while remaining > 0:
                chunk = await asyncio.wait_for(
                    upstream_reader.read(min(_STREAM_CHUNK, remaining)), timeout=_PROXY_IO_TIMEOUT
                )
                if not chunk:
                    raise _PlainHttpError("Incomplete upstream response body.")
                if not active.account(len(chunk)):
                    return
                client_writer.write(chunk)
                await client_writer.drain()
                remaining -= len(chunk)
            return

        # No Content-Length and no chunked framing: the body ends when upstream closes.
        while True:
            chunk = await asyncio.wait_for(upstream_reader.read(_STREAM_CHUNK), timeout=_PROXY_IO_TIMEOUT)
            if not chunk:
                return
            if not active.account(len(chunk)):
                return
            client_writer.write(chunk)
            await client_writer.drain()

    async def _process_plain_http(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        *,
        method: str,
        target: str,
        version: str,
        lines: list[str],
        parsed: Any,
        budget: _RelayBudget | None = None,
    ) -> None:
        active = budget if budget is not None else self._new_budget()
        if version not in ("HTTP/1.0", "HTTP/1.1"):
            await self._send_error(writer, 400, "Bad Request")
            return
        if parsed.scheme != "http" or parsed.port != 80:
            await self._send_error(writer, 403, "Forbidden")
            return
        ip = await self._resolve_public(parsed.host, 80)
        if ip is None:
            await self._send_error(writer, 403, "Forbidden")
            return
        split = urlsplit(parsed.normalized)
        path = split.path or "/"
        if split.query:
            path = f"{path}?{split.query}"
        absolute_target = None
        if self.uses_upstream_proxy:
            absolute_target = f"http://{self._host_header_value(parsed.host)}{path}"
        try:
            request_head, transfer_encoding, content_length = self._build_upstream_request(
                method=method,
                version=version,
                path=path,
                host=parsed.host,
                header_lines=lines[1:],
                absolute_target=absolute_target,
            )
        except _PlainHttpError:
            await self._send_error(writer, 400, "Bad Request")
            return
        if not active.account(len(request_head)) or not active.account_outbound(len(request_head)):
            await self._send_error(writer, 502, "Bad Gateway")
            return
        try:
            if self.uses_upstream_proxy:
                up_reader, up_writer = await self._open_upstream_proxy()
            else:
                up_reader, up_writer = await self._open_upstream(ip, 80)
        except (OSError, asyncio.TimeoutError):
            await self._send_error(writer, 502, "Bad Gateway")
            return
        response_started = False
        try:
            up_writer.write(request_head)
            await up_writer.drain()
            try:
                body_ok = await self._forward_request_body(
                    reader,
                    up_writer,
                    chunked=transfer_encoding == "chunked",
                    content_length=content_length,
                    budget=active,
                )
            except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError, _PlainHttpError):
                if not active.exceeded:
                    await self._send_error(writer, 400, "Bad Request")
                return
            if not body_ok or active.exceeded:
                return
            try:
                response_started = True
                await self._forward_one_response(
                    up_reader, writer, method=method, budget=active
                )
            except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError, _PlainHttpError):
                if not active.exceeded:
                    # The response head may already be on the wire; close so the client sees EOF.
                    logger.debug("Plain HTTP upstream response failed on port 80.", exc_info=True)
                return
        except (ConnectionError, OSError):
            if not response_started and not active.exceeded:
                await self._send_error(writer, 502, "Bad Gateway")
        finally:
            # Always close the upstream port-80 socket as soon as the first response is
            # forwarded (or on any error), so keep-alive connection reuse is impossible.
            self._close_writer(up_writer)
            if response_started or active.exceeded:
                self._close_writer(writer)

    async def _process(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        budget: _RelayBudget | None = None,
    ) -> None:
        active = budget if budget is not None else self._new_budget()
        try:
            header_bytes = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=_PROXY_IO_TIMEOUT)
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError):
            await self._send_error(writer, 400, "Bad Request")
            return
        text = header_bytes.decode("latin-1")
        lines = text.split("\r\n")
        parts = lines[0].split(" ", 2)
        if len(parts) != 3:
            await self._send_error(writer, 400, "Bad Request")
            return
        method, target, version = parts[0].upper(), parts[1], parts[2]

        if method == "CONNECT":
            # Validate the tunnel target before the version so every port-80 or
            # other non-443 target is always rejected with 403, never resolved or opened.
            parsed_host = self._parse_connect_host(target)
            if parsed_host is None:
                await self._send_error(writer, 403, "Forbidden")
                return
            host, port = parsed_host
            # Defense in depth: only HTTPS TLS tunnels are allowed. Never port 80.
            if port not in _CONNECT_ALLOWED_PORTS:
                await self._send_error(writer, 403, "Forbidden")
                return
            if version not in ("HTTP/1.0", "HTTP/1.1"):
                await self._send_error(writer, 400, "Bad Request")
                return
            tunnel_host = f"[{host}]" if ":" in host else host
            try:
                validate_target(f"https://{tunnel_host}:{port}/")
            except AppError:
                await self._send_error(writer, 403, "Forbidden")
                return
            ip = await self._resolve_public(host, port)
            if ip is None:
                await self._send_error(writer, 403, "Forbidden")
                return
            try:
                if self.uses_upstream_proxy:
                    up_reader, up_writer = await self._open_connect_tunnel(host, port)
                else:
                    up_reader, up_writer = await self._open_upstream(ip, port)
            except (OSError, asyncio.TimeoutError):
                await self._send_error(writer, 502, "Bad Gateway")
                return
            try:
                writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await writer.drain()
            except (ConnectionError, OSError):
                up_writer.close()
                return
            await self._relay_both(reader, writer, up_reader, up_writer, budget=active)
            return

        if method not in ("GET", "POST", "HEAD", "PUT", "PATCH", "DELETE", "OPTIONS"):
            await self._send_error(writer, 403, "Forbidden")
            return
        try:
            parsed = validate_target(target)
        except AppError:
            await self._send_error(writer, 403, "Forbidden")
            return
        await self._process_plain_http(
            reader,
            writer,
            method=method,
            target=target,
            version=version,
            lines=lines,
            parsed=parsed,
            budget=active,
        )

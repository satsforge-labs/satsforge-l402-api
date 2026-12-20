"""Request guard and local pinning proxy for the headless browser.

Every browser network request is checked twice:

1. ``BrowserRequestGuard`` runs inside a Playwright route handler and validates the
   request URL and its DNS answers before the request can leave the browser.
2. ``SafeBrowserProxy`` is the local HTTP/CONNECT proxy Chromium is pointed at. It
   re-resolves every target and connects only to a validated public IP on port 80
   or 443, which closes the DNS rebinding window for the document, sub-resources,
   XHR/fetch and WebSocket tunnels.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any
from urllib.parse import urlsplit

from .errors import AppError, HostResolutionError
from .security import SafeResolver, validate_target

logger = logging.getLogger("app.render")

_PROXY_HEADER_LIMIT = 16_384
_PROXY_IO_TIMEOUT = 10.0
_PROXY_ALLOWED_PORTS = frozenset({80, 443})


# ---------------------------------------------------------------------------
# Request guard shared by the browser route handler
# ---------------------------------------------------------------------------


class BrowserRequestGuard:
    """Validate every browser request URL against the SSRF host and IP blocklist."""

    def __init__(self, resolver: SafeResolver) -> None:
        self._resolver = resolver

    async def check_http_url(self, url: str) -> tuple[bool, str]:
        """Return (allowed, reason) for a document, sub-resource, XHR or redirect URL."""
        from urllib.parse import urlsplit as _urlsplit

        try:
            parts = _urlsplit(url)
        except ValueError:
            return False, "invalid_url"
        if parts.scheme.lower() not in ("http", "https"):
            return False, "blocked_scheme"
        try:
            target = validate_target(url)
        except AppError as exc:
            return False, exc.error_code
        try:
            await self._resolver.resolve_public_ips(target.host, target.port)
        except AppError as exc:
            return False, exc.error_code
        except HostResolutionError:
            return False, "host_unresolved"
        return True, "ok"


# ---------------------------------------------------------------------------
# Local validating proxy: pins every browser connection to a public IP
# ---------------------------------------------------------------------------


class SafeBrowserProxy:
    """HTTP/CONNECT proxy bound to 127.0.0.1 that only reaches validated public IPs."""

    def __init__(self, resolver: SafeResolver, *, connect_timeout: float = 5.0) -> None:
        self._resolver = resolver
        self._connect_timeout = float(connect_timeout)
        self._server: asyncio.AbstractServer | None = None
        self._port: int | None = None
        self._tasks: set[asyncio.Task[Any]] = set()

    @property
    def port(self) -> int:
        if self._port is None:
            raise RuntimeError("Proxy is not started.")
        return self._port

    async def start(self) -> int:
        self._server = await asyncio.start_server(
            self._handle_client, "127.0.0.1", 0, limit=_PROXY_HEADER_LIMIT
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

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        if task is not None:
            self._tasks.add(task)
        try:
            await self._process(reader, writer)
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

    async def _resolve_public(self, host: str, port: int) -> str | None:
        if port not in _PROXY_ALLOWED_PORTS:
            return None
        try:
            return await self._resolver.resolve_public_ip(host, port)
        except (AppError, HostResolutionError):
            return None

    @staticmethod
    def _parse_connect_host(target: str) -> tuple[str, int] | None:
        if not target or any(ch in target for ch in ("/", "@", "?", "#", "\\", " ")):
            return None
        if target.startswith("["):
            end = target.find("]")
            if end == -1 or target[end + 1 : end + 2] != ":":
                return None
            host = target[1:end]
            port_text = target[end + 2 :]
        else:
            host, separator, port_text = target.rpartition(":")
            if not separator:
                return None
        if not host or not port_text.isdigit():
            return None
        port = int(port_text)
        if port not in _PROXY_ALLOWED_PORTS:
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
    async def _pump(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while True:
                chunk = await reader.read(65_536)
                if not chunk:
                    break
                writer.write(chunk)
                await writer.drain()
        except asyncio.CancelledError:
            raise
        except (ConnectionError, OSError):
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    async def _relay_both(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        upstream_reader: asyncio.StreamReader,
        upstream_writer: asyncio.StreamWriter,
    ) -> None:
        try:
            await asyncio.gather(
                self._pump(client_reader, upstream_writer),
                self._pump(upstream_reader, client_writer),
            )
        finally:
            try:
                upstream_writer.close()
            except Exception:
                pass

    async def _process(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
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
            parsed_host = self._parse_connect_host(target)
            if parsed_host is None:
                await self._send_error(writer, 403, "Forbidden")
                return
            host, port = parsed_host
            ip = await self._resolve_public(host, port)
            if ip is None:
                await self._send_error(writer, 403, "Forbidden")
                return
            try:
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
            await self._relay_both(reader, writer, up_reader, up_writer)
            return

        if method not in ("GET", "POST", "HEAD", "PUT", "PATCH", "DELETE", "OPTIONS"):
            await self._send_error(writer, 403, "Forbidden")
            return
        try:
            parsed = validate_target(target)
        except AppError:
            await self._send_error(writer, 403, "Forbidden")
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
        forwarded = [f"{method} {path} {version}"]
        for line in lines[1:]:
            if not line:
                continue
            name = line.split(":", 1)[0].strip().lower()
            if name in ("proxy-connection", "proxy-authorization"):
                continue
            forwarded.append(line)
        request_bytes = ("\r\n".join(forwarded) + "\r\n\r\n").encode("latin-1")
        try:
            up_reader, up_writer = await self._open_upstream(ip, 80)
        except (OSError, asyncio.TimeoutError):
            await self._send_error(writer, 502, "Bad Gateway")
            return
        try:
            up_writer.write(request_bytes)
            await up_writer.drain()
        except (ConnectionError, OSError):
            up_writer.close()
            return
        await self._relay_both(reader, writer, up_reader, up_writer)

"""One-way TCP gateway from the API network to the internal renderer replicas.

The API shares only ``l402_net`` with this gateway; the renderer shares only
``internal_renderer`` (internal bridge) with it. The gateway listens on one port,
resolves the ``renderer`` Docker DNS name to every replica IP and rotates
connections round-robin with failover, so ``docker compose up --scale renderer=2``
works without configuration changes. Connections are bounded and idle upstreams
are closed.
"""

from __future__ import annotations

import asyncio
import logging
import os
import socket
from typing import Any

logger = logging.getLogger("app.renderer_gateway")

TARGET_HOST = os.environ.get("RENDERER_TARGET_HOST", "renderer")
TARGET_PORT = int(os.environ.get("RENDERER_TARGET_PORT", "8000"))
LISTEN_PORT = int(os.environ.get("RENDERER_GATEWAY_PORT", "8000"))
MAX_CONNECTIONS = int(os.environ.get("RENDERER_GATEWAY_MAX_CONNECTIONS", "128"))
IDLE_TIMEOUT_SECONDS = float(os.environ.get("RENDERER_GATEWAY_IDLE_TIMEOUT_SECONDS", "15"))
CONNECT_TIMEOUT_SECONDS = float(os.environ.get("RENDERER_GATEWAY_CONNECT_TIMEOUT_SECONDS", "5"))
DNS_CACHE_TTL_SECONDS = float(os.environ.get("RENDERER_GATEWAY_DNS_CACHE_TTL_SECONDS", "5"))
SLOT_TIMEOUT_SECONDS = 1.0

_connection_slots = asyncio.Semaphore(MAX_CONNECTIONS)
_target_cache: dict[str, Any] = {"addresses": [], "expires_at": 0.0, "index": 0}


def reset_target_cache() -> None:
    """Clear resolved targets and the round-robin cursor (used by tests)."""
    _target_cache["addresses"] = []
    _target_cache["expires_at"] = 0.0
    _target_cache["index"] = 0


async def resolve_targets(*, force: bool = False) -> list[tuple[str, int]]:
    """Resolve the renderer DNS name to all unique replica addresses."""
    loop = asyncio.get_running_loop()
    now = loop.time()
    cached = _target_cache["addresses"]
    if cached and not force and now < float(_target_cache["expires_at"]):
        return list(cached)
    try:
        infos = await loop.getaddrinfo(
            TARGET_HOST,
            TARGET_PORT,
            family=socket.AF_UNSPEC,
            type=socket.SOCK_STREAM,
        )
    except OSError as exc:
        logger.warning("Could not resolve renderer target %s: %s", TARGET_HOST, type(exc).__name__)
        return list(cached)
    addresses: list[tuple[str, int]] = []
    seen: set[tuple[str, int]] = set()
    for info in infos:
        sockaddr = info[4]
        host = str(sockaddr[0])
        port = int(sockaddr[1])
        if (host, port) in seen:
            continue
        seen.add((host, port))
        addresses.append((host, port))
    if addresses:
        _target_cache["addresses"] = addresses
        _target_cache["expires_at"] = now + max(0.0, DNS_CACHE_TTL_SECONDS)
    return addresses


async def _connect_any(addresses: list[tuple[str, int]]) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    if not addresses:
        raise OSError("No renderer replica address is available.")
    count = len(addresses)
    start = int(_target_cache["index"]) % count
    _target_cache["index"] = start + 1
    ordered = addresses[start:] + addresses[:start]
    last_error: BaseException | None = None
    for host, port in ordered:
        try:
            return await asyncio.wait_for(
                asyncio.open_connection(host, port),
                timeout=CONNECT_TIMEOUT_SECONDS,
            )
        except (OSError, TimeoutError, asyncio.TimeoutError) as exc:
            last_error = exc
    raise last_error if last_error is not None else OSError("Could not connect to any renderer replica.")


async def open_renderer_connection() -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """Open one upstream connection using DNS round-robin with failover."""
    addresses = await resolve_targets()
    try:
        return await _connect_any(addresses)
    except (OSError, TimeoutError, asyncio.TimeoutError):
        # Replicas may have been scaled up or down since the last DNS lookup.
        refreshed = await resolve_targets(force=True)
        if refreshed and refreshed != addresses:
            return await _connect_any(refreshed)
        raise


async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while True:
            try:
                chunk = await asyncio.wait_for(
                    reader.read(65536), timeout=IDLE_TIMEOUT_SECONDS
                )
            except (TimeoutError, asyncio.TimeoutError):
                break
            if not chunk:
                break
            writer.write(chunk)
            await writer.drain()
    except (ConnectionError, OSError, asyncio.CancelledError):
        pass
    finally:
        try:
            writer.close()
        except OSError:
            pass


async def handle_client(
    client_reader: asyncio.StreamReader, client_writer: asyncio.StreamWriter
) -> None:
    slots = _connection_slots
    try:
        await asyncio.wait_for(slots.acquire(), timeout=SLOT_TIMEOUT_SECONDS)
    except (TimeoutError, asyncio.TimeoutError):
        client_writer.close()
        return
    try:
        try:
            upstream_reader, upstream_writer = await open_renderer_connection()
        except (OSError, TimeoutError, asyncio.TimeoutError):
            client_writer.close()
            return
        await asyncio.gather(
            _pipe(client_reader, upstream_writer),
            _pipe(upstream_reader, client_writer),
            return_exceptions=True,
        )
    finally:
        slots.release()


async def serve() -> None:
    server = await asyncio.start_server(handle_client, "0.0.0.0", LISTEN_PORT)
    logger.info("Renderer gateway listening on %d -> %s:%d", LISTEN_PORT, TARGET_HOST, TARGET_PORT)
    async with server:
        await server.serve_forever()


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s %(message)s")
    try:
        asyncio.run(serve())
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()

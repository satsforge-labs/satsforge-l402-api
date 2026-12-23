"""One-way TCP gateway from the API network to the internal renderer container.

The API shares only ``l402_net`` with this gateway; the renderer shares only
``internal_renderer`` (internal bridge) with it. The gateway listens on one port and
always connects to the fixed renderer target, so the renderer has no direct network
route to ``api:8000``. Connections are bounded and idle upstreams are closed.
"""

from __future__ import annotations

import asyncio
import logging
import os

logger = logging.getLogger("app.renderer_gateway")

TARGET_HOST = os.environ.get("RENDERER_TARGET_HOST", "renderer")
TARGET_PORT = int(os.environ.get("RENDERER_TARGET_PORT", "8000"))
LISTEN_PORT = int(os.environ.get("RENDERER_GATEWAY_PORT", "8000"))
MAX_CONNECTIONS = int(os.environ.get("RENDERER_GATEWAY_MAX_CONNECTIONS", "128"))
IDLE_TIMEOUT_SECONDS = float(os.environ.get("RENDERER_GATEWAY_IDLE_TIMEOUT_SECONDS", "60"))
CONNECT_TIMEOUT_SECONDS = float(os.environ.get("RENDERER_GATEWAY_CONNECT_TIMEOUT_SECONDS", "5"))
SLOT_TIMEOUT_SECONDS = 1.0

_connection_slots = asyncio.Semaphore(MAX_CONNECTIONS)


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
            upstream_reader, upstream_writer = await asyncio.wait_for(
                asyncio.open_connection(TARGET_HOST, TARGET_PORT),
                timeout=CONNECT_TIMEOUT_SECONDS,
            )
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

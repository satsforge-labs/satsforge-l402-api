"""Validating egress proxy for the isolated renderer container."""

from __future__ import annotations

import asyncio
import logging
import os

from .browser_proxy import SafeBrowserProxy
from .security import SafeResolver

logger = logging.getLogger("app.renderer_egress")

LISTEN_HOST = os.environ.get("RENDERER_EGRESS_HOST", "0.0.0.0")
LISTEN_PORT = int(os.environ.get("RENDERER_EGRESS_PORT", "8888"))
CONNECT_TIMEOUT_SECONDS = float(os.environ.get("RENDERER_EGRESS_CONNECT_TIMEOUT_SECONDS", "5"))
RESOLVER_TIMEOUT_SECONDS = float(os.environ.get("RENDERER_EGRESS_RESOLVER_TIMEOUT_SECONDS", "5"))


async def serve() -> None:
    resolver = SafeResolver(timeout=RESOLVER_TIMEOUT_SECONDS)
    proxy = SafeBrowserProxy(
        resolver,
        connect_timeout=CONNECT_TIMEOUT_SECONDS,
        max_session_bytes=1 << 50,
        max_outbound_bytes=1 << 40,
        bind_host=LISTEN_HOST,
        bind_port=LISTEN_PORT,
    )
    try:
        port = await proxy.start()
        logger.info("Renderer egress proxy listening on %s:%d", LISTEN_HOST, port)
        await asyncio.Event().wait()
    finally:
        await proxy.close()
        resolver.close()


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s %(message)s")
    try:
        asyncio.run(serve())
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()

"""Optional webhook alerts for circuit-breaker and integrity failures.

The notifier is dormant by default (empty URL = no outbound call, zero cost). It sends a
small JSON body without secrets, IP addresses or request payloads. Delivery is best effort
and never blocks or fails the API path that raised the alert.
"""

from __future__ import annotations

import asyncio
import logging
import threading
import time
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

import httpx

from .config import APP_VERSION

logger = logging.getLogger("app.alerts")


class AlertNotifier:
    """Best-effort JSON webhook notifier with a hard timeout and no redirects."""

    def __init__(
        self,
        webhook_url: str = "",
        *,
        timeout_seconds: float = 3.0,
        transport: httpx.AsyncBaseTransport | None = None,
        clock: Any = None,
        cooldown_seconds: float = 300.0,
    ) -> None:
        url = (webhook_url or "").strip()
        if url:
            parts = urlsplit(url)
            if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
                raise ValueError("ALERT_WEBHOOK_URL must start with http:// or https:// and include a host.")
            if parts.username is not None or parts.password is not None:
                raise ValueError("ALERT_WEBHOOK_URL must not contain credentials.")
        self._url = url
        self._timeout = max(0.5, min(float(timeout_seconds), 10.0))
        self._transport = transport
        self._clock = clock or time.time
        self._cooldown_seconds = max(0.0, float(cooldown_seconds))
        self._last_emit: dict[str, float] = {}
        self._tasks: set[asyncio.Task[Any]] = set()
        self._lock = threading.Lock()
        self._loop: asyncio.AbstractEventLoop | None = None

    def bind_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        """Bind the main event loop so worker threads can schedule alerts safely."""
        with self._lock:
            self._loop = loop

    @property
    def enabled(self) -> bool:
        return bool(self._url)

    def _payload(self, event: str, message: str, details: dict[str, Any] | None) -> dict[str, Any]:
        now = float(self._clock())
        return {
            "service": "satsforge-l402",
            "event": str(event)[:80],
            "message": str(message)[:300],
            "timestamp": datetime.fromtimestamp(now, tz=timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
            "details": details or {},
        }

    async def send(self, event: str, message: str, details: dict[str, Any] | None = None) -> bool:
        """Send one lightweight JSON alert. Returns True on a 2xx response."""
        if not self._url:
            return False
        payload = self._payload(event, message, details)
        client = httpx.AsyncClient(
            timeout=httpx.Timeout(self._timeout, connect=min(1.5, self._timeout)),
            follow_redirects=False,
            trust_env=False,
            transport=self._transport,
        )
        try:
            response = await client.post(
                self._url,
                json=payload,
                headers={"Content-Type": "application/json", "User-Agent": f"SatsForge-Alerts/{APP_VERSION}"},
            )
            return 200 <= int(response.status_code) < 300
        except Exception as exc:
            # Never log the webhook URL: it may contain a bearer token or channel secret.
            logger.warning("Alert webhook delivery failed for event %s: %s", payload["event"], type(exc).__name__)
            return False
        finally:
            await client.aclose()

    def _dispatch(self, key: str, message: str, details: dict[str, Any] | None) -> None:
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            logger.warning("Alert suppressed outside an event loop: event=%s", key)
            return
        if loop.is_closed():
            return
        task = loop.create_task(self.send(key, message, details))
        self._tasks.add(task)

        def _done(finished: asyncio.Task[Any]) -> None:
            self._tasks.discard(finished)
            if not finished.cancelled():
                try:
                    finished.result()
                except Exception:
                    pass

        task.add_done_callback(_done)

    def emit(self, event: str, message: str, details: dict[str, Any] | None = None) -> None:
        """Schedule an alert from sync or async code, including worker threads."""
        if not self._url:
            return
        now = float(self._clock())
        key = str(event)[:80]
        with self._lock:
            last = self._last_emit.get(key)
            if last is not None and now - last < self._cooldown_seconds:
                logger.debug("Alert suppressed by cooldown: event=%s", key)
                return
            if len(self._last_emit) >= 128 and key not in self._last_emit:
                oldest = min(self._last_emit, key=self._last_emit.__getitem__)
                self._last_emit.pop(oldest, None)
            self._last_emit[key] = now
            bound = self._loop
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        loop = running or bound
        if loop is None or loop.is_closed():
            logger.warning("Alert suppressed outside an event loop: event=%s", key)
            return
        if running is loop:
            self._dispatch(key, message, details)
        else:
            try:
                loop.call_soon_threadsafe(self._dispatch, key, message, details)
            except RuntimeError:
                logger.warning("Alert loop unavailable: event=%s", key)

    async def flush(self, timeout_seconds: float = 3.5) -> None:
        """Wait briefly for pending alert tasks (used before a startup failure exits)."""
        tasks = [task for task in self._tasks if not task.done()]
        if not tasks:
            return
        await asyncio.wait(tasks, timeout=max(0.1, float(timeout_seconds)))

    async def aclose(self) -> None:
        """Cancel pending alert tasks on shutdown."""
        tasks = list(self._tasks)
        self._tasks.clear()
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

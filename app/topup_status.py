"""Cached, coalesced and rate-limited top-up status lookups (M-4)."""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Any, Awaitable, Callable

from .http_guards import normalize_network_ip

logger = logging.getLogger(__name__)

TOPUP_STATUS_RATE_LIMIT = 10
TOPUP_STATUS_RATE_WINDOW_SECONDS = 60.0
TOPUP_STATUS_NEGATIVE_TTL_SECONDS = 5.0
TOPUP_STATUS_FAILURE_THRESHOLD = 3
TOPUP_STATUS_CIRCUIT_COOLDOWN_SECONDS = 30.0


class UnknownPaymentHashError(Exception):
    """The payment hash is not known in SQLite; no backend call was made."""


class TopupStatusRateLimitedError(Exception):
    def __init__(self, retry_after: int) -> None:
        super().__init__("Rate limit exceeded for top-up status.")
        self.retry_after = max(1, int(retry_after))


class TopupStatusUnavailableError(Exception):
    def __init__(self, retry_after: int = 5) -> None:
        super().__init__("Top-up status lookup is temporarily unavailable.")
        self.retry_after = max(1, int(retry_after))


class TopupStatusService:
    """SQLite-known check, TTL cache, single-flight coalescing and circuit breaker."""

    def __init__(
        self,
        store: Any,
        backend: Any,
        *,
        alert_callback: Callable[[str, str, dict[str, Any]], Any] | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._store = store
        self._backend = backend
        self._alert_callback = alert_callback
        self._clock = clock or time.monotonic
        self._cache: dict[str, tuple[bool, float | None]] = {}
        self._inflight: dict[str, asyncio.Future[tuple[bool | None, BaseException | None]]] = {}
        self._lock = asyncio.Lock()
        self._consecutive_failures = 0
        self._circuit_open_until = 0.0

    # Test/ops visibility without exposing a new API response field.
    @property
    def consecutive_failures(self) -> int:
        return self._consecutive_failures

    @property
    def circuit_open_until(self) -> float:
        return self._circuit_open_until

    def reset(self) -> None:
        self._cache.clear()
        self._inflight.clear()
        self._consecutive_failures = 0
        self._circuit_open_until = 0.0

    def _emit_alert(self, event: str, message: str, details: dict[str, Any]) -> None:
        if self._alert_callback is None:
            return
        try:
            result = self._alert_callback(event, message, details)
            if asyncio.iscoroutine(result):
                asyncio.get_running_loop().create_task(result)
        except Exception:
            logger.warning("Top-up status alert suppression failed.", exc_info=True)

    def _cached_value(self, payment_hash: str) -> bool | None:
        cached = self._cache.get(payment_hash)
        if cached is None:
            return None
        paid, expires_at = cached
        if paid or expires_at is None:
            return True
        if self._clock() < expires_at:
            return False
        self._cache.pop(payment_hash, None)
        return None

    def _store_value(self, payment_hash: str, paid: bool) -> None:
        if paid:
            self._cache[payment_hash] = (True, None)
        else:
            self._cache[payment_hash] = (False, self._clock() + TOPUP_STATUS_NEGATIVE_TTL_SECONDS)
        if len(self._cache) > 4096:
            # Paid entries are kept forever; only stale negative entries are evicted.
            now = self._clock()
            for key, (value, expires_at) in list(self._cache.items()):
                if not value and (expires_at is None or expires_at <= now):
                    self._cache.pop(key, None)

    async def check(self, payment_hash: str, client_ip: str | None) -> bool:
        network = normalize_network_ip(client_ip or "") or "unknown"
        rate_result = await asyncio.to_thread(
            self._store.check_rate_limit,
            f"topup_status:{network}",
            limit=TOPUP_STATUS_RATE_LIMIT,
            window_seconds=TOPUP_STATUS_RATE_WINDOW_SECONDS,
        )
        if not rate_result.allowed:
            raise TopupStatusRateLimitedError(int(rate_result.retry_after_seconds + 0.999))

        known = await asyncio.to_thread(self._store.payment_hash_known, payment_hash)
        if not known:
            raise UnknownPaymentHashError()

        loop = asyncio.get_running_loop()
        leader = False
        future: asyncio.Future[tuple[bool | None, BaseException | None]]
        cached = self._cached_value(payment_hash)
        if cached is not None:
            return cached
        async with self._lock:
            cached = self._cached_value(payment_hash)
            if cached is not None:
                return cached
            existing = self._inflight.get(payment_hash)
            if existing is not None:
                future = existing
            else:
                future = loop.create_future()
                self._inflight[payment_hash] = future
                leader = True
        if not leader:
            # Shield lets the first caller own completion; waiters share its result.
            result, error = await asyncio.shield(future)
            if error is not None:
                raise error
            return bool(result)

        try:
            if self._clock() < self._circuit_open_until:
                retry_after = int(max(1, round(self._circuit_open_until - self._clock())))
                raise TopupStatusUnavailableError(retry_after)
            try:
                backend_status = await self._backend.get_payment_status(payment_hash)
                paid = bool(getattr(backend_status, "paid", backend_status))
            except Exception as exc:  # noqa: BLE001 - backend adapters raise varied errors
                self._record_failure()
                logger.warning("Top-up status backend lookup failed: %s", type(exc).__name__)
                raise TopupStatusUnavailableError(5) from exc
            self._consecutive_failures = 0
            self._circuit_open_until = 0.0
            self._store_value(payment_hash, paid)
            if not future.done():
                future.set_result((paid, None))
            return paid
        except BaseException as exc:
            if not future.done():
                if isinstance(exc, asyncio.CancelledError):
                    future.cancel()
                else:
                    future.set_result((None, exc))
            raise
        finally:
            async with self._lock:
                if self._inflight.get(payment_hash) is future:
                    self._inflight.pop(payment_hash, None)

    def _record_failure(self) -> None:
        self._consecutive_failures += 1
        if self._consecutive_failures >= TOPUP_STATUS_FAILURE_THRESHOLD:
            self._circuit_open_until = self._clock() + TOPUP_STATUS_CIRCUIT_COOLDOWN_SECONDS
            self._emit_alert(
                "topup_lookup_circuit_open",
                "Top-up status lookup circuit breaker opened.",
                {
                    "failures": self._consecutive_failures,
                    "retry_after_seconds": int(TOPUP_STATUS_CIRCUIT_COOLDOWN_SECONDS),
                },
            )

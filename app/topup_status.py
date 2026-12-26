"""Cached, multi-process safe and rate-limited top-up status lookups."""

from __future__ import annotations

import asyncio
import logging
import os
import time
import uuid
from typing import Any, Callable

from .http_guards import hash_client_identifier, normalize_network_ip, normalize_reuse_ip

logger = logging.getLogger(__name__)

TOPUP_STATUS_RATE_LIMIT = 15
TOPUP_STATUS_IP_RATE_LIMIT = 30
TOPUP_STATUS_RATE_WINDOW_SECONDS = 60.0
TOPUP_STATUS_NEGATIVE_TTL_SECONDS = 5.0
TOPUP_STATUS_PAID_TTL_SECONDS = 3600.0
TOPUP_STATUS_LOCK_TTL_SECONDS = 15.0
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
    """SQLite-known check, DB-backed cache and lock coalescing, circuit breaker."""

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
        self._consecutive_failures = 0
        self._circuit_open_until = 0.0
        clear_cache = getattr(self._store, "clear_topup_status_cache", None)
        if callable(clear_cache):
            try:
                clear_cache()
            except Exception:
                logger.debug("Could not clear the top-up status cache.", exc_info=True)

    def _emit_alert(self, event: str, message: str, details: dict[str, Any]) -> None:
        if self._alert_callback is None:
            return
        try:
            result = self._alert_callback(event, message, details)
            if asyncio.iscoroutine(result):
                asyncio.get_running_loop().create_task(result)
        except Exception:
            logger.warning("Top-up status alert suppression failed.", exc_info=True)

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

    async def _wait_for_leader(self, normalized_hash: str) -> bool:
        """Wait until the lock leader stores a result or releases the lock."""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + TOPUP_STATUS_LOCK_TTL_SECONDS + 2.0
        while loop.time() < deadline:
            await asyncio.sleep(0.1)
            cached = await asyncio.to_thread(
                self._store.read_topup_status_cache, normalized_hash
            )
            if cached is not None:
                return bool(cached)
            active = await asyncio.to_thread(
                self._store.topup_status_lock_active, normalized_hash
            )
            if not active:
                cached = await asyncio.to_thread(
                    self._store.read_topup_status_cache, normalized_hash
                )
                if cached is not None:
                    return bool(cached)
                # The leader failed or was cancelled without storing a result.
                raise TopupStatusUnavailableError(5)
        raise TopupStatusUnavailableError(5)

    async def _consume_rate_limit(self, key: str, limit: int) -> None:
        try:
            rate_result = await asyncio.to_thread(
                self._store.check_rate_limit,
                key,
                limit=limit,
                window_seconds=TOPUP_STATUS_RATE_WINDOW_SECONDS,
            )
        except Exception as exc:  # noqa: BLE001 - store errors become a clean 503
            logger.warning("Top-up status rate limit failed: %s", type(exc).__name__)
            raise TopupStatusUnavailableError(5) from exc
        if not rate_result.allowed:
            raise TopupStatusRateLimitedError(int(rate_result.retry_after_seconds + 0.999))

    async def check(self, payment_hash: str, client_ip: str | None) -> bool:
        network = normalize_network_ip(client_ip or "") or "unknown"
        exact_ip = normalize_reuse_ip(client_ip or "") or (client_ip or "unknown")
        normalized_hash = (payment_hash or "").strip().lower()
        await self._consume_rate_limit(
            f"topup_status:ip:{hash_client_identifier(exact_ip)}", TOPUP_STATUS_IP_RATE_LIMIT
        )

        try:
            known = await asyncio.to_thread(self._store.payment_hash_known, payment_hash)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Top-up status known-hash check failed: %s", type(exc).__name__)
            raise TopupStatusUnavailableError(5) from exc
        if not known:
            raise UnknownPaymentHashError()
        await self._consume_rate_limit(
            f"topup_status:{network}:{normalized_hash}", TOPUP_STATUS_RATE_LIMIT
        )
        try:
            cached = await asyncio.to_thread(
                self._store.read_topup_status_cache, normalized_hash
            )
        except Exception as exc:  # noqa: BLE001
            logger.warning("Top-up status cache read failed: %s", type(exc).__name__)
            raise TopupStatusUnavailableError(5) from exc
        if cached is not None:
            return bool(cached)

        owner = f"{os.getpid()}-{uuid.uuid4().hex}"
        try:
            acquired = await asyncio.to_thread(
                self._store.acquire_topup_status_lock,
                normalized_hash,
                owner,
                TOPUP_STATUS_LOCK_TTL_SECONDS,
            )
        except Exception as exc:  # noqa: BLE001
            logger.warning("Top-up status lock acquire failed: %s", type(exc).__name__)
            raise TopupStatusUnavailableError(5) from exc
        if not acquired:
            try:
                return await self._wait_for_leader(normalized_hash)
            except TopupStatusUnavailableError:
                raise
            except Exception as exc:  # noqa: BLE001
                logger.warning("Top-up status leader wait failed: %s", type(exc).__name__)
                raise TopupStatusUnavailableError(5) from exc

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
            ttl = TOPUP_STATUS_PAID_TTL_SECONDS if paid else TOPUP_STATUS_NEGATIVE_TTL_SECONDS
            try:
                await asyncio.to_thread(
                    self._store.write_topup_status_cache, normalized_hash, paid, ttl
                )
            except Exception as exc:  # noqa: BLE001
                logger.warning("Top-up status cache write failed: %s", type(exc).__name__)
            return paid
        except asyncio.CancelledError:
            # A cancelled leader releases its lock in finally; waiting callers see
            # the lock disappear and translate this into a clean 503 instead of a
            # raw CancelledError. The leader itself keeps normal cancellation semantics.
            logger.warning("Top-up status lookup leader was cancelled.")
            raise
        finally:
            try:
                await asyncio.to_thread(
                    self._store.release_topup_status_lock, normalized_hash, owner
                )
            except Exception:
                logger.debug("Top-up status lock release failed.", exc_info=True)

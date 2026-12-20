"""Live sats-to-EUR conversion for revenue reporting and the Level 1 milestone.

Fetches the BTC/EUR spot price from Kraken (primary) and CoinGecko (fallback) with a
15-minute in-memory cache. When the network or both tickers fail, the last good rate or
``FALLBACK_BTC_EUR_RATE`` is used.
"""

from __future__ import annotations

import asyncio
import logging
import math
import time
from dataclasses import dataclass
from typing import Any, Callable

import httpx

logger = logging.getLogger("app.revenue")

DEFAULT_FALLBACK_BTC_EUR_RATE = 75_000.0
DEFAULT_BTC_EUR_TICKERS: tuple[tuple[str, str], ...] = (
    ("kraken", "https://api.kraken.com/0/public/Ticker?pair=XBTEUR"),
    ("coingecko", "https://api.coingecko.com/api/v3/simple/price?ids=bitcoin&vs_currencies=eur"),
)
_MIN_PLAUSIBLE_BTC_EUR = 100.0
_MAX_PLAUSIBLE_BTC_EUR = 100_000_000.0
_SATS_PER_BTC = 100_000_000.0


@dataclass(frozen=True)
class EurRate:
    rate: float
    source: str  # "kraken", "coingecko" or "fallback"


def _parse_kraken_ticker(data: Any) -> float | None:
    if not isinstance(data, dict):
        return None
    result = data.get("result")
    if not isinstance(result, dict):
        return None
    for payload in result.values():
        if not isinstance(payload, dict):
            continue
        last = payload.get("c")
        if isinstance(last, list) and last:
            try:
                value = float(last[0])
            except (TypeError, ValueError):
                continue
            if math.isfinite(value):
                return value
    return None


def _parse_coingecko_ticker(data: Any) -> float | None:
    if not isinstance(data, dict):
        return None
    bitcoin = data.get("bitcoin")
    if not isinstance(bitcoin, dict):
        return None
    try:
        value = float(bitcoin.get("eur"))
    except (TypeError, ValueError):
        return None
    return value if math.isfinite(value) else None


_TICKER_PARSERS: dict[str, Callable[[Any], float | None]] = {
    "kraken": _parse_kraken_ticker,
    "coingecko": _parse_coingecko_ticker,
}


def sats_to_eur(sats: int, btc_eur_rate: float) -> float:
    """Convert satoshis to euro using a BTC/EUR spot rate."""
    return (int(sats) * float(btc_eur_rate)) / _SATS_PER_BTC


class SatsEurConverter:
    """BTC/EUR spot rate with an in-memory cache and a safe fallback rate."""

    def __init__(
        self,
        fallback_rate: float = DEFAULT_FALLBACK_BTC_EUR_RATE,
        *,
        tickers: tuple[tuple[str, str], ...] = DEFAULT_BTC_EUR_TICKERS,
        cache_ttl_seconds: int = 900,
        timeout_seconds: float = 5.0,
        client: httpx.AsyncClient | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        fallback = float(fallback_rate)
        if not math.isfinite(fallback) or fallback <= 0:
            raise ValueError("FALLBACK_BTC_EUR_RATE must be a positive number.")
        self._fallback_rate = fallback
        self._tickers = tuple(tickers)
        for name, _url in self._tickers:
            if name not in _TICKER_PARSERS:
                raise ValueError(f"Unsupported ticker source: {name!r}")
        self._cache_ttl = float(cache_ttl_seconds)
        self._timeout = float(timeout_seconds)
        self._client = client
        self._clock = clock or time.time
        self._lock = asyncio.Lock()
        self._rate = fallback
        self._source = "fallback"
        self._fetched_at: float | None = None

    @property
    def cached_rate(self) -> float:
        return self._rate

    @property
    def source(self) -> str:
        return self._source

    def snapshot(self) -> EurRate:
        return EurRate(rate=self._rate, source=self._source)

    def convert_sats(self, sats: int, rate: float | None = None) -> float:
        return sats_to_eur(sats, self._rate if rate is None else rate)

    async def _fetch_one(self, name: str, url: str) -> float | None:
        client = self._client
        owned = False
        if client is None:
            client = httpx.AsyncClient(
                timeout=httpx.Timeout(self._timeout, connect=min(3.0, self._timeout)),
                follow_redirects=False,
                trust_env=False,
            )
            owned = True
        try:
            response = await client.get(
                url,
                headers={"Accept": "application/json", "User-Agent": "L402-Web-Tools-API/1.1"},
            )
            if response.status_code != 200:
                return None
            data = response.json()
        except (httpx.HTTPError, ValueError):
            return None
        finally:
            if owned:
                await client.aclose()
        value = _TICKER_PARSERS[name](data)
        if value is None or not (_MIN_PLAUSIBLE_BTC_EUR <= value <= _MAX_PLAUSIBLE_BTC_EUR):
            return None
        return value

    async def refresh(self, *, force: bool = False) -> EurRate:
        """Return the current rate, fetching a fresh one when the cache is stale."""
        async with self._lock:
            now = float(self._clock())
            if not force and self._fetched_at is not None and now - self._fetched_at < self._cache_ttl:
                return self.snapshot()
            if not self._tickers:
                return self.snapshot()
            for name, url in self._tickers:
                rate = await self._fetch_one(name, url)
                if rate is not None:
                    self._rate = rate
                    self._source = name
                    self._fetched_at = now
                    logger.info("BTC/EUR rate updated from %s: %.2f", name, rate)
                    return self.snapshot()
            # All tickers failed: keep the last good rate, or the configured fallback.
            # Back off for one cache period instead of calling the tickers on every request.
            self._fetched_at = now
            if self._source == "fallback":
                self._rate = self._fallback_rate
            logger.warning("BTC/EUR tickers unavailable; using %s rate %.2f.", self._source, self._rate)
            return self.snapshot()

    async def get_rate(self) -> float:
        """Return a cached rate. Never raises: ticker failures fall back safely."""
        snapshot = await self.refresh()
        return snapshot.rate

"""Backward-compatible re-exports for revenue tooling.

The implementation was split into ``app.eur`` (BTC/EUR conversion), ``app.state_store``
(SQLite state and revenue) and ``app.cli`` (operator report). ``python -m app.revenue``
and ``python -m app.cli`` both print the revenue report.
"""

from .cli import (
    _check_prod_config,
    _export_csv,
    _print_digest,
    _print_report,
    _run_drill,
    check_prod_config,
    main,
)
from .eur import (
    DEFAULT_BTC_EUR_TICKERS,
    DEFAULT_BTC_USD_TICKERS,
    DEFAULT_FALLBACK_BTC_EUR_RATE,
    DEFAULT_FALLBACK_BTC_USD_RATE,
    EurRate,
    SatsEurConverter,
    SatsUsdConverter,
    UsdRate,
    sats_to_eur,
    sats_to_usd,
)
from .state_store import (
    IN_FLIGHT_TTL_SECONDS,
    FreeCallReservation,
    FreeCallResult,
    FreeQuota,
    PrepaidActivation,
    PrepaidChargeResult,
    PrepaidReservation,
    SettlementResult,
    StateStore,
    build_revenue_report,
    verify_audit_chain,
)

__all__ = [
    "DEFAULT_BTC_EUR_TICKERS",
    "DEFAULT_BTC_USD_TICKERS",
    "DEFAULT_FALLBACK_BTC_EUR_RATE",
    "DEFAULT_FALLBACK_BTC_USD_RATE",
    "EurRate",
    "FreeCallReservation",
    "FreeCallResult",
    "FreeQuota",
    "IN_FLIGHT_TTL_SECONDS",
    "PrepaidActivation",
    "PrepaidChargeResult",
    "PrepaidReservation",
    "SatsEurConverter",
    "SatsUsdConverter",
    "SettlementResult",
    "StateStore",
    "UsdRate",
    "_check_prod_config",
    "_run_drill",
    "build_revenue_report",
    "check_prod_config",
    "main",
    "verify_audit_chain",
    "sats_to_eur",
    "sats_to_usd",
]

if __name__ == "__main__":
    main()

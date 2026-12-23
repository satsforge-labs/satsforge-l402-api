"""Backward-compatible re-exports for revenue tooling.

The implementation was split into ``app.eur`` (BTC/EUR conversion), ``app.state_store``
(SQLite state and revenue) and ``app.cli`` (operator report). ``python -m app.revenue``
and ``python -m app.cli`` both print the revenue report.
"""

from .cli import _export_csv, _print_digest, _print_report, _run_drill, main
from .eur import (
    DEFAULT_BTC_EUR_TICKERS,
    DEFAULT_FALLBACK_BTC_EUR_RATE,
    EurRate,
    SatsEurConverter,
    sats_to_eur,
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
    "DEFAULT_FALLBACK_BTC_EUR_RATE",
    "EurRate",
    "FreeCallReservation",
    "FreeCallResult",
    "FreeQuota",
    "IN_FLIGHT_TTL_SECONDS",
    "PrepaidActivation",
    "PrepaidChargeResult",
    "PrepaidReservation",
    "SatsEurConverter",
    "SettlementResult",
    "StateStore",
    "_run_drill",
    "build_revenue_report",
    "main",
    "verify_audit_chain",
    "sats_to_eur",
]

if __name__ == "__main__":
    main()

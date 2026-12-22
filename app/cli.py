"""Operator CLI: print the revenue report in sats and euro.

Run with ``python -m app.revenue`` (backward compatible) or ``python -m app.cli``.
"""

from __future__ import annotations

import asyncio

from .config import Settings
from .eur import SatsEurConverter
from .state_store import build_revenue_report


def _print_report() -> None:
    settings = Settings()
    converter = SatsEurConverter(
        settings.fallback_btc_eur_rate,
        cache_ttl_seconds=settings.btc_eur_cache_seconds,
        timeout_seconds=settings.btc_eur_ticker_timeout_seconds,
    )
    snapshot = asyncio.run(converter.refresh())
    report = build_revenue_report(
        settings.state_db_path,
        settings.revenue_goal_eur,
        btc_eur_rate=snapshot.rate,
        rate_source=snapshot.source,
        fallback_btc_eur_rate=settings.fallback_btc_eur_rate,
    )
    print(f"State database : {report['database']}")
    print(f"Paid requests  : {report['payments']}")
    print(
        f"Total revenue  : {report['total_sats']} sats "
        f"(EUR {report['total_eur']:.4f} at {report['eur_rate']:.2f} EUR/BTC, source: {report['eur_rate_source']})"
    )
    print(
        f"Goal           : EUR {report['goal_eur']:.2f} "
        f"(~{report['goal_sats_equivalent']:.2f} sats at this rate, exceeded: "
        f"{'yes' if report['goal_exceeded'] else 'no'})"
    )
    if not report["goal_exceeded"]:
        print(f"EUR to goal    : {report['eur_remaining_to_goal']:.4f}")
    print(
        f"Prepaid credit : {report['prepaid_outstanding_sats']} sats "
        f"(EUR {report['prepaid_outstanding_eur']:.4f}) outstanding on {report['prepaid_macaroons']} macaroons "
        f"({report['prepaid_charged_sats']} sats charged)"
    )
    print(f"Free calls 24h : {report['free_calls_last_24h']}")
    funnel = report.get("conversion_funnel", {})
    print(
        "Funnel         : "
        f"Free {funnel.get('free_calls', 0)} -> 402 {funnel.get('challenges_402', 0)} "
        f"({funnel.get('free_to_402_pct', 0.0):.2f}%) -> First paid {funnel.get('first_paid_calls', 0)} "
        f"({funnel.get('402_to_paid_pct', 0.0):.2f}%) -> 5,000-sat top-up "
        f"{funnel.get('prepaid_topup_5000_sats', 0)} ({funnel.get('paid_to_topup_pct', 0.0):.2f}%)"
    )
    if report["per_endpoint"]:
        print("Per endpoint   :")
        shares = report.get("revenue_share_by_endpoint", {})
        for endpoint, bucket in sorted(report["per_endpoint"].items()):
            print(
                f"  {endpoint}: {bucket['payments']} payments, "
                f"{bucket['sats']} sats (EUR {bucket['eur']:.4f}, "
                f"{shares.get(endpoint, 0.0):.2f}% of revenue)"
            )
    concentration = report.get("prepaid_concentration", {})
    print(
        "Prepaid conc.  : "
        f"{concentration.get('active_macaroons', 0)} active macaroons, "
        f"largest share {concentration.get('largest_share_pct', 0.0):.2f}%"
    )


def main() -> None:
    _print_report()


if __name__ == "__main__":
    main()

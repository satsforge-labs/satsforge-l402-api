"""Operator CLI: print the revenue report or 24-hour digest in sats and euro.

Run with ``python -m app.revenue`` (backward compatible) or ``python -m app.cli``.
Pass ``--digest`` for a compact last-24-hours and total summary.
"""

from __future__ import annotations

import argparse
import asyncio
from typing import Any

from .config import Settings
from .eur import SatsEurConverter
from .state_store import build_revenue_report


def _load_report() -> dict[str, Any]:
    settings = Settings()
    converter = SatsEurConverter(
        settings.fallback_btc_eur_rate,
        cache_ttl_seconds=settings.btc_eur_cache_seconds,
        timeout_seconds=settings.btc_eur_ticker_timeout_seconds,
    )
    snapshot = asyncio.run(converter.refresh())
    return build_revenue_report(
        settings.state_db_path,
        settings.revenue_goal_eur,
        btc_eur_rate=snapshot.rate,
        rate_source=snapshot.source,
        fallback_btc_eur_rate=settings.fallback_btc_eur_rate,
    )


def _print_report() -> None:
    report = _load_report()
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
    print(
        f"Prepaid active : {report['prepaid_active_liability_sats']} sats "
        f"(EUR {report['prepaid_active_liability_eur']:.4f}) active liability on {report['prepaid_macaroons']} macaroons"
    )
    print(
        f"Prepaid expired: {report['prepaid_expired_breakage_sats']} sats "
        f"(EUR {report['prepaid_expired_breakage_eur']:.4f}) expired breakage on {report['prepaid_expired_macaroons']} macaroons"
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


def _print_digest() -> None:
    report = _load_report()
    digest = report["digest"]
    last = digest["last_24h"]
    total = digest["total"]
    goal = digest["goal"]
    concentration = digest["prepaid_concentration"]
    print(f"Revenue digest (last {digest['window_hours']}h and total)")
    print(f"State database : {report['database']}")
    print(
        f"Last 24h       : free calls {last['free_calls']} | 402 challenges {last['challenges_402']} | "
        f"top-up invoices {last['topup_invoices_created']} | activations {last['topup_activations']} | "
        f"paid calls {last['paid_calls']} | revenue {last['revenue_sats']} sats "
        f"(EUR {last['revenue_eur']:.4f})"
    )
    print(
        f"Total          : free calls {total['free_calls']} | 402 challenges {total['challenges_402']} | "
        f"top-up invoices {total['topup_invoices_created']} | activations {total['topup_activations']} | "
        f"paid calls {total['paid_calls']} | revenue {total['revenue_sats']} sats "
        f"(EUR {total['revenue_eur']:.4f})"
    )
    if goal["goal_exceeded"]:
        goal_text = f"EUR {goal['goal_eur']:.2f} self-sustenance goal reached; distance EUR 0.0000"
    else:
        goal_text = (
            f"distance EUR {goal['distance_to_goal_eur']:.4f} to EUR {goal['goal_eur']:.2f} "
            "self-sustenance goal"
        )
        print(f"Goal           : {goal_text}")

    def share_line(block: dict[str, Any]) -> str:
        endpoint_sats = block["revenue_sats_by_endpoint"]
        endpoint_shares = block["revenue_share_by_endpoint"]
        active = [(endpoint, sats) for endpoint, sats in endpoint_sats.items() if sats > 0]
        if not active:
            return "none yet"
        ordered = sorted(active, key=lambda item: (-item[1], item[0]))
        return ", ".join(
            f"{endpoint} {endpoint_shares.get(endpoint, 0.0):.2f}% ({sats} sats)" for endpoint, sats in ordered
        )

    print(f"Revenue share  : last 24h {share_line(last)} | total {share_line(total)}")
    print(
        "Prepaid conc.  : "
        f"{concentration.get('active_macaroons', 0)} active macaroons, "
        f"largest share {concentration.get('largest_share_pct', 0.0):.2f}%, "
        f"{concentration.get('active_balance_sats', 0)} sats outstanding "
        f"({concentration.get('prepaid_active_liability_sats', 0)} sats active liability, "
        f"{concentration.get('prepaid_expired_breakage_sats', 0)} sats expired breakage)"
    )


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="python -m app.revenue", description="Show local revenue metrics.")
    parser.add_argument("--digest", action="store_true", help="Show the last 24 hours and total digest.")
    args = parser.parse_args(argv)
    if args.digest:
        _print_digest()
    else:
        _print_report()


if __name__ == "__main__":
    main()

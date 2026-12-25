"""Operator CLI: revenue report, 24-hour digest, financial CSV export and audit check.

Run with ``python -m app.revenue`` (backward compatible) or ``python -m app.cli``.
Pass ``--digest`` for a compact last-24-hours summary, ``--export-csv`` for the
hash-chained ledger as CSV, ``--rekey-ledger`` to re-sign the ledger with the
current primary secret, or ``--verify`` for the audit chain check alone.
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import json
import sys
from typing import Any

from .alerts import AlertNotifier
from .config import Settings, _validate_secret_value
from .drill import drill_summary, format_drill_report, run_recovery_drill
from .eur import SatsEurConverter
from .state_store import StateStore


def _store(settings: Settings) -> StateStore:
    return StateStore(
        settings.state_db_path,
        settings.revenue_goal_eur,
        fallback_btc_eur_rate=settings.fallback_btc_eur_rate,
        prepaid_expiry_seconds=settings.prepaid_macaroon_expiry_seconds,
        ledger_hmac_key=settings.l402_secret_key.get_secret_value(),
        ledger_previous_hmac_keys=tuple(
            key
            for key in str(getattr(settings, "l402_previous_secret_keys", "") or "").split(",")
            if key
        ),
    )


async def _send_drill_alerts(settings: Settings, report: dict[str, Any]) -> None:
    notifier = AlertNotifier(settings.alert_webhook_url)
    if not notifier.enabled:
        return
    try:
        summary = drill_summary(report)
        if not report.get("ok"):
            await notifier.send(
                "recovery_drill_failed",
                "The SQLite recovery drill failed.",
                {
                    "errors": report.get("errors", []),
                    "backup": report.get("backup"),
                    "drill_summary": summary,
                },
            )
        if float(report.get("duration_ms", 0.0)) > 1000.0:
            await notifier.send(
                "slow_operation",
                "The SQLite recovery drill exceeded its threshold.",
                {
                    "operation": "recovery_drill",
                    "duration_ms": report.get("duration_ms"),
                    "drill_summary": summary,
                },
            )
    finally:
        await notifier.aclose()


def _run_drill() -> None:
    settings = Settings()
    report = run_recovery_drill(
        settings.state_db_path,
        backups_dir=settings.state_db_path.parent / "backups",
        ledger_secret=settings.l402_secret_key.get_secret_value(),
        ledger_previous_secrets=tuple(
            key
            for key in str(getattr(settings, "l402_previous_secret_keys", "") or "").split(",")
            if key
        ),
    )
    if settings.alert_webhook_url:
        try:
            asyncio.run(_send_drill_alerts(settings, report))
        except Exception:
            pass
    print(format_drill_report(report))
    if not report.get("ok"):
        raise SystemExit(1)


def _verify_or_exit(store: StateStore, settings: Settings) -> None:
    if store.verify_audit_chain():
        return
    notifier = AlertNotifier(settings.alert_webhook_url)
    if notifier.enabled:
        try:
            asyncio.run(
                notifier.send(
                    "audit_chain_invalid",
                    "The financial audit hash chain failed verification.",
                    {"database": settings.state_db_path.name, "source": "cli"},
                )
            )
        except Exception:
            pass
    print("Audit hash chain verification failed.", file=sys.stderr)
    raise SystemExit(2)


def _load_report() -> dict[str, Any]:
    settings = Settings()
    converter = SatsEurConverter(
        settings.fallback_btc_eur_rate,
        cache_ttl_seconds=settings.btc_eur_cache_seconds,
        timeout_seconds=settings.btc_eur_ticker_timeout_seconds,
    )
    snapshot = asyncio.run(converter.refresh())
    store = _store(settings)
    _verify_or_exit(store, settings)
    report = store.report(
        btc_eur_rate=snapshot.rate,
        rate_source=snapshot.source,
    )
    report["integrity"] = store.integrity_report()
    return report


def _rekey_ledger() -> None:
    settings = Settings()
    store = _store(settings)
    result = store.rekey_ledger()
    print(
        "Ledger re-keyed: "
        f"{result['rows']} ledger rows, {result['payment_rows']} payments, "
        f"{result['charge_rows']} prepaid charges (key id {result['key_id']})."
    )
    if not store.verify_audit_chain():
        print("Audit hash chain verification failed after re-keying.", file=sys.stderr)
        raise SystemExit(2)
    print("Audit hash chain: OK")


def _export_csv() -> None:
    settings = Settings()
    store = _store(settings)
    _verify_or_exit(store, settings)
    rows = store.ledger_export_rows()
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(["timestamp", "event_type", "endpoint", "sats", "btc_eur_rate", "eur_amount", "row_hash", "receipt_id"])
    for row in rows:
        writer.writerow(
            [
                row["timestamp"],
                row["event_type"],
                row["endpoint"],
                row["sats"],
                f"{row['btc_eur_rate']:.8f}",
                f"{row['eur_amount']:.8f}",
                row["row_hash"],
                row["receipt_id"],
            ]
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
        f"Collected cash : {report['collected_cash_sats']} sats (EUR {report['collected_cash_eur']:.4f}) "
        "single-use L402 + prepaid top-ups received"
    )
    print(
        f"Deferred rev.  : {report['deferred_revenue_sats']} sats (EUR {report['deferred_revenue_eur']:.4f}) "
        "outstanding prepaid top-ups (liability)"
    )
    print(
        f"Realized rev.  : {report['realized_revenue_sats']} sats (EUR {report['realized_revenue_eur']:.4f}) "
        "consumed prepaid calls + single-use L402"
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
    accounting = digest.get("accounting", {})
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
    print(
        f"Accounting     : collected cash {accounting.get('collected_cash_sats', 0)} sats "
        f"(EUR {accounting.get('collected_cash_eur', 0.0):.4f}) | deferred revenue "
        f"{accounting.get('deferred_revenue_sats', 0)} sats "
        f"(EUR {accounting.get('deferred_revenue_eur', 0.0):.4f}) | realized revenue "
        f"{accounting.get('realized_revenue_sats', 0)} sats "
        f"(EUR {accounting.get('realized_revenue_eur', 0.0):.4f})"
    )
    if goal["goal_exceeded"]:
        goal_text = f"EUR {goal['goal_eur']:.2f} self-sustenance goal reached; distance EUR 0.0000"
    else:
        goal_text = (
            f"distance EUR {goal['distance_to_goal_eur']:.4f} to EUR {goal['goal_eur']:.2f} "
            "self-sustenance goal"
        )
    print(f"Goal           : {goal_text}")
    integrity = report.get("integrity", {})
    print(
        f"Integrity      : last check {integrity.get('last_check_at') or 'never'} | "
        f"events {integrity.get('integrity_events', 0)} | "
        f"triggers {'ok' if integrity.get('triggers_intact') else 'MISSING'} | "
        f"revision age {integrity.get('revision_age_seconds')}s"
    )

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
    providers = digest.get("provider_distribution") or total.get("provider_distribution") or {}
    if providers:
        provider_parts = [
            f"{name}: {entry.get('payments', 0)} payments ({entry.get('payment_sats', 0)} sats), "
            f"{entry.get('invoices_created', 0)} invoices, {entry.get('fallbacks', 0)} fallbacks"
            for name, entry in sorted(providers.items())
        ]
        print(f"Providers      : {', '.join(provider_parts)}")
    else:
        print("Providers      : none yet")
    print(
        "Prepaid conc.  : "
        f"{concentration.get('active_macaroons', 0)} active macaroons, "
        f"largest share {concentration.get('largest_share_pct', 0.0):.2f}%, "
        f"{concentration.get('active_balance_sats', 0)} sats outstanding "
        f"({concentration.get('prepaid_active_liability_sats', 0)} sats active liability, "
        f"{concentration.get('prepaid_expired_breakage_sats', 0)} sats expired breakage)"
    )


def _format_config_error(exc: BaseException) -> str:
    """Return a safe configuration error message without secret values."""
    errors = getattr(exc, "errors", None)
    if callable(errors):
        try:
            messages: list[str] = []
            for item in errors():
                message = str(item.get("msg", "")).strip()
                if message.startswith("Value error, "):
                    message = message[len("Value error, ") :]
                if message:
                    messages.append(message)
            if messages:
                return "; ".join(dict.fromkeys(messages))
        except Exception:
            pass
    text = str(exc).strip()
    return text or type(exc).__name__


def check_prod_config() -> None:
    """Fail-closed live configuration pre-flight without printing secret values."""
    try:
        settings = Settings()
    except Exception as exc:
        print(_format_config_error(exc), file=sys.stderr)
        raise SystemExit(1) from None
    try:
        if settings.demo_mode:
            raise ValueError("DEMO_MODE must be false for a production configuration.")
        _validate_secret_value(
            settings.l402_secret_key.get_secret_value(), "L402_SECRET_KEY", allow_placeholder=False
        )
        _validate_secret_value(
            settings.renderer_internal_token.get_secret_value(),
            "RENDERER_INTERNAL_TOKEN",
            allow_placeholder=False,
        )
        if not settings.renderer_url:
            raise ValueError("RENDERER_URL is required for a production configuration.")
        provider = settings.lightning_provider
        if provider == "alby_nwc":
            nwc_url = settings.alby_nwc_url.get_secret_value().strip()
            if not nwc_url.startswith("nostr+walletconnect://"):
                raise ValueError("ALBY_NWC_URL must be a nostr+walletconnect:// connection string.")
        elif provider == "lnbits":
            if not settings.lnbits_url:
                raise ValueError("LNBITS_URL is required when LIGHTNING_PROVIDER=lnbits.")
            lnbits_key = settings.resolved_lnbits_key
            if not lnbits_key:
                raise ValueError(
                    "LNBITS_API_KEY or LNBITS_INVOICE_KEY is required when LIGHTNING_PROVIDER=lnbits."
                )
            _validate_secret_value(
                lnbits_key, "LNBITS_INVOICE_KEY or LNBITS_API_KEY", allow_placeholder=False
            )
        else:
            raise ValueError("LIGHTNING_PROVIDER must be alby_nwc or lnbits.")
    except Exception as exc:
        print(_format_config_error(exc), file=sys.stderr)
        raise SystemExit(1) from None
    print(
        json.dumps(
            {"ok": True, "mode": "live", "lightning_provider": provider},
            separators=(",", ":"),
        )
    )


_check_prod_config = check_prod_config


def _print_integrity() -> None:
    settings = Settings()
    store = _store(settings)
    report = store.run_integrity_check()
    print(f"Integrity check : {'OK' if report.get('ok') else 'FAILED'} ({report.get('reason')})")
    print(f"Last check      : {report.get('checked_at')}")
    print(f"Integrity events: {report.get('integrity_events', 0)}")
    print(f"Triggers        : {'intact' if report.get('triggers_intact') else 'MISSING/CHANGED'}")
    print(f"Revision        : present={report.get('revision_present')} age={report.get('revision_age_seconds')}s")
    if not report.get("ok"):
        raise SystemExit(2)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="python -m app.revenue", description="Show local revenue metrics.")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--digest", action="store_true", help="Show the last 24 hours and total digest.")
    group.add_argument("--export-csv", action="store_true", help="Export the hash-chained financial ledger as CSV.")
    group.add_argument("--verify", action="store_true", help="Verify the SHA-256 audit hash chain.")
    group.add_argument("--integrity", action="store_true", help="Show local ledger integrity status.")
    group.add_argument(
        "--reset-integrity-events",
        action="store_true",
        help="Clear integrity_events after investigation (requires --confirm).",
    )
    group.add_argument(
        "--rekey-ledger",
        action="store_true",
        help="Re-sign ledger rows, HMAC marker and revision with the current primary secret.",
    )
    group.add_argument("--drill", action="store_true", help="Restore the newest backup and verify it.")
    group.add_argument(
        "--check-prod-config",
        action="store_true",
        help="Validate live production settings without printing secrets (exit 0 or 1).",
    )
    parser.add_argument("--confirm", action="store_true", help="Required for --reset-integrity-events.")
    args = parser.parse_args(argv)
    if args.check_prod_config:
        check_prod_config()
    elif args.reset_integrity_events:
        if not args.confirm:
            print("--reset-integrity-events requires --confirm.", file=sys.stderr)
            raise SystemExit(2)
        settings = Settings()
        store = _store(settings)
        cleared = store.reset_integrity_events()
        print(f"Cleared {cleared} integrity_events row(s).")
        _verify_or_exit(store, settings)
        print("Audit hash chain: OK")
    elif args.export_csv:
        _export_csv()
    elif args.drill:
        _run_drill()
    elif args.rekey_ledger:
        _rekey_ledger()
    elif args.verify:
        settings = Settings()
        store = _store(settings)
        _verify_or_exit(store, settings)
        print("Audit hash chain: OK")
    elif args.integrity:
        _print_integrity()
    elif args.digest:
        _print_digest()
    else:
        _print_report()


if __name__ == "__main__":
    main()

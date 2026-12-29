"""Shared revenue accounting and goal helpers.

Collected cash, deferred revenue (unspent prepaid top-ups) and realized revenue
(single-use L402 plus consumed prepaid calls) are computed in one place so the
CLI, reports, digest, badge, landing page and milestone all use the same numbers.
"""

from __future__ import annotations

import sqlite3
import time
from pathlib import Path
from typing import Any

from .eur import SATS_PER_BTC, sats_to_eur

EUR_GOAL_EPSILON = 1e-9
GOAL_BASIS = "realized_revenue"


def goal_progress(goal_eur: float, realized_eur: float) -> tuple[bool, float]:
    """Return (goal_exceeded, distance_eur) on realized revenue only."""
    exceeded = realized_eur > goal_eur + EUR_GOAL_EPSILON
    distance = 0.0 if exceeded else round(max(0.0, goal_eur - realized_eur), 4)
    return exceeded, distance


def digest_block(
    counts: dict[str, int], revenue_sats: int, revenue_by_endpoint: dict[str, int], rate: float
) -> dict[str, Any]:
    """Build one 24-hour or total block for the local revenue digest."""
    total = int(revenue_sats)
    return {
        "free_calls": counts.get("free_call", 0),
        "challenges_402": counts.get("challenge_402", 0),
        "topup_invoices_created": counts.get("topup_invoice", 0),
        "topup_activations": counts.get("topup_activation", 0),
        "paid_calls": counts.get("paid_call", 0),
        "revenue_sats": total,
        "revenue_eur": round(sats_to_eur(total, rate), 4),
        "revenue_sats_by_endpoint": dict(revenue_by_endpoint),
        "revenue_share_by_endpoint": {
            endpoint: round((sats / total) * 100.0, 2) if total > 0 else 0.0
            for endpoint, sats in revenue_by_endpoint.items()
        },
    }


def build_revenue_digest(
    report: dict[str, Any],
    metric_totals: dict[str, int],
    events_24h: dict[str, int],
    revenue_24h_by_endpoint: dict[str, int],
    active_balance: int,
    expired_breakage: int,
    accounting: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compose the digest from report totals and rolling event rows."""
    funnel = report["conversion_funnel"]
    last_revenue = sum(revenue_24h_by_endpoint.values())
    total_block = {
        "free_calls": funnel["free_calls"],
        "challenges_402": funnel["challenges_402"],
        "topup_invoices_created": metric_totals.get("topup_invoice", 0),
        "topup_activations": funnel["prepaid_topup_activations"],
        "paid_calls": funnel["first_paid_calls"],
        "revenue_sats": report["total_sats"],
        "revenue_eur": report["total_eur"],
        "revenue_sats_by_endpoint": {
            endpoint: int(entry["sats"]) for endpoint, entry in report["per_endpoint"].items()
        },
        "revenue_share_by_endpoint": dict(report["revenue_share_by_endpoint"]),
    }
    provider_distribution = report.get("provider_distribution")
    if isinstance(provider_distribution, dict) and provider_distribution:
        total_block["provider_distribution"] = dict(provider_distribution)
    goal_exceeded = bool(report["goal_exceeded"])
    digest: dict[str, Any] = {
        "window_hours": 24,
        "last_24h": digest_block(
            events_24h, last_revenue, revenue_24h_by_endpoint, float(report["eur_rate"])
        ),
        "total": total_block,
        "goal": {
            "goal_eur": report["goal_eur"],
            "goal_purpose": report["goal_purpose"],
            "basis": GOAL_BASIS,
            "total_eur": report["realized_revenue_eur"],
            "collected_cash_eur": report["collected_cash_eur"],
            "distance_to_goal_eur": 0.0 if goal_exceeded else max(0.0, float(report["eur_remaining_to_goal"])),
            "goal_exceeded": goal_exceeded,
        },
        "prepaid_concentration": {
            **report["prepaid_concentration"],
            "active_balance_sats": active_balance,
            "prepaid_active_liability_sats": active_balance,
            "prepaid_expired_breakage_sats": expired_breakage,
        },
        "accounting": dict(accounting or {}),
    }
    if isinstance(provider_distribution, dict) and provider_distribution:
        digest["provider_distribution"] = dict(provider_distribution)
    return digest


def _table_columns(conn: sqlite3.Connection, table: str) -> set[str]:
    try:
        return {str(row[1]) for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}
    except sqlite3.Error:
        return set()


def compute_accounting(conn: sqlite3.Connection, rate: float, now: float) -> dict[str, Any]:
    """Compute cash collected, deferred liabilities and realized revenue.

    Deferred revenue is the cash-funded part of active prepaid balances plus
    funded escrow principal and unpaid marketplace maker earnings. Realized
    revenue is the exact residual of collected cash, so the balance equation
    ``collected_cash_sats == realized_revenue_sats + deferred_revenue_sats``
    holds for every committed database state.
    """
    rate_per_sat = float(rate) / SATS_PER_BTC
    payment_row = conn.execute(
        "SELECT COALESCE(SUM(amount_sats), 0), "
        "COALESCE(SUM(COALESCE(amount_eur, amount_sats * ?)), 0.0), "
        "COALESCE(SUM(CASE WHEN kind = 'single' THEN COALESCE(amount_eur, amount_sats * ?) ELSE 0.0 END), 0.0) "
        "FROM payments",
        (rate_per_sat, rate_per_sat),
    ).fetchone()
    charge_row = conn.execute(
        "SELECT COALESCE(SUM(COALESCE(c.eur_amount, c.amount_sats * ?)), 0.0), "
        "COALESCE(SUM(CASE WHEN m.realized_credit_sats > 0 THEN COALESCE(c.eur_amount, c.amount_sats * ?) ELSE 0.0 END), 0.0) "
        "FROM prepaid_charges c LEFT JOIN prepaid_macaroons m ON m.payment_id = c.payment_id",
        (rate_per_sat, rate_per_sat),
    ).fetchone()
    macaroon_columns = _table_columns(conn, "prepaid_macaroons")
    cash_deferred_expr = (
        "MAX(0, m.balance_sats - m.bonus_remaining_sats)"
        if "bonus_remaining_sats" in macaroon_columns
        else "m.balance_sats"
    )
    active_row = conn.execute(
        "SELECT COALESCE(SUM(CASE WHEN m.realized_credit_sats > 0 THEN "
        "MAX(0, m.balance_sats - MAX(0, m.realized_credit_sats - COALESCE(c.charged, 0))) "
        f"ELSE {cash_deferred_expr} END), 0) "
        "FROM prepaid_macaroons m LEFT JOIN ("
        "SELECT payment_id, SUM(amount_sats) AS charged FROM prepaid_charges GROUP BY payment_id "
        ") c ON c.payment_id = m.payment_id "
        "WHERE m.balance_sats > 0 AND (m.expires_at IS NULL OR m.expires_at >= ?)",
        (int(now),),
    ).fetchone()
    collected_sats = int(payment_row[0])
    collected_eur = float(payment_row[1])
    single_eur = float(payment_row[2])
    charge_eur = float(charge_row[0])
    excluded_eur = float(charge_row[1])
    prepaid_deferred_sats = int(active_row[0])
    escrow_deferred_sats = 0
    escrow_columns = _table_columns(conn, "escrows")
    if escrow_columns:
        funded_expr = "funded_sats" if "funded_sats" in escrow_columns else "amount_sats"
        try:
            escrow_row = conn.execute(
                f"SELECT COALESCE(SUM({funded_expr}), 0) FROM escrows "
                "WHERE status IN ('open', 'submitted')"
            ).fetchone()
            escrow_deferred_sats = int(escrow_row[0])
        except sqlite3.OperationalError:
            escrow_deferred_sats = 0
    marketplace_maker_sats = 0
    try:
        marketplace_row = conn.execute(
            "SELECT COALESCE(SUM(maker_sats), 0) FROM marketplace_calls"
        ).fetchone()
        marketplace_maker_sats = int(marketplace_row[0])
    except sqlite3.OperationalError:
        marketplace_maker_sats = 0
    deferred_sats = prepaid_deferred_sats + escrow_deferred_sats + marketplace_maker_sats
    realized_sats = collected_sats - deferred_sats
    effective_charge_eur = max(0.0, charge_eur - excluded_eur)
    realized_eur = single_eur + effective_charge_eur - sats_to_eur(marketplace_maker_sats, rate)
    return {
        "collected_cash_sats": collected_sats,
        "collected_cash_eur": round(collected_eur, 4),
        "deferred_revenue_sats": deferred_sats,
        "deferred_revenue_eur": round(sats_to_eur(deferred_sats, rate), 4),
        "realized_revenue_sats": realized_sats,
        "realized_revenue_eur": round(realized_eur, 4),
        "marketplace_maker_liability_sats": marketplace_maker_sats,
    }


def verify_accounting_invariant(
    source: sqlite3.Connection | str | Path | Any,
    rate: float | None = None,
    now: float | None = None,
) -> bool:
    """Return True when collected cash equals realized plus deferred revenue."""
    if isinstance(source, dict):
        collected = int(source.get("collected_cash_sats", 0))
        realized = int(source.get("realized_revenue_sats", 0))
        deferred = int(source.get("deferred_revenue_sats", 0))
        return 0 <= collected and realized >= 0 and deferred >= 0 and collected == realized + deferred
    if isinstance(source, sqlite3.Connection):
        conn = source
        close = False
        effective_rate = float(rate) if rate is not None else 75_000.0
        effective_now = float(now) if now is not None else time.time()
    elif callable(getattr(source, "_connect", None)):
        conn = source._connect()
        close = True
        effective_rate = float(rate) if rate is not None else float(getattr(source, "_fallback_rate", 75_000.0))
        effective_now = float(now) if now is not None else float(source._now())
    else:
        conn = sqlite3.connect(str(source))
        close = True
        effective_rate = float(rate) if rate is not None else 75_000.0
        effective_now = float(now) if now is not None else time.time()
    previous_factory = conn.row_factory
    conn.row_factory = sqlite3.Row
    try:
        accounting = compute_accounting(conn, effective_rate, effective_now)
        collected = int(accounting["collected_cash_sats"])
        realized = int(accounting["realized_revenue_sats"])
        deferred = int(accounting["deferred_revenue_sats"])
        if collected < 0 or realized < 0 or deferred < 0:
            return False
        if collected != realized + deferred:
            return False
        try:
            macaroon_bad = int(
                conn.execute(
                    "SELECT COUNT(*) FROM prepaid_macaroons WHERE balance_sats < 0 "
                    "OR bonus_remaining_sats < 0 OR bonus_remaining_sats > balance_sats "
                    "OR realized_credit_sats < 0"
                ).fetchone()[0]
            )
            if macaroon_bad:
                return False
        except sqlite3.OperationalError:
            pass
        try:
            escrow_bad = int(
                conn.execute(
                    "SELECT COUNT(*) FROM escrows WHERE funded_sats < 0 OR funded_sats > amount_sats"
                ).fetchone()[0]
            )
            if escrow_bad:
                return False
        except sqlite3.OperationalError:
            pass
        return True
    finally:
        conn.row_factory = previous_factory
        if close:
            conn.close()

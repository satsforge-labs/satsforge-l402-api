"""Shared revenue accounting and goal helpers.

Collected cash, deferred revenue (unspent prepaid top-ups) and realized revenue
(single-use L402 plus consumed prepaid calls) are computed in one place so the
CLI, reports, digest, badge, landing page and milestone all use the same numbers.
"""

from __future__ import annotations

import sqlite3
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


def compute_accounting(conn: sqlite3.Connection, rate: float, now: float) -> dict[str, Any]:
    """Split cash received, deferred prepaid liability and realized revenue in SQL.

    All totals use one grouped SQL aggregate per table, so reporting cost stays
    bounded by the database engine instead of looping over rows in Python.
    """
    rate_per_sat = float(rate) / SATS_PER_BTC
    payment_row = conn.execute(
        "SELECT COALESCE(SUM(amount_sats), 0) AS collected_sats, "
        "COALESCE(SUM(COALESCE(amount_eur, amount_sats * ?)), 0.0) AS collected_eur, "
        "COALESCE(SUM(CASE WHEN kind = 'single' THEN amount_sats ELSE 0 END), 0) AS single_sats, "
        "COALESCE(SUM(CASE WHEN kind = 'single' THEN COALESCE(amount_eur, amount_sats * ?) ELSE 0.0 END), 0.0) AS single_eur "
        "FROM payments",
        (rate_per_sat, rate_per_sat),
    ).fetchone()
    charge_row = conn.execute(
        "SELECT COALESCE(SUM(c.amount_sats), 0) AS charge_sats, "
        "COALESCE(SUM(COALESCE(c.eur_amount, c.amount_sats * ?)), 0.0) AS charge_eur, "
        "COALESCE(SUM(CASE WHEN m.realized_credit_sats > 0 THEN MIN(c.amount_sats, m.realized_credit_sats) ELSE 0 END), 0) AS excluded_sats, "
        "COALESCE(SUM(CASE WHEN m.realized_credit_sats > 0 THEN COALESCE(c.eur_amount, c.amount_sats * ?) ELSE 0.0 END), 0.0) AS excluded_eur "
        "FROM prepaid_charges c LEFT JOIN prepaid_macaroons m ON m.payment_id = c.payment_id",
        (rate_per_sat, rate_per_sat),
    ).fetchone()
    active_row = conn.execute(
        "SELECT COALESCE(SUM(CASE WHEN m.realized_credit_sats > 0 THEN "
        "MAX(0, m.balance_sats - MAX(0, m.realized_credit_sats - COALESCE(c.charged, 0))) "
        "ELSE m.balance_sats END), 0) AS outstanding "
        "FROM prepaid_macaroons m LEFT JOIN ("
        "SELECT payment_id, SUM(amount_sats) AS charged FROM prepaid_charges GROUP BY payment_id"
        ") c ON c.payment_id = m.payment_id "
        "WHERE m.balance_sats > 0 AND (m.expires_at IS NULL OR m.expires_at >= ?)",
        (int(now),),
    ).fetchone()
    collected_sats = int(payment_row["collected_sats"])
    collected_eur = float(payment_row["collected_eur"])
    single_sats = int(payment_row["single_sats"])
    single_eur = float(payment_row["single_eur"])
    charge_sats = int(charge_row["charge_sats"])
    charge_eur = float(charge_row["charge_eur"])
    excluded_sats = int(charge_row["excluded_sats"])
    excluded_eur = float(charge_row["excluded_eur"])
    deferred_sats = int(active_row["outstanding"])
    try:
        escrow_row = conn.execute(
            "SELECT COALESCE(SUM(amount_sats), 0) AS held FROM escrows "
            "WHERE status IN ('open', 'submitted')"
        ).fetchone()
        deferred_sats += int(escrow_row["held"])
    except sqlite3.OperationalError:
        pass
    marketplace_maker_sats = 0
    try:
        marketplace_row = conn.execute(
            "SELECT COALESCE(SUM(maker_sats), 0) AS maker_sats FROM marketplace_calls"
        ).fetchone()
        marketplace_maker_sats = int(marketplace_row["maker_sats"])
    except sqlite3.OperationalError:
        marketplace_maker_sats = 0
    # Marketplace calls are collected gross in payments/prepaid_charges; the maker share is a
    # liability, so only the platform fee counts as realized revenue. x402 single-call
    # overpayment credit is realized at issue, so spending it later is not revenue again.
    effective_charge_sats = max(0, charge_sats - excluded_sats)
    effective_charge_eur = max(0.0, charge_eur - excluded_eur)
    realized_sats = single_sats + effective_charge_sats - marketplace_maker_sats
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

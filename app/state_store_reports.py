"""StateStore mixin: Revenue and conversion-funnel reports.

Kept separate from the public StateStore facade so each area can be tested and
reviewed on its own without changing the database contract.
"""

from __future__ import annotations

import hmac
import json
import re
import time
from datetime import datetime, timezone
from .accounting import (
    build_revenue_digest,
    compute_accounting,
    goal_progress,
)
from .errors import StateStoreError
from .eur import SATS_PER_BTC, sats_to_eur
from .ledger import GENESIS_HASH
from .receipts import (
    _OBSERVATION_ROW_FIELDS,
    observation_row_hash,
    valid_observation_attestation_shape,
)
from .state_store_base import (
    GOAL_PURPOSE,
    _FUNNEL_ENDPOINTS,
    _PAID_ENDPOINTS,
)


class ReportsMixin:
    """Revenue and conversion-funnel reports."""

    # ------------------------------------------------------------------
    # Reporting
    # ------------------------------------------------------------------

    def funnel_report(self, *, btc_eur_rate: float | None = None, rate_source: str = "fallback") -> dict[str, Any]:
        """Anonymous daily and total conversion funnel. No IPs or personal data are stored."""
        started = time.perf_counter()
        rate = self._resolve_rate(btc_eur_rate)

        def read_metrics(conn: sqlite3.Connection) -> dict[str, dict[str, dict[str, int]]]:
            metrics: dict[str, dict[str, dict[str, int]]] = {}
            for row in conn.execute(
                "SELECT day, metric, endpoint, SUM(count) AS count FROM daily_metrics "
                "GROUP BY day, metric, endpoint"
            ):
                day = str(row["day"])
                bucket = metrics.setdefault(day, {})
                bucket.setdefault(str(row["metric"]), {})[str(row["endpoint"])] = int(row["count"])
            return metrics

        metrics = self._run_ephemeral("read daily metrics", read_metrics)

        def op(conn: sqlite3.Connection) -> dict[str, Any]:
            now = self._now()
            today_key = datetime.fromtimestamp(now, tz=timezone.utc).strftime("%Y-%m-%d")
            revenue_rows = conn.execute(
                "SELECT date(created_at, 'unixepoch') AS day, endpoint, "
                "COALESCE(SUM(amount_sats), 0) AS sats FROM payments GROUP BY day, endpoint"
            ).fetchall()
            revenue_by_day: dict[str, dict[str, int]] = {}
            revenue_total_by_endpoint: dict[str, int] = {}
            for row in revenue_rows:
                day = str(row["day"])
                endpoint = str(row["endpoint"])
                sats = int(row["sats"])
                revenue_by_day.setdefault(day, {})[endpoint] = sats
                revenue_total_by_endpoint[endpoint] = revenue_total_by_endpoint.get(endpoint, 0) + sats
            total_sats = self._total_sats_in_tx(conn)
            total_eur = sats_to_eur(total_sats, rate)
            accounting = compute_accounting(conn, rate, now)
            realized_eur = float(accounting["realized_revenue_eur"])
            goal_exceeded, distance_to_goal = goal_progress(self._goal_eur, realized_eur)

            def build_block(day: str | None) -> dict[str, Any]:
                day_metrics = metrics.get(day, {}) if day else {}

                def sum_metric(metric: str, endpoints: tuple[str, ...]) -> dict[str, int]:
                    if day:
                        source = day_metrics.get(metric, {})
                        return {endpoint: int(source.get(endpoint, 0)) for endpoint in endpoints}
                    totals: dict[str, int] = {endpoint: 0 for endpoint in endpoints}
                    for bucket in metrics.values():
                        for endpoint, count in bucket.get(metric, {}).items():
                            totals[endpoint] = totals.get(endpoint, 0) + int(count)
                    return totals

                def single_metric(metric: str) -> int:
                    if day:
                        values = day_metrics.get(metric, {})
                        return int(sum(values.values()))
                    return int(
                        sum(
                            int(count)
                            for bucket in metrics.values()
                            for count in bucket.get(metric, {}).values()
                        )
                    )

                if day:
                    revenue_map = {endpoint: int(revenue_by_day.get(day, {}).get(endpoint, 0)) for endpoint in _PAID_ENDPOINTS}
                else:
                    revenue_map = {
                        endpoint: int(revenue_total_by_endpoint.get(endpoint, 0)) for endpoint in _PAID_ENDPOINTS
                    }
                revenue_sats = sum(revenue_map.values())
                free_calls = sum_metric("free_call", _FUNNEL_ENDPOINTS)
                challenges = sum_metric("challenge_402", _PAID_ENDPOINTS)
                paid_calls = sum_metric("paid_call", _PAID_ENDPOINTS)
                paid_by_endpoint = {endpoint: int(paid_calls.get(endpoint, 0)) for endpoint in _FUNNEL_ENDPOINTS}
                calls_by_endpoint = {
                    endpoint: int(free_calls.get(endpoint, 0)) + int(paid_by_endpoint.get(endpoint, 0))
                    for endpoint in _FUNNEL_ENDPOINTS
                }
                return {
                    "free_calls": free_calls,
                    "challenges_402": challenges,
                    "topup_invoices_created": single_metric("topup_invoice"),
                    "topup_activations": single_metric("topup_activation"),
                    "paid_calls": paid_calls,
                    "calls_by_endpoint": calls_by_endpoint,
                    "challenges_by_endpoint": challenges,
                    "paid_by_endpoint": paid_by_endpoint,
                    "revenue_sats": revenue_sats,
                    "revenue_eur": round(sats_to_eur(revenue_sats, rate), 4),
                    "revenue_sats_by_endpoint": revenue_map,
                }

            today_block = build_block(today_key)
            today_block["date"] = today_key
            totals_block = build_block(None)
            daily = []
            for day in sorted(set(metrics) | set(revenue_by_day))[-90:]:
                block = build_block(day)
                block["date"] = day
                daily.append(block)
            revenue_per_endpoint = {
                endpoint: {
                    "sats": int(revenue_total_by_endpoint.get(endpoint, 0)),
                    "eur": round(sats_to_eur(int(revenue_total_by_endpoint.get(endpoint, 0)), rate), 4),
                }
                for endpoint in _PAID_ENDPOINTS
            }
            return {
                "goal_eur": self._goal_eur,
                "goal_purpose": GOAL_PURPOSE,
                "goal_basis": "realized_revenue",
                "goal_sats_equivalent": round((self._goal_eur * SATS_PER_BTC) / rate, 2),
                "goal_reached": goal_exceeded,
                "eur_rate": rate,
                "eur_rate_source": rate_source,
                "total_sats": total_sats,
                "total_eur": round(total_eur, 4),
                "collected_cash_sats": accounting["collected_cash_sats"],
                "collected_cash_eur": accounting["collected_cash_eur"],
                "deferred_revenue_sats": accounting["deferred_revenue_sats"],
                "deferred_revenue_eur": accounting["deferred_revenue_eur"],
                "realized_revenue_sats": accounting["realized_revenue_sats"],
                "realized_revenue_eur": accounting["realized_revenue_eur"],
                "marketplace_maker_liability_sats": accounting.get("marketplace_maker_liability_sats", 0),
                "distance_to_goal_eur": distance_to_goal,
                "revenue_per_endpoint": revenue_per_endpoint,
                "calls_by_endpoint": totals_block["calls_by_endpoint"],
                "challenges_by_endpoint": totals_block["challenges_by_endpoint"],
                "paid_by_endpoint": totals_block["paid_by_endpoint"],
                "today": today_block,
                "totals": totals_block,
                "daily": daily,
            }

        result = self._run("build the conversion funnel", op)
        self._note_timing("funnel_report", time.perf_counter() - started)
        return result

    def report(self, *, btc_eur_rate: float | None = None, rate_source: str = "fallback") -> dict[str, Any]:
        """Build a read-only summary of revenue, prepaid balances and usage."""
        rate = self._resolve_rate(btc_eur_rate)

        def read_ephemeral(conn: sqlite3.Connection) -> dict[str, Any]:
            now = self._now()
            free_used = int(
                conn.execute(
                    "SELECT COUNT(*) AS count FROM free_calls WHERE status = 'used' AND used_at > ?",
                    (now - float(self._free_window_seconds),),
                ).fetchone()["count"]
            )
            metric_totals: dict[str, int] = {}
            for row in conn.execute(
                "SELECT metric, COALESCE(SUM(count), 0) AS n FROM daily_metrics GROUP BY metric"
            ):
                metric_totals[str(row["metric"])] = int(row["n"])
            cutoff_24h = now - 86_400.0
            events_24h: dict[str, int] = {}
            for row in conn.execute(
                "SELECT metric, COUNT(*) AS n FROM metric_events WHERE created_at > ? GROUP BY metric",
                (cutoff_24h,),
            ):
                events_24h[str(row["metric"])] = int(row["n"])
            provider_metrics: dict[str, dict[str, int]] = {}
            for row in conn.execute(
                "SELECT metric, endpoint, COALESCE(SUM(count), 0) AS n FROM daily_metrics "
                "WHERE metric IN ('provider_invoice', 'provider_fallback') "
                "GROUP BY metric, endpoint"
            ):
                label = str(row["endpoint"] or "unknown") or "unknown"
                entry = provider_metrics.setdefault(label, {})
                field = "invoices_created" if str(row["metric"]) == "provider_invoice" else "fallbacks"
                entry[field] = int(row["n"])
            return {
                "free_used": free_used,
                "metric_totals": metric_totals,
                "events_24h": events_24h,
                "provider_metrics": provider_metrics,
            }

        ephemeral = self._run_ephemeral("read ephemeral metrics", read_ephemeral)

        def op(conn: sqlite3.Connection) -> dict[str, Any]:
            now = self._now()
            total = self._total_sats_in_tx(conn)
            total_eur = sats_to_eur(total, rate)
            payments = int(conn.execute("SELECT COUNT(*) AS count FROM payments").fetchone()["count"])
            per_endpoint: dict[str, dict[str, Any]] = {}
            for row in conn.execute(
                "SELECT endpoint, COUNT(*) AS payments, COALESCE(SUM(amount_sats), 0) AS sats "
                "FROM payments GROUP BY endpoint ORDER BY endpoint"
            ):
                sats = int(row["sats"])
                per_endpoint[str(row["endpoint"])] = {
                    "payments": int(row["payments"]),
                    "sats": sats,
                    "eur": round(sats_to_eur(sats, rate), 4),
                }
            prepaid = conn.execute(
                "SELECT COUNT(*) AS macaroons, COALESCE(SUM(balance_sats), 0) AS outstanding "
                "FROM prepaid_macaroons"
            ).fetchone()
            charges = conn.execute(
                "SELECT COUNT(*) AS charges, COALESCE(SUM(amount_sats), 0) AS sats FROM prepaid_charges"
            ).fetchone()
            spent_tokens = int(
                conn.execute("SELECT COUNT(*) AS count FROM tokens WHERE status = 'spent'").fetchone()["count"]
            )
            free_used = int(ephemeral["free_used"])
            outstanding_sats = int(prepaid["outstanding"])
            accounting = compute_accounting(conn, rate, now)
            realized_eur = float(accounting["realized_revenue_eur"])
            goal_exceeded, distance_to_goal = goal_progress(self._goal_eur, realized_eur)
            metric_totals: dict[str, int] = dict(ephemeral["metric_totals"])
            provider_distribution: dict[str, dict[str, int]] = {}

            def provider_entry(label: str) -> dict[str, int]:
                clean = (label or "").strip() or "unknown"
                return provider_distribution.setdefault(
                    clean,
                    {
                        "payments": 0,
                        "payment_sats": 0,
                        "spent_tokens": 0,
                        "prepaid_macaroons": 0,
                        "prepaid_outstanding_sats": 0,
                        "invoices_created": 0,
                        "fallbacks": 0,
                    },
                )

            for row in conn.execute(
                "SELECT provider, COUNT(*) AS n, COALESCE(SUM(amount_sats), 0) AS sats "
                "FROM payments GROUP BY provider"
            ):
                entry = provider_entry(str(row["provider"] or ""))
                entry["payments"] = int(row["n"])
                entry["payment_sats"] = int(row["sats"])
            for row in conn.execute(
                "SELECT provider, COUNT(*) AS n FROM tokens WHERE status = 'spent' GROUP BY provider"
            ):
                entry = provider_entry(str(row["provider"] or ""))
                entry["spent_tokens"] = int(row["n"])
            for row in conn.execute(
                "SELECT provider, COUNT(*) AS n, COALESCE(SUM(balance_sats), 0) AS sats "
                "FROM prepaid_macaroons GROUP BY provider"
            ):
                entry = provider_entry(str(row["provider"] or ""))
                entry["prepaid_macaroons"] = int(row["n"])
                entry["prepaid_outstanding_sats"] = int(row["sats"])
            for label, metrics_entry in ephemeral["provider_metrics"].items():
                entry = provider_entry(label)
                entry["invoices_created"] = int(metrics_entry.get("invoices_created", 0))
                entry["fallbacks"] = int(metrics_entry.get("fallbacks", 0))
            free_total = metric_totals.get("free_call", 0)
            challenges_total = metric_totals.get("challenge_402", 0)
            paid_total = metric_totals.get("paid_call", 0)
            topup_5000 = int(
                conn.execute(
                    "SELECT COUNT(*) AS n FROM payments WHERE kind = 'prepaid_topup' AND amount_sats = 5000"
                ).fetchone()["n"]
            )
            topup_total = metric_totals.get("topup_activation", 0) or topup_5000

            def pct(next_value: int, previous_value: int) -> float:
                if previous_value <= 0:
                    return 0.0
                return round((next_value / previous_value) * 100.0, 2)

            conversion_funnel = {
                "free_calls": free_total,
                "challenges_402": challenges_total,
                "first_paid_calls": paid_total,
                "prepaid_topup_activations": topup_total,
                "prepaid_topup_5000_sats": topup_5000,
                "free_to_402_pct": pct(challenges_total, free_total),
                "402_to_paid_pct": pct(paid_total, challenges_total),
                "paid_to_topup_pct": pct(topup_5000, paid_total),
            }
            revenue_share_by_endpoint = {
                endpoint: (round((int(entry["sats"]) / total * 100.0), 2) if total > 0 else 0.0)
                for endpoint, entry in per_endpoint.items()
            }
            balance_rows = conn.execute(
                "SELECT balance_sats FROM prepaid_macaroons "
                "WHERE balance_sats > 0 AND (expires_at IS NULL OR expires_at >= ?)",
                (int(now),),
            ).fetchall()
            active_macaroons = len(balance_rows)
            active_balance = sum(int(row["balance_sats"]) for row in balance_rows)
            largest_balance = max((int(row["balance_sats"]) for row in balance_rows), default=0)
            expired_row = conn.execute(
                "SELECT COUNT(*) AS n, COALESCE(SUM(balance_sats), 0) AS sats FROM prepaid_macaroons "
                "WHERE balance_sats > 0 AND expires_at IS NOT NULL AND expires_at < ?",
                (int(now),),
            ).fetchone()
            expired_breakage = int(expired_row["sats"])
            prepaid_concentration = {
                "active_macaroons": active_macaroons,
                "largest_share_pct": round((largest_balance / active_balance) * 100.0, 2) if active_balance > 0 else 0.0,
            }
            cutoff_24h = now - 86_400.0
            events_24h: dict[str, int] = dict(ephemeral["events_24h"])
            revenue_24h_by_endpoint: dict[str, int] = {}
            for row in conn.execute(
                "SELECT endpoint, COALESCE(SUM(amount_sats), 0) AS sats FROM payments "
                "WHERE created_at > ? GROUP BY endpoint ORDER BY endpoint",
                (cutoff_24h,),
            ):
                revenue_24h_by_endpoint[str(row["endpoint"])] = int(row["sats"])
            report: dict[str, Any] = {
                "database": str(self._db_path),
                "payments": payments,
                "total_sats": total,
                "total_eur": round(total_eur, 4),
                "eur_rate": rate,
                "eur_rate_source": rate_source,
                "goal_eur": self._goal_eur,
                "goal_purpose": GOAL_PURPOSE,
                "goal_basis": "realized_revenue",
                "goal_sats_equivalent": round((self._goal_eur * SATS_PER_BTC) / rate, 2),
                "goal_exceeded": goal_exceeded,
                "eur_remaining_to_goal": distance_to_goal,
                "per_endpoint": per_endpoint,
                "single_use_tokens_spent": spent_tokens,
                "collected_cash_sats": accounting["collected_cash_sats"],
                "collected_cash_eur": accounting["collected_cash_eur"],
                "deferred_revenue_sats": accounting["deferred_revenue_sats"],
                "deferred_revenue_eur": accounting["deferred_revenue_eur"],
                "realized_revenue_sats": accounting["realized_revenue_sats"],
                "realized_revenue_eur": accounting["realized_revenue_eur"],
                "marketplace_maker_liability_sats": accounting.get("marketplace_maker_liability_sats", 0),
                "prepaid_macaroons": int(prepaid["macaroons"]),
                "prepaid_outstanding_sats": outstanding_sats,
                "prepaid_outstanding_eur": round(sats_to_eur(outstanding_sats, rate), 4),
                "prepaid_active_liability_sats": active_balance,
                "prepaid_active_liability_eur": round(sats_to_eur(active_balance, rate), 4),
                "prepaid_expired_breakage_sats": expired_breakage,
                "prepaid_expired_breakage_eur": round(sats_to_eur(expired_breakage, rate), 4),
                "prepaid_expired_macaroons": int(expired_row["n"]),
                "prepaid_charges": int(charges["charges"]),
                "prepaid_charged_sats": int(charges["sats"]),
                "free_calls_last_24h": free_used,
                "conversion_funnel": conversion_funnel,
                "revenue_share_by_endpoint": revenue_share_by_endpoint,
                "prepaid_concentration": prepaid_concentration,
                "provider_distribution": dict(sorted(provider_distribution.items())),
            }
            report["digest"] = build_revenue_digest(
                report=report,
                metric_totals=metric_totals,
                events_24h=events_24h,
                revenue_24h_by_endpoint=revenue_24h_by_endpoint,
                active_balance=active_balance,
                expired_breakage=expired_breakage,
                accounting=accounting,
            )
            return report

        return self._run("build the revenue report", op)

    # ------------------------------------------------------------------
    # Append-only observation attestation ledger and consumption bindings
    # ------------------------------------------------------------------

    def _append_observation_attestation_in_tx(
        self, conn: sqlite3.Connection, attestation: dict[str, Any]
    ) -> dict[str, Any]:
        if not valid_observation_attestation_shape(attestation):
            raise StateStoreError("Invalid observation attestation shape.")
        fields = {name: attestation.get(name) for name in _OBSERVATION_ROW_FIELDS}
        last = conn.execute(
            "SELECT row_hash FROM observation_attestations ORDER BY id DESC LIMIT 1"
        ).fetchone()
        prev_hash = str(last["row_hash"]) if last is not None else GENESIS_HASH
        row_hash = observation_row_hash(prev_hash, fields, self._ledger_key)
        columns = (
            *fields.keys(),
            "prev_hash",
            "row_hash",
        )
        placeholders = ", ".join("?" for _ in columns)
        values = [fields[name] for name in fields] + [prev_hash, row_hash]
        conn.execute(
            f"INSERT INTO observation_attestations({', '.join(columns)}) VALUES({placeholders})",
            values,
        )
        return {**fields, "prev_hash": prev_hash, "row_hash": row_hash}

    def record_observation_attestation(
        self, attestation: dict[str, Any]
    ) -> dict[str, Any]:
        """Append one signed observation attestation under BEGIN IMMEDIATE."""
        def op(conn: sqlite3.Connection) -> dict[str, Any]:
            with self._write_transaction(conn):
                row = self._append_observation_attestation_in_tx(conn, attestation)
                self._bump_mutation()
                return row

        return self._run("record observation attestation", op)

    def get_observation_attestation(self, attestation_id: str) -> dict[str, Any] | None:
        """Return one stored observation attestation row, or None."""
        def op(conn: sqlite3.Connection) -> dict[str, Any] | None:
            row = conn.execute(
                "SELECT * FROM observation_attestations WHERE attestation_id = ?",
                (str(attestation_id),),
            ).fetchone()
            return dict(row) if row is not None else None

        return self._run("read observation attestation", op)

    def verify_observation_chain(self) -> bool:
        """Recompute every HMAC and link of the append-only attestation chain."""
        def op(conn: sqlite3.Connection) -> bool:
            rows = conn.execute(
                "SELECT * FROM observation_attestations ORDER BY id ASC"
            ).fetchall()
            prev_hash = GENESIS_HASH
            for row in rows:
                values = dict(row)
                if str(values.get("prev_hash") or "") != prev_hash:
                    return False
                expected = observation_row_hash(prev_hash, values, self._ledger_key)
                if not hmac.compare_digest(expected, str(values.get("row_hash") or "")):
                    return False
                prev_hash = str(values["row_hash"])
            return True

        return self._run("verify observation attestation chain", op)

    def list_observation_attestations(
        self,
        *,
        limit: int = 50,
        before: str | None = None,
        endpoint: str | None = None,
        domain_commitment: str | None = None,
    ) -> dict[str, Any]:
        """Return a public newest-first page of attestation commitments and hashes."""
        bounded_limit = max(1, min(200, int(limit)))

        def op(conn: sqlite3.Connection) -> dict[str, Any]:
            clauses: list[str] = []
            params: list[Any] = []
            if endpoint:
                clauses.append("endpoint = ?")
                params.append(str(endpoint))
            if domain_commitment:
                clauses.append("domain_commitment = ?")
                params.append(str(domain_commitment))
            if before:
                cursor_text = str(before).strip()
                if re.fullmatch(r"[0-9a-f]{16}", cursor_text):
                    cursor_row = conn.execute(
                        "SELECT id FROM observation_attestations WHERE attestation_id = ?",
                        (cursor_text,),
                    ).fetchone()
                    if cursor_row is None:
                        return {
                            "attestations": [],
                            "items": [],
                            "count": 0,
                            "limit": bounded_limit,
                            "next_before": None,
                            "has_more": False,
                        }
                    clauses.append("id < ?")
                    params.append(int(cursor_row["id"]))
                elif cursor_text.isdigit():
                    clauses.append("id < ?")
                    params.append(int(cursor_text))
                else:
                    clauses.append("fetched_at_utc < ?")
                    params.append(cursor_text)
            where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
            rows = conn.execute(
                f"SELECT * FROM observation_attestations{where} ORDER BY id DESC LIMIT ?",
                (*params, bounded_limit + 1),
            ).fetchall()
            has_more = len(rows) > bounded_limit
            page: list[dict[str, Any]] = []
            for row in rows[:bounded_limit]:
                item = dict(row)
                item.pop("id", None)
                page.append(item)
            next_before = (
                str(page[-1]["attestation_id"]) if has_more and page else None
            )
            return {
                "attestations": page,
                "items": page,
                "count": len(page),
                "limit": bounded_limit,
                "next_before": next_before,
                "has_more": has_more,
            }

        return self._run("list observation attestations", op)

    def consume_attestation(
        self, *, attestation_id: str, scope: str, consumer_ref: str
    ) -> dict[str, Any]:
        """Bind one attestation id to exactly one scope and consumer under BEGIN IMMEDIATE."""
        normalized_scope = str(scope or "").strip()
        normalized_ref = str(consumer_ref or "").strip()
        if not attestation_id or not normalized_scope or not normalized_ref:
            return {"ok": False, "error": "invalid_consumption"}
        now = self._now()

        def op(conn: sqlite3.Connection) -> dict[str, Any]:
            with self._write_transaction(conn):
                existing = conn.execute(
                    "SELECT scope, consumer_ref FROM attestation_consumptions WHERE attestation_id = ?",
                    (str(attestation_id),),
                ).fetchone()
                if existing is not None:
                    if (
                        str(existing["scope"]) == normalized_scope
                        and str(existing["consumer_ref"]) == normalized_ref
                    ):
                        return {"ok": True, "already_bound": True}
                    return {"ok": False, "error": "attestation_already_bound"}
                try:
                    conn.execute(
                        "INSERT INTO attestation_consumptions(attestation_id, scope, consumer_ref, bound_at) "
                        "VALUES (?, ?, ?, ?)",
                        (str(attestation_id), normalized_scope, normalized_ref, now),
                    )
                except sqlite3.IntegrityError:
                    return {"ok": False, "error": "attestation_already_bound"}
                return {"ok": True, "already_bound": False}

        result = self._run("consume observation attestation", op)
        if result.get("ok") and not result.get("already_bound"):
            self._bump_mutation()
        return result

    def release_attestation_consumption(
        self, *, attestation_id: str, scope: str, consumer_ref: str
    ) -> dict[str, Any]:
        """Release a consumption binding created by a failed resolution."""
        def op(conn: sqlite3.Connection) -> dict[str, Any]:
            with self._write_transaction(conn):
                cursor = conn.execute(
                    "DELETE FROM attestation_consumptions WHERE attestation_id = ? "
                    "AND scope = ? AND consumer_ref = ?",
                    (str(attestation_id), str(scope), str(consumer_ref)),
                )
                return {"ok": True, "removed": int(cursor.rowcount or 0)}

        result = self._run("release observation attestation consumption", op)
        if int(result.get("removed") or 0) > 0:
            self._bump_mutation()
        return result

    def record_chained_observation_attestation(
        self,
        attestation: dict[str, Any],
        *,
        parent_attestation_id: str,
        scope: str = "attestation_diff",
    ) -> dict[str, Any]:
        """Atomically consume a parent attestation and append its chained child."""
        now = self._now()
        parent_id = str(parent_attestation_id)
        child_id = str(attestation.get("attestation_id") or "")

        def op(conn: sqlite3.Connection) -> dict[str, Any]:
            with self._write_transaction(conn):
                parent_row = conn.execute(
                    "SELECT 1 FROM observation_attestations WHERE attestation_id = ?",
                    (parent_id,),
                ).fetchone()
                if parent_row is None:
                    return {"ok": False, "error": "attestation_not_found"}
                consumed = conn.execute(
                    "SELECT scope, consumer_ref FROM attestation_consumptions WHERE attestation_id = ?",
                    (parent_id,),
                ).fetchone()
                if consumed is not None:
                    return {"ok": False, "error": "attestation_already_bound"}
                try:
                    conn.execute(
                        "INSERT INTO attestation_consumptions(attestation_id, scope, consumer_ref, bound_at) "
                        "VALUES (?, ?, ?, ?)",
                        (parent_id, str(scope), child_id, now),
                    )
                except sqlite3.IntegrityError:
                    return {"ok": False, "error": "attestation_already_bound"}
                row = self._append_observation_attestation_in_tx(conn, attestation)
                self._bump_mutation()
                return {"ok": True, "row": row}

        return self._run("record chained observation attestation", op)

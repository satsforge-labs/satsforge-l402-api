"""StateStore mixin: Revenue helpers, single-use tokens, prepaid balances and the free tier.

Kept separate from the public StateStore facade so each area can be tested and
reviewed on its own without changing the database contract.
"""

from __future__ import annotations

import json
import math
import uuid
from datetime import datetime, timezone
from .accounting import compute_accounting, goal_progress
from .catalog import (
    PREPAID_DELEGATE_FEE_SATS,
    PREPAID_DELEGATE_PATH,
    TOPUP_PATH,
    topup_credited_sats,
)
from .errors import StateStoreError
from .eur import sats_to_eur
from .http_guards import (
    hash_request_fingerprint,
    hash_target_domain,
    normalize_network_ip,
)
from .state_store_base import (
    FREE_FINGERPRINT_COOLDOWN_SECONDS,
    FREE_FINGERPRINT_LIMIT_PER_MINUTE,
    FreeCallReservation,
    FreeCallResult,
    FreeQuota,
    IN_FLIGHT_TTL_SECONDS as _BASE_IN_FLIGHT_TTL_SECONDS,
    PrepaidActivation,
    PrepaidChargeResult,
    PrepaidReservation,
    SettlementResult,
    logger,
)

# Token reservations and prepaid holds must outlive the longest request (endpoint
# timeout plus the 60-second prepaid wait loop).
IN_FLIGHT_TTL_SECONDS = max(150.0, float(_BASE_IN_FLIGHT_TTL_SECONDS))


class PaymentsMixin:
    """Revenue helpers, single-use tokens, prepaid balances and the free tier."""

    # ------------------------------------------------------------------
    # Revenue and milestone helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _total_sats_in_tx(conn: sqlite3.Connection) -> int:
        row = conn.execute("SELECT COALESCE(SUM(amount_sats), 0) AS total FROM payments").fetchone()
        return int(row["total"])

    @staticmethod
    def _increment_metric_in_ephemeral_tx(
        conn: sqlite3.Connection, metric: str, endpoint: str, now: float
    ) -> None:
        day = datetime.fromtimestamp(now, tz=timezone.utc).strftime("%Y-%m-%d")
        endpoint = endpoint or ""
        conn.execute(
            "INSERT INTO daily_metrics(day, metric, endpoint, count) VALUES(?, ?, ?, 1) "
            "ON CONFLICT(day, metric, endpoint) DO UPDATE SET count = count + 1",
            (day, metric, endpoint),
        )
        conn.execute(
            "INSERT INTO metric_events(created_at, metric, endpoint) VALUES(?, ?, ?)",
            (now, metric, endpoint),
        )

    def _record_metric_ephemeral(self, metric: str, endpoint: str, now: float | None = None) -> None:
        """Write one metric row to ephemeral.db, outside any financial transaction."""
        moment = self._now() if now is None else float(now)

        def op(conn: sqlite3.Connection) -> None:
            with self._write_transaction(conn):
                self._increment_metric_in_ephemeral_tx(conn, metric, endpoint, moment)

        self._run_ephemeral("record a metric", op)

    def _record_metric_safely(self, metric: str, endpoint: str, now: float | None = None) -> None:
        try:
            self._record_metric_ephemeral(metric, endpoint, now)
        except StateStoreError as exc:
            logger.warning("Could not record the %s metric after commit: %s", metric, exc)

    def record_metric(self, metric: str, endpoint: str = "") -> None:
        """Increment one anonymous daily counter (no IP or personal data)."""
        self._record_metric_ephemeral(metric, endpoint, self._now())
        self._bump_mutation()

    def _apply_milestone_in_tx(self, conn: sqlite3.Connection, btc_eur_rate: float) -> tuple[int, float, bool]:
        """Compare realized EUR revenue to the goal and persist the one-time milestone flag.

        Only single-use L402 payments and consumed prepaid calls count. Unspent prepaid
        top-ups are deferred revenue (a liability), so they never trigger the milestone.
        """
        accounting = compute_accounting(conn, btc_eur_rate, self._now())
        realized_sats = int(accounting["realized_revenue_sats"])
        realized_eur = float(accounting["realized_revenue_eur"])
        exceeded, _ = goal_progress(self._goal_eur, realized_eur)
        row = conn.execute("SELECT value FROM meta WHERE key = 'milestone_announced'").fetchone()
        announced = row is not None and row["value"] == "1"
        milestone_now = False
        if not announced and exceeded:
            conn.execute(
                "INSERT INTO meta(key, value) VALUES('milestone_announced', '1') "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value"
            )
            milestone_now = True
        return realized_sats, realized_eur, milestone_now

    def _log_milestone(self, total_sats: int, total_eur: float, btc_eur_rate: float) -> None:
        logger.warning(
            "REVENUE MILESTONE REACHED: total %d sats (EUR %.4f at %.2f EUR/BTC) exceeds the EUR %.2f goal (%s).",
            total_sats,
            total_eur,
            btc_eur_rate,
            self._goal_eur,
            self._goal_label,
        )

    @property
    def total_sats(self) -> int:
        return self._run("read the total revenue", lambda conn: self._total_sats_in_tx(conn))

    @property
    def payment_count(self) -> int:
        def op(conn: sqlite3.Connection) -> int:
            row = conn.execute("SELECT COUNT(*) AS count FROM payments").fetchone()
            return int(row["count"])

        return self._run("count the payments", op)

    def is_consumed(self, payment_id: str) -> bool:
        """Return True when a single-use token has been spent."""
        def op(conn: sqlite3.Connection) -> bool:
            row = conn.execute(
                "SELECT 1 FROM tokens WHERE payment_id = ? AND status = 'spent'",
                (payment_id,),
            ).fetchone()
            return row is not None

        return self._run("read the token state", op)

    # ------------------------------------------------------------------
    # Single-use tokens: reserve -> settle after HTTP 2xx, or release
    # ------------------------------------------------------------------

    def reserve_token(
        self,
        *,
        payment_id: str,
        payment_hash: str,
        endpoint: str,
        amount_sats: int,
        provider: str,
    ) -> str:
        """Lock a single-use token for one in-flight request.

        Returns "reserved", "already_used" or "in_flight".
        """
        def op(conn: sqlite3.Connection) -> str:
            now = self._now()
            with self._write_transaction(conn):
                conn.execute(
                    "DELETE FROM tokens WHERE status = 'pending' AND created_at <= ?",
                    (now - IN_FLIGHT_TTL_SECONDS,),
                )
                row = conn.execute(
                    "SELECT status FROM tokens WHERE payment_id = ?",
                    (payment_id,),
                ).fetchone()
                if row is not None:
                    return "already_used" if row["status"] == "spent" else "in_flight"
                challenge = conn.execute(
                    "SELECT provider FROM challenges WHERE payment_id = ?",
                    (payment_id,),
                ).fetchone()
                actual_provider = (
                    str(challenge["provider"])
                    if challenge is not None and str(challenge["provider"] or "").strip()
                    else provider
                )
                conn.execute(
                    "INSERT INTO tokens(payment_id, payment_hash, endpoint, amount_sats, provider, "
                    "status, created_at, settled_at) VALUES(?, ?, ?, ?, ?, 'pending', ?, NULL)",
                    (payment_id, payment_hash, endpoint, int(amount_sats), actual_provider, now),
                )
                return "reserved"

        return self._run("reserve the payment token", op)

    def _record_paid_network_address_in_tx(
        self,
        conn: sqlite3.Connection,
        client_ip: str,
        now: float,
        provider: str = "",
    ) -> None:
        if str(provider or "").strip().lower() == "demo":
            return
        raw = str(client_ip or "").strip()
        network = normalize_network_ip(raw) or raw
        if not network:
            return
        conn.execute(
            "DELETE FROM paid_networks WHERE last_paid_at <= ?",
            (float(now) - float(self._paid_network_retention_seconds),),
        )
        conn.execute(
            "INSERT INTO paid_networks(network, first_paid_at, last_paid_at, settled_payments) "
            "VALUES(?, ?, ?, 1) ON CONFLICT(network) DO UPDATE SET "
            "last_paid_at = excluded.last_paid_at, "
            "settled_payments = paid_networks.settled_payments + 1",
            (network, now, now),
        )

    def _record_paid_network_in_tx(
        self, conn: sqlite3.Connection, payment_id: str, now: float, provider: str = ""
    ) -> None:
        challenge = conn.execute(
            "SELECT network, client_ip, provider FROM challenges WHERE payment_id = ?",
            (payment_id,),
        ).fetchone()
        if challenge is None:
            return
        if (
            str(provider or "").strip().lower() == "demo"
            or str(challenge["provider"] or "").strip().lower() == "demo"
        ):
            return
        address = (
            str(challenge["network"] or "").strip()
            or str(challenge["client_ip"] or "").strip()
        )
        if not address:
            return
        self._record_paid_network_address_in_tx(
            conn,
            address,
            now,
            provider or str(challenge["provider"] or ""),
        )

    def settle_token(
        self,
        payment_id: str,
        *,
        btc_eur_rate: float | None = None,
        receipt: dict[str, Any] | None = None,
        charged_sats: int | None = None,
        marketplace: dict[str, Any] | None = None,
        refund: dict[str, Any] | None = None,
    ) -> SettlementResult | None:
        """Mark a reserved token as spent and book the payment exactly once.

        A partial pro-rata charge books the unused part of the single-use token
        as prepaid balance in the same transaction, so no paid credit is lost.
        """
        rate = self._resolve_rate(btc_eur_rate)
        settled_endpoint = ""

        def op(conn: sqlite3.Connection) -> SettlementResult | None:
            now = self._now()
            with self._write_transaction(conn):
                row = conn.execute(
                    "SELECT payment_hash, endpoint, amount_sats, provider, status "
                    "FROM tokens WHERE payment_id = ?",
                    (payment_id,),
                ).fetchone()
                if row is None or row["status"] != "pending":
                    return None
                conn.execute(
                    "UPDATE tokens SET status = 'spent', settled_at = ? "
                    "WHERE payment_id = ? AND status = 'pending'",
                    (now, payment_id),
                )
                nonlocal settled_endpoint
                reserved_sats = int(row["amount_sats"])
                amount_sats = reserved_sats if charged_sats is None else int(charged_sats)
                if amount_sats <= 0 or amount_sats > reserved_sats:
                    raise StateStoreError("Charged amount exceeds the reserved token amount.")
                expected_refund = reserved_sats - amount_sats
                refund_sats = 0
                if refund is not None:
                    if not isinstance(refund, dict):
                        raise StateStoreError("Refund macaroon metadata is invalid.")
                    try:
                        refund_amount = int(refund["amount_sats"])
                        refund_balance = int(refund["balance_sats"])
                    except (KeyError, TypeError, ValueError) as exc:
                        raise StateStoreError("Refund macaroon metadata is invalid.") from exc
                    if (
                        refund_amount < 0
                        or refund_amount != refund_balance
                        or refund_amount != expected_refund
                    ):
                        raise StateStoreError(
                            "Refund amount must equal the reserved amount minus the charge."
                        )
                    refund_sats = refund_amount
                elif expected_refund > 0:
                    raise StateStoreError(
                        "Partial settlement requires a prepaid refund macaroon."
                    )
                endpoint = str(row["endpoint"])
                settled_endpoint = endpoint
                amount_eur = sats_to_eur(amount_sats, rate)
                prev_hash, row_hash = self._append_ledger_in_tx(
                    conn,
                    event_type="single",
                    endpoint=endpoint,
                    sats=amount_sats,
                    rate=rate,
                    payment_id=payment_id,
                    created_at=now,
                    receipt=receipt,
                )
                conn.execute(
                    "INSERT INTO payments(payment_id, payment_hash, endpoint, amount_sats, provider, "
                    "kind, created_at, btc_eur_rate, amount_eur, prev_hash, row_hash) "
                    "VALUES(?, ?, ?, ?, ?, 'single', ?, ?, ?, ?, ?)",
                    (
                        payment_id,
                        row["payment_hash"],
                        endpoint,
                        amount_sats,
                        row["provider"],
                        now,
                        rate,
                        amount_eur,
                        prev_hash,
                        row_hash,
                    ),
                )
                if refund_sats > 0 and refund is not None:
                    refund_id = str(refund["payment_id"])
                    provider = str(row["provider"] or "") or "l402"
                    refund_eur = sats_to_eur(refund_sats, rate)
                    prev_hash, row_hash = self._append_ledger_in_tx(
                        conn,
                        event_type="prepaid_topup",
                        endpoint=endpoint,
                        sats=refund_sats,
                        rate=rate,
                        payment_id=refund_id,
                        created_at=now,
                        receipt=None,
                    )
                    conn.execute(
                        "INSERT INTO payments(payment_id, payment_hash, endpoint, amount_sats, provider, "
                        "kind, created_at, btc_eur_rate, amount_eur, prev_hash, row_hash) "
                        "VALUES(?, ?, ?, ?, ?, 'prepaid_topup', ?, ?, ?, ?, ?)",
                        (
                            refund_id,
                            str(refund["payment_hash"]),
                            endpoint,
                            refund_sats,
                            provider,
                            now,
                            rate,
                            refund_eur,
                            prev_hash,
                            row_hash,
                        ),
                    )
                    conn.execute(
                        "INSERT INTO prepaid_macaroons(payment_id, payment_hash, amount_sats, "
                        "balance_sats, bonus_remaining_sats, provider, created_at, activated_at, expires_at) "
                        "VALUES(?, ?, ?, ?, 0, ?, ?, ?, ?)",
                        (
                            refund_id,
                            str(refund["payment_hash"]),
                            int(refund["amount_sats"]),
                            refund_sats,
                            provider,
                            now,
                            now,
                            int(refund["expires_at"]),
                        ),
                    )
                if marketplace:
                    credited = self._credit_marketplace_call_in_tx(
                        conn,
                        slug=str(marketplace.get("slug") or ""),
                        price_sats=int(marketplace.get("price_sats") or 0),
                        payment_id=payment_id,
                        tx_hash="",
                        now=now,
                    )
                    if not credited.get("ok"):
                        raise StateStoreError(
                            f"Marketplace settlement failed: {credited.get('error')}"
                        )
                self._refresh_ledger_revision_in_tx(conn)
                self._record_paid_network_in_tx(
                    conn, payment_id, now, str(row["provider"] or "")
                )
                conn.execute(
                    "UPDATE challenges SET status = 'consumed', client_ip = '' WHERE payment_id = ?",
                    (payment_id,),
                )
                total, total_eur, milestone_now = self._apply_milestone_in_tx(conn, rate)
                return SettlementResult(
                    total_sats=total,
                    total_eur=total_eur,
                    milestone_reached_now=milestone_now,
                )

        result = self._run("settle the payment token", op)
        if result is not None:
            self._bump_mutation()
            self._record_metric_safely("paid_call", settled_endpoint)
        if result is not None and result.milestone_reached_now:
            self._log_milestone(result.total_sats, result.total_eur, rate)
        return result

    def release_token(self, payment_id: str) -> None:
        """Release an in-flight token lock without spending the token."""
        def op(conn: sqlite3.Connection) -> None:
            with self._write_transaction(conn):
                conn.execute(
                    "DELETE FROM tokens WHERE payment_id = ? AND status = 'pending'",
                    (payment_id,),
                )

        self._run("release the payment token", op)

    # ------------------------------------------------------------------
    # Prepaid macaroons: activation, holds and charges
    # ------------------------------------------------------------------

    def token_uses_demo_provider(self, payment_id: str) -> bool:
        """Return True when any stored token, payment or challenge used provider 'demo'.

        Live mode uses this to refuse demo-credit tokens even when a token was signed
        with a key that is now the live key.
        """
        cleaned = (payment_id or "").strip()
        if not cleaned:
            return False

        def op(conn: sqlite3.Connection) -> bool:
            rows = conn.execute(
                "SELECT provider FROM tokens WHERE payment_id = ? "
                "UNION ALL SELECT provider FROM prepaid_macaroons WHERE payment_id = ? "
                "UNION ALL SELECT provider FROM payments WHERE payment_id = ? "
                "UNION ALL SELECT provider FROM challenges WHERE payment_id = ?",
                (cleaned, cleaned, cleaned, cleaned),
            ).fetchall()
            return any(str(row["provider"] or "").strip().lower() == "demo" for row in rows)

        return self._run("read the token provider", op)

    def prepaid_status(self, payment_id: str) -> str | None:
        """Return "active", "expired" or None for a prepaid macaroon."""
        def op(conn: sqlite3.Connection) -> str | None:
            row = conn.execute(
                "SELECT expires_at FROM prepaid_macaroons WHERE payment_id = ?",
                (payment_id,),
            ).fetchone()
            if row is None:
                return None
            if row["expires_at"] is not None and int(self._now()) >= int(row["expires_at"]):
                return "expired"
            return "active"

        return self._run("read the prepaid state", op)

    def prepaid_balance(self, payment_id: str) -> int | None:
        def op(conn: sqlite3.Connection) -> int | None:
            row = conn.execute(
                "SELECT balance_sats FROM prepaid_macaroons WHERE payment_id = ?",
                (payment_id,),
            ).fetchone()
            return int(row["balance_sats"]) if row is not None else None

        return self._run("read the prepaid balance", op)

    def prepaid_details(self, payment_id: str) -> dict[str, Any] | None:
        """Read the balance, initial amount and expiry of an activated prepaid token."""
        def op(conn: sqlite3.Connection) -> dict[str, Any] | None:
            row = conn.execute(
                "SELECT payment_id, amount_sats, balance_sats, expires_at "
                "FROM prepaid_macaroons WHERE payment_id = ?",
                (payment_id,),
            ).fetchone()
            if row is None:
                return None
            expires_at = row["expires_at"]
            return {
                "payment_id": str(row["payment_id"]),
                "initial_sats": int(row["amount_sats"]),
                "balance_sats": int(row["balance_sats"]),
                "expires_at": int(expires_at) if expires_at is not None else None,
            }

        return self._run("read the prepaid details", op)

    def lock_prepaid_activation(self, payment_id: str) -> str:
        """Lock a top-up activation so two workers cannot credit it twice.

        Returns "locked", "already_active" or "in_flight".
        """
        def op(conn: sqlite3.Connection) -> str:
            now = self._now()
            with self._write_transaction(conn):
                if conn.execute(
                    "SELECT 1 FROM prepaid_macaroons WHERE payment_id = ?",
                    (payment_id,),
                ).fetchone() is not None:
                    return "already_active"
                conn.execute(
                    "DELETE FROM prepaid_locks WHERE locked_at <= ?",
                    (now - IN_FLIGHT_TTL_SECONDS,),
                )
                if conn.execute(
                    "SELECT 1 FROM prepaid_locks WHERE payment_id = ?",
                    (payment_id,),
                ).fetchone() is not None:
                    return "in_flight"
                conn.execute(
                    "INSERT INTO prepaid_locks(payment_id, locked_at) VALUES(?, ?)",
                    (payment_id, now),
                )
                return "locked"

        return self._run("lock the prepaid activation", op)

    def release_prepaid_lock(self, payment_id: str) -> None:
        def op(conn: sqlite3.Connection) -> None:
            with self._write_transaction(conn):
                conn.execute("DELETE FROM prepaid_locks WHERE payment_id = ?", (payment_id,))

        self._run("release the prepaid activation lock", op)

    def activate_prepaid(
        self,
        *,
        payment_id: str,
        payment_hash: str,
        amount_sats: int,
        provider: str,
        btc_eur_rate: float | None = None,
        expires_at: int | None = None,
        extend_from_now: bool = False,
        receipt: dict[str, Any] | None = None,
    ) -> PrepaidActivation:
        """Credit a paid top-up once. A repeated activation returns the current balance."""
        rate = self._resolve_rate(btc_eur_rate)

        def op(conn: sqlite3.Connection) -> PrepaidActivation:
            now = self._now()
            with self._write_transaction(conn):
                conn.execute("DELETE FROM prepaid_locks WHERE payment_id = ?", (payment_id,))
                existing = conn.execute(
                    "SELECT balance_sats FROM prepaid_macaroons WHERE payment_id = ?",
                    (payment_id,),
                ).fetchone()
                if existing is not None:
                    total = self._total_sats_in_tx(conn)
                    return PrepaidActivation(
                        activated_now=False,
                        balance_sats=int(existing["balance_sats"]),
                        total_sats=total,
                        total_eur=sats_to_eur(total, rate),
                        milestone_reached_now=False,
                    )
                if expires_at is None or extend_from_now:
                    stored_expiry = int(now) + self._prepaid_expiry_seconds
                else:
                    stored_expiry = int(expires_at)
                challenge = conn.execute(
                    "SELECT provider FROM challenges WHERE payment_id = ?",
                    (payment_id,),
                ).fetchone()
                actual_provider = (
                    str(challenge["provider"])
                    if challenge is not None and str(challenge["provider"] or "").strip()
                    else provider
                )
                credited_sats = topup_credited_sats(int(amount_sats))
                bonus_sats = max(0, int(credited_sats) - int(amount_sats))
                conn.execute(
                    "INSERT INTO prepaid_macaroons(payment_id, payment_hash, amount_sats, balance_sats, "
                    "bonus_remaining_sats, provider, created_at, activated_at, expires_at) "
                    "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        payment_id,
                        payment_hash,
                        int(amount_sats),
                        int(credited_sats),
                        bonus_sats,
                        actual_provider,
                        now,
                        now,
                        stored_expiry,
                    ),
                )
                amount_eur = sats_to_eur(int(amount_sats), rate)
                prev_hash, row_hash = self._append_ledger_in_tx(
                    conn,
                    event_type="prepaid_topup",
                    endpoint=TOPUP_PATH,
                    sats=int(amount_sats),
                    rate=rate,
                    payment_id=payment_id,
                    created_at=now,
                    receipt=receipt,
                )
                conn.execute(
                    "INSERT INTO payments(payment_id, payment_hash, endpoint, amount_sats, provider, "
                    "kind, created_at, btc_eur_rate, amount_eur, prev_hash, row_hash) "
                    "VALUES(?, ?, ?, ?, ?, 'prepaid_topup', ?, ?, ?, ?, ?)",
                    (
                        payment_id,
                        payment_hash,
                        TOPUP_PATH,
                        int(amount_sats),
                        actual_provider,
                        now,
                        rate,
                        amount_eur,
                        prev_hash,
                        row_hash,
                    ),
                )
                self._record_paid_network_in_tx(
                    conn, payment_id, now, str(actual_provider or "")
                )
                conn.execute(
                    "UPDATE challenges SET status = 'consumed', client_ip = '' WHERE payment_id = ?",
                    (payment_id,),
                )
                self._refresh_ledger_revision_in_tx(conn)
                # A top-up is collected cash, not realized revenue; the milestone only
                # moves when prepaid credit is consumed or a single-use call settles.
                total = self._total_sats_in_tx(conn)
                return PrepaidActivation(
                    activated_now=True,
                    balance_sats=int(credited_sats),
                    total_sats=total,
                    total_eur=sats_to_eur(total, rate),
                    milestone_reached_now=False,
                )

        result = self._run("activate the prepaid balance", op)
        if result.activated_now:
            self._bump_mutation()
            self._record_metric_safely("topup_activation", TOPUP_PATH)
            self._record_metric_safely("paid_call", TOPUP_PATH)
        return result

    def reserve_prepaid_hold(self, *, payment_id: str, endpoint: str, amount_sats: int) -> PrepaidReservation:
        """Hold the endpoint price during one request so concurrent calls cannot overspend."""
        def op(conn: sqlite3.Connection) -> PrepaidReservation:
            now = self._now()
            with self._write_transaction(conn):
                conn.execute(
                    "DELETE FROM prepaid_holds WHERE created_at <= ?",
                    (now - IN_FLIGHT_TTL_SECONDS,),
                )
                row = conn.execute(
                    "SELECT balance_sats, expires_at FROM prepaid_macaroons WHERE payment_id = ?",
                    (payment_id,),
                ).fetchone()
                if row is None:
                    return PrepaidReservation(False, None, 0, 0)
                if row["expires_at"] is not None and int(now) >= int(row["expires_at"]):
                    return PrepaidReservation(False, None, 0, 0)
                delegation = conn.execute(
                    "SELECT status, expires_at FROM prepaid_delegations WHERE child_payment_id = ?",
                    (payment_id,),
                ).fetchone()
                if delegation is not None and (
                    str(delegation["status"]) != "active"
                    or int(now) >= int(delegation["expires_at"])
                ):
                    return PrepaidReservation(False, None, 0, 0)
                balance = int(row["balance_sats"])
                held_row = conn.execute(
                    "SELECT COALESCE(SUM(amount_sats), 0) AS held, COUNT(*) AS active FROM prepaid_holds "
                    "WHERE payment_id = ?",
                    (payment_id,),
                ).fetchone()
                available = balance - int(held_row["held"])
                if available < int(amount_sats):
                    return PrepaidReservation(False, None, balance, max(0, available))
                # Multi-process concurrency bound per prepaid token: at most two calls
                # in flight at once, enforced by the shared holds table instead of an
                # in-process semaphore. Callers wait for a released hold.
                if int(held_row["active"]) >= 2:
                    return PrepaidReservation(True, None, balance, available, wait=True)
                hold_id = uuid.uuid4().hex
                conn.execute(
                    "INSERT INTO prepaid_holds(hold_id, payment_id, amount_sats, endpoint, created_at, status) "
                    "VALUES(?, ?, ?, ?, ?, 'held')",
                    (hold_id, payment_id, int(amount_sats), endpoint, now),
                )
                return PrepaidReservation(True, hold_id, balance, available - int(amount_sats))

        return self._run("reserve the prepaid balance", op)

    def settle_prepaid_hold(
        self,
        hold_id: str,
        *,
        btc_eur_rate: float | None = None,
        receipt: dict[str, Any] | None = None,
        charged_sats: int | None = None,
        marketplace: dict[str, Any] | None = None,
    ) -> PrepaidChargeResult | None:
        """Settle a hold, charging the fair amount and releasing any pro-rata refund."""
        rate = self._resolve_rate(btc_eur_rate)
        charged_endpoint = ""

        def op(conn: sqlite3.Connection) -> PrepaidChargeResult | None:
            now = self._now()
            with self._write_transaction(conn):
                hold = conn.execute(
                    "SELECT payment_id, amount_sats, endpoint FROM prepaid_holds "
                    "WHERE hold_id = ? AND status = 'held'",
                    (hold_id,),
                ).fetchone()
                if hold is None:
                    return None
                nonlocal charged_endpoint
                payment_id = str(hold["payment_id"])
                reserved = int(hold["amount_sats"])
                amount = reserved if charged_sats is None else int(charged_sats)
                if amount <= 0 or amount > reserved:
                    raise StateStoreError("Charged amount exceeds the prepaid hold amount.")
                endpoint = str(hold["endpoint"])
                charged_endpoint = endpoint
                cursor = conn.execute(
                    "DELETE FROM prepaid_holds WHERE hold_id = ? AND status = 'held'", (hold_id,)
                )
                if int(cursor.rowcount or 0) != 1:
                    return None
                row = conn.execute(
                    "SELECT balance_sats, bonus_remaining_sats, expires_at FROM prepaid_macaroons "
                    "WHERE payment_id = ?",
                    (payment_id,),
                ).fetchone()
                if row is None or int(row["balance_sats"]) < reserved:
                    return None
                if row["expires_at"] is not None and int(now) >= int(row["expires_at"]):
                    return None
                new_balance = int(row["balance_sats"]) - amount
                new_bonus = min(int(row["bonus_remaining_sats"] or 0), new_balance)
                delegated = conn.execute(
                    "SELECT 1 FROM prepaid_delegations WHERE child_payment_id = ?",
                    (payment_id,),
                ).fetchone()
                if delegated is not None and row["expires_at"] is not None:
                    new_expiry = int(row["expires_at"])
                else:
                    new_expiry = int(now) + self._prepaid_expiry_seconds
                cursor = conn.execute(
                    "UPDATE prepaid_macaroons SET balance_sats = ?, bonus_remaining_sats = ?, "
                    "expires_at = ? WHERE payment_id = ? AND balance_sats >= ?",
                    (new_balance, new_bonus, new_expiry, payment_id, amount),
                )
                if int(cursor.rowcount or 0) != 1:
                    return None
                exact_eur = round(sats_to_eur(amount, rate), 8)
                prev_hash, row_hash = self._append_ledger_in_tx(
                    conn,
                    event_type="prepaid_charge",
                    endpoint=endpoint,
                    sats=amount,
                    rate=rate,
                    payment_id=payment_id,
                    created_at=now,
                    eur_amount=exact_eur,
                    receipt=receipt,
                )
                conn.execute(
                    "INSERT INTO prepaid_charges(payment_id, endpoint, amount_sats, created_at, "
                    "btc_eur_rate, eur_amount, prev_hash, row_hash) VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
                    (payment_id, endpoint, amount, now, rate, exact_eur, prev_hash, row_hash),
                )
                if marketplace:
                    credited = self._credit_marketplace_call_in_tx(
                        conn,
                        slug=str(marketplace.get("slug") or ""),
                        price_sats=int(marketplace.get("price_sats") or 0),
                        payment_id=f"{payment_id}:{hold_id}",
                        tx_hash="",
                        now=now,
                    )
                    if not credited.get("ok"):
                        raise StateStoreError(
                            f"Marketplace settlement failed: {credited.get('error')}"
                        )
                self._refresh_ledger_revision_in_tx(conn)
                realized_sats, realized_eur, milestone_now = self._apply_milestone_in_tx(conn, rate)
                return PrepaidChargeResult(
                    payment_id=payment_id,
                    amount_sats=amount,
                    balance_sats=new_balance,
                    total_realized_sats=realized_sats,
                    total_realized_eur=realized_eur,
                    milestone_reached_now=milestone_now,
                )

        result = self._run("settle the prepaid charge", op)
        if result is not None:
            self._bump_mutation()
            self._record_metric_safely("paid_call", charged_endpoint)
        if result is not None and result.milestone_reached_now:
            self._log_milestone(result.total_realized_sats, result.total_realized_eur, rate)
        return result

    def release_prepaid_hold(self, hold_id: str) -> None:
        def op(conn: sqlite3.Connection) -> None:
            with self._write_transaction(conn):
                conn.execute(
                    "DELETE FROM prepaid_holds WHERE hold_id = ? AND status = 'held'", (hold_id,)
                )

        self._run("release the prepaid hold", op)

    def prepaid_delegation_for(self, payment_id: str) -> dict[str, Any] | None:
        """Return delegation metadata for a child prepaid token, or None."""
        def op(conn: sqlite3.Connection) -> dict[str, Any] | None:
            row = conn.execute(
                "SELECT child_payment_id, parent_payment_id, max_sats, fee_sats, "
                "allowed_endpoints, allowed_domains, created_at, expires_at, status, "
                "revoked_at, returned_sats FROM prepaid_delegations WHERE child_payment_id = ?",
                (str(payment_id),),
            ).fetchone()
            if row is None:
                return None
            allowed_endpoints: list[str] = []
            allowed_domains: list[str] = []
            try:
                raw_endpoints = json.loads(str(row["allowed_endpoints"] or "[]"))
                if isinstance(raw_endpoints, list):
                    allowed_endpoints = [str(item) for item in raw_endpoints if isinstance(item, str)]
            except (TypeError, ValueError):
                allowed_endpoints = []
            try:
                raw_domains = json.loads(str(row["allowed_domains"] or "[]"))
                if isinstance(raw_domains, list):
                    allowed_domains = [str(item) for item in raw_domains if isinstance(item, str)]
            except (TypeError, ValueError):
                allowed_domains = []
            status = str(row["status"])
            expires_at = int(row["expires_at"])
            if status == "active" and int(self._now()) >= expires_at:
                status = "expired"
            return {
                "child_payment_id": str(row["child_payment_id"]),
                "parent_payment_id": str(row["parent_payment_id"]),
                "max_sats": int(row["max_sats"]),
                "fee_sats": int(row["fee_sats"]),
                "allowed_endpoints": allowed_endpoints,
                "allowed_domains": allowed_domains,
                "created_at": float(row["created_at"]),
                "expires_at": expires_at,
                "status": status,
                "revoked_at": float(row["revoked_at"]) if row["revoked_at"] is not None else None,
                "returned_sats": int(row["returned_sats"]),
            }

        return self._run("read prepaid delegation", op)

    def delegate_prepaid(
        self,
        *,
        parent_payment_id: str,
        child_payment_id: str,
        child_payment_hash: str,
        max_sats: int,
        ttl_seconds: int,
        allowed_endpoints: list[str] | None = None,
        allowed_domains: list[str] | None = None,
        fee_sats: int = PREPAID_DELEGATE_FEE_SATS,
    ) -> dict[str, Any]:
        """Atomically debit the parent, credit the child and record delegation bounds."""
        amount = int(max_sats)
        ttl = int(ttl_seconds)
        fee = int(fee_sats)
        endpoints = list(dict.fromkeys(str(item) for item in (allowed_endpoints or [])))
        domains = list(dict.fromkeys(str(item) for item in (allowed_domains or [])))
        rate = self._resolve_rate(None)

        def op(conn: sqlite3.Connection) -> dict[str, Any]:
            now = self._now()
            now_i = int(now)
            with self._write_transaction(conn):
                parent = conn.execute(
                    "SELECT payment_id, payment_hash, balance_sats, bonus_remaining_sats, "
                    "realized_credit_sats, provider, expires_at FROM prepaid_macaroons "
                    "WHERE payment_id = ?",
                    (str(parent_payment_id),),
                ).fetchone()
                if parent is None:
                    return {"ok": False, "error": "prepaid_not_found"}
                if parent["expires_at"] is not None and now_i >= int(parent["expires_at"]):
                    return {"ok": False, "error": "prepaid_expired"}
                nested = conn.execute(
                    "SELECT 1 FROM prepaid_delegations WHERE child_payment_id = ?",
                    (str(parent_payment_id),),
                ).fetchone()
                if nested is not None:
                    return {"ok": False, "error": "nested_delegation_forbidden"}
                if conn.execute(
                    "SELECT 1 FROM prepaid_macaroons WHERE payment_id = ?",
                    (str(child_payment_id),),
                ).fetchone() is not None:
                    return {"ok": False, "error": "delegation_exists"}
                balance = int(parent["balance_sats"])
                bonus = min(int(parent["bonus_remaining_sats"] or 0), balance)
                total_debit = fee + amount
                if balance < total_debit:
                    return {
                        "ok": False,
                        "error": "insufficient_balance",
                        "balance_sats": balance,
                        "required_sats": total_debit,
                    }
                realized_credit = int(parent["realized_credit_sats"] or 0)
                charged = int(
                    conn.execute(
                        "SELECT COALESCE(SUM(amount_sats), 0) AS charged FROM prepaid_charges "
                        "WHERE payment_id = ?",
                        (str(parent_payment_id),),
                    ).fetchone()["charged"]
                )
                if realized_credit > 0:
                    old_parent_deferred = max(
                        0, balance - max(0, realized_credit - charged)
                    )
                else:
                    old_parent_deferred = max(0, balance - bonus)
                new_balance = balance - total_debit
                new_bonus = min(bonus, new_balance)
                cursor = conn.execute(
                    "UPDATE prepaid_macaroons SET balance_sats = ?, bonus_remaining_sats = ? "
                    "WHERE payment_id = ? AND balance_sats >= ?",
                    (new_balance, new_bonus, str(parent_payment_id), total_debit),
                )
                if int(cursor.rowcount or 0) != 1:
                    return {"ok": False, "error": "insufficient_balance", "balance_sats": balance, "required_sats": total_debit}
                if realized_credit > 0:
                    new_parent_deferred = max(
                        0, new_balance - max(0, realized_credit - (charged + fee))
                    )
                else:
                    new_parent_deferred = max(0, new_balance - new_bonus)
                target_child_deferred = max(
                    0, old_parent_deferred - fee - new_parent_deferred
                )
                child_deferred = min(amount, target_child_deferred)
                child_bonus = amount - child_deferred
                expires_at = now_i + ttl
                child_provider = str(parent["provider"] or "") or "delegated"
                conn.execute(
                    "INSERT INTO prepaid_macaroons(payment_id, payment_hash, amount_sats, balance_sats, "
                    "realized_credit_sats, provider, created_at, activated_at, expires_at, bonus_remaining_sats) "
                    "VALUES(?, ?, ?, ?, 0, ?, ?, ?, ?, ?)",
                    (
                        str(child_payment_id),
                        str(child_payment_hash),
                        amount,
                        amount,
                        child_provider,
                        now,
                        now,
                        expires_at,
                        child_bonus,
                    ),
                )
                conn.execute(
                    "INSERT INTO prepaid_delegations(child_payment_id, parent_payment_id, max_sats, "
                    "fee_sats, allowed_endpoints, allowed_domains, created_at, expires_at, status) "
                    "VALUES(?, ?, ?, ?, ?, ?, ?, ?, 'active')",
                    (
                        str(child_payment_id),
                        str(parent_payment_id),
                        amount,
                        fee,
                        json.dumps(endpoints, separators=(",", ":")),
                        json.dumps(domains, separators=(",", ":")),
                        now,
                        expires_at,
                    ),
                )
                exact_eur = round(sats_to_eur(fee, rate), 8)
                prev_hash, row_hash = self._append_ledger_in_tx(
                    conn,
                    event_type="prepaid_charge",
                    endpoint=PREPAID_DELEGATE_PATH,
                    sats=fee,
                    rate=rate,
                    payment_id=str(parent_payment_id),
                    created_at=now,
                    eur_amount=exact_eur,
                )
                conn.execute(
                    "INSERT INTO prepaid_charges(payment_id, endpoint, amount_sats, created_at, "
                    "btc_eur_rate, eur_amount, prev_hash, row_hash) VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        str(parent_payment_id),
                        PREPAID_DELEGATE_PATH,
                        fee,
                        now,
                        rate,
                        exact_eur,
                        prev_hash,
                        row_hash,
                    ),
                )
                self._refresh_ledger_revision_in_tx(conn)
                self._apply_milestone_in_tx(conn, rate)
                return {
                    "ok": True,
                    "parent_payment_id": str(parent_payment_id),
                    "payment_id": str(child_payment_id),
                    "parent_balance_sats": new_balance,
                    "balance_sats": amount,
                    "max_sats": amount,
                    "fee_sats": fee,
                    "expires_at": expires_at,
                    "allowed_endpoints": endpoints,
                    "allowed_domains": domains,
                }

        result = self._run("delegate prepaid balance", op)
        if result.get("ok"):
            self._bump_mutation()
            self._record_metric_safely("paid_call", PREPAID_DELEGATE_PATH)
        return result

    def revoke_prepaid_delegation(
        self, *, child_payment_id: str, caller_payment_id: str
    ) -> dict[str, Any]:
        """Revoke a child prepaid token and return its unused balance to the parent."""
        def op(conn: sqlite3.Connection) -> dict[str, Any]:
            now = self._now()
            with self._write_transaction(conn):
                delegation = conn.execute(
                    "SELECT parent_payment_id, status, returned_sats FROM prepaid_delegations "
                    "WHERE child_payment_id = ?",
                    (str(child_payment_id),),
                ).fetchone()
                if delegation is None:
                    return {"ok": False, "error": "delegation_not_found"}
                parent_id = str(delegation["parent_payment_id"])
                if str(caller_payment_id) not in (parent_id, str(child_payment_id)):
                    return {"ok": False, "error": "delegation_forbidden"}
                if str(delegation["status"]) != "active":
                    return {
                        "ok": True,
                        "already_revoked": True,
                        "child_payment_id": str(child_payment_id),
                        "parent_payment_id": parent_id,
                        "returned_sats": 0,
                    }
                child = conn.execute(
                    "SELECT balance_sats, bonus_remaining_sats FROM prepaid_macaroons WHERE payment_id = ?",
                    (str(child_payment_id),),
                ).fetchone()
                parent = conn.execute(
                    "SELECT balance_sats, bonus_remaining_sats, expires_at FROM prepaid_macaroons WHERE payment_id = ?",
                    (parent_id,),
                ).fetchone()
                if parent is None:
                    return {"ok": False, "error": "prepaid_not_found"}
                returned = int(child["balance_sats"]) if child is not None else 0
                child_bonus = min(int(child["bonus_remaining_sats"] or 0), returned) if child is not None else 0
                parent_balance = int(parent["balance_sats"])
                parent_bonus = min(int(parent["bonus_remaining_sats"] or 0), parent_balance)
                new_parent_balance = parent_balance + returned
                new_parent_bonus = min(parent_bonus + child_bonus, new_parent_balance)
                conn.execute(
                    "UPDATE prepaid_macaroons SET balance_sats = ?, bonus_remaining_sats = ? "
                    "WHERE payment_id = ?",
                    (new_parent_balance, new_parent_bonus, parent_id),
                )
                if child is not None:
                    conn.execute(
                        "UPDATE prepaid_macaroons SET balance_sats = 0, bonus_remaining_sats = 0 "
                        "WHERE payment_id = ?",
                        (str(child_payment_id),),
                    )
                conn.execute(
                    "UPDATE prepaid_delegations SET status = 'revoked', revoked_at = ?, returned_sats = ? "
                    "WHERE child_payment_id = ?",
                    (now, returned, str(child_payment_id)),
                )
                self._refresh_ledger_revision_in_tx(conn)
                return {
                    "ok": True,
                    "already_revoked": False,
                    "child_payment_id": str(child_payment_id),
                    "parent_payment_id": parent_id,
                    "returned_sats": returned,
                    "parent_balance_sats": new_parent_balance,
                }

        result = self._run("revoke prepaid delegation", op)
        if result.get("ok") and not result.get("already_revoked"):
            self._bump_mutation()
        return result

    # ------------------------------------------------------------------
    # Free tier: rolling window per client network (IPv4 /24, IPv6 /48) and endpoint
    # ------------------------------------------------------------------

    RENDER_ENDPOINT = "/v1/render-extract"
    WEB_SEARCH_ENDPOINT = "/v1/web-search"

    def _free_endpoint_limit(self, endpoint: str) -> int:
        if endpoint == self.RENDER_ENDPOINT:
            # Render is always paid: the 5 free calls cover only the 4 light endpoints.
            return 0
        return self._free_limit

    def _free_counts_in_tx(
        self, conn: sqlite3.Connection, client_ip: str, now: float, endpoint: str = ""
    ) -> tuple[int, float | None]:
        """Count active free calls for one client network bucket.

        The four light endpoints share one 5-call rolling bucket per client
        network (IPv4 /24, IPv6 /48). Render never has a free bucket.
        """
        window_start = now - float(self._free_window_seconds)
        lock_cutoff = now - IN_FLIGHT_TTL_SECONDS
        if endpoint == self.RENDER_ENDPOINT:
            rows = conn.execute(
                "SELECT status, created_at, used_at FROM free_calls WHERE client_ip = ? AND endpoint = ? AND ("
                "(status = 'used' AND used_at > ?) OR (status = 'reserved' AND created_at > ?))",
                (client_ip, self.RENDER_ENDPOINT, window_start, lock_cutoff),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT status, created_at, used_at FROM free_calls WHERE client_ip = ? AND endpoint != ? AND ("
                "(status = 'used' AND used_at > ?) OR (status = 'reserved' AND created_at > ?))",
                (client_ip, self.RENDER_ENDPOINT, window_start, lock_cutoff),
            ).fetchall()
        count = 0
        earliest_expiry: float | None = None
        for row in rows:
            count += 1
            if row["status"] == "used":
                expiry = float(row["used_at"]) + float(self._free_window_seconds)
            else:
                expiry = float(row["created_at"]) + IN_FLIGHT_TTL_SECONDS
            if earliest_expiry is None or expiry < earliest_expiry:
                earliest_expiry = expiry
        return count, earliest_expiry

    def _free_quota_from_counts(
        self, count: int, earliest_expiry: float | None, now: float, *, limit: int | None = None
    ) -> FreeQuota:
        if limit is None:
            limit = self._free_limit
        if limit <= 0:
            return FreeQuota(allowed=False, limit=0, remaining=0, reset_after_seconds=0)
        remaining = max(0, limit - count)
        reset = 0 if earliest_expiry is None else max(0, math.ceil(earliest_expiry - now))
        return FreeQuota(
            allowed=remaining > 0,
            limit=limit,
            remaining=remaining,
            reset_after_seconds=reset,
        )

    def free_quota(self, client_ip: str, endpoint: str = "") -> FreeQuota:
        """Read the free-tier quota for a client network and endpoint without changing it."""
        bucket = normalize_network_ip(client_ip) or str(client_ip)
        limit = self._free_endpoint_limit(endpoint)

        def op(conn: sqlite3.Connection) -> FreeQuota:
            now = self._now()
            count, earliest = self._free_counts_in_tx(conn, bucket, now, endpoint)
            return self._free_quota_from_counts(count, earliest, now, limit=limit)

        return self._run_ephemeral("read the free-tier quota", op)

    def _count_active_in_tx(
        self, conn: sqlite3.Connection, now: float, *, since: float, endpoint: str | None = None
    ) -> int:
        lock_cutoff = now - IN_FLIGHT_TTL_SECONDS
        sql = (
            "SELECT COUNT(*) AS n FROM free_calls WHERE "
            "((status = 'used' AND used_at > ?) OR (status = 'reserved' AND created_at > ?))"
        )
        params: list[Any] = [since, lock_cutoff]
        if endpoint is not None:
            sql += " AND endpoint = ?"
            params.append(endpoint)
        row = conn.execute(sql, tuple(params)).fetchone()
        return int(row["n"])

    def reserve_free_call(
        self,
        client_ip: str,
        endpoint: str = "",
        target_domain: str = "",
        fingerprint: str = "",
    ) -> FreeCallReservation | None:
        """Reserve one free call atomically, enforcing every anti-abuse limit."""
        reservation, _reason = self.reserve_free_call_with_reason(
            client_ip, endpoint, target_domain, fingerprint=fingerprint
        )
        return reservation

    def reserve_free_call_with_reason(
        self,
        client_ip: str,
        endpoint: str = "",
        target_domain: str = "",
        fingerprint: str = "",
    ) -> tuple[FreeCallReservation | None, str]:
        """Reserve a free call and return (reservation, denial_reason)."""
        bucket = normalize_network_ip(client_ip) or str(client_ip)
        raw_domain = (target_domain or "").strip().lower().rstrip(".")
        if raw_domain.startswith("www."):
            raw_domain = raw_domain[4:]
        domain = hash_target_domain(raw_domain) if raw_domain else ""
        limit = self._free_endpoint_limit(endpoint)
        raw_fingerprint = (fingerprint or "").strip().lower()[:64]
        fingerprint = hash_request_fingerprint(raw_fingerprint) if raw_fingerprint else ""
        exhausted = "free_tier_exhausted"
        duplicate = "duplicate_target_cooldown"

        def op(conn: sqlite3.Connection) -> tuple[FreeCallReservation | None, str]:
            now = self._now()
            with self._write_transaction(conn):
                conn.execute(
                    "DELETE FROM free_calls WHERE (status = 'used' AND used_at <= ?) "
                    "OR (status = 'reserved' AND created_at <= ?)",
                    (now - float(self._free_window_seconds), now - IN_FLIGHT_TTL_SECONDS),
                )
                if limit <= 0:
                    return None, exhausted
                if fingerprint:
                    lock_cutoff = now - IN_FLIGHT_TTL_SECONDS
                    cooldown = conn.execute(
                        "SELECT blocked_until FROM fingerprint_cooldowns WHERE fingerprint = ?",
                        (fingerprint,),
                    ).fetchone()
                    if cooldown is not None and float(cooldown["blocked_until"]) > now:
                        return None, duplicate
                    fp_row = conn.execute(
                        "SELECT COUNT(*) AS n FROM free_calls WHERE fingerprint = ? AND "
                        "((status = 'used' AND used_at > ?) OR (status = 'reserved' AND created_at > ?))",
                        (fingerprint, now - 60.0, lock_cutoff),
                    ).fetchone()
                    if int(fp_row["n"]) >= FREE_FINGERPRINT_LIMIT_PER_MINUTE:
                        # Global fingerprint cooldown: the key is independent of the /24
                        # or /48 bucket so rotating source networks does not reset it.
                        conn.execute(
                            "INSERT INTO fingerprint_cooldowns(fingerprint, blocked_until, hits, updated_at) "
                            "VALUES(?, ?, ?, ?) ON CONFLICT(fingerprint) DO UPDATE SET "
                            "blocked_until = excluded.blocked_until, hits = excluded.hits, "
                            "updated_at = excluded.updated_at",
                            (fingerprint, now + FREE_FINGERPRINT_COOLDOWN_SECONDS, int(fp_row["n"]) + 1, now),
                        )
                        return None, duplicate
                count, _ = self._free_counts_in_tx(conn, bucket, now, endpoint)
                if count >= limit:
                    return None, exhausted
                if self._free_global_daily_limit <= 0:
                    return None, exhausted
                if self._count_active_in_tx(conn, now, since=now - 86_400.0) >= self._free_global_daily_limit:
                    return None, exhausted
                if endpoint == self.WEB_SEARCH_ENDPOINT:
                    if (
                        self._free_web_search_daily_limit <= 0
                        or self._count_active_in_tx(
                            conn, now, since=now - 86_400.0, endpoint=self.WEB_SEARCH_ENDPOINT
                        )
                        >= self._free_web_search_daily_limit
                    ):
                        return None, exhausted
                if domain and self._free_domain_hourly_limit > 0:
                    lock_cutoff = now - IN_FLIGHT_TTL_SECONDS
                    row = conn.execute(
                        "SELECT COUNT(*) AS n FROM free_calls WHERE target_domain = ? AND "
                        "((status = 'used' AND used_at > ?) OR (status = 'reserved' AND created_at > ?))",
                        (domain, now - 3600.0, lock_cutoff),
                    ).fetchone()
                    if int(row["n"]) >= self._free_domain_hourly_limit:
                        return None, exhausted
                cursor = conn.execute(
                    "INSERT INTO free_calls(client_ip, status, created_at, used_at, endpoint, target_domain, fingerprint) "
                    "VALUES(?, 'reserved', ?, NULL, ?, ?, ?)",
                    (bucket, now, endpoint or "", domain, fingerprint),
                )
                return FreeCallReservation(reservation_id=int(cursor.lastrowid)), ""

        return self._run_ephemeral("reserve a free call", op)

    def commit_free_call(self, reservation_id: int) -> FreeCallResult:
        """Mark a reserved free call as used before the upstream fetch runs."""
        def op(conn: sqlite3.Connection) -> FreeCallResult:
            now = self._now()
            with self._write_transaction(conn):
                row = conn.execute(
                    "SELECT client_ip, endpoint FROM free_calls WHERE id = ? AND status = 'reserved'",
                    (reservation_id,),
                ).fetchone()
                if row is None:
                    return FreeCallResult(limit=self._free_limit, remaining=0, reset_after_seconds=0)
                client_ip = str(row["client_ip"])
                endpoint = str(row["endpoint"] or "")
                conn.execute(
                    "UPDATE free_calls SET status = 'used', used_at = ? "
                    "WHERE id = ? AND status = 'reserved'",
                    (now, reservation_id),
                )
                self._increment_metric_in_ephemeral_tx(conn, "free_call", endpoint, now)
                self._bump_mutation()
                limit = self._free_endpoint_limit(endpoint)
                bucket_endpoint = self.RENDER_ENDPOINT if endpoint == self.RENDER_ENDPOINT else ""
                count, earliest = self._free_counts_in_tx(conn, client_ip, now, bucket_endpoint)
                quota = self._free_quota_from_counts(count, earliest, now, limit=limit)
                return FreeCallResult(
                    limit=quota.limit,
                    remaining=quota.remaining,
                    reset_after_seconds=quota.reset_after_seconds,
                )

        return self._run_ephemeral("record the free call", op)

    def release_free_call(self, reservation_id: int) -> None:
        """Release a reserved free call without using it."""
        def op(conn: sqlite3.Connection) -> None:
            with self._write_transaction(conn):
                conn.execute(
                    "DELETE FROM free_calls WHERE id = ? AND status = 'reserved'",
                    (reservation_id,),
                )

        self._run_ephemeral("release the free call reservation", op)

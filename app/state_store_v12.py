"""StateStore mixin for SatFetch workflow, x402 and discovery tables.

Covers scheduled watches, shareable proof reports, x402 on-chain settlements, the
Level 1 bounty pioneer registry and cached ``/v1/try/{tool}`` demo responses.
Every write runs inside the shared ``BEGIN IMMEDIATE`` transaction helper so the
same double-spend and replay guarantees hold for the new features.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import sqlite3
import time
from typing import Any

from .catalog import (
    MAX_ACTIVE_WATCHES_PER_DOMAIN,
    REPORT_MAX_STORED,
    REPORT_TTL_SECONDS,
    TRY_NEGATIVE_BACKOFF_SECONDS,
    WATCH_CHECK_BYTES_CAP,
    WATCH_CHURN_BACKOFF_AFTER,
    WATCH_CHURN_BACKOFF_SECONDS,
    WATCH_MAX_ACTIVE,
    WATCH_MAX_CHECKS,
    WATCH_TOTAL_BYTES_BUDGETS,
    WATCH_WEBHOOK_COOLDOWN_SECONDS,
    WATCH_WEBHOOK_MAX_DELIVERIES,
    topup_credited_sats,
)
from .errors import StateStoreError
from .eur import sats_to_eur

X402_RAIL = "x402_base_usdc"
LIGHTNING_RAIL = "lightning_l402"


def _hash_token(token: str) -> str:
    return hashlib.sha256(str(token).encode("utf-8")).hexdigest()


def _claim_holder(row: sqlite3.Row | None, claim_token: str | None, now: float) -> bool:
    token = str(claim_token or "")
    if row is None or not token:
        return False
    if str(row["status"] or "") != "reserved" or float(row["expires_at"] or 0) <= now:
        return False
    return hmac.compare_digest(str(row["claim_token"] or ""), token)


def _claim_lost() -> dict[str, Any]:
    return {"settled": False, "replay": False, "claim_lost": True}


def _x402_block_number(value: Any) -> int:
    """Normalize an optional block number (int, decimal or 0x hex) for x402 records."""
    if value is None:
        return 0
    if isinstance(value, bool):
        raise StateStoreError("x402 block_number must be a non-negative integer or 0x hex string.")
    if isinstance(value, int):
        if value < 0:
            raise StateStoreError("x402 block_number must be a non-negative integer or 0x hex string.")
        return value
    text = str(value).strip().lower()
    if not text:
        return 0
    try:
        parsed = int(text, 16) if text.startswith("0x") else int(text)
    except ValueError as exc:
        raise StateStoreError(
            "x402 block_number must be a non-negative integer or 0x hex string."
        ) from exc
    if parsed < 0:
        raise StateStoreError("x402 block_number must be a non-negative integer or 0x hex string.")
    return parsed


def _x402_block_hash(value: Any) -> str:
    """Validate and normalize an optional Base block hash for x402 records."""
    text = str(value or "").strip().lower()
    if not text:
        return ""
    if len(text) != 66 or not text.startswith("0x") or any(
        char not in "0123456789abcdef" for char in text[2:]
    ):
        raise StateStoreError("x402 block_hash must be a 0x-prefixed 32-byte hex string.")
    return text


class V12Mixin:
    """SatFetch persistence: watches, reports, x402, bounty, try cache."""

    # ------------------------------------------------------------------
    # x402 on-chain settlement (single payment or prepaid top-up)
    # ------------------------------------------------------------------

    def x402_payment_seen(self, tx_hash: str) -> bool:
        """Return True when a Base tx_hash was already credited."""
        tx = str(tx_hash or "").strip().lower()

        def op(conn: sqlite3.Connection) -> bool:
            row = conn.execute(
                "SELECT 1 FROM x402_payments WHERE tx_hash = ?", (tx,)
            ).fetchone()
            return row is not None

        return self._run("read the x402 payment state", op)

    def x402_reserve_tx(self, tx_hash: str, *, ttl_seconds: int = 300) -> dict[str, Any]:
        """Reserve a Base tx_hash with a unique claim token and 300-second lease."""
        tx = str(tx_hash or "").strip().lower()
        ttl = max(30, min(3600, int(ttl_seconds)))
        claim_token = secrets.token_hex(32)

        def op(conn: sqlite3.Connection) -> dict[str, Any]:
            now = self._now()
            with self._write_transaction(conn):
                if conn.execute("SELECT 1 FROM x402_payments WHERE tx_hash = ?", (tx,)).fetchone() is not None:
                    return {"status": "already_used", "reserved": False}
                existing = conn.execute(
                    "SELECT * FROM x402_tx_reservations WHERE tx_hash = ?", (tx,)
                ).fetchone()
                if existing is not None and (
                    int(existing["permanently_rejected"] or 0) == 1
                    or str(existing["status"] or "") == "permanently_rejected"
                ):
                    return {
                        "status": "permanently_rejected",
                        "reserved": False,
                        "error": str(existing["rejection_error"] or "x402_tx_permanently_rejected"),
                        "message": str(
                            existing["rejection_message"]
                            or "This Base transaction hash is permanently rejected and cannot be reused."
                        ),
                    }
                conn.execute(
                    "DELETE FROM x402_tx_reservations WHERE status = 'reserved' AND expires_at <= ?",
                    (now,),
                )
                existing = conn.execute(
                    "SELECT expires_at FROM x402_tx_reservations WHERE tx_hash = ?", (tx,)
                ).fetchone()
                if existing is not None:
                    return {
                        "status": "in_flight",
                        "reserved": False,
                        "expires_at": float(existing["expires_at"]),
                    }
                expires_at = now + ttl
                conn.execute(
                    "INSERT INTO x402_tx_reservations(tx_hash, reservation_id, reserved_at, expires_at, "
                    "claim_token, status, permanently_rejected, rejection_error, rejection_message) "
                    "VALUES(?, ?, ?, ?, ?, 'reserved', 0, '', '')",
                    (tx, claim_token, now, expires_at, claim_token),
                )
                return {
                    "status": "reserved",
                    "reserved": True,
                    "reservation_id": claim_token,
                    "claim_token": claim_token,
                    "expires_at": expires_at,
                }

        return self._run("reserve the x402 transaction", op)

    def x402_release_tx_reservation(
        self,
        tx_hash: str,
        reservation_id: str | None = None,
        *,
        claim_token: str | None = None,
    ) -> bool:
        """Release an active reservation only when the caller still owns it."""
        tx = str(tx_hash or "").strip().lower()
        token = str(claim_token if claim_token is not None else (reservation_id or "")).strip()
        if not token:
            return False

        def op(conn: sqlite3.Connection) -> bool:
            with self._write_transaction(conn):
                cursor = conn.execute(
                    "DELETE FROM x402_tx_reservations WHERE tx_hash = ? AND claim_token = ? "
                    "AND status = 'reserved'",
                    (tx, token),
                )
                return int(cursor.rowcount or 0) > 0

        return self._run("release the x402 transaction reservation", op)

    def x402_refresh_tx_lease(
        self,
        tx_hash: str,
        claim_token: str,
        *,
        extend_seconds: int = 300,
    ) -> bool:
        """Extend an active tx_hash lease only when the caller still owns the claim."""
        tx = str(tx_hash or "").strip().lower()
        token = str(claim_token or "").strip()
        extension = max(30, min(3600, int(extend_seconds)))
        if not token:
            return False

        def op(conn: sqlite3.Connection) -> bool:
            now = self._now()
            with self._write_transaction(conn):
                row = conn.execute(
                    "SELECT claim_token, status, expires_at FROM x402_tx_reservations WHERE tx_hash = ?",
                    (tx,),
                ).fetchone()
                if not _claim_holder(row, token, now):
                    return False
                cursor = conn.execute(
                    "UPDATE x402_tx_reservations SET expires_at = ? WHERE tx_hash = ? "
                    "AND claim_token = ? AND status = 'reserved'",
                    (now + extension, tx, token),
                )
                return int(cursor.rowcount or 0) == 1

        return self._run("refresh the x402 transaction lease", op)

    def x402_reject_tx_permanently(
        self,
        tx_hash: str,
        *,
        claim_token: str,
        error: str,
        message: str = "",
    ) -> dict[str, Any]:
        """Mark an actively claimed tx_hash permanently rejected without releasing it."""
        tx = str(tx_hash or "").strip().lower()

        def op(conn: sqlite3.Connection) -> dict[str, Any]:
            now = self._now()
            with self._write_transaction(conn):
                if conn.execute("SELECT 1 FROM x402_payments WHERE tx_hash = ?", (tx,)).fetchone() is not None:
                    return {"rejected": False, "replay": True}
                row = conn.execute(
                    "SELECT claim_token, status, expires_at FROM x402_tx_reservations WHERE tx_hash = ?",
                    (tx,),
                ).fetchone()
                if row is None:
                    return {"rejected": False, "claim_lost": True}
                if str(row["status"] or "") == "permanently_rejected":
                    return {"rejected": True, "permanently_rejected": True}
                if not _claim_holder(row, claim_token, now):
                    return {"rejected": False, "claim_lost": True}
                cursor = conn.execute(
                    "UPDATE x402_tx_reservations SET status = 'permanently_rejected', "
                    "permanently_rejected = 1, rejection_error = ?, rejection_message = ?, "
                    "claim_token = '', expires_at = ? WHERE tx_hash = ? AND claim_token = ? "
                    "AND status = 'reserved'",
                    (str(error)[:64], str(message)[:300], now, tx, str(claim_token)),
                )
                return {
                    "rejected": int(cursor.rowcount or 0) == 1,
                    "permanently_rejected": int(cursor.rowcount or 0) == 1,
                }

        return self._run("reject the x402 transaction permanently", op)

    def x402_credit_topup(
        self,
        *,
        tx_hash: str,
        payer: str,
        paid_micro_usdc: int,
        amount_sats: int,
        credited_sats: int,
        payment_id: str,
        payment_hash: str,
        expires_at: int,
        received_sats: int | None = None,
        provider: str = "x402_base_usdc",
        btc_eur_rate: float | None = None,
        receipt: dict[str, Any] | None = None,
        claim_token: str | None = None,
        block_number: int | str | None = None,
        block_hash: str = "",
        client_ip: str = "",
    ) -> dict[str, Any]:
        """Claim ``tx_hash`` once and credit a reusable prepaid macaroon."""
        tx = str(tx_hash or "").strip().lower()
        normalized_block_number = _x402_block_number(block_number)
        normalized_block_hash = _x402_block_hash(block_hash)
        rate = self._resolve_rate(btc_eur_rate)
        charged_sats = int(amount_sats)
        booked_sats = int(received_sats) if received_sats is not None else charged_sats
        if booked_sats < charged_sats or charged_sats <= 0:
            raise StateStoreError("x402 received_sats is below the charged amount.")
        credited_sats = int(credited_sats)
        expected_credited = topup_credited_sats(charged_sats) + (booked_sats - charged_sats)
        if credited_sats != expected_credited:
            raise StateStoreError("x402 credited_sats does not match the received amount.")
        bonus_sats = max(0, credited_sats - booked_sats)

        def op(conn: sqlite3.Connection) -> dict[str, Any]:
            now = self._now()
            with self._write_transaction(conn):
                if conn.execute("SELECT 1 FROM x402_payments WHERE tx_hash = ?", (tx,)).fetchone() is not None:
                    conn.execute(
                        "DELETE FROM x402_tx_reservations WHERE tx_hash = ? AND claim_token = ? "
                        "AND status = 'reserved'",
                        (tx, str(claim_token or "")),
                    )
                    return {"settled": False, "replay": True}
                row = conn.execute(
                    "SELECT claim_token, status, expires_at FROM x402_tx_reservations WHERE tx_hash = ?",
                    (tx,),
                ).fetchone()
                if not _claim_holder(row, claim_token, now):
                    return _claim_lost()
                conn.execute(
                    "INSERT INTO x402_payments(tx_hash, payment_rail, payer, paid_micro_usdc, "
                    "credited_sats, received_sats, endpoint, block_number, block_hash, created_at) "
                    "VALUES(?, ?, ?, ?, ?, ?, '/v1/topup', ?, ?, ?)",
                    (
                        tx,
                        X402_RAIL,
                        str(payer or ""),
                        int(paid_micro_usdc),
                        credited_sats,
                        booked_sats,
                        normalized_block_number,
                        normalized_block_hash,
                        now,
                    ),
                )
                conn.execute(
                    "DELETE FROM x402_tx_reservations WHERE tx_hash = ? AND claim_token = ? "
                    "AND status = 'reserved'",
                    (tx, str(claim_token or "")),
                )
                initial_sats = int(credited_sats)
                conn.execute(
                    "INSERT INTO prepaid_macaroons(payment_id, payment_hash, amount_sats, balance_sats, "
                    "bonus_remaining_sats, provider, created_at, activated_at, expires_at) "
                    "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        payment_id,
                        payment_hash,
                        int(amount_sats),
                        initial_sats,
                        bonus_sats,
                        provider,
                        now,
                        now,
                        int(expires_at),
                    ),
                )
                amount_eur = sats_to_eur(booked_sats, rate)
                prev_hash, row_hash = self._append_ledger_in_tx(
                    conn,
                    event_type="prepaid_topup",
                    endpoint="/v1/topup",
                    sats=booked_sats,
                    rate=rate,
                    payment_id=payment_id,
                    created_at=now,
                    receipt=receipt,
                    payment_rail=provider,
                )
                conn.execute(
                    "INSERT INTO payments(payment_id, payment_hash, endpoint, amount_sats, provider, "
                    "kind, created_at, btc_eur_rate, amount_eur, prev_hash, row_hash, payment_rail) "
                    "VALUES(?, ?, '/v1/topup', ?, ?, 'prepaid_topup', ?, ?, ?, ?, ?, ?)",
                    (payment_id, payment_hash, booked_sats, provider, now, rate, amount_eur, prev_hash, row_hash, provider),
                )
                self._record_paid_network_address_in_tx(conn, client_ip, now, provider)
                self._refresh_ledger_revision_in_tx(conn)
                return {
                    "settled": True,
                    "replay": False,
                    "payment_id": payment_id,
                    "balance_sats": initial_sats,
                    "amount_sats": int(amount_sats),
                    "received_sats": booked_sats,
                    "bonus_sats": initial_sats - int(amount_sats),
                    "expires_at": int(expires_at),
                    "created_at": now,
                }

        result = self._run("credit the x402 top-up", op)
        if result.get("settled"):
            self._bump_mutation()
            self._record_metric_safely("topup_activation", "/v1/topup")
            self._record_metric_safely("paid_call", "/v1/topup")
        return result

    def x402_settle_single(
        self,
        *,
        tx_hash: str,
        payer: str,
        paid_micro_usdc: int,
        endpoint: str,
        amount_sats: int,
        received_sats: int | None = None,
        provider: str = "x402_base_usdc",
        btc_eur_rate: float | None = None,
        receipt: dict[str, Any] | None = None,
        leftover: dict[str, Any] | None = None,
        claim_token: str | None = None,
        marketplace: dict[str, Any] | None = None,
        block_number: int | str | None = None,
        block_hash: str = "",
        client_ip: str = "",
    ) -> dict[str, Any]:
        """Claim ``tx_hash`` once and book the call plus any overpayment as prepaid."""
        tx = str(tx_hash or "").strip().lower()
        normalized_block_number = _x402_block_number(block_number)
        normalized_block_hash = _x402_block_hash(block_hash)
        rate = self._resolve_rate(btc_eur_rate)
        payment_id = "x402:" + tx[2:34]
        charged_sats = int(amount_sats)
        booked_sats = int(received_sats) if received_sats is not None else charged_sats
        if booked_sats < charged_sats or charged_sats <= 0:
            raise StateStoreError("x402 received_sats is below the charged amount.")
        max_leftover = max(0, booked_sats - charged_sats)
        leftover_sats = 0
        if leftover is not None:
            if not isinstance(leftover, dict):
                raise StateStoreError("x402 leftover_sats is invalid.")
            try:
                leftover_amount = int(leftover["amount_sats"])
                leftover_sats = int(leftover["balance_sats"])
            except (KeyError, TypeError, ValueError) as exc:
                raise StateStoreError("x402 leftover_sats is invalid.") from exc
            if leftover_amount < 0 or leftover_amount != leftover_sats or leftover_sats > max_leftover:
                raise StateStoreError("x402 leftover_sats exceeds the received overpayment.")
        if leftover_sats != max_leftover:
            raise StateStoreError("x402 overpayment must be booked as prepaid leftover.")

        def op(conn: sqlite3.Connection) -> dict[str, Any]:
            now = self._now()
            with self._write_transaction(conn):
                if conn.execute("SELECT 1 FROM x402_payments WHERE tx_hash = ?", (tx,)).fetchone() is not None:
                    conn.execute(
                        "DELETE FROM x402_tx_reservations WHERE tx_hash = ? AND claim_token = ? "
                        "AND status = 'reserved'",
                        (tx, str(claim_token or "")),
                    )
                    return {"settled": False, "replay": True}
                row = conn.execute(
                    "SELECT claim_token, status, expires_at FROM x402_tx_reservations WHERE tx_hash = ?",
                    (tx,),
                ).fetchone()
                if not _claim_holder(row, claim_token, now):
                    return _claim_lost()
                conn.execute(
                    "INSERT INTO x402_payments(tx_hash, payment_rail, payer, paid_micro_usdc, "
                    "credited_sats, received_sats, endpoint, block_number, block_hash, created_at) "
                    "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        tx,
                        X402_RAIL,
                        str(payer or ""),
                        int(paid_micro_usdc),
                        charged_sats,
                        booked_sats,
                        endpoint,
                        normalized_block_number,
                        normalized_block_hash,
                        now,
                    ),
                )
                conn.execute(
                    "DELETE FROM x402_tx_reservations WHERE tx_hash = ? AND claim_token = ? "
                    "AND status = 'reserved'",
                    (tx, str(claim_token or "")),
                )
                single_eur = sats_to_eur(charged_sats, rate)
                prev_hash, row_hash = self._append_ledger_in_tx(
                    conn,
                    event_type="single",
                    endpoint=endpoint,
                    sats=charged_sats,
                    rate=rate,
                    payment_id=payment_id,
                    created_at=now,
                    receipt=receipt,
                    payment_rail=provider,
                )
                conn.execute(
                    "INSERT INTO payments(payment_id, payment_hash, endpoint, amount_sats, provider, "
                    "kind, created_at, btc_eur_rate, amount_eur, prev_hash, row_hash, payment_rail) "
                    "VALUES(?, ?, ?, ?, ?, 'single', ?, ?, ?, ?, ?, ?)",
                    (payment_id, tx[2:], endpoint, charged_sats, provider, now, rate, single_eur, prev_hash, row_hash, provider),
                )
                if leftover_sats > 0:
                    leftover_id = str(leftover["payment_id"])
                    leftover_eur = sats_to_eur(leftover_sats, rate)
                    prev_hash, row_hash = self._append_ledger_in_tx(
                        conn,
                        event_type="prepaid_topup",
                        endpoint=endpoint,
                        sats=leftover_sats,
                        rate=rate,
                        payment_id=leftover_id,
                        created_at=now,
                        receipt=None,
                        payment_rail=provider,
                    )
                    conn.execute(
                        "INSERT INTO payments(payment_id, payment_hash, endpoint, amount_sats, provider, "
                        "kind, created_at, btc_eur_rate, amount_eur, prev_hash, row_hash, payment_rail) "
                        "VALUES(?, ?, ?, ?, ?, 'prepaid_topup', ?, ?, ?, ?, ?, ?)",
                        (
                            leftover_id,
                            str(leftover["payment_hash"]),
                            endpoint,
                            leftover_sats,
                            provider,
                            now,
                            rate,
                            leftover_eur,
                            prev_hash,
                            row_hash,
                            provider,
                        ),
                    )
                    conn.execute(
                        "INSERT INTO prepaid_macaroons(payment_id, payment_hash, amount_sats, "
                        "balance_sats, bonus_remaining_sats, provider, created_at, activated_at, expires_at) "
                        "VALUES(?, ?, ?, ?, 0, ?, ?, ?, ?)",
                        (
                            leftover_id,
                            str(leftover["payment_hash"]),
                            int(leftover["amount_sats"]),
                            leftover_sats,
                            provider,
                            now,
                            now,
                            int(leftover["expires_at"]),
                        ),
                    )
                if marketplace:
                    credited = self._credit_marketplace_call_in_tx(
                        conn,
                        slug=str(marketplace.get("slug") or ""),
                        price_sats=int(marketplace.get("price_sats") or 0),
                        payment_id=payment_id,
                        tx_hash=tx,
                        now=now,
                    )
                    if not credited.get("ok"):
                        raise StateStoreError(
                            f"Marketplace settlement failed: {credited.get('error')}"
                        )
                self._record_paid_network_address_in_tx(conn, client_ip, now, provider)
                self._refresh_ledger_revision_in_tx(conn)
                total, total_eur, milestone_now = self._apply_milestone_in_tx(conn, rate)
                return {
                    "settled": True,
                    "replay": False,
                    "payment_id": payment_id,
                    "received_sats": booked_sats,
                    "total_sats": total,
                    "total_eur": total_eur,
                    "milestone_reached_now": milestone_now,
                }

        result = self._run("settle the x402 payment", op)
        if result.get("settled"):
            self._bump_mutation()
            self._record_metric_safely("paid_call", endpoint)
        if result.get("settled") and result.get("milestone_reached_now"):
            self._log_milestone(int(result.get("total_sats") or 0), float(result.get("total_eur") or 0.0), rate)
        return result

    # ------------------------------------------------------------------
    # Scheduled watches
    # ------------------------------------------------------------------

    def count_active_watches(self) -> int:
        def op(conn: sqlite3.Connection) -> int:
            row = conn.execute(
                "SELECT COUNT(*) AS n FROM watches WHERE status = 'active' AND expires_at > ?",
                (self._now(),),
            ).fetchone()
            return int(row["n"])

        return self._run("count active watches", op)

    def create_watch(self, watch: dict[str, Any]) -> dict[str, Any]:
        """Expire old watches and enforce global and per-domain caps atomically."""
        duration_key = "30d" if int(watch["duration_days"]) >= 30 else "7d"
        max_checks = int(WATCH_MAX_CHECKS[duration_key])
        max_total_bytes = int(WATCH_TOTAL_BYTES_BUDGETS[duration_key])

        def op(conn: sqlite3.Connection) -> dict[str, Any]:
            now = self._now()
            domain = str(watch.get("domain") or "").strip().lower()
            with self._write_transaction(conn):
                conn.execute(
                    "UPDATE watches SET status = 'expired' WHERE status IN ('active', 'suspended_failing') "
                    "AND (expires_at <= ? OR (max_checks > 0 AND checks_completed >= max_checks))",
                    (now,),
                )
                domain_active = conn.execute(
                    "SELECT COUNT(*) AS n FROM watches WHERE status = 'active' "
                    "AND expires_at > ? AND domain = ?",
                    (now, domain),
                ).fetchone()
                if int(domain_active["n"]) >= MAX_ACTIVE_WATCHES_PER_DOMAIN:
                    raise StateStoreError("watch_domain_limit_reached")
                active = conn.execute(
                    "SELECT COUNT(*) AS n FROM watches WHERE status = 'active' AND expires_at > ?",
                    (now,),
                ).fetchone()
                if int(active["n"]) >= WATCH_MAX_ACTIVE:
                    raise StateStoreError("watch_limit_reached")
                conn.execute(
                    "INSERT INTO watches(watch_id, read_token_hash, url, domain, duration_days, price_sats, "
                    "notify, webhook_url, nostr_npub, status, created_at, expires_at, next_check_at, "
                    "last_change_at, check_count, payment_rail, max_checks, checks_completed, "
                    "consecutive_failures, bytes_used, max_total_bytes, consecutive_changes) "
                    "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, 0, ?, ?, 0, 0, 0, ?, 0)",
                    (
                        watch["watch_id"],
                        watch["read_token_hash"],
                        watch["url"],
                        domain,
                        int(watch["duration_days"]),
                        int(watch["price_sats"]),
                        watch["notify"],
                        watch.get("webhook_url", ""),
                        watch.get("nostr_npub", ""),
                        now,
                        float(watch["expires_at"]),
                        now,
                        now,
                        str(watch.get("payment_rail") or LIGHTNING_RAIL),
                        max_checks,
                        max_total_bytes,
                    ),
                )
            return {
                "watch_id": watch["watch_id"],
                "expires_at": float(watch["expires_at"]),
                "next_check_at": now,
                "max_checks": max_checks,
                "bytes_used": 0,
                "max_total_bytes": max_total_bytes,
            }

        return self._run("create the watch", op)

    def get_watch(self, watch_id: str, read_token: str, *, now: float | None = None) -> dict[str, Any] | None:
        """Return a watch and its latest checks when the read token matches."""
        token_hash = _hash_token(read_token)
        current = self._now() if now is None else now

        def op(conn: sqlite3.Connection) -> dict[str, Any] | None:
            row = conn.execute(
                "SELECT * FROM watches WHERE watch_id = ?", (str(watch_id or ""),)
            ).fetchone()
            if row is None:
                return None
            import hmac as _hmac

            if not _hmac.compare_digest(str(row["read_token_hash"]), token_hash):
                return None
            checks = conn.execute(
                "SELECT checked_at, http_status, content_sha256, tls_days_remaining, changed, error "
                "FROM watch_checks WHERE watch_id = ? ORDER BY id DESC LIMIT 20",
                (row["watch_id"],),
            ).fetchall()
            data = dict(row)
            data.pop("read_token_hash", None)
            data.pop("webhook_claim_id", None)
            data.pop("webhook_claim_expires_at", None)
            data["active"] = (
                data["status"] == "active"
                and float(data["expires_at"]) > current
                and (int(data.get("max_checks") or 0) <= 0 or int(data.get("checks_completed") or 0) < int(data["max_checks"] or 0))
            )
            data["churn_throttled"] = (
                int(data.get("consecutive_changes") or 0) >= WATCH_CHURN_BACKOFF_AFTER
            )
            data["recent_checks"] = [dict(item) for item in checks]
            return data

        return self._run("read the watch", op)

    def due_watches(self, *, now: float | None = None, limit: int = 15) -> list[dict[str, Any]]:
        current = self._now() if now is None else now

        def op(conn: sqlite3.Connection) -> list[dict[str, Any]]:
            rows = conn.execute(
                "SELECT * FROM watches WHERE status = 'active' AND expires_at > ? "
                "AND (max_checks <= 0 OR checks_completed < max_checks) AND next_check_at <= ? "
                "ORDER BY next_check_at ASC LIMIT ?",
                (current, current, max(1, min(100, int(limit)))),
            ).fetchall()
            return [dict(row) for row in rows]

        return self._run("read due watches", op)

    def expire_watches(self, *, now: float | None = None) -> int:
        current = self._now() if now is None else now

        def op(conn: sqlite3.Connection) -> int:
            with self._write_transaction(conn):
                cursor = conn.execute(
                    "UPDATE watches SET status = 'expired' "
                    "WHERE status IN ('active', 'suspended_failing') AND "
                    "(expires_at <= ? OR (max_checks > 0 AND checks_completed >= max_checks))",
                    (current,),
                )
                return int(cursor.rowcount or 0)

        return self._run("expire watches", op)

    def claim_watch_webhook(self, watch_id: str, *, now: float | None = None) -> dict[str, Any]:
        """Atomically claim one webhook delivery under cooldown and lifetime limits."""
        current = self._now() if now is None else float(now)

        def op(conn: sqlite3.Connection) -> dict[str, Any]:
            with self._write_transaction(conn):
                row = conn.execute(
                    "SELECT status, expires_at, duration_days, webhook_last_sent_at, "
                    "webhook_delivery_count, webhook_claim_expires_at FROM watches WHERE watch_id = ?",
                    (str(watch_id),),
                ).fetchone()
                if row is None or row["status"] != "active" or float(row["expires_at"]) <= current:
                    return {"allowed": False, "reason": "inactive"}
                duration_key = "30d" if int(row["duration_days"] or 0) >= 30 else "7d"
                if int(row["webhook_delivery_count"] or 0) >= int(WATCH_WEBHOOK_MAX_DELIVERIES[duration_key]):
                    return {"allowed": False, "reason": "delivery_limit_reached"}
                last_sent = row["webhook_last_sent_at"]
                if last_sent is not None and current - float(last_sent) < WATCH_WEBHOOK_COOLDOWN_SECONDS:
                    return {
                        "allowed": False,
                        "reason": "cooldown",
                        "retry_after_seconds": round(WATCH_WEBHOOK_COOLDOWN_SECONDS - (current - float(last_sent)), 3),
                    }
                if float(row["webhook_claim_expires_at"] or 0) > current:
                    return {"allowed": False, "reason": "in_flight"}
                claim_id = secrets.token_hex(12)
                conn.execute(
                    "UPDATE watches SET webhook_claim_id = ?, webhook_claim_expires_at = ? WHERE watch_id = ?",
                    (claim_id, current + 120.0, str(watch_id)),
                )
                return {"allowed": True, "claim_id": claim_id, "expires_at": current + 120.0}

        return self._run("claim the watch webhook", op)

    def complete_watch_webhook(
        self, watch_id: str, claim_id: str, *, sent_at: float | None = None
    ) -> bool:
        """Record a successful webhook delivery and clear its claim."""
        current = self._now() if sent_at is None else float(sent_at)

        def op(conn: sqlite3.Connection) -> bool:
            with self._write_transaction(conn):
                row = conn.execute(
                    "SELECT webhook_claim_id, webhook_delivery_count FROM watches WHERE watch_id = ?",
                    (str(watch_id),),
                ).fetchone()
                if row is None or str(row["webhook_claim_id"] or "") != str(claim_id):
                    return False
                conn.execute(
                    "UPDATE watches SET webhook_delivery_count = ?, webhook_last_sent_at = ?, "
                    "webhook_claim_id = '', webhook_claim_expires_at = 0 WHERE watch_id = ?",
                    (int(row["webhook_delivery_count"] or 0) + 1, current, str(watch_id)),
                )
                return True

        return self._run("complete the watch webhook delivery", op)

    def release_watch_webhook_claim(self, watch_id: str, claim_id: str) -> bool:
        """Release an unsuccessful webhook claim without consuming the cooldown."""

        def op(conn: sqlite3.Connection) -> bool:
            with self._write_transaction(conn):
                cursor = conn.execute(
                    "UPDATE watches SET webhook_claim_id = '', webhook_claim_expires_at = 0 "
                    "WHERE watch_id = ? AND webhook_claim_id = ?",
                    (str(watch_id), str(claim_id)),
                )
                return int(cursor.rowcount or 0) > 0

        return self._run("release the watch webhook claim", op)

    def record_watch_check(
        self,
        *,
        watch_id: str,
        checked_at: float,
        next_check_at: float,
        http_status: int | None,
        content_sha256: str | None,
        tls_days_remaining: int | None,
        changed: bool,
        error: str,
        expected_content_sha256: str | None,
        expected_http_status: int | None,
        expected_tls_days: int | None,
        bytes_used: int = 0,
    ) -> dict[str, Any]:
        """Store one check result with optimistic compare-and-set on the baseline.

        ``expected_*`` are the baseline values read by the worker before the check.
        If a concurrent worker already updated the watch, this write is a no-op so a
        change is notified exactly once.
        """

        def op(conn: sqlite3.Connection) -> dict[str, Any]:
            with self._write_transaction(conn):
                row = conn.execute("SELECT * FROM watches WHERE watch_id = ?", (watch_id,)).fetchone()
                if row is None or row["status"] != "active":
                    return {"updated": False}
                if (row["last_content_sha256"] or None) != (expected_content_sha256 or None) or row["last_status"] != expected_http_status:
                    return {"updated": False}
                conn.execute(
                    "INSERT INTO watch_checks(watch_id, checked_at, http_status, content_sha256, "
                    "tls_days_remaining, changed, error) VALUES(?, ?, ?, ?, ?, ?, ?)",
                    (
                        watch_id,
                        checked_at,
                        http_status,
                        content_sha256,
                        tls_days_remaining,
                        1 if changed else 0,
                        error[:500],
                    ),
                )
                new_status = http_status if http_status is not None else row["last_status"]
                new_hash = content_sha256 if content_sha256 is not None else row["last_content_sha256"]
                new_tls = tls_days_remaining if tls_days_remaining is not None else row["last_tls_days"]
                failed = bool(error) or http_status is None or int(http_status) >= 400
                previous_failures = int(row["consecutive_failures"] or 0)
                new_failures = previous_failures + 1 if failed else 0
                new_completed = int(row["checks_completed"] or 0) + 1
                duration_key = "30d" if int(row["duration_days"] or 0) >= 30 else "7d"
                max_checks = int(row["max_checks"] or 0)
                if max_checks <= 0:
                    max_checks = int(WATCH_MAX_CHECKS[duration_key])
                previous_bytes = int(row["bytes_used"] or 0)
                check_bytes = max(0, min(int(bytes_used or 0), int(WATCH_CHECK_BYTES_CAP)))
                new_bytes = previous_bytes + check_bytes
                max_total_bytes = int(row["max_total_bytes"] or 0)
                if max_total_bytes <= 0:
                    max_total_bytes = int(WATCH_TOTAL_BYTES_BUDGETS[duration_key])
                previous_changes = int(row["consecutive_changes"] or 0)
                new_changes = previous_changes + 1 if changed else 0
                effective_next = float(next_check_at)
                if new_changes >= WATCH_CHURN_BACKOFF_AFTER:
                    backoff_index = min(
                        new_changes - WATCH_CHURN_BACKOFF_AFTER,
                        len(WATCH_CHURN_BACKOFF_SECONDS) - 1,
                    )
                    effective_next = float(checked_at) + float(WATCH_CHURN_BACKOFF_SECONDS[backoff_index])
                completed_at = max(float(checked_at), self._now())
                if new_bytes >= max_total_bytes:
                    final_status = "budget_exhausted"
                elif completed_at >= float(row["expires_at"]) or new_completed >= max_checks:
                    final_status = "expired"
                elif new_failures >= 5:
                    final_status = "suspended_failing"
                else:
                    final_status = "active"
                cursor = conn.execute(
                    "UPDATE watches SET last_checked_at = ?, next_check_at = ?, last_status = ?, "
                    "last_content_sha256 = ?, last_tls_days = ?, last_change_at = CASE WHEN ? THEN ? ELSE last_change_at END, "
                    "last_error = ?, check_count = check_count + 1, checks_completed = ?, "
                    "max_checks = ?, consecutive_failures = ?, bytes_used = ?, max_total_bytes = ?, "
                    "consecutive_changes = ?, status = ? "
                    "WHERE watch_id = ? AND status = 'active'",
                    (
                        checked_at,
                        effective_next,
                        new_status,
                        new_hash,
                        new_tls,
                        1 if changed else 0,
                        checked_at,
                        error[:500],
                        new_completed,
                        max_checks,
                        new_failures,
                        new_bytes,
                        max_total_bytes,
                        new_changes,
                        final_status,
                        watch_id,
                    ),
                )
                if int(cursor.rowcount or 0) != 1:
                    return {"updated": False}
                # Keep history bounded per watch.
                conn.execute(
                    "DELETE FROM watch_checks WHERE watch_id = ? AND id NOT IN "
                    "(SELECT id FROM watch_checks WHERE watch_id = ? ORDER BY id DESC LIMIT 200)",
                    (watch_id, watch_id),
                )
                return {
                    "updated": True,
                    "tls_days_remaining": new_tls,
                    "status": final_status,
                    "checks_completed": new_completed,
                    "max_checks": max_checks,
                    "consecutive_failures": new_failures,
                    "bytes_used": new_bytes,
                    "max_total_bytes": max_total_bytes,
                    "consecutive_changes": new_changes,
                    "churn_throttled": new_changes >= WATCH_CHURN_BACKOFF_AFTER,
                    "next_check_at": effective_next,
                }

        return self._run("record the watch check", op)

    # ------------------------------------------------------------------
    # Public proof reports
    # ------------------------------------------------------------------

    def store_public_report(self, report: dict[str, Any], *, now: float | None = None) -> bool:
        """Store a public report; returns False when the 2,000-report cap is full."""
        current = float(self._now()) if now is None else now

        def op(conn: sqlite3.Connection) -> bool:
            with self._write_transaction(conn):
                conn.execute("DELETE FROM public_reports WHERE expires_at <= ?", (current,))
                count = conn.execute(
                    "SELECT COUNT(*) AS n FROM public_reports WHERE expires_at > ?", (current,)
                ).fetchone()
                if int(count["n"]) >= REPORT_MAX_STORED:
                    return False
                conn.execute(
                    "INSERT INTO public_reports(report_id, kind, target, score, content_sha256, fetched_at_utc, "
                    "report_json, created_at, expires_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        str(report["report_id"]),
                        str(report["kind"]),
                        str(report["target"]),
                        int(report["score"]),
                        str(report["content_sha256"]),
                        str(report["fetched_at_utc"]),
                        json.dumps(report, ensure_ascii=False, separators=(",", ":")),
                        current,
                        current + REPORT_TTL_SECONDS,
                    ),
                )
                return True

        return self._run("store the public report", op)

    def get_public_report(self, report_id: str, *, now: float | None = None) -> dict[str, Any] | None:
        current = float(self._now()) if now is None else now

        def op(conn: sqlite3.Connection) -> dict[str, Any] | None:
            row = conn.execute(
                "SELECT report_json, expires_at FROM public_reports WHERE report_id = ? AND expires_at > ?",
                (str(report_id or ""), current),
            ).fetchone()
            if row is None:
                return None
            try:
                data = json.loads(row["report_json"])
            except (TypeError, ValueError):
                return None
            if not isinstance(data, dict):
                return None
            data["expires_at_epoch"] = float(row["expires_at"])
            return data

        return self._run("read the public report", op)

    # ------------------------------------------------------------------
    # Bounty pioneers
    # ------------------------------------------------------------------

    def bounty_claim(
        self,
        *,
        npub: str,
        pubkey: str,
        receipt_id: str,
        reward_eur: float,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Register a verified pioneer once; receipt_id and pubkey must be unique."""
        current = time.time() if now is None else now

        def op(conn: sqlite3.Connection) -> dict[str, Any]:
            with self._write_transaction(conn):
                by_receipt = conn.execute(
                    "SELECT npub FROM bounty_pioneers WHERE receipt_id = ?", (receipt_id,)
                ).fetchone()
                if by_receipt is not None:
                    if str(by_receipt["npub"]) == npub:
                        return {"created": False, "already": True, "npub": npub}
                    return {"created": False, "already": False, "reason": "receipt_already_used"}
                existing = conn.execute(
                    "SELECT * FROM bounty_pioneers WHERE npub = ? OR pubkey = ?", (npub, pubkey)
                ).fetchone()
                if existing is not None:
                    return {"created": False, "already": True, "npub": str(existing["npub"])}
                conn.execute(
                    "INSERT INTO bounty_pioneers(npub, pubkey, receipt_id, reward_eur, created_at) "
                    "VALUES(?, ?, ?, ?, ?)",
                    (npub, pubkey, receipt_id, float(reward_eur), current),
                )
                return {"created": True, "already": False, "npub": npub}

        return self._run("record the bounty claim", op)

    def list_bounty_pioneers(self, limit: int = 100) -> list[dict[str, Any]]:
        def op(conn: sqlite3.Connection) -> list[dict[str, Any]]:
            rows = conn.execute(
                "SELECT npub, reward_eur, created_at FROM bounty_pioneers ORDER BY created_at ASC LIMIT ?",
                (max(1, min(500, int(limit))),),
            ).fetchall()
            return [dict(row) for row in rows]

        return self._run("list bounty pioneers", op)

    def is_bounty_pioneer(self, pubkey: str) -> bool:
        def op(conn: sqlite3.Connection) -> bool:
            row = conn.execute(
                "SELECT 1 FROM bounty_pioneers WHERE pubkey = ?", (str(pubkey or ""),)
            ).fetchone()
            return row is not None

        return self._run("read the bounty pioneer state", op)

    # ------------------------------------------------------------------
    # /v1/try/{tool} cached sample responses
    # ------------------------------------------------------------------

    def get_try_cache_state(
        self,
        tool: str,
        *,
        max_age_seconds: float = 86_400.0,
        now: float | None = None,
    ) -> dict[str, Any]:
        current = self._now() if now is None else float(now)

        def op(conn: sqlite3.Connection) -> dict[str, Any]:
            row = conn.execute(
                "SELECT payload_json, created_at, negative_until, negative_error, refresh_after, "
                "negative_count FROM try_cache WHERE tool = ?",
                (str(tool),),
            ).fetchone()
            if row is None:
                return {
                    "payload": None,
                    "created_at": 0.0,
                    "fresh": False,
                    "negative_until": 0.0,
                    "negative_error": "",
                    "refresh_after": 0.0,
                    "negative_count": 0,
                    "now": current,
                }
            payload = None
            try:
                parsed = json.loads(row["payload_json"])
            except (TypeError, ValueError):
                parsed = None
            if isinstance(parsed, dict) and isinstance(parsed.get("result"), dict):
                payload = parsed
            created_at = float(row["created_at"])
            return {
                "payload": payload,
                "created_at": created_at,
                "fresh": payload is not None and current - created_at <= float(max_age_seconds),
                "negative_until": float(row["negative_until"] or 0),
                "negative_error": str(row["negative_error"] or ""),
                "refresh_after": float(row["refresh_after"] or 0),
                "negative_count": int(row["negative_count"] or 0),
                "now": current,
            }

        return self._run("read the try cache", op)

    def get_try_cache(self, tool: str, *, max_age_seconds: float = 86_400.0) -> dict[str, Any] | None:
        state = self.get_try_cache_state(tool, max_age_seconds=max_age_seconds)
        return state["payload"] if state["fresh"] else None

    def set_try_cache(self, tool: str, payload: dict[str, Any]) -> None:
        def op(conn: sqlite3.Connection) -> None:
            now = self._now()
            with self._write_transaction(conn):
                conn.execute(
                    "INSERT INTO try_cache(tool, payload_json, created_at, negative_until, negative_error, refresh_after, negative_count) "
                    "VALUES(?, ?, ?, 0, '', 0, 0) ON CONFLICT(tool) DO UPDATE SET "
                    "payload_json = excluded.payload_json, created_at = excluded.created_at, "
                    "negative_until = 0, negative_error = '', refresh_after = 0, negative_count = 0",
                    (str(tool), json.dumps(payload, ensure_ascii=False, separators=(",", ":")), now),
                )

        self._run("write the try cache", op)

    @staticmethod
    def _try_backoff_seconds(failure_count: int, ttl_seconds: float | None) -> float:
        if ttl_seconds is not None:
            return max(1.0, float(ttl_seconds))
        schedule = TRY_NEGATIVE_BACKOFF_SECONDS
        index = min(max(1, int(failure_count)), len(schedule)) - 1
        return float(schedule[index])

    def _next_try_failure(
        self, conn: sqlite3.Connection, tool: str, ttl_seconds: float | None
    ) -> tuple[bool, int, float, float]:
        row = conn.execute(
            "SELECT negative_count FROM try_cache WHERE tool = ?", (tool,)
        ).fetchone()
        previous_count = int(row["negative_count"] or 0) if row is not None else 0
        failure_count = previous_count + 1
        delay = self._try_backoff_seconds(failure_count, ttl_seconds)
        return row is not None, failure_count, delay, self._now() + delay

    def set_try_negative(
        self, tool: str, error: str = "", *, ttl_seconds: float | None = None
    ) -> dict[str, Any]:
        def op(conn: sqlite3.Connection) -> dict[str, Any]:
            with self._write_transaction(conn):
                exists, failure_count, delay, until = self._next_try_failure(
                    conn, str(tool), ttl_seconds
                )
                if exists:
                    conn.execute(
                        "UPDATE try_cache SET negative_until = ?, negative_error = ?, "
                        "refresh_after = ?, negative_count = ? WHERE tool = ?",
                        (until, str(error)[:200], until, failure_count, str(tool)),
                    )
                else:
                    conn.execute(
                        "INSERT INTO try_cache(tool, payload_json, created_at, negative_until, "
                        "negative_error, refresh_after, negative_count) VALUES(?, '', 0, ?, ?, ?, ?)",
                        (str(tool), until, str(error)[:200], until, failure_count),
                    )
                return {
                    "negative_until": until,
                    "retry_after_seconds": delay,
                    "negative_count": failure_count,
                }

        return self._run("write the try negative cache", op)

    def set_try_refresh_cooldown(
        self, tool: str, *, ttl_seconds: float | None = None
    ) -> dict[str, Any]:
        def op(conn: sqlite3.Connection) -> dict[str, Any]:
            with self._write_transaction(conn):
                exists, failure_count, delay, until = self._next_try_failure(
                    conn, str(tool), ttl_seconds
                )
                if exists:
                    conn.execute(
                        "UPDATE try_cache SET refresh_after = ?, negative_until = 0, "
                        "negative_error = '', negative_count = ? WHERE tool = ?",
                        (until, failure_count, str(tool)),
                    )
                else:
                    conn.execute(
                        "INSERT INTO try_cache(tool, payload_json, created_at, negative_until, "
                        "negative_error, refresh_after, negative_count) VALUES(?, '', 0, 0, '', ?, ?)",
                        (str(tool), until, failure_count),
                    )
                return {
                    "refresh_after": until,
                    "retry_after_seconds": delay,
                    "negative_count": failure_count,
                }

        return self._run("write the try refresh cooldown", op)

    def get_mcp_idempotency(self, key: str, *, now: float | None = None) -> dict[str, Any] | None:
        current = self._now() if now is None else float(now)

        def op(conn: sqlite3.Connection) -> dict[str, Any] | None:
            row = conn.execute(
                "SELECT request_hash, status_code, content_json, headers_json, expires_at "
                "FROM mcp_idempotency WHERE idempotency_key = ?",
                (str(key),),
            ).fetchone()
            if row is None or float(row["expires_at"] or 0) <= current:
                return None
            try:
                content = json.loads(row["content_json"])
                headers = json.loads(row["headers_json"])
            except (TypeError, ValueError):
                return None
            if not isinstance(content, dict) or not isinstance(headers, dict):
                return None
            return {
                "request_hash": str(row["request_hash"]),
                "status_code": int(row["status_code"]),
                "content": content,
                "headers": {str(k): str(v) for k, v in headers.items()},
                "expires_at": float(row["expires_at"]),
            }

        return self._run("read the MCP idempotency cache", op)

    def set_mcp_idempotency(
        self,
        key: str,
        *,
        request_hash: str,
        status_code: int,
        content: dict[str, Any],
        headers: dict[str, str],
        ttl_seconds: float = 86_400.0,
    ) -> None:
        def op(conn: sqlite3.Connection) -> None:
            now = self._now()
            expires_at = now + max(60.0, float(ttl_seconds))
            conn.execute("DELETE FROM mcp_idempotency WHERE expires_at <= ?", (now,))
            conn.execute(
                "INSERT INTO mcp_idempotency(idempotency_key, request_hash, status_code, "
                "content_json, headers_json, created_at, expires_at) VALUES(?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(idempotency_key) DO UPDATE SET request_hash = excluded.request_hash, "
                "status_code = excluded.status_code, content_json = excluded.content_json, "
                "headers_json = excluded.headers_json, created_at = excluded.created_at, "
                "expires_at = excluded.expires_at",
                (
                    str(key),
                    str(request_hash),
                    int(status_code),
                    json.dumps(content, ensure_ascii=False, separators=(",", ":")),
                    json.dumps(headers, ensure_ascii=False, separators=(",", ":")),
                    now,
                    expires_at,
                ),
            )

        def write(conn: sqlite3.Connection) -> None:
            with self._write_transaction(conn):
                op(conn)

        self._run("write the MCP idempotency cache", write)

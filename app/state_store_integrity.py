"""StateStore mixin: Audit hash-chain verification, cross-process leases, caches and maintenance.

Kept separate from the public StateStore facade so each area can be tested and
reviewed on its own without changing the database contract.
"""

from __future__ import annotations

import hmac
import json
import sqlite3
import time
import uuid
from datetime import datetime, timezone
from .errors import StateStoreError
from .ledger import (
    AuditResult,
    GENESIS_HASH,
    HMAC_MAC_META_KEY,
    HMAC_START_META_KEY,
    REVISION_META_KEY,
    compute_dataset_mac,
    compute_row_hash,
    create_integrity_triggers,
    drop_integrity_triggers,
    hmac_start_mac,
    linked_row_matches,
    parse_revision_row,
    revision_valid_for_key,
    sign_ledger_revision,
    verify_chain_in_connection,
    verify_database_snapshot,
)
from .state_store_base import (
    INTEGRITY_STATE_META_KEY,
    LEADER_LEASE_META_KEY,
    TOPUP_STATUS_CACHE_MAX_ENTRIES,
    _INTEGRITY_TRIGGER_ACTIONS,
    _INTEGRITY_TRIGGER_TABLES,
    _integrity_trigger_name,
    _integrity_trigger_sql,
    _normalize_sql,
    logger,
)


class IntegrityMixin:
    """Audit hash-chain verification, cross-process leases, caches and maintenance."""

    # ------------------------------------------------------------------
    # Audit hash-chain and accounting breakdown
    # ------------------------------------------------------------------

    def _fail_audit_chain(self, reason: str, *, row_id: int | None = None) -> bool:
        logger.error("Audit hash chain verification failed: %s (row=%s)", reason, row_id)
        details: dict[str, Any] = {"database": self._db_path.name, "reason": reason}
        if row_id is not None:
            details["row_id"] = int(row_id)
        now = self._now()
        with self._integrity_lock:
            state = dict(self._integrity_state)
            state.update(
                {
                    "ok": False,
                    "audit_chain": False,
                    "reason": reason or "audit_chain_invalid",
                    "checked_at": datetime.fromtimestamp(now, tz=timezone.utc)
                    .isoformat(timespec="seconds")
                    .replace("+00:00", "Z"),
                    "checked_at_epoch": now,
                }
            )
            self._integrity_state = state
        self._emit_alert("audit_chain_invalid", "The financial audit hash chain failed verification.", details)
        return False

    # ------------------------------------------------------------------
    # Cross-process coordination: leader lease, integrity state and caches
    # ------------------------------------------------------------------

    def try_acquire_leader_lease(self, owner: str, ttl_seconds: float) -> bool:
        """Acquire or renew the maintenance/backup/integrity leader lease."""
        now = self._now()
        expires_at = now + max(1.0, float(ttl_seconds))

        def op(conn: sqlite3.Connection) -> bool:
            with self._write_transaction(conn):
                row = conn.execute(
                    "SELECT value FROM meta WHERE key = ?", (LEADER_LEASE_META_KEY,)
                ).fetchone()
                if row is not None:
                    try:
                        current = json.loads(str(row["value"]))
                    except (TypeError, ValueError):
                        current = None
                    if isinstance(current, dict):
                        current_owner = str(current.get("owner") or "")
                        current_expiry = float(current.get("expires_at") or 0.0)
                        if current_owner and current_owner != owner and current_expiry > now:
                            return False
                payload = json.dumps(
                    {"owner": owner, "expires_at": expires_at}, separators=(",", ":")
                )
                conn.execute(
                    "INSERT INTO meta(key, value) VALUES(?, ?) "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    (LEADER_LEASE_META_KEY, payload),
                )
                return True

        return bool(self._run("acquire the leader lease", op))

    def release_leader_lease(self, owner: str) -> None:
        def op(conn: sqlite3.Connection) -> None:
            with self._write_transaction(conn):
                row = conn.execute(
                    "SELECT value FROM meta WHERE key = ?", (LEADER_LEASE_META_KEY,)
                ).fetchone()
                if row is None:
                    return
                try:
                    current = json.loads(str(row["value"]))
                except (TypeError, ValueError):
                    return
                if isinstance(current, dict) and str(current.get("owner") or "") == owner:
                    conn.execute(
                        "DELETE FROM meta WHERE key = ?", (LEADER_LEASE_META_KEY,)
                    )

        try:
            self._run("release the leader lease", op)
        except StateStoreError:
            logger.debug("Could not release the leader lease.", exc_info=True)

    def read_leader_lease(self) -> dict[str, Any] | None:
        def op(conn: sqlite3.Connection) -> dict[str, Any] | None:
            row = conn.execute(
                "SELECT value FROM meta WHERE key = ?", (LEADER_LEASE_META_KEY,)
            ).fetchone()
            if row is None:
                return None
            try:
                parsed = json.loads(str(row["value"]))
            except (TypeError, ValueError):
                return None
            return parsed if isinstance(parsed, dict) else None

        return self._run("read the leader lease", op)

    def save_integrity_state(self, state: dict[str, Any]) -> None:
        payload = json.dumps(state, sort_keys=True, separators=(",", ":"))

        def op(conn: sqlite3.Connection) -> None:
            with self._write_transaction(conn):
                conn.execute(
                    "INSERT INTO meta(key, value) VALUES(?, ?) "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    (INTEGRITY_STATE_META_KEY, payload),
                )

        self._run("save the integrity state", op)

    def read_integrity_state(self) -> dict[str, Any] | None:
        def op(conn: sqlite3.Connection) -> dict[str, Any] | None:
            row = conn.execute(
                "SELECT value FROM meta WHERE key = ?", (INTEGRITY_STATE_META_KEY,)
            ).fetchone()
            if row is None:
                return None
            try:
                parsed = json.loads(str(row["value"]))
            except (TypeError, ValueError):
                return None
            return parsed if isinstance(parsed, dict) else None

        return self._run("read the integrity state", op)

    def read_topup_status_cache(self, payment_hash: str) -> bool | None:
        """Read a non-expired top-up status from ephemeral.db."""
        normalized = (payment_hash or "").strip().lower()
        now = self._now()

        def op(conn: sqlite3.Connection) -> bool | None:
            row = conn.execute(
                "SELECT paid, expires_at FROM topup_status_cache WHERE payment_hash = ?",
                (normalized,),
            ).fetchone()
            if row is None or float(row["expires_at"]) <= now:
                return None
            return bool(int(row["paid"]))

        return self._run_ephemeral("read the top-up status cache", op)

    def write_topup_status_cache(
        self, payment_hash: str, paid: bool, ttl_seconds: float
    ) -> None:
        normalized = (payment_hash or "").strip().lower()
        now = self._now()
        expires_at = now + max(0.0, float(ttl_seconds))

        def op(conn: sqlite3.Connection) -> None:
            with self._write_transaction(conn):
                conn.execute(
                    "INSERT INTO topup_status_cache(payment_hash, paid, expires_at) "
                    "VALUES(?, ?, ?) ON CONFLICT(payment_hash) DO UPDATE SET "
                    "paid = excluded.paid, expires_at = excluded.expires_at",
                    (normalized, 1 if paid else 0, expires_at),
                )
                conn.execute(
                    "DELETE FROM topup_status_cache WHERE expires_at <= ?", (now,)
                )
                conn.execute(
                    "DELETE FROM topup_status_cache WHERE payment_hash NOT IN "
                    "(SELECT payment_hash FROM topup_status_cache ORDER BY expires_at DESC LIMIT ?)",
                    (TOPUP_STATUS_CACHE_MAX_ENTRIES,),
                )

        self._run_ephemeral("write the top-up status cache", op)

    def clear_topup_status_cache(self) -> None:
        def op(conn: sqlite3.Connection) -> None:
            with self._write_transaction(conn):
                conn.execute("DELETE FROM topup_status_cache")
                conn.execute("DELETE FROM topup_locks")

        self._run_ephemeral("clear the top-up status cache", op)

    def acquire_topup_status_lock(
        self, payment_hash: str, owner: str, ttl_seconds: float
    ) -> bool:
        normalized = (payment_hash or "").strip().lower()
        now = self._now()
        expires_at = now + max(1.0, float(ttl_seconds))

        def op(conn: sqlite3.Connection) -> bool:
            with self._write_transaction(conn):
                row = conn.execute(
                    "SELECT owner, expires_at FROM topup_locks WHERE payment_hash = ?",
                    (normalized,),
                ).fetchone()
                if (
                    row is not None
                    and float(row["expires_at"]) > now
                    and str(row["owner"]) != owner
                ):
                    return False
                conn.execute(
                    "INSERT INTO topup_locks(payment_hash, owner, expires_at) VALUES(?, ?, ?) "
                    "ON CONFLICT(payment_hash) DO UPDATE SET owner = excluded.owner, "
                    "expires_at = excluded.expires_at",
                    (normalized, owner, expires_at),
                )
                return True

        return bool(self._run_ephemeral("acquire the top-up status lock", op))

    def topup_status_lock_active(self, payment_hash: str) -> bool:
        normalized = (payment_hash or "").strip().lower()
        now = self._now()

        def op(conn: sqlite3.Connection) -> bool:
            row = conn.execute(
                "SELECT expires_at FROM topup_locks WHERE payment_hash = ?",
                (normalized,),
            ).fetchone()
            return row is not None and float(row["expires_at"]) > now

        return bool(self._run_ephemeral("read the top-up status lock", op))

    def release_topup_status_lock(self, payment_hash: str, owner: str) -> None:
        normalized = (payment_hash or "").strip().lower()

        def op(conn: sqlite3.Connection) -> None:
            with self._write_transaction(conn):
                conn.execute(
                    "DELETE FROM topup_locks WHERE payment_hash = ? AND owner = ?",
                    (normalized, owner),
                )

        try:
            self._run_ephemeral("release the top-up status lock", op)
        except StateStoreError:
            logger.debug("Could not release the top-up status lock.", exc_info=True)

    def payment_hash_known(self, payment_hash: str) -> bool:
        """Return True when the payment hash exists in challenges, payments or prepaid rows."""
        normalized = (payment_hash or "").strip().lower()

        def op(conn: sqlite3.Connection) -> bool:
            row = conn.execute(
                "SELECT 1 AS found FROM challenges WHERE lower(payment_hash) = ? "
                "UNION ALL SELECT 1 FROM payments WHERE lower(payment_hash) = ? "
                "UNION ALL SELECT 1 FROM prepaid_macaroons WHERE lower(payment_hash) = ? LIMIT 1",
                (normalized, normalized, normalized),
            ).fetchone()
            return row is not None

        return self._run("look up the payment hash", op)

    def _read_revision(self, conn: sqlite3.Connection) -> dict[str, Any] | None:
        row = conn.execute(
            "SELECT value FROM meta WHERE key = ?", (REVISION_META_KEY,)
        ).fetchone()
        if row is None:
            return None
        parsed = parse_revision_row(row[0])
        return revision_valid_for_key(parsed, self._ledger_key)

    @staticmethod
    def _dataset_rows(conn: sqlite3.Connection, max_id: int | None = None) -> tuple[list[sqlite3.Row], list[sqlite3.Row], list[sqlite3.Row]]:
        """Read the complete ledger, payment and charge dataset in a stable order."""
        ledger_columns = (
            "id, created_at, event_type, endpoint, sats, btc_eur_rate, eur_amount, "
            "payment_id, prev_hash, row_hash"
        )
        payment_columns = (
            "payment_id, payment_hash, endpoint, amount_sats, provider, kind, created_at, "
            "btc_eur_rate, amount_eur, prev_hash, row_hash"
        )
        charge_columns = (
            "id, payment_id, endpoint, amount_sats, created_at, btc_eur_rate, "
            "eur_amount, prev_hash, row_hash"
        )
        if max_id is None:
            ledger_rows = conn.execute(
                f"SELECT {ledger_columns} FROM ledger_events ORDER BY id ASC"
            ).fetchall()
            payment_rows = conn.execute(
                f"SELECT {payment_columns} FROM payments ORDER BY payment_id ASC"
            ).fetchall()
            charge_rows = conn.execute(
                f"SELECT {charge_columns} FROM prepaid_charges ORDER BY id ASC"
            ).fetchall()
            return ledger_rows, payment_rows, charge_rows
        ledger_rows = conn.execute(
            f"SELECT {ledger_columns} FROM ledger_events WHERE id <= ? ORDER BY id ASC",
            (max_id,),
        ).fetchall()
        payment_rows = conn.execute(
            f"SELECT {payment_columns} FROM payments WHERE row_hash IN "
            "(SELECT row_hash FROM ledger_events WHERE id <= ?) ORDER BY payment_id ASC",
            (max_id,),
        ).fetchall()
        charge_rows = conn.execute(
            f"SELECT {charge_columns} FROM prepaid_charges WHERE row_hash IN "
            "(SELECT row_hash FROM ledger_events WHERE id <= ?) ORDER BY id ASC",
            (max_id,),
        ).fetchall()
        return ledger_rows, payment_rows, charge_rows

    @staticmethod
    def _dataset_counts(conn: sqlite3.Connection) -> tuple[int, int]:
        payment_count = int(conn.execute("SELECT COUNT(*) AS n FROM payments").fetchone()["n"])
        charge_count = int(conn.execute("SELECT COUNT(*) AS n FROM prepaid_charges").fetchone()["n"])
        return payment_count, charge_count

    def _dataset_mac_in_connection(self, conn: sqlite3.Connection, max_id: int | None = None) -> str:
        ledger_rows, payment_rows, charge_rows = self._dataset_rows(conn, max_id)
        return compute_dataset_mac(self._ledger_key, ledger_rows, payment_rows, charge_rows)

    def _seal_revision(self, revision: dict[str, Any]) -> str:
        sealed = dict(revision)
        sealed.pop("legacy_signature", None)
        sealed["revision_mac"] = sign_ledger_revision(self._ledger_key, sealed)
        return json.dumps(sealed, sort_keys=True, separators=(",", ":"))

    def _build_revision(
        self,
        conn: sqlite3.Connection,
        *,
        max_id: int,
        row_hash: str,
        row_count: int,
        payment_count: int,
        charge_count: int,
    ) -> dict[str, Any]:
        return {
            "max_id": int(max_id),
            "row_hash": row_hash if max_id else GENESIS_HASH,
            "row_count": int(row_count),
            "key_id": self._revision_key_id,
            "payment_count": int(payment_count),
            "charge_count": int(charge_count),
            "dataset_mac": self._dataset_mac_in_connection(conn),
            "verified_at": self._now(),
        }

    def _write_revision_in_tx(self, conn: sqlite3.Connection, revision: dict[str, Any]) -> None:
        conn.execute(
            "INSERT INTO meta(key, value) VALUES(?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (REVISION_META_KEY, self._seal_revision(revision)),
        )

    def _verify_previous_revision_before_append(
        self, conn: sqlite3.Connection, existing: dict[str, Any], max_id: int, row_count: int
    ) -> bool:
        """Return True only when the previous signed revision matches the pre-append rows."""
        old_max = int(existing["max_id"])
        old_rows = int(existing["row_count"])
        if max_id < old_max or row_count < old_rows:
            return False
        if max_id > old_max and row_count != old_rows + (max_id - old_max):
            return False
        boundary_ok = old_max == 0
        if old_max > 0:
            boundary = conn.execute(
                "SELECT row_hash FROM ledger_events WHERE id = ?", (old_max,)
            ).fetchone()
            boundary_ok = boundary is not None and hmac.compare_digest(
                str(boundary["row_hash"]), str(existing["row_hash"])
            )
        if not boundary_ok:
            return False
        if existing.get("legacy_signature"):
            return verify_chain_in_connection(conn, self._ledger_key).ok
        old_dataset = self._dataset_mac_in_connection(conn, old_max)
        return hmac.compare_digest(old_dataset, str(existing["dataset_mac"]))

    def _refresh_ledger_revision_in_tx(
        self, conn: sqlite3.Connection, *, allow_initial: bool = False
    ) -> None:
        """Recompute and sign the revision inside the caller's write transaction."""
        existing = self._read_revision(conn)
        counts = conn.execute(
            "SELECT COUNT(*) AS n, COALESCE(MAX(id), 0) AS max_id FROM ledger_events"
        ).fetchone()
        row_count = int(counts["n"])
        max_id = int(counts["max_id"])
        if existing is None and not allow_initial:
            if row_count > 0:
                # Never mint a fresh trusted revision over unverified ledger rows.
                raise StateStoreError("Ledger revision missing; refusing to append unverified rows.")
        elif existing is not None and not allow_initial:
            if not self._verify_previous_revision_before_append(conn, existing, max_id, row_count):
                # Roll back the caller's append transaction. A compromised ledger must not
                # be re-sealed into a fresh trusted revision by a later payment.
                raise StateStoreError("Ledger integrity check failed; refusing to append.")
        last = conn.execute(
            "SELECT row_hash FROM ledger_events ORDER BY id DESC LIMIT 1"
        ).fetchone()
        payment_count, charge_count = self._dataset_counts(conn)
        revision = self._build_revision(
            conn,
            max_id=max_id,
            row_hash=str(last["row_hash"]) if last is not None else GENESIS_HASH,
            row_count=row_count,
            payment_count=payment_count,
            charge_count=charge_count,
        )
        self._write_revision_in_tx(conn, revision)

    def _save_ledger_revision(self, revision: dict[str, Any]) -> None:
        payload = self._seal_revision(revision)

        def op(conn: sqlite3.Connection) -> None:
            with self._write_transaction(conn):
                existing = self._read_revision(conn)
                if existing is not None:
                    if int(existing["max_id"]) > int(revision["max_id"]):
                        return
                    if (
                        not existing.get("legacy_signature")
                        and int(existing["max_id"]) == int(revision["max_id"])
                        and str(existing.get("dataset_mac", "")) != str(revision.get("dataset_mac", ""))
                    ):
                        return
                conn.execute(
                    "INSERT INTO meta(key, value) VALUES(?, ?) "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    (REVISION_META_KEY, payload),
                )

        self._run("save the ledger revision", op)

    @staticmethod
    def _integrity_triggers_intact(conn: sqlite3.Connection) -> bool:
        rows = conn.execute(
            "SELECT name, sql FROM sqlite_master WHERE type = 'trigger'"
        ).fetchall()
        triggers = {
            str(row["name"]): _normalize_sql(str(row["sql"] or "")) for row in rows
        }
        for table_name in _INTEGRITY_TRIGGER_TABLES:
            for action in _INTEGRITY_TRIGGER_ACTIONS:
                name = _integrity_trigger_name(table_name, action)
                if triggers.get(name) != _normalize_sql(_integrity_trigger_sql(table_name, action)):
                    return False
        return True

    def _verify_chain_snapshot(self, conn: sqlite3.Connection) -> tuple[AuditResult, dict[str, Any] | None, bool]:
        """Verify inside one read transaction with an incremental fast path.

        Appends after a valid signed revision verify only the new suffix. Every other
        case delegates to the shared verify_database_snapshot() helper so --verify,
        --integrity, runtime checks and --drill apply identical rules.
        """
        revision = self._read_revision(conn)
        counts = conn.execute(
            "SELECT COUNT(*) AS n, COALESCE(MAX(id), 0) AS max_id FROM ledger_events"
        ).fetchone()
        row_count = int(counts["n"])
        max_id = int(counts["max_id"])
        if revision is not None and not revision.get("legacy_signature"):
            rev_max = int(revision["max_id"])
            rev_hash = str(revision["row_hash"])
            rev_rows = int(revision["row_count"])
            if (
                max_id > rev_max
                and row_count == rev_rows + (max_id - rev_max)
            ):
                if rev_max == 0:
                    boundary_ok = rev_hash == GENESIS_HASH
                else:
                    boundary = conn.execute(
                        "SELECT row_hash FROM ledger_events WHERE id = ?", (rev_max,)
                    ).fetchone()
                    boundary_ok = boundary is not None and hmac.compare_digest(
                        str(boundary["row_hash"]), rev_hash
                    )
                old_dataset = self._dataset_mac_in_connection(conn, rev_max) if boundary_ok else ""
                old_dataset_ok = boundary_ok and hmac.compare_digest(
                    old_dataset, str(revision.get("dataset_mac", ""))
                )
                if boundary_ok and old_dataset_ok:
                    new_rows = conn.execute(
                        "SELECT id, created_at, event_type, endpoint, sats, btc_eur_rate, eur_amount, "
                        "payment_id, prev_hash, row_hash FROM ledger_events WHERE id > ? ORDER BY id ASC",
                        (rev_max,),
                    ).fetchall()
                    previous = rev_hash
                    incremental_ok = True
                    for row in new_rows:
                        if str(row["prev_hash"]) != previous:
                            incremental_ok = False
                            break
                        expected = compute_row_hash(
                            self._ledger_key,
                            previous,
                            float(row["created_at"]),
                            str(row["event_type"]),
                            str(row["endpoint"]),
                            int(row["sats"]),
                            float(row["btc_eur_rate"]),
                            float(row["eur_amount"]),
                            str(row["payment_id"]),
                        )
                        if not hmac.compare_digest(str(row["row_hash"]), expected):
                            incremental_ok = False
                            break
                        previous = str(row["row_hash"])
                    if incremental_ok and new_rows:
                        tamper_row = conn.execute(
                            "SELECT COUNT(*) AS n FROM integrity_events"
                        ).fetchone()
                        if int(tamper_row["n"]) > 0:
                            incremental_ok = False
                    if incremental_ok and new_rows:
                        payments = {
                            str(row["row_hash"]): row
                            for row in conn.execute(
                                "SELECT payment_id, endpoint, amount_sats, kind, created_at, btc_eur_rate, "
                                "amount_eur, prev_hash, row_hash FROM payments WHERE row_hash IN "
                                "(SELECT row_hash FROM ledger_events WHERE id > ?)",
                                (rev_max,),
                            ).fetchall()
                        }
                        charges = {
                            str(row["row_hash"]): row
                            for row in conn.execute(
                                "SELECT payment_id, endpoint, amount_sats, created_at, btc_eur_rate, "
                                "eur_amount, prev_hash, row_hash FROM prepaid_charges WHERE row_hash IN "
                                "(SELECT row_hash FROM ledger_events WHERE id > ?)",
                                (rev_max,),
                            ).fetchall()
                        }
                        new_payment_rows = 0
                        new_charge_rows = 0
                        for row in new_rows:
                            event_type = str(row["event_type"])
                            row_hash = str(row["row_hash"])
                            if event_type in ("single", "prepaid_topup"):
                                linked = payments.get(row_hash)
                                if linked is None or str(linked["kind"]) != event_type:
                                    incremental_ok = False
                                    break
                                if not linked_row_matches(row, linked, linked["amount_eur"]):
                                    incremental_ok = False
                                    break
                                new_payment_rows += 1
                            elif event_type == "prepaid_charge":
                                linked = charges.get(row_hash)
                                if linked is None or not linked_row_matches(row, linked, linked["eur_amount"]):
                                    incremental_ok = False
                                    break
                                new_charge_rows += 1
                            else:
                                incremental_ok = False
                                break
                        if incremental_ok:
                            total_payments, total_charges = self._dataset_counts(conn)
                            expected_payments = int(revision["payment_count"]) + new_payment_rows
                            expected_charges = int(revision["charge_count"]) + new_charge_rows
                            if (
                                total_payments != expected_payments
                                or total_charges != expected_charges
                                or expected_payments + expected_charges != row_count
                            ):
                                incremental_ok = False
                        if incremental_ok:
                            new_revision = self._build_revision(
                                conn,
                                max_id=max_id,
                                row_hash=previous,
                                row_count=row_count,
                                payment_count=int(revision["payment_count"]) + new_payment_rows,
                                charge_count=int(revision["charge_count"]) + new_charge_rows,
                            )
                            return (
                                AuditResult(
                                    ok=True,
                                    last_hash=previous,
                                    ledger_count=row_count,
                                    payment_count=new_revision["payment_count"],
                                    charge_count=new_revision["charge_count"],
                                ),
                                new_revision,
                                True,
                            )

        result, verified_revision = verify_database_snapshot(conn, self._ledger_key)
        if not result.ok:
            return result, verified_revision if verified_revision is not None else revision, False
        if verified_revision is None or verified_revision.get("legacy_signature"):
            revision_new = self._build_revision(
                conn,
                max_id=max_id,
                row_hash=result.last_hash,
                row_count=max(row_count, result.ledger_count),
                payment_count=result.payment_count,
                charge_count=result.charge_count,
            )
            return result, revision_new, True
        return result, verified_revision, False

    def verify_audit_chain(self) -> bool:
        """Verify the HMAC ledger inside one read snapshot, incrementally when possible."""
        started = time.perf_counter()
        try:
            self.initialize()
            conn = self._connect()
            try:
                conn.execute("BEGIN DEFERRED")
                try:
                    result, revision, changed = self._verify_chain_snapshot(conn)
                    conn.execute("COMMIT")
                except BaseException:
                    try:
                        conn.execute("ROLLBACK")
                    except sqlite3.Error:
                        pass
                    raise
            finally:
                conn.close()
            if not result.ok:
                self._note_timing("verify_audit_chain", time.perf_counter() - started)
                return self._fail_audit_chain(result.reason or "audit chain invalid", row_id=result.row_id)
            if changed and revision is not None:
                self._save_ledger_revision(revision)
            now = self._now()
            with self._integrity_lock:
                state = dict(self._integrity_state)
                state["audit_chain"] = True
                if state.get("reason") in (None, "", "not_checked", "audit_chain_invalid"):
                    state["reason"] = "ok"
                if not state.get("checked_at"):
                    state["checked_at"] = (
                        datetime.fromtimestamp(now, tz=timezone.utc)
                        .isoformat(timespec="seconds")
                        .replace("+00:00", "Z")
                    )
                    state["checked_at_epoch"] = now
                self._integrity_state = state
            self._note_timing("verify_audit_chain", time.perf_counter() - started)
            return True
        except (StateStoreError, sqlite3.Error, OSError, TypeError, ValueError) as exc:
            logger.error("Audit hash chain verification failed: %s", type(exc).__name__)
            self._emit_alert(
                "audit_chain_invalid",
                "The financial audit hash chain could not be verified.",
                {"database": self._db_path.name, "reason": type(exc).__name__},
            )
            return False

    def _integrity_report_in_connection(self, conn: sqlite3.Connection) -> dict[str, Any]:
        now = self._now()
        events_row = conn.execute("SELECT COUNT(*) AS n FROM integrity_events").fetchone()
        counts = conn.execute(
            "SELECT COUNT(*) AS rows, COALESCE(MAX(id), 0) AS max_id FROM ledger_events"
        ).fetchone()
        revision = self._read_revision(conn)
        revision_age: float | None = None
        if revision is not None:
            verified_at = revision.get("verified_at")
            if isinstance(verified_at, (int, float)):
                revision_age = round(max(0.0, now - float(verified_at)), 3)
        return {
            "integrity_events": int(events_row["n"]),
            "triggers_intact": self._integrity_triggers_intact(conn),
            "ledger_rows": int(counts["rows"]),
            "ledger_max_id": int(counts["max_id"]),
            "revision_present": revision is not None,
            "revision_age_seconds": revision_age,
        }

    def run_integrity_check(self, *, include_quick_check: bool = True) -> dict[str, Any]:
        """Run PRAGMA quick_check (optional) and verify_audit_chain for the worker."""
        started = time.perf_counter()
        now = self._now()
        previous_state = self.integrity_state()
        quick_ok = bool(previous_state.get("quick_check", True)) if previous_state else True
        quick_checked = False
        quick_checked_at = previous_state.get("quick_check_at_epoch") if previous_state else None
        chain_ok = False
        reason: str | None = None
        if not quick_ok:
            reason = "sqlite_quick_check_failed"
        if include_quick_check:
            quick_ok = False
            try:
                self.initialize()
                conn = self._connect()
                try:
                    self._verify_integrity(conn)
                finally:
                    conn.close()
                quick_ok = True
                quick_checked = True
                quick_checked_at = now
                if reason == "sqlite_quick_check_failed":
                    reason = None
            except (StateStoreError, sqlite3.Error, OSError) as exc:
                reason = "sqlite_quick_check_failed"
                logger.error("Background quick_check failed: %s", type(exc).__name__)
        if quick_ok:
            chain_ok = self.verify_audit_chain()
            if not chain_ok:
                reason = "audit_chain_invalid"
        details: dict[str, Any] = {}
        try:
            self.initialize()
            conn = self._connect()
            try:
                details = self._integrity_report_in_connection(conn)
            finally:
                conn.close()
        except (StateStoreError, sqlite3.Error, OSError) as exc:
            reason = reason or "integrity_report_failed"
            logger.error("Integrity report failed: %s", type(exc).__name__)
        state = {
            "ok": bool(quick_ok and chain_ok),
            "quick_check": quick_ok,
            "quick_check_ran": quick_checked,
            "quick_check_at_epoch": quick_checked_at,
            "audit_chain": chain_ok,
            "checked_at": datetime.fromtimestamp(now, tz=timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
            "checked_at_epoch": now,
            "duration_seconds": round(time.perf_counter() - started, 4),
            "reason": reason or "ok",
            **details,
        }
        with self._integrity_lock:
            self._integrity_state = state
        try:
            self.save_integrity_state(state)
        except StateStoreError:
            logger.warning("Could not persist the integrity state for other workers.")
        return dict(state)

    def integrity_report(self) -> dict[str, Any]:
        """Local operator status: last check, tamper events, triggers and revision age."""
        self.initialize()
        conn = self._connect()
        try:
            report = self._integrity_report_in_connection(conn)
        finally:
            conn.close()
        state = self.integrity_state()
        return {
            **report,
            "last_check_at": state.get("checked_at"),
            "last_check_at_epoch": state.get("checked_at_epoch"),
            "last_check_ok": state.get("ok"),
            "last_check_reason": state.get("reason"),
            "last_quick_check_at_epoch": state.get("quick_check_at_epoch"),
        }

    def reset_integrity_events(self) -> int:
        """Explicit operator reset after investigation. Returns the number of cleared rows."""
        def op(conn: sqlite3.Connection) -> int:
            with self._write_transaction(conn):
                row = conn.execute("SELECT COUNT(*) AS n FROM integrity_events").fetchone()
                count = int(row["n"])
                conn.execute("DELETE FROM integrity_events")
                return count

        cleared = self._run("reset integrity events", op)
        logger.warning(
            "Operator cleared %d integrity_events row(s); ledger chain must be re-verified.",
            cleared,
        )
        return cleared

    def run_maintenance(self) -> dict[str, Any]:
        """Clean transient data, archive old rows, run PRAGMA optimize and passive checkpoint."""
        started = time.perf_counter()
        self.cleanup_transient_data()

        def op(conn: sqlite3.Connection) -> tuple[int, int, int]:
            conn.execute("PRAGMA optimize")
            row = conn.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchone()
            return (int(row[0]), int(row[1]), int(row[2])) if row is not None else (0, 0, 0)

        def ephemeral_op(conn: sqlite3.Connection) -> tuple[int, int, int]:
            conn.execute("PRAGMA optimize")
            row = conn.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchone()
            return (int(row[0]), int(row[1]), int(row[2])) if row is not None else (0, 0, 0)

        checkpoint = self._run("run SQLite maintenance", op)
        ephemeral_checkpoint = self._run_ephemeral(
            "run ephemeral SQLite maintenance", ephemeral_op
        )
        duration = time.perf_counter() - started
        logger.info(
            "SQLite maintenance completed in %.3fs (checkpoint=%s, ephemeral=%s).",
            duration,
            checkpoint,
            ephemeral_checkpoint,
        )
        return {
            "duration_seconds": round(duration, 4),
            "checkpoint": checkpoint,
            "ephemeral_checkpoint": ephemeral_checkpoint,
        }

    def ledger_export_rows(self) -> list[dict[str, Any]]:
        """Return ledger rows in append order for the accounting CSV export."""
        def op(conn: sqlite3.Connection) -> list[dict[str, Any]]:
            rows = conn.execute(
                "SELECT created_at, event_type, endpoint, sats, btc_eur_rate, eur_amount, row_hash, "
                "receipt_id FROM ledger_events ORDER BY id ASC"
            ).fetchall()
            result: list[dict[str, Any]] = []
            for row in rows:
                stamp = datetime.fromtimestamp(float(row["created_at"]), tz=timezone.utc)
                result.append(
                    {
                        "timestamp": stamp.isoformat(timespec="seconds").replace("+00:00", "Z"),
                        "event_type": str(row["event_type"]),
                        "endpoint": str(row["endpoint"]),
                        "sats": int(row["sats"]),
                        "btc_eur_rate": float(row["btc_eur_rate"]),
                        "eur_amount": float(row["eur_amount"]),
                        "row_hash": str(row["row_hash"]),
                        "receipt_id": str(row["receipt_id"] or ""),
                    }
                )
            return result

        return self._run("read the financial ledger", op)

    def receipt_lookup(self, receipt_id: str) -> dict[str, Any] | None:
        """Public-safe O(1) receipt lookup used by /v1/verify-receipt."""
        return self._receipt_record(receipt_id, include_payment_proof=False)

    def receipt_claim_record(self, receipt_id: str) -> dict[str, Any] | None:
        """Internal receipt lookup for bounty ownership checks; never return it from public endpoints."""
        return self._receipt_record(receipt_id, include_payment_proof=True)

    def _receipt_record(
        self, receipt_id: str, *, include_payment_proof: bool
    ) -> dict[str, Any] | None:
        """Look up an anchored receipt in O(1) from the primary key and its ledger row.

        The full hash-chain, trigger and tamper-log check runs in the background
        integrity worker and is read from the cached ``integrity_state``. The
        single-row check still rejects recorded tamper events immediately and
        requires the receipt payment_id to match its ledger row.
        """
        normalized = str(receipt_id or "").strip().lower()
        state = self.integrity_state()
        try:
            tamper_count = int(state.get("integrity_events", 0) or 0)
        except (TypeError, ValueError):
            tamper_count = 1
        cached_ok = (
            state.get("audit_chain") is True
            and str(state.get("reason") or "") == "ok"
            and state.get("triggers_intact", True) is not False
            and tamper_count == 0
        )

        def op(conn: sqlite3.Connection) -> dict[str, Any] | None:
            row = conn.execute(
                "SELECT r.receipt_id, r.payment_id AS receipt_payment_id, r.payment_hash, "
                "r.tx_hash, r.payer, r.agent_npub, r.endpoint, r.target_sha256, "
                "r.response_sha256, r.sats_charged, r.kid, r.created_at, "
                "l.id AS ledger_id, l.sats AS ledger_sats, "
                "l.endpoint AS ledger_endpoint, l.receipt_id AS ledger_receipt_id, "
                "l.row_hash AS ledger_row_hash, l.prev_hash AS ledger_prev_hash, "
                "l.created_at AS ledger_created_at, l.event_type AS ledger_event_type, "
                "l.btc_eur_rate AS ledger_btc_eur_rate, l.eur_amount AS ledger_eur_amount, "
                "l.payment_id AS ledger_payment_id, l.payment_rail AS ledger_payment_rail "
                "FROM receipts r JOIN ledger_events l ON l.id = r.ledger_event_id "
                "WHERE r.receipt_id = ?",
                (normalized,),
            ).fetchone()
            if row is None:
                return None
            try:
                sats_charged = int(row["sats_charged"])
                ledger_sats = int(row["ledger_sats"])
                created_at = float(row["created_at"])
                ledger_id = int(row["ledger_id"])
                ledger_created_at = float(row["ledger_created_at"])
                ledger_rate = float(row["ledger_btc_eur_rate"])
                ledger_eur = float(row["ledger_eur_amount"])
            except (TypeError, ValueError):
                return None
            # Recompute this single row's HMAC from its stored prev_hash and fields.
            # That keeps the lookup O(1) in ledger size while still rejecting a
            # tampered anchor row immediately, without waiting for the cached audit.
            expected_row_hash = compute_row_hash(
                self._ledger_key,
                str(row["ledger_prev_hash"] or ""),
                ledger_created_at,
                str(row["ledger_event_type"] or ""),
                str(row["ledger_endpoint"] or ""),
                ledger_sats,
                ledger_rate,
                ledger_eur,
                str(row["ledger_payment_id"] or ""),
            )
            tamper_row = conn.execute("SELECT 1 FROM integrity_events LIMIT 1").fetchone()
            receipt_payment_id = str(row["receipt_payment_id"] or "")
            ledger_payment_id = str(row["ledger_payment_id"] or "")
            anchored = (
                cached_ok
                and tamper_row is None
                and bool(receipt_payment_id)
                and receipt_payment_id == ledger_payment_id
                and str(row["ledger_receipt_id"] or "") == normalized
                and ledger_sats == sats_charged
                and str(row["ledger_endpoint"]) == str(row["endpoint"])
                and bool(row["ledger_row_hash"])
                and hmac.compare_digest(str(row["ledger_row_hash"]), expected_row_hash)
            )
            result = {
                "receipt_id": str(row["receipt_id"]),
                "endpoint": str(row["endpoint"]),
                "target_sha256": str(row["target_sha256"]),
                "response_sha256": str(row["response_sha256"]),
                "sats_charged": sats_charged,
                "kid": str(row["kid"]),
                "created_at": created_at,
                "ledger_event_id": ledger_id,
                "ledger_anchored": anchored,
            }
            if include_payment_proof:
                result.update(
                    {
                        "payment_id": ledger_payment_id,
                        "payment_hash": str(row["payment_hash"] or ""),
                        "tx_hash": str(row["tx_hash"] or ""),
                        "payer": str(row["payer"] or ""),
                        "agent_npub": str(row["agent_npub"] or ""),
                        "payment_rail": str(row["ledger_payment_rail"] or ""),
                    }
                )
            return result

        return self._run("look up the receipt", op)

    def rekey_ledger(self) -> dict[str, Any]:
        """Re-sign the complete ledger, HMAC marker and revision with the primary key.

        Runs in one BEGIN IMMEDIATE transaction. Integrity triggers are dropped while
        rows are rewritten and recreated before commit, so an interrupted rekey rolls
        back completely and never records false tamper events.
        """
        self.initialize()
        primary = self._primary_ledger_key
        primary_key_id = self._primary_revision_key_id
        previous_key = self._ledger_key
        previous_key_id = self._revision_key_id
        self._ledger_key = primary
        self._revision_key_id = primary_key_id

        def op(conn: sqlite3.Connection) -> dict[str, Any]:
            with self._write_transaction(conn):
                drop_integrity_triggers(conn)
                rows = conn.execute(
                    "SELECT id, created_at, event_type, endpoint, sats, btc_eur_rate, "
                    "eur_amount, payment_id, prev_hash, row_hash FROM ledger_events ORDER BY id ASC"
                ).fetchall()
                previous = GENESIS_HASH
                planned: list[tuple[int, str, str, str, str]] = []
                for row in rows:
                    row_id = int(row["id"])
                    old_hash = str(row["row_hash"])
                    new_hash = compute_row_hash(
                        primary,
                        previous,
                        float(row["created_at"]),
                        str(row["event_type"]),
                        str(row["endpoint"]),
                        int(row["sats"]),
                        float(row["btc_eur_rate"]),
                        float(row["eur_amount"]),
                        str(row["payment_id"]),
                    )
                    planned.append((row_id, str(row["prev_hash"]), previous, old_hash, new_hash))
                    previous = new_hash
                # Move ledger and linked payment rows to collision-free temporary hashes.
                for row_id, _old_prev, _new_prev, old_hash, _new_hash in planned:
                    conn.execute(
                        "UPDATE ledger_events SET row_hash = ? WHERE id = ?",
                        (f"rekey-ledger-{row_id}-{uuid.uuid4().hex}", row_id),
                    )
                    conn.execute(
                        "UPDATE payments SET row_hash = ? WHERE row_hash = ?",
                        (f"rekey-payment-{old_hash}", old_hash),
                    )
                    conn.execute(
                        "UPDATE prepaid_charges SET row_hash = ? WHERE row_hash = ?",
                        (f"rekey-charge-{old_hash}", old_hash),
                    )
                # Write the final HMAC chain and relink payments and charges.
                for row_id, _old_prev, new_prev, old_hash, new_hash in planned:
                    conn.execute(
                        "UPDATE ledger_events SET prev_hash = ?, row_hash = ? WHERE id = ?",
                        (new_prev, new_hash, row_id),
                    )
                    conn.execute(
                        "UPDATE payments SET prev_hash = ?, row_hash = ? WHERE row_hash = ?",
                        (new_prev, new_hash, f"rekey-payment-{old_hash}"),
                    )
                    conn.execute(
                        "UPDATE prepaid_charges SET prev_hash = ?, row_hash = ? WHERE row_hash = ?",
                        (new_prev, new_hash, f"rekey-charge-{old_hash}"),
                    )
                conn.execute(
                    "INSERT INTO meta(key, value) VALUES(?, ?) "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    (HMAC_START_META_KEY, "1"),
                )
                conn.execute(
                    "INSERT INTO meta(key, value) VALUES(?, ?) "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    (HMAC_MAC_META_KEY, hmac_start_mac(primary, 1)),
                )
                counts = conn.execute(
                    "SELECT COUNT(*) AS n, COALESCE(MAX(id), 0) AS max_id FROM ledger_events"
                ).fetchone()
                row_count = int(counts["n"])
                max_id = int(counts["max_id"])
                payment_count, charge_count = self._dataset_counts(conn)
                last_hash = previous if rows else GENESIS_HASH
                revision = self._build_revision(
                    conn,
                    max_id=max_id,
                    row_hash=last_hash,
                    row_count=row_count,
                    payment_count=payment_count,
                    charge_count=charge_count,
                )
                self._write_revision_in_tx(conn, revision)
                create_integrity_triggers(conn)
                return {
                    "rows": row_count,
                    "payment_rows": payment_count,
                    "charge_rows": charge_count,
                    "key_id": primary_key_id,
                    "last_hash": last_hash,
                }

        try:
            result = self._run("rekey the ledger", op)
        except BaseException:
            self._ledger_key = previous_key
            self._revision_key_id = previous_key_id
            raise
        return result

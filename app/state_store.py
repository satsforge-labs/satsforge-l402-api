"""SQLite state store for tokens, prepaid balances, free-tier usage and revenue.

One SQLite database (default ``data/api_state.db``) keeps all durable state:

- single-use L402 tokens: in-flight reservations and spent tokens
- prepaid macaroon balances, activation locks, in-flight holds and charges
- free-tier usage per client IP in a rolling window
- settled payments and the EUR 15.00 Level 1 revenue milestone

Concurrency model
-----------------
- The database runs in WAL journal mode, so readers do not block the writer.
- Every write runs inside an explicit ``BEGIN IMMEDIATE`` transaction. SQLite takes
  the write lock before the transaction reads anything, so two workers can never
  spend the same token or overdraft the same prepaid balance twice.
- Reservations and holds expire after ``IN_FLIGHT_TTL_SECONDS``. This value is longer
  than any single request can run, so a live request never loses its lock. A crashed
  worker only blocks a token or balance for that short period.

Privacy
-------
Preimages, secrets and raw request headers are never written to the database. Only
payment hashes (public invoice data), amounts, endpoints and timestamps are stored.
"""

from __future__ import annotations

import logging
import math
import sqlite3
import threading
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterator, TypeVar

from .catalog import TOPUP_PATH
from .errors import StateStoreError
from .eur import DEFAULT_FALLBACK_BTC_EUR_RATE, SATS_PER_BTC, sats_to_eur
from .http_guards import normalize_client_ip

logger = logging.getLogger("app.revenue")

IN_FLIGHT_TTL_SECONDS = 600.0

_EUR_GOAL_EPSILON = 1e-9

T = TypeVar("T")

_SCHEMA_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS tokens (
        payment_id TEXT PRIMARY KEY,
        payment_hash TEXT NOT NULL,
        endpoint TEXT NOT NULL,
        amount_sats INTEGER NOT NULL CHECK (amount_sats > 0),
        provider TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('pending', 'spent')),
        created_at REAL NOT NULL,
        settled_at REAL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS payments (
        payment_id TEXT PRIMARY KEY,
        payment_hash TEXT NOT NULL,
        endpoint TEXT NOT NULL,
        amount_sats INTEGER NOT NULL CHECK (amount_sats > 0),
        provider TEXT NOT NULL,
        kind TEXT NOT NULL CHECK (kind IN ('single', 'prepaid_topup')),
        created_at REAL NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS prepaid_macaroons (
        payment_id TEXT PRIMARY KEY,
        payment_hash TEXT NOT NULL,
        amount_sats INTEGER NOT NULL CHECK (amount_sats > 0),
        balance_sats INTEGER NOT NULL CHECK (balance_sats >= 0),
        provider TEXT NOT NULL,
        created_at REAL NOT NULL,
        activated_at REAL NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS prepaid_locks (
        payment_id TEXT PRIMARY KEY,
        locked_at REAL NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS prepaid_holds (
        hold_id TEXT PRIMARY KEY,
        payment_id TEXT NOT NULL REFERENCES prepaid_macaroons(payment_id),
        amount_sats INTEGER NOT NULL CHECK (amount_sats > 0),
        endpoint TEXT NOT NULL,
        created_at REAL NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS prepaid_charges (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        payment_id TEXT NOT NULL REFERENCES prepaid_macaroons(payment_id),
        endpoint TEXT NOT NULL,
        amount_sats INTEGER NOT NULL CHECK (amount_sats > 0),
        created_at REAL NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS free_calls (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        client_ip TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('reserved', 'used')),
        created_at REAL NOT NULL,
        used_at REAL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_free_calls_ip ON free_calls(client_ip, status, created_at)",
    "CREATE INDEX IF NOT EXISTS idx_free_calls_used ON free_calls(client_ip, status, used_at)",
    "CREATE INDEX IF NOT EXISTS idx_prepaid_holds_payment ON prepaid_holds(payment_id)",
    "CREATE INDEX IF NOT EXISTS idx_prepaid_charges_payment ON prepaid_charges(payment_id)",
)


# ---------------------------------------------------------------------------
# Dataclasses
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class FreeQuota:
    allowed: bool
    limit: int
    remaining: int
    reset_after_seconds: int


@dataclass(frozen=True)
class FreeCallReservation:
    reservation_id: int


@dataclass(frozen=True)
class FreeCallResult:
    limit: int
    remaining: int
    reset_after_seconds: int


@dataclass(frozen=True)
class SettlementResult:
    total_sats: int
    total_eur: float
    milestone_reached_now: bool


@dataclass(frozen=True)
class PrepaidActivation:
    activated_now: bool
    balance_sats: int
    total_sats: int
    total_eur: float
    milestone_reached_now: bool


@dataclass(frozen=True)
class PrepaidReservation:
    allowed: bool
    hold_id: str | None
    balance_sats: int
    available_sats: int


@dataclass(frozen=True)
class PrepaidChargeResult:
    payment_id: str
    amount_sats: int
    balance_sats: int


class StateStore:
    """Durable SQLite state for tokens, prepaid balances, free tier and revenue."""

    def __init__(
        self,
        db_path: Path,
        goal_eur: float = 15.0,
        *,
        fallback_btc_eur_rate: float = DEFAULT_FALLBACK_BTC_EUR_RATE,
        goal_label: str | None = None,
        clock: Callable[[], float] | None = None,
        free_calls_per_window: int = 5,
        free_tier_window_seconds: int = 86_400,
    ) -> None:
        self._db_path = Path(db_path)
        self._goal_eur = float(goal_eur)
        self._fallback_rate = float(fallback_btc_eur_rate)
        self._goal_label = goal_label or f"EUR {self._goal_eur:.2f} Level 1 goal"
        self._clock = clock or time.time
        self._free_limit = max(0, int(free_calls_per_window))
        self._free_window_seconds = max(1, int(free_tier_window_seconds))
        self._init_lock = threading.Lock()
        self._initialized = False

    # ------------------------------------------------------------------
    # Connection and schema handling
    # ------------------------------------------------------------------

    @property
    def db_path(self) -> Path:
        return self._db_path

    @property
    def goal_eur(self) -> float:
        return self._goal_eur

    def _now(self) -> float:
        return float(self._clock())

    def _resolve_rate(self, btc_eur_rate: float | None) -> float:
        if btc_eur_rate is not None and math.isfinite(float(btc_eur_rate)) and float(btc_eur_rate) > 0:
            return float(btc_eur_rate)
        return self._fallback_rate

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self._db_path), timeout=15.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 15000")
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA synchronous = FULL")
        return conn

    @contextmanager
    def _write_transaction(self, conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
        """Run one atomic write transaction. BEGIN IMMEDIATE takes the write lock first."""
        conn.execute("BEGIN IMMEDIATE")
        try:
            yield conn
        except BaseException:
            conn.execute("ROLLBACK")
            raise
        try:
            conn.execute("COMMIT")
        except BaseException:
            conn.execute("ROLLBACK")
            raise

    def _verify_integrity(self, conn: sqlite3.Connection) -> None:
        """Fail fast when PRAGMA quick_check reports a corrupt state database."""
        try:
            rows = conn.execute("PRAGMA quick_check").fetchall()
        except sqlite3.Error as exc:
            logger.error("SQLite integrity check failed for %s: %s", self._db_path, exc)
            raise StateStoreError("The state database failed its integrity check.") from exc
        problems = [str(row[0]) for row in rows if str(row[0]).strip().lower() != "ok"]
        if not rows or problems:
            detail = "; ".join(problems)[:500] if problems else "PRAGMA quick_check returned no result"
            logger.error(
                "SQLite integrity check (PRAGMA quick_check) failed for %s: %s", self._db_path, detail
            )
            raise StateStoreError("The state database failed its integrity check.")

    def initialize(self) -> None:
        """Create the database file, tables and WAL mode once per process."""
        with self._init_lock:
            if self._initialized:
                return
            try:
                self._db_path.parent.mkdir(parents=True, exist_ok=True)
                conn = self._connect()
                try:
                    conn.execute("PRAGMA journal_mode = WAL")
                    self._verify_integrity(conn)
                    with self._write_transaction(conn):
                        for statement in _SCHEMA_STATEMENTS:
                            conn.execute(statement)
                        total = self._total_sats_in_tx(conn)
                        total_eur = sats_to_eur(total, self._fallback_rate)
                        exceeded = total_eur > self._goal_eur + _EUR_GOAL_EPSILON
                        row = conn.execute(
                            "SELECT value FROM meta WHERE key = 'milestone_announced'"
                        ).fetchone()
                        if row is None:
                            conn.execute(
                                "INSERT INTO meta(key, value) VALUES('milestone_announced', ?)",
                                ("1" if exceeded else "0",),
                            )
                        elif row["value"] != "1" and exceeded:
                            # Never reset an announced milestone back to 0.
                            conn.execute(
                                "UPDATE meta SET value = '1' WHERE key = 'milestone_announced'"
                            )
                finally:
                    conn.close()
            except StateStoreError:
                raise
            except (sqlite3.Error, OSError) as exc:
                logger.error("Could not initialize the SQLite state database %s: %s", self._db_path, exc)
                raise StateStoreError("Could not initialize the state database.") from exc
            self._initialized = True

    def checkpoint(self) -> tuple[int, int, int] | None:
        """Run PRAGMA wal_checkpoint(PASSIVE). Returns (busy, log, checkpointed) or None."""
        with self._init_lock:
            if not self._initialized:
                return None
            try:
                conn = self._connect()
                try:
                    row = conn.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchone()
                finally:
                    conn.close()
            except sqlite3.Error as exc:
                logger.warning("SQLite WAL checkpoint on shutdown failed: %s", exc)
                return None
            if row is None:
                return None
            return (int(row[0]), int(row[1]), int(row[2]))

    def close(self) -> None:
        """Clean shutdown: coalesce the WAL back into the main database file."""
        result = self.checkpoint()
        if result is not None:
            logger.info(
                "SQLite WAL checkpoint (PASSIVE) on shutdown: busy=%d, log=%d, checkpointed=%d.",
                result[0],
                result[1],
                result[2],
            )

    def _run(self, action: str, operation: Callable[[sqlite3.Connection], T]) -> T:
        self.initialize()
        conn = self._connect()
        try:
            return operation(conn)
        except sqlite3.Error as exc:
            raise StateStoreError(f"Could not {action}.") from exc
        finally:
            conn.close()

    # ------------------------------------------------------------------
    # Revenue and milestone helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _total_sats_in_tx(conn: sqlite3.Connection) -> int:
        row = conn.execute("SELECT COALESCE(SUM(amount_sats), 0) AS total FROM payments").fetchone()
        return int(row["total"])

    def _apply_milestone_in_tx(self, conn: sqlite3.Connection, btc_eur_rate: float) -> tuple[int, float, bool]:
        """Return (total_sats, total_eur, milestone_reached_now) and persist the milestone flag."""
        total = self._total_sats_in_tx(conn)
        total_eur = sats_to_eur(total, btc_eur_rate)
        row = conn.execute("SELECT value FROM meta WHERE key = 'milestone_announced'").fetchone()
        announced = row is not None and row["value"] == "1"
        milestone_now = False
        if not announced and total_eur > self._goal_eur + _EUR_GOAL_EPSILON:
            conn.execute(
                "INSERT INTO meta(key, value) VALUES('milestone_announced', '1') "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value"
            )
            milestone_now = True
        return total, total_eur, milestone_now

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
    # Single-use tokens: reserve -> settle after HTTP 200, or release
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
                conn.execute(
                    "INSERT INTO tokens(payment_id, payment_hash, endpoint, amount_sats, provider, "
                    "status, created_at, settled_at) VALUES(?, ?, ?, ?, ?, 'pending', ?, NULL)",
                    (payment_id, payment_hash, endpoint, int(amount_sats), provider, now),
                )
                return "reserved"

        return self._run("reserve the payment token", op)

    def settle_token(self, payment_id: str, *, btc_eur_rate: float | None = None) -> SettlementResult | None:
        """Mark a reserved token as spent and book the payment exactly once."""
        rate = self._resolve_rate(btc_eur_rate)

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
                conn.execute(
                    "INSERT INTO payments(payment_id, payment_hash, endpoint, amount_sats, provider, "
                    "kind, created_at) VALUES(?, ?, ?, ?, ?, 'single', ?)",
                    (
                        payment_id,
                        row["payment_hash"],
                        row["endpoint"],
                        int(row["amount_sats"]),
                        row["provider"],
                        now,
                    ),
                )
                total, total_eur, milestone_now = self._apply_milestone_in_tx(conn, rate)
                return SettlementResult(
                    total_sats=total,
                    total_eur=total_eur,
                    milestone_reached_now=milestone_now,
                )

        result = self._run("settle the payment token", op)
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

    def prepaid_status(self, payment_id: str) -> str | None:
        """Return "active" for an activated prepaid macaroon, else None."""
        def op(conn: sqlite3.Connection) -> str | None:
            row = conn.execute(
                "SELECT 1 FROM prepaid_macaroons WHERE payment_id = ?",
                (payment_id,),
            ).fetchone()
            return "active" if row is not None else None

        return self._run("read the prepaid state", op)

    def prepaid_balance(self, payment_id: str) -> int | None:
        def op(conn: sqlite3.Connection) -> int | None:
            row = conn.execute(
                "SELECT balance_sats FROM prepaid_macaroons WHERE payment_id = ?",
                (payment_id,),
            ).fetchone()
            return int(row["balance_sats"]) if row is not None else None

        return self._run("read the prepaid balance", op)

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
                conn.execute(
                    "INSERT INTO prepaid_macaroons(payment_id, payment_hash, amount_sats, balance_sats, "
                    "provider, created_at, activated_at) VALUES(?, ?, ?, ?, ?, ?, ?)",
                    (payment_id, payment_hash, int(amount_sats), int(amount_sats), provider, now, now),
                )
                conn.execute(
                    "INSERT INTO payments(payment_id, payment_hash, endpoint, amount_sats, provider, "
                    "kind, created_at) VALUES(?, ?, ?, ?, ?, 'prepaid_topup', ?)",
                    (payment_id, payment_hash, TOPUP_PATH, int(amount_sats), provider, now),
                )
                total, total_eur, milestone_now = self._apply_milestone_in_tx(conn, rate)
                return PrepaidActivation(
                    activated_now=True,
                    balance_sats=int(amount_sats),
                    total_sats=total,
                    total_eur=total_eur,
                    milestone_reached_now=milestone_now,
                )

        result = self._run("activate the prepaid balance", op)
        if result.activated_now and result.milestone_reached_now:
            self._log_milestone(result.total_sats, result.total_eur, rate)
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
                    "SELECT balance_sats FROM prepaid_macaroons WHERE payment_id = ?",
                    (payment_id,),
                ).fetchone()
                if row is None:
                    return PrepaidReservation(False, None, 0, 0)
                balance = int(row["balance_sats"])
                held_row = conn.execute(
                    "SELECT COALESCE(SUM(amount_sats), 0) AS held FROM prepaid_holds WHERE payment_id = ?",
                    (payment_id,),
                ).fetchone()
                available = balance - int(held_row["held"])
                if available < int(amount_sats):
                    return PrepaidReservation(False, None, balance, max(0, available))
                hold_id = uuid.uuid4().hex
                conn.execute(
                    "INSERT INTO prepaid_holds(hold_id, payment_id, amount_sats, endpoint, created_at) "
                    "VALUES(?, ?, ?, ?, ?)",
                    (hold_id, payment_id, int(amount_sats), endpoint, now),
                )
                return PrepaidReservation(True, hold_id, balance, available - int(amount_sats))

        return self._run("reserve the prepaid balance", op)

    def settle_prepaid_hold(self, hold_id: str) -> PrepaidChargeResult | None:
        """Deduct a held price after a successful call. Returns None if the hold is gone."""
        def op(conn: sqlite3.Connection) -> PrepaidChargeResult | None:
            now = self._now()
            with self._write_transaction(conn):
                hold = conn.execute(
                    "SELECT payment_id, amount_sats, endpoint FROM prepaid_holds WHERE hold_id = ?",
                    (hold_id,),
                ).fetchone()
                if hold is None:
                    return None
                payment_id = str(hold["payment_id"])
                amount = int(hold["amount_sats"])
                endpoint = str(hold["endpoint"])
                conn.execute("DELETE FROM prepaid_holds WHERE hold_id = ?", (hold_id,))
                row = conn.execute(
                    "SELECT balance_sats FROM prepaid_macaroons WHERE payment_id = ?",
                    (payment_id,),
                ).fetchone()
                if row is None or int(row["balance_sats"]) < amount:
                    return None
                new_balance = int(row["balance_sats"]) - amount
                conn.execute(
                    "UPDATE prepaid_macaroons SET balance_sats = ? WHERE payment_id = ?",
                    (new_balance, payment_id),
                )
                conn.execute(
                    "INSERT INTO prepaid_charges(payment_id, endpoint, amount_sats, created_at) "
                    "VALUES(?, ?, ?, ?)",
                    (payment_id, endpoint, amount, now),
                )
                return PrepaidChargeResult(
                    payment_id=payment_id,
                    amount_sats=amount,
                    balance_sats=new_balance,
                )

        return self._run("settle the prepaid charge", op)

    def release_prepaid_hold(self, hold_id: str) -> None:
        def op(conn: sqlite3.Connection) -> None:
            with self._write_transaction(conn):
                conn.execute("DELETE FROM prepaid_holds WHERE hold_id = ?", (hold_id,))

        self._run("release the prepaid hold", op)

    # ------------------------------------------------------------------
    # Free tier: rolling window per client IP
    # ------------------------------------------------------------------

    def _free_counts_in_tx(self, conn: sqlite3.Connection, client_ip: str, now: float) -> tuple[int, float | None]:
        window_start = now - float(self._free_window_seconds)
        lock_cutoff = now - IN_FLIGHT_TTL_SECONDS
        rows = conn.execute(
            "SELECT status, created_at, used_at FROM free_calls WHERE client_ip = ? AND ("
            "(status = 'used' AND used_at > ?) OR (status = 'reserved' AND created_at > ?))",
            (client_ip, window_start, lock_cutoff),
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

    def _free_quota_from_counts(self, count: int, earliest_expiry: float | None, now: float) -> FreeQuota:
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

    def free_quota(self, client_ip: str) -> FreeQuota:
        """Read the free-tier quota for a client IP without changing it."""
        bucket = normalize_client_ip(client_ip) or str(client_ip)

        def op(conn: sqlite3.Connection) -> FreeQuota:
            now = self._now()
            count, earliest = self._free_counts_in_tx(conn, bucket, now)
            return self._free_quota_from_counts(count, earliest, now)

        return self._run("read the free-tier quota", op)

    def reserve_free_call(self, client_ip: str) -> FreeCallReservation | None:
        """Reserve one free call atomically. Returns None when the quota is used up."""
        bucket = normalize_client_ip(client_ip) or str(client_ip)

        def op(conn: sqlite3.Connection) -> FreeCallReservation | None:
            now = self._now()
            with self._write_transaction(conn):
                conn.execute(
                    "DELETE FROM free_calls WHERE (status = 'used' AND used_at <= ?) "
                    "OR (status = 'reserved' AND created_at <= ?)",
                    (now - float(self._free_window_seconds), now - IN_FLIGHT_TTL_SECONDS),
                )
                count, _ = self._free_counts_in_tx(conn, bucket, now)
                if self._free_limit <= 0 or count >= self._free_limit:
                    return None
                cursor = conn.execute(
                    "INSERT INTO free_calls(client_ip, status, created_at, used_at) "
                    "VALUES(?, 'reserved', ?, NULL)",
                    (bucket, now),
                )
                return FreeCallReservation(reservation_id=int(cursor.lastrowid))

        return self._run("reserve a free call", op)

    def commit_free_call(self, reservation_id: int) -> FreeCallResult:
        """Mark a reserved free call as used after a successful response."""
        def op(conn: sqlite3.Connection) -> FreeCallResult:
            now = self._now()
            with self._write_transaction(conn):
                row = conn.execute(
                    "SELECT client_ip FROM free_calls WHERE id = ? AND status = 'reserved'",
                    (reservation_id,),
                ).fetchone()
                if row is None:
                    return FreeCallResult(limit=self._free_limit, remaining=0, reset_after_seconds=0)
                client_ip = str(row["client_ip"])
                conn.execute(
                    "UPDATE free_calls SET status = 'used', used_at = ? "
                    "WHERE id = ? AND status = 'reserved'",
                    (now, reservation_id),
                )
                count, earliest = self._free_counts_in_tx(conn, client_ip, now)
                quota = self._free_quota_from_counts(count, earliest, now)
                return FreeCallResult(
                    limit=quota.limit,
                    remaining=quota.remaining,
                    reset_after_seconds=quota.reset_after_seconds,
                )

        return self._run("record the free call", op)

    def release_free_call(self, reservation_id: int) -> None:
        """Release a reserved free call without using it."""
        def op(conn: sqlite3.Connection) -> None:
            with self._write_transaction(conn):
                conn.execute(
                    "DELETE FROM free_calls WHERE id = ? AND status = 'reserved'",
                    (reservation_id,),
                )

        self._run("release the free call reservation", op)

    # ------------------------------------------------------------------
    # Reporting
    # ------------------------------------------------------------------

    def report(self, *, btc_eur_rate: float | None = None, rate_source: str = "fallback") -> dict[str, Any]:
        """Build a read-only summary of revenue, prepaid balances and usage."""
        rate = self._resolve_rate(btc_eur_rate)

        def op(conn: sqlite3.Connection) -> dict[str, Any]:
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
            free_used = int(
                conn.execute(
                    "SELECT COUNT(*) AS count FROM free_calls WHERE status = 'used' AND used_at > ?",
                    (self._now() - float(self._free_window_seconds),),
                ).fetchone()["count"]
            )
            outstanding_sats = int(prepaid["outstanding"])
            goal_exceeded = total_eur > self._goal_eur + _EUR_GOAL_EPSILON
            return {
                "database": str(self._db_path),
                "payments": payments,
                "total_sats": total,
                "total_eur": round(total_eur, 4),
                "eur_rate": rate,
                "eur_rate_source": rate_source,
                "goal_eur": self._goal_eur,
                "goal_sats_equivalent": round((self._goal_eur * SATS_PER_BTC) / rate, 2),
                "goal_exceeded": goal_exceeded,
                "eur_remaining_to_goal": 0.0 if goal_exceeded else round(self._goal_eur - total_eur, 4),
                "per_endpoint": per_endpoint,
                "single_use_tokens_spent": spent_tokens,
                "prepaid_macaroons": int(prepaid["macaroons"]),
                "prepaid_outstanding_sats": outstanding_sats,
                "prepaid_outstanding_eur": round(sats_to_eur(outstanding_sats, rate), 4),
                "prepaid_charges": int(charges["charges"]),
                "prepaid_charged_sats": int(charges["sats"]),
                "free_calls_last_24h": free_used,
            }

        return self._run("build the revenue report", op)


def build_revenue_report(
    db_path: Path,
    goal_eur: float = 15.0,
    *,
    btc_eur_rate: float | None = None,
    rate_source: str = "fallback",
    fallback_btc_eur_rate: float = DEFAULT_FALLBACK_BTC_EUR_RATE,
) -> dict[str, Any]:
    """Build a read-only revenue summary for the CLI and tests."""
    store = StateStore(db_path, goal_eur, fallback_btc_eur_rate=fallback_btc_eur_rate)
    return store.report(btc_eur_rate=btc_eur_rate, rate_source=rate_source)

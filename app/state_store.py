"""SQLite state store for tokens, prepaid balances, free-tier usage and revenue.

One SQLite database (default ``data/api_state.db``) keeps all durable state:

- single-use L402 tokens: in-flight reservations and spent tokens
- prepaid macaroon balances, activation locks, in-flight holds and charges
- free-tier usage per client network (IPv4 /24, IPv6 /48) in a rolling window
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

import hashlib
import hmac
import logging
import math
import sqlite3
import threading
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterator, TypeVar

from .accounting import build_revenue_digest, compute_accounting, goal_progress
from .catalog import ENDPOINTS, TOPUP_PATH
from .errors import StateStoreError
from .eur import DEFAULT_FALLBACK_BTC_EUR_RATE, SATS_PER_BTC, sats_to_eur
from .http_guards import RateLimitResult, normalize_client_ip, normalize_network_ip

logger = logging.getLogger("app.revenue")

GENESIS_HASH = "0" * 64
IN_FLIGHT_TTL_SECONDS = 600.0
FREE_FINGERPRINT_LIMIT_PER_MINUTE = 5
INVALID_REQUEST_WINDOW_SECONDS = 60.0
INVALID_REQUEST_THRESHOLD = 10
PENDING_INVOICE_TTL_SECONDS = 30.0
UPSTREAM_FAILURE_WINDOW_SECONDS = 600.0
UPSTREAM_FAILURE_THRESHOLD = 5
UPSTREAM_COOLDOWN_BASE_SECONDS = 15
UPSTREAM_COOLDOWN_MAX_SECONDS = 300

GOAL_PURPOSE = "infrastructure self-sustenance threshold (VPS + domain)"
_FUNNEL_ENDPOINTS = tuple(spec.path for spec in ENDPOINTS)
_PAID_ENDPOINTS = (*_FUNNEL_ENDPOINTS, TOPUP_PATH)

T = TypeVar("T")

_CHALLENGES_TABLE_SQL = """
    CREATE TABLE IF NOT EXISTS challenges (
        payment_id TEXT PRIMARY KEY,
        client_ip TEXT NOT NULL,
        endpoint TEXT NOT NULL,
        amount_sats INTEGER NOT NULL,
        kind TEXT NOT NULL CHECK (kind IN ('single', 'prepaid')),
        macaroon TEXT NOT NULL,
        invoice TEXT NOT NULL,
        payment_hash TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        invoice_expires_at INTEGER NOT NULL,
        created_at REAL NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('pending', 'open', 'consumed'))
    )
    """
_CHALLENGES_INDEX_STATEMENTS: tuple[str, ...] = (
    "CREATE INDEX IF NOT EXISTS idx_challenges_lookup ON challenges(client_ip, endpoint, amount_sats, status, invoice_expires_at)",
    "CREATE INDEX IF NOT EXISTS idx_challenges_created ON challenges(created_at)",
    "CREATE INDEX IF NOT EXISTS idx_challenges_ip_created ON challenges(client_ip, created_at)",
)
_NEW_CHALLENGES_TABLE_SQL = _CHALLENGES_TABLE_SQL.replace("IF NOT EXISTS ", "")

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
        created_at REAL NOT NULL,
        btc_eur_rate REAL,
        amount_eur REAL,
        prev_hash TEXT,
        row_hash TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS ledger_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        created_at REAL NOT NULL,
        event_type TEXT NOT NULL CHECK (event_type IN ('single', 'prepaid_topup', 'prepaid_charge')),
        endpoint TEXT NOT NULL,
        sats INTEGER NOT NULL CHECK (sats > 0),
        btc_eur_rate REAL NOT NULL,
        eur_amount REAL NOT NULL,
        payment_id TEXT NOT NULL,
        prev_hash TEXT NOT NULL,
        row_hash TEXT NOT NULL UNIQUE
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_ledger_events_created ON ledger_events(created_at)",
    """
    CREATE TABLE IF NOT EXISTS prepaid_macaroons (
        payment_id TEXT PRIMARY KEY,
        payment_hash TEXT NOT NULL,
        amount_sats INTEGER NOT NULL CHECK (amount_sats > 0),
        balance_sats INTEGER NOT NULL CHECK (balance_sats >= 0),
        provider TEXT NOT NULL,
        created_at REAL NOT NULL,
        activated_at REAL NOT NULL,
        expires_at INTEGER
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
        created_at REAL NOT NULL,
        btc_eur_rate REAL,
        eur_amount REAL,
        prev_hash TEXT,
        row_hash TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS free_calls (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        client_ip TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('reserved', 'used')),
        created_at REAL NOT NULL,
        used_at REAL,
        endpoint TEXT NOT NULL DEFAULT '',
        target_domain TEXT NOT NULL DEFAULT '',
        fingerprint TEXT NOT NULL DEFAULT ''
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS rate_limits (
        key TEXT NOT NULL,
        hit_at REAL NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_rate_limits_key ON rate_limits(key, hit_at)",
    """
    CREATE TABLE IF NOT EXISTS invalid_requests (
        network TEXT NOT NULL,
        created_at REAL NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_invalid_requests_network ON invalid_requests(network, created_at)",
    "CREATE INDEX IF NOT EXISTS idx_free_calls_ip ON free_calls(client_ip, status, created_at)",
    "CREATE INDEX IF NOT EXISTS idx_free_calls_used ON free_calls(client_ip, status, used_at)",
    "CREATE INDEX IF NOT EXISTS idx_free_calls_status_used ON free_calls(status, used_at)",
    "CREATE INDEX IF NOT EXISTS idx_free_calls_status_created ON free_calls(status, created_at)",
    "CREATE INDEX IF NOT EXISTS idx_free_calls_endpoint ON free_calls(client_ip, endpoint, status, used_at)",
    "CREATE INDEX IF NOT EXISTS idx_free_calls_domain ON free_calls(target_domain, status, used_at)",
    "    CREATE INDEX IF NOT EXISTS idx_prepaid_holds_payment ON prepaid_holds(payment_id)",
    "CREATE INDEX IF NOT EXISTS idx_prepaid_charges_payment ON prepaid_charges(payment_id)",
    _CHALLENGES_TABLE_SQL,
    *_CHALLENGES_INDEX_STATEMENTS,
    """
    CREATE TABLE IF NOT EXISTS upstream_failures (
        network TEXT NOT NULL,
        created_at REAL NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_upstream_failures_network ON upstream_failures(network, created_at)",
    """
    CREATE TABLE IF NOT EXISTS daily_metrics (
        day TEXT NOT NULL,
        metric TEXT NOT NULL,
        endpoint TEXT NOT NULL,
        count INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (day, metric, endpoint)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS metric_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        created_at REAL NOT NULL,
        metric TEXT NOT NULL,
        endpoint TEXT NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_metric_events_created ON metric_events(created_at, metric)",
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
    total_realized_sats: int = 0
    total_realized_eur: float = 0.0
    milestone_reached_now: bool = False


@dataclass(frozen=True)
class InvoiceSlotReservation:
    allowed: bool
    retry_after: int = 0
    challenge: dict[str, Any] | None = None
    pending_id: str | None = None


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
        free_global_daily_limit: int = 250,
        free_web_search_daily_limit: int = 50,
        free_domain_hourly_limit: int = 3,
        prepaid_expiry_seconds: int = 31_536_000,
        alert_callback: Callable[[str, str, dict[str, Any]], Any] | None = None,
    ) -> None:
        self._db_path = Path(db_path)
        self._goal_eur = float(goal_eur)
        self._fallback_rate = float(fallback_btc_eur_rate)
        self._goal_label = goal_label or f"EUR {self._goal_eur:.2f} Level 1 goal"
        self._clock = clock or time.time
        self._free_limit = max(0, int(free_calls_per_window))
        self._free_window_seconds = max(1, int(free_tier_window_seconds))
        self._free_global_daily_limit = max(0, int(free_global_daily_limit))
        self._free_web_search_daily_limit = max(0, int(free_web_search_daily_limit))
        self._free_domain_hourly_limit = max(0, int(free_domain_hourly_limit))
        self._prepaid_expiry_seconds = max(1, int(prepaid_expiry_seconds))
        self._alert_callback = alert_callback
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

    def _emit_alert(self, event: str, message: str, details: dict[str, Any] | None = None) -> None:
        if self._alert_callback is None:
            return
        try:
            self._alert_callback(event, message, details or {})
        except Exception:
            logger.debug("State store alert callback failed.", exc_info=True)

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

    @staticmethod
    def _ledger_hash(
        prev_hash: str,
        created_at: float,
        event_type: str,
        endpoint: str,
        sats: int,
        btc_eur_rate: float,
        eur_amount: float,
        payment_id: str,
    ) -> str:
        """Deterministic SHA-256 over the previous hash and every ledger field."""
        payload = "|".join(
            (
                prev_hash,
                f"{float(created_at):.6f}",
                event_type,
                endpoint,
                str(int(sats)),
                f"{float(btc_eur_rate):.8f}",
                f"{float(eur_amount):.8f}",
                payment_id,
            )
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def _append_ledger_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        event_type: str,
        endpoint: str,
        sats: int,
        rate: float,
        payment_id: str,
        created_at: float,
        eur_amount: float | None = None,
    ) -> tuple[str, str]:
        """Append one hash-chained financial event inside the caller's write transaction."""
        last = conn.execute("SELECT row_hash FROM ledger_events ORDER BY id DESC LIMIT 1").fetchone()
        prev_hash = str(last["row_hash"]) if last is not None else GENESIS_HASH
        exact_eur = round(float(eur_amount), 8) if eur_amount is not None else round(sats_to_eur(int(sats), float(rate)), 8)
        row_hash = self._ledger_hash(
            prev_hash,
            created_at,
            event_type,
            endpoint,
            int(sats),
            float(rate),
            exact_eur,
            payment_id,
        )
        conn.execute(
            "INSERT INTO ledger_events(created_at, event_type, endpoint, sats, btc_eur_rate, "
            "eur_amount, payment_id, prev_hash, row_hash) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                float(created_at),
                event_type,
                endpoint,
                int(sats),
                float(rate),
                exact_eur,
                payment_id,
                prev_hash,
                row_hash,
            ),
        )
        return prev_hash, row_hash

    def _backfill_ledger_in_tx(self, conn: sqlite3.Connection) -> None:
        """Migrate legacy payments and prepaid charges into the hash-chained ledger once."""
        existing = conn.execute("SELECT COUNT(*) AS n FROM ledger_events").fetchone()
        if int(existing["n"]) > 0:
            return
        pending: list[tuple[float, int, str, dict[str, Any], str, str, int, float, float, str]] = []
        sequence = 0
        for row in conn.execute(
            "SELECT payment_id, endpoint, amount_sats, kind, created_at, btc_eur_rate, amount_eur "
            "FROM payments ORDER BY created_at ASC, payment_id ASC"
        ):
            rate = self._resolve_rate(row["btc_eur_rate"])
            sats = int(row["amount_sats"])
            eur = float(row["amount_eur"]) if row["amount_eur"] is not None else round(sats_to_eur(sats, rate), 8)
            pending.append(
                (
                    float(row["created_at"]),
                    sequence,
                    "payments",
                    dict(row),
                    str(row["kind"]),
                    str(row["endpoint"]),
                    sats,
                    rate,
                    eur,
                    str(row["payment_id"]),
                )
            )
            sequence += 1
        for row in conn.execute(
            "SELECT id, payment_id, endpoint, amount_sats, created_at, btc_eur_rate, eur_amount "
            "FROM prepaid_charges ORDER BY created_at ASC, id ASC"
        ):
            rate = self._resolve_rate(row["btc_eur_rate"])
            sats = int(row["amount_sats"])
            eur = float(row["eur_amount"]) if row["eur_amount"] is not None else round(sats_to_eur(sats, rate), 8)
            pending.append(
                (
                    float(row["created_at"]),
                    sequence,
                    "prepaid_charges",
                    dict(row),
                    "prepaid_charge",
                    str(row["endpoint"]),
                    sats,
                    rate,
                    eur,
                    str(row["payment_id"]),
                )
            )
            sequence += 1
        pending.sort(key=lambda item: (item[0], item[1]))
        for created_at, _seq, table, row, event_type, endpoint, sats, rate, eur, payment_id in pending:
            prev_hash, row_hash = self._append_ledger_in_tx(
                conn,
                event_type=event_type,
                endpoint=endpoint,
                sats=sats,
                rate=rate,
                payment_id=payment_id,
                created_at=created_at,
                eur_amount=eur,
            )
            if table == "payments":
                conn.execute(
                    "UPDATE payments SET btc_eur_rate = COALESCE(btc_eur_rate, ?), "
                    "amount_eur = COALESCE(amount_eur, ?), prev_hash = ?, row_hash = ? "
                    "WHERE payment_id = ?",
                    (rate, round(eur, 8), prev_hash, row_hash, str(row["payment_id"])),
                )
            else:
                conn.execute(
                    "UPDATE prepaid_charges SET btc_eur_rate = COALESCE(btc_eur_rate, ?), "
                    "eur_amount = COALESCE(eur_amount, ?), prev_hash = ?, row_hash = ? WHERE id = ?",
                    (rate, round(eur, 8), prev_hash, row_hash, int(row["id"])),
                )

    def _verify_integrity(self, conn: sqlite3.Connection) -> None:
        """Fail fast when PRAGMA quick_check reports a corrupt state database."""
        try:
            rows = conn.execute("PRAGMA quick_check").fetchall()
        except sqlite3.Error as exc:
            logger.error("SQLite integrity check failed for %s: %s", self._db_path, exc)
            self._emit_alert(
                "sqlite_quick_check_failed",
                "PRAGMA quick_check could not read the state database.",
                {"database": self._db_path.name},
            )
            raise StateStoreError("The state database failed its integrity check.") from exc
        problems = [str(row[0]) for row in rows if str(row[0]).strip().lower() != "ok"]
        if not rows or problems:
            detail = "; ".join(problems)[:500] if problems else "PRAGMA quick_check returned no result"
            logger.error(
                "SQLite integrity check (PRAGMA quick_check) failed for %s: %s", self._db_path, detail
            )
            self._emit_alert(
                "sqlite_quick_check_failed",
                "PRAGMA quick_check reported a corrupt state database.",
                {"database": self._db_path.name},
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
                        free_columns = {
                            str(row["name"])
                            for row in conn.execute("PRAGMA table_info(free_calls)").fetchall()
                        }
                        if "endpoint" not in free_columns:
                            conn.execute(
                                "ALTER TABLE free_calls ADD COLUMN endpoint TEXT NOT NULL DEFAULT ''"
                            )
                        if "target_domain" not in free_columns:
                            conn.execute(
                                "ALTER TABLE free_calls ADD COLUMN target_domain TEXT NOT NULL DEFAULT ''"
                            )
                        if "fingerprint" not in free_columns:
                            conn.execute(
                                "ALTER TABLE free_calls ADD COLUMN fingerprint TEXT NOT NULL DEFAULT ''"
                            )
                        prepaid_columns = {
                            str(row["name"])
                            for row in conn.execute("PRAGMA table_info(prepaid_macaroons)").fetchall()
                        }
                        if "expires_at" not in prepaid_columns:
                            conn.execute("ALTER TABLE prepaid_macaroons ADD COLUMN expires_at INTEGER")
                        # Legacy prepaid balances have no expiry column; anchor them to their
                        # last recorded activity so the 12-month expiry policy applies.
                        conn.execute(
                            "UPDATE prepaid_macaroons SET expires_at = CAST(COALESCE("
                            "(SELECT MAX(created_at) FROM prepaid_charges "
                            "WHERE prepaid_charges.payment_id = prepaid_macaroons.payment_id), "
                            "activated_at, created_at) AS INTEGER) + ? "
                            "WHERE expires_at IS NULL",
                            (int(self._prepaid_expiry_seconds),),
                        )
                        payment_columns = {
                            str(row["name"])
                            for row in conn.execute("PRAGMA table_info(payments)").fetchall()
                        }
                        if "btc_eur_rate" not in payment_columns:
                            conn.execute("ALTER TABLE payments ADD COLUMN btc_eur_rate REAL")
                        if "amount_eur" not in payment_columns:
                            conn.execute("ALTER TABLE payments ADD COLUMN amount_eur REAL")
                        if "prev_hash" not in payment_columns:
                            conn.execute("ALTER TABLE payments ADD COLUMN prev_hash TEXT")
                        if "row_hash" not in payment_columns:
                            conn.execute("ALTER TABLE payments ADD COLUMN row_hash TEXT")
                        charge_columns = {
                            str(row["name"])
                            for row in conn.execute("PRAGMA table_info(prepaid_charges)").fetchall()
                        }
                        if "btc_eur_rate" not in charge_columns:
                            conn.execute("ALTER TABLE prepaid_charges ADD COLUMN btc_eur_rate REAL")
                        if "eur_amount" not in charge_columns:
                            conn.execute("ALTER TABLE prepaid_charges ADD COLUMN eur_amount REAL")
                        if "prev_hash" not in charge_columns:
                            conn.execute("ALTER TABLE prepaid_charges ADD COLUMN prev_hash TEXT")
                        if "row_hash" not in charge_columns:
                            conn.execute("ALTER TABLE prepaid_charges ADD COLUMN row_hash TEXT")
                        self._backfill_ledger_in_tx(conn)
                        challenge_row = conn.execute(
                            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'challenges'"
                        ).fetchone()
                        challenge_sql = str(challenge_row["sql"] or "") if challenge_row is not None else ""
                        if "'pending'" not in challenge_sql.lower():
                            # Old databases used CHECK (status IN ('open', 'consumed')). SQLite
                            # cannot alter a CHECK constraint, so rebuild the table in place.
                            conn.execute("ALTER TABLE challenges RENAME TO challenges_legacy")
                            for index_statement in _CHALLENGES_INDEX_STATEMENTS:
                                index_name = index_statement.split("EXISTS ", 1)[1].split(" ", 1)[0]
                                conn.execute(f"DROP INDEX IF EXISTS {index_name}")
                            conn.execute(_NEW_CHALLENGES_TABLE_SQL)
                            conn.execute(
                                "INSERT INTO challenges(payment_id, client_ip, endpoint, amount_sats, kind, "
                                "macaroon, invoice, payment_hash, expires_at, invoice_expires_at, created_at, status) "
                                "SELECT payment_id, client_ip, endpoint, amount_sats, kind, macaroon, invoice, "
                                "payment_hash, expires_at, invoice_expires_at, created_at, status "
                                "FROM challenges_legacy"
                            )
                            conn.execute("DROP TABLE challenges_legacy")
                            for index_statement in _CHALLENGES_INDEX_STATEMENTS:
                                conn.execute(index_statement)
                        # Normalize legacy raw client IP values to their /24 or /48 network bucket.
                        for challenge_row in conn.execute(
                            "SELECT payment_id, client_ip FROM challenges WHERE client_ip != ''"
                        ).fetchall():
                            raw_bucket = str(challenge_row["client_ip"])
                            normalized_bucket = normalize_network_ip(raw_bucket)
                            if normalized_bucket and normalized_bucket != raw_bucket:
                                conn.execute(
                                    "UPDATE challenges SET client_ip = ? WHERE payment_id = ?",
                                    (normalized_bucket, str(challenge_row["payment_id"])),
                                )
                        conn.execute(
                            "CREATE INDEX IF NOT EXISTS idx_free_calls_fingerprint "
                            "ON free_calls(fingerprint, status, created_at)"
                        )
                        accounting = compute_accounting(conn, self._fallback_rate, self._now())
                        exceeded, _ = goal_progress(self._goal_eur, float(accounting["realized_revenue_eur"]))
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

    def quick_check(self) -> bool:
        """Run PRAGMA quick_check. Returns False when the database is corrupt."""
        try:
            self.initialize()
            conn = self._connect()
            try:
                self._verify_integrity(conn)
            finally:
                conn.close()
            return True
        except (StateStoreError, sqlite3.Error, OSError):
            return False

    def backup_database(self, backups_dir: Path | None = None, *, keep: int = 14) -> Path:
        """Create a verified online hot backup using SQLite's Connection.backup()."""
        self.initialize()
        target_dir = Path(backups_dir) if backups_dir is not None else self._db_path.parent / "backups"
        target_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S_%fZ")
        target_path = target_dir / f"{self._db_path.stem}-{stamp}.sqlite3"
        source = self._connect()
        destination: sqlite3.Connection | None = None
        try:
            destination = sqlite3.connect(str(target_path), timeout=15.0)
            source.backup(destination)
            destination.commit()
            rows = destination.execute("PRAGMA quick_check").fetchall()
            problems = [str(row[0]) for row in rows if str(row[0]).strip().lower() != "ok"]
            if not rows or problems:
                raise StateStoreError("The hot backup failed PRAGMA quick_check.")
        except (sqlite3.Error, OSError, StateStoreError):
            if destination is not None:
                destination.close()
                destination = None
            try:
                target_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise StateStoreError("Could not create a verified hot backup.")
        finally:
            source.close()
            if destination is not None:
                destination.close()
        self._prune_backups(target_dir, keep=max(1, int(keep)))
        logger.info("SQLite hot backup verified: %s", target_path)
        return target_path

    @staticmethod
    def _prune_backups(backups_dir: Path, *, keep: int) -> None:
        snapshots = sorted(
            (path for path in backups_dir.glob("*.sqlite3") if path.is_file()),
            key=lambda path: (path.stat().st_mtime_ns, path.name),
        )
        for stale in snapshots[:-keep]:
            try:
                stale.unlink(missing_ok=True)
            except OSError:
                logger.warning("Could not remove old SQLite backup %s", stale)

    def check_rate_limit(
        self, key: str, *, limit: int, window_seconds: float
    ) -> RateLimitResult:
        """Sliding-window limiter shared through SQLite (WAL) across workers/restarts."""
        limit = int(limit)
        window = float(window_seconds)

        def op(conn: sqlite3.Connection) -> RateLimitResult:
            now = self._now()
            with self._write_transaction(conn):
                conn.execute("DELETE FROM rate_limits WHERE key = ? AND hit_at <= ?", (key, now - window))
                rows = conn.execute(
                    "SELECT hit_at FROM rate_limits WHERE key = ? ORDER BY hit_at ASC", (key,)
                ).fetchall()
                if limit <= 0:
                    return RateLimitResult(False, 0, 0, max(1.0, window), max(1.0, window))
                if len(rows) >= limit:
                    retry = max(0.001, float(rows[0]["hit_at"]) + window - now)
                    return RateLimitResult(False, limit, 0, retry, retry)
                conn.execute("INSERT INTO rate_limits(key, hit_at) VALUES(?, ?)", (key, now))
                remaining = limit - len(rows) - 1
                oldest = float(rows[0]["hit_at"]) if rows else now
                reset = max(0.0, oldest + window - now)
                return RateLimitResult(True, limit, remaining, 0.0, reset)

        return self._run("apply the shared rate limit", op)

    def invalid_request_cooldown(self, client_ip: str) -> int:
        """Return an exponential Retry-After cooldown after more than 10 parser errors in 60s."""
        network = normalize_network_ip(client_ip) or str(client_ip)

        def op(conn: sqlite3.Connection) -> int:
            now = self._now()
            row = conn.execute(
                "SELECT COUNT(*) AS n FROM invalid_requests WHERE network = ? AND created_at > ?",
                (network, now - INVALID_REQUEST_WINDOW_SECONDS),
            ).fetchone()
            count = int(row["n"])
            if count <= INVALID_REQUEST_THRESHOLD:
                return 0
            exponent = min(count - INVALID_REQUEST_THRESHOLD - 1, 10)
            return min(300, 5 * (2**exponent))

        return self._run("read the fuzzing cooldown", op)

    def record_invalid_request(self, client_ip: str) -> None:
        """Count one 400/405/422 parser or validation error for the client network block."""
        network = normalize_network_ip(client_ip) or str(client_ip)

        def op(conn: sqlite3.Connection) -> None:
            now = self._now()
            with self._write_transaction(conn):
                conn.execute(
                    "DELETE FROM invalid_requests WHERE created_at <= ?",
                    (now - max(3600.0, INVALID_REQUEST_WINDOW_SECONDS),),
                )
                conn.execute(
                    "INSERT INTO invalid_requests(network, created_at) VALUES(?, ?)",
                    (network, now),
                )

        self._run("record an invalid request", op)

    def upstream_failure_cooldown(self, client_ip: str) -> int:
        """Return an exponential Retry-After after more than 5 upstream 502/504 failures in 10 minutes."""
        network = normalize_network_ip(client_ip) or str(client_ip)

        def op(conn: sqlite3.Connection) -> int:
            now = self._now()
            row = conn.execute(
                "SELECT COUNT(*) AS n FROM upstream_failures WHERE network = ? AND created_at > ?",
                (network, now - UPSTREAM_FAILURE_WINDOW_SECONDS),
            ).fetchone()
            count = int(row["n"])
            if count <= UPSTREAM_FAILURE_THRESHOLD:
                return 0
            exponent = min(count - UPSTREAM_FAILURE_THRESHOLD - 1, 10)
            return min(
                UPSTREAM_COOLDOWN_MAX_SECONDS,
                UPSTREAM_COOLDOWN_BASE_SECONDS * (2**exponent),
            )

        return self._run("read the upstream failure cooldown", op)

    def record_upstream_failure(self, client_ip: str) -> None:
        """Count one HTTP 502/504 upstream failure for the client network block."""
        network = normalize_network_ip(client_ip) or str(client_ip)

        def op(conn: sqlite3.Connection) -> None:
            now = self._now()
            with self._write_transaction(conn):
                conn.execute(
                    "DELETE FROM upstream_failures WHERE created_at <= ?",
                    (now - max(3600.0, UPSTREAM_FAILURE_WINDOW_SECONDS),),
                )
                conn.execute(
                    "INSERT INTO upstream_failures(network, created_at) VALUES(?, ?)",
                    (network, now),
                )

        self._run("record an upstream failure", op)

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

    @staticmethod
    def _increment_metric_in_tx(conn: sqlite3.Connection, metric: str, endpoint: str, now: float) -> None:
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

    def record_metric(self, metric: str, endpoint: str = "") -> None:
        """Increment one anonymous daily counter (no IP or personal data)."""
        def op(conn: sqlite3.Connection) -> None:
            with self._write_transaction(conn):
                self._increment_metric_in_tx(conn, metric, endpoint, self._now())

        self._run("record a metric", op)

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
                amount_sats = int(row["amount_sats"])
                endpoint = str(row["endpoint"])
                amount_eur = sats_to_eur(amount_sats, rate)
                prev_hash, row_hash = self._append_ledger_in_tx(
                    conn,
                    event_type="single",
                    endpoint=endpoint,
                    sats=amount_sats,
                    rate=rate,
                    payment_id=payment_id,
                    created_at=now,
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
                self._increment_metric_in_tx(conn, "paid_call", endpoint, now)
                conn.execute(
                    "UPDATE challenges SET status = 'consumed' WHERE payment_id = ?",
                    (payment_id,),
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
        """Return "active", "expired" or None for a prepaid macaroon."""
        def op(conn: sqlite3.Connection) -> str | None:
            row = conn.execute(
                "SELECT expires_at FROM prepaid_macaroons WHERE payment_id = ?",
                (payment_id,),
            ).fetchone()
            if row is None:
                return None
            if row["expires_at"] is not None and int(self._now()) > int(row["expires_at"]):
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
                conn.execute(
                    "INSERT INTO prepaid_macaroons(payment_id, payment_hash, amount_sats, balance_sats, "
                    "provider, created_at, activated_at, expires_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
                    (payment_id, payment_hash, int(amount_sats), int(amount_sats), provider, now, now, stored_expiry),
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
                        provider,
                        now,
                        rate,
                        amount_eur,
                        prev_hash,
                        row_hash,
                    ),
                )
                conn.execute(
                    "UPDATE challenges SET status = 'consumed' WHERE payment_id = ?",
                    (payment_id,),
                )
                self._increment_metric_in_tx(conn, "topup_activation", TOPUP_PATH, now)
                self._increment_metric_in_tx(conn, "paid_call", TOPUP_PATH, now)
                # A top-up is collected cash, not realized revenue; the milestone only
                # moves when prepaid credit is consumed or a single-use call settles.
                total = self._total_sats_in_tx(conn)
                return PrepaidActivation(
                    activated_now=True,
                    balance_sats=int(amount_sats),
                    total_sats=total,
                    total_eur=sats_to_eur(total, rate),
                    milestone_reached_now=False,
                )

        return self._run("activate the prepaid balance", op)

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
                if row["expires_at"] is not None and int(now) > int(row["expires_at"]):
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

    def settle_prepaid_hold(self, hold_id: str, *, btc_eur_rate: float | None = None) -> PrepaidChargeResult | None:
        """Deduct a held price after a successful call and extend the sliding expiry."""
        rate = self._resolve_rate(btc_eur_rate)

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
                    "SELECT balance_sats, expires_at FROM prepaid_macaroons WHERE payment_id = ?",
                    (payment_id,),
                ).fetchone()
                if row is None or int(row["balance_sats"]) < amount:
                    return None
                if row["expires_at"] is not None and int(now) > int(row["expires_at"]):
                    return None
                new_balance = int(row["balance_sats"]) - amount
                new_expiry = int(now) + self._prepaid_expiry_seconds
                conn.execute(
                    "UPDATE prepaid_macaroons SET balance_sats = ?, expires_at = ? WHERE payment_id = ?",
                    (new_balance, new_expiry, payment_id),
                )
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
                )
                conn.execute(
                    "INSERT INTO prepaid_charges(payment_id, endpoint, amount_sats, created_at, "
                    "btc_eur_rate, eur_amount, prev_hash, row_hash) VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
                    (payment_id, endpoint, amount, now, rate, exact_eur, prev_hash, row_hash),
                )
                self._increment_metric_in_tx(conn, "paid_call", endpoint, now)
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
        if result is not None and result.milestone_reached_now:
            self._log_milestone(result.total_realized_sats, result.total_realized_eur, rate)
        return result

    def release_prepaid_hold(self, hold_id: str) -> None:
        def op(conn: sqlite3.Connection) -> None:
            with self._write_transaction(conn):
                conn.execute("DELETE FROM prepaid_holds WHERE hold_id = ?", (hold_id,))

        self._run("release the prepaid hold", op)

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

        return self._run("read the free-tier quota", op)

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
        bucket = normalize_network_ip(client_ip) or str(client_ip)
        domain = (target_domain or "").strip().lower().rstrip(".")
        if domain.startswith("www."):
            domain = domain[4:]
        limit = self._free_endpoint_limit(endpoint)
        fingerprint = (fingerprint or "").strip().lower()[:64]

        def op(conn: sqlite3.Connection) -> FreeCallReservation | None:
            now = self._now()
            with self._write_transaction(conn):
                conn.execute(
                    "DELETE FROM free_calls WHERE (status = 'used' AND used_at <= ?) "
                    "OR (status = 'reserved' AND created_at <= ?)",
                    (now - float(self._free_window_seconds), now - IN_FLIGHT_TTL_SECONDS),
                )
                if limit <= 0:
                    return None
                count, _ = self._free_counts_in_tx(conn, bucket, now, endpoint)
                if count >= limit:
                    return None
                if self._free_global_daily_limit <= 0:
                    return None
                if self._count_active_in_tx(conn, now, since=now - 86_400.0) >= self._free_global_daily_limit:
                    return None
                if endpoint == self.WEB_SEARCH_ENDPOINT:
                    if (
                        self._free_web_search_daily_limit <= 0
                        or self._count_active_in_tx(
                            conn, now, since=now - 86_400.0, endpoint=self.WEB_SEARCH_ENDPOINT
                        )
                        >= self._free_web_search_daily_limit
                    ):
                        return None
                if domain and self._free_domain_hourly_limit > 0:
                    lock_cutoff = now - IN_FLIGHT_TTL_SECONDS
                    row = conn.execute(
                        "SELECT COUNT(*) AS n FROM free_calls WHERE target_domain = ? AND "
                        "((status = 'used' AND used_at > ?) OR (status = 'reserved' AND created_at > ?))",
                        (domain, now - 3600.0, lock_cutoff),
                    ).fetchone()
                    if int(row["n"]) >= self._free_domain_hourly_limit:
                        return None
                if fingerprint:
                    lock_cutoff = now - IN_FLIGHT_TTL_SECONDS
                    fp_row = conn.execute(
                        "SELECT COUNT(*) AS n FROM free_calls WHERE fingerprint = ? AND "
                        "((status = 'used' AND used_at > ?) OR (status = 'reserved' AND created_at > ?))",
                        (fingerprint, now - 60.0, lock_cutoff),
                    ).fetchone()
                    if int(fp_row["n"]) >= FREE_FINGERPRINT_LIMIT_PER_MINUTE:
                        return None
                cursor = conn.execute(
                    "INSERT INTO free_calls(client_ip, status, created_at, used_at, endpoint, target_domain, fingerprint) "
                    "VALUES(?, 'reserved', ?, NULL, ?, ?, ?)",
                    (bucket, now, endpoint or "", domain, fingerprint),
                )
                return FreeCallReservation(reservation_id=int(cursor.lastrowid))

        return self._run("reserve a free call", op)

    def commit_free_call(self, reservation_id: int) -> FreeCallResult:
        """Mark a reserved free call as used after a successful response."""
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
                self._increment_metric_in_tx(conn, "free_call", endpoint, now)
                limit = self._free_endpoint_limit(endpoint)
                bucket_endpoint = self.RENDER_ENDPOINT if endpoint == self.RENDER_ENDPOINT else ""
                count, earliest = self._free_counts_in_tx(conn, client_ip, now, bucket_endpoint)
                quota = self._free_quota_from_counts(count, earliest, now, limit=limit)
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
    # Invoice challenge reuse and anti-flooding quotas
    # ------------------------------------------------------------------

    @staticmethod
    def _reusable_challenge_in_tx(
        conn: sqlite3.Connection, bucket: str, endpoint: str, amount_sats: int, kind: str, now_epoch: int
    ) -> dict[str, Any] | None:
        row = conn.execute(
            "SELECT * FROM challenges WHERE client_ip = ? AND endpoint = ? AND amount_sats = ? "
            "AND kind = ? AND status = 'open' AND invoice_expires_at > ? "
            "ORDER BY created_at DESC LIMIT 1",
            (bucket, endpoint, int(amount_sats), kind, now_epoch),
        ).fetchone()
        return dict(row) if row is not None else None

    @staticmethod
    def _invoice_quota_in_tx(
        conn: sqlite3.Connection,
        bucket: str,
        now: float,
        *,
        max_open: int,
        max_per_ip_hour: int,
        max_global_hour: int,
        pending_open: int = 0,
        pending_ip_hour: int = 0,
        pending_global_hour: int = 0,
    ) -> tuple[bool, int]:
        now_epoch = int(now)
        hour_ago = now - 3600.0
        open_row = conn.execute(
            "SELECT COUNT(*) AS n, MIN(invoice_expires_at) AS soonest FROM challenges "
            "WHERE client_ip = ? AND ((status = 'open' AND invoice_expires_at > ?) "
            "OR status = 'pending')",
            (bucket, now_epoch),
        ).fetchone()
        if int(open_row["n"]) + pending_open >= max_open:
            soonest = open_row["soonest"]
            retry = max(1, int(soonest) - now_epoch) if soonest is not None else 300
            return False, min(retry, 300)
        ip_row = conn.execute(
            "SELECT COUNT(*) AS n, MIN(created_at) AS oldest FROM challenges "
            "WHERE client_ip = ? AND created_at > ?",
            (bucket, hour_ago),
        ).fetchone()
        if int(ip_row["n"]) + pending_ip_hour >= max_per_ip_hour:
            retry = 60
            if ip_row["oldest"] is not None:
                retry = max(1, math.ceil(float(ip_row["oldest"]) + 3600.0 - now))
            return False, retry
        global_row = conn.execute(
            "SELECT COUNT(*) AS n, MIN(created_at) AS oldest FROM challenges WHERE created_at > ?",
            (hour_ago,),
        ).fetchone()
        if int(global_row["n"]) + pending_global_hour >= max_global_hour:
            retry = 60
            if global_row["oldest"] is not None:
                retry = max(1, math.ceil(float(global_row["oldest"]) + 3600.0 - now))
            return False, retry
        return True, 0

    def reusable_challenge(
        self, *, client_ip: str, endpoint: str, amount_sats: int, kind: str
    ) -> dict[str, Any] | None:
        """Return an open, unexpired challenge for the same client network, endpoint and amount."""
        bucket = normalize_network_ip(client_ip) or str(client_ip)
        now_epoch = int(self._now())

        def op(conn: sqlite3.Connection) -> dict[str, Any] | None:
            return self._reusable_challenge_in_tx(conn, bucket, endpoint, amount_sats, kind, now_epoch)

        return self._run("read a reusable invoice challenge", op)

    def invoice_quota(
        self,
        client_ip: str,
        *,
        max_open: int = 3,
        max_per_ip_hour: int = 6,
        max_global_hour: int = 30,
        pending_open: int = 0,
        pending_ip_hour: int = 0,
        pending_global_hour: int = 0,
    ) -> tuple[bool, int]:
        """Return (allowed, retry_after_seconds) for creating a new invoice."""
        bucket = normalize_network_ip(client_ip) or str(client_ip)

        def op(conn: sqlite3.Connection) -> tuple[bool, int]:
            return self._invoice_quota_in_tx(
                conn,
                bucket,
                self._now(),
                max_open=max_open,
                max_per_ip_hour=max_per_ip_hour,
                max_global_hour=max_global_hour,
                pending_open=pending_open,
                pending_ip_hour=pending_ip_hour,
                pending_global_hour=pending_global_hour,
            )

        return self._run("read the invoice quota", op)

    def cleanup_transient_data(self) -> None:
        """Delete expired free-tier rows and challenge rows older than one hour.

        IP buckets are only needed while a rate limit or free-tier window is active.
        Invoice challenge rows are only needed for the one-hour invoice quota.
        """

        def op(conn: sqlite3.Connection) -> None:
            now = self._now()
            with self._write_transaction(conn):
                conn.execute(
                    "DELETE FROM free_calls WHERE (status = 'used' AND used_at <= ?) "
                    "OR (status = 'reserved' AND created_at <= ?)",
                    (now - float(self._free_window_seconds), now - IN_FLIGHT_TTL_SECONDS),
                )
                conn.execute("DELETE FROM challenges WHERE created_at <= ?", (now - 3600.0,))
                conn.execute("DELETE FROM rate_limits WHERE hit_at <= ?", (now - 86_400.0,))
                conn.execute("DELETE FROM invalid_requests WHERE created_at <= ?", (now - 3600.0,))
                conn.execute("DELETE FROM upstream_failures WHERE created_at <= ?", (now - 3600.0,))
                conn.execute("DELETE FROM metric_events WHERE created_at <= ?", (now - 7 * 86_400.0,))

        self._run("clean up expired transient rows", op)

    def reserve_invoice_slot(
        self,
        client_ip: str,
        endpoint: str,
        amount_sats: int,
        kind: str,
        *,
        max_open: int = 3,
        max_per_ip_hour: int = 6,
        max_global_hour: int = 30,
    ) -> InvoiceSlotReservation:
        """Atomically reuse an open challenge or reserve a pending invoice slot.

        Runs inside one BEGIN IMMEDIATE transaction: expired pending slots (>30 s) are
        purged, an open reusable challenge is returned when present, the open/hourly
        quotas are checked and a pending row is inserted before the Lightning backend
        is called. All workers share the same SQLite WAL state.
        """
        bucket = normalize_network_ip(client_ip) or str(client_ip)
        max_open = max(1, int(max_open))
        max_per_ip_hour = max(1, int(max_per_ip_hour))
        max_global_hour = max(1, int(max_global_hour))

        def op(conn: sqlite3.Connection) -> InvoiceSlotReservation:
            now = self._now()
            now_epoch = int(now)
            with self._write_transaction(conn):
                conn.execute(
                    "DELETE FROM challenges WHERE status = 'pending' AND created_at <= ?",
                    (now - PENDING_INVOICE_TTL_SECONDS,),
                )
                reusable = self._reusable_challenge_in_tx(
                    conn, bucket, endpoint, amount_sats, kind, now_epoch
                )
                if reusable is not None:
                    return InvoiceSlotReservation(allowed=True, challenge=reusable)
                allowed, retry_after = self._invoice_quota_in_tx(
                    conn,
                    bucket,
                    now,
                    max_open=max_open,
                    max_per_ip_hour=max_per_ip_hour,
                    max_global_hour=max_global_hour,
                )
                if not allowed:
                    return InvoiceSlotReservation(allowed=False, retry_after=retry_after)
                pending_id = f"pending-{uuid.uuid4().hex}"
                placeholder_expiry = now_epoch + 300
                conn.execute(
                    "INSERT INTO challenges(payment_id, client_ip, endpoint, amount_sats, kind, "
                    "macaroon, invoice, payment_hash, expires_at, invoice_expires_at, created_at, status) "
                    "VALUES(?, ?, ?, ?, ?, '', '', '', ?, ?, ?, 'pending')",
                    (
                        pending_id,
                        bucket,
                        endpoint,
                        int(amount_sats),
                        kind,
                        placeholder_expiry,
                        placeholder_expiry,
                        now,
                    ),
                )
                return InvoiceSlotReservation(allowed=True, pending_id=pending_id)

        return self._run("reserve an invoice slot", op)

    def save_challenge(self, record: dict[str, Any], *, pending_id: str | None = None) -> None:
        """Persist a freshly created invoice challenge, promoting its pending slot."""
        bucket = normalize_network_ip(str(record.get("client_ip") or "")) or str(record.get("client_ip") or "")

        def op(conn: sqlite3.Connection) -> None:
            now = self._now()
            with self._write_transaction(conn):
                conn.execute("DELETE FROM challenges WHERE created_at <= ?", (now - 3600.0,))
                target_id = pending_id
                if target_id is None:
                    row = conn.execute(
                        "SELECT payment_id FROM challenges WHERE status = 'pending' AND client_ip = ? "
                        "AND endpoint = ? AND amount_sats = ? AND kind = ? "
                        "ORDER BY created_at ASC LIMIT 1",
                        (
                            bucket,
                            str(record["endpoint"]),
                            int(record["amount_sats"]),
                            str(record["kind"]),
                        ),
                    ).fetchone()
                    if row is not None:
                        target_id = str(row["payment_id"])
                if target_id is not None:
                    updated = conn.execute(
                        "UPDATE challenges SET payment_id = ?, client_ip = ?, endpoint = ?, amount_sats = ?, "
                        "kind = ?, macaroon = ?, invoice = ?, payment_hash = ?, expires_at = ?, "
                        "invoice_expires_at = ?, created_at = ?, status = 'open' "
                        "WHERE payment_id = ? AND status = 'pending'",
                        (
                            str(record["payment_id"]),
                            bucket,
                            str(record["endpoint"]),
                            int(record["amount_sats"]),
                            str(record["kind"]),
                            str(record["macaroon"]),
                            str(record["invoice"]),
                            str(record["payment_hash"]),
                            int(record["expires_at"]),
                            int(record["invoice_expires_at"]),
                            now,
                            target_id,
                        ),
                    ).rowcount
                    if updated:
                        return
                    if pending_id is not None:
                        # The reserved pending slot was purged after 30 seconds (or deleted on
                        # failure). A late Lightning response must not create an untracked
                        # open row above the quota; reject the promotion instead of inserting.
                        return
                conn.execute(
                    "INSERT OR REPLACE INTO challenges(payment_id, client_ip, endpoint, amount_sats, kind, "
                    "macaroon, invoice, payment_hash, expires_at, invoice_expires_at, created_at, status) "
                    "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open')",
                    (
                        str(record["payment_id"]),
                        bucket,
                        str(record["endpoint"]),
                        int(record["amount_sats"]),
                        str(record["kind"]),
                        str(record["macaroon"]),
                        str(record["invoice"]),
                        str(record["payment_hash"]),
                        int(record["expires_at"]),
                        int(record["invoice_expires_at"]),
                        now,
                    ),
                )

        self._run("save the invoice challenge", op)

    def delete_challenge(self, payment_id: str) -> None:
        def op(conn: sqlite3.Connection) -> None:
            with self._write_transaction(conn):
                conn.execute("DELETE FROM challenges WHERE payment_id = ?", (payment_id,))

        self._run("delete the invoice challenge", op)

    # ------------------------------------------------------------------
    # Audit hash-chain and accounting breakdown
    # ------------------------------------------------------------------

    def _fail_audit_chain(self, reason: str, *, row_id: int | None = None) -> bool:
        logger.error("Audit hash chain verification failed: %s (row=%s)", reason, row_id)
        details: dict[str, Any] = {"database": self._db_path.name, "reason": reason}
        if row_id is not None:
            details["row_id"] = int(row_id)
        self._emit_alert("audit_chain_invalid", "The financial audit hash chain failed verification.", details)
        return False

    def verify_audit_chain(self) -> bool:
        """Recompute every SHA-256 ledger link and check payment references."""
        try:
            self.initialize()
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT id, created_at, event_type, endpoint, sats, btc_eur_rate, eur_amount, "
                    "payment_id, prev_hash, row_hash FROM ledger_events ORDER BY id ASC"
                ).fetchall()
                previous = GENESIS_HASH
                ledger_by_hash: dict[str, sqlite3.Row] = {}
                for row in rows:
                    row_id = int(row["id"])
                    if str(row["prev_hash"]) != previous:
                        return self._fail_audit_chain("previous hash mismatch", row_id=row_id)
                    expected = self._ledger_hash(
                        previous,
                        float(row["created_at"]),
                        str(row["event_type"]),
                        str(row["endpoint"]),
                        int(row["sats"]),
                        float(row["btc_eur_rate"]),
                        float(row["eur_amount"]),
                        str(row["payment_id"]),
                    )
                    row_hash = str(row["row_hash"])
                    if not hmac.compare_digest(row_hash, expected):
                        return self._fail_audit_chain("row hash mismatch", row_id=row_id)
                    if row_hash in ledger_by_hash:
                        return self._fail_audit_chain("duplicate row hash", row_id=row_id)
                    ledger_by_hash[row_hash] = row
                    previous = row_hash

                payments_by_hash: dict[str, sqlite3.Row] = {}
                for row in conn.execute(
                    "SELECT payment_id, endpoint, amount_sats, kind, created_at, btc_eur_rate, "
                    "amount_eur, prev_hash, row_hash FROM payments"
                ).fetchall():
                    value = row["row_hash"]
                    if value is None or str(value) not in ledger_by_hash:
                        return self._fail_audit_chain("payments hash is not in the ledger")
                    if str(value) in payments_by_hash:
                        return self._fail_audit_chain("duplicate payments hash")
                    payments_by_hash[str(value)] = row

                charges_by_hash: dict[str, sqlite3.Row] = {}
                for row in conn.execute(
                    "SELECT payment_id, endpoint, amount_sats, created_at, btc_eur_rate, "
                    "eur_amount, prev_hash, row_hash FROM prepaid_charges"
                ).fetchall():
                    value = row["row_hash"]
                    if value is None or str(value) not in ledger_by_hash:
                        return self._fail_audit_chain("prepaid_charges hash is not in the ledger")
                    if str(value) in charges_by_hash:
                        return self._fail_audit_chain("duplicate prepaid_charges hash")
                    charges_by_hash[str(value)] = row

                if len(payments_by_hash) + len(charges_by_hash) != len(ledger_by_hash):
                    return self._fail_audit_chain("ledger row count does not match payment rows")

                for ledger_row in rows:
                    row_hash = str(ledger_row["row_hash"])
                    event_type = str(ledger_row["event_type"])
                    if event_type in ("single", "prepaid_topup"):
                        linked = payments_by_hash.get(row_hash)
                        if linked is None:
                            return self._fail_audit_chain(
                                "ledger row has no matching payments row", row_id=int(ledger_row["id"])
                            )
                        if str(linked["kind"]) != event_type:
                            return self._fail_audit_chain(
                                "payment kind does not match the ledger", row_id=int(ledger_row["id"])
                            )
                        linked_eur = linked["amount_eur"]
                    elif event_type == "prepaid_charge":
                        linked = charges_by_hash.get(row_hash)
                        if linked is None:
                            return self._fail_audit_chain(
                                "ledger row has no matching prepaid_charges row",
                                row_id=int(ledger_row["id"]),
                            )
                        linked_eur = linked["eur_amount"]
                    else:
                        return self._fail_audit_chain(
                            "unknown ledger event type", row_id=int(ledger_row["id"])
                        )
                    if (
                        linked_eur is None
                        or linked["btc_eur_rate"] is None
                        or linked["created_at"] is None
                        or linked["prev_hash"] is None
                    ):
                        return self._fail_audit_chain(
                            "linked payment row is incomplete", row_id=int(ledger_row["id"])
                        )
                    matches = (
                        str(ledger_row["payment_id"]) == str(linked["payment_id"])
                        and str(ledger_row["endpoint"]) == str(linked["endpoint"])
                        and str(ledger_row["prev_hash"]) == str(linked["prev_hash"])
                        and int(ledger_row["sats"]) == int(linked["amount_sats"])
                        and math.isclose(
                            float(ledger_row["btc_eur_rate"]),
                            float(linked["btc_eur_rate"]),
                            rel_tol=0.0,
                            abs_tol=1e-9,
                        )
                        and math.isclose(
                            float(ledger_row["eur_amount"]),
                            round(float(linked_eur), 8),
                            rel_tol=0.0,
                            abs_tol=1e-8,
                        )
                        and math.isclose(
                            float(ledger_row["created_at"]),
                            float(linked["created_at"]),
                            rel_tol=0.0,
                            abs_tol=1e-6,
                        )
                    )
                    if not matches:
                        return self._fail_audit_chain(
                            "ledger row does not match its payment row", row_id=int(ledger_row["id"])
                        )
            finally:
                conn.close()
            return True
        except (StateStoreError, sqlite3.Error, OSError, TypeError, ValueError) as exc:
            logger.error("Audit hash chain verification failed: %s", type(exc).__name__)
            self._emit_alert(
                "audit_chain_invalid",
                "The financial audit hash chain could not be verified.",
                {"database": self._db_path.name, "reason": type(exc).__name__},
            )
            return False

    def ledger_export_rows(self) -> list[dict[str, Any]]:
        """Return ledger rows in append order for the accounting CSV export."""
        def op(conn: sqlite3.Connection) -> list[dict[str, Any]]:
            rows = conn.execute(
                "SELECT created_at, event_type, endpoint, sats, btc_eur_rate, eur_amount, row_hash "
                "FROM ledger_events ORDER BY id ASC"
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
                    }
                )
            return result

        return self._run("read the financial ledger", op)

    # ------------------------------------------------------------------
    # Reporting
    # ------------------------------------------------------------------

    def funnel_report(self, *, btc_eur_rate: float | None = None, rate_source: str = "fallback") -> dict[str, Any]:
        """Anonymous daily and total conversion funnel. No IPs or personal data are stored."""
        rate = self._resolve_rate(btc_eur_rate)

        def op(conn: sqlite3.Connection) -> dict[str, Any]:
            now = self._now()
            today_key = datetime.fromtimestamp(now, tz=timezone.utc).strftime("%Y-%m-%d")
            metrics: dict[str, dict[str, dict[str, int]]] = {}
            for row in conn.execute("SELECT day, metric, endpoint, count FROM daily_metrics"):
                day = str(row["day"])
                bucket = metrics.setdefault(day, {})
                bucket.setdefault(str(row["metric"]), {})[str(row["endpoint"])] = int(row["count"])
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
                return {
                    "free_calls": free_calls,
                    "challenges_402": challenges,
                    "topup_invoices_created": single_metric("topup_invoice"),
                    "topup_activations": single_metric("topup_activation"),
                    "paid_calls": paid_calls,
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
                "distance_to_goal_eur": distance_to_goal,
                "revenue_per_endpoint": revenue_per_endpoint,
                "today": today_block,
                "totals": totals_block,
                "daily": daily,
            }

        return self._run("build the conversion funnel", op)

    def report(self, *, btc_eur_rate: float | None = None, rate_source: str = "fallback") -> dict[str, Any]:
        """Build a read-only summary of revenue, prepaid balances and usage."""
        rate = self._resolve_rate(btc_eur_rate)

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
            free_used = int(
                conn.execute(
                    "SELECT COUNT(*) AS count FROM free_calls WHERE status = 'used' AND used_at > ?",
                    (now - float(self._free_window_seconds),),
                ).fetchone()["count"]
            )
            outstanding_sats = int(prepaid["outstanding"])
            accounting = compute_accounting(conn, rate, now)
            realized_eur = float(accounting["realized_revenue_eur"])
            goal_exceeded, distance_to_goal = goal_progress(self._goal_eur, realized_eur)
            metric_totals: dict[str, int] = {}
            for row in conn.execute(
                "SELECT metric, COALESCE(SUM(count), 0) AS n FROM daily_metrics GROUP BY metric"
            ):
                metric_totals[str(row["metric"])] = int(row["n"])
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
            events_24h: dict[str, int] = {}
            for row in conn.execute(
                "SELECT metric, COUNT(*) AS n FROM metric_events WHERE created_at > ? GROUP BY metric",
                (cutoff_24h,),
            ):
                events_24h[str(row["metric"])] = int(row["n"])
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


def verify_audit_chain(db_path: Path) -> bool:
    """Module-level convenience wrapper used by ``python -m app.revenue``."""
    store = StateStore(db_path)
    return store.verify_audit_chain()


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

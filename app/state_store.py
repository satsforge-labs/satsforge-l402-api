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

import hmac
import json
import logging
import math
import random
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
from .drill import manifest_path, write_backup_manifest
from .errors import StateStoreError
from .eur import DEFAULT_FALLBACK_BTC_EUR_RATE, SATS_PER_BTC, sats_to_eur
from .http_guards import RateLimitResult, normalize_network_ip, normalize_prefix_ip, normalize_reuse_ip
from .ledger import (
    GENESIS_HASH,
    HMAC_MAC_META_KEY,
    HMAC_START_META_KEY,
    INTEGRITY_TRIGGER_ACTIONS,
    INTEGRITY_TRIGGER_TABLES,
    REVISION_META_KEY,
    AuditResult,
    compute_dataset_mac,
    compute_row_hash,
    create_integrity_triggers,
    derive_ledger_key,
    drop_integrity_triggers,
    hmac_start_mac,
    integrity_trigger_sql,
    ledger_revision_key_id,
    linked_row_matches,
    parse_revision_row,
    resolve_ledger_material,
    revision_valid_for_key,
    sign_ledger_revision,
    verify_chain_in_connection,
    verify_database_snapshot,
)

logger = logging.getLogger("app.revenue")

IN_FLIGHT_TTL_SECONDS = 600.0
FREE_FINGERPRINT_LIMIT_PER_MINUTE = 5
FREE_FINGERPRINT_COOLDOWN_SECONDS = 300.0
INVALID_REQUEST_WINDOW_SECONDS = 60.0
INVALID_REQUEST_THRESHOLD = 10
INVALID_PAYLOAD_WINDOW_SECONDS = 60.0
INVALID_PAYLOAD_THRESHOLD = INVALID_REQUEST_THRESHOLD + 1
PENDING_INVOICE_TTL_SECONDS = 30.0
UPSTREAM_FAILURE_WINDOW_SECONDS = 600.0
UPSTREAM_FAILURE_THRESHOLD = 5
UPSTREAM_COOLDOWN_BASE_SECONDS = 15
UPSTREAM_COOLDOWN_MAX_SECONDS = 300
INVOICE_BUCKET_ALERT_EVENT = "invoice_bucket_80_percent"
SQLITE_BUSY_RETRIES = 4
SQLITE_INIT_RETRIES = 25
SQLITE_BUSY_BASE_DELAY_SECONDS = 0.02
SQLITE_BUSY_MAX_DELAY_SECONDS = 0.25
JOURNAL_SIZE_LIMIT_BYTES = 64 * 1024 * 1024
WAL_AUTOCHECKPOINT_PAGES = 1000
SLOW_FUNNEL_SECONDS = 1.0
SLOW_VERIFY_SECONDS = 2.0
SLOW_BACKUP_SECONDS = 5.0
SLOW_LOCK_WAIT_SECONDS = 0.5
METRIC_RETENTION_SECONDS = 7 * 86_400.0
RATE_LIMIT_RETENTION_SECONDS = 86_400.0
TOPUP_STATUS_CACHE_MAX_ENTRIES = 2048
TOPUP_STATUS_LOCK_TTL_SECONDS = 15.0
EPHEMERAL_CACHE_SIZE_KIB = -8000
EPHEMERAL_MMAP_SIZE_BYTES = 128 * 1024 * 1024
LEADER_LEASE_META_KEY = "leader_lease"
INTEGRITY_STATE_META_KEY = "integrity_state"
DEFAULT_HOT_BACKUP_KEEP = 50

GOAL_PURPOSE = "infrastructure self-sustenance threshold (VPS + domain)"
_FUNNEL_ENDPOINTS = tuple(spec.path for spec in ENDPOINTS)
_PAID_ENDPOINTS = (*_FUNNEL_ENDPOINTS, TOPUP_PATH)

T = TypeVar("T")

_INTEGRITY_TRIGGER_TABLES = INTEGRITY_TRIGGER_TABLES
_INTEGRITY_TRIGGER_ACTIONS = INTEGRITY_TRIGGER_ACTIONS


def _integrity_trigger_name(table_name: str, action: str) -> str:
    return f"trg_{table_name}_{action}"


def _integrity_trigger_sql(table_name: str, action: str) -> str:
    return integrity_trigger_sql(table_name, action)


def _normalize_sql(sql: str) -> str:
    return " ".join((sql or "").lower().split())


_CHALLENGES_TABLE_SQL = """
    CREATE TABLE IF NOT EXISTS challenges (
        payment_id TEXT PRIMARY KEY,
        client_ip TEXT NOT NULL,
        network TEXT NOT NULL DEFAULT '',
        network_prefix TEXT NOT NULL DEFAULT '',
        endpoint TEXT NOT NULL,
        amount_sats INTEGER NOT NULL,
        kind TEXT NOT NULL CHECK (kind IN ('single', 'prepaid')),
        macaroon TEXT NOT NULL,
        invoice TEXT NOT NULL,
        payment_hash TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        invoice_expires_at INTEGER NOT NULL,
        provider TEXT NOT NULL DEFAULT '',
        created_at REAL NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('pending', 'open', 'consumed'))
    )
    """
_CHALLENGES_INDEX_STATEMENTS: tuple[str, ...] = (
    "CREATE INDEX IF NOT EXISTS idx_challenges_lookup ON challenges(client_ip, endpoint, amount_sats, status, invoice_expires_at)",
    "CREATE INDEX IF NOT EXISTS idx_challenges_created ON challenges(created_at)",
    "CREATE INDEX IF NOT EXISTS idx_challenges_ip_created ON challenges(client_ip, created_at)",
    "CREATE INDEX IF NOT EXISTS idx_challenges_network ON challenges(network, created_at)",
    "CREATE INDEX IF NOT EXISTS idx_challenges_prefix ON challenges(network_prefix, created_at)",
    "CREATE INDEX IF NOT EXISTS idx_challenges_payment_hash ON challenges(payment_hash)",
)
_NEW_CHALLENGES_TABLE_SQL = _CHALLENGES_TABLE_SQL.replace("IF NOT EXISTS ", "")

_STATE_SCHEMA_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS invoice_bucket (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        tokens REAL NOT NULL,
        updated_at REAL NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS integrity_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        table_name TEXT NOT NULL,
        action TEXT NOT NULL,
        at REAL NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS paid_networks (
        network TEXT PRIMARY KEY,
        first_paid_at REAL NOT NULL,
        last_paid_at REAL NOT NULL,
        settled_payments INTEGER NOT NULL DEFAULT 0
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
        row_hash TEXT NOT NULL UNIQUE,
        receipt_id TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS receipts (
        receipt_id TEXT PRIMARY KEY,
        ledger_event_id INTEGER NOT NULL,
        payment_id TEXT NOT NULL,
        endpoint TEXT NOT NULL,
        target_sha256 TEXT NOT NULL,
        response_sha256 TEXT NOT NULL,
        sats_charged INTEGER NOT NULL CHECK (sats_charged > 0),
        kid TEXT NOT NULL,
        created_at REAL NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_receipts_payment ON receipts(payment_id)",
    "CREATE INDEX IF NOT EXISTS idx_ledger_events_created ON ledger_events(created_at)",
    "CREATE INDEX IF NOT EXISTS idx_payments_kind ON payments(kind)",
    "CREATE INDEX IF NOT EXISTS idx_payments_payment_hash ON payments(payment_hash)",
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
    "CREATE INDEX IF NOT EXISTS idx_prepaid_macaroons_payment_hash ON prepaid_macaroons(payment_hash)",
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
    "CREATE INDEX IF NOT EXISTS idx_prepaid_holds_payment ON prepaid_holds(payment_id)",
    "CREATE INDEX IF NOT EXISTS idx_prepaid_charges_payment ON prepaid_charges(payment_id)",
    _CHALLENGES_TABLE_SQL,
    *_CHALLENGES_INDEX_STATEMENTS,
)

_EPHEMERAL_SCHEMA_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS fingerprint_cooldowns (
        fingerprint TEXT PRIMARY KEY,
        blocked_until REAL NOT NULL,
        hits INTEGER NOT NULL DEFAULT 0,
        updated_at REAL NOT NULL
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
    "CREATE INDEX IF NOT EXISTS idx_free_calls_ip ON free_calls(client_ip, status, created_at)",
    "CREATE INDEX IF NOT EXISTS idx_free_calls_used ON free_calls(client_ip, status, used_at)",
    "CREATE INDEX IF NOT EXISTS idx_free_calls_status_used ON free_calls(status, used_at)",
    "CREATE INDEX IF NOT EXISTS idx_free_calls_status_created ON free_calls(status, created_at)",
    "CREATE INDEX IF NOT EXISTS idx_free_calls_endpoint ON free_calls(client_ip, endpoint, status, used_at)",
    "CREATE INDEX IF NOT EXISTS idx_free_calls_domain ON free_calls(target_domain, status, used_at)",
    "CREATE INDEX IF NOT EXISTS idx_free_calls_fingerprint ON free_calls(fingerprint, status, created_at)",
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
    "CREATE INDEX IF NOT EXISTS idx_metric_events_metric_created ON metric_events(metric, created_at)",
    """
    CREATE TABLE IF NOT EXISTS topup_status_cache (
        payment_hash TEXT PRIMARY KEY,
        paid INTEGER NOT NULL,
        expires_at REAL NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS topup_locks (
        payment_hash TEXT PRIMARY KEY,
        owner TEXT NOT NULL,
        expires_at REAL NOT NULL
    )
    """,
)

# Legacy alias for tests/tools that inspect the state schema statements.
_SCHEMA_STATEMENTS = _STATE_SCHEMA_STATEMENTS
_EPHEMERAL_TABLE_NAMES = frozenset(
    {
        "free_calls",
        "rate_limits",
        "invalid_requests",
        "upstream_failures",
        "fingerprint_cooldowns",
        "daily_metrics",
        "metric_events",
        "topup_status_cache",
        "topup_locks",
    }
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
    wait: bool = False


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
    wait_pending: bool = False


@dataclass(frozen=True)
class PaidGuardResult:
    allowed: bool
    error: str | None = None
    retry_after: int = 0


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
        ledger_hmac_key: str | None = None,
        ledger_previous_hmac_keys: tuple[str, ...] | list[str] = (),
        invoice_global_burst: int = 60,
        invoice_global_refill_per_hour: float = 120.0,
        invoice_paying_reserve_fraction: float = 0.2,
        archive_path: Path | None = None,
        ephemeral_db_path: Path | None = None,
        slow_thresholds: dict[str, float] | None = None,
    ) -> None:
        self._db_path = Path(db_path)
        self._ephemeral_db_path = (
            Path(ephemeral_db_path)
            if ephemeral_db_path is not None
            else self._db_path.parent / "ephemeral.db"
        )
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
        self._primary_ledger_key = derive_ledger_key(ledger_hmac_key)
        self._primary_revision_key_id = ledger_revision_key_id(self._primary_ledger_key)
        self._ledger_key = self._primary_ledger_key
        self._revision_key_id = self._primary_revision_key_id
        self._ledger_previous_keys = tuple(
            derive_ledger_key(key) for key in ledger_previous_hmac_keys if key
        )
        self._invoice_global_burst = max(1, int(invoice_global_burst))
        self._invoice_refill_per_hour = max(0.01, float(invoice_global_refill_per_hour))
        self._invoice_paying_reserve_fraction = min(
            0.9, max(0.0, float(invoice_paying_reserve_fraction))
        )
        self._archive_path = Path(archive_path) if archive_path is not None else self._db_path.parent / "archive.sqlite3"
        self._slow_thresholds = {
            "funnel_report": SLOW_FUNNEL_SECONDS,
            "verify_audit_chain": SLOW_VERIFY_SECONDS,
            "backup_database": SLOW_BACKUP_SECONDS,
            "lock_wait": SLOW_LOCK_WAIT_SECONDS,
            **(slow_thresholds or {}),
        }
        self._init_lock = threading.Lock()
        self._initialized = False
        self._integrity_lock = threading.Lock()
        self._integrity_state: dict[str, Any] = {
            "ok": False,
            "quick_check": False,
            "audit_chain": False,
            "checked_at": None,
            "checked_at_epoch": None,
            "reason": "not_checked",
        }
        self._mutation_lock = threading.Lock()
        self._mutation_version = 0
        self._invoice_alert_lock = threading.Lock()
        self._pending_invoice_alerts: list[dict[str, Any]] = []

    # ------------------------------------------------------------------
    # Connection and schema handling
    # ------------------------------------------------------------------

    @property
    def db_path(self) -> Path:
        return self._db_path

    @property
    def ephemeral_db_path(self) -> Path:
        return self._ephemeral_db_path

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
        conn.execute(f"PRAGMA cache_size = {EPHEMERAL_CACHE_SIZE_KIB}")
        conn.execute(f"PRAGMA mmap_size = {EPHEMERAL_MMAP_SIZE_BYTES}")
        conn.execute(f"PRAGMA wal_autocheckpoint = {WAL_AUTOCHECKPOINT_PAGES}")
        conn.execute(f"PRAGMA journal_size_limit = {JOURNAL_SIZE_LIMIT_BYTES}")
        return conn

    def _connect_ephemeral(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self._ephemeral_db_path), timeout=15.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 15000")
        conn.execute("PRAGMA synchronous = NORMAL")
        conn.execute(f"PRAGMA cache_size = {EPHEMERAL_CACHE_SIZE_KIB}")
        conn.execute(f"PRAGMA mmap_size = {EPHEMERAL_MMAP_SIZE_BYTES}")
        conn.execute(f"PRAGMA wal_autocheckpoint = {WAL_AUTOCHECKPOINT_PAGES}")
        conn.execute(f"PRAGMA journal_size_limit = {JOURNAL_SIZE_LIMIT_BYTES}")
        return conn

    @staticmethod
    def _is_busy_error(exc: BaseException) -> bool:
        text = str(exc).lower()
        return isinstance(exc, sqlite3.OperationalError) and ("locked" in text or "busy" in text)

    @staticmethod
    def _busy_backoff(attempt: int) -> float:
        cap = min(SQLITE_BUSY_MAX_DELAY_SECONDS, SQLITE_BUSY_BASE_DELAY_SECONDS * (2**attempt))
        return cap + random.uniform(0.0, SQLITE_BUSY_BASE_DELAY_SECONDS)

    def _enable_wal(self, conn: sqlite3.Connection) -> None:
        """Switch a connection to WAL mode, retrying SQLITE_BUSY on concurrent startups.

        SQLite can return SQLITE_BUSY for ``PRAGMA journal_mode = WAL`` immediately
        instead of waiting on the busy handler when another process is initializing
        the same database file.
        """
        for attempt in range(SQLITE_INIT_RETRIES):
            try:
                conn.execute("PRAGMA journal_mode = WAL")
                return
            except sqlite3.Error as exc:
                if self._is_busy_error(exc) and attempt < SQLITE_INIT_RETRIES - 1:
                    time.sleep(self._busy_backoff(min(attempt, SQLITE_BUSY_RETRIES - 1)))
                    continue
                raise

    def _note_timing(self, operation: str, duration: float) -> None:
        threshold = float(self._slow_thresholds.get(operation, 1.0))
        if duration > threshold:
            logger.warning("Slow %s took %.3fs", operation, duration)
            self._emit_alert(
                "slow_operation",
                f"Slow state-store operation: {operation}.",
                {"operation": operation, "duration_seconds": round(duration, 4), "threshold_seconds": threshold},
            )
        else:
            logger.debug("State-store %s took %.4fs", operation, duration)

    @contextmanager
    def _write_transaction(self, conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
        """Run one atomic write transaction with bounded retry and jitter on SQLITE_BUSY."""
        started = time.perf_counter()
        for attempt in range(SQLITE_BUSY_RETRIES):
            try:
                conn.execute("BEGIN IMMEDIATE")
                break
            except sqlite3.Error as exc:
                if self._is_busy_error(exc) and attempt < SQLITE_BUSY_RETRIES - 1:
                    time.sleep(self._busy_backoff(attempt))
                    continue
                raise
        else:
            raise StateStoreError("Could not acquire the SQLite write lock.")
        self._note_timing("lock_wait", time.perf_counter() - started)
        try:
            yield conn
        except BaseException:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        for attempt in range(SQLITE_BUSY_RETRIES):
            try:
                conn.execute("COMMIT")
                return
            except sqlite3.Error as exc:
                if self._is_busy_error(exc) and attempt < SQLITE_BUSY_RETRIES - 1:
                    time.sleep(self._busy_backoff(attempt))
                    continue
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise

    def _ledger_hash(
        self,
        prev_hash: str,
        created_at: float,
        event_type: str,
        endpoint: str,
        sats: int,
        btc_eur_rate: float,
        eur_amount: float,
        payment_id: str,
    ) -> str:
        """HMAC-SHA256 over the previous hash and every ledger field."""
        return compute_row_hash(
            self._ledger_key,
            prev_hash,
            created_at,
            event_type,
            endpoint,
            sats,
            btc_eur_rate,
            eur_amount,
            payment_id,
        )

    def _bump_mutation(self) -> None:
        with self._mutation_lock:
            self._mutation_version += 1

    @property
    def mutation_version(self) -> int:
        with self._mutation_lock:
            return self._mutation_version

    def integrity_state(self) -> dict[str, Any]:
        """Return the worker's cached integrity state without touching SQLite.

        /healthz calls this on every probe, so it must stay purely in memory. Every
        worker runs its own startup integrity check and updates this cache.
        """
        with self._integrity_lock:
            return dict(self._integrity_state)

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
        receipt: dict[str, Any] | None = None,
    ) -> tuple[str, str]:
        """Append one hash-chained financial event inside the caller's write transaction.

        When ``receipt`` is given, the receipt row and the ledger ``receipt_id`` column
        are written in the same transaction, so a charged call always has an anchored
        receipt and an uncharged attempt never leaves one behind.
        """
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
        receipt_id = str(receipt["receipt_id"]) if receipt is not None else None
        cursor = conn.execute(
            "INSERT INTO ledger_events(created_at, event_type, endpoint, sats, btc_eur_rate, "
            "eur_amount, payment_id, prev_hash, row_hash, receipt_id) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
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
                receipt_id,
            ),
        )
        if receipt is not None:
            conn.execute(
                "INSERT INTO receipts(receipt_id, ledger_event_id, payment_id, endpoint, "
                "target_sha256, response_sha256, sats_charged, kid, created_at) "
                "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    str(receipt["receipt_id"]),
                    int(cursor.lastrowid),
                    payment_id,
                    endpoint,
                    str(receipt["target_sha256"]),
                    str(receipt["response_sha256"]),
                    int(sats),
                    str(receipt["kid"]),
                    float(receipt.get("ts", created_at)),
                ),
            )
        return prev_hash, row_hash

    def _backfill_ledger_in_tx(
        self, conn: sqlite3.Connection, *, allow_initial_revision: bool = False
    ) -> None:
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
        if pending:
            self._refresh_ledger_revision_in_tx(conn, allow_initial=allow_initial_revision)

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

    def _select_existing_ledger_key(self, conn: sqlite3.Connection) -> None:
        """Resolve the ledger key from the stored revision key id (primary or previous)."""
        try:
            row = conn.execute(
                "SELECT value FROM meta WHERE key = ?", (REVISION_META_KEY,)
            ).fetchone()
        except sqlite3.Error:
            return
        revision = parse_revision_row(row[0]) if row is not None else None
        selected = resolve_ledger_material(
            revision, self._primary_ledger_key, self._ledger_previous_keys
        )
        self._ledger_key = selected
        self._revision_key_id = ledger_revision_key_id(selected)

    def _initialize_ephemeral(self, state_conn: sqlite3.Connection) -> None:
        """Create the volatile database, migrate legacy volatile tables once and drop them."""
        self._ephemeral_db_path.parent.mkdir(parents=True, exist_ok=True)
        eph = self._connect_ephemeral()
        legacy_tables: list[str] = []
        try:
            self._enable_wal(eph)
            rows = eph.execute("PRAGMA quick_check").fetchall()
            problems = [str(row[0]) for row in rows if str(row[0]).strip().lower() != "ok"]
            if not rows or problems:
                raise StateStoreError("The ephemeral database failed its integrity check.")
            with self._write_transaction(eph):
                for statement in _EPHEMERAL_SCHEMA_STATEMENTS:
                    eph.execute(statement)
                existing_names = {
                    str(row[0])
                    for row in state_conn.execute(
                        "SELECT name FROM sqlite_master WHERE type = 'table'"
                    ).fetchall()
                }
                legacy_tables = sorted(existing_names & _EPHEMERAL_TABLE_NAMES)
                for table in legacy_tables:
                    target_cols = {
                        str(row["name"])
                        for row in eph.execute(f"PRAGMA table_info({table})").fetchall()
                    }
                    source_cols = [
                        str(row["name"])
                        for row in state_conn.execute(f"PRAGMA table_info({table})").fetchall()
                    ]
                    columns = [column for column in source_cols if column in target_cols]
                    if not columns:
                        continue
                    column_list = ", ".join(columns)
                    placeholders = ", ".join("?" for _ in columns)
                    source_rows = state_conn.execute(
                        f"SELECT {column_list} FROM {table}"
                    ).fetchall()
                    if source_rows:
                        eph.executemany(
                            f"INSERT OR IGNORE INTO {table}({column_list}) VALUES({placeholders})",
                            [tuple(row[column] for column in columns) for row in source_rows],
                        )
            if legacy_tables:
                with self._write_transaction(state_conn):
                    for table in legacy_tables:
                        state_conn.execute(f"DROP TABLE IF EXISTS {table}")
                logger.info(
                    "Moved volatile SQLite tables to %s: %s",
                    self._ephemeral_db_path.name,
                    ", ".join(legacy_tables),
                )
        finally:
            eph.close()

    def initialize(self) -> None:
        """Create the database file, tables and WAL mode once per process."""
        with self._init_lock:
            if self._initialized:
                return
            try:
                self._db_path.parent.mkdir(parents=True, exist_ok=True)
                conn = self._connect()
                try:
                    self._enable_wal(conn)
                    self._verify_integrity(conn)
                    # Detection, schema creation, migrations and trigger creation all run
                    # inside one BEGIN IMMEDIATE transaction. A second process waits for
                    # this lock and then sees the committed schema and triggers, instead
                    # of racing CREATE TRIGGER on a fresh database.
                    with self._write_transaction(conn):
                        had_ledger_table = (
                            conn.execute(
                                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'ledger_events'"
                            ).fetchone()
                            is not None
                        )
                        had_v115_schema = any(
                            conn.execute(
                                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
                                (table_name,),
                            ).fetchone()
                            is not None
                            for table_name in ("integrity_events", "invoice_bucket")
                        )
                        existing_tables = {
                            str(row["name"])
                            for row in conn.execute(
                                "SELECT name FROM sqlite_master WHERE type = 'table'"
                            ).fetchall()
                        }
                        if "challenges" in existing_tables:
                            existing_challenge_columns = {
                                str(row["name"])
                                for row in conn.execute("PRAGMA table_info(challenges)").fetchall()
                            }
                            for column_name, column_definition in (
                                ("provider", "TEXT NOT NULL DEFAULT ''"),
                                ("network", "TEXT NOT NULL DEFAULT ''"),
                                ("network_prefix", "TEXT NOT NULL DEFAULT ''"),
                            ):
                                if column_name not in existing_challenge_columns:
                                    conn.execute(
                                        f"ALTER TABLE challenges ADD COLUMN {column_name} {column_definition}"
                                    )
                        for statement in _STATE_SCHEMA_STATEMENTS:
                            conn.execute(statement)
                        self._select_existing_ledger_key(conn)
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
                        ledger_columns = {
                            str(row["name"])
                            for row in conn.execute("PRAGMA table_info(ledger_events)").fetchall()
                        }
                        if "receipt_id" not in ledger_columns:
                            conn.execute("ALTER TABLE ledger_events ADD COLUMN receipt_id TEXT")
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
                        marker = conn.execute(
                            "SELECT value FROM meta WHERE key = ?", (HMAC_START_META_KEY,)
                        ).fetchone()
                        if marker is None:
                            existing_ledger = conn.execute(
                                "SELECT COALESCE(MAX(id), 0) AS max_id FROM ledger_events"
                            ).fetchone()
                            existing_max = int(existing_ledger["max_id"])
                            start_id: int | None
                            if existing_max == 0:
                                start_id = 1
                            elif had_ledger_table and not had_v115_schema:
                                # Genuine pre-upgrade database: old rows keep their legacy
                                # SHA-256 hashes and only new rows use the HMAC chain.
                                start_id = existing_max + 1
                            else:
                                # The v1.1.5 schema is present but its authenticated marker
                                # disappeared. Fail closed instead of downgrading to legacy.
                                start_id = None
                            if start_id is not None:
                                conn.execute(
                                    "INSERT INTO meta(key, value) VALUES(?, ?) "
                                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                                    (HMAC_START_META_KEY, str(start_id)),
                                )
                                conn.execute(
                                    "INSERT INTO meta(key, value) VALUES(?, ?) "
                                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                                    (HMAC_MAC_META_KEY, hmac_start_mac(self._ledger_key, start_id)),
                                )
                        pre_ledger_database = not had_ledger_table and not had_v115_schema
                        self._backfill_ledger_in_tx(
                            conn, allow_initial_revision=pre_ledger_database
                        )
                        if not had_ledger_table and self._read_revision(conn) is None:
                            self._refresh_ledger_revision_in_tx(conn, allow_initial=True)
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
                                "INSERT INTO challenges(payment_id, client_ip, network, network_prefix, "
                                "provider, endpoint, amount_sats, kind, macaroon, invoice, payment_hash, "
                                "expires_at, invoice_expires_at, created_at, status) "
                                "SELECT payment_id, client_ip, network, network_prefix, provider, endpoint, "
                                "amount_sats, kind, macaroon, invoice, payment_hash, expires_at, "
                                "invoice_expires_at, created_at, status FROM challenges_legacy"
                            )
                            conn.execute("DROP TABLE challenges_legacy")
                            for index_statement in _CHALLENGES_INDEX_STATEMENTS:
                                conn.execute(index_statement)
                        challenge_columns = {
                            str(row["name"])
                            for row in conn.execute("PRAGMA table_info(challenges)").fetchall()
                        }
                        if "provider" not in challenge_columns:
                            conn.execute(
                                "ALTER TABLE challenges ADD COLUMN provider TEXT NOT NULL DEFAULT ''"
                            )
                        if "network" not in challenge_columns:
                            conn.execute(
                                "ALTER TABLE challenges ADD COLUMN network TEXT NOT NULL DEFAULT ''"
                            )
                        if "network_prefix" not in challenge_columns:
                            conn.execute(
                                "ALTER TABLE challenges ADD COLUMN network_prefix TEXT NOT NULL DEFAULT ''"
                            )
                        # Old rows stored a /24 or /48 bucket in client_ip. Backfill only
                        # rows that still miss quota columns; keep legacy bucket strings as
                        # isolated reuse keys and store raw addresses as exact /32 or /64 keys.
                        for challenge_row in conn.execute(
                            "SELECT payment_id, client_ip, network, network_prefix FROM challenges "
                            "WHERE client_ip != '' AND (network = '' OR network_prefix = '')"
                        ).fetchall():
                            old_client = str(challenge_row["client_ip"])
                            old_network = str(challenge_row["network"] or "")
                            old_prefix = str(challenge_row["network_prefix"] or "")
                            network = (
                                normalize_network_ip(old_network)
                                or normalize_network_ip(old_client)
                                or old_network
                                or old_client
                            )
                            prefix = normalize_prefix_ip(network) or ""
                            reuse_key = normalize_reuse_ip(old_client) or old_client
                            if (
                                reuse_key != old_client
                                or network != old_network
                                or prefix != old_prefix
                            ):
                                conn.execute(
                                    "UPDATE challenges SET client_ip = ?, network = ?, "
                                    "network_prefix = ? WHERE payment_id = ?",
                                    (reuse_key, network, prefix, str(challenge_row["payment_id"])),
                                )
                        conn.execute(
                            "INSERT OR IGNORE INTO paid_networks(network, first_paid_at, "
                            "last_paid_at, settled_payments) SELECT c.network, MIN(p.created_at), "
                            "MAX(p.created_at), COUNT(*) FROM payments p JOIN challenges c "
                            "ON c.payment_id = p.payment_id WHERE c.network != '' "
                            "AND lower(COALESCE(p.provider, '')) != 'demo' "
                            "AND lower(COALESCE(c.provider, '')) != 'demo' GROUP BY c.network"
                        )
                        if not had_ledger_table:
                            for table_name in _INTEGRITY_TRIGGER_TABLES:
                                for action in _INTEGRITY_TRIGGER_ACTIONS:
                                    conn.execute(_integrity_trigger_sql(table_name, action))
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
                    self._initialize_ephemeral(conn)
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

    def backup_database(self, backups_dir: Path | None = None, *, keep: int = DEFAULT_HOT_BACKUP_KEEP) -> Path:
        """Create a verified online hot backup with a SHA-256 manifest sidecar."""
        started = time.perf_counter()
        self.initialize()
        target_dir = Path(backups_dir) if backups_dir is not None else self._db_path.parent / "backups"
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S_%fZ")
        target_path = target_dir / f"{self._db_path.stem}-{stamp}.sqlite3"
        source: sqlite3.Connection | None = None
        destination: sqlite3.Connection | None = None
        try:
            target_dir.mkdir(parents=True, exist_ok=True)
            source = self._connect()
            destination = sqlite3.connect(str(target_path), timeout=15.0)
            source.backup(destination)
            destination.commit()
            rows = destination.execute("PRAGMA quick_check").fetchall()
            problems = [str(row[0]) for row in rows if str(row[0]).strip().lower() != "ok"]
            if not rows or problems:
                raise StateStoreError("The hot backup failed PRAGMA quick_check.")
        except (sqlite3.Error, OSError, StateStoreError) as exc:
            if destination is not None:
                destination.close()
                destination = None
            try:
                target_path.unlink(missing_ok=True)
            except OSError:
                pass
            logger.warning("SQLite hot backup failed: %s", type(exc).__name__)
            self._emit_alert(
                "backup_failed",
                "Could not create a verified hot backup.",
                {"backup": target_path.name, "reason": type(exc).__name__},
            )
            raise StateStoreError("Could not create a verified hot backup.")
        finally:
            if source is not None:
                source.close()
            if destination is not None:
                destination.close()
        try:
            write_backup_manifest(target_path)
        except OSError as exc:
            logger.warning("Could not write backup manifest for %s: %s", target_path, exc)
            self._emit_alert(
                "backup_manifest_failed",
                "Could not write the backup SHA-256 manifest.",
                {"backup": target_path.name, "reason": type(exc).__name__},
            )
        self._prune_backups(target_dir, keep=max(1, int(keep)))
        self._note_timing("backup_database", time.perf_counter() - started)
        logger.info("SQLite hot backup verified: %s", target_path)
        return target_path

    @staticmethod
    def _prune_backups(backups_dir: Path, *, keep: int) -> None:
        snapshots = sorted(
            (path for path in backups_dir.glob("*.sqlite3") if path.is_file()),
            key=lambda path: (path.stat().st_mtime_ns, path.name),
        )
        for stale in snapshots[:-keep]:
            for path in (stale, manifest_path(stale)):
                try:
                    path.unlink(missing_ok=True)
                except OSError:
                    logger.warning("Could not remove old SQLite backup artifact %s", path)
        kept_names = {path.name for path in snapshots[-keep:]}
        for manifest in backups_dir.glob(f"*.sqlite3{'.sha256'}"):
            backup_name = manifest.name[: -len(".sha256")]
            if backup_name not in kept_names:
                try:
                    manifest.unlink(missing_ok=True)
                except OSError:
                    logger.warning("Could not remove stale backup manifest %s", manifest)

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

        return self._run_ephemeral("apply the shared rate limit", op)

    def check_paid_guards(
        self,
        *,
        token_id: str | None,
        target_domain: str = "",
        domain_limit: int = 0,
        domain_global_limit: int = 0,
        search_cap: int = 0,
        is_search: bool = False,
        consume: bool = True,
    ) -> PaidGuardResult:
        """Check paid domain and daily search limits without issuing an invoice first.

        With ``consume=False`` this is a read-only pre-invoice check. After the invoice
        reservation succeeds the same method runs with ``consume=True`` to record all
        counters atomically.
        """
        domain = (target_domain or "").strip().lower().rstrip(".")
        token_key = (token_id or "").strip()
        per_token_limit = max(0, int(domain_limit))
        global_limit = max(0, int(domain_global_limit))
        daily_search_cap = max(0, int(search_cap))

        def op(conn: sqlite3.Connection) -> PaidGuardResult:
            now = self._now()
            with self._write_transaction(conn):
                checks: list[tuple[str, int, float, str]] = []
                if domain and token_key and per_token_limit > 0:
                    checks.append(
                        (
                            f"paid:domain:token:{token_key}:{domain}",
                            per_token_limit,
                            3600.0,
                            "paid_domain_rate_limited",
                        )
                    )
                if domain and global_limit > 0:
                    checks.append(
                        (
                            f"paid:domain:global:{domain}",
                            global_limit,
                            3600.0,
                            "paid_domain_rate_limited",
                        )
                    )
                if is_search and daily_search_cap > 0:
                    checks.append(
                        ("paid:web_search", daily_search_cap, 86400.0, "paid_web_search_cap_reached")
                    )
                accepted: list[str] = []
                for key, limit, window, error in checks:
                    rows = conn.execute(
                        "SELECT hit_at FROM rate_limits WHERE key = ? AND hit_at > ? "
                        "ORDER BY hit_at ASC",
                        (key, now - window),
                    ).fetchall()
                    if len(rows) >= limit:
                        retry = max(
                            1,
                            math.ceil(float(rows[0]["hit_at"]) + window - now),
                        )
                        return PaidGuardResult(False, error, retry)
                    accepted.append(key)
                if consume:
                    for key, _limit, window, _error in checks:
                        conn.execute(
                            "DELETE FROM rate_limits WHERE key = ? AND hit_at <= ?",
                            (key, now - window),
                        )
                        conn.execute(
                            "INSERT INTO rate_limits(key, hit_at) VALUES(?, ?)",
                            (key, now),
                        )
                return PaidGuardResult(True)

        return self._run_ephemeral("check paid usage limits", op)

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

        return self._run_ephemeral("read the fuzzing cooldown", op)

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

        self._run_ephemeral("record an invalid request", op)

    def record_invalid_payload(self, fingerprint: str) -> int:
        """Global cooldown for repeated or fuzzed invalid payloads across /24 boundaries.

        Returns the remaining Retry-After seconds when the payload is blocked, else 0.
        """
        normalized = (fingerprint or "").strip().lower()[:96]
        if not normalized:
            return 0

        def op(conn: sqlite3.Connection) -> int:
            now = self._now()
            with self._write_transaction(conn):
                row = conn.execute(
                    "SELECT blocked_until, hits, updated_at FROM fingerprint_cooldowns WHERE fingerprint = ?",
                    (normalized,),
                ).fetchone()
                if row is not None and float(row["blocked_until"]) > now:
                    return max(1, int(math.ceil(float(row["blocked_until"]) - now)))
                hits = 1
                if row is not None and float(row["updated_at"]) > now - INVALID_PAYLOAD_WINDOW_SECONDS:
                    hits = int(row["hits"]) + 1
                blocked_until = 0.0
                cooldown = 0
                if hits > INVALID_PAYLOAD_THRESHOLD:
                    blocked_until = now + FREE_FINGERPRINT_COOLDOWN_SECONDS
                    cooldown = int(FREE_FINGERPRINT_COOLDOWN_SECONDS)
                conn.execute(
                    "INSERT INTO fingerprint_cooldowns(fingerprint, blocked_until, hits, updated_at) "
                    "VALUES(?, ?, ?, ?) ON CONFLICT(fingerprint) DO UPDATE SET "
                    "blocked_until = excluded.blocked_until, hits = excluded.hits, updated_at = excluded.updated_at",
                    (normalized, blocked_until, hits, now),
                )
                return cooldown

        return self._run_ephemeral("record an invalid payload fingerprint", op)

    def _failure_bucket(self, client_ip: str, token_id: str | None) -> str:
        cleaned = (token_id or "").strip()
        if cleaned:
            return f"token:{cleaned[:128]}"
        return normalize_network_ip(client_ip) or str(client_ip)

    def upstream_failure_cooldown(self, client_ip: str, *, token_id: str | None = None) -> int:
        """Return an exponential Retry-After after repeated upstream 502/504 failures.

        Paid requests use a per-token bucket so one failing token cannot block other
        paying clients on the same network. Free requests keep the network bucket.
        """
        network = self._failure_bucket(client_ip, token_id)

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

        return self._run_ephemeral("read the upstream failure cooldown", op)

    def record_upstream_failure(self, client_ip: str, *, token_id: str | None = None) -> None:
        """Count one HTTP 502/504 upstream failure for the token or client network block."""
        network = self._failure_bucket(client_ip, token_id)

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

        self._run_ephemeral("record an upstream failure", op)

    def _checkpoint_connection(self, connect: Callable[[], sqlite3.Connection], label: str) -> tuple[int, int, int] | None:
        try:
            conn = connect()
            try:
                row = conn.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchone()
            finally:
                conn.close()
        except sqlite3.Error as exc:
            logger.warning("SQLite WAL checkpoint on shutdown failed for %s: %s", label, exc)
            return None
        if row is None:
            return None
        return (int(row[0]), int(row[1]), int(row[2]))

    def checkpoint(self) -> tuple[int, int, int] | None:
        """Run PRAGMA wal_checkpoint(PASSIVE) on the state database."""
        with self._init_lock:
            if not self._initialized:
                return None
            return self._checkpoint_connection(self._connect, self._db_path.name)

    def checkpoint_ephemeral(self) -> tuple[int, int, int] | None:
        with self._init_lock:
            if not self._initialized:
                return None
            return self._checkpoint_connection(
                self._connect_ephemeral, self._ephemeral_db_path.name
            )

    def close(self) -> None:
        """Clean shutdown: coalesce the WAL back into both database files."""
        result = self.checkpoint()
        if result is not None:
            logger.info(
                "SQLite WAL checkpoint (PASSIVE) on shutdown: busy=%d, log=%d, checkpointed=%d.",
                result[0],
                result[1],
                result[2],
            )
        ephemeral_result = self.checkpoint_ephemeral()
        if ephemeral_result is not None:
            logger.info(
                "Ephemeral SQLite WAL checkpoint on shutdown: busy=%d, log=%d, checkpointed=%d.",
                ephemeral_result[0],
                ephemeral_result[1],
                ephemeral_result[2],
            )

    def _run(self, action: str, operation: Callable[[sqlite3.Connection], T]) -> T:
        self.initialize()
        for attempt in range(SQLITE_BUSY_RETRIES):
            # Every call opens its own connection, so connections never cross threads.
            conn = self._connect()
            try:
                return operation(conn)
            except sqlite3.Error as exc:
                if self._is_busy_error(exc) and attempt < SQLITE_BUSY_RETRIES - 1:
                    time.sleep(self._busy_backoff(attempt))
                    continue
                raise StateStoreError(f"Could not {action}.") from exc
            finally:
                conn.close()
        raise StateStoreError(f"Could not {action}.")

    def _run_ephemeral(self, action: str, operation: Callable[[sqlite3.Connection], T]) -> T:
        self.initialize()
        for attempt in range(SQLITE_BUSY_RETRIES):
            conn = self._connect_ephemeral()
            try:
                return operation(conn)
            except sqlite3.Error as exc:
                if self._is_busy_error(exc) and attempt < SQLITE_BUSY_RETRIES - 1:
                    time.sleep(self._busy_backoff(attempt))
                    continue
                raise StateStoreError(f"Could not {action}.") from exc
            finally:
                conn.close()
        raise StateStoreError(f"Could not {action}.")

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
        network = str(challenge["network"] or "").strip()
        if not network:
            network = normalize_network_ip(str(challenge["client_ip"] or "")) or ""
        if not network:
            return
        conn.execute(
            "INSERT INTO paid_networks(network, first_paid_at, last_paid_at, settled_payments) "
            "VALUES(?, ?, ?, 1) ON CONFLICT(network) DO UPDATE SET "
            "last_paid_at = excluded.last_paid_at, "
            "settled_payments = paid_networks.settled_payments + 1",
            (network, now, now),
        )

    def settle_token(
        self,
        payment_id: str,
        *,
        btc_eur_rate: float | None = None,
        receipt: dict[str, Any] | None = None,
    ) -> SettlementResult | None:
        """Mark a reserved token as spent and book the payment exactly once."""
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
                amount_sats = int(row["amount_sats"])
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
                self._refresh_ledger_revision_in_tx(conn)
                self._record_paid_network_in_tx(
                    conn, payment_id, now, str(row["provider"] or "")
                )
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
                conn.execute(
                    "INSERT INTO prepaid_macaroons(payment_id, payment_hash, amount_sats, balance_sats, "
                    "provider, created_at, activated_at, expires_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
                    (payment_id, payment_hash, int(amount_sats), int(amount_sats), actual_provider, now, now, stored_expiry),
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
                    "UPDATE challenges SET status = 'consumed' WHERE payment_id = ?",
                    (payment_id,),
                )
                self._refresh_ledger_revision_in_tx(conn)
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
                if row["expires_at"] is not None and int(now) > int(row["expires_at"]):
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
                    "INSERT INTO prepaid_holds(hold_id, payment_id, amount_sats, endpoint, created_at) "
                    "VALUES(?, ?, ?, ?, ?)",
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
    ) -> PrepaidChargeResult | None:
        """Deduct a held price after a successful call and extend the sliding expiry."""
        rate = self._resolve_rate(btc_eur_rate)
        charged_endpoint = ""

        def op(conn: sqlite3.Connection) -> PrepaidChargeResult | None:
            now = self._now()
            with self._write_transaction(conn):
                hold = conn.execute(
                    "SELECT payment_id, amount_sats, endpoint FROM prepaid_holds WHERE hold_id = ?",
                    (hold_id,),
                ).fetchone()
                if hold is None:
                    return None
                nonlocal charged_endpoint
                payment_id = str(hold["payment_id"])
                amount = int(hold["amount_sats"])
                endpoint = str(hold["endpoint"])
                charged_endpoint = endpoint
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
                    receipt=receipt,
                )
                conn.execute(
                    "INSERT INTO prepaid_charges(payment_id, endpoint, amount_sats, created_at, "
                    "btc_eur_rate, eur_amount, prev_hash, row_hash) VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
                    (payment_id, endpoint, amount, now, rate, exact_eur, prev_hash, row_hash),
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
                    cooldown = conn.execute(
                        "SELECT blocked_until FROM fingerprint_cooldowns WHERE fingerprint = ?",
                        (fingerprint,),
                    ).fetchone()
                    if cooldown is not None and float(cooldown["blocked_until"]) > now:
                        return None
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
                        return None
                cursor = conn.execute(
                    "INSERT INTO free_calls(client_ip, status, created_at, used_at, endpoint, target_domain, fingerprint) "
                    "VALUES(?, 'reserved', ?, NULL, ?, ?, ?)",
                    (bucket, now, endpoint or "", domain, fingerprint),
                )
                return FreeCallReservation(reservation_id=int(cursor.lastrowid))

        return self._run_ephemeral("reserve a free call", op)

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

    # ------------------------------------------------------------------
    # Invoice challenge reuse and anti-flooding quotas
    # ------------------------------------------------------------------

    @staticmethod
    def _reusable_challenge_in_tx(
        conn: sqlite3.Connection,
        reuse_key: str,
        endpoint: str,
        amount_sats: int,
        kind: str,
        now_epoch: int,
        *,
        exclude_demo: bool = False,
    ) -> dict[str, Any] | None:
        sql = (
            "SELECT * FROM challenges WHERE client_ip = ? AND endpoint = ? AND amount_sats = ? "
            "AND kind = ? AND status = 'open' AND invoice_expires_at > ? "
        )
        params: list[Any] = [reuse_key, endpoint, int(amount_sats), kind, now_epoch]
        if exclude_demo:
            sql += "AND lower(provider) != 'demo' "
        sql += "ORDER BY created_at DESC LIMIT 1"
        row = conn.execute(sql, tuple(params)).fetchone()
        return dict(row) if row is not None else None

    @staticmethod
    def _is_paying_in_tx(
        conn: sqlite3.Connection, network: str, token_id: str | None
    ) -> bool:
        """Return True when this network or token already has a settled payment."""
        cleaned_token = (token_id or "").strip()
        if cleaned_token:
            for query in (
                "SELECT 1 FROM payments WHERE payment_id = ? "
                "AND lower(COALESCE(provider, '')) != 'demo' LIMIT 1",
                "SELECT 1 FROM tokens WHERE payment_id = ? AND status = 'spent' "
                "AND lower(COALESCE(provider, '')) != 'demo' LIMIT 1",
                "SELECT 1 FROM prepaid_macaroons WHERE payment_id = ? "
                "AND lower(COALESCE(provider, '')) != 'demo' LIMIT 1",
            ):
                if conn.execute(query, (cleaned_token,)).fetchone() is not None:
                    return True
        if network:
            if conn.execute(
                "SELECT 1 FROM paid_networks WHERE network = ? LIMIT 1", (network,)
            ).fetchone() is not None:
                return True
            if conn.execute(
                "SELECT 1 FROM payments p JOIN challenges c ON c.payment_id = p.payment_id "
                "WHERE c.network = ? AND lower(COALESCE(p.provider, '')) != 'demo' "
                "AND lower(COALESCE(c.provider, '')) != 'demo' LIMIT 1",
                (network,),
            ).fetchone() is not None:
                return True
        return False

    def _resolve_invoice_bucket(
        self,
        max_global_hour: int | None,
        global_burst: int | None,
        global_refill_per_hour: float | None,
    ) -> tuple[int, float]:
        burst = int(global_burst) if global_burst is not None else int(self._invoice_global_burst)
        if global_refill_per_hour is not None:
            refill = float(global_refill_per_hour)
        elif max_global_hour is not None:
            refill = float(max_global_hour)
        else:
            refill = float(self._invoice_refill_per_hour)
        return max(1, burst), max(0.01, refill)

    def _update_invoice_bucket_alert(
        self, conn: sqlite3.Connection, burst: int, tokens_after: float
    ) -> None:
        low = tokens_after <= float(burst) * 0.2 + 1e-9
        row = conn.execute(
            "SELECT value FROM meta WHERE key = 'invoice_bucket_alerted'"
        ).fetchone()
        alerted = row is not None and str(row["value"]) == "1"
        if low and not alerted:
            conn.execute(
                "INSERT INTO meta(key, value) VALUES('invoice_bucket_alerted', '1') "
                "ON CONFLICT(key) DO UPDATE SET value = '1'"
            )
            details = {
                "tokens_remaining": round(tokens_after, 3),
                "burst": int(burst),
                "usage_pct": round((1.0 - tokens_after / float(burst)) * 100.0, 1),
            }
            with self._invoice_alert_lock:
                self._pending_invoice_alerts.append(details)
        elif alerted and tokens_after >= float(burst) * 0.5:
            conn.execute(
                "INSERT INTO meta(key, value) VALUES('invoice_bucket_alerted', '0') "
                "ON CONFLICT(key) DO UPDATE SET value = '0'"
            )

    def _drain_invoice_alerts(self) -> None:
        with self._invoice_alert_lock:
            if not self._pending_invoice_alerts:
                return
            alerts, self._pending_invoice_alerts = self._pending_invoice_alerts, []
        for details in alerts:
            self._emit_alert(
                INVOICE_BUCKET_ALERT_EVENT,
                "Global invoice quota token bucket reached 80% usage.",
                details,
            )

    def _invoice_quota_in_tx(
        self,
        conn: sqlite3.Connection,
        bucket: str,
        now: float,
        *,
        max_open: int,
        max_per_ip_hour: int,
        max_global_hour: int | None = None,
        global_burst: int | None = None,
        global_refill_per_hour: float | None = None,
        max_open_prefix: int = 12,
        max_prefix_per_hour: int = 30,
        paying_reserve_fraction: float | None = None,
        token_id: str | None = None,
        pending_open: int = 0,
        pending_ip_hour: int = 0,
        pending_global_hour: int = 0,
        consume: bool = True,
    ) -> tuple[bool, int]:
        now_epoch = int(now)
        hour_ago = now - 3600.0
        prefix = normalize_prefix_ip(bucket) or ""
        open_row = conn.execute(
            "SELECT COUNT(*) AS n, MIN(invoice_expires_at) AS soonest FROM challenges "
            "WHERE network = ? AND ((status = 'open' AND invoice_expires_at > ?) "
            "OR status = 'pending')",
            (bucket, now_epoch),
        ).fetchone()
        if int(open_row["n"]) + pending_open >= max_open:
            soonest = open_row["soonest"]
            retry = max(1, int(soonest) - now_epoch) if soonest is not None else 300
            return False, min(retry, 300)
        ip_row = conn.execute(
            "SELECT COUNT(*) AS n, MIN(created_at) AS oldest FROM challenges "
            "WHERE network = ? AND created_at > ?",
            (bucket, hour_ago),
        ).fetchone()
        if int(ip_row["n"]) + pending_ip_hour >= max_per_ip_hour:
            retry = 60
            if ip_row["oldest"] is not None:
                retry = max(1, math.ceil(float(ip_row["oldest"]) + 3600.0 - now))
            return False, retry
        paying = self._is_paying_in_tx(conn, bucket, token_id)
        if prefix and not paying:
            prefix_open = conn.execute(
                "SELECT COUNT(*) AS n, MIN(invoice_expires_at) AS soonest FROM challenges "
                "WHERE network_prefix = ? AND ((status = 'open' AND invoice_expires_at > ?) "
                "OR status = 'pending')",
                (prefix, now_epoch),
            ).fetchone()
            if int(prefix_open["n"]) + pending_open >= max(1, int(max_open_prefix)):
                soonest = prefix_open["soonest"]
                retry = max(1, int(soonest) - now_epoch) if soonest is not None else 300
                return False, min(retry, 300)
            prefix_hour = conn.execute(
                "SELECT COUNT(*) AS n, MIN(created_at) AS oldest FROM challenges "
                "WHERE network_prefix = ? AND created_at > ?",
                (prefix, hour_ago),
            ).fetchone()
            if int(prefix_hour["n"]) + pending_ip_hour >= max(1, int(max_prefix_per_hour)):
                retry = 60
                if prefix_hour["oldest"] is not None:
                    retry = max(1, math.ceil(float(prefix_hour["oldest"]) + 3600.0 - now))
                return False, retry

        burst, refill = self._resolve_invoice_bucket(
            max_global_hour, global_burst, global_refill_per_hour
        )
        row = conn.execute(
            "SELECT tokens, updated_at FROM invoice_bucket WHERE id = 1"
        ).fetchone()
        if row is None:
            tokens = float(burst)
        else:
            elapsed = max(0.0, float(now) - float(row["updated_at"]))
            tokens = min(float(burst), float(row["tokens"]) + elapsed * (refill / 3600.0))
        fraction = (
            self._invoice_paying_reserve_fraction
            if paying_reserve_fraction is None
            else min(0.9, max(0.0, float(paying_reserve_fraction)))
        )
        reserved = 0.0
        if not paying and fraction > 0.0 and burst > 1:
            reserved = float(max(1, int(burst * fraction)))
        required = 1.0 + reserved
        available = tokens - float(pending_global_hour)
        if available < required:
            if consume:
                conn.execute(
                    "INSERT INTO invoice_bucket(id, tokens, updated_at) VALUES(1, ?, ?) "
                    "ON CONFLICT(id) DO UPDATE SET tokens = excluded.tokens, updated_at = excluded.updated_at",
                    (tokens, float(now)),
                )
            rate_per_second = refill / 3600.0
            retry = max(1, math.ceil((required - max(0.0, available)) / rate_per_second))
            return False, min(3600, retry)
        if not consume:
            return True, 0
        tokens_after = tokens - 1.0
        conn.execute(
            "INSERT INTO invoice_bucket(id, tokens, updated_at) VALUES(1, ?, ?) "
            "ON CONFLICT(id) DO UPDATE SET tokens = excluded.tokens, updated_at = excluded.updated_at",
            (tokens_after, float(now)),
        )
        self._update_invoice_bucket_alert(conn, burst, tokens_after)
        return True, 0

    def reusable_challenge(
        self,
        *,
        client_ip: str,
        endpoint: str,
        amount_sats: int,
        kind: str,
        exclude_demo: bool = False,
    ) -> dict[str, Any] | None:
        """Return an open challenge for the same exact client IP (/32 or /64), endpoint and amount."""
        reuse_key = normalize_reuse_ip(client_ip) or str(client_ip)
        now_epoch = int(self._now())

        def op(conn: sqlite3.Connection) -> dict[str, Any] | None:
            return self._reusable_challenge_in_tx(
                conn,
                reuse_key,
                endpoint,
                amount_sats,
                kind,
                now_epoch,
                exclude_demo=exclude_demo,
            )

        return self._run("read a reusable invoice challenge", op)

    def invoice_quota(
        self,
        client_ip: str,
        *,
        max_open: int = 3,
        max_per_ip_hour: int = 6,
        max_global_hour: int | None = None,
        global_burst: int | None = None,
        global_refill_per_hour: float | None = None,
        max_open_prefix: int = 12,
        max_prefix_per_hour: int = 30,
        paying_reserve_fraction: float | None = None,
        token_id: str | None = None,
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
                global_burst=global_burst,
                global_refill_per_hour=global_refill_per_hour,
                max_open_prefix=max_open_prefix,
                max_prefix_per_hour=max_prefix_per_hour,
                paying_reserve_fraction=paying_reserve_fraction,
                token_id=token_id,
                pending_open=pending_open,
                pending_ip_hour=pending_ip_hour,
                pending_global_hour=pending_global_hour,
                consume=False,
            )

        return self._run("read the invoice quota", op)

    def _archive_transient_rows(
        self, metric_rows: list[sqlite3.Row], rate_rows: list[sqlite3.Row]
    ) -> None:
        if not metric_rows and not rate_rows:
            return
        self._archive_path.parent.mkdir(parents=True, exist_ok=True)
        archived_at = self._now()
        archive = sqlite3.connect(str(self._archive_path), timeout=5.0)
        try:
            archive.execute(
                "CREATE TABLE IF NOT EXISTS archived_metric_events ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, created_at REAL NOT NULL, metric TEXT NOT NULL, "
                "endpoint TEXT NOT NULL, archived_at REAL NOT NULL)"
            )
            archive.execute(
                "CREATE TABLE IF NOT EXISTS archived_rate_limits ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT NOT NULL, hit_at REAL NOT NULL, "
                "archived_at REAL NOT NULL)"
            )
            if metric_rows:
                archive.executemany(
                    "INSERT INTO archived_metric_events(created_at, metric, endpoint, archived_at) "
                    "VALUES(?, ?, ?, ?)",
                    [(float(row["created_at"]), str(row["metric"]), str(row["endpoint"]), archived_at) for row in metric_rows],
                )
            if rate_rows:
                archive.executemany(
                    "INSERT INTO archived_rate_limits(key, hit_at, archived_at) VALUES(?, ?, ?)",
                    [(str(row["key"]), float(row["hit_at"]), archived_at) for row in rate_rows],
                )
            archive.commit()
        finally:
            archive.close()

    def cleanup_transient_data(self) -> None:
        """Archive and delete expired metric/rate-limit rows and old transient rows."""
        self.initialize()
        now = self._now()
        metric_cutoff = now - METRIC_RETENTION_SECONDS
        rate_cutoff = now - RATE_LIMIT_RETENTION_SECONDS

        def ephemeral_op(conn: sqlite3.Connection) -> None:
            with self._write_transaction(conn):
                metric_rows = conn.execute(
                    "SELECT created_at, metric, endpoint FROM metric_events WHERE created_at <= ?",
                    (metric_cutoff,),
                ).fetchall()
                rate_rows = conn.execute(
                    "SELECT key, hit_at FROM rate_limits WHERE hit_at <= ?", (rate_cutoff,)
                ).fetchall()
                self._archive_transient_rows(metric_rows, rate_rows)
                conn.execute(
                    "DELETE FROM free_calls WHERE (status = 'used' AND used_at <= ?) "
                    "OR (status = 'reserved' AND created_at <= ?)",
                    (now - float(self._free_window_seconds), now - IN_FLIGHT_TTL_SECONDS),
                )
                conn.execute("DELETE FROM rate_limits WHERE hit_at <= ?", (rate_cutoff,))
                conn.execute("DELETE FROM invalid_requests WHERE created_at <= ?", (now - 3600.0,))
                conn.execute("DELETE FROM upstream_failures WHERE created_at <= ?", (now - 3600.0,))
                conn.execute("DELETE FROM metric_events WHERE created_at <= ?", (metric_cutoff,))
                conn.execute("DELETE FROM fingerprint_cooldowns WHERE blocked_until <= ?", (now,))
                conn.execute("DELETE FROM topup_status_cache WHERE expires_at <= ?", (now,))
                conn.execute("DELETE FROM topup_locks WHERE expires_at <= ?", (now,))

        self._run_ephemeral("clean up expired ephemeral rows", ephemeral_op)

        def state_op(conn: sqlite3.Connection) -> None:
            with self._write_transaction(conn):
                conn.execute("DELETE FROM challenges WHERE created_at <= ?", (now - 3600.0,))

        self._run("clean up expired state rows", state_op)

    def reserve_invoice_slot(
        self,
        client_ip: str,
        endpoint: str,
        amount_sats: int,
        kind: str,
        *,
        max_open: int = 3,
        max_per_ip_hour: int = 6,
        max_global_hour: int | None = None,
        global_burst: int | None = None,
        global_refill_per_hour: float | None = None,
        max_open_prefix: int = 12,
        max_prefix_per_hour: int = 30,
        paying_reserve_fraction: float | None = None,
        token_id: str | None = None,
        exclude_demo: bool = False,
    ) -> InvoiceSlotReservation:
        """Atomically reuse an open challenge or reserve a token-bucket invoice slot.

        Only genuinely new invoices consume a global token; reusable open challenges
        and existing token holders pass without touching the bucket. Per-network limits
        stay strict; coarse per-prefix limits apply only to unpaid entries, while paying
        networks and tokens skip them and use the reserved global bucket slice. All
        workers share the SQLite WAL bucket state.
        """
        bucket = normalize_network_ip(client_ip) or str(client_ip)
        prefix = normalize_prefix_ip(bucket) or ""
        reuse_key = normalize_reuse_ip(client_ip) or str(client_ip)
        max_open = max(1, int(max_open))
        max_per_ip_hour = max(1, int(max_per_ip_hour))

        def op(conn: sqlite3.Connection) -> InvoiceSlotReservation:
            now = self._now()
            now_epoch = int(now)
            with self._write_transaction(conn):
                conn.execute(
                    "DELETE FROM challenges WHERE status = 'pending' AND created_at <= ?",
                    (now - PENDING_INVOICE_TTL_SECONDS,),
                )
                reusable = self._reusable_challenge_in_tx(
                    conn,
                    reuse_key,
                    endpoint,
                    amount_sats,
                    kind,
                    now_epoch,
                    exclude_demo=exclude_demo,
                )
                if reusable is not None:
                    return InvoiceSlotReservation(allowed=True, challenge=reusable)
                pending_row = conn.execute(
                    "SELECT payment_id FROM challenges WHERE status = 'pending' AND client_ip = ? "
                    "AND endpoint = ? AND amount_sats = ? AND kind = ? ORDER BY created_at ASC LIMIT 1",
                    (reuse_key, str(endpoint), int(amount_sats), str(kind)),
                ).fetchone()
                if pending_row is not None:
                    # Another worker is creating this exact invoice. Wait for it to
                    # become reusable instead of creating a duplicate invoice.
                    return InvoiceSlotReservation(allowed=True, wait_pending=True)
                allowed, retry_after = self._invoice_quota_in_tx(
                    conn,
                    bucket,
                    now,
                    max_open=max_open,
                    max_per_ip_hour=max_per_ip_hour,
                    max_global_hour=max_global_hour,
                    global_burst=global_burst,
                    global_refill_per_hour=global_refill_per_hour,
                    max_open_prefix=max_open_prefix,
                    max_prefix_per_hour=max_prefix_per_hour,
                    paying_reserve_fraction=paying_reserve_fraction,
                    token_id=token_id,
                    consume=True,
                )
                if not allowed:
                    return InvoiceSlotReservation(allowed=False, retry_after=retry_after)
                pending_id = f"pending-{uuid.uuid4().hex}"
                placeholder_expiry = now_epoch + 300
                conn.execute(
                    "INSERT INTO challenges(payment_id, client_ip, network, network_prefix, endpoint, "
                    "amount_sats, kind, macaroon, invoice, payment_hash, expires_at, invoice_expires_at, "
                    "provider, created_at, status) "
                    "VALUES(?, ?, ?, ?, ?, ?, ?, '', '', '', ?, ?, '', ?, 'pending')",
                    (
                        pending_id,
                        reuse_key,
                        bucket,
                        prefix,
                        endpoint,
                        int(amount_sats),
                        kind,
                        placeholder_expiry,
                        placeholder_expiry,
                        now,
                    ),
                )
                return InvoiceSlotReservation(allowed=True, pending_id=pending_id)

        result = self._run("reserve an invoice slot", op)
        self._drain_invoice_alerts()
        return result

    def save_challenge(
        self,
        record: dict[str, Any],
        *,
        pending_id: str | None = None,
        max_open: int = 3,
        max_per_ip_hour: int = 6,
        max_global_hour: int | None = None,
        global_burst: int | None = None,
        global_refill_per_hour: float | None = None,
        max_open_prefix: int = 12,
        max_prefix_per_hour: int = 30,
        paying_reserve_fraction: float | None = None,
        token_id: str | None = None,
    ) -> bool:
        """Persist a freshly created invoice challenge and return True when stored.

        A pending slot that expired during a slow Lightning call is checked against
        the invoice quota and inserted in this same transaction. When the quota is
        full the method returns False so the caller can answer 429/503 instead of
        returning a 402 with an untracked invoice.
        """
        raw_client_ip = str(record.get("client_ip") or "")
        bucket = normalize_network_ip(raw_client_ip) or raw_client_ip
        prefix = normalize_prefix_ip(bucket) or ""
        reuse_key = normalize_reuse_ip(raw_client_ip) or raw_client_ip
        provider = str(record.get("provider") or "").strip()

        def op(conn: sqlite3.Connection) -> bool:
            now = self._now()
            now_epoch = float(record.get("now_epoch", self._now()))
            with self._write_transaction(conn):
                conn.execute("DELETE FROM challenges WHERE created_at <= ?", (now - 3600.0,))
                conn.execute(
                    "DELETE FROM challenges WHERE status = 'pending' AND created_at <= ?",
                    (now - PENDING_INVOICE_TTL_SECONDS,),
                )
                target_id = pending_id
                if target_id is None:
                    row = conn.execute(
                        "SELECT payment_id FROM challenges WHERE status = 'pending' AND client_ip = ? "
                        "AND endpoint = ? AND amount_sats = ? AND kind = ? "
                        "ORDER BY created_at ASC LIMIT 1",
                        (
                            reuse_key,
                            str(record["endpoint"]),
                            int(record["amount_sats"]),
                            str(record["kind"]),
                        ),
                    ).fetchone()
                    if row is not None:
                        target_id = str(row["payment_id"])
                if target_id is not None:
                    updated = conn.execute(
                        "UPDATE challenges SET payment_id = ?, client_ip = ?, network = ?, "
                        "network_prefix = ?, endpoint = ?, amount_sats = ?, "
                        "kind = ?, macaroon = ?, invoice = ?, payment_hash = ?, expires_at = ?, "
                        "invoice_expires_at = ?, provider = ?, created_at = ?, status = 'open' "
                        "WHERE payment_id = ? AND status = 'pending'",
                        (
                            str(record["payment_id"]),
                            reuse_key,
                            bucket,
                            prefix,
                            str(record["endpoint"]),
                            int(record["amount_sats"]),
                            str(record["kind"]),
                            str(record["macaroon"]),
                            str(record["invoice"]),
                            str(record["payment_hash"]),
                            int(record["expires_at"]),
                            int(record["invoice_expires_at"]),
                            provider,
                            now,
                            target_id,
                        ),
                    ).rowcount
                    if updated:
                        return True
                    if pending_id is not None:
                        allowed, _retry_after = self._invoice_quota_in_tx(
                            conn,
                            bucket,
                            now,
                            max_open=max_open,
                            max_per_ip_hour=max_per_ip_hour,
                            max_global_hour=max_global_hour,
                            global_burst=global_burst,
                            global_refill_per_hour=global_refill_per_hour,
                            max_open_prefix=max_open_prefix,
                            max_prefix_per_hour=max_prefix_per_hour,
                            paying_reserve_fraction=paying_reserve_fraction,
                            token_id=token_id,
                            consume=True,
                        )
                        if not allowed:
                            return False
                conn.execute(
                    "INSERT OR REPLACE INTO challenges(payment_id, client_ip, network, network_prefix, "
                    "endpoint, amount_sats, kind, macaroon, invoice, payment_hash, expires_at, "
                    "invoice_expires_at, provider, created_at, status) "
                    "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open')",
                    (
                        str(record["payment_id"]),
                        reuse_key,
                        bucket,
                        prefix,
                        str(record["endpoint"]),
                        int(record["amount_sats"]),
                        str(record["kind"]),
                        str(record["macaroon"]),
                        str(record["invoice"]),
                        str(record["payment_hash"]),
                        int(record["expires_at"]),
                        int(record["invoice_expires_at"]),
                        provider,
                        now,
                    ),
                )
                return True

        saved = self._run("save the invoice challenge", op)
        return bool(saved)

    def delete_challenge(self, payment_id: str) -> None:
        def op(conn: sqlite3.Connection) -> None:
            with self._write_transaction(conn):
                conn.execute("DELETE FROM challenges WHERE payment_id = ?", (payment_id,))

        self._run("delete the invoice challenge", op)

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
        """Look up an anchored receipt in state.db without exposing payment secrets."""
        normalized = str(receipt_id or "").strip().lower()

        def op(conn: sqlite3.Connection) -> dict[str, Any] | None:
            conn.execute("BEGIN DEFERRED")
            try:
                row = conn.execute(
                    "SELECT r.receipt_id, r.endpoint, r.target_sha256, r.response_sha256, "
                    "r.sats_charged, r.kid, r.created_at, l.id AS ledger_id, l.sats AS ledger_sats, "
                    "l.endpoint AS ledger_endpoint, l.receipt_id AS ledger_receipt_id, "
                    "l.row_hash AS ledger_row_hash "
                    "FROM receipts r JOIN ledger_events l ON l.id = r.ledger_event_id "
                    "WHERE r.receipt_id = ?",
                    (normalized,),
                ).fetchone()
                if row is None:
                    conn.execute("COMMIT")
                    return None
                # Fail closed: the receipt is only anchored when the ledger chain,
                # integrity triggers and tamper log are all intact in this snapshot.
                audit, _revision, _changed = self._verify_chain_snapshot(conn)
                tamper_row = conn.execute(
                    "SELECT COUNT(*) AS n FROM integrity_events"
                ).fetchone()
                ledger_ok = (
                    audit.ok
                    and int(tamper_row["n"]) == 0
                    and self._integrity_triggers_intact(conn)
                )
                conn.execute("COMMIT")
            except BaseException:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            try:
                sats_charged = int(row["sats_charged"])
                ledger_sats = int(row["ledger_sats"])
                created_at = float(row["created_at"])
                ledger_id = int(row["ledger_id"])
            except (TypeError, ValueError):
                return None
            anchored = (
                ledger_ok
                and str(row["ledger_receipt_id"] or "") == normalized
                and ledger_sats == sats_charged
                and str(row["ledger_endpoint"]) == str(row["endpoint"])
                and bool(row["ledger_row_hash"])
            )
            return {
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

        return self._run("look up the receipt", op)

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


def verify_audit_chain(db_path: Path, ledger_hmac_key: str | None = None) -> bool:
    """Module-level convenience wrapper used by ``python -m app.revenue``."""
    store = StateStore(db_path, ledger_hmac_key=ledger_hmac_key)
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

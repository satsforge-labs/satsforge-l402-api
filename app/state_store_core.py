"""StateStore mixin: Connection handling, schema initialization, transactions, backups and runtime helpers.

Kept separate from the public StateStore facade so each area can be tested and
reviewed on its own without changing the database contract.
"""

from __future__ import annotations

import math
import random
import sqlite3
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from .accounting import compute_accounting, goal_progress, verify_accounting_invariant
from .drill import backup_sort_key, manifest_path, write_backup_manifest
from .errors import StateStoreError
from .eur import DEFAULT_FALLBACK_BTC_EUR_RATE, sats_to_eur
from .http_guards import (
    RateLimitResult,
    configure_privacy_hmac,
    hash_request_fingerprint,
    hash_target_domain,
    normalize_network_ip,
    normalize_prefix_ip,
    normalize_reuse_ip,
)
from .ledger import (
    GENESIS_HASH,
    HMAC_MAC_META_KEY,
    HMAC_START_META_KEY,
    REVISION_META_KEY,
    compute_row_hash,
    derive_ledger_key,
    hmac_start_mac,
    ledger_revision_key_id,
    parse_revision_row,
    resolve_ledger_material,
)
from .state_store_base import (
    DEFAULT_HOT_BACKUP_KEEP,
    EPHEMERAL_CACHE_SIZE_KIB,
    EPHEMERAL_MMAP_SIZE_BYTES,
    FREE_FINGERPRINT_COOLDOWN_SECONDS,
    INVALID_PAYLOAD_THRESHOLD,
    INVALID_PAYLOAD_WINDOW_SECONDS,
    INVALID_REQUEST_EMERGENCY_THRESHOLD,
    INVALID_REQUEST_THRESHOLD,
    INVALID_REQUEST_WINDOW_SECONDS,
    JOURNAL_SIZE_LIMIT_BYTES,
    PaidGuardResult,
    SLOW_BACKUP_SECONDS,
    SLOW_FUNNEL_SECONDS,
    SLOW_LOCK_WAIT_SECONDS,
    SLOW_VERIFY_SECONDS,
    SQLITE_BUSY_BASE_DELAY_SECONDS,
    SQLITE_BUSY_MAX_DELAY_SECONDS,
    SQLITE_BUSY_RETRIES,
    SQLITE_INIT_RETRIES,
    UPSTREAM_COOLDOWN_BASE_SECONDS,
    UPSTREAM_COOLDOWN_MAX_SECONDS,
    UPSTREAM_FAILURE_EMERGENCY_THRESHOLD,
    UPSTREAM_FAILURE_THRESHOLD,
    UPSTREAM_FAILURE_WINDOW_SECONDS,
    WAL_AUTOCHECKPOINT_PAGES,
    _CHALLENGES_INDEX_STATEMENTS,
    _EPHEMERAL_SCHEMA_STATEMENTS,
    _EPHEMERAL_TABLE_NAMES,
    _INTEGRITY_TRIGGER_ACTIONS,
    _INTEGRITY_TRIGGER_TABLES,
    _NEW_CHALLENGES_TABLE_SQL,
    _STATE_SCHEMA_STATEMENTS,
    _integrity_trigger_name,
    _integrity_trigger_sql,
    logger,
)


class CoreMixin:
    """Connection handling, schema initialization, transactions, backups and runtime helpers."""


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
        invoice_global_burst: int = 120,
        invoice_global_refill_per_hour: float = 120.0,
        invoice_paying_reserve_fraction: float = 0.2,
        archive_path: Path | None = None,
        ephemeral_db_path: Path | None = None,
        slow_thresholds: dict[str, float] | None = None,
        paid_network_retention_days: int = 30,
        privacy_demo_mode: bool = False,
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
        self._paid_network_retention_days = max(1, int(paid_network_retention_days))
        self._paid_network_retention_seconds = float(self._paid_network_retention_days * 86_400)
        if ledger_hmac_key is not None or privacy_demo_mode:
            configure_privacy_hmac(ledger_hmac_key, demo_mode=privacy_demo_mode)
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
        payment_rail: str = "lightning_l402",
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
            "eur_amount, payment_id, prev_hash, row_hash, receipt_id, payment_rail) "
            "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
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
                str(payment_rail or "lightning_l402"),
            ),
        )
        if receipt is not None:
            conn.execute(
                "INSERT INTO receipts(receipt_id, ledger_event_id, payment_id, payment_hash, "
                "tx_hash, payer, agent_npub, endpoint, target_sha256, response_sha256, "
                "sats_charged, kid, created_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    str(receipt["receipt_id"]),
                    int(cursor.lastrowid),
                    payment_id,
                    str(receipt.get("payment_hash") or ""),
                    str(receipt.get("tx_hash") or ""),
                    str(receipt.get("payer") or ""),
                    str(receipt.get("agent_npub") or ""),
                    endpoint,
                    str(receipt["target_sha256"]),
                    str(receipt["response_sha256"]),
                    int(sats),
                    str(receipt["kid"]),
                    float(receipt.get("ts", created_at)),
                ),
            )
            attestation = receipt.get("observation_attestation")
            if isinstance(attestation, dict):
                self._append_observation_attestation_in_tx(conn, attestation)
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
                rate_columns = {
                    str(row["name"])
                    for row in eph.execute("PRAGMA table_info(rate_limits)").fetchall()
                }
                if "source" not in rate_columns:
                    eph.execute(
                        "ALTER TABLE rate_limits ADD COLUMN source TEXT NOT NULL DEFAULT ''"
                    )
                for table in ("invalid_requests", "upstream_failures"):
                    eph_columns = {
                        str(row["name"])
                        for row in eph.execute(f"PRAGMA table_info({table})").fetchall()
                    }
                    if "network_bucket" not in eph_columns:
                        eph.execute(
                            f"ALTER TABLE {table} ADD COLUMN network_bucket TEXT NOT NULL DEFAULT ''"
                        )
                    stale_rows = eph.execute(
                        f"SELECT rowid, network FROM {table} WHERE network_bucket = ''"
                    ).fetchall()
                    for stale in stale_rows:
                        raw_network = str(stale["network"] or "")
                        bucket = normalize_network_ip(raw_network) or raw_network
                        eph.execute(
                            f"UPDATE {table} SET network_bucket = ? WHERE rowid = ?",
                            (bucket, int(stale["rowid"])),
                        )
                    eph.execute(
                        f"CREATE INDEX IF NOT EXISTS idx_{table}_bucket "
                        f"ON {table}(network_bucket, created_at)"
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

    @staticmethod
    def _fresh_table_sql(table: str, temp_name: str) -> str:
        marker = f"CREATE TABLE IF NOT EXISTS {table} ("
        for statement in _STATE_SCHEMA_STATEMENTS:
            if marker in statement:
                return statement.replace(marker, f"CREATE TABLE {temp_name} (", 1)
        raise StateStoreError(f"Missing schema template for {table}.")

    def _rebuild_table_in_tx(
        self, conn: sqlite3.Connection, table: str, columns: tuple[str, ...]
    ) -> None:
        temp_name = f"{table}_v122"
        conn.execute(f"DROP TABLE IF EXISTS {temp_name}")
        conn.execute(self._fresh_table_sql(table, temp_name))
        column_list = ", ".join(columns)
        conn.execute(
            f"INSERT INTO {temp_name}({column_list}) SELECT {column_list} FROM {table}"
        )
        conn.execute(f"DROP TABLE {table}")
        conn.execute(f"ALTER TABLE {temp_name} RENAME TO {table}")
        index_marker = f" ON {table}("
        for statement in _STATE_SCHEMA_STATEMENTS:
            if statement.startswith("CREATE INDEX") and index_marker in statement:
                conn.execute(statement)

    def _migrate_v122_constraints_in_tx(self, conn: sqlite3.Connection) -> None:
        rebuilds: list[tuple[str, tuple[str, ...]]] = []

        def table_sql(name: str) -> str:
            row = conn.execute(
                "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?", (name,)
            ).fetchone()
            return str(row["sql"] or "").lower() if row is not None else ""

        macaroon_sql = table_sql("prepaid_macaroons")
        if macaroon_sql and (
            "check (balance_sats >= 0)" not in macaroon_sql
            or "check (bonus_remaining_sats <= balance_sats)" not in macaroon_sql
        ):
            rebuilds.append(
                (
                    "prepaid_macaroons",
                    (
                        "payment_id",
                        "payment_hash",
                        "amount_sats",
                        "balance_sats",
                        "realized_credit_sats",
                        "provider",
                        "created_at",
                        "activated_at",
                        "expires_at",
                        "bonus_remaining_sats",
                    ),
                )
            )
        hold_sql = table_sql("prepaid_holds")
        if hold_sql and "check (status = 'held')" not in hold_sql:
            rebuilds.append(
                ("prepaid_holds", ("hold_id", "payment_id", "amount_sats", "endpoint", "created_at", "status"))
            )
        reservation_sql = table_sql("x402_tx_reservations")
        if reservation_sql and "check (status in" not in reservation_sql:
            rebuilds.append(
                (
                    "x402_tx_reservations",
                    (
                        "tx_hash",
                        "reservation_id",
                        "reserved_at",
                        "expires_at",
                        "claim_token",
                        "status",
                        "permanently_rejected",
                        "rejection_error",
                        "rejection_message",
                    ),
                )
            )
        escrow_sql = table_sql("escrows")
        if escrow_sql and "check (funded_sats >= 0)" not in escrow_sql:
            rebuilds.append(
                (
                    "escrows",
                    (
                        "escrow_id",
                        "client_payment_id",
                        "executor_payment_id",
                        "amount_sats",
                        "fee_sats",
                        "funded_sats",
                        "description",
                        "expected_sha256",
                        "verifier_pubkey",
                        "verifier_token_hash",
                        "status",
                        "result",
                        "result_sha256",
                        "created_at",
                        "expires_at",
                        "updated_at",
                    ),
                )
            )
        earnings_sql = table_sql("marketplace_earnings")
        if earnings_sql and "check (available_sats >= 0)" not in earnings_sql:
            rebuilds.append(
                (
                    "marketplace_earnings",
                    (
                        "slug",
                        "total_earned_sats",
                        "total_calls",
                        "available_sats",
                        "paid_out_sats",
                        "updated_at",
                    ),
                )
            )
        calls_sql = table_sql("marketplace_calls")
        if calls_sql and (
            "check (fee_sats + maker_sats = price_sats)" not in calls_sql
            or "payment_id" not in calls_sql
            or "tx_hash" not in calls_sql
        ):
            rebuilds.append(
                (
                    "marketplace_calls",
                    (
                        "id",
                        "slug",
                        "price_sats",
                        "fee_sats",
                        "maker_sats",
                        "payment_id",
                        "tx_hash",
                        "created_at",
                    ),
                )
            )
        watches_sql = table_sql("watches")
        if watches_sql and (
            "suspended_failing" not in watches_sql
            or "budget_exhausted" not in watches_sql
            or "max_checks" not in watches_sql
            or "checks_completed" not in watches_sql
            or "consecutive_failures" not in watches_sql
            or "bytes_used" not in watches_sql
            or "max_total_bytes" not in watches_sql
            or "consecutive_changes" not in watches_sql
            or "check (bytes_used >= 0)" not in watches_sql
            or "check (max_total_bytes > 0)" not in watches_sql
        ):
            rebuilds.append(
                (
                    "watches",
                    (
                        "watch_id",
                        "read_token_hash",
                        "url",
                        "domain",
                        "duration_days",
                        "price_sats",
                        "notify",
                        "webhook_url",
                        "nostr_npub",
                        "status",
                        "created_at",
                        "expires_at",
                        "next_check_at",
                        "last_checked_at",
                        "last_status",
                        "last_content_sha256",
                        "last_tls_days",
                        "last_change_at",
                        "last_error",
                        "check_count",
                        "payment_rail",
                        "webhook_last_sent_at",
                        "webhook_delivery_count",
                        "webhook_claim_id",
                        "webhook_claim_expires_at",
                        "max_checks",
                        "checks_completed",
                        "consecutive_failures",
                        "bytes_used",
                        "max_total_bytes",
                        "consecutive_changes",
                    ),
                )
            )
        if not rebuilds:
            return
        for table, columns in rebuilds:
            self._rebuild_table_in_tx(conn, table, columns)
        if conn.execute("PRAGMA foreign_key_check").fetchall():
            raise StateStoreError("SQLite constraint migration would violate foreign keys.")

    def initialize(self) -> None:
        """Create the database file, tables and WAL mode once per process."""
        with self._init_lock:
            if self._initialized:
                return
            try:
                self._db_path.parent.mkdir(parents=True, exist_ok=True)
                conn = self._connect()
                try:
                    conn.execute("PRAGMA foreign_keys = OFF")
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
                                ("idempotency_key", "TEXT NOT NULL DEFAULT ''"),
                            ):
                                if column_name not in existing_challenge_columns:
                                    conn.execute(
                                        f"ALTER TABLE challenges ADD COLUMN {column_name} {column_definition}"
                                    )
                        for statement in _STATE_SCHEMA_STATEMENTS:
                            conn.execute(statement)
                        self._migrate_fix_registry_in_tx(conn)
                        self._migrate_webhook_columns_in_tx(conn)
                        self._seed_fix_registry_in_tx(conn, self._now())
                        self._select_existing_ledger_key(conn)
                        prepaid_columns = {
                            str(row["name"])
                            for row in conn.execute("PRAGMA table_info(prepaid_macaroons)").fetchall()
                        }
                        if "expires_at" not in prepaid_columns:
                            conn.execute("ALTER TABLE prepaid_macaroons ADD COLUMN expires_at INTEGER")
                        if "realized_credit_sats" not in prepaid_columns:
                            conn.execute(
                                "ALTER TABLE prepaid_macaroons ADD COLUMN realized_credit_sats INTEGER NOT NULL DEFAULT 0"
                            )
                        bonus_added = "bonus_remaining_sats" not in prepaid_columns
                        if bonus_added:
                            conn.execute(
                                "ALTER TABLE prepaid_macaroons ADD COLUMN bonus_remaining_sats INTEGER NOT NULL DEFAULT 0"
                            )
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
                        if bonus_added:
                            conn.execute(
                                "UPDATE prepaid_macaroons SET bonus_remaining_sats = MIN(balance_sats, "
                                "MAX(0, balance_sats - COALESCE((SELECT amount_sats FROM payments "
                                "WHERE payments.payment_id = prepaid_macaroons.payment_id "
                                "AND payments.kind = 'prepaid_topup' LIMIT 1), balance_sats))) "
                                "WHERE realized_credit_sats = 0"
                            )
                        prepaid_hold_columns = {
                            str(row["name"])
                            for row in conn.execute("PRAGMA table_info(prepaid_holds)").fetchall()
                        }
                        if "status" not in prepaid_hold_columns:
                            conn.execute(
                                "ALTER TABLE prepaid_holds ADD COLUMN status TEXT NOT NULL DEFAULT 'held'"
                            )
                        ledger_columns = {
                            str(row["name"])
                            for row in conn.execute("PRAGMA table_info(ledger_events)").fetchall()
                        }
                        if "receipt_id" not in ledger_columns:
                            conn.execute("ALTER TABLE ledger_events ADD COLUMN receipt_id TEXT")
                        receipt_columns = {
                            str(row["name"])
                            for row in conn.execute("PRAGMA table_info(receipts)").fetchall()
                        }
                        for column_name in ("payment_hash", "tx_hash", "payer", "agent_npub"):
                            if column_name not in receipt_columns:
                                conn.execute(
                                    f"ALTER TABLE receipts ADD COLUMN {column_name} TEXT NOT NULL DEFAULT ''"
                                )
                        if "payment_rail" not in ledger_columns:
                            conn.execute(
                                "ALTER TABLE ledger_events ADD COLUMN payment_rail TEXT NOT NULL DEFAULT 'lightning_l402'"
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
                        if "payment_rail" not in payment_columns:
                            conn.execute(
                                "ALTER TABLE payments ADD COLUMN payment_rail TEXT NOT NULL DEFAULT 'lightning_l402'"
                            )
                        x402_columns = {
                            str(row["name"])
                            for row in conn.execute("PRAGMA table_info(x402_payments)").fetchall()
                        }
                        if "received_sats" not in x402_columns:
                            conn.execute(
                                "ALTER TABLE x402_payments ADD COLUMN received_sats INTEGER NOT NULL DEFAULT 0"
                            )
                        for column_name, column_definition in (
                            ("block_number", "INTEGER NOT NULL DEFAULT 0"),
                            ("block_hash", "TEXT NOT NULL DEFAULT ''"),
                        ):
                            if column_name not in x402_columns:
                                conn.execute(
                                    f"ALTER TABLE x402_payments ADD COLUMN {column_name} {column_definition}"
                                )
                        x402_reservation_columns = {
                            str(row["name"])
                            for row in conn.execute("PRAGMA table_info(x402_tx_reservations)").fetchall()
                        }
                        for column_name, column_definition in (
                            ("claim_token", "TEXT NOT NULL DEFAULT ''"),
                            ("status", "TEXT NOT NULL DEFAULT 'reserved'"),
                            ("permanently_rejected", "INTEGER NOT NULL DEFAULT 0"),
                            ("rejection_error", "TEXT NOT NULL DEFAULT ''"),
                            ("rejection_message", "TEXT NOT NULL DEFAULT ''"),
                        ):
                            if column_name not in x402_reservation_columns:
                                conn.execute(
                                    f"ALTER TABLE x402_tx_reservations ADD COLUMN {column_name} {column_definition}"
                                )
                        conn.execute(
                            "UPDATE x402_tx_reservations SET claim_token = reservation_id WHERE claim_token = ''"
                        )
                        escrow_columns = {
                            str(row["name"])
                            for row in conn.execute("PRAGMA table_info(escrows)").fetchall()
                        }
                        if "funded_sats" not in escrow_columns:
                            conn.execute(
                                "ALTER TABLE escrows ADD COLUMN funded_sats INTEGER NOT NULL DEFAULT 0"
                            )
                            conn.execute("UPDATE escrows SET funded_sats = amount_sats")
                        watch_columns = {
                            str(row["name"])
                            for row in conn.execute("PRAGMA table_info(watches)").fetchall()
                        }
                        for column_name, column_definition in (
                            ("webhook_last_sent_at", "REAL"),
                            ("webhook_delivery_count", "INTEGER NOT NULL DEFAULT 0"),
                            ("webhook_claim_id", "TEXT NOT NULL DEFAULT ''"),
                            ("webhook_claim_expires_at", "REAL NOT NULL DEFAULT 0"),
                            ("max_checks", "INTEGER NOT NULL DEFAULT 0"),
                            ("checks_completed", "INTEGER NOT NULL DEFAULT 0"),
                            ("consecutive_failures", "INTEGER NOT NULL DEFAULT 0"),
                            ("bytes_used", "INTEGER NOT NULL DEFAULT 0 CHECK (bytes_used >= 0)"),
                            ("max_total_bytes", "INTEGER NOT NULL DEFAULT 20971520 CHECK (max_total_bytes > 0)"),
                            ("consecutive_changes", "INTEGER NOT NULL DEFAULT 0 CHECK (consecutive_changes >= 0)"),
                        ):
                            if column_name not in watch_columns:
                                conn.execute(
                                    f"ALTER TABLE watches ADD COLUMN {column_name} {column_definition}"
                                )
                        conn.execute(
                            "UPDATE watches SET max_checks = CASE WHEN max_checks <= 0 THEN "
                            "CASE WHEN duration_days <= 7 THEN 28 ELSE 120 END ELSE max_checks END"
                        )
                        conn.execute(
                            "UPDATE watches SET max_total_bytes = CASE WHEN duration_days <= 7 "
                            "THEN 5242880 ELSE 20971520 END "
                            "WHERE max_total_bytes <= 0 OR (duration_days <= 7 AND max_total_bytes = 20971520)"
                        )
                        conn.execute(
                            "UPDATE watches SET checks_completed = check_count "
                            "WHERE checks_completed = 0 AND check_count > 0"
                        )
                        conn.execute(
                            "UPDATE watches SET status = 'expired' WHERE status = 'active' "
                            "AND max_checks > 0 AND checks_completed >= max_checks"
                        )
                        try_cache_columns = {
                            str(row["name"])
                            for row in conn.execute("PRAGMA table_info(try_cache)").fetchall()
                        }
                        for column_name, column_definition in (
                            ("negative_until", "REAL NOT NULL DEFAULT 0"),
                            ("negative_error", "TEXT NOT NULL DEFAULT ''"),
                            ("refresh_after", "REAL NOT NULL DEFAULT 0"),
                            ("negative_count", "INTEGER NOT NULL DEFAULT 0 CHECK (negative_count >= 0)"),
                        ):
                            if column_name not in try_cache_columns:
                                conn.execute(
                                    f"ALTER TABLE try_cache ADD COLUMN {column_name} {column_definition}"
                                )
                        marketplace_tool_columns = {
                            str(row["name"])
                            for row in conn.execute("PRAGMA table_info(marketplace_tools)").fetchall()
                        }
                        if "target_pinned_ips" not in marketplace_tool_columns:
                            conn.execute(
                                "ALTER TABLE marketplace_tools ADD COLUMN target_pinned_ips "
                                "TEXT NOT NULL DEFAULT ''"
                            )
                        marketplace_call_columns = {
                            str(row["name"])
                            for row in conn.execute("PRAGMA table_info(marketplace_calls)").fetchall()
                        }
                        for column_name in ("payment_id", "tx_hash"):
                            if column_name not in marketplace_call_columns:
                                conn.execute(
                                    f"ALTER TABLE marketplace_calls ADD COLUMN {column_name} TEXT NOT NULL DEFAULT ''"
                                )
                        self._migrate_v122_constraints_in_tx(conn)
                        conn.execute(
                            "CREATE UNIQUE INDEX IF NOT EXISTS idx_marketplace_calls_payment_id "
                            "ON marketplace_calls(payment_id) WHERE payment_id != ''"
                        )
                        conn.execute(
                            "CREATE UNIQUE INDEX IF NOT EXISTS idx_marketplace_calls_tx_hash "
                            "ON marketplace_calls(tx_hash) WHERE tx_hash != ''"
                        )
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
                        if "idempotency_key" not in challenge_columns:
                            conn.execute(
                                "ALTER TABLE challenges ADD COLUMN idempotency_key TEXT NOT NULL DEFAULT ''"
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
                        receipt_triggers_migrated = conn.execute(
                            "SELECT 1 FROM meta WHERE key = 'receipt_integrity_triggers_v1'"
                        ).fetchone()
                        if receipt_triggers_migrated is None:
                            existing_receipt_triggers = {
                                str(trigger_row["name"])
                                for trigger_row in conn.execute(
                                    "SELECT name FROM sqlite_master WHERE type = 'trigger' "
                                    "AND tbl_name = 'receipts'"
                                ).fetchall()
                            }
                            for action in _INTEGRITY_TRIGGER_ACTIONS:
                                trigger_name = _integrity_trigger_name("receipts", action)
                                if trigger_name not in existing_receipt_triggers:
                                    conn.execute(_integrity_trigger_sql("receipts", action))
                            conn.execute(
                                "INSERT INTO meta(key, value) VALUES('receipt_integrity_triggers_v1', '1') "
                                "ON CONFLICT(key) DO UPDATE SET value = excluded.value"
                            )
                        attestation_triggers_migrated = conn.execute(
                            "SELECT 1 FROM meta WHERE key = 'observation_integrity_triggers_v1'"
                        ).fetchone()
                        if attestation_triggers_migrated is None:
                            existing_attestation_triggers = {
                                str(trigger_row["name"])
                                for trigger_row in conn.execute(
                                    "SELECT name FROM sqlite_master WHERE type = 'trigger' "
                                    "AND tbl_name = 'observation_attestations'"
                                ).fetchall()
                            }
                            for action in _INTEGRITY_TRIGGER_ACTIONS:
                                trigger_name = _integrity_trigger_name("observation_attestations", action)
                                if trigger_name not in existing_attestation_triggers:
                                    conn.execute(_integrity_trigger_sql("observation_attestations", action))
                            conn.execute(
                                "INSERT INTO meta(key, value) VALUES('observation_integrity_triggers_v1', '1') "
                                "ON CONFLICT(key) DO UPDATE SET value = excluded.value"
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
                    self._initialize_ephemeral(conn)
                    conn.execute("PRAGMA foreign_keys = ON")
                finally:
                    conn.close()
            except StateStoreError:
                raise
            except (sqlite3.Error, OSError) as exc:
                logger.error("Could not initialize the SQLite state database %s: %s", self._db_path, exc)
                raise StateStoreError("Could not initialize the state database.") from exc
            self._initialized = True

    def verify_accounting_invariant(self, *, btc_eur_rate: float | None = None) -> bool:
        """Return True when the database satisfies the double-entry invariant."""
        def op(conn: sqlite3.Connection) -> bool:
            return verify_accounting_invariant(conn, self._resolve_rate(btc_eur_rate), self._now())

        return self._run("verify the accounting invariant", op)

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
            key=backup_sort_key,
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

        domain_key = hash_target_domain(domain)

        def evaluate(conn: sqlite3.Connection, now: float) -> tuple[PaidGuardResult, list[tuple[str, float]]]:
            checks: list[tuple[str, int, float, str]] = []
            if domain_key and token_key and per_token_limit > 0:
                checks.append(
                    (
                        f"paid:domain:token:{token_key}:{domain_key}",
                        per_token_limit,
                        3600.0,
                        "paid_domain_rate_limited",
                    )
                )
            if domain_key and global_limit > 0:
                checks.append(
                    (
                        f"paid:domain:global:{domain_key}",
                        global_limit,
                        3600.0,
                        "paid_domain_rate_limited",
                    )
                )
            if is_search and daily_search_cap > 0:
                checks.append(
                    ("paid:web_search", daily_search_cap, 86400.0, "paid_web_search_cap_reached")
                )
            accepted: list[tuple[str, float]] = []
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
                    return PaidGuardResult(False, error, retry), []
                accepted.append((key, window))
            return PaidGuardResult(True), accepted

        def op(conn: sqlite3.Connection) -> PaidGuardResult:
            now = self._now()
            if not consume:
                # A pre-invoice check only reads counters; do not take the write lock.
                conn.execute("BEGIN")
                try:
                    result, _accepted = evaluate(conn, now)
                finally:
                    conn.execute("ROLLBACK")
                return result
            with self._write_transaction(conn):
                result, accepted = evaluate(conn, now)
                if not result.allowed:
                    return result
                for key, window in accepted:
                    conn.execute(
                        "DELETE FROM rate_limits WHERE key = ? AND hit_at <= ?",
                        (key, now - window),
                    )
                    conn.execute(
                        "INSERT INTO rate_limits(key, hit_at) VALUES(?, ?)",
                        (key, now),
                    )
                return result

        return self._run_ephemeral("check paid usage limits", op)

    def record_paid_usage(
        self,
        *,
        token_id: str | None,
        target_domain: str = "",
        domain_limit: int = 0,
        domain_global_limit: int = 0,
        search_cap: int = 0,
        is_search: bool = False,
    ) -> None:
        """Record one successful paid call against domain and daily search counters."""
        domain = (target_domain or "").strip().lower().rstrip(".")
        domain_key = hash_target_domain(domain)
        token_key = (token_id or "").strip()
        counters: list[tuple[str, float]] = []
        if domain_key and token_key and int(domain_limit) > 0:
            counters.append((f"paid:domain:token:{token_key}:{domain_key}", 3600.0))
        if domain_key and int(domain_global_limit) > 0:
            counters.append((f"paid:domain:global:{domain_key}", 3600.0))
        if is_search and int(search_cap) > 0:
            counters.append(("paid:web_search", 86400.0))
        if not counters:
            return

        def op(conn: sqlite3.Connection) -> None:
            now = self._now()
            with self._write_transaction(conn):
                for key, window in counters:
                    conn.execute(
                        "DELETE FROM rate_limits WHERE key = ? AND hit_at <= ?",
                        (key, now - window),
                    )
                    conn.execute(
                        "INSERT INTO rate_limits(key, hit_at) VALUES(?, ?)",
                        (key, now),
                    )

        self._run_ephemeral("record paid usage limits", op)

    @staticmethod
    def _paid_guard_checks(
        *,
        token_id: str | None,
        target_domain: str,
        domain_limit: int,
        domain_global_limit: int,
        search_cap: int,
        is_search: bool,
    ) -> list[tuple[str, int, float, str]]:
        domain = (target_domain or "").strip().lower().rstrip(".")
        domain_key = hash_target_domain(domain)
        token_key = (token_id or "").strip()
        checks: list[tuple[str, int, float, str]] = []
        if domain_key and token_key and int(domain_limit) > 0:
            checks.append(
                (
                    f"paid:domain:token:{token_key}:{domain_key}",
                    int(domain_limit),
                    3600.0,
                    "paid_domain_rate_limited",
                )
            )
        if domain_key and int(domain_global_limit) > 0:
            checks.append(
                (
                    f"paid:domain:global:{domain_key}",
                    int(domain_global_limit),
                    3600.0,
                    "paid_domain_rate_limited",
                )
            )
        if is_search and int(search_cap) > 0:
            checks.append(
                ("paid:web_search", int(search_cap), 86400.0, "paid_web_search_cap_reached")
            )
        return checks

    def reserve_paid_quota(
        self,
        *,
        reservation_id: str,
        token_id: str | None,
        target_domain: str = "",
        domain_limit: int = 0,
        domain_global_limit: int = 0,
        search_cap: int = 0,
        is_search: bool = False,
        ttl_seconds: float = 900.0,
    ) -> PaidGuardResult:
        """Atomically reserve paid-call quota against counters and pending reservations.

        Pending reservations count against the same windows as committed hits so two
        concurrent requests cannot both pass the last slot. The reservation is committed
        only after payment settlement succeeds and is released or rolled back otherwise.
        """
        checks = self._paid_guard_checks(
            token_id=token_id,
            target_domain=target_domain,
            domain_limit=domain_limit,
            domain_global_limit=domain_global_limit,
            search_cap=search_cap,
            is_search=is_search,
        )
        key_id = str(reservation_id or "").strip()
        if not key_id:
            raise StateStoreError("A paid quota reservation needs a reservation_id.")
        ttl = max(1.0, float(ttl_seconds))

        def op(conn: sqlite3.Connection) -> PaidGuardResult:
            now = self._now()
            with self._write_transaction(conn):
                conn.execute("DELETE FROM paid_quota_reservations WHERE expires_at <= ?", (now,))
                for key, limit, window, error in checks:
                    rate_rows = conn.execute(
                        "SELECT hit_at FROM rate_limits WHERE key = ? AND hit_at > ? "
                        "ORDER BY hit_at ASC",
                        (key, now - window),
                    ).fetchall()
                    pending_rows = conn.execute(
                        "SELECT created_at FROM paid_quota_reservations "
                        "WHERE key = ? AND created_at > ? AND expires_at > ? "
                        "ORDER BY created_at ASC",
                        (key, now - window, now),
                    ).fetchall()
                    hit_times = [float(row["hit_at"]) for row in rate_rows] + [
                        float(row["created_at"]) for row in pending_rows
                    ]
                    if len(hit_times) >= limit:
                        oldest = min(hit_times)
                        retry = max(1, math.ceil(oldest + window - now))
                        return PaidGuardResult(False, error, retry)
                expires_at = now + ttl
                # The sentinel row makes commit/rollback detect an expired or missing
                # reservation even when all configured guard keys are disabled.
                conn.execute(
                    "INSERT INTO paid_quota_reservations"
                    "(reservation_id, key, window_seconds, created_at, expires_at) "
                    "VALUES(?, ?, ?, ?, ?)",
                    (key_id, "", 0.0, now, expires_at),
                )
                for key, _limit, window, _error in checks:
                    conn.execute(
                        "INSERT INTO paid_quota_reservations"
                        "(reservation_id, key, window_seconds, created_at, expires_at) "
                        "VALUES(?, ?, ?, ?, ?)",
                        (key_id, key, float(window), now, expires_at),
                    )
                return PaidGuardResult(True, reservation_id=key_id)

        return self._run_ephemeral("reserve paid usage limits", op)

    def commit_paid_quota(self, reservation_id: str) -> None:
        """Convert a pending paid quota reservation into committed counter hits."""
        key_id = str(reservation_id or "").strip()

        def op(conn: sqlite3.Connection) -> None:
            now = self._now()
            with self._write_transaction(conn):
                rows = conn.execute(
                    "SELECT key, window_seconds FROM paid_quota_reservations "
                    "WHERE reservation_id = ?",
                    (key_id,),
                ).fetchall()
                if not rows:
                    raise StateStoreError(
                        "The paid quota reservation is missing or expired."
                    )
                for row in rows:
                    key = str(row["key"] or "")
                    if not key:
                        continue
                    window = max(1.0, float(row["window_seconds"] or 0.0))
                    conn.execute(
                        "DELETE FROM rate_limits WHERE key = ? AND hit_at <= ?",
                        (key, now - window),
                    )
                    conn.execute(
                        "INSERT INTO rate_limits(key, hit_at, source) VALUES(?, ?, ?)",
                        (key, now, key_id),
                    )
                conn.execute(
                    "DELETE FROM paid_quota_reservations WHERE reservation_id = ?",
                    (key_id,),
                )

        self._run_ephemeral("commit paid usage limits", op)

    def rollback_paid_quota(self, reservation_id: str) -> None:
        """Undo a committed reservation after a failed settlement (compensating rollback)."""
        key_id = str(reservation_id or "").strip()

        def op(conn: sqlite3.Connection) -> None:
            with self._write_transaction(conn):
                conn.execute("DELETE FROM rate_limits WHERE source = ?", (key_id,))
                conn.execute(
                    "DELETE FROM paid_quota_reservations WHERE reservation_id = ?",
                    (key_id,),
                )

        self._run_ephemeral("rollback paid usage limits", op)

    def release_paid_quota(self, reservation_id: str) -> None:
        """Drop a pending reservation without recording a counter hit."""
        key_id = str(reservation_id or "").strip()

        def op(conn: sqlite3.Connection) -> None:
            with self._write_transaction(conn):
                conn.execute(
                    "DELETE FROM paid_quota_reservations WHERE reservation_id = ?",
                    (key_id,),
                )

        self._run_ephemeral("release paid usage limits", op)

    def error_rate_cooldown(
        self, client_ip: str, *, limit: int, window_seconds: float
    ) -> int:
        """Return Retry-After while a client is over its failing-query error budget."""
        exact = self._cooldown_exact_key(client_ip)
        key = f"error:{exact}"
        window = max(1.0, float(window_seconds))

        def op(conn: sqlite3.Connection) -> int:
            now = self._now()
            row = conn.execute(
                "SELECT COUNT(*) AS n FROM rate_limits WHERE key = ? AND hit_at > ?",
                (key, now - window),
            ).fetchone()
            if int(row["n"]) < max(1, int(limit)):
                return 0
            oldest = conn.execute(
                "SELECT MIN(hit_at) AS oldest FROM rate_limits WHERE key = ? AND hit_at > ?",
                (key, now - window),
            ).fetchone()
            oldest_value = float(oldest["oldest"]) if oldest["oldest"] is not None else now
            return max(1, int(math.ceil(oldest_value + window - now)))

        return self._run_ephemeral("read the error rate limit", op)

    def record_error_query(self, client_ip: str) -> None:
        """Count one failing paid query for the exact client IP."""
        exact = self._cooldown_exact_key(client_ip)
        key = f"error:{exact}"

        def op(conn: sqlite3.Connection) -> None:
            now = self._now()
            with self._write_transaction(conn):
                conn.execute(
                    "DELETE FROM rate_limits WHERE key = ? AND hit_at <= ?",
                    (key, now - 3600.0),
                )
                conn.execute(
                    "INSERT INTO rate_limits(key, hit_at) VALUES(?, ?)",
                    (key, now),
                )

        self._run_ephemeral("record a failing paid query", op)

    @staticmethod
    def _cooldown_exact_key(client_ip: str) -> str:
        """Key cooldowns on a hash of the exact client: IPv4 /32 or IPv6 /64."""
        from .http_guards import hash_client_identifier

        reuse = normalize_reuse_ip(client_ip) or str(client_ip)
        return hash_client_identifier(reuse)

    @staticmethod
    def _cooldown_network_bucket(client_ip: str) -> str:
        """Coarse /24 or /48 bucket used only for the high-volume emergency brake."""
        return normalize_network_ip(client_ip) or str(client_ip)

    @staticmethod
    def _cooldown_seconds(count: int, threshold: int, base: int, cap: int) -> int:
        if count <= threshold:
            return 0
        exponent = min(count - threshold - 1, 10)
        return min(cap, base * (2**exponent))

    def invalid_request_cooldown(self, client_ip: str) -> int:
        """Return a Retry-After cooldown after 10 parser errors in 60s for one client.

        A much higher coarse /24 or /48 threshold remains as an emergency brake for
        floods so ordinary errors from one client never block its neighbors.
        """
        exact = self._cooldown_exact_key(client_ip)
        network = self._cooldown_network_bucket(client_ip)

        def op(conn: sqlite3.Connection) -> int:
            now = self._now()
            row = conn.execute(
                "SELECT COUNT(*) AS n FROM invalid_requests WHERE network = ? AND created_at > ?",
                (exact, now - INVALID_REQUEST_WINDOW_SECONDS),
            ).fetchone()
            exact_cooldown = self._cooldown_seconds(
                int(row["n"]), INVALID_REQUEST_THRESHOLD, 5, 300
            )
            if exact_cooldown > 0:
                return exact_cooldown
            emergency = conn.execute(
                "SELECT COUNT(*) AS n FROM invalid_requests "
                "WHERE network_bucket = ? AND created_at > ?",
                (network, now - INVALID_REQUEST_WINDOW_SECONDS),
            ).fetchone()
            return self._cooldown_seconds(
                int(emergency["n"]), INVALID_REQUEST_EMERGENCY_THRESHOLD, 5, 300
            )

        return self._run_ephemeral("read the fuzzing cooldown", op)

    def record_invalid_request(self, client_ip: str) -> None:
        """Count one 400/405/422 parser or validation error for the exact client."""
        exact = self._cooldown_exact_key(client_ip)
        network = self._cooldown_network_bucket(client_ip)

        def op(conn: sqlite3.Connection) -> None:
            now = self._now()
            with self._write_transaction(conn):
                conn.execute(
                    "DELETE FROM invalid_requests WHERE created_at <= ?",
                    (now - max(3600.0, INVALID_REQUEST_WINDOW_SECONDS),),
                )
                conn.execute(
                    "INSERT INTO invalid_requests(network, network_bucket, created_at) VALUES(?, ?, ?)",
                    (exact, network, now),
                )

        self._run_ephemeral("record an invalid request", op)

    def record_invalid_payload(self, fingerprint: str) -> int:
        """Global cooldown for repeated or fuzzed invalid payloads across /24 boundaries.

        Returns the remaining Retry-After seconds when the payload is blocked, else 0.
        """
        raw_fingerprint = (fingerprint or "").strip().lower()[:96]
        if not raw_fingerprint:
            return 0
        normalized = hash_request_fingerprint(raw_fingerprint)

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
        return self._cooldown_exact_key(client_ip)

    def upstream_failure_cooldown(self, client_ip: str, *, token_id: str | None = None) -> int:
        """Return an exponential Retry-After after repeated upstream 502/504 failures.

        Paid requests use a per-token bucket and free requests use the exact client IP
        (IPv4 /32, IPv6 /64). A much higher coarse /24 or /48 brake remains for floods.
        """
        exact = self._failure_bucket(client_ip, token_id)
        network = self._cooldown_network_bucket(client_ip)

        def op(conn: sqlite3.Connection) -> int:
            now = self._now()
            row = conn.execute(
                "SELECT COUNT(*) AS n FROM upstream_failures WHERE network = ? AND created_at > ?",
                (exact, now - UPSTREAM_FAILURE_WINDOW_SECONDS),
            ).fetchone()
            exact_cooldown = self._cooldown_seconds(
                int(row["n"]),
                UPSTREAM_FAILURE_THRESHOLD,
                UPSTREAM_COOLDOWN_BASE_SECONDS,
                UPSTREAM_COOLDOWN_MAX_SECONDS,
            )
            if exact_cooldown > 0:
                return exact_cooldown
            emergency = conn.execute(
                "SELECT COUNT(*) AS n FROM upstream_failures "
                "WHERE network_bucket = ? AND created_at > ?",
                (network, now - UPSTREAM_FAILURE_WINDOW_SECONDS),
            ).fetchone()
            return self._cooldown_seconds(
                int(emergency["n"]),
                UPSTREAM_FAILURE_EMERGENCY_THRESHOLD,
                UPSTREAM_COOLDOWN_BASE_SECONDS,
                UPSTREAM_COOLDOWN_MAX_SECONDS,
            )

        return self._run_ephemeral("read the upstream failure cooldown", op)

    def record_upstream_failure(self, client_ip: str, *, token_id: str | None = None) -> None:
        """Count one HTTP 502/504 upstream failure for the token or exact client."""
        exact = self._failure_bucket(client_ip, token_id)
        network = self._cooldown_network_bucket(client_ip)

        def op(conn: sqlite3.Connection) -> None:
            now = self._now()
            with self._write_transaction(conn):
                conn.execute(
                    "DELETE FROM upstream_failures WHERE created_at <= ?",
                    (now - max(3600.0, UPSTREAM_FAILURE_WINDOW_SECONDS),),
                )
                conn.execute(
                    "INSERT INTO upstream_failures(network, network_bucket, created_at) VALUES(?, ?, ?)",
                    (exact, network, now),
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

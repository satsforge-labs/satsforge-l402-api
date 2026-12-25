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
# Much higher coarse /24 or /48 emergency brakes for real floods. Normal cooldowns
# are keyed to the exact IPv4 /32 or IPv6 /64 so neighbors are never blocked.
INVALID_REQUEST_EMERGENCY_THRESHOLD = 200
INVALID_PAYLOAD_WINDOW_SECONDS = 60.0
INVALID_PAYLOAD_THRESHOLD = INVALID_REQUEST_THRESHOLD + 1
PENDING_INVOICE_TTL_SECONDS = 30.0
UPSTREAM_FAILURE_WINDOW_SECONDS = 600.0
UPSTREAM_FAILURE_THRESHOLD = 5
UPSTREAM_FAILURE_EMERGENCY_THRESHOLD = 100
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
ARCHIVE_RETENTION_SECONDS = 30 * 86_400.0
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
        idempotency_key TEXT NOT NULL DEFAULT '',
        created_at REAL NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('pending', 'open', 'consumed'))
    )
    """
_CHALLENGES_INDEX_STATEMENTS: tuple[str, ...] = (
    "CREATE INDEX IF NOT EXISTS idx_challenges_lookup ON challenges(client_ip, endpoint, amount_sats, status, invoice_expires_at)",
    "CREATE INDEX IF NOT EXISTS idx_challenges_idempotency ON challenges(client_ip, endpoint, amount_sats, kind, idempotency_key, status)",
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
        network_bucket TEXT NOT NULL DEFAULT '',
        created_at REAL NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_invalid_requests_network ON invalid_requests(network, created_at)",
    """
    CREATE TABLE IF NOT EXISTS upstream_failures (
        network TEXT NOT NULL,
        network_bucket TEXT NOT NULL DEFAULT '',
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

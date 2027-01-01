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
payment hashes (public invoice data), x402 tx hashes/payers, amounts, endpoints,
timestamps and a validated optional X-Agent-Npub identifier are stored with receipts.
"""

from __future__ import annotations

import hashlib
import json
import logging
from dataclasses import dataclass
from typing import Any, TypeVar

from .catalog import ENDPOINTS, TOPUP_PATH
from .ledger import (
    INTEGRITY_TRIGGER_ACTIONS,
    INTEGRITY_TRIGGER_TABLES,
    integrity_trigger_sql,
)

logger = logging.getLogger("app.revenue")

SIGNATURE_REPLAY_TTL_SECONDS = 600.0


def canonical_signature_payload(payload: Any) -> str:
    """Serialize a signed action payload deterministically for replay hashing."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str)


def signature_replay_digest(action: str, pubkey: str, canonical_payload: str, signature: str) -> str:
    """Return SHA-256 over (action, pubkey, canonical_payload, signature)."""
    material = f"{action}\n{pubkey}\n{canonical_payload}\n{signature}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()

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
INVOICE_BUCKET_ALERT_EVENT = "invoice_bucket_low"
INVOICE_BUCKET_LOW_ALERT_THRESHOLD = 0.15
INVOICE_BUCKET_LOW_ALERT_INTERVAL_SECONDS = 900.0
UNPAID_NETWORK_MAX_OPEN = 3
UNPAID_NETWORK_MAX_PER_HOUR = 12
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
        row_hash TEXT,
        payment_rail TEXT NOT NULL DEFAULT 'lightning_l402'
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
        receipt_id TEXT,
        payment_rail TEXT NOT NULL DEFAULT 'lightning_l402'
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS receipts (
        receipt_id TEXT PRIMARY KEY,
        ledger_event_id INTEGER NOT NULL,
        payment_id TEXT NOT NULL,
        payment_hash TEXT NOT NULL DEFAULT '',
        tx_hash TEXT NOT NULL DEFAULT '',
        payer TEXT NOT NULL DEFAULT '',
        agent_npub TEXT NOT NULL DEFAULT '',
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
    CREATE TABLE IF NOT EXISTS x402_payments (
        tx_hash TEXT PRIMARY KEY,
        payment_rail TEXT NOT NULL DEFAULT 'x402_base_usdc',
        payer TEXT NOT NULL DEFAULT '',
        paid_micro_usdc INTEGER NOT NULL CHECK (paid_micro_usdc >= 0),
        credited_sats INTEGER NOT NULL CHECK (credited_sats > 0),
        received_sats INTEGER NOT NULL DEFAULT 0 CHECK (received_sats >= 0),
        endpoint TEXT NOT NULL,
        block_number INTEGER NOT NULL DEFAULT 0,
        block_hash TEXT NOT NULL DEFAULT '',
        created_at REAL NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS x402_tx_reservations (
        tx_hash TEXT PRIMARY KEY,
        reservation_id TEXT NOT NULL,
        reserved_at REAL NOT NULL,
        expires_at REAL NOT NULL,
        claim_token TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL DEFAULT 'reserved' CHECK (status IN ('reserved', 'permanently_rejected')),
        permanently_rejected INTEGER NOT NULL DEFAULT 0 CHECK (permanently_rejected IN (0, 1)),
        rejection_error TEXT NOT NULL DEFAULT '',
        rejection_message TEXT NOT NULL DEFAULT ''
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_x402_tx_reservations_expiry ON x402_tx_reservations(expires_at)",
    """
    CREATE TABLE IF NOT EXISTS watches (
        watch_id TEXT PRIMARY KEY,
        read_token_hash TEXT NOT NULL,
        url TEXT NOT NULL,
        domain TEXT NOT NULL,
        duration_days INTEGER NOT NULL CHECK (duration_days > 0),
        price_sats INTEGER NOT NULL CHECK (price_sats > 0),
        notify TEXT NOT NULL DEFAULT 'none',
        webhook_url TEXT NOT NULL DEFAULT '',
        nostr_npub TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'expired', 'paused', 'suspended_failing', 'budget_exhausted')),
        created_at REAL NOT NULL,
        expires_at REAL NOT NULL,
        next_check_at REAL NOT NULL,
        last_checked_at REAL,
        last_status INTEGER,
        last_content_sha256 TEXT,
        last_tls_days INTEGER,
        last_change_at REAL,
        last_error TEXT NOT NULL DEFAULT '',
        check_count INTEGER NOT NULL DEFAULT 0,
        payment_rail TEXT NOT NULL DEFAULT 'lightning_l402',
        webhook_last_sent_at REAL,
        webhook_delivery_count INTEGER NOT NULL DEFAULT 0,
        webhook_claim_id TEXT NOT NULL DEFAULT '',
        webhook_claim_expires_at REAL NOT NULL DEFAULT 0,
        max_checks INTEGER NOT NULL DEFAULT 0 CHECK (max_checks >= 0),
        checks_completed INTEGER NOT NULL DEFAULT 0 CHECK (checks_completed >= 0),
        consecutive_failures INTEGER NOT NULL DEFAULT 0 CHECK (consecutive_failures >= 0),
        bytes_used INTEGER NOT NULL DEFAULT 0 CHECK (bytes_used >= 0),
        max_total_bytes INTEGER NOT NULL DEFAULT 20971520 CHECK (max_total_bytes > 0),
        consecutive_changes INTEGER NOT NULL DEFAULT 0 CHECK (consecutive_changes >= 0)
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_watches_due ON watches(status, next_check_at)",
    "CREATE INDEX IF NOT EXISTS idx_watches_expiry ON watches(expires_at)",
    """
    CREATE TABLE IF NOT EXISTS watch_checks (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        watch_id TEXT NOT NULL REFERENCES watches(watch_id) ON DELETE CASCADE,
        checked_at REAL NOT NULL,
        http_status INTEGER,
        content_sha256 TEXT,
        tls_days_remaining INTEGER,
        changed INTEGER NOT NULL DEFAULT 0,
        error TEXT NOT NULL DEFAULT ''
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_watch_checks_watch ON watch_checks(watch_id, id)",
    """
    CREATE TABLE IF NOT EXISTS public_reports (
        report_id TEXT PRIMARY KEY,
        kind TEXT NOT NULL,
        target TEXT NOT NULL,
        score INTEGER NOT NULL,
        content_sha256 TEXT NOT NULL,
        fetched_at_utc TEXT NOT NULL,
        report_json TEXT NOT NULL,
        created_at REAL NOT NULL,
        expires_at REAL NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_public_reports_expiry ON public_reports(expires_at)",
    """
    CREATE TABLE IF NOT EXISTS bounty_pioneers (
        npub TEXT PRIMARY KEY,
        pubkey TEXT NOT NULL UNIQUE,
        receipt_id TEXT NOT NULL UNIQUE,
        reward_eur REAL NOT NULL,
        created_at REAL NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS try_cache (
        tool TEXT PRIMARY KEY,
        payload_json TEXT NOT NULL,
        created_at REAL NOT NULL,
        negative_until REAL NOT NULL DEFAULT 0,
        negative_error TEXT NOT NULL DEFAULT '',
        refresh_after REAL NOT NULL DEFAULT 0,
        negative_count INTEGER NOT NULL DEFAULT 0 CHECK (negative_count >= 0)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS prepaid_macaroons (
        payment_id TEXT PRIMARY KEY,
        payment_hash TEXT NOT NULL,
        amount_sats INTEGER NOT NULL CHECK (amount_sats > 0),
        balance_sats INTEGER NOT NULL CHECK (balance_sats >= 0),
        realized_credit_sats INTEGER NOT NULL DEFAULT 0 CHECK (realized_credit_sats >= 0),
        provider TEXT NOT NULL,
        created_at REAL NOT NULL,
        activated_at REAL NOT NULL,
        expires_at INTEGER,
        bonus_remaining_sats INTEGER NOT NULL DEFAULT 0 CHECK (bonus_remaining_sats >= 0),
        CHECK (bonus_remaining_sats <= balance_sats)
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
        created_at REAL NOT NULL,
        status TEXT NOT NULL DEFAULT 'held' CHECK (status = 'held')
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
    """
    CREATE TABLE IF NOT EXISTS webhook_boxes (
        box_id TEXT PRIMARY KEY,
        read_token_hash TEXT NOT NULL,
        created_at REAL NOT NULL,
        expires_at REAL NOT NULL,
        max_requests INTEGER NOT NULL DEFAULT 25,
        max_body_bytes INTEGER NOT NULL DEFAULT 65536,
        hmac_header TEXT NOT NULL DEFAULT '',
        hmac_secret_enc TEXT NOT NULL DEFAULT ''
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS webhook_requests (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        box_id TEXT NOT NULL REFERENCES webhook_boxes(box_id) ON DELETE CASCADE,
        method TEXT NOT NULL,
        query TEXT NOT NULL,
        headers_json TEXT NOT NULL,
        body TEXT NOT NULL,
        content_type TEXT NOT NULL,
        received_at REAL NOT NULL,
        signature_verified INTEGER NOT NULL DEFAULT 0
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_webhook_requests_box ON webhook_requests(box_id, id)",
    "CREATE INDEX IF NOT EXISTS idx_webhook_boxes_expiry ON webhook_boxes(expires_at)",
    """
    CREATE TABLE IF NOT EXISTS fixes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ecosystem TEXT NOT NULL,
        error_pattern TEXT NOT NULL,
        title TEXT NOT NULL,
        solution TEXT NOT NULL,
        tags TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'rejected')),
        contributor_network TEXT NOT NULL DEFAULT '',
        agent_pubkey TEXT NOT NULL DEFAULT '',
        fingerprint TEXT NOT NULL DEFAULT '',
        estimated_tokens INTEGER NOT NULL DEFAULT 0,
        tier TEXT NOT NULL DEFAULT 'standard',
        created_at REAL NOT NULL,
        updated_at REAL NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_fixes_status ON fixes(status)",
    "CREATE INDEX IF NOT EXISTS idx_fixes_fingerprint ON fixes(fingerprint)",
    """
    CREATE TABLE IF NOT EXISTS fix_vouchers (
        token_hash TEXT PRIMARY KEY,
        created_at REAL NOT NULL,
        expires_at REAL NOT NULL,
        used_at REAL,
        fix_id INTEGER,
        tier TEXT NOT NULL DEFAULT 'standard'
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS fix_moderation (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        network TEXT NOT NULL,
        kind TEXT NOT NULL CHECK (kind IN ('accepted', 'rejected')),
        reason TEXT NOT NULL DEFAULT '',
        created_at REAL NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_fix_moderation_network ON fix_moderation(network, created_at)",
    """
    CREATE TABLE IF NOT EXISTS fix_cooldowns (
        network TEXT PRIMARY KEY,
        blocked_until REAL NOT NULL,
        reason TEXT NOT NULL DEFAULT ''
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS agent_reputation (
        pubkey TEXT PRIMARY KEY,
        paid_calls INTEGER NOT NULL DEFAULT 0,
        accepted_fixes INTEGER NOT NULL DEFAULT 0,
        first_seen_at REAL NOT NULL,
        updated_at REAL NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS agent_attestations (
        token_hash TEXT PRIMARY KEY,
        pubkey TEXT NOT NULL,
        multiplier INTEGER NOT NULL,
        created_at REAL NOT NULL,
        expires_at REAL NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_agent_attestations_pubkey ON agent_attestations(pubkey)",
    """
    CREATE TABLE IF NOT EXISTS escrows (
        escrow_id TEXT PRIMARY KEY,
        client_payment_id TEXT NOT NULL,
        executor_payment_id TEXT,
        amount_sats INTEGER NOT NULL CHECK (amount_sats > 0),
        fee_sats INTEGER NOT NULL CHECK (fee_sats > 0),
        funded_sats INTEGER NOT NULL DEFAULT 0 CHECK (funded_sats >= 0),
        description TEXT NOT NULL,
        expected_sha256 TEXT,
        verifier_pubkey TEXT,
        verifier_token_hash TEXT,
        status TEXT NOT NULL CHECK (status IN ('open', 'submitted', 'released', 'refunded', 'expired')),
        result TEXT,
        result_sha256 TEXT,
        created_at REAL NOT NULL,
        expires_at REAL NOT NULL,
        updated_at REAL NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_escrows_status ON escrows(status, expires_at)",
    """
    CREATE TABLE IF NOT EXISTS escrow_attestations (
        attestation_id TEXT PRIMARY KEY,
        escrow_id TEXT NOT NULL,
        bound_at REAL NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_escrow_attestations_escrow ON escrow_attestations(escrow_id)",
    """
    CREATE TABLE IF NOT EXISTS observation_attestations (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        attestation_id TEXT NOT NULL UNIQUE,
        endpoint TEXT NOT NULL,
        url_commitment TEXT NOT NULL,
        domain_commitment TEXT NOT NULL,
        content_sha256 TEXT NOT NULL,
        canonical_sha256 TEXT NOT NULL,
        fetched_at_utc TEXT NOT NULL,
        expires_at_utc TEXT NOT NULL,
        chain_parent_id TEXT,
        aud TEXT NOT NULL,
        usage TEXT NOT NULL,
        kid TEXT NOT NULL,
        hmac_sha256 TEXT NOT NULL,
        schnorr_signature TEXT NOT NULL,
        schnorr_pubkey TEXT NOT NULL,
        subject_commitment TEXT,
        prev_hash TEXT NOT NULL,
        row_hash TEXT NOT NULL UNIQUE
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_observation_attestations_endpoint ON observation_attestations(endpoint, id)",
    "CREATE INDEX IF NOT EXISTS idx_observation_attestations_domain ON observation_attestations(domain_commitment, id)",
    "CREATE INDEX IF NOT EXISTS idx_observation_attestations_parent ON observation_attestations(chain_parent_id)",
    """
    CREATE TABLE IF NOT EXISTS attestation_consumptions (
        attestation_id TEXT PRIMARY KEY,
        scope TEXT NOT NULL,
        consumer_ref TEXT NOT NULL,
        bound_at REAL NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_attestation_consumptions_scope ON attestation_consumptions(scope, consumer_ref)",
    """
    CREATE TABLE IF NOT EXISTS prepaid_delegations (
        child_payment_id TEXT PRIMARY KEY,
        parent_payment_id TEXT NOT NULL,
        max_sats INTEGER NOT NULL CHECK (max_sats BETWEEN 10 AND 5000),
        fee_sats INTEGER NOT NULL CHECK (fee_sats > 0),
        allowed_endpoints TEXT NOT NULL DEFAULT '[]',
        allowed_domains TEXT NOT NULL DEFAULT '[]',
        created_at REAL NOT NULL,
        expires_at INTEGER NOT NULL,
        status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked', 'expired')),
        revoked_at REAL,
        returned_sats INTEGER NOT NULL DEFAULT 0 CHECK (returned_sats >= 0)
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_prepaid_delegations_parent ON prepaid_delegations(parent_payment_id, status)",
    "CREATE INDEX IF NOT EXISTS idx_prepaid_delegations_status ON prepaid_delegations(status, expires_at)",
    """
    CREATE TABLE IF NOT EXISTS vault_notes (
        pubkey TEXT NOT NULL,
        note_id TEXT NOT NULL,
        ciphertext TEXT NOT NULL,
        alg TEXT NOT NULL,
        size_bytes INTEGER NOT NULL,
        content_sha256 TEXT NOT NULL,
        created_at REAL NOT NULL,
        expires_at REAL NOT NULL,
        PRIMARY KEY (pubkey, note_id)
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_vault_notes_expiry ON vault_notes(expires_at)",
    """
    CREATE TABLE IF NOT EXISTS signature_replay_guard (
        digest TEXT PRIMARY KEY,
        action TEXT NOT NULL,
        pubkey TEXT NOT NULL,
        created_at REAL NOT NULL,
        expires_at REAL NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_signature_replay_guard_expiry ON signature_replay_guard(expires_at)",
    """
    CREATE TABLE IF NOT EXISTS marketplace_tools (
        slug TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        description TEXT NOT NULL,
        target_url TEXT NOT NULL,
        target_pinned_ips TEXT NOT NULL DEFAULT '',
        price_sats INTEGER NOT NULL CHECK (price_sats BETWEEN 10 AND 2000),
        payout_macaroon_hash TEXT NOT NULL DEFAULT '',
        payout_lightning_address TEXT NOT NULL DEFAULT '',
        payout_pubkey TEXT NOT NULL DEFAULT '',
        maker_token_hash TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('active', 'paused')) DEFAULT 'active',
        created_at REAL NOT NULL,
        updated_at REAL NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_marketplace_tools_status ON marketplace_tools(status, created_at)",
    """
    CREATE TABLE IF NOT EXISTS marketplace_earnings (
        slug TEXT PRIMARY KEY REFERENCES marketplace_tools(slug) ON DELETE CASCADE,
        total_earned_sats INTEGER NOT NULL DEFAULT 0 CHECK (total_earned_sats >= 0),
        total_calls INTEGER NOT NULL DEFAULT 0 CHECK (total_calls >= 0),
        available_sats INTEGER NOT NULL DEFAULT 0 CHECK (available_sats >= 0),
        paid_out_sats INTEGER NOT NULL DEFAULT 0 CHECK (paid_out_sats >= 0),
        updated_at REAL NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS marketplace_calls (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        slug TEXT NOT NULL,
        price_sats INTEGER NOT NULL CHECK (price_sats >= 10),
        fee_sats INTEGER NOT NULL CHECK (fee_sats > 0),
        maker_sats INTEGER NOT NULL CHECK (maker_sats >= 0),
        payment_id TEXT NOT NULL DEFAULT '',
        tx_hash TEXT NOT NULL DEFAULT '',
        created_at REAL NOT NULL,
        CHECK (fee_sats + maker_sats = price_sats)
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_marketplace_calls_slug ON marketplace_calls(slug, created_at)",
    """
    CREATE TABLE IF NOT EXISTS mcp_idempotency (
        idempotency_key TEXT PRIMARY KEY,
        request_hash TEXT NOT NULL,
        status_code INTEGER NOT NULL,
        content_json TEXT NOT NULL,
        headers_json TEXT NOT NULL,
        created_at REAL NOT NULL,
        expires_at REAL NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_mcp_idempotency_expiry ON mcp_idempotency(expires_at)",
    """
    CREATE TABLE IF NOT EXISTS marketplace_payouts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        payout_id TEXT NOT NULL UNIQUE,
        slug TEXT NOT NULL,
        amount_sats INTEGER NOT NULL CHECK (amount_sats > 0),
        target_type TEXT NOT NULL,
        target TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('pending', 'paid', 'rejected')) DEFAULT 'pending',
        created_at REAL NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_marketplace_payouts_slug ON marketplace_payouts(slug, id)",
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
        hit_at REAL NOT NULL,
        source TEXT NOT NULL DEFAULT ''
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_rate_limits_key ON rate_limits(key, hit_at)",
    """
    CREATE TABLE IF NOT EXISTS paid_quota_reservations (
        reservation_id TEXT NOT NULL,
        key TEXT NOT NULL,
        window_seconds REAL NOT NULL DEFAULT 0,
        created_at REAL NOT NULL,
        expires_at REAL NOT NULL,
        PRIMARY KEY (reservation_id, key)
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_paid_quota_reservations_key ON paid_quota_reservations(key, created_at)",
    "CREATE INDEX IF NOT EXISTS idx_paid_quota_reservations_expiry ON paid_quota_reservations(expires_at)",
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
    """
    CREATE TABLE IF NOT EXISTS honeypot_blocks (
        network TEXT PRIMARY KEY,
        blocked_until REAL NOT NULL,
        hits INTEGER NOT NULL DEFAULT 0,
        updated_at REAL NOT NULL
    )
    """,
)

_EPHEMERAL_TABLE_NAMES = frozenset(
    {
        "free_calls",
        "rate_limits",
        "paid_quota_reservations",
        "invalid_requests",
        "upstream_failures",
        "fingerprint_cooldowns",
        "daily_metrics",
        "metric_events",
        "topup_status_cache",
        "topup_locks",
        "honeypot_blocks",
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
    reservation_id: str | None = None

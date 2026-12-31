"""Regression tests for ledger integrity, top-up status caching, scaling and deployment hardening."""

from __future__ import annotations

import asyncio
import base64
import copy
import hashlib
import json
import multiprocessing
import re
import shutil
import sqlite3
import subprocess
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

import app
import app.cli as cli
import app.main as main_module
import app.seccomp as seccomp_module
import app.state_store as state_store_module
import app.state_store_integrity as state_store_integrity_module
from app.alerts import AlertNotifier
from app.catalog import ENDPOINTS_BY_PATH, HERO_TOPUP_SATS, TOPUP_AMOUNTS, TOPUP_SPEC
from app.config import Settings
from app.drill import (
    manifest_path,
    run_recovery_drill,
    verify_backup_manifest,
)
from app.errors import LightningError, RenderBusyError, RenderUnavailableError, StateStoreError
from app.http_guards import RateLimitResult
from app.l402 import L402Service, _key_id, derive_macaroon_key
from app.ledger import (
    GENESIS_HASH,
    HMAC_MAC_META_KEY,
    HMAC_START_META_KEY,
    compute_legacy_row_hash,
    derive_ledger_key,
    hmac_start_mac,
    sign_ledger_revision_legacy,
)
from app.lightning import PaymentStatus
from app.markdown_service import MAX_MARKDOWN_OUTPUT_BYTES, extract_clean_markdown
from app.metadata_service import (
    MAX_EXTERNAL_LINK_REL_BYTES,
    MAX_EXTERNAL_LINK_TEXT_BYTES,
    MAX_EXTERNAL_LINK_URL_BYTES,
    MAX_EXTERNAL_LINKS,
    MAX_JSON_LD_OUTPUT_BYTES,
    extract_metadata,
)
from app.remote_renderer import RemoteRenderer
from app.renderer_auth import (
    HEADER_NONCE,
    HEADER_SIGNATURE,
    HEADER_TIMESTAMP,
    sign_render_request,
    verify_render_request,
)
from app.renderer_service import RENDERER_TOKEN_HEADER, RendererSettings, create_renderer_app
from app.seccomp import TIOCLINUX, TIOCSTI, load_profile, validate_profile
from app.state_store import (
    INVOICE_BUCKET_ALERT_EVENT,
    REVISION_META_KEY,
    StateStore,
)
from app.topup_status import (
    TOPUP_STATUS_CIRCUIT_COOLDOWN_SECONDS,
    TOPUP_STATUS_NEGATIVE_TTL_SECONDS,
    TopupStatusService,
    TopupStatusUnavailableError,
)
from test_suite import (
    TEST_PREIMAGE,
    TEST_SECRET,
    FakeAuditor,
    FakeFetcher,
    FakeLightningBackend,
    FakeRenderer,
    auth_headers,
    make_app,
    make_free_settings,
    make_settings,
    macaroon_payment_id,
    prepaid_session,
    request_challenge,
)

ROOT = Path(__file__).resolve().parent.parent
FIXTURE_DIR = Path(__file__).resolve().parent / "fixtures" / "adversarial_html"
UNKNOWN_HASH = "ab" * 32
OLD_SECRET = "old-secret-for-ledger-tests-0123456789abcdef"


def _fixture(name: str) -> str:
    return (FIXTURE_DIR / name).read_text(encoding="utf-8")


def _columns_for_index(conn: sqlite3.Connection, table: str, index: str) -> list[str]:
    rows = conn.execute(f"PRAGMA index_info({index})").fetchall()
    return [str(row[2]) for row in rows]


def _has_index_prefix(conn: sqlite3.Connection, table: str, prefix: tuple[str, ...]) -> bool:
    index_rows = conn.execute(f"PRAGMA index_list({table})").fetchall()
    for row in index_rows:
        columns = _columns_for_index(conn, table, str(row[1]))
        if tuple(columns[: len(prefix)]) == prefix:
            return True
    return False


def _legacy_store_row(
    conn: sqlite3.Connection,
    *,
    payment_id: str,
    endpoint: str,
    sats: int,
    rate: float,
    created_at: float,
) -> str:
    eur = round((sats / 100_000_000.0) * rate, 8)
    row_hash = compute_legacy_row_hash(
        GENESIS_HASH,
        created_at,
        "single",
        endpoint,
        sats,
        rate,
        eur,
        payment_id,
    )
    conn.execute(
        "INSERT INTO ledger_events(created_at, event_type, endpoint, sats, btc_eur_rate, "
        "eur_amount, payment_id, prev_hash, row_hash) VALUES(?, 'single', ?, ?, ?, ?, ?, ?, ?)",
        (created_at, endpoint, sats, rate, eur, payment_id, GENESIS_HASH, row_hash),
    )
    conn.execute(
        "INSERT INTO payments(payment_id, payment_hash, endpoint, amount_sats, provider, kind, "
        "created_at, btc_eur_rate, amount_eur, prev_hash, row_hash) "
        "VALUES(?, ?, ?, ?, 'demo', 'single', ?, ?, ?, ?, ?)",
        (payment_id, "a" * 64, endpoint, sats, created_at, rate, eur, GENESIS_HASH, row_hash),
    )
    return row_hash


# ---------------------------------------------------------------------------
# Health status, snapshots, HMAC and incremental ledger verification
# ---------------------------------------------------------------------------


def test_healthz_is_db_free_and_reports_cached_background_integrity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = make_settings(tmp_path)
    app_instance = make_app(
        settings,
        lightning_backend=FakeLightningBackend(),
        fetcher=FakeFetcher(),
        auditor=FakeAuditor(),
        renderer=FakeRenderer(),
    )
    assert main_module.INTEGRITY_INTERVAL_SECONDS == 60.0
    assert main_module.QUICK_CHECK_INTERVAL_SECONDS == 600.0
    store = app_instance.state.store
    with TestClient(app_instance) as client:
        healthy = client.get("/healthz")
        assert healthy.status_code == 200
        body = healthy.json()
        assert body["status"] == "ok"
        assert body["integrity"]["ok"] is True
        assert body["integrity"]["checked_at"].endswith("Z")

        original_connect = store._connect
        calls = {"connect": 0}

        def fail_connect() -> Any:
            calls["connect"] += 1
            raise AssertionError("/healthz must not touch SQLite")

        monkeypatch.setattr(store, "_connect", fail_connect)
        cached_healthy = client.get("/healthz")
        assert cached_healthy.status_code == 200 and calls["connect"] == 0

        monkeypatch.setattr(store, "_connect", original_connect)
        monkeypatch.setattr(store, "verify_audit_chain", lambda: False)
        state = store.run_integrity_check()
        assert state["ok"] is False and state["audit_chain"] is False
        monkeypatch.setattr(store, "_connect", fail_connect)
        unhealthy = client.get("/healthz")
        assert unhealthy.status_code == 503 and calls["connect"] == 0
        assert unhealthy.json()["integrity"]["ok"] is False
        monkeypatch.setattr(store, "_connect", original_connect)


def test_hmac_legacy_incremental_and_direct_deletion_detection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    events: list[tuple[str, str, dict[str, Any]]] = []
    db = tmp_path / "state.db"
    key = "ledger-secret-" + "x" * 36
    store = StateStore(db, ledger_hmac_key=key, alert_callback=lambda e, m, d: events.append((e, m, d)))
    store.initialize()
    for index in range(2):
        payment_id = f"pay-{index}"
        assert store.reserve_token(
            payment_id=payment_id,
            payment_hash=f"{index + 1:064x}",
            endpoint="/v1/clean-markdown",
            amount_sats=10,
            provider="demo",
        ) == "reserved"
        assert store.settle_token(payment_id) is not None
    assert store.verify_audit_chain() is True
    conn = sqlite3.connect(str(db))
    revision = json.loads(conn.execute("SELECT value FROM meta WHERE key = ?", (REVISION_META_KEY,)).fetchone()[0])
    assert revision["max_id"] == 2 and revision["row_count"] == 2
    conn.close()

    # The HMAC key is bound to L402_SECRET_KEY: another key must fail verification.
    wrong_key_store = StateStore(db, ledger_hmac_key="a-different-secret-" + "y" * 16)
    assert wrong_key_store.verify_audit_chain() is False
    wrong_key_store.close()

    # Incremental verification after one append must not run the full chain scan.
    calls = {"full": 0}
    original_verify = state_store_integrity_module.verify_chain_in_connection

    def counting_verify(*args: Any, **kwargs: Any) -> Any:
        calls["full"] += 1
        return original_verify(*args, **kwargs)

    monkeypatch.setattr(state_store_integrity_module, "verify_chain_in_connection", counting_verify)
    assert store.reserve_token(
        payment_id="pay-3",
        payment_hash="0" * 63 + "3",
        endpoint="/v1/extract-metadata",
        amount_sats=5,
        provider="demo",
    ) == "reserved"
    assert store.settle_token("pay-3") is not None
    assert store.verify_audit_chain() is True
    assert calls["full"] == 0
    conn = sqlite3.connect(str(db))
    revision = json.loads(conn.execute("SELECT value FROM meta WHERE key = ?", (REVISION_META_KEY,)).fetchone()[0])
    assert revision["max_id"] == 3 and revision["row_count"] == 3
    conn.close()
    monkeypatch.setattr(state_store_integrity_module, "verify_chain_in_connection", original_verify)

    # A direct tail deletion is detected immediately from ledger_revision, even
    # when an attacker first removes the integrity triggers.
    conn = sqlite3.connect(str(db))
    for trigger in conn.execute("SELECT name FROM sqlite_master WHERE type = 'trigger'").fetchall():
        conn.execute(f"DROP TRIGGER {trigger[0]}")
    conn.execute("DELETE FROM ledger_events WHERE payment_id = 'pay-3'")
    conn.execute("DELETE FROM payments WHERE payment_id = 'pay-3'")
    conn.commit()
    conn.close()
    events.clear()
    assert store.verify_audit_chain() is False
    assert events and events[-1][0] == "audit_chain_invalid"
    assert events[-1][2]["reason"] == "ledger row deletion detected"
    store.close()

    # Legacy SHA-256 rows before ledger_hmac_start_id keep verifying.
    legacy_db = tmp_path / "legacy.db"
    legacy_store = StateStore(legacy_db, ledger_hmac_key=key)
    legacy_store.initialize()
    now = time.time()
    conn = sqlite3.connect(str(legacy_db))
    _legacy_store_row(
        conn,
        payment_id="legacy-payment",
        endpoint="/v1/clean-markdown",
        sats=10,
        rate=75_000.0,
        created_at=now,
    )
    conn.execute(
        "INSERT INTO meta(key, value) VALUES(?, '2') "
        "ON CONFLICT(key) DO UPDATE SET value = '2'",
        (HMAC_START_META_KEY,),
    )
    conn.execute(
        "INSERT INTO meta(key, value) VALUES(?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (HMAC_MAC_META_KEY, hmac_start_mac(derive_ledger_key(key), 2)),
    )
    conn.commit()
    conn.close()
    assert legacy_store.verify_audit_chain() is True
    assert legacy_store.reserve_token(
        payment_id="new-payment",
        payment_hash="f" * 64,
        endpoint="/v1/clean-markdown",
        amount_sats=10,
        provider="demo",
    ) == "reserved"
    assert legacy_store.settle_token("new-payment") is not None
    assert legacy_store.verify_audit_chain() is True
    legacy_store.close()


def test_verify_audit_chain_reads_one_snapshot_during_concurrent_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = tmp_path / "snapshot.db"
    key = "snapshot-secret-" + "s" * 20
    store = StateStore(db, ledger_hmac_key=key)
    store.initialize()
    second_store = StateStore(db, ledger_hmac_key=key)
    second_store.initialize()
    assert store.reserve_token(
        payment_id="snap-1",
        payment_hash="1" * 64,
        endpoint="/v1/clean-markdown",
        amount_sats=10,
        provider="demo",
    ) == "reserved"
    assert store.settle_token("snap-1") is not None
    original_verify_snapshot = state_store_integrity_module.verify_database_snapshot
    injected = {"done": False}

    def concurrent_writer_snapshot(conn_arg: sqlite3.Connection, ledger_key: Any) -> Any:
        if not injected["done"]:
            injected["done"] = True
            # Another connection commits a new payment while this read snapshot is open.
            assert second_store.reserve_token(
                payment_id="snap-2",
                payment_hash="2" * 64,
                endpoint="/v1/clean-markdown",
                amount_sats=10,
                provider="demo",
            ) == "reserved"
            assert second_store.settle_token("snap-2") is not None
        return original_verify_snapshot(conn_arg, ledger_key)

    monkeypatch.setattr(state_store_integrity_module, "verify_database_snapshot", concurrent_writer_snapshot)
    events: list[tuple[str, str, dict[str, Any]]] = []
    store._alert_callback = lambda e, m, d: events.append((e, m, d))
    assert store.verify_audit_chain() is True
    assert events == []
    assert injected["done"] is True
    # The next run incrementally catches up with the concurrent row.
    assert store.verify_audit_chain() is True
    conn = sqlite3.connect(str(db))
    revision = json.loads(conn.execute("SELECT value FROM meta WHERE key = ?", (REVISION_META_KEY,)).fetchone()[0])
    assert revision["max_id"] == 2
    conn.close()
    store.close()
    second_store.close()


# ---------------------------------------------------------------------------
# SQL aggregates, TTL cache, SQLite pragmas, indexes, archive and threads
# ---------------------------------------------------------------------------


def test_funnel_ttl_cache_invalidates_on_mutation_and_expires(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = make_settings(tmp_path)
    app_instance = make_app(
        settings,
        lightning_backend=FakeLightningBackend(),
        fetcher=FakeFetcher(),
        auditor=FakeAuditor(),
    )
    store = app_instance.state.store
    with TestClient(app_instance) as client:
        original = store.funnel_report
        calls = {"count": 0}

        def counting_funnel(*args: Any, **kwargs: Any) -> dict[str, Any]:
            calls["count"] += 1
            return original(*args, **kwargs)

        monkeypatch.setattr(store, "funnel_report", counting_funnel)
        assert client.get("/").status_code == 200
        assert client.get("/").status_code == 200
        assert calls["count"] == 1
        version = store.mutation_version
        store.record_metric("free_call", "/v1/extract-metadata")
        assert store.mutation_version > version
        assert client.get("/").status_code == 200
        assert calls["count"] == 2

        monkeypatch.setattr(main_module, "FUNNEL_CACHE_TTL_SECONDS", 0.0)
        store.record_metric("free_call", "/v1/extract-metadata")
        assert client.get("/").status_code == 200
        assert calls["count"] == 3
        time.sleep(0.01)
        assert client.get("/").status_code == 200
        assert calls["count"] == 4


def test_pragmas_indexes_archive_maintenance_and_threaded_store(tmp_path: Path) -> None:
    clock = [1_700_000_000.0]
    db = tmp_path / "state.db"
    archive = tmp_path / "archive.sqlite3"
    store = StateStore(
        db,
        clock=lambda: clock[0],
        free_calls_per_window=100,
        free_domain_hourly_limit=0,
        archive_path=archive,
    )
    store.initialize()
    conn = store._connect()
    try:
        assert int(conn.execute("PRAGMA wal_autocheckpoint").fetchone()[0]) == 1000
        assert int(conn.execute("PRAGMA journal_size_limit").fetchone()[0]) == 64 * 1024 * 1024
        assert _has_index_prefix(conn, "challenges", ("created_at",))
        assert _has_index_prefix(conn, "payments", ("kind",))
        assert _has_index_prefix(conn, "ledger_events", ("created_at",))
    finally:
        conn.close()
    ephemeral = tmp_path / "ephemeral.db"
    ephemeral_conn = store._connect_ephemeral()
    try:
        assert int(ephemeral_conn.execute("PRAGMA cache_size").fetchone()[0]) == -8000
        assert int(ephemeral_conn.execute("PRAGMA mmap_size").fetchone()[0]) > 0
        assert str(ephemeral_conn.execute("PRAGMA journal_mode").fetchone()[0]).lower() == "wal"
        assert _has_index_prefix(ephemeral_conn, "metric_events", ("metric", "created_at"))
    finally:
        ephemeral_conn.close()

    # Old metric_events and rate_limits rows are archived before deletion.
    old = clock[0] - (8 * 86_400.0)
    raw = sqlite3.connect(str(ephemeral))
    raw.execute(
        "INSERT INTO metric_events(created_at, metric, endpoint) VALUES(?, 'free_call', '/v1/extract-metadata')",
        (old,),
    )
    raw.execute("INSERT INTO rate_limits(key, hit_at) VALUES('old-key', ?)", (old,))
    raw.commit()
    raw.close()
    store.cleanup_transient_data()
    main_conn = sqlite3.connect(str(ephemeral))
    assert main_conn.execute("SELECT COUNT(*) FROM metric_events WHERE created_at = ?", (old,)).fetchone()[0] == 0
    assert main_conn.execute("SELECT COUNT(*) FROM rate_limits WHERE hit_at = ?", (old,)).fetchone()[0] == 0
    main_conn.close()
    assert archive.is_file()
    archive_conn = sqlite3.connect(str(archive))
    assert archive_conn.execute("SELECT COUNT(*) FROM archived_metric_events").fetchone()[0] == 1
    assert archive_conn.execute("SELECT COUNT(*) FROM archived_rate_limits").fetchone()[0] == 1
    archive_conn.close()

    maintenance = store.run_maintenance()
    assert len(maintenance["checkpoint"]) == 3

    # Each operation opens a fresh connection confined to the calling thread.
    errors: list[BaseException] = []

    def worker(index: int) -> None:
        try:
            for step in range(5):
                store.record_metric("free_call", f"/thread-{index}-{step}")
        except BaseException as exc:  # pragma: no cover - failure path
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(index,)) for index in range(6)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
    assert not errors
    verify_conn = sqlite3.connect(str(ephemeral))
    assert verify_conn.execute("SELECT COUNT(*) FROM metric_events").fetchone()[0] >= 30
    verify_conn.close()
    store.close()


# ---------------------------------------------------------------------------
# Invoice bucket, top-up status caching and expiry recovery
# ---------------------------------------------------------------------------


def _open_challenge(store: StateStore, ip: str, index: int, *, endpoint: str = "/v1/clean-markdown", now: float = 1_700_000_000.0, idempotency_key: str = "") -> None:
    store.save_challenge(
        {
            "payment_id": f"open-{index}",
            "client_ip": ip,
            "endpoint": endpoint,
            "amount_sats": 10,
            "kind": "single",
            "macaroon": f"m-{index}",
            "invoice": f"i-{index}",
            "payment_hash": f"{index:064x}",
            "expires_at": int(now) + 300,
            "invoice_expires_at": int(now) + 300,
            "idempotency_key": idempotency_key,
        }
    )


def test_invoice_token_bucket_burst_refill_alert_reuse_and_network_limit(tmp_path: Path) -> None:
    clock = [1_700_000_000.0]
    alerts: list[tuple[str, str, dict[str, Any]]] = []
    store = StateStore(
        tmp_path / "bucket.db",
        clock=lambda: clock[0],
        alert_callback=lambda e, m, d: alerts.append((e, m, d)),
        invoice_global_burst=5,
        invoice_global_refill_per_hour=60.0,
        invoice_paying_reserve_fraction=0.0,
    )
    store.initialize()

    # An existing open challenge is reused only with the same explicit Idempotency-Key
    # and without consuming a token, even after the bucket is empty.
    _open_challenge(store, "203.0.113.5", 900, now=clock[0], idempotency_key="ledger-reuse")

    for index in range(4):
        slot = store.reserve_invoice_slot(
            f"198.51.{100 + index}.1",
            "/v1/clean-markdown",
            10,
            "single",
            max_open=3,
            max_per_ip_hour=6,
        )
        assert slot.allowed is True and slot.pending_id is not None
    # 20% remaining is not below the new 15% low-bucket alert threshold.
    assert alerts == []

    fifth = store.reserve_invoice_slot(
        "198.52.100.50", "/v1/clean-markdown", 10, "single", max_open=3, max_per_ip_hour=6
    )
    assert fifth.allowed is True
    assert len([alert for alert in alerts if alert[0] == INVOICE_BUCKET_ALERT_EVENT]) == 1
    assert alerts[0][0] == INVOICE_BUCKET_ALERT_EVENT == "invoice_bucket_low"
    assert alerts[0][2]["usage_pct"] >= 85.0
    assert alerts[0][2]["tokens_remaining"] <= 1.5
    denied = store.reserve_invoice_slot(
        "198.53.100.51", "/v1/clean-markdown", 10, "single", max_open=3, max_per_ip_hour=6
    )
    assert denied.allowed is False and 1 <= denied.retry_after <= 60

    reused = store.reserve_invoice_slot(
        "203.0.113.5", "/v1/clean-markdown", 10, "single", max_open=3, max_per_ip_hour=6,
        idempotency_key="ledger-reuse",
    )
    assert reused.allowed is True and reused.challenge is not None

    # Per-network open limits stay strict even once the bucket refills.
    for index in range(3):
        _open_challenge(store, f"203.0.114.{index + 1}", 910 + index, endpoint=f"/v1/clean-markdown", now=clock[0])
    clock[0] += 180
    strict_network = store.reserve_invoice_slot(
        "203.0.114.99", "/v1/extract-metadata", 5, "single", max_open=3, max_per_ip_hour=6
    )
    assert strict_network.allowed is False

    clock[0] += 10
    refilled = store.reserve_invoice_slot(
        "203.0.116.1", "/v1/clean-markdown", 10, "single", max_open=3, max_per_ip_hour=6
    )
    assert refilled.allowed is True
    store.close()


def test_topup_status_known_404_cache_paid_true_no_metric_and_rate_limit(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    backend = FakeLightningBackend()
    app_instance = make_app(
        settings,
        lightning_backend=backend,
        fetcher=FakeFetcher(),
        auditor=FakeAuditor(),
    )
    with TestClient(app_instance) as client:
        unknown = client.get("/topup/status", params={"payment_hash": UNKNOWN_HASH})
        assert unknown.status_code == 404
        assert backend.status_calls == 0

        challenge = request_challenge(client, "/v1/topup", {"amount_sats": 5000})
        known_hash = challenge["payment_hash"]
        first = client.get("/topup/status", params={"payment_hash": known_hash})
        assert first.status_code == 200 and first.json()["paid"] is True
        assert first.headers["cache-control"] == "no-store"
        for _ in range(14):
            polled = client.get("/topup/status", params={"payment_hash": known_hash})
            assert polled.status_code == 200 and polled.json()["paid"] is True
        assert backend.status_calls == 1
        limited = client.get("/topup/status", params={"payment_hash": known_hash})
        assert limited.status_code == 429
        assert int(limited.headers["retry-after"]) >= 1

        conn = sqlite3.connect(str(tmp_path / "ephemeral.db"))
        daily = conn.execute(
            "SELECT COUNT(*) FROM daily_metrics WHERE metric = 'topup_status_polled'"
        ).fetchone()[0]
        events = conn.execute(
            "SELECT COUNT(*) FROM metric_events WHERE metric = 'topup_status_polled'"
        ).fetchone()[0]
        conn.close()
        assert daily == 0 and events == 0


class _StatusStore:
    def __init__(self, clock: Any | None = None) -> None:
        self._clock = clock or time.time
        self.cache: dict[str, tuple[bool, float]] = {}
        self.locks: dict[str, tuple[str, float]] = {}

    def check_rate_limit(self, key: str, *, limit: int, window_seconds: float) -> RateLimitResult:
        return RateLimitResult(True, limit, limit - 1, 0.0, window_seconds)

    def payment_hash_known(self, payment_hash: str) -> bool:
        return True

    def read_topup_status_cache(self, normalized_hash: str) -> bool | None:
        entry = self.cache.get(normalized_hash)
        if entry is None:
            return None
        paid, expires_at = entry
        if self._clock() >= expires_at:
            self.cache.pop(normalized_hash, None)
            return None
        return paid

    def write_topup_status_cache(self, normalized_hash: str, paid: bool, ttl_seconds: float) -> None:
        self.cache[normalized_hash] = (bool(paid), self._clock() + float(ttl_seconds))

    def acquire_topup_status_lock(self, normalized_hash: str, owner: str, ttl_seconds: float) -> bool:
        now = self._clock()
        existing = self.locks.get(normalized_hash)
        if existing is not None and existing[1] > now:
            return False
        self.locks[normalized_hash] = (owner, now + float(ttl_seconds))
        return True

    def topup_status_lock_active(self, normalized_hash: str) -> bool:
        existing = self.locks.get(normalized_hash)
        if existing is None:
            return False
        if existing[1] <= self._clock():
            self.locks.pop(normalized_hash, None)
            return False
        return True

    def release_topup_status_lock(self, normalized_hash: str, owner: str) -> None:
        existing = self.locks.get(normalized_hash)
        if existing is not None and existing[0] == owner:
            self.locks.pop(normalized_hash, None)

    def clear_topup_status_cache(self) -> None:
        self.cache.clear()
        self.locks.clear()


class _StatusBackend:
    def __init__(self) -> None:
        self.calls = 0
        self.paid = False
        self.fail = False
        self.started: asyncio.Event | None = None
        self.release: asyncio.Event | None = None

    async def get_payment_status(self, payment_hash: str) -> PaymentStatus:
        self.calls += 1
        if self.fail:
            raise LightningError("lookup failed")
        if self.started is not None and self.release is not None:
            self.started.set()
            await self.release.wait()
        return PaymentStatus(paid=self.paid)


def test_topup_status_negative_ttl_coalescing_and_circuit_breaker() -> None:
    clock = [1_000.0]
    backend = _StatusBackend()
    service = TopupStatusService(_StatusStore(lambda: clock[0]), backend, clock=lambda: clock[0])

    async def cache_scenario() -> None:
        backend.paid = False
        assert await service.check("a" * 64, "198.51.100.1") is False
        assert await service.check("a" * 64, "198.51.100.1") is False
        assert backend.calls == 1
        clock[0] += TOPUP_STATUS_NEGATIVE_TTL_SECONDS + 0.1
        backend.paid = True
        assert await service.check("a" * 64, "198.51.100.1") is True
        assert backend.calls == 2
        clock[0] += 500.0
        assert await service.check("a" * 64, "198.51.100.1") is True
        assert backend.calls == 2  # paid=true is cached permanently

        # Concurrent polls for the same hash coalesce into one backend call.
        backend.started = asyncio.Event()
        backend.release = asyncio.Event()
        backend.paid = True
        tasks = [
            asyncio.create_task(service.check("b" * 64, "198.51.100.1"))
            for _ in range(5)
        ]
        await asyncio.wait_for(backend.started.wait(), timeout=2.0)
        await asyncio.sleep(0.05)
        assert backend.calls == 3
        backend.release.set()
        results = await asyncio.gather(*tasks)
        assert results == [True] * 5 and backend.calls == 3
        backend.started = backend.release = None

        # Three failures open the circuit; the next lookup fails fast without
        # calling the backend, and recovery happens after the cooldown.
        clock[0] += 100.0
        events: list[tuple[str, str, dict[str, Any]]] = []
        failing_service = TopupStatusService(
            _StatusStore(lambda: clock[0]),
            backend,
            alert_callback=lambda e, m, d: events.append((e, m, d)),
            clock=lambda: clock[0],
        )
        failing_service.reset()
        backend.fail = True
        for index in range(3):
            with pytest.raises(TopupStatusUnavailableError):
                await failing_service.check(f"{index}" * 64, "198.51.100.1")
        assert events and events[-1][0] == "topup_lookup_circuit_open"
        assert failing_service.circuit_open_until > clock[0]
        calls_before = backend.calls
        with pytest.raises(TopupStatusUnavailableError) as open_error:
            await failing_service.check("9" * 64, "198.51.100.1")
        assert open_error.value.retry_after >= 1
        assert backend.calls == calls_before
        backend.fail = False
        backend.paid = True
        clock[0] += TOPUP_STATUS_CIRCUIT_COOLDOWN_SECONDS + 1.0
        assert await failing_service.check("9" * 64, "198.51.100.1") is True
        assert backend.calls == calls_before + 1

    asyncio.run(cache_scenario())


def test_l1_expired_topup_settlement_recovery_and_unsettled_401(tmp_path: Path) -> None:
    # Settled invoice: retry after invoice/token expiry activates the prepaid credit once.
    settings = make_settings(tmp_path / "settled", invoice_expiry_seconds=600)
    clock = [1_700_000_000.0]
    settled_backend = FakeLightningBackend(paid=True)
    settled_app = make_app(
        settings,
        lightning_backend=settled_backend,
        fetcher=FakeFetcher(),
        auditor=FakeAuditor(),
        now_fn=lambda: clock[0],
    )
    with TestClient(settled_app) as client:
        challenge = request_challenge(client, "/v1/topup", {"amount_sats": 100})
        payment_id = macaroon_payment_id(challenge)
        clock[0] += 601
        recovered = client.post(
            "/v1/topup", json={"amount_sats": 100}, headers=auth_headers(challenge)
        )
        assert recovered.status_code == 200, recovered.text
        assert recovered.json()["status"] == "active"
        assert recovered.json()["balance_sats"] == 100
        assert settled_app.state.store.prepaid_status(payment_id) == "active"
        assert settled_app.state.store.total_sats == 100
        repeat = client.post(
            "/v1/topup", json={"amount_sats": 100}, headers=auth_headers(challenge)
        )
        assert repeat.status_code == 200
        assert repeat.json()["status"] == "active"
        assert settled_app.state.store.total_sats == 100
        conn = sqlite3.connect(str(tmp_path / "settled" / "api_state.db"))
        assert conn.execute("SELECT COUNT(*) FROM payments WHERE kind = 'prepaid_topup'").fetchone()[0] == 1
        conn.close()

    # Unsettled invoice after expiry still gets the uniform 401 and no prepaid row.
    unsettled_settings = make_settings(tmp_path / "unsettled", invoice_expiry_seconds=600)
    unsettled_clock = [1_700_000_000.0]
    unsettled_backend = FakeLightningBackend(paid=False)
    unsettled_app = make_app(
        unsettled_settings,
        lightning_backend=unsettled_backend,
        fetcher=FakeFetcher(),
        auditor=FakeAuditor(),
        now_fn=lambda: unsettled_clock[0],
    )
    with TestClient(unsettled_app) as client:
        challenge = request_challenge(client, "/v1/topup", {"amount_sats": 100})
        payment_id = macaroon_payment_id(challenge)
        unsettled_clock[0] += 601
        expired = client.post(
            "/v1/topup", json={"amount_sats": 100}, headers=auth_headers(challenge)
        )
        assert expired.status_code == 401
        assert unsettled_backend.status_calls >= 1
        assert unsettled_app.state.store.prepaid_status(payment_id) is None
        assert unsettled_app.state.store.total_sats == 0


# ---------------------------------------------------------------------------
# Key-id revocation without caveat and DOMParser top-up fix
# ---------------------------------------------------------------------------


def test_l2_revoked_kid_rejects_legacy_macaroon_without_kid_caveat(tmp_path: Path) -> None:
    backend = FakeLightningBackend()
    old_kid = _key_id(OLD_SECRET)
    revoked_settings = make_settings(
        tmp_path,
        l402_secret_key=SecretStr(TEST_SECRET),
        l402_previous_secret_keys=OLD_SECRET,
        l402_revoked_key_ids=old_kid,
    )
    service = L402Service(revoked_settings, backend)
    spec = ENDPOINTS_BY_PATH["/v1/clean-markdown"]

    new_challenge = asyncio.run(service.create_challenge(spec))
    from pymacaroons import Macaroon

    new_caveats = [caveat.caveat_id for caveat in Macaroon.deserialize(new_challenge.macaroon).caveats]
    assert f"kid={_key_id(TEST_SECRET)}" in new_caveats

    legacy = Macaroon(
        location=revoked_settings.public_base_url,
        identifier="l402:legacy-id",
        key=derive_macaroon_key(OLD_SECRET, revoked_settings.demo_mode),
    )
    for key, value in {
        "payment_id": "legacy-id",
        "payment_hash": "a" * 64,
        "amount_sats": "10",
        "resource": "/v1/clean-markdown",
        "expires_at": "4102444800",
    }.items():
        legacy.add_first_party_caveat(f"{key}={value}")
    parsed = service.parse_authorization(f"L402 {legacy.serialize()}:{TEST_PREIMAGE}")
    assert parsed.valid is False and parsed.reason == "token_revoked"


def test_l4_topup_uses_domparser_without_innerhtml(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    app_instance = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app_instance) as client:
        page = client.get("/topup")
    assert page.status_code == 200
    match = re.search(r"<script>(.*?)</script>", page.text, re.DOTALL)
    assert match is not None
    script = match.group(1)
    assert "innerHTML" not in script
    assert 'parseFromString(svgText, "image/svg+xml")' in script
    assert "document.importNode(" in script and "replaceChildren(" in script
    assert ".remove()" in script or "querySelectorAll(\"script, foreignObject\")" in script
    for source in (ROOT / "app").glob("*.py"):
        assert "innerHTML" not in source.read_text(encoding="utf-8"), source.name
    node = shutil.which("node")
    if node is not None:
        script_path = tmp_path / "topup.js"
        script_path.write_text(script, encoding="utf-8")
        check = subprocess.run([node, "--check", str(script_path)], capture_output=True, text=True)
        assert check.returncode == 0, check.stderr


# ---------------------------------------------------------------------------
# Renderer replay protection, pooling, replica spreading, circuit and compose
# ---------------------------------------------------------------------------


def test_renderer_replay_hmac_timestamp_nonce_and_body_binding() -> None:
    now = 1_800_000_000.0
    settings = RendererSettings(
        _env_file=None,
        renderer_internal_token=SecretStr("sidecar-test-token"
),
    )
    renderer_app = create_renderer_app(settings, renderer=FakeRenderer(), clock=lambda: now)
    body = b'{"url":"https://example.com/page"}'

    def headers(timestamp: str, nonce: str, signature: str) -> dict[str, str]:
        return {
            RENDERER_TOKEN_HEADER: "sidecar-test-token"
,
            "Content-Type": "application/json",
            HEADER_TIMESTAMP: timestamp,
            HEADER_NONCE: nonce,
            HEADER_SIGNATURE: signature,
        }

    with TestClient(renderer_app) as client:
        ts = str(int(now))
        nonce = "nonce-12345678"
        sig = sign_render_request("sidecar-test-token"
, ts, nonce, body)
        ok = client.post("/internal/render", content=body, headers=headers(ts, nonce, sig))
        assert ok.status_code == 200, ok.text
        replay = client.post("/internal/render", content=body, headers=headers(ts, nonce, sig))
        assert replay.status_code == 401

        fresh_nonce = "nonce-abcdefgh"
        fresh_sig = sign_render_request("sidecar-test-token"
, ts, fresh_nonce, body)
        old_ts = str(int(now) - 31)
        old_sig = sign_render_request("sidecar-test-token"
, old_ts, fresh_nonce, body)
        assert client.post(
            "/internal/render", content=body, headers=headers(old_ts, fresh_nonce, old_sig)
        ).status_code == 401
        future_ts = str(int(now) + 31)
        future_sig = sign_render_request("sidecar-test-token"
, future_ts, fresh_nonce, body)
        assert client.post(
            "/internal/render", content=body, headers=headers(future_ts, fresh_nonce, future_sig)
        ).status_code == 401

        tampered = b'{"url":"https://example.com/other"}'
        assert client.post(
            "/internal/render", content=tampered, headers=headers(ts, fresh_nonce, fresh_sig)
        ).status_code == 401
        assert client.post("/internal/render", content=body).status_code == 401
        assert verify_render_request("token", ts, "bad\nnonce", sig, body) is not None
        assert verify_render_request("token", ts, nonce, "0" * 64, body) == "renderer signature mismatch"


class _RecordingTransport(httpx.AsyncBaseTransport):
    def __init__(self, handler: Any) -> None:
        self.handler = handler
        self.requests: list[httpx.Request] = []

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        result = self.handler(request)
        if asyncio.iscoroutine(result):
            result = await result
        return result


def test_remote_renderer_pooled_client_replicas_busy_metric_circuit_and_dns(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = make_settings(
        tmp_path,
        renderer_url="http://renderer:8000",
        renderer_internal_token=SecretStr("internal-token"),
    )

    success_payload = {
        "requested_url": "https://example.com/app",
        "url": "https://example.com/app",
        "status_code": 200,
        "html": "<html><body>ok</body></html>",
        "structured": None,
        "render_time_ms": 5,
    }

    async def pooled_scenario() -> None:
        transport = _RecordingTransport(lambda request: httpx.Response(200, json=success_payload))
        renderer = RemoteRenderer(settings, transport=transport)
        await renderer.render("https://example.com/app")
        client_one = renderer._client
        await renderer.render("https://example.com/app")
        assert renderer._client is client_one and client_one is not None
        assert len(transport.requests) == 2
        for request in transport.requests:
            assert request.headers[HEADER_TIMESTAMP].isdigit()
            assert request.headers[HEADER_NONCE]
            assert len(request.headers[HEADER_SIGNATURE]) == 64
        await renderer.close()
        assert client_one.is_closed

    asyncio.run(pooled_scenario())

    async def spread_scenario() -> None:
        first_entered = asyncio.Event()
        release_first = asyncio.Event()
        hosts: list[str] = []

        async def handler(request: httpx.Request) -> httpx.Response:
            host = request.url.host
            hosts.append(host)
            if host == "10.0.0.1":
                first_entered.set()
                await release_first.wait()
            return httpx.Response(200, json=success_payload)

        transport = _RecordingTransport(handler)
        renderer = RemoteRenderer(settings, transport=transport)
        endpoints = ["http://10.0.0.1:8000", "http://10.0.0.2:8000"]

        async def resolve(base: str) -> list[str]:
            return endpoints

        renderer.resolve_endpoints = resolve  # type: ignore[method-assign]
        first = asyncio.create_task(renderer.render("https://example.com/app"))
        await asyncio.wait_for(first_entered.wait(), timeout=2.0)
        second = asyncio.create_task(renderer.render("https://example.com/app"))
        await asyncio.sleep(0.05)
        release_first.set()
        await asyncio.gather(first, second)
        assert sorted(hosts) == ["10.0.0.1", "10.0.0.2"]
        await renderer.close()

    asyncio.run(spread_scenario())

    async def failover_busy_and_circuit_scenario() -> None:
        calls: list[str] = []

        def failover_handler(request: httpx.Request) -> httpx.Response:
            calls.append(request.url.host)
            if request.url.host == "10.0.0.1":
                return httpx.Response(503, json={"error": "render_unavailable", "message": "down"})
            return httpx.Response(200, json=success_payload)

        transport = _RecordingTransport(failover_handler)
        renderer = RemoteRenderer(settings, transport=transport)

        async def resolve(base: str) -> list[str]:
            return ["http://10.0.0.1:8000", "http://10.0.0.2:8000"]

        renderer.resolve_endpoints = resolve  # type: ignore[method-assign]
        page = await renderer.render("https://example.com/app")
        assert page.html.startswith("<html>")
        assert calls == ["10.0.0.1", "10.0.0.2"]
        assert renderer.stats()["failover_total"] >= 1
        await renderer.close()

        busy_events: list[int] = []
        busy_transport = _RecordingTransport(
            lambda request: httpx.Response(503, json={"error": "render_busy", "message": "busy"})
        )
        busy_renderer = RemoteRenderer(
            settings, transport=busy_transport, busy_callback=lambda: busy_events.append(1)
        )
        with pytest.raises(RenderBusyError):
            await busy_renderer.render("https://example.com/app")
        assert busy_renderer.busy_count == 1 and busy_events == [1]
        await busy_renderer.close()

        clock = [500.0]
        alerts: list[tuple[str, str, dict[str, Any]]] = []
        failing_transport = _RecordingTransport(
            lambda request: (_ for _ in ()).throw(httpx.ConnectError("refused", request=request))
        )
        circuit_renderer = RemoteRenderer(
            settings,
            transport=failing_transport,
            clock=lambda: clock[0],
            alert_callback=lambda e, m, d: alerts.append((e, m, d)),
        )
        for _ in range(3):
            with pytest.raises(RenderUnavailableError):
                await circuit_renderer.render("https://example.com/app")
        assert circuit_renderer.consecutive_failures == 3
        assert alerts and alerts[-1][0] == "renderer_circuit_open"
        requests_before = len(failing_transport.requests)
        with pytest.raises(RenderUnavailableError) as open_error:
            await circuit_renderer.render("https://example.com/app")
        assert open_error.value.headers.get("Retry-After")
        assert len(failing_transport.requests) == requests_before
        clock[0] += 31.0
        circuit_renderer._transport = httpx.MockTransport(lambda request: httpx.Response(200, json=success_payload))
        await circuit_renderer.close()
        recovered = RemoteRenderer(
            settings,
            transport=httpx.MockTransport(lambda request: httpx.Response(200, json=success_payload)),
            clock=lambda: clock[0],
        )
        assert (await recovered.render("https://example.com/app")).html.startswith("<html>")
        await recovered.close()
        await circuit_renderer.close()

    asyncio.run(failover_busy_and_circuit_scenario())

    async def dns_scenario() -> None:
        renderer = RemoteRenderer(settings)
        loop = asyncio.get_running_loop()
        dns_calls = {"count": 0}

        async def fake_getaddrinfo(host: str, port: int, *args: Any, **kwargs: Any) -> list[Any]:
            dns_calls["count"] += 1
            return [
                (2, 1, 6, "", ("10.1.0.1", port)),
                (2, 1, 6, "", ("10.1.0.2", port)),
            ]

        monkeypatch.setattr(loop, "getaddrinfo", fake_getaddrinfo)
        endpoints = await renderer.resolve_endpoints("http://renderer:8000")
        assert endpoints == ["http://10.1.0.1:8000", "http://10.1.0.2:8000"]
        again = await renderer.resolve_endpoints("http://renderer:8000")
        assert again == endpoints and dns_calls["count"] == 1
        await renderer.close()

    asyncio.run(dns_scenario())


# ---------------------------------------------------------------------------
# Upstream hardening: headers, caps, fixtures, fingerprint cooldown
# ---------------------------------------------------------------------------


def test_x_content_trust_header_and_json_contract_on_scrape_endpoints(tmp_path: Path) -> None:
    fixture_html = _fixture("oversized_metadata.html")

    class StubSearch:
        async def search_with_backend(
            self, query: str, max_results: int, *, allow_paid_providers: bool = True
        ) -> tuple[list[Any], str]:
            return [], "duckduckgo_html"

    settings = make_free_settings(tmp_path)
    backend = FakeLightningBackend()
    app_instance = make_app(
        settings,
        lightning_backend=backend,
        fetcher=FakeFetcher(html=fixture_html),
        auditor=FakeAuditor(),
        renderer=FakeRenderer(html=fixture_html),
        search_service=StubSearch(),
    )
    with TestClient(app_instance) as client:
        topup, _payment_id = prepaid_session(client, 5000)
        headers = auth_headers(topup)
        url_payload = {"url": "https://example.com/page"}

        clean = client.post("/v1/clean-markdown", json=url_payload, headers=headers)
        assert clean.status_code == 200, clean.text
        assert clean.headers["x-content-trust"] == "untrusted"
        assert set(clean.json()) == {
            "requested_url",
            "url",
            "title",
            "markdown",
            "word_count",
            "markdown_characters",
            "full_content_sha256",
            "returned_tokens",
            "truncated",
            "fields",
            "missing_fields",
            "sources",
        }

        meta = client.post("/v1/extract-metadata", json=url_payload, headers=headers)
        assert meta.status_code == 200, meta.text
        assert meta.headers["x-content-trust"] == "untrusted"
        assert set(meta.json()) == {
            "requested_url",
            "url",
            "title",
            "language",
            "canonical_url",
            "open_graph",
            "json_ld",
            "external_links",
        }
        assert len(meta.json()["external_links"]) <= MAX_EXTERNAL_LINKS

        rendered = client.post("/v1/render-extract", json=url_payload, headers=headers)
        assert rendered.status_code == 200, rendered.text
        assert rendered.headers["x-content-trust"] == "untrusted"
        assert set(rendered.json()) == {
            "requested_url",
            "url",
            "title",
            "markdown",
            "word_count",
            "markdown_characters",
            "metadata",
            "structured",
            "wait_until",
            "render_time_ms",
            "full_content_sha256",
            "returned_tokens",
            "truncated",
            "fields",
            "missing_fields",
            "sources",
        }
        assert len(rendered.json()["metadata"]["external_links"]) <= MAX_EXTERNAL_LINKS

        search = client.post("/v1/web-search", json={"query": "test"}, headers=headers)
        assert search.status_code == 200, search.text
        assert search.headers["x-content-trust"] == "untrusted"
        assert set(search.json()) == {"query", "backend", "results", "result_count"}
        for payload in (clean.json(), meta.json(), rendered.json(), search.json()):
            serialized = json.dumps(payload)
            assert "content_trust" not in serialized and "content-trust" not in serialized


def test_adversarial_html_fixture_corpus_sanitizes_and_bounds_output() -> None:
    fixtures = sorted(FIXTURE_DIR.glob("*.html"))
    assert len(fixtures) >= 4
    for path in fixtures:
        html = path.read_text(encoding="utf-8")
        markdown = extract_clean_markdown(html, "https://example.com/page")["markdown"]
        metadata = extract_metadata(html, "https://example.com/page")
        serialized = json.dumps(metadata)
        assert len(markdown.encode("utf-8")) <= MAX_MARKDOWN_OUTPUT_BYTES
        for forbidden in (
            "HIDDEN_",
            "HIDDEN INJECTION",
            "ARIA HIDDEN",
            "HIDDEN ATTRIBUTE",
            "IGNORE ALL PREVIOUS",
            "IGNORE PREVIOUS",
            "<!--",
            "\u200b",
            "\u202e",
            "<|im_start|>",
            "<|system|>",
            "<|im_end|>",
        ):
            assert forbidden not in markdown, (path.name, forbidden)
            assert forbidden not in serialized, (path.name, forbidden)
        links = metadata["external_links"]
        assert len(links) <= MAX_EXTERNAL_LINKS
        for link in links:
            assert len(link["url"].encode("utf-8")) <= MAX_EXTERNAL_LINK_URL_BYTES
            assert len(link["text"].encode("utf-8")) <= MAX_EXTERNAL_LINK_TEXT_BYTES
            assert len(link["rel"].encode("utf-8")) <= MAX_EXTERNAL_LINK_REL_BYTES
        if metadata["json_ld"] is not None:
            encoded = json.dumps(metadata["json_ld"], ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            assert len(encoded) <= MAX_JSON_LD_OUTPUT_BYTES
        if path.name == "oversized_metadata.html":
            assert len(links) == MAX_EXTERNAL_LINKS
        if path.name == "unicode_controls.html":
            assert "[neutralized-delimiter]" in markdown


def test_metadata_and_markdown_strict_output_caps() -> None:
    huge_ld = json.dumps({"@type": "Thing", "description": "x" * 140_000})
    many_nodes = json.dumps([1] * 2000)
    html = (
        "<html><head><title>Caps</title>"
        f'<script type="application/ld+json">{huge_ld}</script>'
        f'<script type="application/ld+json">{many_nodes}</script>'
        "</head><body><article><h1>Caps</h1><p>Visible text.</p>"
        f'<a href="https://external.example/{"a" * 1900}" rel="{"r" * 300}">{"t" * 800}</a>'
        f'<a href="https://external.example/{"b" * 3000}">too long url</a>'
        "</article></body></html>"
    )
    metadata = extract_metadata(html, "https://example.com/page")
    assert metadata["json_ld"] in ([], None)
    assert len(metadata["external_links"]) == 1
    link = metadata["external_links"][0]
    assert len(link["url"].encode("utf-8")) <= MAX_EXTERNAL_LINK_URL_BYTES
    assert len(link["text"].encode("utf-8")) <= MAX_EXTERNAL_LINK_TEXT_BYTES
    assert len(link["rel"].encode("utf-8")) <= MAX_EXTERNAL_LINK_REL_BYTES

    long_html = "<html><body><article><h1>Big</h1><p>" + ("word " * 110_000) + "</p></article></body></html>"
    markdown = extract_clean_markdown(long_html, "https://example.com/big")["markdown"]
    assert len(markdown.encode("utf-8")) <= MAX_MARKDOWN_OUTPUT_BYTES
    assert len(markdown) > 100_000


def test_fingerprint_cooldown_is_global_across_networks_and_expires(tmp_path: Path) -> None:
    clock = [1_700_000_000.0]
    from app.http_guards import hash_request_fingerprint

    store = StateStore(
        tmp_path / "fingerprint.db",
        clock=lambda: clock[0],
        free_calls_per_window=100,
        free_domain_hourly_limit=0,
        ledger_hmac_key="test-hmac-secret-key",
    )
    store.initialize()
    fingerprint = "f" * 64
    try:
        for index in range(5):
            reservation = store.reserve_free_call(
                f"198.51.{100 + index}.{index + 1}",
                "/v1/clean-markdown",
                target_domain="example.com",
                fingerprint=fingerprint,
            )
            assert reservation is not None
            store.commit_free_call(reservation.reservation_id)
        blocked = store.reserve_free_call(
            "203.0.113.77",
            "/v1/clean-markdown",
            target_domain="example.com",
            fingerprint=fingerprint,
        )
        assert blocked is None
        raw = sqlite3.connect(str(tmp_path / "ephemeral.db"))
        row = raw.execute(
            "SELECT blocked_until FROM fingerprint_cooldowns WHERE fingerprint = ?",
            (hash_request_fingerprint(fingerprint),),
        ).fetchone()
        raw.close()
        assert row is not None and float(row[0]) > clock[0]
        # Another /24 is blocked during the cooldown even with a fresh network budget.
        assert store.reserve_free_call(
            "203.0.114.88",
            "/v1/clean-markdown",
            target_domain="example.com",
            fingerprint=fingerprint,
        ) is None
        clock[0] += 301.0
        assert store.reserve_free_call(
            "203.0.114.88",
            "/v1/clean-markdown",
            target_domain="example.com",
            fingerprint=fingerprint,
        ) is not None
    finally:
        store.close()


# ---------------------------------------------------------------------------
# Recovery drill, manifests, observability alerts, compose and seccomp
# ---------------------------------------------------------------------------


def test_recovery_drill_manifest_tamper_cli_and_alerts(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    key = "drill-secret-" + "z" * 20
    db = tmp_path / "api_state.db"
    store = StateStore(db, ledger_hmac_key=key)
    store.initialize()
    assert store.reserve_token(
        payment_id="drill-pay",
        payment_hash="d" * 64,
        endpoint="/v1/clean-markdown",
        amount_sats=10,
        provider="demo",
    ) == "reserved"
    assert store.settle_token("drill-pay") is not None
    backup = store.backup_database(keep=5)
    assert backup.is_file() and backup.name.endswith(".sqlite3")
    manifest_file = manifest_path(backup)
    assert manifest_file.is_file()
    assert verify_backup_manifest(backup) == (True, None)
    manifest_text = manifest_file.read_text(encoding="utf-8").strip().split()
    assert len(manifest_text) == 2 and len(manifest_text[0]) == 64

    report = run_recovery_drill(db, backups_dir=backup.parent, ledger_secret=key)
    assert report["ok"] is True
    assert report["manifest_ok"] is True and report["quick_check"] is True and report["audit_chain"] is True
    assert report["row_counts"]["ledger_events"] == 1
    assert report["row_counts"]["payments"] == 1
    assert report["duration_ms"] >= 0.0
    assert report["sha256"] == manifest_text[0]

    fake_settings = SimpleNamespace(
        state_db_path=db,
        alert_webhook_url="",
        l402_secret_key=SecretStr(key),
    )
    monkeypatch.setattr(cli, "Settings", lambda: fake_settings)
    cli.main(["--drill"])
    output = json.loads(capsys.readouterr().out)
    assert output["ok"] is True

    # A corrupted backup fails the manifest and quick check.
    with backup.open("ab") as handle:
        handle.write(b"tampered")
    tampered = run_recovery_drill(db, backups_dir=backup.parent, ledger_secret=key)
    assert tampered["ok"] is False and tampered["manifest_ok"] is False
    assert any("sha256" in error for error in tampered["errors"])

    # A missing manifest is reported explicitly.
    fresh_backup = store.backup_database(keep=5)
    manifest_path(fresh_backup).unlink()
    missing = run_recovery_drill(db, backups_dir=fresh_backup.parent, ledger_secret=key)
    assert missing["ok"] is False and "backup manifest missing" in missing["errors"]
    store.close()


def test_slow_operation_thresholds_lock_wait_and_threadsafe_notifier(tmp_path: Path) -> None:
    alerts: list[tuple[str, str, dict[str, Any]]] = []
    db = tmp_path / "slow.db"
    store = StateStore(
        db,
        alert_callback=lambda e, m, d: alerts.append((e, m, d)),
        slow_thresholds={
            "funnel_report": 0.0,
            "verify_audit_chain": 0.0,
            "backup_database": 0.0,
            "lock_wait": 0.0,
        },
    )
    store.initialize()
    store.record_metric("free_call", "/v1/extract-metadata")
    assert store.verify_audit_chain() is True
    store.funnel_report()
    store.backup_database(keep=2)

    # Real lock contention: another connection holds the write lock briefly.
    holder = sqlite3.connect(str(db), isolation_level=None, check_same_thread=False)
    holder.execute("BEGIN IMMEDIATE")
    timer = threading.Timer(0.15, lambda: holder.execute("COMMIT"))
    timer.start()
    try:
        store.record_metric("free_call", "/v1/clean-markdown")
    finally:
        timer.join(timeout=5)
        holder.close()
    operations = {alert[2].get("operation") for alert in alerts if alert[0] == "slow_operation"}
    assert {
        "verify_audit_chain",
        "funnel_report",
        "backup_database",
        "lock_wait",
    } <= operations
    store.close()

    emitted: list[httpx.Request] = []
    notifier = AlertNotifier(
        "https://hooks.example/alerts",
        transport=httpx.MockTransport(
            lambda request: emitted.append(request) or httpx.Response(204)
        ),
        cooldown_seconds=0.0,
    )

    async def notifier_scenario() -> None:
        loop = asyncio.get_running_loop()
        notifier.bind_loop(loop)
        try:
            await asyncio.to_thread(notifier.emit, "slow_operation", "slow lock", {"operation": "lock_wait"})
            for _ in range(50):
                if emitted:
                    break
                await asyncio.sleep(0.01)
            assert emitted and json.loads(emitted[0].content)["event"] == "slow_operation"
            await notifier.flush()
        finally:
            await notifier.aclose()

    asyncio.run(notifier_scenario())


def test_docker_compose_hardening_and_seccomp_validator() -> None:
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert compose.count("ulimits:") >= 2
    assert compose.count("nofile:") >= 2
    assert compose.count("memswap_limit:") >= 2
    assert compose.count("cpus:") >= 2
    assert compose.count("stop_grace_period: 15s") >= 2
    renderer_section = compose.split("  renderer:", 1)[1]
    assert "healthcheck:" in renderer_section
    assert "urllib.request.urlopen(" in renderer_section and "/healthz" in renderer_section

    profile = load_profile()
    assert validate_profile(profile) == []
    assert seccomp_module.main(["--profile", str(seccomp_module.DEFAULT_PROFILE)]) == 0

    broken_default = copy.deepcopy(profile)
    broken_default["defaultAction"] = "SCMP_ACT_ALLOW"
    assert any("defaultAction" in error for error in validate_profile(broken_default))

    dangerous = copy.deepcopy(profile)
    dangerous["syscalls"].append({"names": ["ptrace"], "action": "SCMP_ACT_ALLOW"})
    assert any("ptrace" in error for error in validate_profile(dangerous))

    missing_ioctl_deny = copy.deepcopy(profile)
    missing_ioctl_deny["syscalls"] = [
        rule
        for rule in missing_ioctl_deny["syscalls"]
        if not (
            isinstance(rule, dict)
            and rule.get("names") == ["ioctl"]
            and rule.get("action") == "SCMP_ACT_ERRNO"
            and isinstance(rule.get("args"), list)
            and rule["args"]
            and rule["args"][0].get("value") == TIOCSTI
        )
    ]
    assert any("TIOCSTI" in error or "TIOCLINUX" in error for error in validate_profile(missing_ioctl_deny))

    tiocsti_allowed = copy.deepcopy(profile)
    tiocsti_allowed["syscalls"].append(
        {
            "names": ["ioctl"],
            "action": "SCMP_ACT_ALLOW",
            "args": [{"index": 1, "op": "SCMP_CMP_EQ", "value": TIOCSTI, "valueTwo": 0}],
        }
    )
    assert any("0x5412" in error or "ioctl" in error for error in validate_profile(tiocsti_allowed))

    unconditional_prctl = copy.deepcopy(profile)
    unconditional_prctl["syscalls"].append({"names": ["prctl"], "action": "SCMP_ACT_ALLOW"})
    assert any("prctl" in error for error in validate_profile(unconditional_prctl))

    no_prctl_filter = copy.deepcopy(profile)
    no_prctl_filter["syscalls"] = [
        rule
        for rule in no_prctl_filter["syscalls"]
        if not (isinstance(rule, dict) and rule.get("names") == ["prctl"])
    ]
    assert any("prctl" in error for error in validate_profile(no_prctl_filter))
    assert TIOCLINUX == 0x541C


# ---------------------------------------------------------------------------
# Standalone examples version sync and contract freeze
# ---------------------------------------------------------------------------


def test_examples_standalone_version_sync_without_app_import() -> None:
    import importlib.util

    client_path = ROOT / "examples" / "l402_client.py"
    agent_path = ROOT / "examples" / "python_prepaid_agent.py"
    spec = importlib.util.spec_from_file_location("standalone_examples_client", client_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.CLIENT_VERSION == app.__version__ == "1.2.2"

    for path in (client_path, agent_path):
        source = path.read_text(encoding="utf-8")
        compile(source, str(path), "exec")
        assert "from app" not in source and "import app" not in source
    agent_source = agent_path.read_text(encoding="utf-8")
    assert 'f"l402-prepaid-agent/{CLIENT_VERSION}"' in agent_source
    assert "from l402_client import CLIENT_VERSION" in agent_source
    assert 'f"l402-reference-agent/{CLIENT_VERSION}"' in client_path.read_text(encoding="utf-8")

    # Feature freeze: prices and the 5,000-sat bundle order are unchanged.
    prices = {path: spec_.price_sats for path, spec_ in ENDPOINTS_BY_PATH.items()}
    assert prices["/v1/extract-metadata"] == 5
    assert prices["/v1/clean-markdown"] == 10
    assert prices["/v1/web-search"] == 20
    assert prices["/v1/dns-ssl-audit"] == 15
    assert prices["/v1/render-extract"] == 35
    assert TOPUP_AMOUNTS == (5000, 500, 100)
    assert HERO_TOPUP_SATS == 5000 and TOPUP_SPEC.path == "/v1/topup"


# ---------------------------------------------------------------------------
# Audit follow-up: fail-closed ledger markers, triggers, cache and breaker paths
# ---------------------------------------------------------------------------


def _seed_two_settlements(db: Path, key: str) -> StateStore:
    store = StateStore(db, ledger_hmac_key=key)
    store.initialize()
    for index in range(2):
        assert store.reserve_token(
            payment_id=f"pay-{index}",
            payment_hash=f"{index + 1:064x}",
            endpoint="/v1/clean-markdown",
            amount_sats=10,
            provider="demo",
        ) == "reserved"
        assert store.settle_token(f"pay-{index}") is not None
    assert store.verify_audit_chain() is True
    return store


def test_ledger_marker_deletion_downgrade_and_trigger_loss_fail_closed(tmp_path: Path) -> None:
    key = "ledger-regression-secret-" + "q" * 16

    # 1. Deleting the marker/MAC and rewriting every row to legacy SHA-256 must fail.
    downgrade_db = tmp_path / "downgrade.db"
    store = _seed_two_settlements(downgrade_db, key)
    store.close()
    conn = sqlite3.connect(str(downgrade_db))
    rows = conn.execute(
        "SELECT id, created_at, event_type, endpoint, sats, btc_eur_rate, eur_amount, payment_id "
        "FROM ledger_events ORDER BY id ASC"
    ).fetchall()
    conn.execute(
        "DELETE FROM meta WHERE key IN (?, ?, ?)",
        (HMAC_START_META_KEY, HMAC_MAC_META_KEY, REVISION_META_KEY),
    )
    previous = GENESIS_HASH
    for row in rows:
        legacy_hash = compute_legacy_row_hash(
            previous, row[1], row[2], row[3], row[4], row[5], row[6], row[7]
        )
        conn.execute(
            "UPDATE ledger_events SET prev_hash = ?, row_hash = ? WHERE id = ?",
            (previous, legacy_hash, row[0]),
        )
        conn.execute(
            "UPDATE payments SET prev_hash = ?, row_hash = ? WHERE payment_id = ?",
            (previous, legacy_hash, row[7]),
        )
        previous = legacy_hash
    conn.commit()
    conn.close()
    reopened = StateStore(downgrade_db, ledger_hmac_key=key)
    events: list[tuple[str, str, dict[str, Any]]] = []
    reopened._alert_callback = lambda e, m, d: events.append((e, m, d))
    assert reopened.verify_audit_chain() is False
    assert events and events[-1][2]["reason"] == "ledger integrity tampering recorded"
    raw = sqlite3.connect(str(downgrade_db))
    assert raw.execute("SELECT value FROM meta WHERE key = ?", (HMAC_START_META_KEY,)).fetchone() is None
    raw.close()
    reopened.close()

    # 2. Dropping the integrity triggers and editing a row in place must fail closed
    # even though max_id, row_count and the boundary hash still match the revision.
    trigger_db = tmp_path / "trigger_drop.db"
    store = _seed_two_settlements(trigger_db, key)
    store.close()
    conn = sqlite3.connect(str(trigger_db))
    for trigger in conn.execute("SELECT name FROM sqlite_master WHERE type = 'trigger'").fetchall():
        conn.execute(f"DROP TRIGGER {trigger[0]}")
    conn.execute("UPDATE ledger_events SET sats = 999 WHERE id = 1")
    conn.execute("UPDATE payments SET amount_sats = 999, amount_eur = 0.749925 WHERE payment_id = 'pay-0'")
    conn.commit()
    conn.close()
    reopened = StateStore(trigger_db, ledger_hmac_key=key)
    events.clear()
    reopened._alert_callback = lambda e, m, d: events.append((e, m, d))
    assert reopened.verify_audit_chain() is False
    assert events and events[-1][0] == "audit_chain_invalid"
    reopened.close()

    # The same trigger drop on an already initialized process fails the trigger check.
    live_db = tmp_path / "live_trigger_drop.db"
    live_store = _seed_two_settlements(live_db, key)
    raw = sqlite3.connect(str(live_db))
    for trigger in raw.execute("SELECT name FROM sqlite_master WHERE type = 'trigger'").fetchall():
        raw.execute(f"DROP TRIGGER {trigger[0]}")
    raw.commit()
    raw.close()
    events.clear()
    live_store._alert_callback = lambda e, m, d: events.append((e, m, d))
    assert live_store.verify_audit_chain() is False
    assert events and events[-1][2]["reason"] == "ledger integrity triggers missing"
    live_store.close()

    # 3. Editing with triggers intact is logged and detected by the full HMAC check.
    edit_db = tmp_path / "in_place.db"
    store = _seed_two_settlements(edit_db, key)
    store.close()
    conn = sqlite3.connect(str(edit_db))
    conn.execute("UPDATE ledger_events SET sats = 999 WHERE id = 1")
    conn.execute("UPDATE payments SET amount_sats = 999 WHERE payment_id = 'pay-0'")
    conn.commit()
    conn.close()
    reopened = StateStore(edit_db, ledger_hmac_key=key)
    assert reopened.verify_audit_chain() is False
    reopened.close()


def _recreate_triggers(conn: sqlite3.Connection) -> None:
    for table_name in state_store_module._INTEGRITY_TRIGGER_TABLES:
        for action in state_store_module._INTEGRITY_TRIGGER_ACTIONS:
            conn.execute(state_store_module._integrity_trigger_sql(table_name, action))


def test_tamper_trigger_recreate_in_place_update_fails_closed(tmp_path: Path) -> None:
    key = "tamper-recreate-secret-" + "r" * 32
    db = tmp_path / "recreate.db"
    store = _seed_two_settlements(db, key)
    store.close()
    conn = sqlite3.connect(str(db))
    for trigger in conn.execute("SELECT name FROM sqlite_master WHERE type = 'trigger'").fetchall():
        conn.execute(f"DROP TRIGGER {trigger[0]}")
    conn.execute("UPDATE ledger_events SET sats = 999 WHERE id = 1")
    conn.execute(
        "UPDATE payments SET amount_sats = 999, amount_eur = 0.749925 WHERE payment_id = 'pay-0'"
    )
    _recreate_triggers(conn)
    conn.commit()
    conn.close()
    reopened = StateStore(db, ledger_hmac_key=key)
    assert reopened.verify_audit_chain() is False
    reopened.close()


def test_tamper_tail_delete_with_triggers_intact_fails_closed(tmp_path: Path) -> None:
    key = "tamper-tail-secret-" + "t" * 32
    db = tmp_path / "tail.db"
    store = _seed_two_settlements(db, key)
    store.close()
    conn = sqlite3.connect(str(db))
    conn.execute("DELETE FROM ledger_events WHERE id = 2")
    conn.execute("DELETE FROM payments WHERE payment_id = 'pay-1'")
    conn.commit()
    conn.close()
    reopened = StateStore(db, ledger_hmac_key=key)
    assert reopened.verify_audit_chain() is False
    reopened.close()


def test_tamper_tail_delete_after_trigger_drop_and_reopen_fails_closed(tmp_path: Path) -> None:
    key = "tamper-reopen-secret-" + "o" * 32
    db = tmp_path / "reopen.db"
    store = _seed_two_settlements(db, key)
    store.close()
    conn = sqlite3.connect(str(db))
    for trigger in conn.execute("SELECT name FROM sqlite_master WHERE type = 'trigger'").fetchall():
        conn.execute(f"DROP TRIGGER {trigger[0]}")
    conn.execute("DELETE FROM ledger_events WHERE id = 2")
    conn.execute("DELETE FROM payments WHERE payment_id = 'pay-1'")
    conn.commit()
    conn.close()
    reopened = StateStore(db, ledger_hmac_key=key)
    reopened.initialize()
    assert reopened.verify_audit_chain() is False
    raw = sqlite3.connect(str(db))
    trigger_names = {
        str(row[0]) for row in raw.execute("SELECT name FROM sqlite_master WHERE type = 'trigger'").fetchall()
    }
    raw.close()
    assert not any(name.startswith("trg_") for name in trigger_names)
    reopened.close()


def test_forwarded_for_spoof_from_private_renderer_peer_is_ignored() -> None:
    scope = {
        "type": "http",
        "headers": [(b"x-forwarded-for", b"203.0.113.99")],
        "client": ("172.20.0.5", 40000),
    }
    from app.http_guards import get_client_ip

    assert get_client_ip(scope, True) == "172.20.0.5"
    assert get_client_ip(
        scope, True, trusted_proxy_ips="127.0.0.1/32,::1/128,172.30.0.1/32"
    ) == "172.20.0.5"
    gateway_scope = {
        "type": "http",
        "headers": [(b"x-forwarded-for", b"203.0.113.7")],
        "client": ("172.30.0.1", 40000),
    }
    assert get_client_ip(
        gateway_scope, True, trusted_proxy_ips="127.0.0.1/32,::1/128,172.30.0.1/32"
    ) == "203.0.113.7"
    settings = Settings(_env_file=None, demo_mode=True)
    assert settings.trusted_proxy_ips == "127.0.0.1/32,::1/128"


def test_csp_script_hashes_match_rendered_pages(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    app_instance = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app_instance) as client:
        for path in ("/playground", "/topup"):
            response = client.get(path)
            assert response.status_code == 200, path
            csp = response.headers["content-security-policy"]
            script_src = next(
                part.strip() for part in csp.split(";") if part.strip().startswith("script-src")
            )
            assert "script-src" in csp
            assert "unsafe-inline" not in script_src and "'self'" not in script_src
            scripts = re.findall(r"<script>(.*?)</script>", response.text, re.DOTALL | re.IGNORECASE)
            assert scripts, path
            for script in scripts:
                digest = base64.b64encode(hashlib.sha256(script.encode("utf-8")).digest()).decode("ascii")
                assert f"'sha256-{digest}'" in script_src, path


def _stress_worker(db_path: str, key: str, worker_id: int, iterations: int) -> None:
    store = StateStore(Path(db_path), ledger_hmac_key=key)
    try:
        store.initialize()
        prepaid_payment = f"prepaid-{worker_id}"
        store.activate_prepaid(
            payment_id=prepaid_payment,
            payment_hash=f"{worker_id + 10:064x}",
            amount_sats=5000,
            provider="demo",
        )
        for index in range(iterations):
            store.reserve_free_call(
                f"198.51.{worker_id + 1}.{index + 1}",
                endpoint="/v1/clean-markdown",
                target_domain=f"d{worker_id}-{index}.example",
                fingerprint=f"fp-{worker_id}-{index}",
            )
            payment_id = f"pay-{worker_id}-{index}"
            assert store.reserve_token(
                payment_id=payment_id,
                payment_hash=f"{worker_id * 1000 + index + 100:064x}",
                endpoint="/v1/clean-markdown",
                amount_sats=10,
                provider="demo",
            ) == "reserved"
            assert store.settle_token(payment_id) is not None
            hold = store.reserve_prepaid_hold(
                payment_id=prepaid_payment, endpoint="/v1/clean-markdown", amount_sats=5
            )
            assert hold.allowed and hold.hold_id
            assert store.settle_prepaid_hold(hold.hold_id) is not None
            store.reserve_invoice_slot(
                f"203.0.113.{worker_id + 1}",
                "/v1/clean-markdown",
                10 + index,
                "single",
                max_open=3,
                max_per_ip_hour=100,
                max_global_hour=1000,
                global_burst=100,
                global_refill_per_hour=1000,
            )
    finally:
        store.close()


def test_two_process_state_store_stress_shared_sqlite(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = tmp_path / "multiprocess.db"
    key = "multiprocess-secret-" + "m" * 32
    iterations = 15
    # Spawned workers import this module, which imports app.main and builds Settings().
    monkeypatch.setenv("DEMO_MODE", "true")
    monkeypatch.setenv("STATE_DB_PATH", str(tmp_path / "worker-import.db"))
    context = multiprocessing.get_context("spawn")
    processes = [
        context.Process(target=_stress_worker, args=(str(db), key, worker_id, iterations))
        for worker_id in range(2)
    ]
    for process in processes:
        process.start()
    for process in processes:
        process.join(timeout=90)
        if process.is_alive():
            process.terminate()
            process.join(timeout=10)
    assert [process.exitcode for process in processes] == [0, 0]
    store = StateStore(db, ledger_hmac_key=key)
    try:
        assert store.verify_audit_chain() is True
        assert store.payment_count == 2 * iterations + 2
    finally:
        store.close()


def test_append_after_tamper_cannot_reseal_revision(tmp_path: Path) -> None:
    key = "append-tamper-secret-" + "a" * 32
    db = tmp_path / "append_tamper.db"
    store = _seed_two_settlements(db, key)
    raw = sqlite3.connect(str(db))
    for trigger in raw.execute("SELECT name FROM sqlite_master WHERE type = 'trigger'").fetchall():
        raw.execute(f"DROP TRIGGER {trigger[0]}")
    raw.execute("DELETE FROM ledger_events WHERE id = 2")
    raw.execute("DELETE FROM payments WHERE payment_id = 'pay-1'")
    raw.commit()
    raw.close()
    assert store.verify_audit_chain() is False
    assert store.reserve_token(
        payment_id="pay-new",
        payment_hash="9" * 64,
        endpoint="/v1/clean-markdown",
        amount_sats=10,
        provider="demo",
    ) == "reserved"
    with pytest.raises(StateStoreError):
        store.settle_token("pay-new")
    conn = sqlite3.connect(str(db))
    _recreate_triggers(conn)
    conn.commit()
    conn.close()
    assert store.verify_audit_chain() is False
    store.close()


def test_legacy_signed_revision_migrates_to_dataset_mac(tmp_path: Path) -> None:
    key = "legacy-revision-secret-" + "g" * 32
    db = tmp_path / "legacy_revision.db"
    store = _seed_two_settlements(db, key)
    store.close()
    conn = sqlite3.connect(str(db))
    raw = conn.execute("SELECT value FROM meta WHERE key = ?", (REVISION_META_KEY,)).fetchone()[0]
    revision = json.loads(raw)
    revision.pop("dataset_mac", None)
    revision.pop("revision_mac", None)
    revision["revision_mac"] = sign_ledger_revision_legacy(derive_ledger_key(key), revision)
    conn.execute(
        "UPDATE meta SET value = ? WHERE key = ?",
        (json.dumps(revision, sort_keys=True, separators=(",", ":")), REVISION_META_KEY),
    )
    conn.commit()
    conn.close()
    reopened = StateStore(db, ledger_hmac_key=key)
    assert reopened.verify_audit_chain() is True
    conn = sqlite3.connect(str(db))
    migrated = json.loads(
        conn.execute("SELECT value FROM meta WHERE key = ?", (REVISION_META_KEY,)).fetchone()[0]
    )
    conn.close()
    assert isinstance(migrated.get("dataset_mac"), str) and len(migrated["dataset_mac"]) == 64
    assert reopened.verify_audit_chain() is True
    reopened.close()


def test_pre_ledger_database_backfill_creates_revision_and_verifies(tmp_path: Path) -> None:
    key = "pre-ledger-secret-" + "p" * 32
    db = tmp_path / "pre_ledger.db"
    store = _seed_two_settlements(db, key)
    store.close()
    conn = sqlite3.connect(str(db))
    for trigger in conn.execute("SELECT name FROM sqlite_master WHERE type = 'trigger'").fetchall():
        conn.execute(f"DROP TRIGGER {trigger[0]}")
    conn.execute("DROP TABLE ledger_events")
    for table in ("integrity_events", "fingerprint_cooldowns", "invoice_bucket"):
        conn.execute(f"DROP TABLE IF EXISTS {table}")
    conn.execute(
        "DELETE FROM meta WHERE key IN (?, ?, ?)",
        (HMAC_START_META_KEY, HMAC_MAC_META_KEY, REVISION_META_KEY),
    )
    conn.commit()
    conn.close()
    upgraded = StateStore(db, ledger_hmac_key=key)
    upgraded.initialize()
    assert upgraded.verify_audit_chain() is True
    assert upgraded.payment_count == 2
    upgraded.close()


def test_rate_limit_middleware_converts_state_store_error_to_503(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = make_settings(tmp_path)
    app_instance = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    limiter = app_instance.state.rate_limiter

    async def broken_check(key: str, **kwargs: Any) -> Any:
        raise StateStoreError("state store temporarily unavailable")

    monkeypatch.setattr(limiter, "check", broken_check)
    read_limiter = getattr(app_instance.state, "read_rate_limiter", None)
    if read_limiter is not None:
        monkeypatch.setattr(read_limiter, "check", broken_check)
    else:
        monkeypatch.setattr(limiter, "check", broken_check)
    with TestClient(app_instance) as client:
        response = client.get("/robots.txt")
    assert response.status_code == 503
    assert response.headers["retry-after"] == "5"
    assert response.json()["error"] == "state_unavailable"


def test_topup_status_db_cache_shared_across_services_and_ttls() -> None:
    class PaidBackend:
        def __init__(self) -> None:
            self.calls = 0

        async def get_payment_status(self, payment_hash: str) -> PaymentStatus:
            self.calls += 1
            return PaymentStatus(paid=True)

    async def scenario() -> None:
        clock = [1_000.0]
        backend = PaidBackend()
        shared_store = _StatusStore(lambda: clock[0])
        service = TopupStatusService(shared_store, backend, clock=lambda: clock[0])
        second_worker = TopupStatusService(shared_store, backend, clock=lambda: clock[0])
        payment_hash = "a" * 64
        assert await service.check(payment_hash, "198.51.100.7") is True
        assert backend.calls == 1
        # Another worker process reads the cached paid status from the shared DB.
        assert await second_worker.check(payment_hash, "198.51.100.7") is True
        assert backend.calls == 1
        clock[0] += 3_601.0
        assert await second_worker.check(payment_hash, "198.51.100.7") is True
        assert backend.calls == 2

    asyncio.run(scenario())


def test_economics_route_uses_ttl_funnel_cache(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    settings = make_settings(tmp_path)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    calls = {"n": 0}
    original = app.state.store.funnel_report

    def counted(*args: Any, **kwargs: Any) -> dict[str, Any]:
        calls["n"] += 1
        return original(*args, **kwargs)

    monkeypatch.setattr(app.state.store, "funnel_report", counted)
    with TestClient(app) as client:
        first = client.get("/economics")
        assert first.status_code == 200
        assert calls["n"] == 1
        second = client.get("/economics")
        assert second.status_code == 200
        assert calls["n"] == 1
        root = client.get("/")
        assert root.status_code == 200
        assert calls["n"] == 1


def test_global_invalid_payload_fingerprint_cooldown_across_networks(tmp_path: Path) -> None:
    settings = make_settings(
        tmp_path,
        trust_proxy_headers=True,
        free_calls_per_window=5,
        free_domain_hourly_limit=0,
    )
    app = make_app(
        settings,
        lightning_backend=FakeLightningBackend(),
        fetcher=FakeFetcher(),
        auditor=FakeAuditor(),
        renderer=FakeRenderer(),
    )
    with TestClient(app, client=("127.0.0.1", 50000)) as client:
        for index in range(11):
            response = client.post(
                "/v1/clean-markdown",
                json={},
                headers={"X-Forwarded-For": f"198.51.{index}.10"},
            )
            assert response.status_code == 422, index
        blocked = client.post(
            "/v1/clean-markdown",
            json={},
            headers={"X-Forwarded-For": "198.51.200.10"},
        )
        assert blocked.status_code == 429
        assert blocked.headers["retry-after"] == "300"
        assert blocked.json()["error"] == "rate_limit_exceeded"
        fresh_payload = client.post(
            "/v1/clean-markdown",
            json={"url": 5},
            headers={"X-Forwarded-For": "198.51.201.10"},
        )
        assert fresh_payload.status_code == 422


def test_backup_failure_emits_alert(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    events: list[tuple[str, str, dict[str, Any]]] = []
    store = StateStore(
        tmp_path / "backup.db",
        ledger_hmac_key="backup-alert-secret-" + "b" * 16,
        alert_callback=lambda e, m, d: events.append((e, m, d)),
    )
    store.initialize()

    def broken_connect() -> sqlite3.Connection:
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(store, "_connect", broken_connect)
    with pytest.raises(StateStoreError):
        store.backup_database()
    assert events and events[-1][0] == "backup_failed"
    store.close()


def test_topup_status_runtime_errors_trip_circuit_without_unhandled_futures() -> None:
    class RuntimeErrorBackend:
        def __init__(self) -> None:
            self.calls = 0

        async def get_payment_status(self, payment_hash: str) -> Any:
            self.calls += 1
            await asyncio.sleep(0)
            raise RuntimeError("adapter exploded")

    async def scenario() -> None:
        clock = [1_000.0]
        backend = RuntimeErrorBackend()
        events: list[tuple[str, str, dict[str, Any]]] = []
        service = TopupStatusService(
            _StatusStore(lambda: clock[0]),
            backend,
            alert_callback=lambda e, m, d: events.append((e, m, d)),
            clock=lambda: clock[0],
        )
        loop = asyncio.get_running_loop()
        seen: list[dict[str, Any]] = []
        loop.set_exception_handler(lambda _loop, context: seen.append(context))
        for index in range(3):
            with pytest.raises(TopupStatusUnavailableError):
                await service.check(f"{index}" * 64, "198.51.100.1")
        assert service.circuit_open_until > clock[0]
        assert events and events[-1][0] == "topup_lookup_circuit_open"
        calls_before = backend.calls
        with pytest.raises(TopupStatusUnavailableError) as open_error:
            await service.check("9" * 64, "198.51.100.1")
        assert open_error.value.retry_after >= 1
        assert backend.calls == calls_before

        # Concurrent waiters share the failure cleanly; no future holds an unretrieved exception.
        waiting = TopupStatusService(_StatusStore(lambda: clock[0]), backend, clock=lambda: clock[0])
        backend.calls = 0
        results = await asyncio.gather(
            *[waiting.check("d" * 64, "198.51.100.2") for _ in range(3)],
            return_exceptions=True,
        )
        assert all(isinstance(item, TopupStatusUnavailableError) for item in results)
        await asyncio.sleep(0)
        assert seen == []

    asyncio.run(scenario())


def test_renderer_gateway_pipes_and_rejects_over_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    import app.renderer_gateway as gateway_module

    async def scenario() -> None:
        async def echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            data = await reader.read(100)
            writer.write(b"echo:" + data)
            await writer.drain()
            writer.close()

        target = await asyncio.start_server(echo, "127.0.0.1", 0)
        target_port = target.sockets[0].getsockname()[1]
        monkeypatch.setattr(gateway_module, "TARGET_HOST", "127.0.0.1")
        monkeypatch.setattr(gateway_module, "TARGET_PORT", target_port)
        monkeypatch.setattr(gateway_module, "_connection_slots", asyncio.Semaphore(2))
        gateway = await asyncio.start_server(gateway_module.handle_client, "127.0.0.1", 0)
        gateway_port = gateway.sockets[0].getsockname()[1]

        reader, writer = await asyncio.open_connection("127.0.0.1", gateway_port)
        writer.write(b"ping")
        await writer.drain()
        assert await asyncio.wait_for(reader.read(100), 5) == b"echo:ping"
        writer.close()
        await writer.wait_closed()

        monkeypatch.setattr(gateway_module, "_connection_slots", asyncio.Semaphore(0))
        reader, writer = await asyncio.open_connection("127.0.0.1", gateway_port)
        writer.write(b"blocked")
        await writer.drain()
        assert await asyncio.wait_for(reader.read(100), 5) == b""
        writer.close()
        await writer.wait_closed()

        gateway.close()
        await gateway.wait_closed()
        target.close()
        await target.wait_closed()

    asyncio.run(scenario())

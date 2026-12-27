"""Regression tests for v1.2.0 retention, privacy, wheel and prepaid/drill follow-ups."""

from __future__ import annotations

import logging
import os
import shutil
import sqlite3
import subprocess
import sys
import time
import venv
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier
from typing import Any

import pytest
from fastapi.testclient import TestClient

import app.discovery as discovery_module
import app.state_store_billing as billing_module
from app.config import Settings
from app.drill import (
    backup_sort_key,
    latest_backup,
    manifest_path,
    run_recovery_drill,
    verify_backup_manifest,
    write_backup_manifest,
)
from app.state_store import StateStore
from app.state_store_base import (
    ARCHIVE_RETENTION_SECONDS,
    IN_FLIGHT_TTL_SECONDS,
    METRIC_RETENTION_SECONDS,
    PENDING_INVOICE_TTL_SECONDS,
    RATE_LIMIT_RETENTION_SECONDS,
)
from test_suite import (
    FakeAuditor,
    FakeFetcher,
    auth_headers,
    make_app,
    make_settings,
    macaroon_payment_id,
    prepaid_session,
    request_challenge,
)

ROOT = Path(__file__).resolve().parents[1]
NOW = 1_700_000_000.0


def _insert_challenge(
    store: StateStore,
    payment_id: str,
    *,
    status: str,
    created_at: float,
    expires_at: int,
    kind: str = "single",
    client_ip: str = "198.51.100.23",
    network: str = "198.51.100.0/24",
) -> None:
    conn = sqlite3.connect(str(store._db_path))
    try:
        conn.execute(
            "INSERT INTO challenges(payment_id, client_ip, network, network_prefix, endpoint, "
            "amount_sats, kind, macaroon, invoice, payment_hash, expires_at, invoice_expires_at, "
            "provider, idempotency_key, created_at, status) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                payment_id,
                client_ip,
                network,
                "198.51.0.0/16",
                "/v1/clean-markdown",
                10,
                kind,
                "mac",
                "lnbc",
                "a" * 64,
                int(expires_at),
                int(created_at) + 300,
                "demo",
                "",
                created_at,
                status,
            ),
        )
        conn.commit()
    finally:
        conn.close()


def _insert_prepaid(
    store: StateStore,
    payment_id: str,
    *,
    expires_at: int,
    created_at: float,
    balance: int = 100,
) -> None:
    conn = sqlite3.connect(str(store._db_path))
    try:
        conn.execute(
            "INSERT INTO prepaid_macaroons(payment_id, payment_hash, amount_sats, balance_sats, "
            "provider, created_at, activated_at, expires_at) VALUES(?,?,?,?,?,?,?,?)",
            (payment_id, "b" * 64, balance, balance, "demo", created_at, created_at, int(expires_at)),
        )
        conn.commit()
    finally:
        conn.close()


def _insert_hold(store: StateStore, hold_id: str, payment_id: str, created_at: float) -> None:
    conn = sqlite3.connect(str(store._db_path))
    try:
        conn.execute(
            "INSERT INTO prepaid_holds(hold_id, payment_id, amount_sats, endpoint, created_at) "
            "VALUES(?,?,?,?,?)",
            (hold_id, payment_id, 5, "/v1/clean-markdown", created_at),
        )
        conn.commit()
    finally:
        conn.close()


def test_cleanup_deletes_pending_invoice_and_single_use_grace_boundaries(tmp_path: Path) -> None:
    clock = {"now": NOW}
    store = StateStore(tmp_path / "retention.db", clock=lambda: clock["now"])
    store.initialize()
    try:
        grace_expiry = int(NOW + 300 + 86_400)
        _insert_challenge(
            store, "pending-old", status="pending", created_at=NOW - PENDING_INVOICE_TTL_SECONDS, expires_at=grace_expiry
        )
        _insert_challenge(
            store, "pending-new", status="pending", created_at=NOW - PENDING_INVOICE_TTL_SECONDS + 0.5, expires_at=grace_expiry
        )
        # Exact single-use grace boundary: expires_at <= now is expired and removed.
        _insert_challenge(store, "single-boundary", status="open", created_at=NOW - 86_700, expires_at=int(NOW))
        _insert_challenge(store, "single-inside", status="open", created_at=NOW - 86_699, expires_at=int(NOW) + 1)
        _insert_challenge(
            store, "single-after-grace", status="open", created_at=NOW, expires_at=int(NOW + 300 + 86_400)
        )
        store.cleanup_transient_data()
        conn = sqlite3.connect(str(tmp_path / "retention.db"))
        try:
            ids = {row[0] for row in conn.execute("SELECT payment_id FROM challenges").fetchall()}
        finally:
            conn.close()
        assert "pending-old" not in ids
        assert "single-boundary" not in ids
        assert {"pending-new", "single-inside", "single-after-grace"} <= ids

        # One second later the kept boundary row is also gone.
        clock["now"] = NOW + 1.0
        store.cleanup_transient_data()
        conn = sqlite3.connect(str(tmp_path / "retention.db"))
        try:
            ids = {row[0] for row in conn.execute("SELECT payment_id FROM challenges").fetchall()}
        finally:
            conn.close()
        assert "single-inside" not in ids
        assert "single-after-grace" in ids
    finally:
        store.close()


def test_cleanup_deletes_expired_prepaid_macaroons_and_holds_at_boundary(tmp_path: Path) -> None:
    clock = {"now": NOW}
    store = StateStore(tmp_path / "prepaid_retention.db", clock=lambda: clock["now"])
    store.initialize()
    try:
        _insert_prepaid(store, "prepaid-expired", expires_at=int(NOW), created_at=NOW - 100)
        _insert_prepaid(store, "prepaid-valid", expires_at=int(NOW) + 1, created_at=NOW - 100)
        _insert_hold(store, "hold-expired", "prepaid-expired", NOW - 10)
        _insert_hold(store, "hold-valid", "prepaid-valid", NOW - 10)
        _insert_hold(store, "hold-old-valid", "prepaid-valid", NOW - IN_FLIGHT_TTL_SECONDS)
        store.cleanup_transient_data()
        conn = sqlite3.connect(str(tmp_path / "prepaid_retention.db"))
        try:
            macaroons = {row[0] for row in conn.execute("SELECT payment_id FROM prepaid_macaroons")}
            holds = {row[0] for row in conn.execute("SELECT hold_id FROM prepaid_holds")}
        finally:
            conn.close()
        assert macaroons == {"prepaid-valid"}
        assert holds == {"hold-valid"}

        clock["now"] = NOW + 1.0
        store.cleanup_transient_data()
        conn = sqlite3.connect(str(tmp_path / "prepaid_retention.db"))
        try:
            assert conn.execute("SELECT COUNT(*) FROM prepaid_macaroons").fetchone()[0] == 0
            assert conn.execute("SELECT COUNT(*) FROM prepaid_holds").fetchone()[0] == 0
        finally:
            conn.close()
    finally:
        store.close()


def test_actual_challenge_retention_matches_privacy_statement(tmp_path: Path) -> None:
    clock = {"now": NOW}
    settings = make_settings(tmp_path)
    app = make_app(
        settings,
        fetcher=FakeFetcher(),
        auditor=FakeAuditor(),
        now_fn=lambda: clock["now"],
    )
    payload = {"url": "https://example.com/article"}
    with TestClient(app, client=("198.51.100.23", 50000)) as client:
        single = request_challenge(client, "/v1/clean-markdown", payload)
        topup = request_challenge(client, "/v1/topup", {"amount_sats": 100})
        challenge_rows = {
            row[0]: row
            for row in sqlite3.connect(str(tmp_path / "api_state.db")).execute(
                "SELECT payment_id, expires_at, invoice_expires_at, kind, client_ip, network, network_prefix "
                "FROM challenges"
            )
        }
        single_row = challenge_rows[macaroon_payment_id(single)]
        topup_row = challenge_rows[macaroon_payment_id(topup)]
        assert single_row[2] - NOW == settings.invoice_expiry_seconds
        assert single_row[1] == single_row[2] + settings.single_use_token_grace_seconds
        assert single_row[1] == int(NOW + 300 + 86_400)
        assert topup_row[3] == "prepaid"
        assert topup_row[1] - int(NOW) == settings.prepaid_macaroon_expiry_seconds
        assert topup_row[4] == "198.51.100.23"  # IPv4 reuse key while open
        privacy = discovery_module.build_privacy(settings)
        retention = privacy["stored_fields"]["retention_seconds"]
        assert retention["pending_invoice_slot"] == int(PENDING_INVOICE_TTL_SECONDS)
        assert retention["invoice_expiry_seconds"] == settings.invoice_expiry_seconds
        assert retention["single_use_token_grace_seconds"] == settings.single_use_token_grace_seconds
        assert retention["single_use_token_total_seconds"] == (
            settings.invoice_expiry_seconds + settings.single_use_token_grace_seconds
        )
        assert retention["prepaid_macaroon_expiry_seconds"] == settings.prepaid_macaroon_expiry_seconds
        assert retention["free_tier_window_seconds"] == settings.free_tier_window_seconds
        assert retention["in_flight_hold_seconds"] == int(IN_FLIGHT_TTL_SECONDS)
        assert retention["metric_events_seconds"] == int(METRIC_RETENTION_SECONDS)
        assert retention["rate_limit_rows_seconds"] == int(RATE_LIMIT_RETENTION_SECONDS)
        assert retention["archive_seconds"] == int(ARCHIVE_RETENTION_SECONDS)
        assert retention["invalid_and_upstream_cooldown_rows_seconds"] == 3600
        assert "86400" in privacy["practices"][2]["text"]

        # Settlement scrubs the challenge network fields immediately.
        response = client.post("/v1/clean-markdown", json=payload, headers=auth_headers(single))
        assert response.status_code == 200
        row = sqlite3.connect(str(tmp_path / "api_state.db")).execute(
            "SELECT client_ip, network, network_prefix, status FROM challenges WHERE payment_id = ?",
            (macaroon_payment_id(single),),
        ).fetchone()
        assert row == ("", "198.51.100.0/24", "198.51.0.0/16", "consumed")

        html = client.get("/privacy", headers={"Accept": "text/html"})
        assert html.status_code == 200
        assert "300 seconden" in html.text and "24 uur" in html.text and "12 maanden" in html.text
    privacy_md = (ROOT / "PRIVACY.md").read_text(encoding="utf-8")
    for needle in ("300 seconds", "86,400 seconds", "12 months", "31,536,000 seconds", "Hashed keys", "SHA-256"):
        assert needle in privacy_md, needle


def test_rate_limit_and_invalid_request_rows_never_store_raw_ip(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "privacy.db", clock=lambda: NOW)
    store.initialize()
    try:
        store.record_invalid_request("198.51.100.77")
        store.record_error_query("198.51.100.77")
        state_conn = sqlite3.connect(str(tmp_path / "privacy.db"))
        ephemeral_conn = sqlite3.connect(str(tmp_path / "ephemeral.db"))
        try:
            invalid = ephemeral_conn.execute(
                "SELECT network, network_bucket FROM invalid_requests"
            ).fetchall()
            rate_keys = [
                row[0] for row in ephemeral_conn.execute("SELECT key FROM rate_limits").fetchall()
            ]
            dump = "\n".join(state_conn.iterdump()) + "\n" + "\n".join(ephemeral_conn.iterdump())
        finally:
            state_conn.close()
            ephemeral_conn.close()
        assert len(invalid) == 1
        assert invalid[0][1] == "198.51.100.0/24"
        assert invalid[0][0] != "198.51.100.77"
        assert len(invalid[0][0]) == 32
        assert rate_keys and all("198.51.100.77" not in key for key in rate_keys)
        assert any(key.startswith("error:") for key in rate_keys)
        # Scan every text value in both databases for the raw address.
        assert "198.51.100.77" not in dump
    finally:
        store.close()


def test_purge_archive_sqlite_error_logs_warning_without_name_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    assert billing_module.logger is logging.getLogger(billing_module.__name__)
    store = StateStore(tmp_path / "archive.db")
    store.initialize()
    try:

        def failing_purge(now: float) -> None:
            raise sqlite3.Error("archive disk I/O error")

        monkeypatch.setattr(store, "_purge_archive", failing_purge)
        with caplog.at_level(logging.WARNING, logger=billing_module.__name__):
            store.cleanup_transient_data()
        assert "Could not purge old archive records" in caplog.text
        assert "archive disk I/O error" in caplog.text
        # Cleanup still works after the failure.
        monkeypatch.undo()
        store.cleanup_transient_data()
    finally:
        store.close()


def test_prepaid_hold_missing_row_low_balance_and_expiry_race(tmp_path: Path) -> None:
    clock = {"now": NOW}
    store = StateStore(tmp_path / "prepaid.db", clock=lambda: clock["now"])
    store.initialize()
    try:
        assert store.reserve_prepaid_hold(
            payment_id="missing", endpoint="/v1/clean-markdown", amount_sats=5
        ).allowed is False
        assert store.settle_prepaid_hold("missing-hold") is None
        assert store.prepaid_balance("missing") is None
        store.activate_prepaid(
            payment_id="prepaid-1",
            payment_hash="c" * 64,
            amount_sats=10,
            provider="demo",
        )
        too_large = store.reserve_prepaid_hold(
            payment_id="prepaid-1", endpoint="/v1/clean-markdown", amount_sats=20
        )
        assert too_large.allowed is False and too_large.balance_sats == 10 and too_large.available_sats == 10
        first = store.reserve_prepaid_hold(
            payment_id="prepaid-1", endpoint="/v1/clean-markdown", amount_sats=6
        )
        assert first.allowed is True and first.hold_id
        second = store.reserve_prepaid_hold(
            payment_id="prepaid-1", endpoint="/v1/clean-markdown", amount_sats=6
        )
        assert second.allowed is False and second.available_sats == 4
        settled = store.settle_prepaid_hold(first.hold_id or "")
        assert settled is not None and settled.balance_sats == 4
        assert store.prepaid_balance("prepaid-1") == 4

        # Expiry race: hold reserved while valid, clock crosses expires_at before settlement.
        store.activate_prepaid(
            payment_id="prepaid-expiring",
            payment_hash="d" * 64,
            amount_sats=50,
            provider="demo",
            expires_at=int(NOW) + 10,
        )
        hold = store.reserve_prepaid_hold(
            payment_id="prepaid-expiring", endpoint="/v1/clean-markdown", amount_sats=10
        )
        assert hold.allowed is True and hold.hold_id
        clock["now"] = NOW + 10.0
        assert store.settle_prepaid_hold(hold.hold_id or "") is None
        assert store.prepaid_balance("prepaid-expiring") == 50
        assert store.prepaid_status("prepaid-expiring") == "expired"
        assert store.reserve_prepaid_hold(
            payment_id="prepaid-expiring", endpoint="/v1/clean-markdown", amount_sats=5
        ).allowed is False
        # Exact boundary on reserve is denied as well.
        conn = sqlite3.connect(str(tmp_path / "prepaid.db"))
        try:
            assert conn.execute(
                "SELECT COUNT(*) FROM prepaid_holds WHERE payment_id = 'prepaid-expiring'"
            ).fetchone()[0] == 0
            assert conn.execute(
                "SELECT COUNT(*) FROM prepaid_charges WHERE payment_id = 'prepaid-expiring'"
            ).fetchone()[0] == 0
        finally:
            conn.close()
    finally:
        store.close()


def test_concurrent_prepaid_hold_settlement_charges_once(tmp_path: Path) -> None:
    db = tmp_path / "prepaid_concurrent.db"
    clock = {"now": NOW}
    store = StateStore(db, clock=lambda: clock["now"])
    store.initialize()
    store.activate_prepaid(
        payment_id="prepaid-concurrent",
        payment_hash="e" * 64,
        amount_sats=100,
        provider="demo",
    )
    hold = store.reserve_prepaid_hold(
        payment_id="prepaid-concurrent", endpoint="/v1/clean-markdown", amount_sats=10
    )
    assert hold.allowed is True and hold.hold_id
    barrier = Barrier(2)

    def settle(index: int) -> Any:
        worker = StateStore(db, clock=lambda: clock["now"])
        try:
            barrier.wait(timeout=10)
            return worker.settle_prepaid_hold(hold.hold_id or "")
        finally:
            worker.close()

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(settle, range(2)))
    try:
        assert sum(result is not None for result in results) == 1
        assert store.prepaid_balance("prepaid-concurrent") == 90
        conn = sqlite3.connect(str(db))
        try:
            assert conn.execute(
                "SELECT COUNT(*) FROM prepaid_charges WHERE payment_id = 'prepaid-concurrent'"
            ).fetchone()[0] == 1
            assert conn.execute(
                "SELECT COUNT(*) FROM prepaid_holds WHERE payment_id = 'prepaid-concurrent'"
            ).fetchone()[0] == 0
            assert conn.execute(
                "SELECT COUNT(*) FROM ledger_events WHERE event_type = 'prepaid_charge'"
            ).fetchone()[0] == 1
        finally:
            conn.close()
    finally:
        store.close()


def test_backup_selection_uses_filename_timestamp_not_mtime(tmp_path: Path) -> None:
    backups = tmp_path / "backups"
    backups.mkdir()
    older = backups / "api_state-20261226T100000_000000Z.sqlite3"
    newer = backups / "api_state-20261226T110000_000000Z.sqlite3"
    older.write_bytes(b"older")
    newer.write_bytes(b"newer")
    now = time.time()
    os.utime(older, (now + 10_000, now + 10_000))
    os.utime(newer, (now - 10_000, now - 10_000))
    assert backup_sort_key(older) < backup_sort_key(newer)
    assert latest_backup(backups) == newer
    assert latest_backup(tmp_path / "missing") is None


def test_drill_selects_newest_by_filename_and_detects_ledger_tamper(tmp_path: Path) -> None:
    key = "drill-hardening-" + "k" * 20
    db = tmp_path / "api_state.db"
    store = StateStore(db, ledger_hmac_key=key, clock=lambda: NOW)
    store.initialize()
    assert store.reserve_token(
        payment_id="drill-hardening-pay",
        payment_hash="f" * 64,
        endpoint="/v1/clean-markdown",
        amount_sats=10,
        provider="demo",
    ) == "reserved"
    assert store.settle_token("drill-hardening-pay") is not None
    clean = store.backup_database(keep=5)
    store.close()
    backups = clean.parent
    assert verify_backup_manifest(clean) == (True, None)

    # A clean older backup with a future mtime must never beat the newer timestamp.
    older_clean = backups / "api_state-20200101T000000_000000Z.sqlite3"
    shutil.copy2(clean, older_clean)
    write_backup_manifest(older_clean)
    os.utime(older_clean, (time.time() + 50_000, time.time() + 50_000))

    report = run_recovery_drill(db, backups_dir=backups, ledger_secret=key)
    assert report["ok"] is True
    assert report["backup"] == str(clean)

    # Newer filename timestamp, old mtime, manifest recomputed after ledger content tamper.
    tampered = backups / "api_state-20991231T235959_000000Z.sqlite3"
    shutil.copy2(clean, tampered)
    conn = sqlite3.connect(str(tampered))
    try:
        conn.execute("DROP TRIGGER IF EXISTS ledger_events_no_update")
        conn.execute("DROP TRIGGER IF EXISTS ledger_events_no_delete")
        conn.execute("UPDATE ledger_events SET sats = 999999 WHERE event_type = 'single'")
        conn.commit()
    finally:
        conn.close()
    write_backup_manifest(tampered)
    assert verify_backup_manifest(tampered) == (True, None)
    os.utime(tampered, (time.time() - 50_000, time.time() - 50_000))
    assert latest_backup(backups) == tampered
    tampered_report = run_recovery_drill(db, backups_dir=backups, ledger_secret=key)
    assert tampered_report["backup"] == str(tampered)
    assert tampered_report["manifest_ok"] is True
    assert tampered_report["quick_check"] is True
    assert tampered_report["audit_chain"] is False
    assert tampered_report["ok"] is False
    assert tampered_report["errors"]
    assert manifest_path(tampered).is_file()


def test_wheel_installs_in_clean_venv_with_base_deps_and_entrypoint_help(tmp_path: Path) -> None:
    dist = tmp_path / "dist"
    result = subprocess.run(
        [sys.executable, "-m", "pip", "wheel", "--no-deps", str(ROOT), "-w", str(dist)],
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    wheels = list(dist.glob("satsforge_mcp-1.2.0-*.whl"))
    assert len(wheels) == 1
    env_dir = tmp_path / "clean_venv"
    venv.EnvBuilder(with_pip=True, system_site_packages=False, clear=True).create(env_dir)
    scripts = env_dir / ("Scripts" if os.name == "nt" else "bin")
    python = scripts / ("python.exe" if os.name == "nt" else "python")
    site_packages = next(env_dir.glob("Lib/site-packages" if os.name == "nt" else "lib/python*/site-packages"))
    install = subprocess.run(
        [str(python), "-m", "pip", "install", "--no-deps", "--no-index", str(wheels[0])],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert install.returncode == 0, install.stdout + install.stderr
    # Minimal stubs prove mcp_server imports without any server-only dependency.
    (site_packages / "httpx.py").write_text(
        "class _Any:\n    def __init__(self, *a, **k): pass\n"
        "def __getattr__(name): return _Any\n",
        encoding="utf-8",
    )
    mcp_dir = site_packages / "mcp" / "server" / "mcpserver"
    mcp_dir.mkdir(parents=True, exist_ok=True)
    (site_packages / "mcp" / "__init__.py").write_text("", encoding="utf-8")
    (site_packages / "mcp" / "server" / "__init__.py").write_text("", encoding="utf-8")
    (mcp_dir / "__init__.py").write_text(
        "class MCPServer:\n"
        "    def __init__(self, *a, **k): pass\n"
        "    def tool(self, *a, **k):\n"
        "        def deco(fn): return fn\n"
        "        return deco\n"
        "    def run(self, *a, **k): pass\n",
        encoding="utf-8",
    )
    (mcp_dir / "exceptions.py").write_text("class ToolError(Exception): pass\n", encoding="utf-8")
    check = subprocess.run(
        [
            str(python),
            "-c",
            "import importlib.util, mcp_server; "
            "assert importlib.util.find_spec('fastapi') is None; "
            "assert importlib.util.find_spec('playwright') is None; "
            "assert importlib.util.find_spec('pydantic_settings') is None; "
            "print('import-ok')",
        ],
        capture_output=True,
        text=True,
        timeout=60,
        cwd=str(tmp_path),
    )
    assert check.returncode == 0, check.stdout + check.stderr
    assert "import-ok" in check.stdout
    entry = scripts / ("satsforge-mcp.exe" if os.name == "nt" else "satsforge-mcp")
    assert entry.is_file(), list(scripts.iterdir())
    help_result = subprocess.run([str(entry), "--help"], capture_output=True, text=True, timeout=60, cwd=str(tmp_path))
    assert help_result.returncode == 0, help_result.stdout + help_result.stderr
    assert "Usage: satsforge-mcp" in help_result.stdout
    version_result = subprocess.run(
        [str(entry), "--version"], capture_output=True, text=True, timeout=60, cwd=str(tmp_path)
    )
    assert version_result.returncode == 0, version_result.stdout + version_result.stderr
    assert version_result.stdout.strip() == "1.2.0"
    del mcp_dir, site_packages
    _ = Settings  # keep config import explicit for version sync checks

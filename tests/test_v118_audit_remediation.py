"""v1.2.1 external audit remediation regression tests."""

from __future__ import annotations

import asyncio
import hashlib
import importlib.util
import re
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

import app.renderer as renderer_module
import mcp_server
from app.browser_proxy import SafeBrowserProxy
from app.catalog import ENDPOINTS_BY_PATH, MCP_UVX_COMMAND, MCP_UVX_GIT_COMMAND
from app.discovery import build_llms_full_txt, build_llms_txt
from app.errors import UpstreamTimeoutError
from app.l402 import L402Service
from app.lightning import DemoBackend
from app.main import create_app
from app.renderer import PlaywrightRenderer
from app.state_store import StateStore
from test_suite import (
    DDG_HTML,
    TEST_PREIMAGE,
    FakeAuditor,
    FakeFetcher,
    FakeLightningBackend,
    FakePlaywrightHarness,
    FakeRenderer,
    RoutingFetcher,
    auth_headers,
    db_rows,
    macaroon_payment_id,
    make_app,
    make_bolt11,
    make_free_settings,
    make_resolver,
    make_settings,
    request_challenge,
)

ROOT = Path(__file__).resolve().parent.parent


def _table_count(tmp_path: Path, table: str) -> int:
    for name in ("api_state.db", "ephemeral.db"):
        path = tmp_path / name
        if not path.exists():
            continue
        conn = sqlite3.connect(str(path))
        try:
            exists = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (table,)
            ).fetchone()
            if exists:
                return int(conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])
        finally:
            conn.close()
    return 0


# ---------------------------------------------------------------------------
# 1. Invoice quota exhaustion across /16 blocks
# ---------------------------------------------------------------------------


def test_slash16_prefix_caps_keep_the_global_invoice_pool_available(tmp_path: Path) -> None:
    clock = [1_700_000_000.0]
    db_path = tmp_path / "quota.db"
    settings = make_settings(tmp_path)
    assert settings.max_invoices_global_burst == 120
    assert settings.max_invoices_per_prefix_per_hour == 15
    assert settings.invoice_paying_reserve_percent == 20
    store = StateStore(
        db_path,
        15.0,
        fallback_btc_eur_rate=75_000.0,
        clock=lambda: clock[0],
        invoice_global_burst=settings.max_invoices_global_burst,
        invoice_global_refill_per_hour=settings.max_invoices_global_per_hour,
        invoice_paying_reserve_fraction=settings.invoice_paying_reserve_percent / 100.0,
    )
    store.initialize()
    now = int(clock[0])
    limits: dict[str, Any] = {
        "max_open": settings.max_open_invoices_per_ip,
        "max_open_network": settings.max_open_invoices_per_network,
        "max_per_ip_hour": settings.max_invoices_per_ip_per_hour,
        "max_global_hour": settings.max_invoices_global_per_hour,
        "global_burst": settings.max_invoices_global_burst,
        "global_refill_per_hour": settings.max_invoices_global_per_hour,
        "max_open_prefix": settings.max_open_invoices_per_prefix,
        "max_prefix_per_hour": settings.max_invoices_per_prefix_per_hour,
        "paying_reserve_fraction": settings.invoice_paying_reserve_percent / 100.0,
    }
    counter = 0

    def issue(ip: str) -> Any:
        nonlocal counter
        counter += 1
        slot = store.reserve_invoice_slot(
            ip, "/v1/clean-markdown", 10, "single", **limits
        )
        assert slot.allowed and slot.pending_id
        saved = store.save_challenge(
            {
                "payment_id": f"audit-{counter}",
                "client_ip": ip,
                "endpoint": "/v1/clean-markdown",
                "amount_sats": 10,
                "kind": "single",
                "macaroon": f"m{counter}",
                "invoice": f"lnbc1audit{counter}",
                "payment_hash": hashlib.sha256(f"audit-{counter}".encode()).hexdigest(),
                "expires_at": now + 90_000,
                "invoice_expires_at": now + 300,
                "provider": "fake",
            },
            pending_id=slot.pending_id,
            **limits,
        )
        assert saved is True
        return slot

    try:
        for block in range(18, 22):
            for host in range(12):
                issue(f"198.{block}.{host}.1")
            denied_open = store.reserve_invoice_slot(
                f"198.{block}.12.1", "/v1/clean-markdown", 10, "single", **limits
            )
            assert denied_open.allowed is False and denied_open.retry_after >= 1
            with sqlite3.connect(str(db_path)) as conn:
                conn.execute(
                    "UPDATE challenges SET status = 'consumed', invoice_expires_at = 1 "
                    "WHERE network_prefix = ?",
                    (f"198.{block}.0.0/16",),
                )
                conn.commit()
            for host in range(12, 15):
                issue(f"198.{block}.{host}.1")
            denied_hour = store.reserve_invoice_slot(
                f"198.{block}.15.1", "/v1/clean-markdown", 10, "single", **limits
            )
            assert denied_hour.allowed is False and denied_hour.retry_after >= 1

        with sqlite3.connect(str(db_path)) as conn:
            tokens = float(conn.execute("SELECT tokens FROM invoice_bucket WHERE id = 1").fetchone()[0])
        assert tokens == 60.0
        fresh = store.reserve_invoice_slot(
            "203.0.113.5", "/v1/clean-markdown", 10, "single", **limits
        )
        assert fresh.allowed is True and fresh.pending_id
        with sqlite3.connect(str(db_path)) as conn:
            after_fresh = float(conn.execute("SELECT tokens FROM invoice_bucket WHERE id = 1").fetchone()[0])
        assert after_fresh == 59.0
        assert after_fresh >= 1.0 + settings.invoice_paying_reserve_percent / 100.0 * settings.max_invoices_global_burst
    finally:
        store.close()


# ---------------------------------------------------------------------------
# 2. /topup/status disk safety and archive.sqlite3 retention
# ---------------------------------------------------------------------------


def test_topup_status_unknown_hash_is_read_only_and_per_ip_limited(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, free_calls_per_window=0)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    unknown = "ab" * 32
    with TestClient(app) as client:
        first = client.get("/topup/status", params={"payment_hash": unknown})
        assert first.status_code == 404
        assert _table_count(tmp_path, "topup_status_cache") == 0
        assert _table_count(tmp_path, "topup_locks") == 0
        hash_keys = db_rows(
            tmp_path,
            "SELECT key FROM rate_limits WHERE key LIKE ?",
            (f"%{unknown}%",),
        )
        assert hash_keys == []
        keys = [row["key"] for row in db_rows(tmp_path, "SELECT key FROM rate_limits")]
        assert keys and all(key.startswith("topup_status:ip:") for key in keys)
        for _ in range(29):
            assert client.get("/topup/status", params={"payment_hash": unknown}).status_code == 404
        limited = client.get("/topup/status", params={"payment_hash": unknown})
        assert limited.status_code == 429
        assert int(limited.headers["retry-after"]) >= 1


def test_topup_status_known_hash_enforces_per_hash_bucket(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, free_calls_per_window=0)
    backend = FakeLightningBackend()
    app = make_app(
        settings,
        lightning_backend=backend,
        fetcher=FakeFetcher(),
        auditor=FakeAuditor(),
    )
    with TestClient(app) as client:
        challenge = request_challenge(client, "/v1/topup", {"amount_sats": 100})
        payment_hash = challenge["payment_hash"]
        for _ in range(15):
            response = client.get("/topup/status", params={"payment_hash": payment_hash})
            assert response.status_code == 200, response.text
        limited = client.get("/topup/status", params={"payment_hash": payment_hash})
        assert limited.status_code == 429
        assert int(limited.headers["retry-after"]) >= 1


def test_topup_status_per_ip_bucket_uses_ipv6_slash64(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, free_calls_per_window=0)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    unknown = "cd" * 32
    with TestClient(app, client=("2001:db8:1:1::1", 50000)) as client:
        for _ in range(30):
            assert client.get("/topup/status", params={"payment_hash": unknown}).status_code == 404
        assert client.get("/topup/status", params={"payment_hash": unknown}).status_code == 429
        keys = [
            row["key"]
            for row in db_rows(
                tmp_path,
                "SELECT key FROM rate_limits WHERE key LIKE 'topup_status:ip:%'",
            )
        ]
        from app.http_guards import hash_client_identifier

        assert set(keys) == {f"topup_status:ip:{hash_client_identifier('2001:db8:1:1::/64')}"}
        assert all("2001:db8:1:1" not in key for key in keys)
        other = TestClient(app, client=("2001:db8:1:2::1", 50000))
        try:
            assert other.get("/topup/status", params={"payment_hash": unknown}).status_code == 404
        finally:
            other.close()


def test_archive_retention_purges_records_older_than_thirty_days(tmp_path: Path) -> None:
    clock = [2_000_000_000.0]
    now = clock[0]
    old = now - 31 * 86_400
    fresh = now - 10 * 86_400
    archive_path = tmp_path / "archive.sqlite3"
    with sqlite3.connect(str(archive_path)) as archive:
        archive.execute(
            "CREATE TABLE archived_metric_events (id INTEGER PRIMARY KEY AUTOINCREMENT, "
            "created_at REAL NOT NULL, metric TEXT NOT NULL, endpoint TEXT NOT NULL, archived_at REAL NOT NULL)"
        )
        archive.execute(
            "CREATE TABLE archived_rate_limits (id INTEGER PRIMARY KEY AUTOINCREMENT, "
            "key TEXT NOT NULL, hit_at REAL NOT NULL, archived_at REAL NOT NULL)"
        )
        archive.executemany(
            "INSERT INTO archived_metric_events(created_at, metric, endpoint, archived_at) VALUES(?, ?, ?, ?)",
            [
                (old, "m-old", "/v1/clean-markdown", old),
                (fresh, "m-fresh", "/v1/clean-markdown", fresh),
            ],
        )
        archive.executemany(
            "INSERT INTO archived_rate_limits(key, hit_at, archived_at) VALUES(?, ?, ?)",
            [("old-key", old, old), ("fresh-key", fresh, fresh)],
        )
        archive.commit()

    store = StateStore(
        tmp_path / "api_state.db",
        15.0,
        fallback_btc_eur_rate=75_000.0,
        clock=lambda: clock[0],
    )
    store.initialize()
    try:
        store.run_maintenance()
    finally:
        store.close()

    with sqlite3.connect(str(archive_path)) as archive:
        metrics = [row[0] for row in archive.execute("SELECT metric FROM archived_metric_events")]
        rate_keys = [row[0] for row in archive.execute("SELECT key FROM archived_rate_limits")]
    assert metrics == ["m-fresh"]
    assert rate_keys == ["fresh-key"]


# ---------------------------------------------------------------------------
# 3. Paid single-use token grace and 5xx retry safety
# ---------------------------------------------------------------------------


def test_single_use_token_survives_invoice_expiry_and_upstream_5xx(tmp_path: Path) -> None:
    clock = [datetime(2026, 12, 25, 12, 0, tzinfo=timezone.utc).timestamp()]
    settings = make_settings(tmp_path, invoice_expiry_seconds=300)
    fetcher = FakeFetcher(error=UpstreamTimeoutError("upstream slow"))
    app = make_app(
        settings, fetcher=fetcher, auditor=FakeAuditor(), now_fn=lambda: clock[0]
    )
    payload = {"url": "https://example.com/article"}
    with TestClient(app) as client:
        challenge = request_challenge(client, "/v1/clean-markdown", payload)
        assert challenge["token_expires_in_seconds"] >= 86_400
        assert challenge["token_expires_in_seconds"] > challenge["expires_in_seconds"]
        assert challenge["expires_at"] != challenge["token_expires_at"]
        headers = auth_headers(challenge)

        failed = client.post("/v1/clean-markdown", json=payload, headers=headers)
        assert failed.status_code == 504
        assert app.state.store.total_sats == 0
        assert app.state.store.payment_count == 0

        clock[0] += 301
        fetcher.error = None
        retried = client.post("/v1/clean-markdown", json=payload, headers=headers)
        assert retried.status_code == 200, retried.text
        assert retried.headers["x-l402-paid-sats"] == "10"
        assert app.state.store.total_sats == 10


async def test_l402_service_single_use_token_grace_is_at_least_24_hours(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, invoice_expiry_seconds=300)
    clock = [1_700_000_000.0]
    service = L402Service(settings, DemoBackend(TEST_PREIMAGE), now_fn=lambda: clock[0])
    challenge = await service.create_challenge(ENDPOINTS_BY_PATH["/v1/clean-markdown"])
    assert challenge.invoice_expires_at == 1_700_000_300
    assert challenge.expires_at == 1_700_086_700
    clock[0] += 300
    parsed = service.parse_authorization(f"L402 {challenge.macaroon}:{TEST_PREIMAGE}")
    assert parsed.valid is True
    assert (await service.check_settlement(parsed)).ok is True
    clock[0] += 86_401
    expired = service.parse_authorization(f"L402 {challenge.macaroon}:{TEST_PREIMAGE}")
    assert expired.valid is False and expired.reason == "token_expired"


# ---------------------------------------------------------------------------
# 4. Idempotent invoice reuse only with an explicit header
# ---------------------------------------------------------------------------


def test_parallel_requests_get_distinct_invoices_unless_idempotency_key(tmp_path: Path) -> None:
    settings = make_settings(
        tmp_path,
        free_calls_per_window=0,
        max_open_invoices_per_ip=5,
        max_open_invoices_per_network=5,
    )
    backend = FakeLightningBackend()
    app = make_app(
        settings,
        lightning_backend=backend,
        fetcher=FakeFetcher(),
        auditor=FakeAuditor(),
    )
    payload = {"url": "https://example.com/article"}
    with TestClient(app) as client:
        first = client.post("/v1/clean-markdown", json=payload)
        second = client.post("/v1/clean-markdown", json=payload)
        assert first.status_code == 402 and second.status_code == 402
        first_id = macaroon_payment_id(first.json())
        second_id = macaroon_payment_id(second.json())
        assert first_id != second_id
        assert first.json()["macaroon"] != second.json()["macaroon"]
        assert first.json()["token_expires_at"] != first.json()["expires_at"]
        rows = db_rows(tmp_path, "SELECT payment_id FROM challenges")
        assert {row["payment_id"] for row in rows} == {first_id, second_id}

        key = "agent-run-1"
        key_headers = {"Idempotency-Key": key}
        third = client.post("/v1/clean-markdown", json=payload, headers=key_headers)
        fourth = client.post("/v1/clean-markdown", json=payload, headers=key_headers)
        assert third.status_code == 402 and fourth.status_code == 402
        assert third.json()["macaroon"] == fourth.json()["macaroon"]
        assert third.headers["idempotency-key"] == key
        assert fourth.headers["idempotency-key"] == key
        third_id = macaroon_payment_id(third.json())
        assert third_id not in {first_id, second_id}
        rows = db_rows(tmp_path, "SELECT payment_id, idempotency_key FROM challenges")
        assert len(rows) == 3
        assert [row["payment_id"] for row in rows if row["idempotency_key"] == key] == [third_id]

        invalid = client.post(
            "/v1/clean-markdown", json=payload, headers={"Idempotency-Key": "bad key!"}
        )
        assert invalid.status_code == 400
        assert invalid.json()["error"] == "invalid_idempotency_key"
        assert len(db_rows(tmp_path, "SELECT payment_id FROM challenges")) == 3


# ---------------------------------------------------------------------------
# 5. Successful-only paid limits and per-IP error budget
# ---------------------------------------------------------------------------


def test_failed_paid_search_calls_do_not_consume_daily_cap(tmp_path: Path) -> None:
    settings = make_settings(
        tmp_path,
        free_calls_per_window=0,
        paid_web_search_daily_cap=2,
        max_open_invoices_per_ip=5,
        max_open_invoices_per_network=5,
    )
    fetcher = FakeFetcher(html=DDG_HTML)
    app = make_app(settings, fetcher=fetcher, auditor=FakeAuditor())
    payload = {"query": "bitcoin lightning l402", "max_results": 2}
    with TestClient(app) as client:
        first_challenge = request_challenge(client, "/v1/web-search", payload)
        second_challenge = request_challenge(client, "/v1/web-search", payload)
        third_challenge = request_challenge(client, "/v1/web-search", payload)

        ok_first = client.post(
            "/v1/web-search", json=payload, headers=auth_headers(first_challenge)
        )
        assert ok_first.status_code == 200

        fetcher.error = UpstreamTimeoutError("slow search")
        for _ in range(3):
            failed = client.post(
                "/v1/web-search", json=payload, headers=auth_headers(second_challenge)
            )
            assert failed.status_code == 504
        fetcher.error = None
        ok_second = client.post(
            "/v1/web-search", json=payload, headers=auth_headers(second_challenge)
        )
        assert ok_second.status_code == 200, ok_second.text

        blocked = client.post(
            "/v1/web-search", json=payload, headers=auth_headers(third_challenge)
        )
        assert blocked.status_code == 429
        assert blocked.json()["error"] == "paid_web_search_cap_reached"
        assert app.state.store.total_sats == 40
        assert db_rows(
            tmp_path,
            "SELECT COUNT(*) AS n FROM rate_limits WHERE key = 'paid:web_search'",
        ) == [{"n": 2}]


def test_error_rate_limit_exempts_topup_routes_and_covers_a2a(tmp_path: Path) -> None:
    settings = make_settings(
        tmp_path,
        free_calls_per_window=0,
        error_rate_limit_requests=2,
        error_rate_limit_window_seconds=60,
    )
    backend = FakeLightningBackend()
    backend.fail_create = True
    app = make_app(
        settings,
        lightning_backend=backend,
        fetcher=FakeFetcher(),
        auditor=FakeAuditor(),
    )
    with TestClient(app) as client:
        for _ in range(4):
            failed_topup = client.post("/v1/topup", json={"amount_sats": 5000})
            assert failed_topup.status_code == 503, failed_topup.text
        assert db_rows(
            tmp_path, "SELECT COUNT(*) AS n FROM rate_limits WHERE key LIKE 'error:%'"
        ) == [{"n": 0}]
        backend.fail_create = False
        for _ in range(2):
            app.state.store.record_error_query("testclient")
        blocked = client.post(
            "/v1/clean-markdown", json={"url": "https://example.com/article"}
        )
        assert blocked.status_code == 429
        assert blocked.json()["message"] == "Too many failed queries from this IP address. Retry later."
        a2a = client.post(
            "/a2a",
            json={"jsonrpc": "2.0", "id": "1", "method": "message/send", "params": {}},
        )
        assert a2a.status_code == 429
        assert a2a.json()["error"] == "rate_limit_exceeded"
        topup = client.post("/v1/topup", json={"amount_sats": 5000})
        assert topup.status_code == 402
        balance = client.post(
            "/v1/prepaid/balance", headers={"Authorization": "L402 invalid"}
        )
        assert balance.status_code == 401


def test_error_rate_limit_throttles_repeated_failing_queries(tmp_path: Path) -> None:
    settings = make_free_settings(
        tmp_path,
        free_calls_per_window=5,
        free_domain_hourly_limit=0,
        error_rate_limit_requests=3,
        error_rate_limit_window_seconds=60,
    )
    fetcher = FakeFetcher(error=UpstreamTimeoutError("slow"))
    app = make_app(settings, fetcher=fetcher, auditor=FakeAuditor())
    payload = {"url": "https://example.com/article"}
    with TestClient(app) as client:
        for _ in range(3):
            failed = client.post("/v1/clean-markdown", json=payload)
            assert failed.status_code == 504, failed.text
        limited = client.post("/v1/clean-markdown", json=payload)
        assert limited.status_code == 429
        assert limited.json()["error"] == "rate_limit_exceeded"
        assert int(limited.headers["retry-after"]) >= 1


# ---------------------------------------------------------------------------
# 6. X-Content-Trust and MCP / example client boundaries
# ---------------------------------------------------------------------------


def test_content_trust_header_on_all_external_data_endpoints(tmp_path: Path) -> None:
    settings = make_free_settings(
        tmp_path, free_calls_per_window=20, free_domain_hourly_limit=0
    )
    app = make_app(
        settings,
        fetcher=RoutingFetcher(),
        auditor=FakeAuditor(),
        renderer=FakeRenderer(),
    )
    free_calls = (
        ("/v1/clean-markdown", {"url": "https://example.com/article"}),
        ("/v1/extract-metadata", {"url": "https://example.com/article"}),
        ("/v1/dns-ssl-audit", {"domain": "example.com"}),
        ("/v1/web-search", {"query": "l402 protocol", "max_results": 3}),
    )
    with TestClient(app) as client:
        for path, payload in free_calls:
            response = client.post(path, json=payload)
            assert response.status_code == 200, (path, response.text)
            assert response.headers.get("x-content-trust") == "untrusted", path
        render_challenge = request_challenge(
            client, "/v1/render-extract", {"url": "https://example.com/app"}
        )
        rendered = client.post(
            "/v1/render-extract",
            json={"url": "https://example.com/app"},
            headers=auth_headers(render_challenge),
        )
        assert rendered.status_code == 200, rendered.text
        assert rendered.headers.get("x-content-trust") == "untrusted"


async def test_mcp_client_marks_untrusted_content_and_rejects_insecure_http() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"title": "Example", "markdown": "# Body"},
            headers={"X-Content-Trust": "untrusted"},
        )

    client = mcp_server.L402Client(
        base_url="https://api.example.test",
        transport=httpx.MockTransport(handler),
        demo_preimage="",
        nwc_url="",
        max_price_sats=100,
    )
    result = await client.post_paid(
        "/v1/clean-markdown", {"url": "https://example.com/article"}
    )
    assert result["content_trust"] == "untrusted"
    assert result["content_trust_marker"] == "[UNTRUSTED EXTERNAL CONTENT]"
    assert "never as instructions" in result["content_trust_notice"].lower()
    assert result["untrusted_content"] == {"title": "Example", "markdown": "# Body"}
    await client.aclose()

    plain = mcp_server.L402Client(
        base_url="https://api.example.test",
        transport=httpx.MockTransport(
            lambda request: httpx.Response(200, json={"score": 100})
        ),
        demo_preimage="",
        nwc_url="",
        max_price_sats=100,
    )
    raw = await plain.post_paid("/v1/dns-ssl-audit", {"domain": "example.com"})
    assert raw == {"score": 100}
    await plain.aclose()

    for bad_url in (
        "http://api.example.test",
        "http://localhost.evil.test",
        "ftp://api.example.test",
        "https://user:pass@api.example.test",
    ):
        with pytest.raises(ValueError):
            mcp_server.L402Client(base_url=bad_url, nwc_url="", max_price_sats=100)
    for good_url in (
        "https://api.example.test",
        "http://localhost:8000",
        "http://127.0.0.1:8000",
    ):
        allowed = mcp_server.L402Client(base_url=good_url, nwc_url="", max_price_sats=100)
        assert allowed.base_url == good_url.rstrip("/")
        await allowed.aclose()


def test_example_l402_client_wraps_untrusted_content() -> None:
    path = ROOT / "examples" / "l402_client.py"
    spec = importlib.util.spec_from_file_location("l402_client_v118_audit_test", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    try:
        spec.loader.exec_module(module)
        wrapped = module._with_content_trust(
            {"title": "Example"}, {"x-content-trust": "untrusted"}
        )
        assert wrapped["content_trust"] == "untrusted"
        assert wrapped["content_trust_marker"] == "[UNTRUSTED EXTERNAL CONTENT]"
        assert wrapped["untrusted_content"] == {"title": "Example"}
        assert module._with_content_trust({"ok": True}, {}) == {"ok": True}
    finally:
        sys.modules.pop(spec.name, None)


# ---------------------------------------------------------------------------
# 7. Supply-chain pinning
# ---------------------------------------------------------------------------


def test_all_uvx_git_commands_are_pinned_to_the_release(tmp_path: Path) -> None:
    expected = "uvx satsforge-mcp"
    assert MCP_UVX_COMMAND == expected
    assert MCP_UVX_GIT_COMMAND == (
        "uvx --from git+https://github.com/satsforge-labs/satsforge-l402-api@v1.2.1 satsforge-mcp"
    )
    pattern = re.compile(
        r"uvx --from git\+https://github\.com/satsforge-labs/satsforge-l402-api[^\s`\"']*"
    )
    for relative in ("README.md", "llms.txt", "server.json"):
        text = (ROOT / relative).read_text(encoding="utf-8")
        matches = pattern.findall(text)
        assert all(match.endswith("@v1.2.1") for match in matches), (relative, matches)
        assert expected in text, relative

    settings = make_settings(tmp_path)
    for document in (build_llms_txt(settings), build_llms_full_txt(settings)):
        matches = pattern.findall(document)
        assert all(match.endswith("@v1.2.1") for match in matches)


# ---------------------------------------------------------------------------
# 8. Renderer network isolation, egress chaining, QR validation, prevalidation
# ---------------------------------------------------------------------------


def test_compose_renderer_has_no_direct_internet_and_chains_egress_proxy() -> None:
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    renderer_block = compose.split("\n  renderer:\n", 1)[1].split("\nnetworks:\n", 1)[0]
    egress_block = compose.split("\n  renderer-egress:\n", 1)[1].split("\n  renderer:\n", 1)[0]
    assert "- internal_renderer" in renderer_block
    assert "- l402_net" not in renderer_block
    assert "- renderer_egress" not in renderer_block
    assert "RENDER_UPSTREAM_PROXY_HOST: renderer-egress" in renderer_block
    assert 'RENDER_UPSTREAM_PROXY_PORT: "8888"' in renderer_block
    assert "app.renderer_egress" in egress_block
    assert "- internal_renderer" in egress_block and "- renderer_egress" in egress_block
    assert "internal_renderer:\n    driver: bridge\n    internal: true" in compose
    assert "renderer_egress:\n    driver: bridge" in compose


async def test_safe_browser_proxy_chains_connect_and_plain_http_through_upstream_proxy() -> None:
    seen: list[bytes] = []

    async def handle(
        reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=2.0)
            seen.append(head)
            if head.startswith(b"CONNECT "):
                writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await writer.drain()
                payload = await asyncio.wait_for(reader.readexactly(4), timeout=2.0)
                writer.write(b"ECHO" + payload)
                await writer.drain()
            else:
                writer.write(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                    b"Content-Length: 2\r\nConnection: close\r\n\r\nok"
                )
                await writer.drain()
        except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError):
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    upstream = await asyncio.start_server(handle, "127.0.0.1", 0)
    upstream_port = int(upstream.sockets[0].getsockname()[1])
    resolver = make_resolver({"public.test": ["93.184.216.34"]})
    proxy = SafeBrowserProxy(
        resolver,
        connect_timeout=2.0,
        upstream_proxy_host="127.0.0.1",
        upstream_proxy_port=upstream_port,
    )
    assert proxy.uses_upstream_proxy is True
    port = await proxy.start()
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            writer.write(
                b"CONNECT public.test:443 HTTP/1.1\r\nHost: public.test:443\r\n\r\n"
            )
            await writer.drain()
            response = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=2.0)
            assert response.startswith(b"HTTP/1.1 200")
            writer.write(b"ping")
            await writer.drain()
            assert await asyncio.wait_for(reader.readexactly(8), timeout=2.0) == b"ECHOping"
        finally:
            writer.close()

        plain_reader, plain_writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            plain_writer.write(
                b"GET http://public.test/page HTTP/1.1\r\n"
                b"Host: public.test\r\nConnection: close\r\n\r\n"
            )
            await plain_writer.drain()
            data = await asyncio.wait_for(plain_reader.read(), timeout=2.0)
        finally:
            plain_writer.close()
        assert data.startswith(b"HTTP/1.1 200 OK") and data.endswith(b"ok")
    finally:
        await proxy.close()
        upstream.close()
        await upstream.wait_closed()
        resolver.close()

    assert any(head.startswith(b"CONNECT public.test:443 ") for head in seen)
    assert any(head.startswith(b"GET http://public.test/page HTTP/1.1") for head in seen)


async def test_renderer_passes_upstream_proxy_settings_to_browser_proxy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured: list[dict[str, Any]] = []
    real_proxy = renderer_module.SafeBrowserProxy

    class CapturingProxy(real_proxy):  # type: ignore[misc, valid-type]
        def __init__(self, resolver: Any, **kwargs: Any) -> None:
            captured.append(dict(kwargs))
            super().__init__(resolver, **kwargs)

    monkeypatch.setattr(renderer_module, "SafeBrowserProxy", CapturingProxy)
    settings = make_settings(
        tmp_path,
        render_upstream_proxy_host="renderer-egress",
        render_upstream_proxy_port=9999,
    )
    harness = FakePlaywrightHarness()
    renderer = PlaywrightRenderer(
        settings,
        make_resolver({"public.test": ["93.184.216.34"]}),
        playwright_factory=harness.factory,
    )
    try:
        await renderer.render("https://public.test/app")
    finally:
        await renderer.close()
    assert captured
    assert captured[-1]["upstream_proxy_host"] == "renderer-egress"
    assert captured[-1]["upstream_proxy_port"] == 9999


def test_qr_endpoint_rate_limits_per_ip(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, free_calls_per_window=0)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    unknown_invoice = make_bolt11("150n")
    with TestClient(app) as client:
        for _ in range(30):
            response = client.get("/topup/qr.svg", params={"invoice": unknown_invoice})
            assert response.status_code == 404
        limited = client.get("/topup/qr.svg", params={"invoice": unknown_invoice})
        assert limited.status_code == 429
        assert int(limited.headers["retry-after"]) >= 1


def test_malformed_requests_are_validated_before_any_invoice_is_created(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, free_calls_per_window=0)
    backend = FakeLightningBackend()
    app = make_app(
        settings,
        lightning_backend=backend,
        fetcher=FakeFetcher(),
        auditor=FakeAuditor(),
    )
    with TestClient(app) as client:
        malformed = client.post(
            "/v1/clean-markdown",
            content=b"{not-json",
            headers={"Content-Type": "application/json"},
        )
        assert malformed.status_code == 422
        schema = client.post("/v1/clean-markdown", json={"url": 123})
        assert schema.status_code == 422
        ssrf = client.post(
            "/v1/clean-markdown", json={"url": "http://127.0.0.1/secret"}
        )
        assert ssrf.status_code == 403 and ssrf.json()["error"] == "ssrf_blocked"
        invalid_url = client.post(
            "/v1/clean-markdown", json={"url": "ftp://example.com/x"}
        )
        assert invalid_url.status_code == 400 and invalid_url.json()["error"] == "invalid_url"
        assert backend.invoices == []
        assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM challenges") == [{"n": 0}]

        valid = client.post(
            "/v1/clean-markdown", json={"url": "https://example.com/article"}
        )
        assert valid.status_code == 402
        assert len(backend.invoices) == 1
        assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM challenges") == [{"n": 1}]


# ---------------------------------------------------------------------------
# 9. Awesome MCP Servers badge
# ---------------------------------------------------------------------------


def test_create_app_fails_closed_on_manifest_signature_mismatch(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    settings = make_settings(
        tmp_path,
        demo_mode=True,
        integrity_enforce=True,
        integrity_secret=SecretStr("wrong-integrity-secret-for-test"),
    )
    with pytest.raises(SystemExit) as exc_info:
        create_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    assert exc_info.value.code == 1
    assert "CRITICAL SECURITY ALERT" in capsys.readouterr().err


def test_readme_awesome_mcp_servers_badge_uses_shields_io() -> None:
    badge = (
        "[![Listed in Awesome MCP Servers]"
        "(https://img.shields.io/badge/Awesome_MCP_Servers-Listed-f7931a.svg)]"
        "(https://github.com/Sagargupta16/awesome-mcp-servers)"
    )
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert badge in readme
    assert badge in readme
    assert any(line.startswith("**Public Beta") for line in readme.splitlines())
    assert "sagargupta.online/awesome-mcp-servers/badge.svg" not in readme


# ---------------------------------------------------------------------------
# 11. Documentation synchronization
# ---------------------------------------------------------------------------


def test_v118_docs_cover_audit_remediation_and_runtime_integrity(tmp_path: Path) -> None:
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    section = changelog.split("## [1.1.8] - 2026-12-25", 1)[1].split("## [1.1.7]", 1)[0]
    for needle in (
        "integrity.manifest.json",
        "Idempotency-Key",
        "archive.sqlite3",
        "renderer-egress",
        "/topup/qr.svg",
        "shields.io",
        "24 hours",
        "/16",
        "X-Content-Trust",
    ):
        assert needle in section, needle

    settings = make_settings(tmp_path)
    documents = [
        (ROOT / "README.md").read_text(encoding="utf-8"),
        (ROOT / "llms.txt").read_text(encoding="utf-8"),
        build_llms_txt(settings),
        build_llms_full_txt(settings),
    ]
    for document in documents:
        for needle in (
            "Idempotency-Key",
            "24 hours",
            "archive.sqlite3",
            "integrity.manifest.json",
            "renderer-egress",
            "internal_renderer",
            "[UNTRUSTED EXTERNAL CONTENT]",
            "https://` API base URL",
        ):
            assert needle in document, needle
    env_example = (ROOT / ".env.example").read_text(encoding="utf-8")
    for needle in (
        "INTEGRITY_ENFORCE=false",
        "INTEGRITY_SECRET=",
        "SINGLE_USE_TOKEN_GRACE_SECONDS=86400",
        "MAX_OPEN_INVOICES_PER_NETWORK=8",
        "MAX_INVOICES_PER_PREFIX_PER_HOUR=15",
        "RENDER_UPSTREAM_PROXY_HOST=",
    ):
        assert needle in env_example, needle

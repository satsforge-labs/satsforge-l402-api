"""v1.1.5 expansion tests: renderer isolation, hash-chain accounting, paid guards,
alerts, badge, uvx packaging, seccomp and documentation contracts."""

from __future__ import annotations

import asyncio
import csv
import io
import json
import secrets
import time
import re
import sqlite3
import sys
import tomllib
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

import app.cli as cli
import app.extraction as extraction
import app.main as main_module
from app.alerts import AlertNotifier
from app.badge import BADGE_CSP, build_sustainability_svg, sustainability_progress_pct
from app.config import Settings
from app.errors import (
    ExtractionResourceError,
    RenderBusyError,
    RenderError,
    RenderUnavailableError,
    SSRFBlockedError,
    StateStoreError,
    UpstreamTooLargeError,
)
from app.lightning import AlbyNwcBackend
from app.remote_renderer import RemoteRenderer
from app.renderer import PlaywrightRenderer, RenderedPage
from app.renderer_auth import (
    HEADER_NONCE,
    HEADER_SIGNATURE,
    HEADER_TIMESTAMP,
    sign_render_request,
)
from app.renderer_service import (
    MAX_RENDER_REQUEST_BYTES,
    RENDERER_TOKEN_HEADER,
    RendererSettings,
    create_renderer_app,
)
from app.security import upgrade_render_url
from app.state_store import StateStore, verify_audit_chain
from test_suite import (

    PUBLIC_BASE,
    FakeAuditor,
    FakeFetcher,
    FakePlaywrightHarness,
    FakeRenderer,
    auth_headers,
    make_app,
    make_free_settings,
    make_resolver,
    make_settings,
    prepaid_session,
    request_challenge,
)

ROOT = Path(__file__).resolve().parent.parent
FREE_UA = {"User-Agent": "Mozilla/5.0 v115-expansion-test"}
UNAUTHORIZED_BODY = {"error": "unauthorized", "message": "Invalid or expired L402 credentials."}


def _compose_service_block(compose: str, name: str) -> str:
    lines = compose.splitlines()
    start = lines.index(f"  {name}:") + 1
    block: list[str] = []
    for line in lines[start:]:
        if line.startswith("  ") and not line.startswith("   "):
            break
        if line.strip().startswith("#"):
            continue
        block.append(line)
    return "\n".join(block)


# ---------------------------------------------------------------------------
# Renderer sidecar, token boundary, URL upgrade and image isolation
# ---------------------------------------------------------------------------


def test_renderer_settings_have_no_api_or_wallet_secrets() -> None:
    settings = RendererSettings(
        _env_file=None,
        renderer_internal_token=SecretStr("  sidecar-secret  "),
        l402_secret_key="must-be-ignored",
        alby_nwc_url="must-be-ignored",
        tavily_api_key="must-be-ignored",
    )
    assert settings.renderer_internal_token.get_secret_value() == "sidecar-secret"
    assert settings.api_version == "1.3.0"
    for forbidden in (
        "l402_secret_key",
        "alby_nwc_url",
        "tavily_api_key",
        "lnbits_api_key",
        "state_db_path",
        "lnbits_url",
    ):
        assert forbidden not in RendererSettings.model_fields
        assert not hasattr(settings, forbidden)


def _signed_render_headers(token: str, body: bytes) -> dict[str, str]:
    timestamp = str(int(time.time()))
    nonce = secrets.token_hex(16)
    return {
        RENDERER_TOKEN_HEADER: token,
        "Content-Type": "application/json",
        HEADER_TIMESTAMP: timestamp,
        HEADER_NONCE: nonce,
        HEADER_SIGNATURE: sign_render_request(token, timestamp, nonce, body),
    }


def test_renderer_rpc_requires_token_and_validates_payload() -> None:
    settings = RendererSettings(
        _env_file=None,
        renderer_internal_token=SecretStr("sidecar-token"),
    )
    app = create_renderer_app(settings, renderer=FakeRenderer())
    with TestClient(app) as client:
        health = client.get("/healthz")
        assert health.status_code == 200
        assert health.json()["kind"] == "renderer" and health.json()["version"] == "1.3.0"
        assert client.get("/openapi.json").status_code == 404

        payload = {"url": "https://example.com/page"}
        assert client.post("/internal/render", json=payload).status_code == 401
        assert client.post(
            "/internal/render", json=payload, headers={RENDERER_TOKEN_HEADER: "wrong"}
        ).status_code == 401
        ok_body = json.dumps({**payload, "selectors": {"title": "h1"}}).encode("utf-8")
        ok = client.post(
            "/internal/render",
            content=ok_body,
            headers=_signed_render_headers("sidecar-token", ok_body),
        )
        assert ok.status_code == 200, ok.text
        data = ok.json()
        assert data["html"] and data["requested_url"] == "https://example.com/page"
        assert data["structured"] == {"title": "Rendered heading"}
        assert "sidecar-token" not in json.dumps(data)
        assert "sidecar-token" not in json.dumps(dict(ok.headers))

        invalid_body = b"{not-json"
        invalid = client.post(
            "/internal/render",
            content=invalid_body,
            headers=_signed_render_headers("sidecar-token", invalid_body),
        )
        assert invalid.status_code == 422
        too_big = client.post(
            "/internal/render",
            content=b" " * (MAX_RENDER_REQUEST_BYTES + 1),
            headers={RENDERER_TOKEN_HEADER: "sidecar-token", "Content-Type": "application/json"},
        )
        assert too_big.status_code == 413


def test_renderer_default_token_is_fail_closed() -> None:
    app = create_renderer_app(RendererSettings(_env_file=None), renderer=FakeRenderer())
    with TestClient(app) as client:
        response = client.post(
            "/internal/render",
            json={"url": "https://example.com"},
            headers={RENDERER_TOKEN_HEADER: ""},
        )
    assert response.status_code == 401


def test_remote_renderer_upgrades_url_sets_token_and_maps_errors(tmp_path: Path) -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(
            200,
            json={
                "requested_url": "https://example.com/app",
                "url": "https://example.com/app",
                "status_code": 200,
                "html": "<html><body>ok</body></html>",
                "structured": {"h1": ["Hi"]},
                "render_time_ms": 12,
            },
        )

    settings = make_settings(
        tmp_path,
        renderer_url="http://renderer:8000",
        renderer_internal_token=SecretStr("internal-token"),
        render_max_html_bytes=65_536,
    )
    renderer = RemoteRenderer(settings, transport=httpx.MockTransport(handler))
    assert renderer.configured is True

    async def run_ok() -> RenderedPage:
        return await renderer.render("http://example.com/app?x=1", {"h1": "h1"})

    page = asyncio.run(run_ok())
    assert page.requested_url == "https://example.com/app"
    assert page.html.startswith("<html>") and page.structured == {"h1": ["Hi"]}
    assert len(seen) == 1
    request = seen[0]
    assert str(request.url) == "http://renderer:8000/internal/render"
    assert request.headers[RENDERER_TOKEN_HEADER] == "internal-token"
    body = json.loads(request.content)
    assert body == {"url": "https://example.com/app?x=1", "selectors": {"h1": "h1"}}

    # Explicit non-standard ports are not upgraded and stay visible to the renderer validator.
    seen.clear()
    asyncio.run(renderer.render("http://example.com:8080/app"))
    assert json.loads(seen[0].content)["url"] == "http://example.com:8080/app"

    # Missing configuration fails closed without a network call.
    empty = RemoteRenderer(make_settings(tmp_path, renderer_url="http://renderer:8000"))
    assert empty.configured is False
    with pytest.raises(RenderUnavailableError):
        asyncio.run(empty.render("https://example.com"))

    def call_with(response: httpx.Response) -> None:
        remote = RemoteRenderer(
            settings, transport=httpx.MockTransport(lambda request: response)
        )
        asyncio.run(remote.render("https://example.com"))

    with pytest.raises(RenderBusyError) as busy:
        call_with(httpx.Response(503, json={"error": "render_busy", "message": "busy"}))
    assert busy.value.headers.get("Retry-After") == "5"
    with pytest.raises(RenderUnavailableError):
        call_with(httpx.Response(401, json={"error": "unauthorized", "message": "bad token"}))
    with pytest.raises(SSRFBlockedError):
        call_with(httpx.Response(403, json={"error": "ssrf_blocked", "message": "blocked"}))
    with pytest.raises(RenderError):
        call_with(httpx.Response(200, json={"html": "<html>"}))
    with pytest.raises(UpstreamTooLargeError):
        call_with(
            httpx.Response(
                200,
                json={
                    "requested_url": "https://example.com",
                    "url": "https://example.com",
                    "status_code": 200,
                    "html": "x" * 70_000,
                    "structured": None,
                    "render_time_ms": 1,
                },
            )
        )


def test_render_url_upgrade_and_non_standard_ports_rejected(tmp_path: Path) -> None:
    assert upgrade_render_url("http://Example.com/Path?x=1#frag") == "https://Example.com/Path?x=1#frag"
    assert upgrade_render_url(" https://example.com/x ") == "https://example.com/x"
    assert upgrade_render_url("http://example.com:8080/x") == "http://example.com:8080/x"
    assert upgrade_render_url("http://example.com:80/x") == "http://example.com:80/x"
    assert upgrade_render_url("http://example.com:/x") == "http://example.com:/x"

    table = {"public.test": ["93.184.216.34"]}
    harness = FakePlaywrightHarness()
    renderer = PlaywrightRenderer(
        make_settings(tmp_path),
        make_resolver({}, mutable=table),
        playwright_factory=harness.factory,
    )

    async def run() -> None:
        try:
            await renderer.render("http://public.test/app")
            with pytest.raises(SSRFBlockedError):
                await renderer.render("http://public.test:8080/app")
        finally:
            await renderer.close()

    asyncio.run(run())
    assert harness.goto_calls and harness.goto_calls[0]["url"] == "https://public.test/app"
    assert all(":8080" not in str(call["url"]) for call in harness.goto_calls)


def test_compose_and_dockerfile_isolate_the_renderer() -> None:
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    api_block = _compose_service_block(compose, "api")
    renderer_block = _compose_service_block(compose, "renderer")
    for needle in ("mem_limit: 768m", "pids_limit: 256", "RENDERER_URL: http://renderer-gateway:8000", "- l402_net"):
        assert needle in api_block, needle
    assert "- internal_renderer" not in api_block
    assert "renderer-gateway:" in compose and "app.renderer_gateway" in compose
    for secret in ("L402_SECRET_KEY", "ALBY_NWC_URL", "TAVILY_API_KEY", "LNBITS", "STATE_DB_PATH"):
        assert secret not in renderer_block, secret
    assert "subnet: 172.30.0.0/24" in compose
    assert "gateway: 172.30.0.1" in compose
    assert "TRUSTED_PROXY_IPS: ${TRUSTED_PROXY_IPS:-127.0.0.1/32,::1/128,172.30.0.1/32}" in api_block
    for needle in (
        "read_only: true",
        "cap_drop:\n      - ALL",
        "no-new-privileges:true",
        "seccomp=./seccomp-chrome.json",
        "pids_limit: 128",
        "mem_limit: 512m",
        "RENDERER_INTERNAL_TOKEN: ${RENDERER_INTERNAL_TOKEN:-}",
        "RENDER_UPSTREAM_PROXY_HOST: renderer-egress",
        'RENDER_UPSTREAM_PROXY_PORT: "8888"',
        "- internal_renderer",
    ):
        assert needle in renderer_block, needle
    assert "- renderer_egress" not in renderer_block
    assert "volumes:" not in renderer_block
    assert "/app/data" not in renderer_block and ".env" not in renderer_block
    assert "RENDERER_INTERNAL_TOKEN" not in _compose_service_block(compose, "renderer-gateway")
    assert "internal_renderer:\n    driver: bridge\n    internal: true" in compose
    egress_block = _compose_service_block(compose, "renderer-egress")
    assert "app.renderer_egress" in egress_block
    assert "- internal_renderer" in egress_block and "- renderer_egress" in egress_block
    assert "internal_renderer:\n    driver: bridge\n    internal: true\n  renderer_egress:\n    driver: bridge" in compose

    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    from_lines = [line for line in dockerfile.splitlines() if line.startswith("FROM ")]
    assert len(from_lines) == 3
    for line in from_lines:
        assert re.fullmatch(r"FROM python:3\.14-slim@sha256:[0-9a-f]{64} AS \w+", line), line
    assert "python:3.14-slim@sha256:f184ac0582d6fbb935f7398493e0e2dc0a378afb0ee0ce9fe9cf42529e419f76 AS api" in dockerfile
    renderer_stage = dockerfile.split("AS renderer\n", 1)[1].split("AS api\n", 1)[0]
    api_stage = dockerfile.split("AS api\n", 1)[1]
    assert "playwright install" in renderer_stage
    assert "playwright install" not in api_stage
    assert "COPY --from=builder" in api_stage and "pyproject.toml" in api_stage
    assert "/app/data" not in renderer_stage


# ---------------------------------------------------------------------------
# Extraction worker resource limits and no-charge failures
# ---------------------------------------------------------------------------


def test_worker_initializer_sets_linux_rlimits(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[int, tuple[int, int]]] = []

    class FakeResource:
        RLIMIT_AS = 9
        RLIMIT_CPU = 8
        RLIMIT_FSIZE = 10

        @staticmethod
        def setrlimit(which: int, limits: tuple[int, int]) -> None:
            calls.append((which, limits))

    monkeypatch.setitem(sys.modules, "resource", FakeResource)
    monkeypatch.setattr(extraction.sys, "platform", "linux")
    extraction._worker_initializer()
    assert calls == [
        (9, (256 * 1024 * 1024, 256 * 1024 * 1024)),
        (8, (300, 300)),
        (10, (0, 0)),
    ]

    calls.clear()
    monkeypatch.setattr(extraction.sys, "platform", "win32")
    extraction._worker_initializer()
    assert calls == []


def test_memory_error_maps_to_extraction_resource_error(monkeypatch: pytest.MonkeyPatch) -> None:
    discarded: list[Any] = []

    class FakeLoop:
        def run_in_executor(self, pool: Any, fn: Any, *args: Any) -> Any:
            raise MemoryError("worker address space exhausted")

    pool = object()

    async def fake_warm(loop: Any, selected: Any) -> None:
        return None

    async def fake_discard(expected: Any = None) -> None:
        discarded.append(expected)

    monkeypatch.setattr(extraction, "_get_pool", lambda: pool)
    monkeypatch.setattr(extraction, "_ensure_warm", fake_warm)
    monkeypatch.setattr(extraction, "_discard_pool", fake_discard)
    monkeypatch.setattr(extraction.asyncio, "get_running_loop", lambda: FakeLoop())
    extraction._pool_lock = None

    async def run() -> None:
        with pytest.raises(ExtractionResourceError):
            await extraction._run(lambda: 1)

    asyncio.run(run())
    assert discarded == [pool]
    error = ExtractionResourceError("limit")
    assert error.status_code == 422 and error.error_code == "extraction_resource_limit"


def test_resource_error_consumes_free_call(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = make_free_settings(
        tmp_path,
        free_calls_per_window=2,
        free_domain_hourly_limit=0,
        paid_per_domain_hourly_limit=0,
    )
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    calls = {"n": 0}

    async def flaky_markdown(html: str, url: str) -> dict[str, Any]:
        calls["n"] += 1
        if calls["n"] == 1:
            raise ExtractionResourceError("HTML extraction exceeded its 256 MB worker memory limit.")
        return {"title": "OK", "markdown": "# OK", "word_count": 1}

    monkeypatch.setattr(main_module, "run_clean_markdown", flaky_markdown)
    payload = {"url": "https://example.com/article"}
    with TestClient(app) as client:
        failed = client.post(
            "/v1/clean-markdown",
            json=payload,
            headers={**FREE_UA, "Accept": "application/json"},
        )
        assert failed.status_code == 422
        assert failed.json()["error"] == "extraction_resource_limit"
        ok = client.post(
            "/v1/clean-markdown",
            json=payload,
            headers={**FREE_UA, "Accept": "application/json"},
        )
    assert ok.status_code == 200, ok.text
    assert ok.headers["x-free-calls-remaining"] == "0"
    store = app.state.store
    assert store.total_sats == 0


# ---------------------------------------------------------------------------
# Hash chain, EUR ledger, deferred/realized revenue, CSV export and expiry
# ---------------------------------------------------------------------------


def test_hash_chain_eur_ledger_accounting_and_csv_export(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = {"now": 1_700_000_000.0}
    db = tmp_path / "api_state.db"
    store = StateStore(
        db,
        15.0,
        fallback_btc_eur_rate=75_000.0,
        clock=lambda: clock["now"],
        prepaid_expiry_seconds=31_536_000,
    )
    store.initialize()
    assert store.reserve_token(
        payment_id="single-1",
        payment_hash="a" * 64,
        endpoint="/v1/clean-markdown",
        amount_sats=10,
        provider="demo",
    ) == "reserved"
    settled = store.settle_token("single-1", btc_eur_rate=80_000.0)
    assert settled is not None and settled.total_sats == 10
    assert store.settle_token("single-1", btc_eur_rate=80_000.0) is None

    clock["now"] += 60
    activation = store.activate_prepaid(
        payment_id="prepaid-1",
        payment_hash="b" * 64,
        amount_sats=5000,
        provider="demo",
        btc_eur_rate=75_000.0,
        extend_from_now=True,
    )
    assert activation.activated_now and activation.balance_sats == 5500

    clock["now"] += 60
    hold = store.reserve_prepaid_hold(
        payment_id="prepaid-1", endpoint="/v1/render-extract", amount_sats=35
    )
    assert hold.allowed and hold.hold_id
    charge = store.settle_prepaid_hold(hold.hold_id, btc_eur_rate=76_000.0)
    assert charge is not None and charge.balance_sats == 5465

    assert store.verify_audit_chain() is True
    assert verify_audit_chain(db) is True

    conn = sqlite3.connect(str(db))
    conn.row_factory = sqlite3.Row
    ledger = conn.execute("SELECT * FROM ledger_events ORDER BY id").fetchall()
    assert [row["event_type"] for row in ledger] == ["single", "prepaid_topup", "prepaid_charge"]
    assert ledger[0]["prev_hash"] == "0" * 64
    for previous, current in zip(ledger, ledger[1:]):
        assert current["prev_hash"] == previous["row_hash"]
    for row in ledger:
        assert re.fullmatch(r"[0-9a-f]{64}", row["row_hash"])
        assert row["row_hash"] != row["prev_hash"]
    payments = {row["payment_id"]: dict(row) for row in conn.execute("SELECT * FROM payments")}
    assert payments["single-1"]["btc_eur_rate"] == 80_000.0
    assert payments["single-1"]["amount_eur"] == pytest.approx(0.008, abs=1e-9)
    assert payments["single-1"]["row_hash"] == ledger[0]["row_hash"]
    assert payments["prepaid-1"]["btc_eur_rate"] == 75_000.0
    assert payments["prepaid-1"]["amount_eur"] == pytest.approx(3.75, abs=1e-9)
    assert payments["prepaid-1"]["row_hash"] == ledger[1]["row_hash"]
    prepaid_charge = dict(conn.execute("SELECT * FROM prepaid_charges").fetchone())
    assert prepaid_charge["btc_eur_rate"] == 76_000.0
    assert prepaid_charge["eur_amount"] == pytest.approx(0.0266, abs=1e-9)
    assert prepaid_charge["row_hash"] == ledger[2]["row_hash"]
    # No raw client IPs are stored in the ledger tables.
    for table in ("ledger_events", "payments", "prepaid_charges"):
        columns = {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
        assert not (columns & {"client_ip", "ip", "remote_addr", "ip_address"}), table
    conn.close()

    export_rows = store.ledger_export_rows()
    assert [row["event_type"] for row in export_rows] == ["single", "prepaid_topup", "prepaid_charge"]
    for row in export_rows:
        assert list(row) == [
            "timestamp",
            "event_type",
            "endpoint",
            "sats",
            "btc_eur_rate",
            "eur_amount",
            "row_hash",
            "receipt_id",
        ]
        assert row["receipt_id"] == ""
        assert row["timestamp"].endswith("Z")
        assert re.fullmatch(r"[0-9a-f]{64}", row["row_hash"])
    assert export_rows[0]["timestamp"] == "2023-11-14T22:13:20Z"

    report = store.report(btc_eur_rate=75_000.0)
    assert report["collected_cash_sats"] == 5010
    assert report["collected_cash_eur"] == pytest.approx(3.758, abs=1e-6)
    assert report["deferred_revenue_sats"] == 4965
    assert report["realized_revenue_sats"] == 45
    assert report["realized_revenue_eur"] == pytest.approx(0.0346, abs=1e-6)
    digest_accounting = report["digest"]["accounting"]
    assert digest_accounting["collected_cash_sats"] == 5010
    assert digest_accounting["deferred_revenue_sats"] == 4965
    assert digest_accounting["realized_revenue_sats"] == 45
    assert report["goal_basis"] == "realized_revenue"
    assert report["eur_remaining_to_goal"] == pytest.approx(15.0 - report["realized_revenue_eur"], abs=1e-4)
    assert report["digest"]["goal"]["basis"] == "realized_revenue"
    assert report["digest"]["goal"]["total_eur"] == report["realized_revenue_eur"]
    funnel = store.funnel_report(btc_eur_rate=75_000.0)
    assert funnel["collected_cash_sats"] == 5010
    assert funnel["deferred_revenue_sats"] == 4965
    assert funnel["realized_revenue_sats"] == 45
    assert funnel["goal_basis"] == "realized_revenue"
    assert funnel["distance_to_goal_eur"] == pytest.approx(15.0 - funnel["realized_revenue_eur"], abs=1e-4)

    monkeypatch.setattr(cli, "_load_report", lambda: report)
    cli._print_report()
    report_out = capsys.readouterr().out
    assert "Collected cash" in report_out and "Deferred rev." in report_out and "Realized rev." in report_out
    cli._print_digest()
    digest_out = capsys.readouterr().out
    assert "Accounting" in digest_out and "collected cash" in digest_out
    assert "deferred revenue" in digest_out and "realized revenue" in digest_out

    settings = make_settings(tmp_path)
    monkeypatch.setattr(cli, "Settings", lambda: settings)
    monkeypatch.setattr(cli, "_store", lambda current: store)
    cli._export_csv()
    csv_text = capsys.readouterr().out
    parsed = list(csv.reader(io.StringIO(csv_text)))
    assert parsed[0] == ["timestamp", "event_type", "endpoint", "sats", "btc_eur_rate", "eur_amount", "row_hash", "receipt_id"]
    assert len(parsed) == 4
    assert [row[1] for row in parsed[1:]] == ["single", "prepaid_topup", "prepaid_charge"]
    assert all(row[0].endswith("Z") and len(row[6]) == 64 and len(row) == 8 for row in parsed[1:])
    store.close()


def test_audit_chain_detects_tampering_and_emits_alert(tmp_path: Path) -> None:
    events: list[tuple[str, str, dict[str, Any]]] = []
    db = tmp_path / "api_state.db"
    store = StateStore(
        db,
        15.0,
        fallback_btc_eur_rate=75_000.0,
        alert_callback=lambda event, message, details: events.append((event, message, details)),
    )
    store.initialize()
    assert store.reserve_token(
        payment_id="tamper-1",
        payment_hash="c" * 64,
        endpoint="/v1/clean-markdown",
        amount_sats=10,
        provider="demo",
    ) == "reserved"
    assert store.settle_token("tamper-1", btc_eur_rate=75_000.0) is not None
    assert store.verify_audit_chain() is True and events == []

    conn = sqlite3.connect(str(db))
    conn.execute("UPDATE ledger_events SET eur_amount = 999.0 WHERE id = 1")
    conn.commit()
    conn.close()
    assert store.verify_audit_chain() is False
    assert events and events[-1][0] == "audit_chain_invalid"
    assert events[-1][2]["reason"] == "ledger integrity tampering recorded"

    # A payment row whose hash is not part of the ledger is rejected as well.
    db2 = tmp_path / "api_state2.db"
    store2 = StateStore(db2, 15.0, alert_callback=lambda e, m, d: events.append((e, m, d)))
    store2.initialize()
    conn = sqlite3.connect(str(db2))
    conn.execute(
        "INSERT INTO payments(payment_id, payment_hash, endpoint, amount_sats, provider, kind, created_at) "
        "VALUES('ghost', 'd', '/v1/clean-markdown', 10, 'demo', 'single', 1700000000.0)"
    )
    conn.commit()
    conn.close()
    assert store2.verify_audit_chain() is False
    assert events[-1][2]["reason"] == "payments hash is not in the ledger"

    # Editing a payment amount without rewriting the chained ledger is detected.
    db3 = tmp_path / "api_state3.db"
    store3 = StateStore(db3, 15.0, alert_callback=lambda e, m, d: events.append((e, m, d)))
    store3.initialize()
    assert store3.reserve_token(
        payment_id="amount-1",
        payment_hash="e" * 64,
        endpoint="/v1/clean-markdown",
        amount_sats=10,
        provider="demo",
    ) == "reserved"
    assert store3.settle_token("amount-1", btc_eur_rate=75_000.0) is not None
    assert store3.verify_audit_chain() is True
    conn = sqlite3.connect(str(db3))
    for trigger in conn.execute("SELECT name FROM sqlite_master WHERE type = 'trigger'").fetchall():
        conn.execute(f"DROP TRIGGER {trigger[0]}")
    conn.execute("UPDATE payments SET amount_sats = 999 WHERE payment_id = 'amount-1'")
    conn.commit()
    conn.close()
    assert store3.verify_audit_chain() is False
    assert events[-1][2]["reason"] == "ledger integrity triggers missing"

    # PRAGMA quick_check failures raise StateStoreError and alert.
    class BrokenConn:
        def execute(self, sql: str) -> Any:
            raise sqlite3.DatabaseError("database disk image is malformed")

    events.clear()
    with pytest.raises(StateStoreError):
        store2._verify_integrity(BrokenConn())  # type: ignore[arg-type]
    assert events and events[-1][0] == "sqlite_quick_check_failed"

    class CorruptConn:
        def execute(self, sql: str) -> Any:
            return SimpleNamespace(fetchall=lambda: [("*** in database main ***",)])

    with pytest.raises(StateStoreError):
        store2._verify_integrity(CorruptConn())  # type: ignore[arg-type]
    assert events[-1][0] == "sqlite_quick_check_failed"
    store.close()
    store2.close()


def test_healthz_reports_tampered_audit_chain(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        challenge = request_challenge(client, "/v1/clean-markdown", {"url": "https://example.com/a"})
        paid = client.post(
            "/v1/clean-markdown",
            json={"url": "https://example.com/a"},
            headers=auth_headers(challenge),
        )
        assert paid.status_code == 200, paid.text
        assert client.get("/healthz").status_code == 200
        conn = sqlite3.connect(str(tmp_path / "api_state.db"))
        conn.execute("UPDATE ledger_events SET sats = 999 WHERE id = 1")
        conn.commit()
        conn.close()
        # The request path is DB-free and keeps returning the cached healthy result.
        assert client.get("/healthz").status_code == 200
        state = app.state.store.run_integrity_check()
        assert state["ok"] is False
        assert client.get("/healthz").status_code == 503
    # Startup also verifies the chain and keeps serving so /healthz can report 503.
    with TestClient(app) as client:
        assert client.get("/healthz").status_code == 503


def test_prepaid_macaroon_expiry_slides_12_months_from_last_activity(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, prepaid_macaroon_expiry_seconds=2_592_000)
    clock = {"now": 1_700_000_000.0}
    app = make_app(
        settings,
        fetcher=FakeFetcher(),
        auditor=FakeAuditor(),
        now_fn=lambda: clock["now"],
    )
    payload = {"url": "https://example.com/article"}
    with TestClient(app) as client:
        topup, payment_id = prepaid_session(client, 100)
        headers = auth_headers(topup)
        assert client.post("/v1/clean-markdown", json=payload, headers=headers).status_code == 200
        clock["now"] += 29 * 86_400
        assert client.post("/v1/clean-markdown", json=payload, headers=headers).status_code == 200
        clock["now"] += 29 * 86_400  # day 58: past the original activation expiry (day 30)
        renewed = client.post("/v1/clean-markdown", json=payload, headers=headers)
        assert renewed.status_code == 200, renewed.text
        assert renewed.headers["x-l402-balance-remaining"] == "70"
        clock["now"] += 30 * 86_400 + 1
        assert client.get("/healthz").status_code == 200
        expired = client.post("/v1/clean-markdown", json=payload, headers=headers)
        assert expired.status_code == 401 and _strip_agent_fields(expired.json()) == UNAUTHORIZED_BODY
    assert app.state.store.prepaid_balance(payment_id) == 70
    assert app.state.store.prepaid_status(payment_id) == "expired"


def test_initialize_backfills_missing_prepaid_expiry_from_last_activity(tmp_path: Path) -> None:
    db = tmp_path / "legacy_prepaid.db"
    conn = sqlite3.connect(str(db))
    conn.executescript(
        """
        CREATE TABLE prepaid_macaroons (
            payment_id TEXT PRIMARY KEY, payment_hash TEXT NOT NULL,
            amount_sats INTEGER NOT NULL, balance_sats INTEGER NOT NULL,
            provider TEXT NOT NULL, created_at REAL NOT NULL, activated_at REAL NOT NULL
        );
        INSERT INTO prepaid_macaroons VALUES('legacy', 'a', 500, 500, 'demo', 1000.0, 1000.0);
        """
    )
    conn.commit()
    conn.close()
    store = StateStore(db, 15.0)
    store.initialize()
    row = sqlite3.connect(str(db)).execute(
        "SELECT expires_at FROM prepaid_macaroons WHERE payment_id = 'legacy'"
    ).fetchone()
    assert row[0] == 1000 + 31_536_000
    store.close()


def test_terms_economics_and_discovery_state_12_month_expiry() -> None:
    settings = make_settings(Path("data/unused-expansion"), _env_file=None)
    from app.discovery import build_agent_card, build_economics, build_llms_txt, build_terms

    terms = json.dumps(build_terms(settings)).lower()
    economics = json.dumps(build_economics(settings, 75_000.0)).lower()
    for blob in (terms, economics):
        assert "365 days" in blob and "activity" in blob
    llms = build_llms_txt(settings)
    assert "When to use which tool (action triggers)" in llms
    assert "365 days after the last successful activity" in llms
    assert "uvx satsforge-mcp" in llms
    card = build_agent_card(settings)
    assert card["action_triggers"] and len(card["action_triggers"]) == 30
    for skill in card["skills"]:
        assert skill["action_trigger"]
    assert card["badge"].endswith("/badge/sustainability.svg")
    assert card["onboarding"]
    assert "satsforge-mcp" in json.dumps(card["onboarding"])


# ---------------------------------------------------------------------------
# Paid per-domain guard, search cap and replay safety
# ---------------------------------------------------------------------------


def test_paid_domain_limit_and_web_search_cap_are_atomic_and_unbilled(
    tmp_path: Path,
) -> None:
    class RecordingSearch:
        backend = "duckduckgo_lite"

        async def search_with_backend(self, query: str, max_results: int, *, allow_paid_providers: bool = True):
            from app.search_service import SearchHit

            return [SearchHit("Hit", "https://example.com/hit", "Snippet", 1)], "duckduckgo_lite"

    settings = make_settings(
        tmp_path,
        paid_per_domain_hourly_limit=2,
        paid_web_search_daily_cap=2,
    )
    app = make_app(
        settings,
        fetcher=FakeFetcher(),
        auditor=FakeAuditor(),
        search_service=RecordingSearch(),
    )
    with TestClient(app) as client:
        topup, _ = prepaid_session(client, 5000)
        headers = auth_headers(topup)
        first = client.post("/v1/clean-markdown", json={"url": "https://www.example.com/a"}, headers=headers)
        second = client.post("/v1/clean-markdown", json={"url": "https://example.com/b"}, headers=headers)
        assert first.status_code == 200 and second.status_code == 200
        assert second.headers["x-l402-balance-remaining"] == "5480"
        limited = client.post("/v1/clean-markdown", json={"url": "https://example.com/c"}, headers=headers)
        assert limited.status_code == 429
        assert limited.json()["error"] == "paid_domain_rate_limited"
        assert int(limited.headers["retry-after"]) >= 1
        assert app.state.store.prepaid_balance(topup_id := _payment_id(topup)) == 5480
        other = client.post("/v1/clean-markdown", json={"url": "https://other.test/x"}, headers=headers)
        assert other.status_code == 200
        assert app.state.store.prepaid_balance(topup_id) == 5470

        # Unauthenticated search attempts do not consume the paid search cap.
        for _ in range(2):
            challenge = client.post("/v1/web-search", json={"query": "l402"})
            assert challenge.status_code == 402
        search_payload = {"query": "l402", "max_results": 3}
        one = client.post("/v1/web-search", json=search_payload, headers=headers)
        two = client.post("/v1/web-search", json=search_payload, headers=headers)
        assert one.status_code == 200 and two.status_code == 200
        assert two.headers["x-l402-balance-remaining"] == "5430"
        search_blocked = client.post("/v1/web-search", json=search_payload, headers=headers)
        assert search_blocked.status_code == 429
        assert search_blocked.json()["error"] == "paid_web_search_cap_reached"
        assert app.state.store.prepaid_balance(topup_id) == 5430
        assert topup_id


def _payment_id(challenge: dict[str, Any]) -> str:
    from test_suite import macaroon_payment_id

    return macaroon_payment_id(challenge)


def test_replayed_single_use_token_cannot_burn_paid_domain_quota(tmp_path: Path) -> None:
    settings = make_settings(
        tmp_path,
        paid_per_domain_hourly_limit=2,
        paid_domain_global_hourly_limit=2,
    )
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    payload = {"url": "https://replay.test/a"}
    with TestClient(app) as client:
        first = request_challenge(client, "/v1/clean-markdown", payload)
        ok = client.post("/v1/clean-markdown", json=payload, headers=auth_headers(first))
        assert ok.status_code == 200
        for _ in range(3):
            replay = client.post("/v1/clean-markdown", json=payload, headers=auth_headers(first))
            assert replay.status_code == 401 and _strip_agent_fields(replay.json()) == UNAUTHORIZED_BODY
        second = request_challenge(client, "/v1/clean-markdown", payload)
        ok2 = client.post("/v1/clean-markdown", json=payload, headers=auth_headers(second))
        assert ok2.status_code == 200, ok2.text
        # The hourly limit is checked before a new single-use invoice is issued,
        # so the client gets HTTP 429 without paying for a token that would be refused.
        blocked = client.post("/v1/clean-markdown", json=payload)
        assert blocked.status_code == 429
        assert blocked.json()["error"] == "paid_domain_rate_limited"
        assert "invoice" not in blocked.json()
        store = app.state.store
        assert store.payment_count == 2
        conn = sqlite3.connect(str(tmp_path / "api_state.db"))
        try:
            open_challenges = conn.execute(
                "SELECT COUNT(*) FROM challenges WHERE status = 'open'"
            ).fetchone()[0]
        finally:
            conn.close()
        assert open_challenges == 0


# ---------------------------------------------------------------------------
# Alert webhook, NWC circuit breaker and event payloads
# ---------------------------------------------------------------------------


def test_alert_notifier_payload_and_failures(caplog: pytest.LogCaptureFixture) -> None:
    captured: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        return httpx.Response(204)

    notifier = AlertNotifier(
        "https://hooks.example/secret-path-token",
        timeout_seconds=0.5,
        transport=httpx.MockTransport(handler),
        clock=lambda: 1_700_000_000.0,
    )
    assert notifier.enabled is True
    assert asyncio.run(notifier.send("nwc_circuit_open", "opened", {"failures": 3})) is True
    assert len(captured) == 1
    sent = captured[0]
    assert str(sent.url) == "https://hooks.example/secret-path-token"
    assert sent.method == "POST"
    assert sent.headers["user-agent"] == "SatFetch-Alerts/1.3.0"
    payload = json.loads(sent.content)
    assert payload["service"] == "satsforge-l402"
    assert payload["event"] == "nwc_circuit_open" and payload["message"] == "opened"
    assert payload["timestamp"] == "2023-11-14T22:13:20Z"
    assert payload["details"] == {"failures": 3}
    assert "secret-path-token" not in sent.content.decode()

    default = AlertNotifier("")
    assert default.enabled is False
    assert asyncio.run(default.send("x", "y")) is False
    with pytest.raises(ValueError):
        AlertNotifier("https://user:pass@hooks.example/x")
    with pytest.raises(ValueError):
        AlertNotifier("ftp://hooks.example/x")

    failing = AlertNotifier(
        "https://hooks.example/private-token",
        transport=httpx.MockTransport(lambda request: httpx.Response(500)),
    )
    assert asyncio.run(failing.send("event", "message")) is False

    def broken(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("offline")

    offline = AlertNotifier(
        "https://hooks.example/private-token",
        transport=httpx.MockTransport(broken),
    )
    caplog.set_level("WARNING", logger="app.alerts")
    assert asyncio.run(offline.send("event", "message")) is False
    assert "private-token" not in caplog.text

    async def emit_and_close() -> None:
        emitted: list[httpx.Request] = []

        def collecting(request: httpx.Request) -> httpx.Response:
            emitted.append(request)
            return httpx.Response(200)

        live = AlertNotifier(
            "https://hooks.example/x",
            transport=httpx.MockTransport(collecting),
        )
        live.emit("audit_chain_invalid", "chain failed", {"reason": "row hash mismatch"})
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        assert len(emitted) == 1
        await live.aclose()

    asyncio.run(emit_and_close())


def test_nwc_circuit_breaker_emits_alert_only_on_transition() -> None:
    events: list[tuple[str, str, dict[str, Any]]] = []
    backend = object.__new__(AlbyNwcBackend)
    backend._consecutive_create_failures = 0
    backend._circuit_threshold = 3
    backend._circuit_cooldown = 60.0
    backend._clock = lambda: 100.0
    backend._circuit_open_until = 0.0
    backend._alert_callback = None
    backend.set_alert_callback(lambda e, m, d: events.append((e, m, d)))
    backend._record_create_failure()
    backend._record_create_failure()
    assert events == []
    backend._record_create_failure()
    assert len(events) == 1
    assert events[0][0] == "nwc_circuit_open"
    assert events[0][2]["provider"] == "alby_nwc" and events[0][2]["failures"] == 3
    assert backend._circuit_open_until == 160.0
    # Still open: repeated failures do not spam the webhook.
    backend._record_create_failure()
    assert len(events) == 1
    backend._clock = lambda: 161.0
    backend._record_create_failure()
    assert len(events) == 2


def test_quick_check_failure_at_startup_sends_alert_before_aborting(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    delivered: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        delivered.append(request)
        return httpx.Response(204)

    notifier = AlertNotifier(
        "https://hooks.example/startup-alert",
        transport=httpx.MockTransport(handler),
    )

    def broken_initialize(self: StateStore) -> None:
        class BrokenConn:
            def execute(self, sql: str) -> Any:
                raise sqlite3.DatabaseError("database disk image is malformed")

        self._verify_integrity(BrokenConn())  # type: ignore[arg-type]

    monkeypatch.setattr(StateStore, "initialize", broken_initialize)
    app = make_app(
        make_settings(tmp_path),
        fetcher=FakeFetcher(),
        auditor=FakeAuditor(),
        alert_notifier=notifier,
    )
    with pytest.raises(StateStoreError):
        with TestClient(app):
            pass
    assert len(delivered) == 1
    payload = json.loads(delivered[0].content)
    assert payload["event"] == "sqlite_quick_check_failed"
    assert payload["details"]["database"] == "api_state.db"


def test_settings_validate_alert_and_renderer_urls(tmp_path: Path) -> None:
    settings = make_settings(
        tmp_path,
        alert_webhook_url="https://hooks.example/notify?token=abc",
        renderer_url="http://renderer:8000/",
        renderer_internal_token=SecretStr("token"),
    )
    assert settings.alert_webhook_url == "https://hooks.example/notify?token=abc"
    assert settings.renderer_url == "http://renderer:8000"
    assert Settings.model_fields["paid_per_domain_hourly_limit"].default == 60
    assert Settings.model_fields["paid_web_search_daily_cap"].default == 500
    assert Settings.model_fields["prepaid_macaroon_expiry_seconds"].default == 31_536_000
    for bad in (
        {"alert_webhook_url": "https://user:pass@hooks.example/x"},
        {"alert_webhook_url": "ftp://hooks.example/x"},
        {"renderer_url": "http://user:pass@renderer:8000"},
        {"renderer_url": "http://renderer:8000/path"},
    ):
        with pytest.raises(Exception):
            make_settings(tmp_path, **bad)


# ---------------------------------------------------------------------------
# Badge, 402 conversion text and growth docs/entrypoints
# ---------------------------------------------------------------------------


def test_badge_svg_unit_helpers(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    zero = build_sustainability_svg(settings, None)
    assert "0% of EUR 15.00" in zero and BADGE_CSP == "default-src 'none'; style-src 'unsafe-inline'"
    half = build_sustainability_svg(settings, {"realized_revenue_eur": 7.5})
    assert "50% of EUR 15.00" in half
    assert "Self-Sustenance" in half and 'role="img"' in half
    lowered = half.lower()
    assert "<script" not in lowered and "href=" not in lowered and "<image" not in lowered
    assert "url(" not in lowered and "https://" not in lowered
    assert half.startswith('<svg xmlns="http://www.w3.org/2000/svg"')
    full = build_sustainability_svg(settings, {"realized_revenue_eur": 999.0})
    assert "100% of EUR 15.00" in full
    assert sustainability_progress_pct(settings, {"realized_revenue_eur": 7.5}) == 50.0
    assert sustainability_progress_pct(settings, None) == 0.0


def test_badge_endpoint_get_head_and_live_progress(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, revenue_goal_eur=1.0, fallback_btc_eur_rate=1_000_000.0)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        head = client.head("/badge/sustainability.svg")
        initial = client.get("/badge/sustainability.svg")
        assert head.status_code == 200 and head.content == b""
        assert initial.status_code == 200
        assert initial.headers["content-type"].startswith("image/svg+xml")
        assert initial.headers["content-security-policy"] == BADGE_CSP
        assert initial.headers["cache-control"] == "no-store"
        assert int(head.headers["content-length"]) == len(initial.content)
        assert "0% of EUR 1.00" in initial.text
        assert "<svg" in initial.text and "Self-Sustenance" in initial.text

        payload = {"url": "https://example.com/article"}
        challenge = request_challenge(client, "/v1/clean-markdown", payload)
        paid = client.post("/v1/clean-markdown", json=payload, headers=auth_headers(challenge))
        assert paid.status_code == 200, paid.text
        progressed = client.get("/badge/sustainability.svg")
        assert progressed.status_code == 200
        match = re.search(r"(\d+)% of EUR 1\.00", progressed.text)
        assert match is not None and int(match.group(1)) >= 1
        assert progressed.headers["content-security-policy"] == BADGE_CSP


def test_payment_required_body_onboarding_and_badge_reference(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        response = client.post("/v1/clean-markdown", json={"url": "https://example.com/article"})
        assert response.status_code == 402
        assert response.headers["www-authenticate"].startswith("L402 ")
        body = response.json()
        assert body["no_account_required"] is True
        assert body["no_credit_card_required"] is True
        assert body["no_kyc_required"] is True
        assert body["topup_page"] == f"{PUBLIC_BASE}/topup"
        assert "uvx" in body["mcp_command"] and "satsforge-mcp" in body["mcp_command"]
        assert body["topup"]["recommended_sats"] == 5000
        assert 5000 in body["topup"]["amounts_sats"]
        joined = " ".join(body["instructions"]) + " " + body["message"]
        for needle in ("No account, credit card or KYC", "5,000-sat", "/topup", "1,100 metadata calls", "satsforge-mcp"):
            assert needle in joined, needle
        openapi = app.openapi()
        props = openapi["paths"]["/v1/clean-markdown"]["post"]["responses"]["402"]["content"][
            "application/json"
        ]["schema"]["properties"]
        for key in (
            "no_account_required",
            "no_credit_card_required",
            "no_kyc_required",
            "mcp_command",
            "topup_page",
        ):
            assert key in props, key


def test_pyproject_entrypoint_and_docs_contracts() -> None:
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["project"]["version"] == "1.3.0"
    assert pyproject["project"]["scripts"]["satsforge-mcp"] == "mcp_server:main"
    assert "mcp_server" in pyproject["tool"]["setuptools"]["py-modules"]
    assert "app" in pyproject["tool"]["setuptools"]["packages"]
    import mcp_server

    assert callable(mcp_server.main)

    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "badge/sustainability.svg" in readme
    assert "https://glama.ai/mcp/servers/satsforge-labs/satsforge-l402-api" in readme
    assert "mcp-index.tensorblock.co" in readme and "tensorblock.co/mcp/servers" in readme
    assert "| | SatFetch L402 | Traditional APIs |" in readme
    assert "EUR 0/month" in readme and "No API key" in readme and "pay per sat" in readme
    assert "uvx satsforge-mcp" in readme
    assert "Claude or Cursor" in readme
    for example in (
        "python_prepaid_agent.py",
        "domain_security_auditor.py",
        "competitor_changelog_monitor.py",
        "live_research_brief.py",
        "js_page_extractor.py",
    ):
        assert example in readme
    assert 160 <= len(readme.splitlines()) <= 280

    security = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
    assert 45 <= len(security.splitlines()) <= 75
    assert "TIOCSTI" not in security and "0x5412" not in security
    assert "TIOCSTI" not in readme and "TIOCLINUX" not in readme
    for needle in (
        "15-minute disaster recovery",
        "Coinos NWC",
        "LNbits",
        "Tailscale",
        "internal_renderer",
        "verify_audit_chain",
        "365 days sliding expiry after last successful activity",
    ):
        assert needle in security, needle

    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "## [1.1.6] - 2026-12-23" in changelog
    assert "## [1.1.5] - 2026-12-22" in changelog
    assert "AGENTS.md" in changelog
    # AGENTS.md is a local-only guidance file and is not present in clean CI checkouts.
    agents_path = ROOT / "AGENTS.md"
    if agents_path.is_file():
        agents = agents_path.read_text(encoding="utf-8")
        for needle in ("APP_VERSION", "CHANGELOG.md", "README.md", "Paggayoue", "pytest"):
            assert needle in agents, needle

    server = json.loads((ROOT / "server.json").read_text(encoding="utf-8"))
    meta = server["_meta"]["io.modelcontextprotocol.registry/publisher-provided"]
    assert meta["badgeUrl"].endswith("/badge/sustainability.svg")
    assert "satsforge-mcp" in meta["mcpCommand"]
    assert set(meta["actionTriggers"]) == {
        "render_extract",
        "dns_ssl_audit",
        "pdf_to_markdown",
        "site_report",
        "screenshot_pdf",
        "webhook_box",
        "clean_markdown",
        "extract_metadata",
        "web_search",
        "fix_lookup",
        "agent_reputation",
        "vault_put",
        "fix_contribute",
        "vault_get",
        "vault_delete",
        "escrow_create",
        "escrow_submit",
        "escrow_verify",
        "webhook_inspect",
        "structured_extract",
        "semantic_diff",
        "diff_monitor",
        "llms_audit",
        "verify_receipt",
        "workflow",
        "table_extract",
    }


def test_goal_badge_and_milestone_use_realized_revenue_not_unspent_topup(tmp_path: Path) -> None:
    settings = make_settings(
        tmp_path,
        revenue_goal_eur=1.0,
        fallback_btc_eur_rate=1_000_000.0,
    )
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        topup, _ = prepaid_session(client, 5000)
        initial_badge = client.get("/badge/sustainability.svg")
        assert "0% of EUR 1.00" in initial_badge.text
        report = app.state.store.report(btc_eur_rate=1_000_000.0)
        # 5,000 sats at 1,000,000 EUR/BTC = EUR 50.00 collected cash, but it is deferred.
        assert report["collected_cash_eur"] == pytest.approx(50.0)
        assert report["realized_revenue_eur"] == 0.0
        assert report["deferred_revenue_eur"] == pytest.approx(50.0)
        assert report["goal_exceeded"] is False
        assert report["eur_remaining_to_goal"] == pytest.approx(1.0)
        assert report["digest"]["goal"]["goal_exceeded"] is False

        spent = client.post(
            "/v1/clean-markdown",
            json={"url": "https://example.com/article"},
            headers=auth_headers(topup),
        )
        assert spent.status_code == 200, spent.text
        assert "x-revenue-milestone" not in spent.headers
        progressed = client.get("/badge/sustainability.svg")
        assert "10% of EUR 1.00" in progressed.text
        report2 = app.state.store.report(btc_eur_rate=1_000_000.0)
        assert report2["collected_cash_eur"] == pytest.approx(50.0)
        assert report2["realized_revenue_sats"] == 10
        assert report2["realized_revenue_eur"] == pytest.approx(0.10)
        assert report2["goal_exceeded"] is False
        assert report2["eur_remaining_to_goal"] == pytest.approx(0.90)


def test_paid_domain_guard_groups_subdomains_under_registrable_domain(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, paid_per_domain_hourly_limit=2)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        topup, _ = prepaid_session(client, 5000)
        headers = auth_headers(topup)
        first = client.post("/v1/clean-markdown", json={"url": "https://a.example.com/one"}, headers=headers)
        second = client.post("/v1/clean-markdown", json={"url": "https://b.example.com/two"}, headers=headers)
        assert first.status_code == 200 and second.status_code == 200
        blocked = client.post("/v1/clean-markdown", json={"url": "https://c.example.com/three"}, headers=headers)
        assert blocked.status_code == 429 and blocked.json()["error"] == "paid_domain_rate_limited"
        other = client.post("/v1/clean-markdown", json={"url": "https://other.test/x"}, headers=headers)
        assert other.status_code == 200
        assert app.state.store.prepaid_balance(_payment_id(topup)) == 5470


async def test_alert_notifier_cooldown_dedupes_repeated_event_alerts() -> None:
    emitted: list[httpx.Request] = []
    clock = [1_000.0]

    def collecting(request: httpx.Request) -> httpx.Response:
        emitted.append(request)
        return httpx.Response(204)

    notifier = AlertNotifier(
        "https://hooks.example/x",
        transport=httpx.MockTransport(collecting),
        clock=lambda: clock[0],
        cooldown_seconds=300.0,
    )
    try:
        for _ in range(5):
            notifier.emit("audit_chain_invalid", "chain failed", {"reason": "row hash mismatch"})
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        assert len(emitted) == 1
        clock[0] = 1_200.0
        notifier.emit("audit_chain_invalid", "chain failed", {"reason": "row hash mismatch"})
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        assert len(emitted) == 1
        # A different event is not blocked by the first event's cooldown.
        notifier.emit("nwc_circuit_open", "opened", {"failures": 3})
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        assert len(emitted) == 2
        clock[0] = 1_301.0
        notifier.emit("audit_chain_invalid", "chain failed", {"reason": "row hash mismatch"})
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        assert len(emitted) == 3
    finally:
        await notifier.aclose()


def test_seccomp_blocks_terminal_ioctls_and_filters_prctl() -> None:
    profile = json.loads((ROOT / "seccomp-chrome.json").read_text(encoding="utf-8"))
    assert profile["defaultAction"] == "SCMP_ACT_ERRNO"
    assert profile["defaultErrnoRet"] == 1
    errno_rules = [rule for rule in profile["syscalls"] if rule["action"] == "SCMP_ACT_ERRNO"]
    ioctl_rules = [rule for rule in errno_rules if rule["names"] == ["ioctl"]]
    assert len(ioctl_rules) == 2
    assert all(rule["errnoRet"] == 1 for rule in ioctl_rules)
    assert sorted(int(rule["args"][0]["value"]) for rule in ioctl_rules) == [0x5412, 0x541C]
    assert all(rule["args"][0]["index"] == 1 for rule in ioctl_rules)

    unconditional = {
        name
        for rule in profile["syscalls"]
        if rule["action"] == "SCMP_ACT_ALLOW" and not rule.get("args")
        for name in rule["names"]
    }
    assert "prctl" not in unconditional
    assert "ioctl" not in unconditional
    ioctl_allow = [
        rule
        for rule in profile["syscalls"]
        if rule["action"] == "SCMP_ACT_ALLOW" and rule["names"] == ["ioctl"]
    ]
    allowed_ioctl_values = {int(rule["args"][0]["value"]) for rule in ioctl_allow}
    assert {0x5401, 0x5410, 0x541B, 0x5421} <= allowed_ioctl_values
    assert 0x5412 not in allowed_ioctl_values and 0x541C not in allowed_ioctl_values
    assert all(rule["args"][0]["index"] == 1 for rule in ioctl_allow)
    prctl = [
        rule
        for rule in profile["syscalls"]
        if rule["action"] == "SCMP_ACT_ALLOW" and rule["names"] == ["prctl"]
    ]
    options = {int(rule["args"][0]["value"]) for rule in prctl}
    assert {1, 4, 15, 22, 38, 39, 47} <= options
    assert 0 not in options
    for kept in ("chroot", "fork", "execve"):
        assert kept in unconditional


_AGENT_ERROR_FIELDS = {"agent_instruction", "fault_source", "charged_sats", "retryable", "working_example"}


def _strip_agent_fields(body):
    if not isinstance(body, dict):
        return body
    return {key: value for key, value in body.items() if key not in _AGENT_ERROR_FIELDS}

"""v1.2.2 Batch F regression tests: zero-trace privacy, proxy/seccomp/CDN and MCP hardening."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import inspect
import json
import logging
import os
import sqlite3
import stat
from pathlib import Path
from typing import Any

import httpx
import pytest

import mcp_server
from app.bolt11 import SESSION_SPEND_WINDOW_SECONDS, SessionSpendTracker
from app.browser_proxy import SafeBrowserProxy
from app.config import Settings
from app.docs_page import build_redoc_page
from app.http_guards import (
    SecurityHeadersMiddleware,
    classify_user_agent,
    configure_privacy_hmac,
    get_client_ip,
    hash_client_identifier,
    hash_request_fingerprint,
    hash_target_domain,
)
from app.page_security import document_page_csp
from app.state_store import StateStore
from test_suite import FakeAuditor, FakeFetcher, FakeRenderer, make_settings

ROOT = Path(__file__).resolve().parents[1]
HMAC_SECRET = "v122-test-hmac-secret-key-4f8b2c6d9e1a3f7b5c0d2e8a"


def _service_block(compose: str, name: str) -> str:
    lines = compose.splitlines()
    start = lines.index(f"  {name}:") + 1
    block: list[str] = []
    for line in lines[start:]:
        if line.startswith("  ") and not line.startswith("   "):
            break
        block.append(line)
    return "\n".join(block)


class _Writer:
    def __init__(self) -> None:
        self.data = bytearray()
        self.closed = False
        self.eof = False

    def write(self, chunk: bytes) -> None:
        self.data.extend(chunk)

    async def drain(self) -> None:
        return None

    def can_write_eof(self) -> bool:
        return True

    def write_eof(self) -> None:
        self.eof = True

    def close(self) -> None:
        self.closed = True


class _Resolver:
    async def resolve_public_ips(self, host: str, port: int) -> list[str]:
        return ["93.184.216.34"]

    async def resolve_public_ip(self, host: str, port: int) -> str:
        return "93.184.216.34"


def _reader(payload: bytes) -> asyncio.StreamReader:
    reader = asyncio.StreamReader()
    reader.feed_data(payload)
    reader.feed_eof()
    return reader


def test_hmac_client_identifier_domain_and_fingerprint_hashing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("L402_SECRET_KEY", HMAC_SECRET)
    monkeypatch.delenv("DEMO_MODE", raising=False)
    configure_privacy_hmac(None, demo_mode=False)

    expected_ip = hmac.new(HMAC_SECRET.encode(), b"198.51.100.7", hashlib.sha256).hexdigest()[:32]
    expected_domain = hmac.new(HMAC_SECRET.encode(), b"example.com", hashlib.sha256).hexdigest()[:32]
    expected_fp = hmac.new(HMAC_SECRET.encode(), b"payload-fingerprint", hashlib.sha256).hexdigest()[:32]

    assert hash_client_identifier("198.51.100.7") == expected_ip
    assert hash_client_identifier("198.51.100.7") != hashlib.sha256(b"l402-client:198.51.100.7").hexdigest()[:32]
    assert hash_target_domain("Example.COM.") == expected_domain
    assert hash_request_fingerprint(" PAYLOAD-FINGERPRINT ") == expected_fp

    # Demo mode allows a deterministic fallback only when the live secret is absent.
    monkeypatch.delenv("L402_SECRET_KEY")
    configure_privacy_hmac(None, demo_mode=True)
    demo_hash = hash_client_identifier("198.51.100.7")
    assert len(demo_hash) == 32 and demo_hash == hash_client_identifier("198.51.100.7")
    configure_privacy_hmac(None, demo_mode=False)
    monkeypatch.delenv("DEMO_MODE", raising=False)
    with pytest.raises(RuntimeError):
        hash_client_identifier("198.51.100.7")

    monkeypatch.setenv("L402_SECRET_KEY", HMAC_SECRET)
    configure_privacy_hmac(HMAC_SECRET, demo_mode=False)
    clock = [1_700_000_000.0]
    store = StateStore(
        tmp_path / "state.db",
        clock=lambda: clock[0],
        free_calls_per_window=20,
        free_domain_hourly_limit=0,
        ledger_hmac_key=HMAC_SECRET,
    )
    store.initialize()
    try:
        result = store.reserve_paid_quota(
            reservation_id="res-v122",
            token_id="token-v122",
            target_domain="PrivateSite.example",
            domain_limit=5,
            domain_global_limit=5,
        )
        assert result.allowed is True
        fingerprint = "f" * 64
        for index in range(5):
            reservation = store.reserve_free_call(
                f"198.51.{100 + index}.{index + 1}",
                "/v1/clean-markdown",
                target_domain="PrivateSite.example",
                fingerprint=fingerprint,
            )
            assert reservation is not None
            store.commit_free_call(reservation.reservation_id)
        blocked = store.reserve_free_call(
            "203.0.113.99",
            "/v1/clean-markdown",
            target_domain="PrivateSite.example",
            fingerprint=fingerprint,
        )
        assert blocked is None
    finally:
        store.close()

    domain_hash = hash_target_domain("PrivateSite.example")
    fingerprint_hash = hash_request_fingerprint(fingerprint)
    state = sqlite3.connect(str(tmp_path / "state.db"))
    ephemeral = sqlite3.connect(str(tmp_path / "ephemeral.db"))
    try:
        reservation_keys = [
            row[0]
            for row in ephemeral.execute(
                "SELECT key FROM paid_quota_reservations WHERE key != ''"
            ).fetchall()
        ]
        assert f"paid:domain:token:token-v122:{domain_hash}" in reservation_keys
        assert f"paid:domain:global:{domain_hash}" in reservation_keys
        free_rows = ephemeral.execute("SELECT target_domain, fingerprint FROM free_calls").fetchall()
        assert free_rows and all(row[0] == domain_hash and row[1] == fingerprint_hash for row in free_rows)
        cooldown_rows = ephemeral.execute("SELECT fingerprint FROM fingerprint_cooldowns").fetchall()
        assert cooldown_rows == [(fingerprint_hash,)]
        dump = "\n".join(state.iterdump()) + "\n" + "\n".join(ephemeral.iterdump())
        assert "PrivateSite.example" not in dump.lower()
        assert "privatesite.example" not in dump.lower()
        assert fingerprint not in dump
    finally:
        state.close()
        ephemeral.close()


def test_paid_networks_ttl_cleanup_and_config_default(tmp_path: Path) -> None:
    assert Settings.model_fields["paid_network_retention_days"].default == 30
    clock = [1_700_000_000.0]
    store = StateStore(
        tmp_path / "paid.db",
        clock=lambda: clock[0],
        paid_network_retention_days=30,
        ledger_hmac_key=HMAC_SECRET,
    )
    store.initialize()
    try:
        conn = sqlite3.connect(str(tmp_path / "paid.db"))
        try:
            old = clock[0] - 31 * 86_400.0
            recent = clock[0] - 29 * 86_400.0
            conn.executemany(
                "INSERT INTO paid_networks(network, first_paid_at, last_paid_at, settled_payments) "
                "VALUES(?, ?, ?, 1)",
                [("198.51.100.0/24", old, old), ("203.0.113.0/24", recent, recent)],
            )
            conn.commit()
        finally:
            conn.close()
        store.cleanup_transient_data()
        conn = sqlite3.connect(str(tmp_path / "paid.db"))
        try:
            networks = [row[0] for row in conn.execute("SELECT network FROM paid_networks").fetchall()]
        finally:
            conn.close()
        assert networks == ["203.0.113.0/24"]
        clock[0] += 2 * 86_400.0
        store.cleanup_transient_data()
        conn = sqlite3.connect(str(tmp_path / "paid.db"))
        try:
            assert conn.execute("SELECT COUNT(*) FROM paid_networks").fetchone()[0] == 0
            # The legacy payment/challenge fallback must also respect the paid-network TTL.
            old_paid_at = clock[0] - 31 * 86_400.0
            conn.execute(
                "INSERT INTO payments(payment_id, payment_hash, endpoint, amount_sats, provider, kind, created_at) "
                "VALUES(?, ?, '/v1/clean-markdown', 10, 'lnbits', 'single', ?)",
                ("pay-old-network", "hash-old", old_paid_at),
            )
            conn.execute(
                "INSERT INTO challenges(payment_id, client_ip, network, endpoint, amount_sats, kind, "
                "macaroon, invoice, payment_hash, expires_at, invoice_expires_at, provider, created_at, status) "
                "VALUES(?, '', ?, '/v1/clean-markdown', 10, 'single', 'm', 'i', 'h', ?, ?, 'lnbits', ?, 'consumed')",
                (
                    "pay-old-network",
                    "198.51.100.0/24",
                    int(old_paid_at + 300),
                    int(old_paid_at + 300),
                    old_paid_at,
                ),
            )
            conn.commit()
            assert store._is_paying_in_tx(
                conn, "198.51.100.0/24", None, now=clock[0]
            ) is False
            conn.execute(
                "UPDATE payments SET created_at = ? WHERE payment_id = 'pay-old-network'",
                (clock[0] - 86_400.0,),
            )
            conn.commit()
            assert store._is_paying_in_tx(
                conn, "198.51.100.0/24", None, now=clock[0]
            ) is True
        finally:
            conn.close()
    finally:
        store.close()


def test_expired_open_invoice_clears_exact_client_ip_immediately(tmp_path: Path) -> None:
    clock = [1_700_000_000.0]
    store = StateStore(tmp_path / "challenge.db", clock=lambda: clock[0], ledger_hmac_key=HMAC_SECRET)
    store.initialize()
    try:
        saved = store.save_challenge(
            {
                "payment_id": "pay-v122",
                "client_ip": "198.51.100.77",
                "endpoint": "/v1/clean-markdown",
                "amount_sats": 10,
                "kind": "single",
                "macaroon": "macaroon",
                "invoice": "invoice",
                "payment_hash": "hash",
                "expires_at": clock[0] + 300 + 86_400,
                "invoice_expires_at": clock[0] + 300,
                "provider": "demo",
                "now_epoch": clock[0],
            },
            max_open=10,
            max_per_ip_hour=10,
            max_open_prefix=10,
            max_prefix_per_hour=10,
        )
        assert saved is True
        conn = sqlite3.connect(str(tmp_path / "challenge.db"))
        try:
            assert conn.execute("SELECT client_ip FROM challenges WHERE payment_id='pay-v122'").fetchone()[0] == "198.51.100.77"
        finally:
            conn.close()
        clock[0] += 301.0
        assert store.scrub_expired_challenge_client_ips() == 1
        conn = sqlite3.connect(str(tmp_path / "challenge.db"))
        try:
            row = conn.execute(
                "SELECT client_ip, status, network FROM challenges WHERE payment_id='pay-v122'"
            ).fetchone()
            assert row[0] == "" and row[1] == "open" and row[2] == "198.51.100.0/24"
        finally:
            conn.close()
    finally:
        store.close()


def test_browser_proxy_byte_budget_is_per_connection_and_half_close_preserves_data() -> None:
    async def run() -> None:
        proxy = SafeBrowserProxy(_Resolver(), connect_timeout=1.0, max_session_bytes=200)
        port = await proxy.start()
        responses = [
            b"HTTP/1.1 200 OK\r\nContent-Length: 500\r\nConnection: close\r\n\r\n" + b"A" * 500,
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        ]
        upstream_writers: list[_Writer] = []

        async def fake_open_upstream(ip: str, upstream_port: int) -> tuple[asyncio.StreamReader, Any]:
            writer = _Writer()
            upstream_writers.append(writer)
            return _reader(responses.pop(0)), writer

        proxy._open_upstream = fake_open_upstream  # type: ignore[method-assign]
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            try:
                writer.write(b"GET http://public.test/first HTTP/1.1\r\nHost: public.test\r\n\r\n")
                await writer.drain()
                await asyncio.wait_for(reader.read(), timeout=2.0)
            finally:
                writer.close()
            assert proxy.exceeded is True

            reader2, writer2 = await asyncio.open_connection("127.0.0.1", port)
            try:
                writer2.write(b"GET http://public.test/second HTTP/1.1\r\nHost: public.test\r\n\r\n")
                await writer2.drain()
                data = await asyncio.wait_for(reader2.read(), timeout=2.0)
            finally:
                writer2.close()
            assert data.endswith(b"ok")
            assert proxy.bytes_relayed <= proxy.max_session_bytes
        finally:
            await proxy.close()

        tunnel = SafeBrowserProxy(_Resolver(), connect_timeout=1.0, max_session_bytes=10_000)
        client_reader = _reader(b"hello")
        upstream_reader = asyncio.StreamReader()
        client_writer = _Writer()
        upstream_writer = _Writer()

        async def delayed_upstream() -> None:
            await asyncio.sleep(0.02)
            upstream_reader.feed_data(b"world")
            upstream_reader.feed_eof()

        feeder = asyncio.create_task(delayed_upstream())
        await tunnel._relay_both(client_reader, client_writer, upstream_reader, upstream_writer)
        await feeder
        assert bytes(upstream_writer.data) == b"hello"
        assert upstream_writer.eof is True
        assert bytes(client_writer.data) == b"world"
        assert client_writer.eof is True
        source = inspect.getsource(SafeBrowserProxy._relay_both)
        assert "FIRST_COMPLETED" not in source

    asyncio.run(run())


def test_seccomp_api_profile_and_compose_assignments() -> None:
    from app import seccomp

    api_profile = json.loads((ROOT / "seccomp-api.json").read_text(encoding="utf-8"))
    chrome_profile = json.loads((ROOT / "seccomp-chrome.json").read_text(encoding="utf-8"))
    assert seccomp.validate_profile(api_profile) == []
    assert seccomp.validate_profile(chrome_profile) == []
    clone_flags = 0x10000000
    rules = api_profile["syscalls"]
    assert not [rule for rule in rules if rule.get("names") == ["unshare"]]
    for rule in rules:
        if rule.get("names") == ["clone"]:
            for condition in rule.get("args", []):
                assert not (int(condition.get("valueTwo", 0)) & clone_flags)
        if rule.get("names") == ["setns"]:
            for condition in rule.get("args", []):
                assert int(condition.get("value", 0)) != clone_flags

    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    for service in ("api", "renderer-gateway", "renderer-egress"):
        block = _service_block(compose, service)
        assert "seccomp=./seccomp-api.json" in block, service
        assert "seccomp=./seccomp-chrome.json" not in block, service
    renderer_block = _service_block(compose, "renderer")
    assert "seccomp=./seccomp-chrome.json" in renderer_block
    assert "seccomp=./seccomp-api.json" not in renderer_block
    assert "PAID_NETWORK_RETENTION_DAYS" in _service_block(compose, "api")


def test_docs_have_zero_jsdelivr_and_coarse_request_logs(caplog: pytest.LogCaptureFixture) -> None:
    source = (ROOT / "app" / "http_guards.py").read_text(encoding="utf-8")
    assert "jsdelivr" not in source.lower()
    assert "DOCS_CSP" not in source
    redoc_page = build_redoc_page("https://api.example.test", "1.2.2")
    assert "jsdelivr" not in redoc_page.lower()
    from app.page_security import document_page_csp as doc_csp

    csp = doc_csp(redoc_page)
    assert "jsdelivr" not in csp.lower() and "default-src 'none'" in csp

    async def html_app(scope: Any, receive: Any, send: Any) -> None:
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/html")]})
        await send({"type": "http.response.body", "body": b"ok"})

    async def run_middleware() -> str:
        captured: list[dict[str, Any]] = []

        async def send(message: dict[str, Any]) -> None:
            captured.append(message)

        middleware = SecurityHeadersMiddleware(html_app, docs_enabled=True)
        await middleware(
            {"type": "http", "method": "GET", "path": "/redoc", "headers": [], "client": ("203.0.113.4", 443)},
            lambda: None,
            send,
        )
        start = next(message for message in captured if message["type"] == "http.response.start")
        headers = {name.decode().lower(): value.decode() for name, value in start["headers"]}
        return headers["content-security-policy"]

    middleware_csp = asyncio.run(run_middleware())
    assert "jsdelivr" not in middleware_csp.lower()
    assert middleware_csp.startswith("default-src 'none'")
    assert "script-src" in middleware_csp and "frame-ancestors 'none'" in middleware_csp

    assert classify_user_agent("curl/8.0") == "script-client"
    assert classify_user_agent("Mozilla/5.0 Chrome/120") == "browser"
    assert classify_user_agent("SatFetch-MCP/1.2.2") == "mcp-client"
    assert classify_user_agent("Googlebot/2.1") == "bot-crawler"
    assert classify_user_agent("") == "other"

    from app.http_guards import RequestLogMiddleware

    async def ok_app(scope: Any, receive: Any, send: Any) -> None:
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"{}"})

    middleware = RequestLogMiddleware(ok_app)
    with caplog.at_level(logging.INFO, logger="app.api"):
        caplog.clear()

        async def call() -> None:
            await middleware(
                {
                    "type": "http",
                    "method": "GET",
                    "path": "/v1/clean-markdown",
                    "raw_path": b"/v1/clean-markdown?secret=query-value",
                    "headers": [(b"user-agent", b"curl/8.0 secret-agent-detail")],
                    "client": ("203.0.113.77", 443),
                    "query_string": b"secret=query-value",
                },
                lambda: None,
                lambda message: asyncio.sleep(0),
            )

        asyncio.run(call())
    line = "\n".join(record.getMessage() for record in caplog.records)
    assert "ua=script-client" in line
    assert "secret-agent-detail" not in line
    assert "query-value" not in line and "secret=query" not in line


def test_privacy_page_and_markdown_document_endpoint_fields_and_retention() -> None:
    from app.discovery import build_privacy

    settings = make_settings(Path(os.environ.get("TEMP", "/tmp")) / "v122-privacy-doc")
    privacy = build_privacy(settings)

    def text(value: Any) -> str:
        return json.dumps(value)

    payload = text(privacy)
    stored_fields = privacy["stored_fields"]
    endpoint_data = stored_fields["endpoint_data"]
    for path in ("/v1/watch", "/v1/vault/put", "/v1/escrow/*", "/v1/report/share"):
        assert path in endpoint_data
        assert "stored_fields" in endpoint_data[path]
        assert "retention" in endpoint_data[path]
    retention = stored_fields["retention_seconds"]
    assert retention["paid_network_retention_seconds"] == 30 * 86400
    assert retention["watch_7d_seconds"] == 7 * 86400
    assert retention["watch_30d_seconds"] == 30 * 86400
    assert retention["vault_note_max_seconds"] == 30 * 86400
    assert retention["escrow_max_seconds"] == 86400
    assert retention["public_report_seconds"] == 7 * 86400
    assert "HMAC-SHA256" in payload
    assert "browser" in payload and "mcp-client" in payload and "bot-crawler" in payload

    markdown = (ROOT / "PRIVACY.md").read_text(encoding="utf-8")
    for needle in (
        "HMAC-SHA256",
        "L402_SECRET_KEY",
        "PAID_NETWORK_RETENTION_DAYS",
        "SET client_ip = ''",
        "/v1/watch",
        "/v1/vault/put",
        "/v1/escrow/*",
        "/v1/report/share",
        "604,800 seconds",
        "2,592,000 seconds",
        "86,400 seconds",
        "300 seconds",
        "31,536,000 seconds",
    ):
        assert needle in markdown, needle
    from app.pages import build_document_page

    html = build_document_page(settings, "Privacy statement", privacy, path="/privacy")
    assert "/v1/watch" in html and "/v1/report/share" in html and "HMAC-SHA256" in html


def test_session_spend_tracker_persists_for_24h_and_respects_disable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state_path = tmp_path / "spend.json"
    monkeypatch.setenv("L402_MCP_SESSION_STATE_PATH", str(state_path))
    now = [1_700_000_000.0]
    chmod_modes: list[int] = []
    real_chmod = os.chmod

    def spy_chmod(path: Any, mode: int, *args: Any, **kwargs: Any) -> None:
        chmod_modes.append(mode)
        return real_chmod(path, mode, *args, **kwargs)

    monkeypatch.setattr("app.bolt11.os.chmod", spy_chmod)
    first = SessionSpendTracker(clock=lambda: now[0])
    assert first.reserve(5, 10) is True
    first.commit(5)
    data = json.loads(state_path.read_text(encoding="utf-8"))
    assert data["session_spend"]["spent_sats"] == 5
    assert data["session_spend"]["window_seconds"] == SESSION_SPEND_WINDOW_SECONDS == 86_400
    assert 0o600 in chmod_modes

    # Existing payment-block state in the shared file is preserved.
    data["blocked_until"] = now[0] + 3600
    data["reason"] = "browser proxy crash"
    state_path.write_text(json.dumps(data), encoding="utf-8")

    second = SessionSpendTracker(clock=lambda: now[0])
    assert second.spent_sats == 5
    assert second.reserve(6, 10) is False
    assert second.reserve(5, 10) is True
    second.release(5)
    second.commit(1)
    merged = json.loads(state_path.read_text(encoding="utf-8"))
    assert merged["blocked_until"] == now[0] + 3600
    assert merged["reason"] == "browser proxy crash"
    assert merged["session_spend"]["spent_sats"] == 6
    if os.name == "posix":
        assert stat.S_IMODE(state_path.stat().st_mode) == 0o600

    now[0] += SESSION_SPEND_WINDOW_SECONDS + 1
    assert second.spent_sats == 0
    assert second.reserve(9, 10) is True

    # Empty env var disables persistence without breaking the in-memory cap.
    snapshot = state_path.read_text(encoding="utf-8")
    monkeypatch.setenv("L402_MCP_SESSION_STATE_PATH", "")
    disabled = SessionSpendTracker(clock=lambda: now[0])
    assert disabled.spent_sats == 0
    disabled.commit(7)
    assert disabled.spent_sats == 7
    assert state_path.read_text(encoding="utf-8") == snapshot

    # Default location is ~/.satsforge/mcp_session.json when no override is set.
    monkeypatch.delenv("L402_MCP_SESSION_STATE_PATH")
    monkeypatch.delenv("L402_MCP_STATE_FILE")
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "home"))
    default_tracker = SessionSpendTracker(clock=lambda: now[0])
    default_tracker.commit(3)
    assert (Path.home() / ".satsforge" / "mcp_session.json").is_file()


def test_nwc_url_file_and_untrusted_content_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    uri = "nostr+walletconnect://wallet.example.test?secret=file-secret-value"
    uri_file = tmp_path / "nwc.uri"
    uri_file.write_text(uri + "\n", encoding="utf-8")
    os.chmod(uri_file, 0o600)
    monkeypatch.setenv("L402_MCP_NWC_URL_FILE", str(uri_file))
    monkeypatch.setenv("L402_MCP_NWC_URL", "nostr+walletconnect://direct-env-should-not-win")
    client = mcp_server.L402Client(
        base_url="https://api.example.test",
        transport=httpx.MockTransport(lambda request: httpx.Response(200, json={})),
    )
    assert client.nwc_url == uri

    if os.name == "posix":
        os.chmod(uri_file, 0o644)
        with pytest.raises(ValueError, match="0600"):
            mcp_server.L402Client(
                base_url="https://api.example.test",
                transport=httpx.MockTransport(lambda request: httpx.Response(200, json={})),
            )
        os.chmod(uri_file, 0o600)

    monkeypatch.setenv("L402_MCP_NWC_URL_FILE", str(tmp_path / "missing.uri"))
    with pytest.raises(ValueError, match="NWC_URL_FILE"):
        mcp_server.L402Client(
            base_url="https://api.example.test",
            transport=httpx.MockTransport(lambda request: httpx.Response(200, json={})),
        )

    async def check_untrusted() -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/v1/escrow/submit":
                return httpx.Response(200, json={"escrow_id": "abcd", "status": "submitted"})
            if request.url.path.startswith("/v1/webhook-box/"):
                return httpx.Response(200, json={"requests": [{"body": "external"}]})
            if request.url.path == "/v1/webhook-box-trusted/1":
                return httpx.Response(200, json={"ok": True}, headers={"X-Content-Trust": "trusted"})
            return httpx.Response(200, json={"ok": True})

        fallback_client = mcp_server.L402Client(
            base_url="https://api.example.test",
            transport=httpx.MockTransport(handler),
            demo_preimage="",
            nwc_url="",
        )
        try:
            escrow = await fallback_client.request_json("GET", "/v1/escrow/submit")
            assert escrow["content_trust"] == "untrusted"
            assert escrow["content_trust_marker"] == "[UNTRUSTED EXTERNAL CONTENT]"
            assert escrow["untrusted_content"]["status"] == "submitted"
            webhook = await fallback_client.request_json("GET", "/v1/webhook-box/box123")
            assert webhook["content_trust"] == "untrusted"
            assert webhook["untrusted_content"]["requests"][0]["body"] == "external"
            normal = await fallback_client.request_json("GET", "/v1/status")
            assert "content_trust" not in normal and normal == {"ok": True}
            trusted = await fallback_client.request_json("GET", "/v1/webhook-box-trusted/1")
            assert "content_trust" not in trusted
        finally:
            await fallback_client.aclose()

    asyncio.run(check_untrusted())


def test_trusted_proxy_header_startup_warnings(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING, logger="app.config"):
        settings = make_settings(
            tmp_path,
            trust_proxy_headers=True,
            trusted_proxy_ips="",
            trusted_proxy_hops=0,
        )
    assert settings.proxy_header_warnings == [
        "TRUST_PROXY_HEADERS=true but TRUSTED_PROXY_IPS is empty; proxy headers are ignored.",
        "TRUST_PROXY_HEADERS=true but TRUSTED_PROXY_HOPS is below 1; proxy headers are ignored.",
    ]
    log_text = "\n".join(record.getMessage() for record in caplog.records)
    assert "TRUSTED_PROXY_IPS" in log_text and "TRUSTED_PROXY_HOPS" in log_text
    scope = {
        "type": "http",
        "client": ("127.0.0.1", 40000),
        "headers": [(b"x-forwarded-for", b"203.0.113.9")],
    }
    assert (
        get_client_ip(
            scope,
            True,
            trusted_proxy_ips="127.0.0.1/32",
            trusted_proxy_hops=0,
        )
        == "127.0.0.1"
    )
    with pytest.raises(Exception):
        make_settings(tmp_path, trust_proxy_headers=False, trusted_proxy_hops=0)


def test_marketplace_registration_stores_validated_ip_pin(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "marketplace.db", ledger_hmac_key=HMAC_SECRET)
    store.initialize()
    try:
        registered = store.marketplace_register(
            slug="pinned-tool",
            name="Pinned Tool",
            description="A pinned marketplace test tool for IP binding.",
            target_url="https://tool.example.com/api",
            target_pinned_ips=("93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"),
            price_sats=25,
            maker_token_hash=hashlib.sha256(b"maker").hexdigest(),
        )
        assert registered["ok"] is True
        tool = store.marketplace_get_tool("pinned-tool")
        assert tool is not None
        assert tool["target_pinned_ips"] == (
            "93.184.216.34,2606:2800:220:1:248:1893:25c8:1946"
        )
    finally:
        store.close()

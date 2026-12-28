"""Regression tests for v1.2.1 security hardening (Fase 5A/5B)."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import sqlite3
import sys
import time
import types
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

import app.a2a as a2a_module
import app.dns_ssl_service as dns_ssl_module
import app.remote_renderer as remote_renderer_module
import mcp_server
from app.bolt11 import decode_bolt11_invoice, encode_bolt11, verify_bech32
from app.bounded_json import (
    BoundedJSONError,
    MAX_JSON_DEPTH,
    loads_bounded,
)
from app.config import Settings
from app.dns_ssl_service import _inspect_tls_endpoint, analyze_certificate, hostname_matches
from app.errors import RenderError, StateStoreError, UpstreamTooLargeError
from app.lightning import LnbitsBackend, LightningError
from app.remote_renderer import RemoteRenderer
from app.search_service import WebSearchService
from app.state_store import StateStore
from app.remote_renderer import RENDERER_JSON_OVERHEAD_BYTES
from app.renderer import SCREENSHOT_MAX_BYTES
from test_suite import (
    FakeAuditor,
    FakeFetcher,
    FakeLightningBackend,
    auth_headers,
    make_app,
    make_bolt11,
    make_settings,
    prepaid_session,
    request_challenge,
)


def _deep_json(depth: int) -> str:
    return "[" * depth + "0" + "]" * depth


# ---------------------------------------------------------------------------
# Finding 1: bounded JSON parsing on every trust boundary
# ---------------------------------------------------------------------------


def test_bounded_json_limits_size_depth_strings_and_constants() -> None:
    assert loads_bounded(_deep_json(MAX_JSON_DEPTH)) is not None
    with pytest.raises(BoundedJSONError) as too_deep:
        loads_bounded(_deep_json(MAX_JSON_DEPTH + 1))
    assert too_deep.value.reason == "too_deep"
    with pytest.raises(BoundedJSONError) as too_large:
        loads_bounded(b"[" + b"0," * 100 + b"0]", max_bytes=32)
    assert too_large.value.reason == "too_large"
    with pytest.raises(BoundedJSONError):
        loads_bounded('{"a": NaN}')
    # Brackets inside strings must not count as nesting.
    assert loads_bounded(json.dumps({"url": "[" * 100 + "]" * 100}))["url"].startswith("[")
    with pytest.raises(BoundedJSONError) as duplicate:
        loads_bounded('{"a": 1, "a": 2}', reject_duplicate_keys=True)
    assert duplicate.value.reason == "duplicate_key"


def test_deep_json_http_request_is_rejected_before_invoice_or_free_use(tmp_path: Path) -> None:
    backend = FakeLightningBackend()
    settings = make_settings(tmp_path, free_calls_per_window=0)
    app = make_app(
        settings,
        lightning_backend=backend,
        fetcher=FakeFetcher(),
        auditor=FakeAuditor(),
    )
    payload = (
        b'{"url":"https://example.com","nested":'
        + _deep_json(MAX_JSON_DEPTH + 5).encode()
        + b"}"
    )
    with TestClient(app) as client:
        response = client.post(
            "/v1/clean-markdown", content=payload, headers={"Content-Type": "application/json"}
        )
        assert response.status_code in (400, 422)
        assert response.status_code != 500
        assert backend.invoices == []
        assert client.post("/v1/clean-markdown", json={"url": 1}).status_code == 422
    assert app.state.store.payment_count == 0


def test_deep_json_is_rejected_on_a2a_mcp_eur_search_lightning_and_renderer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    deep = _deep_json(MAX_JSON_DEPTH + 4)
    with pytest.raises(a2a_module.A2ARequestError):
        a2a_module._load_json_object_bytes(deep.encode("utf-8"))
    assert a2a_module._parse_payload(deep.encode("utf-8")) is None
    with pytest.raises(Exception):
        a2a_module._load_text_part_object('{"deep":' + deep + "}")

    # MCP HTTP responses and persisted state use bounded parsing.
    assert mcp_server._safe_json_object(httpx.Response(200, content=deep.encode())) is None
    state_path = tmp_path / "mcp_state.json"
    state_path.write_text(deep, encoding="utf-8")
    monkeypatch.setenv("L402_MCP_STATE_FILE", str(state_path))
    assert mcp_server._load_persisted_state() == {}

    # EUR ticker response that is too deeply nested falls back cleanly.
    from app.eur import SatsEurConverter

    async def eur_check() -> None:
        transport = httpx.MockTransport(lambda request: httpx.Response(200, content=deep.encode()))
        async with httpx.AsyncClient(transport=transport) as http_client:
            converter = SatsEurConverter(
                75_000.0,
                tickers=(("kraken", "https://ticker.example.test"),),
                client=http_client,
            )
            assert await converter._fetch_one("kraken", "https://ticker.example.test") is None

    asyncio.run(eur_check())

    # Search provider deep JSON becomes a safe provider error, not RecursionError.
    class Raw:
        status = 200
        body = deep.encode()

    class Fetcher:
        async def request_json(self, *args: Any, **kwargs: Any) -> Raw:
            return Raw()

    service = WebSearchService(Fetcher(), backend="auto", tavily_api_key="x")
    with pytest.raises(Exception) as search_error:
        asyncio.run(service._request_provider_json("GET", "https://search.example.test"))
    assert "JSON" in str(search_error.value)

    # LNbits deep JSON response becomes LightningError.
    async def lightning_check() -> None:
        transport = httpx.MockTransport(lambda request: httpx.Response(200, content=deep.encode()))
        async with httpx.AsyncClient(transport=transport) as http_client:
            backend = LnbitsBackend("https://lnbits.example.test", "key", client=http_client)
            with pytest.raises(LightningError):
                await backend.create_invoice(amount_sats=5, memo="x", expiry_seconds=300)

    asyncio.run(lightning_check())

    # Renderer deep JSON response becomes RenderError.
    settings = _renderer_settings(tmp_path)
    renderer = RemoteRenderer(
        settings,
        transport=httpx.MockTransport(lambda request: httpx.Response(200, content=deep.encode())),
    )

    async def renderer_check() -> None:
        with pytest.raises(RenderError):
            await renderer.render("https://example.com/app")
        await renderer.close()

    asyncio.run(renderer_check())


# ---------------------------------------------------------------------------
# Finding 2: atomic paid quota reservation, commit, rollback and fail-closed
# ---------------------------------------------------------------------------


def test_paid_quota_reservation_is_atomic_across_threads(tmp_path: Path) -> None:
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    store = StateStore(tmp_path / "quota.db", clock=lambda: 1_700_000_000.0)
    store.initialize()
    try:
        barrier = Barrier(8)

        def worker(index: int) -> bool:
            barrier.wait(timeout=5)
            result = store.reserve_paid_quota(
                reservation_id=f"r-{index}",
                token_id=f"token-{index}",
                target_domain="example.com",
                domain_limit=10,
                domain_global_limit=1,
                search_cap=0,
                is_search=False,
            )
            return result.allowed

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(worker, range(8)))
        assert results.count(True) == 1
        winner = results.index(True)
        store.commit_paid_quota(f"r-{winner}")
        # A committed hit blocks the next reservation; rollback removes it again.
        blocked = store.reserve_paid_quota(
            reservation_id="r-next",
            token_id="token-next",
            target_domain="example.com",
            domain_limit=10,
            domain_global_limit=1,
        )
        assert blocked.allowed is False and blocked.error == "paid_domain_rate_limited"
        store.rollback_paid_quota(f"r-{winner}")
        allowed = store.reserve_paid_quota(
            reservation_id="r-after",
            token_id="token-after",
            target_domain="example.com",
            domain_limit=10,
            domain_global_limit=1,
        )
        assert allowed.allowed is True
        store.release_paid_quota("r-after")
        assert store.reserve_paid_quota(
            reservation_id="r-search-1",
            token_id="a",
            domain_limit=10,
            search_cap=1,
            is_search=True,
        ).allowed is True
        assert store.reserve_paid_quota(
            reservation_id="r-search-2",
            token_id="b",
            domain_limit=10,
            search_cap=1,
            is_search=True,
        ).allowed is False
    finally:
        store.close()


def test_usage_commit_failure_returns_503_without_counter_or_consumed_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = make_settings(
        tmp_path,
        paid_per_domain_hourly_limit=5,
        paid_domain_global_hourly_limit=1,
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
        challenge = request_challenge(client, "/v1/clean-markdown", payload)
        from test_suite import macaroon_payment_id

        payment_id = macaroon_payment_id(challenge)
        store = app.state.store
        original_commit = store.commit_paid_quota

        def failing_commit(reservation_id: str) -> None:
            raise StateStoreError("usage commit failed")

        monkeypatch.setattr(store, "commit_paid_quota", failing_commit)
        failed = client.post("/v1/clean-markdown", json=payload, headers=auth_headers(challenge))
        assert failed.status_code == 503
        assert failed.json()["error"] == "state_store_unavailable"
        assert store.is_consumed(payment_id) is False
        conn = sqlite3.connect(str(tmp_path / "ephemeral.db"))
        try:
            hits = conn.execute(
                "SELECT COUNT(*) FROM rate_limits WHERE key LIKE 'paid:%'"
            ).fetchone()[0]
        finally:
            conn.close()
        assert hits == 0

        monkeypatch.setattr(store, "commit_paid_quota", original_commit)
        retried = client.post("/v1/clean-markdown", json=payload, headers=auth_headers(challenge))
        assert retried.status_code == 200, retried.text
        conn = sqlite3.connect(str(tmp_path / "ephemeral.db"))
        try:
            hits = conn.execute(
                "SELECT COUNT(*) FROM rate_limits WHERE key LIKE 'paid:%'"
            ).fetchone()[0]
        finally:
            conn.close()
        assert hits == 2  # global domain + per-token domain


def test_settlement_failure_rolls_back_quota_counter(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    settings = make_settings(tmp_path, paid_domain_global_hourly_limit=2)
    backend = FakeLightningBackend()
    app = make_app(settings, lightning_backend=backend, fetcher=FakeFetcher(), auditor=FakeAuditor())
    payload = {"url": "https://example.com/article"}
    with TestClient(app) as client:
        challenge = request_challenge(client, "/v1/clean-markdown", payload)
        store = app.state.store
        original_settle = store.settle_token
        monkeypatch.setattr(store, "settle_token", lambda *a, **k: None)
        failed = client.post("/v1/clean-markdown", json=payload, headers=auth_headers(challenge))
        assert failed.status_code == 503
        conn = sqlite3.connect(str(tmp_path / "ephemeral.db"))
        try:
            hits = conn.execute(
                "SELECT COUNT(*) FROM rate_limits WHERE key LIKE 'paid:%'"
            ).fetchone()[0]
        finally:
            conn.close()
        assert hits == 0
        monkeypatch.setattr(store, "settle_token", original_settle)
        retried = client.post("/v1/clean-markdown", json=payload, headers=auth_headers(challenge))
        assert retried.status_code == 200, retried.text


def test_prepaid_settlement_failure_rolls_back_hold_and_quota(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    settings = make_settings(tmp_path, paid_domain_global_hourly_limit=2)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    payload = {"url": "https://example.com/article"}
    with TestClient(app) as client:
        topup, payment_id = prepaid_session(client, 100)
        headers = auth_headers(topup)
        store = app.state.store
        original_settle = store.settle_prepaid_hold

        def failing_settle(*args: Any, **kwargs: Any) -> None:
            raise StateStoreError("settle failed")

        monkeypatch.setattr(store, "settle_prepaid_hold", failing_settle)
        failed = client.post("/v1/clean-markdown", json=payload, headers=headers)
        assert failed.status_code == 503
        assert store.prepaid_balance(payment_id) == 100
        conn = sqlite3.connect(str(tmp_path / "ephemeral.db"))
        try:
            hits = conn.execute(
                "SELECT COUNT(*) FROM rate_limits WHERE key LIKE 'paid:%'"
            ).fetchone()[0]
            pending = conn.execute(
                "SELECT COUNT(*) FROM paid_quota_reservations"
            ).fetchone()[0]
        finally:
            conn.close()
        assert hits == 0 and pending == 0
        monkeypatch.setattr(store, "settle_prepaid_hold", original_settle)
        retried = client.post("/v1/clean-markdown", json=payload, headers=headers)
        assert retried.status_code == 200, retried.text
        assert retried.headers["x-l402-balance-remaining"] == "90"


def test_concurrent_paid_requests_respect_global_cap(tmp_path: Path) -> None:
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    settings = make_settings(tmp_path, paid_domain_global_hourly_limit=1)
    backend = FakeLightningBackend()
    app = make_app(settings, lightning_backend=backend, fetcher=FakeFetcher(), auditor=FakeAuditor())
    payload = {"url": "https://example.com/article"}
    with TestClient(app) as setup_client:
        first = request_challenge(setup_client, "/v1/clean-markdown", payload)
        second = request_challenge(setup_client, "/v1/clean-markdown", payload)
    barrier = Barrier(2)

    def call(challenge: dict[str, Any]) -> int:
        with TestClient(app) as client:
            barrier.wait(timeout=10)
            return client.post(
                "/v1/clean-markdown", json=payload, headers=auth_headers(challenge)
            ).status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        statuses = sorted(pool.map(call, (first, second)))
    assert statuses == [200, 429]


# ---------------------------------------------------------------------------
# Findings 3, 4 and 5: MCP wallet uncertainty, BOLT-11 fields and deadlines
# ---------------------------------------------------------------------------


def _invoice_for_mcp(price_sats: int = 5, **kwargs: Any) -> str:
    hrp = f"{price_sats * 10}n"
    return make_bolt11(hrp, timestamp=int(time.time()), expiry_seconds=3600, **kwargs)


def _mcp_handler(invoice: str, payment_hash: str, *, price_sats: int = 5) -> Any:
    from datetime import datetime, timezone

    future = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat().replace("+00:00", "Z")

    def handler(request: httpx.Request) -> httpx.Response:
        if not request.headers.get("authorization"):
            body = {
                "error": "payment_required",
                "reason": "missing_authorization",
                "macaroon": "MACAROON",
                "invoice": invoice,
                "price_sats": price_sats,
                "demo_mode": False,
                "payment_hash": payment_hash,
                "expires_at": future,
            }
            return httpx.Response(
                402,
                json=body,
                headers={"WWW-Authenticate": f'L402 macaroon="MACAROON", invoice="{invoice}"'},
            )
        return httpx.Response(200, json={"ok": True})

    return handler


def test_mcp_cancellation_during_wallet_keeps_reservation_and_block() -> None:
    invoice = _invoice_for_mcp()
    hash_ = decode_bolt11_invoice(invoice).payment_hash
    tracker = __import__("app.bolt11", fromlist=["SessionSpendTracker"]).SessionSpendTracker()

    async def payer(_invoice: str) -> str:
        raise asyncio.CancelledError()

    client = mcp_server.L402Client(
        base_url="https://api.example.test",
        transport=httpx.MockTransport(_mcp_handler(invoice, hash_)),
        nwc_url="",
        max_price_sats=100,
        max_session_sats=50,
        session_tracker=tracker,
        invoice_payer=payer,
    )
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(client.post_paid("/v1/extract-metadata", {"url": "https://example.com/page"}))
    assert tracker.reserved_sats == 5 and tracker.spent_sats == 0
    assert mcp_server._active_payment_block() is not None
    mcp_server.reset_payment_block()


def test_mcp_malformed_preimage_after_wallet_acceptance_keeps_hold() -> None:
    invoice = _invoice_for_mcp()
    hash_ = decode_bolt11_invoice(invoice).payment_hash
    tracker = __import__("app.bolt11", fromlist=["SessionSpendTracker"]).SessionSpendTracker()

    async def payer(_invoice: str) -> str:
        return "not-a-valid-preimage"

    client = mcp_server.L402Client(
        base_url="https://api.example.test",
        transport=httpx.MockTransport(_mcp_handler(invoice, hash_)),
        nwc_url="",
        max_price_sats=100,
        max_session_sats=50,
        session_tracker=tracker,
        invoice_payer=payer,
    )
    with pytest.raises(mcp_server.PaymentRequiredError):
        asyncio.run(client.post_paid("/v1/extract-metadata", {"url": "https://example.com/page"}))
    assert tracker.reserved_sats == 5 and tracker.spent_sats == 0
    assert mcp_server._active_payment_block() is not None
    mcp_server.reset_payment_block()


def test_mcp_pre_wallet_validation_failure_releases_reservation() -> None:
    invoice = _invoice_for_mcp()
    hash_ = decode_bolt11_invoice(invoice).payment_hash
    tracker = __import__("app.bolt11", fromlist=["SessionSpendTracker"]).SessionSpendTracker()
    paid_invoices: list[str] = []

    async def payer(value: str) -> str:
        paid_invoices.append(value)
        return "11" * 32

    client = mcp_server.L402Client(
        base_url="https://api.example.test",
        transport=httpx.MockTransport(_mcp_handler(invoice, "f" * 64)),
        nwc_url="",
        max_price_sats=100,
        max_session_sats=50,
        session_tracker=tracker,
        invoice_payer=payer,
    )
    with pytest.raises(mcp_server.PaymentRequiredError) as mismatch:
        asyncio.run(client.post_paid("/v1/extract-metadata", {"url": "https://example.com/page"}))
    assert "payment_hash" in str(mismatch.value)
    assert paid_invoices == []
    assert tracker.reserved_sats == 0 and tracker.spent_sats == 0
    assert mcp_server._active_payment_block() is None
    assert hash_


def test_mcp_expired_invoice_is_rejected_before_wallet() -> None:
    expired = make_bolt11("50n", timestamp=int(time.time()) - 7200, expiry_seconds=60)
    hash_ = decode_bolt11_invoice(expired).payment_hash
    tracker = __import__("app.bolt11", fromlist=["SessionSpendTracker"]).SessionSpendTracker()
    paid_invoices: list[str] = []

    async def payer(value: str) -> str:
        paid_invoices.append(value)
        return "11" * 32

    client = mcp_server.L402Client(
        base_url="https://api.example.test",
        transport=httpx.MockTransport(_mcp_handler(expired, hash_)),
        nwc_url="",
        max_price_sats=100,
        max_session_sats=50,
        session_tracker=tracker,
        invoice_payer=payer,
    )
    with pytest.raises(mcp_server.PaymentRequiredError) as expired_error:
        asyncio.run(client.post_paid("/v1/extract-metadata", {"url": "https://example.com/page"}))
    assert "expired" in str(expired_error.value).lower()
    assert paid_invoices == []
    assert tracker.reserved_sats == 0 and tracker.spent_sats == 0


def test_bolt11_decodes_payment_hash_and_rejects_malformed_tagged_fields() -> None:
    invoice = _invoice_for_mcp()
    details = decode_bolt11_invoice(invoice)
    assert len(details.payment_hash) == 64
    assert details.expiry_seconds == 3600
    assert details.expires_at == details.timestamp + 3600
    hrp, words = verify_bech32(invoice)
    truncated = encode_bolt11(hrp, words[:-1])
    with pytest.raises(ValueError):
        decode_bolt11_invoice(truncated)
    timestamp_only = encode_bolt11(hrp, words[:7])
    with pytest.raises(ValueError):
        decode_bolt11_invoice(timestamp_only)
    bad_hash_length = list(words[:7]) + [1, 0, 3, 0, 0, 0]
    with pytest.raises(ValueError):
        decode_bolt11_invoice(encode_bolt11(hrp, bad_hash_length))


def test_mcp_retry_after_rejection_requests_challenge_again_without_wallet() -> None:
    invoice = _invoice_for_mcp()
    hash_ = decode_bolt11_invoice(invoice).payment_hash
    tracker = __import__("app.bolt11", fromlist=["SessionSpendTracker"]).SessionSpendTracker()
    calls: list[str] = []
    challenges = {"count": 0}

    async def payer(value: str) -> str:
        calls.append(value)
        return "11" * 32

    base = _mcp_handler(invoice, "e" * 64)

    def handler(request: httpx.Request) -> httpx.Response:
        if not request.headers.get("authorization"):
            challenges["count"] += 1
        return base(request)

    client = mcp_server.L402Client(
        base_url="https://api.example.test",
        transport=httpx.MockTransport(handler),
        nwc_url="",
        max_price_sats=100,
        max_session_sats=50,
        session_tracker=tracker,
        invoice_payer=payer,
    )
    for _ in range(2):
        with pytest.raises(mcp_server.PaymentRequiredError):
            asyncio.run(client.post_paid("/v1/extract-metadata", {"url": "https://example.com/page"}))
    assert calls == [] and challenges["count"] == 2
    assert tracker.reserved_sats == 0
    assert hash_


def test_pay_invoice_nwc_has_hard_pay_and_shutdown_deadlines(monkeypatch: pytest.MonkeyPatch) -> None:
    shutdown_calls: list[float] = []

    class FakeClient:
        async def shutdown(self) -> None:
            shutdown_calls.append(time.perf_counter())
            await asyncio.sleep(10)

    class FakeNwc:
        def client(self) -> FakeClient:
            return FakeClient()

        async def pay_invoice(self, request: Any) -> Any:
            await asyncio.sleep(10)
            return types.SimpleNamespace(preimage="11" * 32)

    class FakeBuilder:
        def __init__(self, uri: Any) -> None:
            self.uri = uri

        def build(self) -> FakeNwc:
            return FakeNwc()

    fake_sdk = types.SimpleNamespace(
        NostrWalletConnectUri=types.SimpleNamespace(parse=lambda uri: uri),
        NostrWalletConnectBuilder=FakeBuilder,
        PayInvoiceRequest=lambda **kwargs: kwargs,
    )
    monkeypatch.setitem(sys.modules, "nostr_sdk", fake_sdk)
    started = time.perf_counter()
    with pytest.raises(TimeoutError):
        asyncio.run(
            asyncio.wait_for(
                mcp_server.pay_invoice_nwc(
                    "nostr+walletconnect://relay.example.test/secret",
                    _invoice_for_mcp(),
                    pay_timeout=0.05,
                    shutdown_timeout=0.05,
                ),
                timeout=2.0,
            )
        )
    elapsed = time.perf_counter() - started
    assert elapsed < 1.0
    assert shutdown_calls and shutdown_calls[0] - started < 0.5


# ---------------------------------------------------------------------------
# Finding 6: strict RFC SAN hostname matching
# ---------------------------------------------------------------------------


def _certificate_der(
    *,
    common_name: str,
    dns_names: list[str] | None = None,
    ip_addresses: list[str] | None = None,
    san_present: bool = True,
    not_before: datetime | None = None,
    not_after: datetime | None = None,
) -> bytes:
    from ipaddress import ip_address

    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime(2026, 12, 26, 12, 0, tzinfo=timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before or now - timedelta(days=1))
        .not_valid_after(not_after or now + timedelta(days=30))
    )
    if san_present:
        entries: list[x509.GeneralName] = [x509.DNSName(name) for name in dns_names or []]
        entries.extend(x509.IPAddress(ip_address(value)) for value in ip_addresses or [])
        builder = builder.add_extension(x509.SubjectAlternativeName(entries), critical=False)
    certificate = builder.sign(key, hashes.SHA256())
    return certificate.public_bytes(serialization.Encoding.DER)


def test_analyze_certificate_strict_san_rules() -> None:
    fixed_now = datetime(2026, 12, 26, 12, 0, tzinfo=timezone.utc)
    no_san = analyze_certificate(
        _certificate_der(common_name="example.com", san_present=False), "example.com", now=fixed_now
    )
    assert no_san["hostname_matches"] is False
    assert no_san["certificate_valid"] is False

    ip_only_cn = analyze_certificate(
        _certificate_der(common_name="example.com", ip_addresses=["203.0.113.7"]),
        "example.com",
        now=fixed_now,
    )
    assert ip_only_cn["hostname_matches"] is False

    wrong_cn = analyze_certificate(
        _certificate_der(common_name="other.example", dns_names=["example.com"]),
        "example.com",
        now=fixed_now,
    )
    assert wrong_cn["hostname_matches"] is True

    ip_match = analyze_certificate(
        _certificate_der(common_name="wrong.example", ip_addresses=["203.0.113.7"]),
        "203.0.113.7",
        now=fixed_now,
    )
    assert ip_match["hostname_matches"] is True
    ip_mismatch = analyze_certificate(
        _certificate_der(common_name="203.0.113.7", ip_addresses=["203.0.113.8"]),
        "203.0.113.7",
        now=fixed_now,
    )
    assert ip_mismatch["hostname_matches"] is False

    dns_only_for_ip = analyze_certificate(
        _certificate_der(common_name="203.0.113.7", dns_names=["203.0.113.7"]),
        "203.0.113.7",
        now=fixed_now,
    )
    assert dns_only_for_ip["hostname_matches"] is False

    wildcard = analyze_certificate(
        _certificate_der(common_name="example.com", dns_names=["*.example.com"]),
        "api.example.com",
        now=fixed_now,
    )
    assert wildcard["hostname_matches"] is True
    wildcard_deep = analyze_certificate(
        _certificate_der(common_name="example.com", dns_names=["*.example.com"]),
        "a.b.example.com",
        now=fixed_now,
    )
    assert wildcard_deep["hostname_matches"] is False
    assert hostname_matches("*.example.com", "www.example.com") is True


def test_inspect_tls_endpoint_requires_ip_san_and_never_falls_back_to_cn(tmp_path: Path) -> None:
    import ssl

    key = ec.generate_private_key(ec.SECP256R1())
    from ipaddress import ip_address

    now = datetime(2026, 12, 26, 12, 0, tzinfo=timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ip_address("127.0.0.1"))]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / "ip.crt"
    key_path = tmp_path / "ip.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))

    async def scenario() -> tuple[dict[str, Any], dict[str, Any]]:
        async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                await asyncio.sleep(0.02)
            finally:
                writer.close()

        server = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=server_context)
        port = server.sockets[0].getsockname()[1]
        try:
            ip_result = await _inspect_tls_endpoint(
                "127.0.0.1", "127.0.0.1", port=port, timeout=3.0, now=now
            )
            dns_result = await _inspect_tls_endpoint(
                "127.0.0.1", "localhost", port=port, timeout=3.0, now=now
            )
        finally:
            server.close()
            await server.wait_closed()
        return ip_result, dns_result

    ip_result, dns_result = asyncio.run(scenario())
    assert ip_result["checked"] is True
    assert ip_result["hostname_matches"] is True
    assert ip_result["trusted_chain"] is False
    assert ip_result["valid"] is False
    assert "not trusted" in (ip_result["error"] or "")
    assert dns_result["hostname_matches"] is False
    assert dns_result["valid"] is False


# ---------------------------------------------------------------------------
# Finding 7: streaming renderer response cap and bounded JSON parsing
# ---------------------------------------------------------------------------


class _CountingStream(httpx.AsyncByteStream):
    def __init__(self, chunks: list[bytes], status: int = 200, headers: dict[str, str] | None = None) -> None:
        self._chunks = chunks
        self._status = status
        self._headers = headers or {}
        self.chunks_read = 0

    async def __aiter__(self):
        for chunk in self._chunks:
            self.chunks_read += 1
            yield chunk

    async def aclose(self) -> None:
        return None


def _renderer_settings(tmp_path: Path, **overrides: Any) -> Settings:
    from pydantic import SecretStr

    return make_settings(
        tmp_path,
        renderer_url="http://renderer:8000",
        renderer_internal_token=SecretStr("internal-token"),
        **overrides,
    )


def _render_success_payload(html: str = "<html>ok</html>") -> bytes:
    return json.dumps(
        {
            "requested_url": "https://example.com/app",
            "url": "https://example.com/app",
            "status_code": 200,
            "html": html,
            "structured": None,
            "render_time_ms": 1,
        }
    ).encode()


def test_renderer_streaming_stops_at_cumulative_byte_limit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    settings = _renderer_settings(tmp_path)
    renderer = RemoteRenderer(settings)
    limit = renderer._response_byte_limit(remote_renderer_module.RENDERER_RENDER_PATH)
    chunk = b"x" * 4096
    chunks = [chunk] * ((limit // len(chunk)) + 50)
    stream = _CountingStream(chunks)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=stream)

    renderer._transport = httpx.MockTransport(handler)

    async def scenario() -> None:
        with pytest.raises(UpstreamTooLargeError):
            await renderer.render("https://example.com/app")
        await renderer.close()

    asyncio.run(scenario())
    assert stream.chunks_read < len(chunks)
    assert stream.chunks_read <= (limit // len(chunk)) + 2


def test_renderer_content_length_precheck_and_error_response_cap(tmp_path: Path) -> None:
    settings = _renderer_settings(tmp_path)
    renderer = RemoteRenderer(settings)
    limit = renderer._response_byte_limit(remote_renderer_module.RENDERER_RENDER_PATH)
    stream = _CountingStream([b"x" * 1024] * 100)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200, headers={"content-length": str(limit + 1)}, stream=stream
        )

    renderer._transport = httpx.MockTransport(handler)

    async def scenario() -> None:
        with pytest.raises(UpstreamTooLargeError):
            await renderer.render("https://example.com/app")
        await renderer.close()

    asyncio.run(scenario())
    assert stream.chunks_read == 0

    error_stream = _CountingStream([b"x" * 4096] * ((limit // 4096) + 50), status=502)
    error_renderer = RemoteRenderer(settings)
    error_renderer._transport = httpx.MockTransport(
        lambda request: httpx.Response(502, stream=error_stream)
    )

    async def error_scenario() -> None:
        with pytest.raises(UpstreamTooLargeError):
            await error_renderer.render("https://example.com/app")
        await error_renderer.close()

    asyncio.run(error_scenario())
    assert error_stream.chunks_read < len(error_stream._chunks)
    assert error_stream.chunks_read <= (limit // 4096) + 2


def test_renderer_accepts_exact_byte_limit_and_rejects_one_more(tmp_path: Path) -> None:
    settings = _renderer_settings(tmp_path)
    renderer = RemoteRenderer(settings)
    limit = renderer._response_byte_limit(remote_renderer_module.RENDERER_RENDER_PATH)
    base = _render_success_payload()
    assert len(base) < limit
    filler = b" " * (limit - len(base) - 9)
    exact_body = base[:-1] + b"," + b'"pad":"' + filler + b'"}'
    assert len(exact_body) == limit

    async def scenario() -> None:
        renderer._transport = httpx.MockTransport(
            lambda request: httpx.Response(200, stream=_CountingStream([exact_body]))
        )
        page = await renderer.render("https://example.com/app")
        assert page.html == "<html>ok</html>"
        await renderer.close()
        second = RemoteRenderer(settings)
        second._transport = httpx.MockTransport(
            lambda request: httpx.Response(200, stream=_CountingStream([exact_body + b" "]))
        )
        with pytest.raises(UpstreamTooLargeError):
            await second.render("https://example.com/app")
        await second.close()

    asyncio.run(scenario())


def test_screenshot_response_cap_uses_screenshot_limit(tmp_path: Path) -> None:
    settings = _renderer_settings(tmp_path)
    renderer = RemoteRenderer(settings)
    expected = ((SCREENSHOT_MAX_BYTES * 4) // 3 + 16) + RENDERER_JSON_OVERHEAD_BYTES
    assert renderer._response_byte_limit(remote_renderer_module.RENDERER_SCREENSHOT_PATH) == expected
    assert renderer._response_byte_limit(remote_renderer_module.RENDERER_RENDER_PATH) == (
        int(settings.render_max_html_bytes) * 2 + RENDERER_JSON_OVERHEAD_BYTES
    )

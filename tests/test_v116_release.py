"""Regression tests for the 1.1.6 security, limits and concurrency fixes."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr, ValidationError
from pymacaroons import Macaroon

import mcp_server as mcp_server_module
from app.bolt11 import SessionSpendTracker
from app.catalog import ENDPOINTS_BY_PATH
from app.config import DEFAULT_DEMO_PREIMAGE, Settings
from app.http_guards import (
    l402_failure_token_id,
    normalize_network_ip,
    normalize_prefix_ip,
    normalize_reuse_ip,
)
from app.l402 import L402Service, _key_id, derive_macaroon_key
from app.state_store import StateStore
from test_suite import (
    INVOICE_5,
    TEST_PREIMAGE,
    TEST_SECRET,
    UNAUTHORIZED_BODY,
    FakeAuditor,
    FakeFetcher,
    FakeLightningBackend,
    auth_headers,
    macaroon_payment_id,
    make_app,
    make_macaroon,
    make_prod_settings,
    make_settings,
    prepaid_session,
)

ROOT = Path(__file__).resolve().parents[1]


def test_demo_mode_defaults_to_fail_closed_live_mode() -> None:
    assert Settings.model_fields["demo_mode"].default is False
    with pytest.raises(ValidationError):
        Settings(_env_file=None)
    env_example = (ROOT / ".env.example").read_text(encoding="utf-8")
    env_lines = {line.strip() for line in env_example.splitlines()}
    assert "DEMO_MODE=false" in env_lines
    assert "DEMO_MODE=true" not in env_lines
    assert Settings(_env_file=None, demo_mode=True).demo_mode is True


def test_demo_and_live_macaroon_domains_are_separated() -> None:
    assert derive_macaroon_key(TEST_SECRET, True) != derive_macaroon_key(TEST_SECRET, False)
    assert derive_macaroon_key(TEST_SECRET, False) == TEST_SECRET
    demo_settings = make_settings(Path("data/test-demo-domain"), demo_mode=True)
    live_settings = make_prod_settings(Path("data/test-live-domain"))
    backend = FakeLightningBackend()
    demo_service = L402Service(demo_settings, backend)
    live_service = L402Service(live_settings, backend)
    spec = ENDPOINTS_BY_PATH["/v1/clean-markdown"]
    demo_challenge = asyncio.run(demo_service.create_challenge(spec))
    live_challenge = asyncio.run(live_service.create_challenge(spec))
    demo_auth = f"L402 {demo_challenge.macaroon}:{TEST_PREIMAGE}"
    live_auth = f"L402 {live_challenge.macaroon}:{TEST_PREIMAGE}"
    assert demo_service.parse_authorization(demo_auth).valid is True
    assert live_service.parse_authorization(live_auth).valid is True
    assert live_service.parse_authorization(demo_auth).valid is False
    assert demo_service.parse_authorization(live_auth).valid is False
    # Live challenges keep the raw key id so existing production tokens stay valid.
    live_kid = [
        caveat.caveat_id
        for caveat in Macaroon.deserialize(live_challenge.macaroon).caveats
        if caveat.caveat_id.startswith("kid=")
    ]
    assert live_kid == [f"kid={_key_id(TEST_SECRET)}"]


def test_live_mode_refuses_demo_provider_tokens_macaroons_and_challenges(tmp_path: Path) -> None:
    settings = make_prod_settings(tmp_path)
    app = make_app(
        settings,
        lightning_backend=FakeLightningBackend(),
        fetcher=FakeFetcher(),
        auditor=FakeAuditor(),
    )
    store: StateStore = app.state.store
    future = int(time.time()) + 3600
    payment_hash = hashlib.sha256(bytes.fromhex(TEST_PREIMAGE)).hexdigest()

    # A demo-provider single-use token, even signed with the live key, gets HTTP 401.
    token_id = "demo-provider-token"
    assert store.reserve_token(
        payment_id=token_id,
        payment_hash=payment_hash,
        endpoint="/v1/clean-markdown",
        amount_sats=10,
        provider="demo",
    ) == "reserved"
    token_macaroon = make_macaroon(
        f"l402:{token_id}",
        {
            "payment_id": token_id,
            "payment_hash": payment_hash,
            "amount_sats": "10",
            "resource": "/v1/clean-markdown",
            "expires_at": str(future),
        },
        demo_mode=False,
    )

    # A demo-provider prepaid macaroon is refused on paid endpoints and top-up.
    prepaid_id = "demo-provider-prepaid"
    store.activate_prepaid(
        payment_id=prepaid_id,
        payment_hash=payment_hash,
        amount_sats=100,
        provider="demo",
        expires_at=future,
    )
    prepaid_macaroon = make_macaroon(
        f"l402:{prepaid_id}",
        {
            "kind": "prepaid",
            "payment_id": prepaid_id,
            "payment_hash": payment_hash,
            "amount_sats": "100",
            "resource": "prepaid",
            "expires_at": str(future),
            "invoice_expires_at": str(future),
        },
        demo_mode=False,
    )

    # An open demo-provider challenge must not be reused in live mode.
    store.save_challenge(
        {
            "payment_id": "demo-open-challenge",
            "client_ip": "203.0.113.5",
            "endpoint": "/v1/clean-markdown",
            "amount_sats": 10,
            "kind": "single",
            "macaroon": "demo-macaroon",
            "invoice": "lnbc-demo-invoice",
            "payment_hash": payment_hash,
            "expires_at": future,
            "invoice_expires_at": future,
            "provider": "demo",
        }
    )
    with TestClient(app, client=("203.0.113.5", 50000)) as client:
        paid = client.post(
            "/v1/clean-markdown",
            json={"url": "https://example.com/article"},
            headers={"Authorization": f"L402 {token_macaroon}:{TEST_PREIMAGE}"},
        )
        assert paid.status_code == 401 and paid.json() == UNAUTHORIZED_BODY
        paid_prepaid = client.post(
            "/v1/clean-markdown",
            json={"url": "https://example.com/article"},
            headers={"Authorization": f"L402 {prepaid_macaroon}:{TEST_PREIMAGE}"},
        )
        assert paid_prepaid.status_code == 401 and paid_prepaid.json() == UNAUTHORIZED_BODY
        topup = client.post(
            "/v1/topup",
            json={"amount_sats": 100},
            headers={"Authorization": f"L402 {prepaid_macaroon}:{TEST_PREIMAGE}"},
        )
        assert topup.status_code == 401 and topup.json() == UNAUTHORIZED_BODY
        fresh = client.post(
            "/v1/clean-markdown",
            json={"url": "https://example.com/article"},
            headers={"User-Agent": "Mozilla/5.0 browser"},
        )
        assert fresh.status_code == 402, fresh.text
        assert fresh.json()["invoice"] != "lnbc-demo-invoice"
        assert fresh.json()["macaroon"] != "demo-macaroon"
        assert fresh.json().get("provider") != "demo"


def test_live_backend_demo_provider_is_refused_at_invoice_creation(tmp_path: Path) -> None:
    class DemoProviderBackend(FakeLightningBackend):
        provider_name = "demo"

    settings = make_prod_settings(tmp_path)
    app = make_app(
        settings,
        lightning_backend=DemoProviderBackend(),
        fetcher=FakeFetcher(),
        auditor=FakeAuditor(),
    )
    with TestClient(app) as client:
        response = client.post(
            "/v1/clean-markdown",
            json={"url": "https://example.com/article"},
            headers={"User-Agent": "Mozilla/5.0 browser"},
        )
    assert response.status_code == 503
    assert response.json()["error"] == "lightning_unavailable"
    assert app.state.store.total_sats == 0


def test_previous_secret_keys_reject_short_placeholder_and_demo_values(tmp_path: Path) -> None:
    bad_keys = (
        "too-short-key",
        "replace-with-a-long-random-secret-at-least-32-characters",
        "demo-only-insecure-secret-change-me-" + "0" * 32,
        "my-demo-prefix-key-" + "x" * 32,
        DEFAULT_DEMO_PREIMAGE,
    )
    for bad in bad_keys:
        with pytest.raises(ValidationError):
            make_settings(tmp_path, l402_previous_secret_keys=bad)
    good = "valid-random-previous-key-" + "q" * 32
    settings = make_settings(
        tmp_path,
        l402_secret_key=SecretStr(TEST_SECRET),
        l402_previous_secret_keys=good,
    )
    assert settings.l402_previous_secret_keys == good


def test_paid_domain_guards_are_per_token_with_global_ceiling_and_preinvoice(tmp_path: Path) -> None:
    class RecordingSearch:
        backend = "duckduckgo_lite"

        async def search_with_backend(
            self, query: str, max_results: int, *, allow_paid_providers: bool = True
        ) -> Any:
            from app.search_service import SearchHit

            return [SearchHit("Hit", "https://example.com/hit", "Snippet", 1)], "duckduckgo_lite"

    settings = make_settings(
        tmp_path,
        paid_per_domain_hourly_limit=1,
        paid_domain_global_hourly_limit=2,
        paid_web_search_daily_cap=1,
    )
    backend = FakeLightningBackend()
    app = make_app(
        settings,
        lightning_backend=backend,
        fetcher=FakeFetcher(),
        auditor=FakeAuditor(),
        search_service=RecordingSearch(),
    )
    payload = {"url": "https://example.com/a"}
    with TestClient(app) as client:
        topup_a, _ = prepaid_session(client, 500)
        topup_b, _ = prepaid_session(client, 500)
        headers_a = auth_headers(topup_a)
        headers_b = auth_headers(topup_b)
        assert client.post("/v1/clean-markdown", json=payload, headers=headers_a).status_code == 200
        invoices_before = len(backend.invoices)
        # The first token is at its per-domain limit; the second token still has its own budget.
        assert client.post("/v1/clean-markdown", json=payload, headers=headers_b).status_code == 200
        # The global per-domain ceiling is now reached; the next unauthenticated request
        # is stopped before a single-use invoice is issued.
        blocked = client.post("/v1/clean-markdown", json=payload)
        assert blocked.status_code == 429
        assert blocked.json()["error"] == "paid_domain_rate_limited"
        assert "invoice" not in blocked.json()
        assert len(backend.invoices) == invoices_before

        # The daily paid search cap is also checked before issuing a new invoice.
        search_payload = {"query": "l402", "max_results": 3}
        one = client.post("/v1/web-search", json=search_payload, headers=headers_a)
        assert one.status_code == 200, one.text
        search_invoices_before = len(backend.invoices)
        search_blocked = client.post("/v1/web-search", json=search_payload)
        assert search_blocked.status_code == 429
        assert search_blocked.json()["error"] == "paid_web_search_cap_reached"
        assert "invoice" not in search_blocked.json()
        assert len(backend.invoices) == search_invoices_before

    # A separate, larger global per-domain ceiling caps all tokens together.
    global_settings = make_settings(
        tmp_path / "global",
        paid_per_domain_hourly_limit=5,
        paid_domain_global_hourly_limit=2,
    )
    global_app = make_app(
        global_settings,
        lightning_backend=FakeLightningBackend(),
        fetcher=FakeFetcher(),
        auditor=FakeAuditor(),
    )
    with TestClient(global_app) as client:
        first_topup, _ = prepaid_session(client, 500)
        second_topup, _ = prepaid_session(client, 500)
        first_headers = auth_headers(first_topup)
        second_headers = auth_headers(second_topup)
        assert client.post("/v1/clean-markdown", json=payload, headers=first_headers).status_code == 200
        assert client.post("/v1/clean-markdown", json=payload, headers=second_headers).status_code == 200
        limited = client.post("/v1/clean-markdown", json=payload, headers=first_headers)
        assert limited.status_code == 429
        assert limited.json()["error"] == "paid_domain_rate_limited"


def test_upstream_failure_budget_is_scoped_per_token(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "failures.db")
    store.initialize()
    try:
        for _ in range(6):
            store.record_upstream_failure("203.0.113.5", token_id="token-a")
        assert store.upstream_failure_cooldown("203.0.113.5", token_id="token-a") == 15
        assert store.upstream_failure_cooldown("203.0.113.5", token_id="token-b") == 0
        assert store.upstream_failure_cooldown("203.0.113.200") == 0
        # Unauthenticated/free traffic keeps the shared network bucket.
        for _ in range(6):
            store.record_upstream_failure("203.0.113.5")
        assert store.upstream_failure_cooldown("203.0.113.200") == 15
    finally:
        store.close()
    macaroon = make_macaroon("l402:paid-token-id", {})
    assert l402_failure_token_id(f"L402 {macaroon}:{TEST_PREIMAGE}") == "paid-token-id"


def test_coarse_invoice_prefix_limits_and_paying_reserve(tmp_path: Path) -> None:
    store = StateStore(
        tmp_path / "prefix.db",
        clock=lambda: 1_700_000_000.0,
        invoice_global_burst=100,
        invoice_paying_reserve_fraction=0.0,
    )
    store.initialize()
    try:
        # IPv4 /16 limit: two /24s are allowed, a third /24 in the same /16 is blocked.
        for index, ip in enumerate(("198.51.100.1", "198.51.101.1")):
            slot = store.reserve_invoice_slot(
                ip,
                "/v1/clean-markdown",
                10,
                "single",
                max_open=10,
                max_per_ip_hour=10,
                max_open_prefix=2,
                max_prefix_per_hour=10,
            )
            assert slot.allowed is True and slot.pending_id is not None
        blocked_v4 = store.reserve_invoice_slot(
            "198.51.102.1",
            "/v1/extract-metadata",
            5,
            "single",
            max_open=10,
            max_per_ip_hour=10,
            max_open_prefix=2,
            max_prefix_per_hour=10,
        )
        assert blocked_v4.allowed is False and blocked_v4.retry_after >= 1
        other_v4 = store.reserve_invoice_slot(
            "203.0.113.1",
            "/v1/extract-metadata",
            5,
            "single",
            max_open=10,
            max_per_ip_hour=10,
            max_open_prefix=2,
            max_prefix_per_hour=10,
        )
        assert other_v4.allowed is True

        # IPv6 /32 limit: two /48s are allowed, a third /48 in the same /32 is blocked.
        for ip in ("2001:db8:1::1", "2001:db8:2::1"):
            slot = store.reserve_invoice_slot(
                ip,
                "/v1/extract-metadata",
                5,
                "single",
                max_open=10,
                max_per_ip_hour=10,
                max_open_prefix=2,
                max_prefix_per_hour=10,
            )
            assert slot.allowed is True and slot.pending_id is not None
        blocked_v6 = store.reserve_invoice_slot(
            "2001:db8:3::1",
            "/v1/dns-ssl-audit",
            15,
            "single",
            max_open=10,
            max_per_ip_hour=10,
            max_open_prefix=2,
            max_prefix_per_hour=10,
        )
        assert blocked_v6.allowed is False and blocked_v6.retry_after >= 1
    finally:
        store.close()

    # Hourly prefix limit counts closed/expired challenges too.
    hourly = StateStore(
        tmp_path / "prefix-hour.db",
        clock=lambda: 1_700_000_000.0,
        invoice_global_burst=100,
        invoice_paying_reserve_fraction=0.0,
    )
    hourly.initialize()
    try:
        for index, ip in enumerate(("198.51.100.1", "198.51.101.1")):
            assert hourly.save_challenge(
                {
                    "payment_id": f"prefix-{index}",
                    "client_ip": ip,
                    "endpoint": "/v1/clean-markdown",
                    "amount_sats": 10,
                    "kind": "single",
                    "macaroon": f"m{index}",
                    "invoice": f"i{index}",
                    "payment_hash": f"{index + 1:064x}",
                    "expires_at": 1_700_000_000 + index + 1,
                    "invoice_expires_at": 1_700_000_000 + index + 1,
                }
            ) is True
        assert hourly.invoice_quota(
            "198.51.102.1",
            max_open=10,
            max_per_ip_hour=10,
            max_open_prefix=10,
            max_prefix_per_hour=2,
            paying_reserve_fraction=0.0,
        )[0] is False
    finally:
        hourly.close()

    # The global bucket reserves a slice for a network with settled payments.
    reserve = StateStore(
        tmp_path / "reserve.db",
        clock=lambda: 1_700_000_000.0,
        invoice_global_burst=5,
        invoice_global_refill_per_hour=60.0,
        invoice_paying_reserve_fraction=0.2,
    )
    reserve.initialize()
    try:
        now = 1_700_000_000.0
        reserve.save_challenge(
            {
                "payment_id": "paid-payment",
                "client_ip": "198.51.101.99",
                "endpoint": "/v1/clean-markdown",
                "amount_sats": 10,
                "kind": "single",
                "macaroon": "m-paid",
                "invoice": "i-paid",
                "payment_hash": "a" * 64,
                "expires_at": int(now) + 300,
                "invoice_expires_at": int(now) + 300,
                "provider": "lnbits",
            }
        )
        assert reserve.reserve_token(
            payment_id="paid-payment",
            payment_hash="a" * 64,
            endpoint="/v1/clean-markdown",
            amount_sats=10,
            provider="lnbits",
        ) == "reserved"
        assert reserve.settle_token("paid-payment") is not None

        unpaid_ips = ("198.51.100.1", "198.52.100.1", "198.53.100.1", "198.54.100.1")
        for ip in unpaid_ips:
            slot = reserve.reserve_invoice_slot(
                ip,
                "/v1/clean-markdown",
                10,
                "single",
                max_open=3,
                max_per_ip_hour=6,
                max_open_prefix=12,
                max_prefix_per_hour=30,
            )
            assert slot.allowed is True and slot.pending_id is not None
        unpaid_denied = reserve.reserve_invoice_slot(
            "198.55.100.1",
            "/v1/clean-markdown",
            10,
            "single",
            max_open=3,
            max_per_ip_hour=6,
            max_open_prefix=12,
            max_prefix_per_hour=30,
        )
        assert unpaid_denied.allowed is False and unpaid_denied.retry_after >= 1
        paying = reserve.reserve_invoice_slot(
            "198.51.101.99",
            "/v1/extract-metadata",
            5,
            "single",
            max_open=3,
            max_per_ip_hour=6,
            max_open_prefix=1,
            max_prefix_per_hour=1,
        )
        assert paying.allowed is True and paying.pending_id is not None
    finally:
        reserve.close()


def test_mcp_client_reuses_paid_token_after_retryable_failure() -> None:
    paid_invoices: list[str] = []
    auth_headers_seen: list[str] = []

    async def payer(invoice: str) -> str:
        paid_invoices.append(invoice)
        return TEST_PREIMAGE

    def make_transport(handler: Any) -> httpx.MockTransport:
        return httpx.MockTransport(handler)

    for status, network_error in ((502, False), (429, False), (503, False), (504, False), (0, True)):
        auth_headers_seen.clear()
        paid_invoices.clear()

        def handler(request: httpx.Request) -> httpx.Response:
            auth = request.headers.get("authorization")
            if not auth:
                return httpx.Response(
                    402,
                    json={
                        "error": "payment_required",
                        "reason": "missing_authorization",
                        "macaroon": "MACAROON",
                        "invoice": INVOICE_5,
                        "price_sats": 5,
                        "demo_mode": False,
                    },
                    headers={"WWW-Authenticate": f'L402 macaroon="MACAROON", invoice="{INVOICE_5}"'},
                )
            auth_headers_seen.append(auth)
            if len(auth_headers_seen) == 1:
                if network_error:
                    raise httpx.ConnectError("connection dropped", request=request)
                return httpx.Response(status, json={"error": "temporary"})
            return httpx.Response(200, json={"ok": True})

        client = mcp_server_module.L402Client(
            base_url="https://api.example.test",
            transport=make_transport(handler),
            demo_preimage="",
            nwc_url="",
            max_price_sats=100,
            invoice_payer=payer,
        )
        payload = {"url": "https://example.com/page"}
        with pytest.raises(mcp_server_module.ApiError):
            asyncio.run(client.post_paid("/v1/extract-metadata", payload))
        assert paid_invoices == [INVOICE_5]
        result = asyncio.run(client.post_paid("/v1/extract-metadata", payload))
        assert result == {"ok": True}
        assert paid_invoices == [INVOICE_5]
        assert len(auth_headers_seen) == 2
        assert auth_headers_seen[0] == auth_headers_seen[1] == f"L402 MACAROON:{TEST_PREIMAGE}"
        asyncio.run(client.aclose())


def test_mcp_uncertain_wallet_error_keeps_session_reservation() -> None:
    for wallet_error in (asyncio.TimeoutError("wallet timeout"), httpx.ConnectError("connection reset")):
        paid_invoices: list[str] = []

        async def payer(invoice: str, error: BaseException = wallet_error) -> str:
            paid_invoices.append(invoice)
            raise error

        def handler(request: httpx.Request) -> httpx.Response:
            if "authorization" not in request.headers:
                return httpx.Response(
                    402,
                    json={
                        "error": "payment_required",
                        "reason": "missing_authorization",
                        "macaroon": "MACAROON",
                        "invoice": INVOICE_5,
                        "price_sats": 5,
                        "demo_mode": False,
                    },
                    headers={"WWW-Authenticate": f'L402 macaroon="MACAROON", invoice="{INVOICE_5}"'},
                )
            return httpx.Response(200, json={"ok": True})

        tracker = SessionSpendTracker()
        client = mcp_server_module.L402Client(
            base_url="https://api.example.test",
            transport=httpx.MockTransport(handler),
            demo_preimage="",
            nwc_url="",
            max_price_sats=100,
            max_session_sats=5,
            session_tracker=tracker,
            invoice_payer=payer,
        )
        payload = {"url": "https://example.com/page"}
        with pytest.raises(mcp_server_module.PaymentRequiredError) as first:
            asyncio.run(client.post_paid("/v1/extract-metadata", payload))
        assert "reserved" in str(first.value)
        assert tracker.reserved_sats == 5
        assert tracker.spent_sats == 0
        with pytest.raises(mcp_server_module.PaymentRequiredError) as second:
            asyncio.run(client.post_paid("/v1/extract-metadata", payload))
        assert "session_spend_cap_exceeded" in str(second.value)
        assert len(paid_invoices) == 1
        assert tracker.reserved_sats == 5
        asyncio.run(client.aclose())


def test_concurrent_state_store_initialization_on_empty_database(tmp_path: Path) -> None:
    db_path = tmp_path / "race.db"
    start_path = tmp_path / "start.flag"
    script = (
        "import json, sqlite3, sys, time\n"
        "from pathlib import Path\n"
        "from app.state_store import StateStore\n"
        "db, start, out = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])\n"
        "deadline = time.time() + 30\n"
        "while not start.exists():\n"
        "    if time.time() > deadline:\n"
        "        raise SystemExit(3)\n"
        "    time.sleep(0.005)\n"
        "store = StateStore(db)\n"
        "store.initialize()\n"
        "store.close()\n"
        "conn = sqlite3.connect(str(db))\n"
        "triggers = conn.execute(\"SELECT COUNT(*) FROM sqlite_master WHERE type = 'trigger'\").fetchone()[0]\n"
        "conn.close()\n"
        "out.write_text(json.dumps({'triggers': triggers}), encoding='utf-8')\n"
    )
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    outputs = [tmp_path / f"worker-{index}.json" for index in range(2)]
    processes = [
        subprocess.Popen(
            [sys.executable, "-c", script, str(db_path), str(start_path), str(outputs[index])],
            cwd=str(ROOT),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        for index in range(2)
    ]
    time.sleep(0.2)
    start_path.write_text("go", encoding="utf-8")
    for process in processes:
        stdout, stderr = process.communicate(timeout=60)
        assert process.returncode == 0, (stdout, stderr)
        assert "already exists" not in stderr.lower()
    counts = [json.loads(path.read_text(encoding="utf-8"))["triggers"] for path in outputs]
    assert counts[0] == counts[1] > 0


def test_reopen_invoice_reuse_uses_exact_ip_while_quotas_stay_networked(tmp_path: Path) -> None:
    store = StateStore(
        tmp_path / "exact.db",
        clock=lambda: 1_700_000_000.0,
        invoice_paying_reserve_fraction=0.0,
    )
    store.initialize()
    try:
        now = int(1_700_000_000.0)
        for index, ip in enumerate(("203.0.113.10", "203.0.113.20")):
            slot = store.reserve_invoice_slot(
                ip,
                "/v1/clean-markdown",
                10,
                "single",
                max_open=5,
                max_per_ip_hour=10,
                max_open_prefix=10,
                max_prefix_per_hour=20,
            )
            assert slot.allowed and slot.pending_id
            assert store.save_challenge(
                {
                    "payment_id": f"invoice-{index}",
                    "client_ip": ip,
                    "endpoint": "/v1/clean-markdown",
                    "amount_sats": 10,
                    "kind": "single",
                    "macaroon": f"m{index}",
                    "invoice": f"i{index}",
                    "payment_hash": f"{index + 11:064x}",
                    "expires_at": now + 300,
                    "invoice_expires_at": now + 300,
                },
                pending_id=slot.pending_id,
                max_open=5,
                max_per_ip_hour=10,
                max_open_prefix=10,
                max_prefix_per_hour=20,
            ) is True
        # Two /32 addresses inside one /24 never share an invoice.
        assert store.reusable_challenge(
            client_ip="203.0.113.10",
            endpoint="/v1/clean-markdown",
            amount_sats=10,
            kind="single",
        )["payment_id"] == "invoice-0"
        assert store.reusable_challenge(
            client_ip="203.0.113.20",
            endpoint="/v1/clean-markdown",
            amount_sats=10,
            kind="single",
        )["payment_id"] == "invoice-1"
        assert store.reusable_challenge(
            client_ip="203.0.113.30",
            endpoint="/v1/clean-markdown",
            amount_sats=10,
            kind="single",
        ) is None
        # The /24 quota still sees both open invoices.
        assert store.invoice_quota(
            "203.0.113.99",
            max_open=2,
            max_per_ip_hour=10,
            max_open_prefix=10,
            max_prefix_per_hour=20,
            paying_reserve_fraction=0.0,
        )[0] is False
        # IPv6 /64 separation inside one /48.
        for index, ip in enumerate(("2001:db8:1:2::1", "2001:db8:1:3::1")):
            slot = store.reserve_invoice_slot(
                ip,
                "/v1/extract-metadata",
                5,
                "single",
                max_open=5,
                max_per_ip_hour=10,
                max_open_prefix=10,
                max_prefix_per_hour=20,
            )
            assert slot.allowed and slot.pending_id
            assert store.save_challenge(
                {
                    "payment_id": f"invoice-v6-{index}",
                    "client_ip": ip,
                    "endpoint": "/v1/extract-metadata",
                    "amount_sats": 5,
                    "kind": "single",
                    "macaroon": f"m6-{index}",
                    "invoice": f"i6-{index}",
                    "payment_hash": f"{index + 21:064x}",
                    "expires_at": now + 300,
                    "invoice_expires_at": now + 300,
                },
                pending_id=slot.pending_id,
                max_open=5,
                max_per_ip_hour=10,
                max_open_prefix=10,
                max_prefix_per_hour=20,
            ) is True
        assert store.reusable_challenge(
            client_ip="2001:db8:1:2::99",
            endpoint="/v1/extract-metadata",
            amount_sats=5,
            kind="single",
        )["payment_id"] == "invoice-v6-0"
        assert store.reusable_challenge(
            client_ip="2001:db8:1:3::99",
            endpoint="/v1/extract-metadata",
            amount_sats=5,
            kind="single",
        )["payment_id"] == "invoice-v6-1"
    finally:
        store.close()


def test_ip_normalization_helpers_handle_ipv6_prefix_networks() -> None:
    assert normalize_network_ip("2001:db8::/32") == "2001:db8::/48"
    assert normalize_prefix_ip("2001:db8::/32") == "2001:db8::/32"
    assert normalize_prefix_ip("2001:db8:1::/48") == "2001:db8::/32"
    assert normalize_network_ip("203.0.113.9") == "203.0.113.0/24"
    assert normalize_prefix_ip("203.0.113.9") == "203.0.0.0/16"
    assert normalize_reuse_ip("203.0.113.9") == "203.0.113.9"
    assert normalize_reuse_ip("2001:db8:1:2::9") == "2001:db8:1:2::/64"
    # Legacy /24 and /48 bucket strings must stay isolated from exact reuse keys.
    assert normalize_reuse_ip("203.0.113.0/24") is None
    assert normalize_reuse_ip("2001:db8:1:2::/48") is None


def test_paying_network_skips_unpaid_prefix_caps_and_demo_networks_do_not_count(
    tmp_path: Path,
) -> None:
    store = StateStore(
        tmp_path / "paying-prefix.db",
        clock=lambda: 1_700_000_000.0,
        invoice_global_burst=5,
        invoice_global_refill_per_hour=60.0,
        invoice_paying_reserve_fraction=0.2,
    )
    store.initialize()
    try:
        now = int(1_700_000_000.0)

        def seed_challenge(payment_id: str, client_ip: str, provider: str) -> str:
            payment_hash = hashlib.sha256(payment_id.encode()).hexdigest()
            assert store.save_challenge(
                {
                    "payment_id": payment_id,
                    "client_ip": client_ip,
                    "endpoint": "/v1/extract-metadata",
                    "amount_sats": 10,
                    "kind": "single",
                    "macaroon": f"mac-{payment_id}",
                    "invoice": f"lnbc-{payment_id}",
                    "payment_hash": payment_hash,
                    "expires_at": now + 300,
                    "invoice_expires_at": now + 300,
                    "provider": provider,
                }
            )
            return payment_hash

        # One unpaid open challenge fills the /16 prefix cap; a paying network in the
        # same prefix skips the prefix cap, while another unpaid IP is blocked.
        seed_challenge("unpaid-open", "198.51.100.1", "lnbits")
        paid_hash = seed_challenge("paid-network", "198.51.101.9", "lnbits")
        assert (
            store.reserve_token(
                payment_id="paid-network",
                payment_hash=paid_hash,
                endpoint="/v1/extract-metadata",
                amount_sats=10,
                provider="lnbits",
            )
            == "reserved"
        )
        assert store.settle_token("paid-network") is not None
        blocked_unpaid = store.reserve_invoice_slot(
            "198.51.100.2",
            "/v1/extract-metadata",
            10,
            "single",
            max_open=5,
            max_per_ip_hour=10,
            max_open_prefix=1,
            max_prefix_per_hour=10,
        )
        assert blocked_unpaid.allowed is False
        allowed_paying = store.reserve_invoice_slot(
            "198.51.101.9",
            "/v1/extract-metadata",
            10,
            "single",
            max_open=5,
            max_per_ip_hour=10,
            max_open_prefix=1,
            max_prefix_per_hour=1,
        )
        assert allowed_paying.allowed is True and allowed_paying.pending_id is not None

        # Demo-provider settlements never enter paid_networks or the paying reserve.
        demo_hash = seed_challenge("demo-payment", "198.18.0.10", "demo")
        assert (
            store.reserve_token(
                payment_id="demo-payment",
                payment_hash=demo_hash,
                endpoint="/v1/extract-metadata",
                amount_sats=10,
                provider="demo",
            )
            == "reserved"
        )
        assert store.settle_token("demo-payment") is not None
        blocked_demo = store.reserve_invoice_slot(
            "198.18.0.99",
            "/v1/extract-metadata",
            10,
            "single",
            max_open=5,
            max_per_ip_hour=10,
            max_open_prefix=5,
            max_prefix_per_hour=1,
        )
        assert blocked_demo.allowed is False
        conn = sqlite3.connect(str(tmp_path / "paying-prefix.db"))
        try:
            networks = {
                row[0] for row in conn.execute("SELECT network FROM paid_networks").fetchall()
            }
        finally:
            conn.close()
        assert networks == {"198.51.101.0/24"}
    finally:
        store.close()


def test_migration_keeps_legacy_network_reuse_keys_isolated(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy-networks.db"
    seed = StateStore(db_path, clock=lambda: 1_700_000_000.0)
    seed.initialize()
    seed.close()
    now = 1_700_000_000
    conn = sqlite3.connect(str(db_path))
    try:
        for payment_id, legacy_key in (
            ("legacy-v4", "203.0.113.0/24"),
            ("legacy-v6", "2001:db8:1:2::/48"),
        ):
            conn.execute(
                "INSERT INTO challenges(payment_id, client_ip, network, network_prefix, endpoint, "
                "amount_sats, kind, macaroon, invoice, payment_hash, expires_at, invoice_expires_at, "
                "created_at, status) VALUES(?, ?, '', '', '/v1/clean-markdown', 10, 'single', 'm', "
                "'lnbc1', ?, ?, ?, ?, 'open')",
                (
                    payment_id,
                    legacy_key,
                    f"hash-{payment_id}",
                    now + 300,
                    now + 300,
                    float(now),
                ),
            )
        conn.commit()
    finally:
        conn.close()
    worker = StateStore(db_path, clock=lambda: 1_700_000_000.0, invoice_paying_reserve_fraction=0.0)
    worker.initialize()
    try:
        conn = sqlite3.connect(str(db_path))
        try:
            reuse_keys = dict(
                conn.execute("SELECT payment_id, client_ip FROM challenges").fetchall()
            )
            quota_keys = dict(
                conn.execute(
                    "SELECT payment_id, network || '|' || network_prefix FROM challenges"
                ).fetchall()
            )
        finally:
            conn.close()
        assert reuse_keys == {
            "legacy-v4": "203.0.113.0/24",
            "legacy-v6": "2001:db8:1:2::/48",
        }
        assert quota_keys == {
            "legacy-v4": "203.0.113.0/24|203.0.0.0/16",
            "legacy-v6": "2001:db8:1::/48|2001:db8::/32",
        }
        for client_ip in ("203.0.113.0", "203.0.113.9", "2001:db8:1:2::1"):
            assert (
                worker.reusable_challenge(
                    client_ip=client_ip,
                    endpoint="/v1/clean-markdown",
                    amount_sats=10,
                    kind="single",
                )
                is None
            )
        assert (
            worker.invoice_quota(
                "203.0.113.99",
                max_open=1,
                max_per_ip_hour=10,
                max_open_prefix=10,
                max_prefix_per_hour=10,
                paying_reserve_fraction=0.0,
            )[0]
            is False
        )
        assert (
            worker.invoice_quota(
                "2001:db8:1:2::99",
                max_open=1,
                max_per_ip_hour=10,
                max_open_prefix=10,
                max_prefix_per_hour=10,
                paying_reserve_fraction=0.0,
            )[0]
            is False
        )
    finally:
        worker.close()


def test_api_issues_separate_invoices_for_two_addresses_in_one_subnet(tmp_path: Path) -> None:
    settings = make_settings(
        tmp_path,
        trust_proxy_headers=True,
        max_open_invoices_per_ip=3,
        invoice_paying_reserve_percent=0,
    )
    backend = FakeLightningBackend()
    app = make_app(
        settings,
        lightning_backend=backend,
        fetcher=FakeFetcher(),
        auditor=FakeAuditor(),
    )
    payload = {"url": "https://example.com/article"}
    with TestClient(app, client=("127.0.0.1", 50000)) as client:
        first = client.post(
            "/v1/clean-markdown",
            json=payload,
            headers={"X-Forwarded-For": "203.0.113.10", "User-Agent": "curl/8.0"},
        )
        second = client.post(
            "/v1/clean-markdown",
            json=payload,
            headers={"X-Forwarded-For": "203.0.113.20", "User-Agent": "curl/8.0"},
        )
        assert first.status_code == 402 and second.status_code == 402, (first.text, second.text)
        first_id = macaroon_payment_id(first.json())
        second_id = macaroon_payment_id(second.json())
        assert first_id != second_id
        assert first.json()["macaroon"] != second.json()["macaroon"]
        repeat = client.post(
            "/v1/clean-markdown",
            json=payload,
            headers={"X-Forwarded-For": "203.0.113.10", "User-Agent": "curl/8.0"},
        )
        assert repeat.status_code == 402
        assert macaroon_payment_id(repeat.json()) == first_id
        assert repeat.json()["macaroon"] == first.json()["macaroon"]
        conn = sqlite3.connect(str(tmp_path / "api_state.db"))
        try:
            rows = conn.execute(
                "SELECT client_ip, network FROM challenges ORDER BY created_at, client_ip"
            ).fetchall()
        finally:
            conn.close()
        assert sorted(row[0] for row in rows) == ["203.0.113.10", "203.0.113.20"]
        assert {row[1] for row in rows} == {"203.0.113.0/24"}

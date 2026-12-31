"""Regression tests for the 1.1.6 security, limits and concurrency fixes."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import shutil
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
import app.state_store_core as state_store_core
from app.bolt11 import SessionSpendTracker
from app.catalog import ENDPOINTS_BY_PATH
from app.config import DEFAULT_DEMO_PREIMAGE, Settings
from app.dns_ssl_service import validate_domain
from app.errors import InvalidDomainError, InvalidURLError, SSRFBlockedError, UpstreamTimeoutError
from app.http_guards import (
    RateLimitMiddleware,
    SqliteRateLimiter,
    l402_failure_token_id,
    normalize_network_ip,
    normalize_prefix_ip,
    normalize_reuse_ip,
)
from app.l402 import L402Service, _key_id, derive_macaroon_key
from app.models import RenderExtractRequest
from app.receipts import RECEIPT_HEADER, VERIFY_RECEIPT_PATH
from app.security import validate_target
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
    make_free_settings,
    make_macaroon,
    make_prod_settings,
    make_settings,
    paid_post,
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
        assert paid.status_code == 401 and _strip_agent_fields(paid.json()) == UNAUTHORIZED_BODY
        paid_prepaid = client.post(
            "/v1/clean-markdown",
            json={"url": "https://example.com/article"},
            headers={"Authorization": f"L402 {prepaid_macaroon}:{TEST_PREIMAGE}"},
        )
        assert paid_prepaid.status_code == 401 and _strip_agent_fields(paid_prepaid.json()) == UNAUTHORIZED_BODY
        topup = client.post(
            "/v1/topup",
            json={"amount_sats": 100},
            headers={"Authorization": f"L402 {prepaid_macaroon}:{TEST_PREIMAGE}"},
        )
        assert topup.status_code == 401 and _strip_agent_fields(topup.json()) == UNAUTHORIZED_BODY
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


def test_live_mode_requires_strong_renderer_internal_token(tmp_path: Path) -> None:
    bad_tokens = (
        "",
        "short-token",
        "x" * 31,
        "change-me-" + "x" * 32,
        "replace-with-" + "x" * 32,
        "insecure-" + "x" * 32,
        "demo-" + "x" * 32,
        "placeholder-" + "x" * 32,
        "r" * 32,
        "0123456789" * 4,
    )
    for token in bad_tokens:
        with pytest.raises(ValidationError):
            make_prod_settings(tmp_path, renderer_internal_token=SecretStr(token))
    token = "6b1e9d3f7a2c4e8b5d1f9a3c7e2b6d408f4a1c9e5b7d3f2a"
    settings = make_prod_settings(
        tmp_path, renderer_internal_token=SecretStr("  " + token + "  ")
    )
    assert settings.renderer_internal_token.get_secret_value() == token
    # Demo mode keeps accepting the short fake token used by local tests.
    demo = make_settings(tmp_path, renderer_internal_token=SecretStr("sidecar-token"))
    assert demo.renderer_internal_token.get_secret_value() == "sidecar-token"


def test_ci_workflow_runs_dependency_audit() -> None:
    workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "pip-audit -r requirements.txt" in workflow
    assert "pip check" in workflow
    assert "branches: [main]" in workflow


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
    good = "4c9e2a7f6b1d8e3a5c7f2b9d4e6a8c1f3b5d7e9a2c4f6b8d"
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


def test_prepaid_challenge_paths_enforce_paid_domain_ceiling_before_invoice(
    tmp_path: Path,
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
    future = int(time.time()) + 3600

    def prepaid_caveats(payment_id: str, amount_sats: int, payment_hash: str) -> dict[str, str]:
        return {
            "kind": "prepaid",
            "payment_id": payment_id,
            "payment_hash": payment_hash,
            "amount_sats": str(amount_sats),
            "resource": "prepaid",
            "expires_at": str(future),
            "invoice_expires_at": str(future),
        }

    inactive_id = "inactive-prepaid"
    inactive_preimage = hashlib.sha256(inactive_id.encode()).hexdigest()
    inactive_hash = hashlib.sha256(bytes.fromhex(inactive_preimage)).hexdigest()
    inactive_macaroon = make_macaroon(
        f"l402:{inactive_id}", prepaid_caveats(inactive_id, 100, inactive_hash)
    )

    payload = {"url": "https://example.com/article"}
    with TestClient(app) as client:
        topup, _ = prepaid_session(client, 100)
        headers = auth_headers(topup)
        first = client.post("/v1/clean-markdown", json=payload, headers=headers)
        assert first.status_code == 200, first.text
        # Spend 85 of the remaining 90 sats on other domains, leaving 5 sats so a
        # clean-markdown call needs a top-up while example.com is already capped at 1.
        for index in range(17):
            spent = client.post(
                "/v1/extract-metadata",
                json={"url": f"https://d{index}.com/page"},
                headers=headers,
            )
            assert spent.status_code == 200, spent.text
        invoices_before = len(backend.invoices)
        # A low-balance prepaid token and an unactivated prepaid token must both get
        # HTTP 429 before any new single-use invoice is created for the capped domain.
        inactive_headers = {
            "Authorization": f"L402 {inactive_macaroon}:{inactive_preimage}"
        }
        for request_headers in (headers, inactive_headers):
            blocked = client.post("/v1/clean-markdown", json=payload, headers=request_headers)
            assert blocked.status_code == 429, blocked.text
            assert blocked.json()["error"] == "paid_domain_rate_limited"
            assert "invoice" not in blocked.json()
            assert len(backend.invoices) == invoices_before


def test_mcp_minimal_fallback_validates_public_targets_like_production(tmp_path: Path) -> None:
    for bad_url in (
        "https://xn--pypal-4ve.com/",
        "https://xn--80ak6aa92e.com/",
        "https://ex\u0430mple.com/",
        "https://exa\u202emple.com/",
    ):
        with pytest.raises((SSRFBlockedError, InvalidURLError)):
            validate_target(bad_url)
    for bad_domain in ("xn--pypal-4ve.com", "xn--80ak6aa92e.com", "ex\u0430mple.com"):
        with pytest.raises((SSRFBlockedError, InvalidDomainError)):
            validate_domain(bad_domain)
    for bad_selector in (
        {"h1": ":has(:has(:has(a)))"},
        {"bad key!": "a"},
        {"h1": ["a", "b", "c", "d"]},
        {"h1": "div["},
    ):
        with pytest.raises(ValidationError):
            RenderExtractRequest.model_validate(
                {"url": "https://example.com", "selectors": bad_selector}
            )

    minimal = tmp_path / "minimal"
    (minimal / "app").mkdir(parents=True)
    shutil.copyfile(ROOT / "mcp_server.py", minimal / "mcp_server.py")
    for module in ("bolt11.py", "catalog.py", "errors.py", "input_policy.py"):
        shutil.copyfile(ROOT / "app" / module, minimal / "app" / module)
    script = (
        "import mcp_server\n"
        "def ok(path, payload):\n"
        "    spec = mcp_server._catalog_spec_for_path(path)\n"
        "    try:\n"
        "        mcp_server.prevalidate_paid_payload(spec, payload)\n"
        "    except mcp_server.AppError:\n"
        "        return False\n"
        "    return True\n"
        "assert ok('/v1/clean-markdown', {'url': 'https://example.com/page'})\n"
        "assert ok('/v1/clean-markdown', {'url': 'https://8.8.8.8/'})\n"
        "assert ok('/v1/dns-ssl-audit', {'domain': 'example.com'})\n"
        "assert ok('/v1/render-extract', {'url': 'https://example.com/app', "
        "'selectors': {'price': '.price', 'titles': ['h2.title']}})\n"
        "for url in (\n"
        "    'http://127.0.0.1/',\n"
        "    'https://10.0.0.1/a',\n"
        "    'http://localhost/',\n"
        "    'https://example.com:8443/',\n"
        "    'http://user:pass@example.com/',\n"
        "    'https://example.local/',\n"
        "    'http://[::1]/',\n"
        "    'https://169.254.169.254/latest',\n"
        "    'https://xn--pypal-4ve.com/',\n"
        "    'https://xn--80ak6aa92e.com/',\n"
        "    'https://ex\\u0430mple.com/',\n"
        "    'https://exa\\u202emple.com/',\n"
        "):\n"
        "    assert not ok('/v1/clean-markdown', {'url': url}), url\n"
        "for domain in (\n"
        "    '127.0.0.1',\n"
        "    'localhost',\n"
        "    'example.local',\n"
        "    'https://example.com',\n"
        "    'xn--pypal-4ve.com',\n"
        "    'xn--80ak6aa92e.com',\n"
        "    'ex\\u0430mple.com',\n"
        "):\n"
        "    assert not ok('/v1/dns-ssl-audit', {'domain': domain}), domain\n"
        "for payload in (\n"
        "    {'url': 'https://example.com', 'selectors': {'h1': ':has(:has(:has(a)))'}},\n"
        "    {'url': 'https://example.com', 'selectors': {'bad key!': 'a'}},\n"
        "    {'url': 'https://example.com', 'selectors': {'h1': ['a', 'b', 'c', 'd']}},\n"
        "    {'url': 'https://example.com', 'selectors': {'h1': 'div['}},\n"
        "):\n"
        "    assert not ok('/v1/render-extract', payload), payload\n"
        "print('FALLBACK_OK')\n"
    )
    env = dict(os.environ)
    env["PYTHONPATH"] = str(minimal)
    env.pop("L402_API_BASE_URL", None)
    result = subprocess.run(
        [sys.executable, "-c", script],
        cwd=minimal,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "FALLBACK_OK" in result.stdout


def test_paid_guard_precheck_reads_without_write_transaction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = StateStore(tmp_path / "guards.db")
    store.initialize()
    try:
        calls: list[Any] = []
        original = store._write_transaction

        def tracking(conn: Any) -> Any:
            calls.append(conn)
            return original(conn)

        monkeypatch.setattr(store, "_write_transaction", tracking)
        kwargs: dict[str, Any] = {
            "token_id": "token-a",
            "target_domain": "example.com",
            "domain_limit": 2,
            "domain_global_limit": 3,
            "search_cap": 2,
            "is_search": False,
        }
        assert store.check_paid_guards(consume=False, **kwargs).allowed is True
        assert calls == []
        assert store.check_paid_guards(consume=True, **kwargs).allowed is True
        assert len(calls) == 1
        assert store.check_paid_guards(consume=True, **kwargs).allowed is True
        assert len(calls) == 2
        blocked = store.check_paid_guards(consume=False, **kwargs)
        assert blocked.allowed is False and blocked.error == "paid_domain_rate_limited"
        assert len(calls) == 2
    finally:
        store.close()


def test_upstream_failure_budget_is_scoped_per_token(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "failures.db")
    store.initialize()
    try:
        for _ in range(6):
            store.record_upstream_failure("203.0.113.5", token_id="token-a")
        assert store.upstream_failure_cooldown("203.0.113.5", token_id="token-a") == 15
        assert store.upstream_failure_cooldown("203.0.113.5", token_id="token-b") == 0
        assert store.upstream_failure_cooldown("203.0.113.200") == 0
        # Unauthenticated/free traffic uses the exact client IP bucket.
        for _ in range(6):
            store.record_upstream_failure("203.0.113.5")
        assert store.upstream_failure_cooldown("203.0.113.5") == 15
        assert store.upstream_failure_cooldown("203.0.113.200") == 0
        assert store.upstream_failure_cooldown("203.0.113.5", token_id="token-b") == 0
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

    # The global bucket reserves a checkout slice; repeat paying calls cannot
    # spend it, but POST /v1/topup can.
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
        assert paying.allowed is False and paying.retry_after >= 1
        checkout = reserve.reserve_invoice_slot(
            "203.0.113.100",
            "/v1/topup",
            100,
            "prepaid",
            max_open=3,
            max_per_ip_hour=6,
            max_open_prefix=1,
            max_prefix_per_hour=1,
        )
        assert checkout.allowed is True and checkout.pending_id is not None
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
        with pytest.raises(mcp_server_module.PaymentRequiredError) as blocked:
            asyncio.run(client.post_paid("/v1/extract-metadata", payload))
        assert "blocked after an uncertain wallet result" in str(blocked.value)
        assert len(paid_invoices) == 1
        # An explicit reset clears the persisted block; the session reservation then hits the cap.
        mcp_server_module.reset_payment_block()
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
                    "idempotency_key": f"invoice-key-{index}",
                },
                pending_id=slot.pending_id,
                max_open=5,
                max_per_ip_hour=10,
                max_open_prefix=10,
                max_prefix_per_hour=20,
            ) is True
        # Two /32 addresses inside one /24 never share an invoice, even with the same key.
        assert store.reusable_challenge(
            client_ip="203.0.113.10",
            endpoint="/v1/clean-markdown",
            amount_sats=10,
            kind="single",
            idempotency_key="invoice-key-0",
        )["payment_id"] == "invoice-0"
        assert store.reusable_challenge(
            client_ip="203.0.113.20",
            endpoint="/v1/clean-markdown",
            amount_sats=10,
            kind="single",
            idempotency_key="invoice-key-0",
        ) is None
        assert store.reusable_challenge(
            client_ip="203.0.113.20",
            endpoint="/v1/clean-markdown",
            amount_sats=10,
            kind="single",
            idempotency_key="invoice-key-1",
        )["payment_id"] == "invoice-1"
        assert store.reusable_challenge(
            client_ip="203.0.113.30",
            endpoint="/v1/clean-markdown",
            amount_sats=10,
            kind="single",
            idempotency_key="invoice-key-0",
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
                    "idempotency_key": f"invoice-v6-key-{index}",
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
            idempotency_key="invoice-v6-key-0",
        )["payment_id"] == "invoice-v6-0"
        assert store.reusable_challenge(
            client_ip="2001:db8:1:3::99",
            endpoint="/v1/extract-metadata",
            amount_sats=5,
            kind="single",
            idempotency_key="invoice-v6-key-1",
        )["payment_id"] == "invoice-v6-1"
    finally:
        store.close()


def test_glama_manifest_and_mcp_dockerfile_support_directory_inspection() -> None:
    glama = json.loads((ROOT / "glama.json").read_text(encoding="utf-8"))
    assert glama["$schema"] == "https://glama.ai/mcp/schemas/server.json"
    assert glama["version"] == "1.2.2"
    assert glama["maintainers"] == ["Paggayoue"]
    assert len(glama["maintainers"]) == len(set(glama["maintainers"]))
    assert glama["dockerfile"] == "Dockerfile.mcp"

    production = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    mcp_dockerfile = (ROOT / "Dockerfile.mcp").read_text(encoding="utf-8")
    base = re.search(r"FROM (python:3\.14-slim@sha256:[0-9a-f]{64})", production)
    assert base is not None
    assert f"FROM {base.group(1)}" in mcp_dockerfile
    assert "RUN pip install --no-cache-dir --require-hashes -r /app/requirements-mcp.txt" in mcp_dockerfile
    mcp_requirements = (ROOT / "requirements-mcp.txt").read_text(encoding="utf-8")
    assert "mcp==2.4.1" in mcp_requirements and "httpx==0.29.0" in mcp_requirements
    for line in (
        "COPY --chown=root:root mcp_server.py /app/mcp_server.py",
        "COPY --chown=root:root app/bolt11.py /app/app/bolt11.py",
        "COPY --chown=root:root app/catalog.py /app/app/catalog.py",
        "COPY --chown=root:root app/errors.py /app/app/errors.py",
        "COPY --chown=root:root app/input_policy.py /app/app/input_policy.py",
        "COPY --chown=root:root pyproject.toml /app/pyproject.toml",
        'CMD ["python", "mcp_server.py"]',
        "L402_API_BASE_URL=https://satsforge.tail55ceab.ts.net",
    ):
        assert line in mcp_dockerfile
    for forbidden in (
        "uvicorn",
        "fastapi",
        "playwright",
        "requirements.txt",
        "nostr-sdk",
        "trafilatura",
    ):
        assert forbidden not in mcp_dockerfile
    assert "Dockerfile.mcp" in (ROOT / "README.md").read_text(encoding="utf-8")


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

        # Demo-provider settlements never enter paid_networks or the checkout floor.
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
        assert macaroon_payment_id(repeat.json()) != first_id
        assert repeat.json()["macaroon"] != first.json()["macaroon"]
        conn = sqlite3.connect(str(tmp_path / "api_state.db"))
        try:
            rows = conn.execute(
                "SELECT client_ip, network FROM challenges ORDER BY created_at, client_ip"
            ).fetchall()
        finally:
            conn.close()
        assert sorted(row[0] for row in rows) == ["203.0.113.10", "203.0.113.10", "203.0.113.20"]
        assert {row[1] for row in rows} == {"203.0.113.0/24"}


# ---------------------------------------------------------------------------
# v1.1.6 final micro-fixes: cooldown scoping, O(1) receipt checks, invoice reserve
# ---------------------------------------------------------------------------


def test_cooldowns_are_keyed_to_exact_client_and_keep_ipv6_slash64(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert (
        state_store_core.INVALID_REQUEST_EMERGENCY_THRESHOLD
        >= 10 * state_store_core.INVALID_REQUEST_THRESHOLD
    )
    assert (
        state_store_core.UPSTREAM_FAILURE_EMERGENCY_THRESHOLD
        >= 10 * state_store_core.UPSTREAM_FAILURE_THRESHOLD
    )
    store = StateStore(tmp_path / "cooldowns.db")
    store.initialize()
    try:
        for _ in range(11):
            store.record_invalid_request("203.0.113.20")
        assert store.invalid_request_cooldown("203.0.113.20") >= 5
        assert store.invalid_request_cooldown("203.0.113.21") == 0
        for _ in range(11):
            store.record_invalid_request("2001:db8:1:2::5")
        assert store.invalid_request_cooldown("2001:db8:1:2::99") >= 5
        assert store.invalid_request_cooldown("2001:db8:1:3::99") == 0

        for _ in range(6):
            store.record_upstream_failure("203.0.113.5")
        assert store.upstream_failure_cooldown("203.0.113.5") == 15
        assert store.upstream_failure_cooldown("203.0.113.200") == 0
        assert store.upstream_failure_cooldown("203.0.113.6") == 0
        for _ in range(6):
            store.record_upstream_failure("2001:db8:2:3::5")
        assert store.upstream_failure_cooldown("2001:db8:2:3::99") == 15
        assert store.upstream_failure_cooldown("2001:db8:2:4::99") == 0

        # The coarse /24 emergency brake only engages above its much higher threshold.
        monkeypatch.setattr(state_store_core, "INVALID_REQUEST_EMERGENCY_THRESHOLD", 4)
        for index in range(5):
            store.record_invalid_request(f"198.51.100.{10 + index}")
        assert store.invalid_request_cooldown("198.51.100.99") >= 5
        assert store.invalid_request_cooldown("198.51.101.99") == 0

        monkeypatch.setattr(state_store_core, "UPSTREAM_FAILURE_EMERGENCY_THRESHOLD", 4)
        for index in range(5):
            store.record_upstream_failure(f"198.52.100.{10 + index}")
        assert store.upstream_failure_cooldown("198.52.100.99") >= 15
        assert store.upstream_failure_cooldown("198.52.101.99") == 0
    finally:
        store.close()


def test_upstream_failures_need_valid_quota_and_topup_paths_bypass_cooldown(
    tmp_path: Path,
) -> None:
    store = StateStore(tmp_path / "middleware.db")
    store.initialize()

    async def _run(
        app: Any, method: str, path: str, ip: str = "203.0.113.7"
    ) -> int:
        limiter = SqliteRateLimiter(store, 1000, 60)
        middleware = RateLimitMiddleware(
            app, limiter=limiter, read_limiter=limiter, store=store
        )
        scope = {
            "type": "http",
            "method": method,
            "path": path,
            "client": (ip, 12345),
            "headers": [],
            "state": {},
        }
        sent: list[dict[str, Any]] = []

        async def receive() -> dict[str, Any]:
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(message: dict[str, Any]) -> None:
            sent.append(message)

        await middleware(scope, receive, send)
        starts = [message for message in sent if message["type"] == "http.response.start"]
        return int(starts[0]["status"])

    async def anonymous_failure(scope: dict[str, Any], receive: Any, send: Any) -> None:
        await send({"type": "http.response.start", "status": 502, "headers": []})
        await send({"type": "http.response.body", "body": b"{}"})

    async def free_failure(scope: dict[str, Any], receive: Any, send: Any) -> None:
        scope["l402_auth"] = "free"
        await send({"type": "http.response.start", "status": 502, "headers": []})
        await send({"type": "http.response.body", "body": b"{}"})

    try:
        # A 502 without a valid free/paid auth or quota context must not count.
        for _ in range(6):
            assert asyncio.run(_run(anonymous_failure, "POST", "/v1/clean-markdown")) == 502
        assert store.upstream_failure_cooldown("203.0.113.7") == 0

        # A request that passed the free-tier quota check does count.
        for _ in range(6):
            assert asyncio.run(_run(free_failure, "POST", "/v1/clean-markdown")) == 502
        assert store.upstream_failure_cooldown("203.0.113.7") == 15
        assert asyncio.run(_run(free_failure, "POST", "/v1/clean-markdown")) == 429

        # All top-up paths stay reachable for the same client during the cooldown.
        assert asyncio.run(_run(free_failure, "GET", "/topup")) == 502
        assert asyncio.run(_run(free_failure, "POST", "/v1/topup")) == 502
        assert asyncio.run(_run(free_failure, "GET", "/topup/status")) == 502
    finally:
        store.close()


def test_topup_page_and_api_stay_reachable_during_upstream_cooldown(tmp_path: Path) -> None:
    directory = tmp_path / "topup-cooldown"
    directory.mkdir()
    settings = make_free_settings(directory, free_calls_per_window=10)
    app = make_app(
        settings,
        fetcher=FakeFetcher(error=UpstreamTimeoutError("upstream timeout")),
        auditor=FakeAuditor(),
    )
    headers = {"User-Agent": "Mozilla/5.0 v116-test", "Accept": "application/json"}
    with TestClient(app) as client:
        for index in range(6):
            failed = client.post(
                "/v1/clean-markdown",
                json={"url": f"https://example.com/{index}"},
                headers=headers,
            )
            assert failed.status_code in (502, 504), failed.text
        blocked = client.post(
            "/v1/clean-markdown",
            json={"url": "https://example.com/blocked"},
            headers=headers,
        )
        assert blocked.status_code == 429

        assert client.get("/topup").status_code == 200
        status = client.get("/topup/status", params={"payment_hash": "a" * 64})
        assert status.status_code in (200, 404), status.text
        challenge = client.post("/v1/topup", json={"amount_sats": 5000})
        assert challenge.status_code == 402, challenge.text


def test_verify_receipt_uses_cached_integrity_and_indexed_lookup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = make_settings(tmp_path, rate_limit_requests=1000)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        paid = paid_post(client, "/v1/extract-metadata", {"url": "https://example.com/article"})
        assert paid.status_code == 200, paid.text
        token = paid.headers[RECEIPT_HEADER.lower()]

        def fail_if_full_snapshot(*args: Any, **kwargs: Any) -> Any:
            raise AssertionError("verify-receipt must not run a full ledger snapshot")

        monkeypatch.setattr(app.state.store, "_verify_chain_snapshot", fail_if_full_snapshot)
        verified = client.post(VERIFY_RECEIPT_PATH, json={"receipt": token})
        assert verified.status_code == 200, verified.text
        assert verified.json()["ledger_anchored"] is True


def test_verify_receipt_rate_limit_is_per_network_and_receipt_id(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, trust_proxy_headers=True, rate_limit_requests=1000)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app, client=("127.0.0.1", 50000)) as client:
        first = paid_post(client, "/v1/extract-metadata", {"url": "https://example.com/one"})
        second = paid_post(client, "/v1/extract-metadata", {"url": "https://example.com/two"})
        assert first.status_code == 200 and second.status_code == 200
        token_one = first.headers[RECEIPT_HEADER.lower()]
        token_two = second.headers[RECEIPT_HEADER.lower()]
        headers_one = {"X-Forwarded-For": "203.0.113.10"}
        for _ in range(15):
            allowed = client.post(
                VERIFY_RECEIPT_PATH, json={"receipt": token_one}, headers=headers_one
            )
            assert allowed.status_code == 200, allowed.text
        limited = client.post(
            VERIFY_RECEIPT_PATH, json={"receipt": token_one}, headers=headers_one
        )
        assert limited.status_code == 429
        assert limited.json()["error"] == "rate_limit_exceeded"
        assert int(limited.headers["retry-after"]) >= 1

        # Another receipt id from the same network and another network for the same
        # receipt id each have their own 15/min bucket.
        other_receipt = client.post(
            VERIFY_RECEIPT_PATH, json={"receipt": token_two}, headers=headers_one
        )
        assert other_receipt.status_code == 200
        other_network = client.post(
            VERIFY_RECEIPT_PATH,
            json={"receipt": token_one},
            headers={"X-Forwarded-For": "198.51.100.10"},
        )
        assert other_network.status_code == 200


def test_unauthenticated_invoice_bucket_never_touches_paying_reserve(tmp_path: Path) -> None:
    store = StateStore(
        tmp_path / "strict-reserve.db",
        clock=lambda: 1_700_000_000.0,
        invoice_global_burst=10,
        invoice_global_refill_per_hour=60.0,
        invoice_paying_reserve_fraction=0.2,
    )
    store.initialize()
    try:
        now = 1_700_000_000.0
        paid_hash = hashlib.sha256(b"paid-network").hexdigest()
        assert store.save_challenge(
            {
                "payment_id": "paid-network",
                "client_ip": "198.51.101.99",
                "endpoint": "/v1/clean-markdown",
                "amount_sats": 10,
                "kind": "single",
                "macaroon": "mac-paid",
                "invoice": "lnbc-paid",
                "payment_hash": paid_hash,
                "expires_at": int(now) + 300,
                "invoice_expires_at": int(now) + 300,
                "provider": "lnbits",
            }
        )
        assert (
            store.reserve_token(
                payment_id="paid-network",
                payment_hash=paid_hash,
                endpoint="/v1/clean-markdown",
                amount_sats=10,
                provider="lnbits",
            )
            == "reserved"
        )
        assert store.settle_token("paid-network") is not None

        # 10 burst with 20% reserve leaves 8 tokens for unauthenticated callers.
        for index in range(8):
            slot = store.reserve_invoice_slot(
                f"198.51.{100 + index}.1",
                "/v1/clean-markdown",
                10,
                "single",
                max_open=3,
                max_per_ip_hour=6,
                max_open_prefix=12,
                max_prefix_per_hour=30,
            )
            assert slot.allowed is True and slot.pending_id is not None

        for blocked_ip, token_id in (
            ("198.51.200.1", None),
            ("198.51.201.1", "unknown-spoofed-token"),
        ):
            denied = store.reserve_invoice_slot(
                blocked_ip,
                "/v1/clean-markdown",
                10,
                "single",
                max_open=3,
                max_per_ip_hour=6,
                max_open_prefix=12,
                max_prefix_per_hour=30,
                token_id=token_id,
            )
            assert denied.allowed is False and denied.retry_after >= 1

        conn = sqlite3.connect(str(tmp_path / "strict-reserve.db"))
        try:
            tokens = conn.execute("SELECT tokens FROM invoice_bucket WHERE id = 1").fetchone()[0]
        finally:
            conn.close()
        assert abs(float(tokens) - 2.0) < 1e-9

        activated = store.activate_prepaid(
            payment_id="prepaid-holder",
            payment_hash="b" * 64,
            amount_sats=5000,
            provider="lnbits",
        )
        assert activated.activated_now is True

        # Repeat paying networks and settled token holders get no checkout-floor
        # bypass for ordinary paid endpoints.
        for blocked_ip, token_id in (
            ("198.51.101.99", None),
            ("203.0.113.50", "prepaid-holder"),
        ):
            denied_floor = store.reserve_invoice_slot(
                blocked_ip,
                "/v1/extract-metadata",
                5,
                "single",
                max_open=3,
                max_per_ip_hour=6,
                max_open_prefix=1,
                max_prefix_per_hour=1,
                token_id=token_id,
            )
            assert denied_floor.allowed is False and denied_floor.retry_after >= 1

        # POST /v1/topup (prepaid checkout) may consume the protected floor.
        first_checkout = store.reserve_invoice_slot(
            "203.0.113.50",
            "/v1/topup",
            100,
            "prepaid",
            max_open=3,
            max_per_ip_hour=6,
            max_open_prefix=12,
            max_prefix_per_hour=30,
        )
        assert first_checkout.allowed is True and first_checkout.pending_id is not None
        second_checkout = store.reserve_invoice_slot(
            "203.0.113.51",
            "/v1/topup",
            100,
            "prepaid",
            max_open=3,
            max_per_ip_hour=6,
            max_open_prefix=12,
            max_prefix_per_hour=30,
        )
        assert second_checkout.allowed is True and second_checkout.pending_id is not None
        third_checkout = store.reserve_invoice_slot(
            "203.0.113.52",
            "/v1/topup",
            100,
            "prepaid",
            max_open=3,
            max_per_ip_hour=6,
            max_open_prefix=12,
            max_prefix_per_hour=30,
        )
        assert third_checkout.allowed is False

        conn = sqlite3.connect(str(tmp_path / "strict-reserve.db"))
        try:
            tokens = conn.execute("SELECT tokens FROM invoice_bucket WHERE id = 1").fetchone()[0]
        finally:
            conn.close()
        assert abs(float(tokens)) < 1e-9
    finally:
        store.close()


def test_paid_input_prevalidation_covers_topup_amounts_and_mcp_error_details() -> None:
    from types import SimpleNamespace

    from app.errors import AppError
    from app.input_policy import prevalidate_paid_payload

    spec = SimpleNamespace(input_field="amount_sats", path="/v1/topup")
    prevalidate_paid_payload(spec, {"amount_sats": 5000})
    for bad_payload in (
        {"amount_sats": 123},
        {"amount_sats": True},
        {"amount_sats": 5000, "extra": 1},
        {},
        [],
    ):
        with pytest.raises(AppError):
            prevalidate_paid_payload(spec, bad_payload)
    with pytest.raises(mcp_server_module.InvalidInputError) as exc_info:
        mcp_server_module.L402Client(base_url="https://api.example.test")._prevalidate_input(
            "/v1/web-search", {"query": "x" * 201}
        )
    assert "query: string_too_long" in str(exc_info.value)
    with pytest.raises(mcp_server_module.InvalidInputError) as exc_info:
        mcp_server_module.L402Client(base_url="https://api.example.test")._prevalidate_input(
            "/v1/web-search", {"query": "   "}
        )
    assert "query: string_too_short" in str(exc_info.value)


_AGENT_ERROR_FIELDS = {"agent_instruction", "fault_source", "charged_sats", "retryable", "working_example"}


def _strip_agent_fields(body):
    if not isinstance(body, dict):
        return body
    return {key: value for key, value in body.items() if key not in _AGENT_ERROR_FIELDS}

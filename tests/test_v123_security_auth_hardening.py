"""SatFetch v1.3.0 Batch 2 security and auth hardening regression tests."""

from __future__ import annotations

import asyncio
import json
import re
import secrets
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

import test_v119_features as tf
from app.config import _validate_secret_value
from app.http_guards import normalize_client_ip
from app.main import _derive_mcp_caller_scope
from app.marketplace import (
    MARKETPLACE_CALL_PREFIX,
    MARKETPLACE_EARNINGS_PATH,
    MARKETPLACE_REGISTER_PATH,
)
from test_suite import (
    FakeAuditor,
    FakeFetcher,
    FakeRenderer,
    auth_headers,
    db_rows,
    make_app,
    make_prod_settings,
    make_settings,
    paid_post,
    prepaid_session,
)
from test_v119_marketplace import FakeMarketFetcher, FakeMarketResolver

ROOT = Path(__file__).resolve().parents[1]
MARKET_SLUG = "signed-earnings-tool"
MARKET_SECRET = int("1122334455667788990011223344556677889900112233445566778899001122", 16)
MARKET_PUBKEY = tf._pubkey_x(MARKET_SECRET)
MCP_BODY = {
    "jsonrpc": "2.0",
    "id": 501,
    "method": "tools/call",
    "params": {
        "name": "extract_metadata",
        "arguments": {"url": "https://example.com"},
    },
}


def _mcp_body(request_id: int = 501) -> dict[str, Any]:
    body = json.loads(json.dumps(MCP_BODY))
    body["id"] = request_id
    return body


# ---------------------------------------------------------------------------
# Marketplace earnings signatures must bind action, pubkey and slug
# ---------------------------------------------------------------------------


def test_marketplace_earnings_signatures_are_action_bound(tmp_path: Path) -> None:
    with TestClient(
        make_app(
            make_settings(tmp_path),
            fetcher=FakeFetcher(),
            auditor=FakeAuditor(),
            renderer=FakeRenderer(),
            marketplace_fetcher=FakeMarketFetcher(),
            marketplace_resolver=FakeMarketResolver(),
        )
    ) as client:
        registered = paid_post(
            client,
            MARKETPLACE_REGISTER_PATH,
            {
                "slug": MARKET_SLUG,
                "name": "Signed Earnings Tool",
                "description": "Echoes JSON payloads for signed earnings tests.",
                "target_url": "https://tool.example.com/api",
                "price_sats": 200,
                "pubkey": MARKET_PUBKEY,
                "payout_lightning_address": "maker@example.com",
            },
        )
        assert registered.status_code == 200, registered.text
        call = paid_post(
            client,
            f"{MARKETPLACE_CALL_PREFIX}/{MARKET_SLUG}",
            {"hello": "signed earnings"},
        )
        assert call.status_code == 200, call.text

        legacy_actionless = (
            f"satsforge-marketplace:v1:earnings:{MARKET_PUBKEY}:{MARKET_SLUG}"
        )
        legacy_signature = tf._sign_message(MARKET_SECRET, legacy_actionless)
        for action in ("view", "request_payout"):
            rejected = client.post(
                MARKETPLACE_EARNINGS_PATH,
                json={
                    "slug": MARKET_SLUG,
                    "pubkey": MARKET_PUBKEY,
                    "signature": legacy_signature,
                    "action": action,
                },
            )
            assert rejected.status_code == 401, rejected.text

        pubkeyless_messages = (
            f"satsforge-marketplace:v1:earnings:{MARKET_SLUG}:view",
            f"satsforge-marketplace:v1:view:{MARKET_SLUG}",
            f"satsforge-marketplace:v1:{MARKET_SLUG}:view",
        )
        for message in pubkeyless_messages:
            signature = tf._sign_message(MARKET_SECRET, message)
            rejected = client.post(
                MARKETPLACE_EARNINGS_PATH,
                json={
                    "slug": MARKET_SLUG,
                    "pubkey": MARKET_PUBKEY,
                    "signature": signature,
                    "action": "view",
                },
            )
            assert rejected.status_code == 401, rejected.text

        view_message = (
            f"satsforge-marketplace:v1:earnings:{MARKET_PUBKEY}:{MARKET_SLUG}:view"
        )
        view_signature = tf._sign_message(MARKET_SECRET, view_message)
        view = client.post(
            MARKETPLACE_EARNINGS_PATH,
            json={
                "slug": MARKET_SLUG,
                "pubkey": MARKET_PUBKEY,
                "signature": view_signature,
                "action": "view",
            },
        )
        assert view.status_code == 200, view.text
        assert view.json()["earnings"]["available_sats"] == 180

        replayed = client.post(
            MARKETPLACE_EARNINGS_PATH,
            json={
                "slug": MARKET_SLUG,
                "pubkey": MARKET_PUBKEY,
                "signature": view_signature,
                "action": "request_payout",
            },
        )
        assert replayed.status_code == 401, replayed.text
        assert replayed.json().get("error") == "marketplace_unauthorized"

        payout_message = (
            f"satsforge-marketplace:v1:request_payout:{MARKET_PUBKEY}:{MARKET_SLUG}"
        )
        payout_signature = tf._sign_message(MARKET_SECRET, payout_message)
        payout = client.post(
            MARKETPLACE_EARNINGS_PATH,
            json={
                "slug": MARKET_SLUG,
                "pubkey": MARKET_PUBKEY,
                "signature": payout_signature,
                "action": "request_payout",
            },
        )
        assert payout.status_code == 200, payout.text
        assert payout.json()["payout"]["status"] == "pending"
        assert payout.json()["payout"]["amount_sats"] == 180
        assert payout.json()["earnings"]["available_sats"] == 0


# ---------------------------------------------------------------------------
# Remote MCP idempotency cache is caller-scoped
# ---------------------------------------------------------------------------


def test_remote_mcp_idempotency_cache_is_scoped_by_caller_credential(
    tmp_path: Path,
) -> None:
    settings = make_settings(tmp_path, rate_limit_requests=1000)
    app = make_app(
        settings,
        fetcher=FakeFetcher(),
        auditor=FakeAuditor(),
        renderer=FakeRenderer(),
    )
    with TestClient(app) as client:
        topup_a, _ = prepaid_session(client, 100)
        topup_b, _ = prepaid_session(client, 100)
        auth_a = auth_headers(topup_a)["Authorization"]
        auth_b = auth_headers(topup_b)["Authorization"]
        assert auth_a != auth_b

        shared_key = "shared-mcp-idempotency-key"
        headers_a = {
            "Accept": "application/json",
            "Idempotency-Key": shared_key,
            "Authorization": auth_a,
        }
        first = client.post("/mcp", json=_mcp_body(501), headers=headers_a)
        assert first.status_code == 200, first.text
        assert first.json()["result"]["isError"] is False
        receipt_a = first.headers.get("x-l402-receipt", "")
        token_a = first.headers.get("x-l402-prepaid-token", "")
        assert receipt_a

        cached = client.post("/mcp", json=_mcp_body(501), headers=headers_a)
        assert cached.status_code == 200, cached.text
        assert cached.headers.get("x-l402-receipt") == receipt_a
        assert cached.headers.get("x-l402-prepaid-token", "") == token_a

        headers_b = {
            "Accept": "application/json",
            "Idempotency-Key": shared_key,
            "Authorization": auth_b,
        }
        second = client.post("/mcp", json=_mcp_body(501), headers=headers_b)
        assert second.status_code == 200, second.text
        assert second.json()["result"]["isError"] is False
        receipt_b = second.headers.get("x-l402-receipt", "")
        token_b = second.headers.get("x-l402-prepaid-token", "")
        assert receipt_b
        assert receipt_b != receipt_a
        if token_a or token_b:
            assert token_a and token_b and token_b != token_a

        rows = db_rows(
            tmp_path,
            "SELECT idempotency_key, request_hash FROM mcp_idempotency",
        )
        assert len(rows) == 2
        assert len({row["idempotency_key"] for row in rows}) == 2
        assert len({row["request_hash"] for row in rows}) == 2
        stored = json.dumps(rows)
        for row in rows:
            assert re.fullmatch(r"[0-9a-f]{64}", row["idempotency_key"])
            assert re.fullmatch(r"[0-9a-f]{64}", row["request_hash"])
        assert shared_key not in stored
        assert auth_a not in stored and auth_b not in stored


def test_mcp_caller_scope_domain_separation_and_ipv6_prefix() -> None:
    secret_key = b"mcp-scope-test-secret"
    credential_scope = _derive_mcp_caller_scope(
        secret_key, credential="203.0.113.7", client_ip=""
    )
    ip_scope = _derive_mcp_caller_scope(
        secret_key, credential="", client_ip="203.0.113.7"
    )
    assert credential_scope != ip_scope
    assert len(credential_scope) == 64 and len(ip_scope) == 64

    same_64 = normalize_client_ip("2001:db8:1:2::1", ipv6_prefix=64)
    same_64_peer = normalize_client_ip("2001:db8:1:2:abcd:ef01::9", ipv6_prefix=64)
    different_64 = normalize_client_ip("2001:db8:1:3::1", ipv6_prefix=64)
    assert same_64 == same_64_peer
    assert same_64 != different_64


def test_remote_mcp_idempotency_cache_is_scoped_by_client_ip_for_anonymous_calls(
    tmp_path: Path,
) -> None:
    fetcher = FakeFetcher()
    settings = make_settings(
        tmp_path,
        free_calls_per_window=5,
        free_domain_hourly_limit=0,
    )
    app = make_app(
        settings,
        fetcher=fetcher,
        auditor=FakeAuditor(),
        renderer=FakeRenderer(),
    )
    headers = {
        "Accept": "application/json",
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) Firefox/128.0",
        "Idempotency-Key": "anonymous-shared-key",
    }

    async def scenario() -> tuple[Any, Any, Any]:
        await asyncio.to_thread(app.state.store.initialize)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(
                app=app, client=("198.51.100.10", 1000)
            ),
            base_url="http://testserver",
        ) as first_client:
            first = await first_client.post(
                "/mcp", json=_mcp_body(701), headers=headers
            )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(
                app=app, client=("198.51.100.20", 2000)
            ),
            base_url="http://testserver",
        ) as second_client:
            second = await second_client.post(
                "/mcp", json=_mcp_body(701), headers=headers
            )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(
                app=app, client=("198.51.100.10", 3000)
            ),
            base_url="http://testserver",
        ) as repeat_client:
            repeated = await repeat_client.post(
                "/mcp", json=_mcp_body(701), headers=headers
            )
        return first, second, repeated

    first, second, repeated = asyncio.run(scenario())
    assert first.status_code == 200, first.text
    assert second.status_code == 200, second.text
    assert repeated.status_code == 200, repeated.text
    assert first.json()["result"]["isError"] is False
    assert second.json()["result"]["isError"] is False
    assert len(fetcher.calls) == 2
    rows = db_rows(
        tmp_path,
        "SELECT idempotency_key, request_hash FROM mcp_idempotency",
    )
    assert len(rows) == 2
    assert len({row["idempotency_key"] for row in rows}) == 2
    stored = json.dumps(rows)
    assert "198.51.100" not in stored
    assert "anonymous-shared-key" not in stored


# ---------------------------------------------------------------------------
# Strict CORS origin allowlist
# ---------------------------------------------------------------------------


def _cors_client(tmp_path: Path, **overrides: Any) -> TestClient:
    settings = make_settings(
        tmp_path,
        public_base_url="https://api.example.test",
        cors_allowed_origins=(
            "https://console.example.test, https://admin.example.test:8443/"
        ),
        **overrides,
    )
    app = make_app(
        settings,
        fetcher=FakeFetcher(),
        auditor=FakeAuditor(),
        renderer=FakeRenderer(),
    )
    return TestClient(app)


def test_cors_public_discovery_wildcard_without_auth_or_sensitive_headers(
    tmp_path: Path,
) -> None:
    with _cors_client(tmp_path) as client:
        for path in (
            "/openapi.json",
            "/llms.txt",
            "/llms-full.txt",
            "/.well-known/x402",
            "/v1/models",
            "/pricing",
            "/public-stats",
        ):
            response = client.get(path, headers={"Origin": "https://evil.example"})
            assert response.status_code == 200, (path, response.text[:200])
            assert response.headers.get("access-control-allow-origin") == "*", path
            assert "access-control-allow-credentials" not in response.headers, path
            exposed = response.headers.get("access-control-expose-headers", "").lower()
            allowed = response.headers.get("access-control-allow-headers", "").lower()
            assert "x-l402-prepaid-token" not in exposed, path
            assert "x-l402-receipt" not in exposed, path
            assert "authorization" not in allowed, path
            assert "x-payment" not in allowed, path
            assert "payment-signature" not in allowed, path

        preflight = client.options(
            "/pricing",
            headers={
                "Origin": "https://evil.example",
                "Access-Control-Request-Method": "GET",
            },
        )
        assert preflight.status_code == 204, preflight.text
        assert preflight.headers.get("access-control-allow-origin") == "*"
        methods = preflight.headers.get("access-control-allow-methods", "")
        for method in ("GET", "HEAD", "OPTIONS"):
            assert method in methods
        allow_headers = preflight.headers.get(
            "access-control-allow-headers", ""
        ).lower()
        assert "authorization" not in allow_headers
        assert "x-payment" not in allow_headers
        assert "payment-signature" not in allow_headers
        assert "access-control-expose-headers" not in preflight.headers


def test_cors_protected_api_and_mcp_routes_reflect_only_allowlisted_origins(
    tmp_path: Path,
) -> None:
    allowed = "https://console.example.test"
    second_allowed = "https://admin.example.test:8443"
    public_origin = "https://api.example.test"
    with _cors_client(tmp_path) as client:
        for path in ("/v1/extract-metadata", "/mcp", "/a2a", "/v1/message:send"):
            for origin in (allowed, second_allowed, public_origin):
                preflight = client.options(
                    path,
                    headers={
                        "Origin": origin,
                        "Access-Control-Request-Method": "POST",
                    },
                )
                assert preflight.status_code == 204, (path, preflight.text)
                assert preflight.headers.get("access-control-allow-origin") == origin
                assert preflight.headers.get("access-control-allow-origin") != "*"
                assert "origin" in preflight.headers.get("vary", "").lower()

            rejected = client.options(
                path,
                headers={
                    "Origin": "https://evil.example",
                    "Access-Control-Request-Method": "POST",
                },
            )
            assert rejected.status_code == 403, (path, rejected.text)
            assert "access-control-allow-origin" not in rejected.headers
            assert "origin" in rejected.headers.get("vary", "").lower()

        init_body = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {},
        }
        approved = client.post(
            "/mcp",
            json=init_body,
            headers={"Origin": allowed, "Accept": "application/json"},
        )
        assert approved.status_code == 200, approved.text
        assert approved.headers.get("access-control-allow-origin") == allowed
        assert "origin" in approved.headers.get("vary", "").lower()
        assert "x-l402-receipt" in approved.headers.get(
            "access-control-expose-headers", ""
        ).lower()

        unapproved = client.post(
            "/mcp",
            json=init_body,
            headers={"Origin": "https://evil.example", "Accept": "application/json"},
        )
        assert unapproved.status_code == 200, unapproved.text
        assert "access-control-allow-origin" not in unapproved.headers
        assert "origin" in unapproved.headers.get("vary", "").lower()

        paid = client.post(
            "/v1/extract-metadata",
            json={"url": "https://example.com"},
            headers={"Origin": allowed},
        )
        assert paid.status_code == 402, paid.text
        assert paid.headers.get("access-control-allow-origin") == allowed
        assert paid.headers.get("access-control-allow-origin") != "*"
        assert "origin" in paid.headers.get("vary", "").lower()

        unapproved_paid = client.post(
            "/v1/extract-metadata",
            json={"url": "https://example.com"},
            headers={"Origin": "https://evil.example"},
        )
        assert unapproved_paid.status_code == 402, unapproved_paid.text
        assert "access-control-allow-origin" not in unapproved_paid.headers

        no_origin = client.post(
            "/mcp", json=init_body, headers={"Accept": "application/json"}
        )
        assert no_origin.status_code == 200
        assert "access-control-allow-origin" not in no_origin.headers
        assert "access-control-allow-headers" not in no_origin.headers

        html_pricing = client.get("/pricing", headers={"Accept": "text/html"})
        assert html_pricing.status_code == 200
        assert "access-control-allow-origin" not in html_pricing.headers


def test_cors_localhost_origins_are_demo_mode_only(tmp_path: Path) -> None:
    demo_app = make_app(
        make_settings(
            tmp_path,
            public_base_url="https://api.example.test",
            state_db_path=tmp_path / "cors-demo.db",
        ),
        fetcher=FakeFetcher(),
        auditor=FakeAuditor(),
        renderer=FakeRenderer(),
    )
    with TestClient(demo_app) as client:
        for origin in ("http://localhost:3000", "http://127.0.0.1:5173"):
            approved = client.options(
                "/mcp",
                headers={
                    "Origin": origin,
                    "Access-Control-Request-Method": "POST",
                },
            )
            assert approved.status_code == 204, approved.text
            assert approved.headers.get("access-control-allow-origin") == origin
        lookalike = client.options(
            "/mcp",
            headers={
                "Origin": "http://localhost.evil.example",
                "Access-Control-Request-Method": "POST",
            },
        )
        assert lookalike.status_code == 403
        assert "access-control-allow-origin" not in lookalike.headers

    prod_settings = make_prod_settings(
        tmp_path,
        public_base_url="https://api.example.test",
        state_db_path=tmp_path / "cors-prod.db",
    )
    assert prod_settings.demo_mode is False
    prod_app = make_app(
        prod_settings,
        fetcher=FakeFetcher(),
        auditor=FakeAuditor(),
        renderer=FakeRenderer(),
    )
    with TestClient(prod_app) as client:
        for origin in ("http://localhost:3000", "http://127.0.0.1:5173"):
            rejected = client.options(
                "/mcp",
                headers={
                    "Origin": origin,
                    "Access-Control-Request-Method": "POST",
                },
            )
            assert rejected.status_code == 403, (origin, rejected.text)
            assert "access-control-allow-origin" not in rejected.headers
        approved = client.options(
            "/mcp",
            headers={
                "Origin": "https://api.example.test",
                "Access-Control-Request-Method": "POST",
            },
        )
        assert approved.status_code == 204
        assert (
            approved.headers.get("access-control-allow-origin")
            == "https://api.example.test"
        )


def test_cors_allowed_origins_setting_validates_and_normalizes(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        make_settings(tmp_path, cors_allowed_origins="*")
    with pytest.raises(ValueError):
        make_settings(tmp_path, cors_allowed_origins="https://console.example.test/path")
    settings = make_settings(
        tmp_path,
        cors_allowed_origins="https://console.example.test/, https://admin.example.test:8443",
    )
    assert (
        settings.cors_allowed_origins
        == "https://console.example.test,https://admin.example.test:8443"
    )


# ---------------------------------------------------------------------------
# Ephemeral CI secrets and production placeholder rejection
# ---------------------------------------------------------------------------


def test_production_config_rejects_known_ci_and_example_placeholder_secrets(
    tmp_path: Path,
) -> None:
    ci_secrets = (
        "f5d329aa626e3217ee6f411c5ae39305063448fa031b98b8fdc4c99b759b5542",
        "4b82ae061c93d64577594f2726143355aebd048f4f2d471276f609f4a05859a0",
        "4bba82500a04107f26186ecbee352d4ab9194d59addb5d389517c06590e34583",
    )
    for value in ci_secrets:
        with pytest.raises(ValueError):
            _validate_secret_value(value, "L402_SECRET_KEY")

    for overrides in (
        {"l402_secret_key": SecretStr(ci_secrets[0])},
        {"renderer_internal_token": SecretStr(ci_secrets[1])},
        {"lnbits_invoice_key": SecretStr(ci_secrets[2])},
        {"lnbits_invoice_key": SecretStr("fake-lnbits-invoice-key-not-real")},
        {
            "l402_secret_key": SecretStr(
                "replace-with-a-long-random-secret-at-least-32-characters"
            )
        },
        {"integrity_secret": SecretStr(ci_secrets[0])},
        {
            "lightning_provider": "alby_nwc",
            "alby_nwc_url": SecretStr(
                "nostr+walletconnect://"
                + "ab" * 32
                + "?relay=wss%3A%2F%2Frelay.example.test&secret="
                + "00" * 32
            ),
        },
    ):
        with pytest.raises(ValueError):
            make_prod_settings(tmp_path, **overrides)

    fresh = [secrets.token_hex(32) for _ in range(3)]
    settings = make_prod_settings(
        tmp_path,
        l402_secret_key=SecretStr(fresh[0]),
        renderer_internal_token=SecretStr(fresh[1]),
        lnbits_invoice_key=SecretStr(fresh[2]),
    )
    assert settings.demo_mode is False
    assert settings.l402_secret_key.get_secret_value() == fresh[0]


def test_ci_workflow_generates_ephemeral_masked_secrets() -> None:
    workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(
        encoding="utf-8"
    )
    for old_value in (
        "f5d329aa626e3217ee6f411c5ae39305063448fa031b98b8fdc4c99b759b5542",
        "4b82ae061c93d64577594f2726143355aebd048f4f2d471276f609f4a05859a0",
        "4bba82500a04107f26186ecbee352d4ab9194d59addb5d389517c06590e34583",
    ):
        assert old_value not in workflow
    assert "secrets.token_hex(32)" in workflow
    assert "::add-mask::" in workflow
    assert "$GITHUB_ENV" in workflow
    for name in ("L402_SECRET_KEY", "RENDERER_INTERNAL_TOKEN", "LNBITS_INVOICE_KEY"):
        assert name in workflow
    assert "python -m app.revenue --check-prod-config" in workflow

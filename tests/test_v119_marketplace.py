"""Community Marketplace tests (Extra Fase 3B)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

import app.state_store_marketplace as marketplace_store_module
from app.errors import HostResolutionError, UpstreamTimeoutError
from app.marketplace import (
    MARKETPLACE_CALL_PREFIX,
    MARKETPLACE_EARNINGS_PATH,
    MARKETPLACE_REGISTER_PATH,
    MARKETPLACE_TOOLS_PATH,
    marketplace_fee,
)
from app.security import RawResponse
from test_suite import (
    PUBLIC_BASE,
    FakeAuditor,
    FakeFetcher,
    FakeRenderer,
    auth_headers,
    make_app,
    make_settings,
    paid_post,
    prepaid_session,
    request_challenge,
)

SLUG = "demo-tool"
TARGET = "https://tool.example.com/api"
MAKER_KEY = "maker-secret-key-1234"


class FakeMarketResolver:
    def __init__(self) -> None:
        self.private_hosts: set[str] = set()
        self.calls: list[tuple[str, int]] = []

    async def resolve_public_ips(self, host: str, port: int = 443) -> list[str]:
        self.calls.append((host, port))
        if host in self.private_hosts:
            raise HostResolutionError("private address")
        return ["93.184.216.34"]


class FakeMarketFetcher:
    def __init__(
        self,
        *,
        result: Any = None,
        status: int = 200,
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
        error: Exception | None = None,
    ) -> None:
        self.result = {"echo": "ok"} if result is None else result
        self.status = status
        self.headers = headers or {"Content-Type": "application/json"}
        self.body = body
        self.error = error
        self.calls: list[dict[str, Any]] = []
        self.closed = False

    async def request_json(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        payload: dict[str, Any] | None = None,
    ) -> RawResponse:
        self.calls.append(
            {"method": method, "url": url, "headers": dict(headers or {}), "payload": payload}
        )
        if self.error is not None:
            raise self.error
        body = self.body
        if body is None:
            body = json.dumps(self.result).encode("utf-8")
        return RawResponse(status=self.status, headers=dict(self.headers), body=body, url=url)

    async def close(self) -> None:
        self.closed = True


def _client(tmp_path: Path, **overrides: Any) -> TestClient:
    settings = make_settings(tmp_path, **overrides)
    return TestClient(
        make_app(
            settings,
            fetcher=FakeFetcher(),
            auditor=FakeAuditor(),
            renderer=FakeRenderer(),
            marketplace_fetcher=FakeMarketFetcher(),
            marketplace_resolver=FakeMarketResolver(),
        )
    )


def _register_payload(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "slug": SLUG,
        "name": "Demo Tool",
        "description": "Echoes JSON payloads for marketplace tests.",
        "target_url": TARGET,
        "price_sats": 25,
        "payout_macaroon_key": MAKER_KEY,
        "payout_lightning_address": "maker@example.com",
    }
    payload.update(overrides)
    return payload


def _register(client: TestClient, payload: dict[str, Any] | None = None) -> dict[str, Any]:
    payload = payload or _register_payload()
    response = paid_post(client, MARKETPLACE_REGISTER_PATH, payload)
    assert response.status_code == 200, response.text
    return response.json()


def test_marketplace_fee_formula() -> None:
    assert marketplace_fee(10) == (5, 5)
    assert marketplace_fee(50) == (5, 45)
    assert marketplace_fee(51) == (6, 45)
    assert marketplace_fee(100) == (10, 90)
    assert marketplace_fee(2000) == (200, 1800)


def test_marketplace_register_is_always_paid_and_validates(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, free_calls_per_window=999)
    fetcher = FakeMarketFetcher()
    resolver = FakeMarketResolver()
    with TestClient(
        make_app(
            settings,
            fetcher=FakeFetcher(),
            auditor=FakeAuditor(),
            renderer=FakeRenderer(),
            marketplace_fetcher=fetcher,
            marketplace_resolver=resolver,
        )
    ) as client:
        # Browser User-Agent with an active free tier still cannot bypass the 25 sat fee.
        challenge_response = client.post(
            MARKETPLACE_REGISTER_PATH,
            json=_register_payload(),
            headers={"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) Firefox/128.0"},
        )
        assert challenge_response.status_code == 402, challenge_response.text
        challenge = challenge_response.json()
        assert challenge["price_sats"] == 25
        assert str(challenge.get("endpoint", "")).endswith(MARKETPLACE_REGISTER_PATH)

        # Invalid scheme and non-public target are rejected before the challenge.
        bad_scheme = client.post(
            MARKETPLACE_REGISTER_PATH,
            json=_register_payload(target_url="http://tool.example.com/api"),
        )
        assert bad_scheme.status_code == 400, bad_scheme.text
        # Paying for a private target does not consume the token or register the tool.
        resolver.private_hosts.add("tool.example.com")
        paid_private = client.post(
            MARKETPLACE_REGISTER_PATH,
            json=_register_payload(),
            headers=auth_headers(challenge),
        )
        assert paid_private.status_code == 400, paid_private.text

        resolver.private_hosts.clear()
        success = client.post(
            MARKETPLACE_REGISTER_PATH,
            json=_register_payload(),
            headers=auth_headers(challenge),
        )
        assert success.status_code == 200, success.text
        data = success.json()
        assert data["status"] == "active"
        assert data["maker_token"].startswith("mk_")
        assert data["fee_sats"] == 5 and data["maker_sats"] == 20
        assert data["payout_methods"] == [
            "prepaid_l402_credit",
            "lightning_address",
            "payout_macaroon_key",
        ]

        # Duplicate slug and misleading listing patterns are rejected.
        duplicate = paid_post(client, MARKETPLACE_REGISTER_PATH, _register_payload())
        assert duplicate.status_code == 409, duplicate.text
        misleading = paid_post(
            client,
            MARKETPLACE_REGISTER_PATH,
            _register_payload(
                slug="free-sats",
                name="Free Sats",
                description="Claim free bitcoin and guaranteed profit with no risk today.",
            ),
        )
        assert misleading.status_code == 400, misleading.text
        assert misleading.json()["error"] == "marketplace_listing_rejected"

        # Registration price is 10..2000 and payout method is required.
        too_high = client.post(
            MARKETPLACE_REGISTER_PATH, json=_register_payload(slug="too-high", price_sats=2001)
        )
        assert too_high.status_code == 422
        no_payout = client.post(
            MARKETPLACE_REGISTER_PATH,
            json={
                "slug": "no-payout",
                "name": "No Payout",
                "description": "A tool without any configured payout method.",
                "target_url": TARGET,
                "price_sats": 25,
            },
        )
        assert no_payout.status_code == 422


def test_marketplace_tools_list_call_split_earnings_and_accounting(tmp_path: Path) -> None:
    resolver = FakeMarketResolver()
    fetcher = FakeMarketFetcher(result={"answer": 42, "nested": {"ok": True}})
    settings = make_settings(tmp_path)
    app = make_app(
        settings,
        fetcher=FakeFetcher(),
        auditor=FakeAuditor(),
        renderer=FakeRenderer(),
        marketplace_fetcher=fetcher,
        marketplace_resolver=resolver,
    )
    with TestClient(app) as client:
        before = client.get("/economics").json()
        listed_empty = client.get(MARKETPLACE_TOOLS_PATH)
        assert listed_empty.status_code == 200
        assert listed_empty.json()["community_tools"] == []
        assert len(listed_empty.json()["first_party_tools"]) == 8
        assert len(listed_empty.json()["tools"]) == 8
        assert listed_empty.json()["overview"]["platform_fee_percent"] == 10

        registered = _register(client)
        maker_token = registered["maker_token"]
        base_after_register = client.get("/economics").json()["accounting"][
            "realized_revenue_sats"
        ]
        assert base_after_register == before["accounting"]["realized_revenue_sats"] + 25

        listed = client.get(MARKETPLACE_TOOLS_PATH).json()
        assert len(listed["community_tools"]) == 1
        assert len(listed["first_party_tools"]) == 8
        assert len(listed["tools"]) == 9
        tool = next(item for item in listed["tools"] if item["slug"] == SLUG)
        assert tool["provider"] == "third-party"
        assert tool["slug"] == SLUG
        assert tool["price_sats"] == 25
        assert tool["fee_sats"] == 5
        assert tool["maker_sats"] == 20
        assert tool["call_path"] == f"{MARKETPLACE_CALL_PREFIX}/{SLUG}"
        assert "target_url" not in tool
        listed_json = json.dumps(listed)
        assert "maker_token" not in listed_json
        assert "payout_lightning_address" not in listed_json
        assert TARGET not in listed_json and MAKER_KEY not in listed_json
        assert "maker@example.com" not in listed_json

        # Single-use L402 call: free tier never applies, price is the maker price.
        call_payload = {"hello": "world", "n": 1}
        challenge = request_challenge(client, f"{MARKETPLACE_CALL_PREFIX}/{SLUG}", call_payload)
        assert challenge["price_sats"] == 25
        response = client.post(
            f"{MARKETPLACE_CALL_PREFIX}/{SLUG}",
            json=call_payload,
            headers=auth_headers(challenge),
        )
        assert response.status_code == 200, response.text
        assert response.headers["x-content-trust"] == "untrusted"
        assert response.headers["x-marketplace-provider"] == "third-party"
        assert response.headers["x-marketplace-fee-sats"] == "5"
        assert response.headers["x-marketplace-maker-sats"] == "20"
        data = response.json()
        assert data["slug"] == SLUG
        assert data["provider"] == "third-party"
        assert data["upstream_status"] == 200
        assert data["result"] == {"answer": 42, "nested": {"ok": True}}
        assert data["fee_sats"] == 5 and data["maker_sats"] == 20
        assert len(data["content_sha256"]) == 64
        assert fetcher.calls[-1]["url"] == TARGET
        assert fetcher.calls[-1]["payload"] == call_payload
        assert fetcher.calls[-1]["headers"]["X-SatFetch-Marketplace"] == SLUG

        # Prepaid call.
        topup, _ = prepaid_session(client, 100)
        prepaid = client.post(
            f"{MARKETPLACE_CALL_PREFIX}/{SLUG}",
            json={"second": True},
            headers=auth_headers(topup),
        )
        assert prepaid.status_code == 200, prepaid.text
        assert prepaid.headers["x-l402-balance-remaining"] == "75"
        assert prepaid.headers["x-content-trust"] == "untrusted"

        # Earnings: 2 calls * 20 sats maker share = 40; platform fees = 10.
        view = client.post(
            MARKETPLACE_EARNINGS_PATH,
            json={"slug": SLUG, "maker_token": maker_token, "action": "view"},
        )
        assert view.status_code == 200, view.text
        earnings = view.json()["earnings"]
        assert earnings["total_calls"] == 2
        assert earnings["total_earned_sats"] == 40
        assert earnings["available_sats"] == 40
        assert earnings["platform_fee_sats_paid"] == 10
        assert earnings["payout_lightning_address"] == "maker@example.com"
        assert view.json()["prepaid_credit_equivalent_sats"] == 40
        by_key = client.post(
            MARKETPLACE_EARNINGS_PATH,
            json={"slug": SLUG, "payout_macaroon_key": MAKER_KEY, "action": "view"},
        )
        assert by_key.status_code == 200
        bad_auth = client.post(
            MARKETPLACE_EARNINGS_PATH,
            json={"slug": SLUG, "maker_token": "wrong-token", "action": "view"},
        )
        assert bad_auth.status_code == 401

        # Below minimum payout is rejected without touching the balance.
        below = client.post(
            MARKETPLACE_EARNINGS_PATH,
            json={"slug": SLUG, "maker_token": maker_token, "action": "request_payout"},
        )
        assert below.status_code == 400
        assert below.json()["error"] == "payout_below_minimum"
        assert below.json()["min_payout_sats"] == 100

        # Accounting: only platform fees count as realized revenue; maker share is a liability.
        economics = client.get("/economics").json()
        realized_before_calls = before["accounting"]["realized_revenue_sats"]
        # 25 sat registration + 2 calls * 5 sat fee = 35 sats new realized revenue.
        assert economics["accounting"]["realized_revenue_sats"] == realized_before_calls + 35
        assert economics["accounting"]["marketplace_maker_liability_sats"] == 40
        assert economics["marketplace"]["platform_fee_percent"] == 10
        assert economics["marketplace"]["platform_fee_min_sats"] == 5

        about = client.get("/about").json()
        assert about["marketplace"]["enabled"] is True
        assert about["marketplace"]["active_tools"] == 1
        assert about["marketplace"]["total_calls"] == 2
        assert about["marketplace"]["platform_fee_revenue_sats"] == 10
        llms = client.get("/llms.txt").text
        assert "Community Marketplace" in llms
        assert MARKETPLACE_REGISTER_PATH in llms
        assert MARKETPLACE_CALL_PREFIX in llms

        # Make enough calls to reach the 100 sat payout minimum.
        for _ in range(3):
            extra = client.post(
                f"{MARKETPLACE_CALL_PREFIX}/{SLUG}",
                json={"filler": True},
                headers=auth_headers(topup),
            )
            assert extra.status_code == 200, extra.text
        # available = 5 * 20 = 100 sats
        payout = client.post(
            MARKETPLACE_EARNINGS_PATH,
            json={"slug": SLUG, "maker_token": maker_token, "action": "request_payout"},
        )
        assert payout.status_code == 200, payout.text
        body = payout.json()
        assert body["payout"]["status"] == "pending"
        assert body["payout"]["amount_sats"] == 100
        assert body["payout"]["target_type"] == "lightning_address"
        assert body["payout"]["target"] == "maker@example.com"
        assert body["earnings"]["available_sats"] == 0
        assert body["earnings"]["pending_payout_sats"] == 100


def test_marketplace_browser_ua_call_is_paid_and_self_target_is_rejected(tmp_path: Path) -> None:
    resolver = FakeMarketResolver()
    fetcher = FakeMarketFetcher()
    with TestClient(
        make_app(
            make_settings(tmp_path, free_calls_per_window=999),
            fetcher=FakeFetcher(),
            auditor=FakeAuditor(),
            renderer=FakeRenderer(),
            marketplace_fetcher=fetcher,
            marketplace_resolver=resolver,
        )
    ) as client:
        self_target = paid_post(
            client,
            MARKETPLACE_REGISTER_PATH,
            _register_payload(
                slug="self-tool", target_url=f"{PUBLIC_BASE}/v1/extract-metadata"
            ),
        )
        assert self_target.status_code == 400, self_target.text
        assert self_target.json()["error"] == "marketplace_listing_rejected"
        _register(client, _register_payload(slug="browser-tool", target_url=TARGET))
        browser = client.post(
            f"{MARKETPLACE_CALL_PREFIX}/browser-tool",
            json={"x": 1},
            headers={"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) Firefox/128.0"},
        )
        assert browser.status_code == 402, browser.text
        assert browser.json()["price_sats"] == 25
        assert browser.headers["x-content-trust"] == "untrusted"
        assert browser.headers["x-marketplace-provider"] == "third-party"
        assert fetcher.calls == []


def test_marketplace_settlement_failure_does_not_credit_maker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = make_app(
        make_settings(tmp_path),
        fetcher=FakeFetcher(),
        auditor=FakeAuditor(),
        renderer=FakeRenderer(),
        marketplace_fetcher=FakeMarketFetcher(),
        marketplace_resolver=FakeMarketResolver(),
    )
    with TestClient(app) as client:
        registered = _register(client)
        maker_token = registered["maker_token"]
        base_liability = client.get("/economics").json()["accounting"][
            "marketplace_maker_liability_sats"
        ]
        challenge = request_challenge(
            client, f"{MARKETPLACE_CALL_PREFIX}/{SLUG}", {"hello": "world"}
        )
        monkeypatch.setattr(app.state.store, "settle_token", lambda *args, **kwargs: None)
        failed = client.post(
            f"{MARKETPLACE_CALL_PREFIX}/{SLUG}",
            json={"hello": "world"},
            headers=auth_headers(challenge),
        )
        assert failed.status_code == 503, failed.text
        view = client.post(
            MARKETPLACE_EARNINGS_PATH, json={"slug": SLUG, "maker_token": maker_token}
        )
        assert view.status_code == 200
        assert view.json()["earnings"]["total_calls"] == 0
        assert view.json()["earnings"]["available_sats"] == 0
        economics = client.get("/economics").json()
        assert economics["accounting"]["marketplace_maker_liability_sats"] == base_liability


def test_marketplace_proxy_rejections_do_not_credit_maker(tmp_path: Path) -> None:
    fetcher = FakeMarketFetcher()
    with TestClient(
        make_app(
            make_settings(tmp_path),
            fetcher=FakeFetcher(),
            auditor=FakeAuditor(),
            renderer=FakeRenderer(),
            marketplace_fetcher=fetcher,
            marketplace_resolver=FakeMarketResolver(),
        )
    ) as client:
        registered = _register(client)
        maker_token = registered["maker_token"]
        topup, _ = prepaid_session(client, 100)

        # Non-object payload is rejected before a challenge is created.
        bad_body = client.post(f"{MARKETPLACE_CALL_PREFIX}/{SLUG}", json=["not", "object"])
        assert bad_body.status_code == 422

        def call() -> Any:
            return client.post(
                f"{MARKETPLACE_CALL_PREFIX}/{SLUG}",
                json={"x": 1},
                headers=auth_headers(topup),
            )

        fetcher.headers = {"Content-Type": "text/html"}
        fetcher.body = b"<html>not json</html>"
        non_json = call()
        assert non_json.status_code == 502, non_json.text
        assert non_json.json()["error"] == "marketplace_upstream_error"
        assert non_json.headers["x-content-trust"] == "untrusted"
        assert non_json.headers["x-marketplace-provider"] == "third-party"

        fetcher.headers = {"Content-Type": "application/json"}
        fetcher.body = b"{broken"
        invalid_json = call()
        assert invalid_json.status_code == 502, invalid_json.text

        fetcher.body = None
        fetcher.status = 500
        upstream_error = call()
        assert upstream_error.status_code == 502, upstream_error.text
        assert upstream_error.json()["upstream_status"] == 500

        fetcher.status = 200
        fetcher.error = UpstreamTimeoutError("slow provider")
        timeout = call()
        assert timeout.status_code == 502, timeout.text

        fetcher.error = None
        fetcher.body = b"x" * (262144 + 1)
        too_big = call()
        assert too_big.status_code == 502, too_big.text

        # All failures left the prepaid balance unchanged and credited no maker share.
        assert client.post("/v1/prepaid/balance", headers=auth_headers(topup)).json()["balance_sats"] == 100
        view = client.post(
            MARKETPLACE_EARNINGS_PATH, json={"slug": SLUG, "maker_token": maker_token}
        )
        assert view.status_code == 200
        assert view.json()["earnings"]["total_calls"] == 0
        assert view.json()["earnings"]["available_sats"] == 0


def test_marketplace_active_tool_limit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(marketplace_store_module, "MARKETPLACE_MAX_ACTIVE_TOOLS", 1)
    with _client(tmp_path) as client:
        _register(client)
        second = paid_post(
            client,
            MARKETPLACE_REGISTER_PATH,
            _register_payload(slug="second-tool", target_url="https://two.example.com/api"),
        )
        assert second.status_code == 429, second.text
        assert second.json()["error"] == "marketplace_limit_reached"
        assert second.headers.get("retry-after") == "3600"


def test_marketplace_unknown_slug_and_closed_components(tmp_path: Path) -> None:
    fetcher = FakeMarketFetcher()
    app = make_app(
        make_settings(tmp_path),
        fetcher=FakeFetcher(),
        auditor=FakeAuditor(),
        renderer=FakeRenderer(),
        marketplace_fetcher=fetcher,
        marketplace_resolver=FakeMarketResolver(),
    )
    with TestClient(app) as client:
        missing = client.post(f"{MARKETPLACE_CALL_PREFIX}/missing-tool", json={"x": 1})
        assert missing.status_code == 404
        assert missing.headers["x-content-trust"] == "untrusted"
        assert missing.headers["x-marketplace-provider"] == "third-party"
    assert app.state.marketplace_fetcher.closed is True

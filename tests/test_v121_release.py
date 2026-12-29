"""SatFetch v1.2.2 security, reliability and accounting regression suite."""

from __future__ import annotations

import asyncio
import base64
import json
import logging
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from app.errors import SSRFBlockedError
from app.http_guards import hash_client_identifier
from app.receipts import RECEIPT_HEADER
from app.security import parse_and_validate_url
from app.x402 import usdc_micro_for_sats
from test_suite import (
    FakeAuditor,
    FakeFetcher,
    FakeRenderer,
    db_rows,
    make_app,
    make_settings,
    paid_post,
)
from test_v119_marketplace import FakeMarketFetcher, FakeMarketResolver
from test_v120_release import ADDR, FakeX402Fetcher, usdc_log


def _receipt_payload(header_value: str) -> dict:
    encoded = header_value.split(".", 1)[0]
    return json.loads(base64.urlsafe_b64decode(encoded + "==").decode("utf-8"))


def test_remote_mcp_preserves_client_ip_for_logs_and_rate_limits(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    settings = make_settings(
        tmp_path,
        trust_proxy_headers=True,
        rate_limit_requests=4,
        free_calls_per_window=0,
    )
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor(), renderer=FakeRenderer())
    request_body = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "extract_metadata", "arguments": {"url": "https://example.com"}},
    }
    with caplog.at_level(logging.INFO, logger="app.api"):
        with TestClient(app, client=("127.0.0.1", 51000)) as client:
            headers_a = {"X-Forwarded-For": "203.0.113.9", "Accept": "application/json"}
            first = client.post("/mcp", json=request_body, headers=headers_a)
            assert first.status_code == 402, first.text
            inner_lines = [
                line
                for record in caplog.records
                for line in record.getMessage().splitlines()
                if "/v1/extract-metadata" in line
            ]
            assert inner_lines
            assert any("net=203.0.113.0/24" in line for line in inner_lines)
            assert all("127.0.0.0/8" not in line for line in inner_lines)
            second = client.post("/mcp", json=request_body, headers=headers_a)
            assert second.status_code == 402, second.text
            blocked = client.post("/mcp", json=request_body, headers=headers_a)
            assert blocked.status_code == 429, blocked.text
            assert blocked.json()["error"] == "rate_limit_exceeded"
            other = client.post(
                "/mcp",
                json=request_body,
                headers={"X-Forwarded-For": "198.51.100.7", "Accept": "application/json"},
            )
            assert other.status_code == 402, other.text
    stored = {row["key"] for row in db_rows(tmp_path, "SELECT DISTINCT key FROM rate_limits")}
    assert f"burst:{hash_client_identifier('203.0.113.9')}" in stored
    assert f"burst:{hash_client_identifier('198.51.100.7')}" in stored
    assert f"burst:{hash_client_identifier('127.0.0.1')}" not in stored
    assert all("203.0.113.9" not in key and "127.0.0.1" not in key for key in stored)


def test_remote_mcp_relays_success_and_error_payment_headers(tmp_path: Path) -> None:
    rate = 60_000.0
    fetcher = FakeX402Fetcher()
    fetcher.logs = [usdc_log(ADDR, usdc_micro_for_sats(40, rate))]
    settings = make_settings(
        tmp_path,
        x402_receiving_address=ADDR,
        fallback_btc_usd_rate=rate,
    )
    app = make_app(settings, fetcher=fetcher, auditor=FakeAuditor(), renderer=FakeRenderer())
    request_body = {
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {"name": "extract_metadata", "arguments": {"url": "https://example.com"}},
    }
    with TestClient(app) as client:
        challenge = client.post("/mcp", json=request_body, headers={"Accept": "application/json"})
        assert challenge.status_code == 402, challenge.text
        assert challenge.headers.get("www-authenticate", "").startswith("L402 ")
        assert challenge.headers.get("x-l402-price-sats") == "5"
        assert challenge.headers.get("cache-control") == "no-store"
        paid = client.post(
            "/mcp",
            json=request_body,
            headers={"Accept": "application/json", "X-PAYMENT": "0x" + "31" * 32},
        )
        assert paid.status_code == 200, paid.text
        assert paid.json()["result"]["isError"] is False
        assert paid.headers.get(RECEIPT_HEADER)
        assert paid.headers.get("x-l402-prepaid-token")
        assert paid.headers.get("x-l402-balance-remaining") == "35"
        assert paid.headers.get("x-content-trust") == "untrusted"
        assert paid.headers.get("cache-control") == "no-store"


def test_public_base_url_is_blocked_as_ssrf_self_target(tmp_path: Path) -> None:
    settings = make_settings(
        tmp_path,
        public_base_url="https://Public.Example.Test",
        extra_self_hosts="extra.example.test",
    )
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor(), renderer=FakeRenderer())
    blocked_url = "https://PUBLIC.EXAMPLE.TEST:443/healthz"
    extra_url = "https://EXTRA.EXAMPLE.TEST/api"
    with pytest.raises(SSRFBlockedError, match="own public host"):
        parse_and_validate_url(blocked_url)
    with pytest.raises(SSRFBlockedError):
        parse_and_validate_url(extra_url)
    with pytest.raises(SSRFBlockedError):
        parse_and_validate_url("https://satsforge.tail55ceab.ts.net/healthz")
    assert parse_and_validate_url("https://example.com/").host == "example.com"
    cases = [
        ("/v1/clean-markdown", {"url": blocked_url}),
        ("/v1/watch", {"url": extra_url, "duration": "7d", "notify": "none"}),
        ("/v1/batch-markdown", {"urls": [blocked_url, extra_url]}),
        ("/v1/pipeline", {"mode": "domain_deep_dive", "url": blocked_url}),
        ("/v1/pipeline", {"mode": "domain_deep_dive", "domain": "public.example.test"}),
        ("/v1/pipeline", {"mode": "domain_deep_dive", "domain": "extra.example.test"}),
    ]
    with TestClient(app) as client:
        for path, body in cases:
            response = client.post(path, json=body)
            assert response.status_code == 403, (path, response.text)
            payload = response.json()
            assert payload["error"] == "ssrf_blocked", (path, payload)
            assert payload["charged_sats"] == 0, (path, payload)
            assert "self-target" in payload["message"].lower() or "own public host" in payload["message"].lower()


def test_marketplace_rejects_configured_extra_self_host(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, extra_self_hosts="extra.example.test")
    app = make_app(
        settings,
        fetcher=FakeFetcher(),
        auditor=FakeAuditor(),
        renderer=FakeRenderer(),
        marketplace_fetcher=FakeMarketFetcher(),
        marketplace_resolver=FakeMarketResolver(),
    )
    with TestClient(app) as client:
        response = paid_post(
            client,
            "/v1/marketplace/register",
            {
                "slug": "extra-tool",
                "name": "Extra Tool",
                "description": "A harmless JSON echo tool for testing.",
                "target_url": "https://extra.example.test/api",
                "price_sats": 25,
                "payout_lightning_address": "maker@example.com",
            },
        )
    assert response.status_code == 400, response.text
    assert response.json()["error"] == "marketplace_listing_rejected"
    assert "SatFetch API host" in response.json()["message"]


def test_try_tool_singleflight_runs_upstream_once(tmp_path: Path) -> None:
    class CountingFetcher(FakeFetcher):
        def __init__(self) -> None:
            super().__init__()
            self.count = 0

        async def fetch(self, url: str, *, require_html: bool = True):
            self.count += 1
            await asyncio.sleep(0.05)
            return await super().fetch(url, require_html=require_html)

    fetcher = CountingFetcher()
    settings = make_settings(tmp_path, rate_limit_requests=1000)
    app = make_app(settings, fetcher=fetcher, auditor=FakeAuditor(), renderer=FakeRenderer())

    async def scenario() -> list[httpx.Response]:
        await asyncio.to_thread(app.state.store.initialize)
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            return await asyncio.gather(
                *(client.post("/v1/try/clean-markdown") for _ in range(5))
            )

    responses = asyncio.run(scenario())
    assert all(response.status_code == 200 for response in responses)
    assert all(response.json()["markdown"] for response in responses)
    assert any(response.json()["cached"] is True for response in responses)
    assert fetcher.count == 1


def test_x402_overpayment_books_received_sats_without_double_counting(tmp_path: Path) -> None:
    rate = 60_000.0
    single_fetcher = FakeX402Fetcher()
    single_fetcher.logs = [usdc_log(ADDR, usdc_micro_for_sats(40, rate))]
    single_settings = make_settings(
        tmp_path,
        x402_receiving_address=ADDR,
        fallback_btc_usd_rate=rate,
    )
    app = make_app(
        single_settings,
        fetcher=single_fetcher,
        auditor=FakeAuditor(),
        renderer=FakeRenderer(),
    )
    with TestClient(app) as client:
        paid = client.post(
            "/v1/extract-metadata",
            json={"url": "https://example.com"},
            headers={"X-PAYMENT": "0x" + "41" * 32},
        )
        assert paid.status_code == 200, paid.text
        prepaid_token = paid.headers.get("x-l402-prepaid-token", "")
        assert prepaid_token
        assert paid.headers.get("x-l402-balance-remaining") == "35"
        assert _receipt_payload(paid.headers[RECEIPT_HEADER])["sats_charged"] == 5
        report = app.state.store.report(btc_eur_rate=rate)
        assert report["total_sats"] == 40
        assert report["collected_cash_sats"] == 40
        assert report["realized_revenue_sats"] == 5
        assert report["deferred_revenue_sats"] == 35
        assert report["per_endpoint"]["/v1/extract-metadata"]["sats"] == 40
        payment_rows = db_rows(tmp_path, "SELECT amount_sats, kind, payment_rail FROM payments ORDER BY rowid")
        assert payment_rows == [
            {"amount_sats": 5, "kind": "single", "payment_rail": "x402_base_usdc"},
            {"amount_sats": 35, "kind": "prepaid_topup", "payment_rail": "x402_base_usdc"},
        ]
        x402_rows = db_rows(tmp_path, "SELECT paid_micro_usdc, received_sats FROM x402_payments")
        assert x402_rows == [
            {
                "paid_micro_usdc": usdc_micro_for_sats(40, rate),
                "received_sats": 40,
            }
        ]
        ledger_rows = db_rows(tmp_path, "SELECT sats FROM ledger_events WHERE event_type = 'single'")
        assert ledger_rows == [{"sats": 5}]
        leftover_ledger = db_rows(
            tmp_path, "SELECT sats, payment_rail FROM ledger_events WHERE event_type = 'prepaid_topup'"
        )
        assert leftover_ledger == [{"sats": 35, "payment_rail": "x402_base_usdc"}]
        for _ in range(7):
            spent = client.post(
                "/v1/extract-metadata",
                json={"url": "https://example.com"},
                headers={"Authorization": "L402 " + prepaid_token},
            )
            assert spent.status_code == 200, spent.text
        after = app.state.store.report(btc_eur_rate=rate)
        assert after["collected_cash_sats"] == 40
        assert after["realized_revenue_sats"] == 40
        assert after["deferred_revenue_sats"] == 0
        assert after["prepaid_charged_sats"] == 35
        assert after["total_sats"] == 40
        assert app.state.store.verify_audit_chain() is True

    topup_path = tmp_path / "topup"
    topup_fetcher = FakeX402Fetcher()
    topup_fetcher.logs = [usdc_log(ADDR, usdc_micro_for_sats(1000, rate))]
    topup_settings = make_settings(
        topup_path,
        x402_receiving_address=ADDR,
        fallback_btc_usd_rate=rate,
    )
    topup_app = make_app(
        topup_settings,
        fetcher=topup_fetcher,
        auditor=FakeAuditor(),
        renderer=FakeRenderer(),
    )
    with TestClient(topup_app) as client:
        topup = client.post(
            "/v1/topup",
            json={"amount_sats": 500, "rail": "x402"},
            headers={"X-PAYMENT": "0x" + "42" * 32},
        )
        assert topup.status_code == 200, topup.text
        assert topup.json()["credited_sats"] == 1025
        assert topup.json()["received_sats"] == 1000
        assert _receipt_payload(topup.headers[RECEIPT_HEADER])["sats_charged"] == 1000
    topup_report = topup_app.state.store.report(btc_eur_rate=rate)
    assert topup_report["total_sats"] == 1000
    assert topup_report["collected_cash_sats"] == 1000
    assert topup_report["realized_revenue_sats"] == 0
    assert topup_report["deferred_revenue_sats"] == 1000
    assert topup_report["per_endpoint"]["/v1/topup"]["sats"] == 1000
    assert db_rows(topup_path, "SELECT amount_sats FROM payments") == [{"amount_sats": 1000}]
    assert db_rows(topup_path, "SELECT received_sats FROM x402_payments") == [{"received_sats": 1000}]
    assert db_rows(
        topup_path, "SELECT sats FROM ledger_events WHERE event_type = 'prepaid_topup'"
    ) == [{"sats": 1000}]


def test_bounty_claim_requires_payment_proof_and_keeps_reuse_semantics(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor(), renderer=FakeRenderer())
    with TestClient(app) as client:
        description = client.get("/openapi.json").json()["paths"]["/v1/bounty/claim"]["post"][
            "description"
        ]
        stats = client.get("/public-stats").json()["bounty"]
        skill = client.get("/SKILL.md").text
    assert "payment_proof" in description
    assert "403 receipt_not_owned" in description
    assert "409 receipt_already_used" in description
    assert stats["duplicate_receipt_status"] == 409
    assert stats["duplicate_receipt_error"] == "receipt_already_used"
    assert stats["payment_proof_required"] is True
    assert stats["ownership_status"] == 403
    assert stats["ownership_error"] == "receipt_not_owned"
    assert "payment_proof" in stats["receipt_id_semantics"]
    assert "payment_proof" in skill and "receipt_not_owned" in skill
    root = Path(__file__).resolve().parents[1]
    for name in ("README.md", "llms.txt", "llms-full.txt"):
        text = (root / name).read_text(encoding="utf-8")
        assert "payment_proof" in text and "receipt_already_used" in text, name

"""Concurrency suite: one prepaid macaroon with credit for exactly 3 calls, 15 parallel requests."""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from fastapi.testclient import TestClient

from app.errors import AppError
from app.http_guards import normalize_client_ip
from app.state_store import IN_FLIGHT_TTL_SECONDS, normalize_network_ip

from test_suite import (
    TEST_PREIMAGE,
    FakeAuditor,
    FakeFetcher,
    FakeLightningBackend,
    FakeRenderer,
    auth_headers,
    make_app,
    make_settings,
    request_challenge,
)


class SlowFetcher(FakeFetcher):
    async def fetch(self, url: str, *, require_html: bool = True):
        await asyncio.sleep(0.08)
        return await super().fetch(url, require_html=require_html)


def test_fifteen_parallel_prepaid_requests_allow_exactly_three_calls(tmp_path: Path) -> None:
    settings = make_settings(
        tmp_path,
        free_calls_per_window=0,
        rate_limit_requests=1000,
        max_open_invoices_per_ip=20,
        max_open_invoices_per_network=20,
        max_open_invoices_per_prefix=20,
        max_invoices_per_ip_per_hour=100,
        max_invoices_per_prefix_per_hour=100,
    )
    backend = FakeLightningBackend()
    app = make_app(
        settings,
        lightning_backend=backend,
        fetcher=SlowFetcher(),
        auditor=FakeAuditor(),
        renderer=FakeRenderer(),
    )
    payload = {"url": "https://example.com/article"}
    with TestClient(app) as client:
        challenge = request_challenge(client, "/v1/topup", {"amount_sats": 100})
        auth = auth_headers(challenge, TEST_PREIMAGE)
        activation = client.post("/v1/topup", json={"amount_sats": 100}, headers=auth)
        assert activation.status_code == 200, activation.text
        # Set the balance to exactly 30 sats: three clean-markdown calls at 10 sats.
        conn = __import__("sqlite3").connect(str(tmp_path / "api_state.db"))
        try:
            conn.execute("UPDATE prepaid_macaroons SET balance_sats = 30")
            conn.commit()
        finally:
            conn.close()

        def make_call(_index: int) -> int:
            response = client.post("/v1/clean-markdown", json=payload, headers=auth)
            return response.status_code

        with ThreadPoolExecutor(max_workers=15) as pool:
            statuses = list(pool.map(make_call, range(15)))

        assert statuses.count(200) == 3, statuses
        assert statuses.count(402) == 12, statuses
        report = app.state.store.report()
        assert report["prepaid_outstanding_sats"] == 0
        assert report["prepaid_charged_sats"] == 30
        assert report["prepaid_charges"] == 3
        conn = __import__("sqlite3").connect(str(tmp_path / "api_state.db"))
        try:
            balances = [row[0] for row in conn.execute("SELECT balance_sats FROM prepaid_macaroons")]
            holds = conn.execute("SELECT COUNT(*) FROM prepaid_holds").fetchone()[0]
        finally:
            conn.close()
        assert all(balance >= 0 for balance in balances)
        assert holds == 0


def test_fifteen_parallel_single_use_requests_allow_exactly_one_call(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, free_calls_per_window=0, rate_limit_requests=1000)
    app = make_app(
        settings,
        lightning_backend=FakeLightningBackend(),
        fetcher=SlowFetcher(),
        auditor=FakeAuditor(),
        renderer=FakeRenderer(),
    )
    payload = {"url": "https://example.com/article"}
    with TestClient(app) as client:
        challenge = request_challenge(client, "/v1/clean-markdown", payload)
        headers = auth_headers(challenge, TEST_PREIMAGE)

        def make_call(_index: int) -> int:
            return client.post("/v1/clean-markdown", json=payload, headers=headers).status_code

        with ThreadPoolExecutor(max_workers=15) as pool:
            statuses = list(pool.map(make_call, range(15)))
        assert statuses.count(200) == 1, statuses
        assert statuses.count(401) == 14, statuses
        assert app.state.store.payment_count == 1
        assert app.state.store.total_sats == 10


def test_free_tier_grouping_uses_ipv4_slash24_and_paid_bucket_stays_slash32() -> None:
    assert normalize_network_ip("203.0.113.7") == "203.0.113.0/24"
    assert normalize_network_ip("203.0.113.200") == "203.0.113.0/24"
    assert normalize_client_ip("203.0.113.7") == "203.0.113.7"
    assert normalize_client_ip("203.0.113.200") == "203.0.113.200"
    assert normalize_network_ip("2001:db8:abcd:12::1") == "2001:db8:abcd::/48"
    assert normalize_network_ip("2001:db8:abcd:99::ffff") == "2001:db8:abcd::/48"

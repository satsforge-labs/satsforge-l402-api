"""SatFetch v1.2.1 red-team regression suite for Batch 2 security fixes."""

from __future__ import annotations

import asyncio
import hashlib
import html
import json
import sqlite3
import time
from contextlib import closing
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from app.errors import FetchError, StateStoreError
from app.security import FetchedPage, RawResponse, self_host_scope
from app.state_store import StateStore
from app.v12_service import (
    deliver_watch_webhook,
    perform_watch_check,
    run_batch_markdown,
    run_domain_deep_dive,
    run_research_brief,
)
from app.x402 import (
    X402RpcUnavailable,
    usdc_micro_for_sats,
    verify_usdc_transfer,
)
from test_suite import (
    PUBLIC_BASE,
    FakeAuditor,
    FakeFetcher,
    FakeRenderer,
    db_rows,
    make_app,
    make_settings,
    paid_post,
)
from test_v120_release import ADDR, usdc_log


class ReceiptFetcher(FakeFetcher):
    """RPC receipt fetcher with controllable pending, failure and transactionHash state."""

    def __init__(self) -> None:
        super().__init__()
        self.logs: list[dict[str, Any]] = []
        self.status = "0x1"
        self.transaction_hash: str | None = None
        self.omit_transaction_hash = False
        self.pending = False
        self.rpc_error: Exception | None = None
        self.rpc_calls = 0
        self.fetch_calls = 0
        self.rpc_delay = 0.08
        self.fetch_delay = 0.03

    async def request_json(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        payload: dict[str, Any] | None = None,
    ) -> SimpleNamespace:
        self.rpc_calls += 1
        if self.rpc_delay:
            await asyncio.sleep(self.rpc_delay)
        if self.rpc_error is not None:
            raise self.rpc_error
        result = None
        if not self.pending:
            result = {"status": self.status, "logs": self.logs, "blockNumber": "0x10"}
            if not self.omit_transaction_hash:
                requested = ""
                if isinstance(payload, dict) and isinstance(payload.get("params"), list) and payload["params"]:
                    requested = str(payload["params"][0]).lower()
                result["transactionHash"] = (
                    self.transaction_hash if self.transaction_hash is not None else requested
                )
        body = {"jsonrpc": "2.0", "id": 1, "result": result}
        return SimpleNamespace(
            status_code=200,
            body=json.dumps(body).encode("utf-8"),
            headers={"content-type": "application/json"},
        )

    async def fetch(self, url: str, *, require_html: bool = True) -> FetchedPage:
        self.fetch_calls += 1
        if self.fetch_delay:
            await asyncio.sleep(self.fetch_delay)
        return await super().fetch(url, require_html=require_html)


class WebhookFetcher:
    def __init__(self, statuses: list[int] | None = None) -> None:
        self.statuses = list(statuses or [])
        self.calls: list[dict[str, Any]] = []

    async def request_json(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        payload: dict[str, Any] | None = None,
    ) -> RawResponse:
        status = self.statuses.pop(0) if self.statuses else 200
        self.calls.append(
            {
                "method": method,
                "url": url,
                "headers": dict(headers or {}),
                "payload": payload,
                "status": status,
            }
        )
        return RawResponse(status=status, headers={}, body=b"{}", url=url)


def _watch_record(watch_id: str, *, webhook_url: str = "https://hooks.example.com/notify") -> dict[str, Any]:
    return {
        "watch_id": watch_id,
        "read_token_hash": hashlib.sha256(watch_id.encode("utf-8")).hexdigest(),
        "url": "https://example.com/",
        "domain": "example.com",
        "duration_days": 30,
        "price_sats": 150,
        "notify": "webhook",
        "webhook_url": webhook_url,
        "nostr_npub": "",
        "expires_at": time.time() + 10_000_000.0,
        "payment_rail": "lightning_l402",
    }


def _x402_settings(tmp_path: Path, rate: float = 60_000.0, **overrides: Any):
    return make_settings(
        tmp_path,
        x402_receiving_address=ADDR,
        fallback_btc_usd_rate=rate,
        rate_limit_requests=10_000,
        free_calls_per_window=0,
        **overrides,
    )


def test_parallel_x402_same_tx_does_one_rpc_and_one_downstream_call(tmp_path: Path) -> None:
    rate = 60_000.0
    fetcher = ReceiptFetcher()
    fetcher.logs = [usdc_log(ADDR, usdc_micro_for_sats(40, rate))]
    tx_hash = "0x" + "a1" * 32
    settings = _x402_settings(tmp_path, rate)
    app = make_app(settings, fetcher=fetcher, auditor=FakeAuditor(), renderer=FakeRenderer())

    async def scenario() -> list[httpx.Response]:
        await asyncio.to_thread(app.state.store.initialize)
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            headers = {"X-PAYMENT": tx_hash, "Accept": "application/json"}
            return await asyncio.gather(
                *(
                    client.post(
                        "/v1/extract-metadata",
                        json={"url": "https://example.com"},
                        headers=headers,
                    )
                    for _ in range(6)
                )
            )

    responses = asyncio.run(scenario())
    statuses = sorted(response.status_code for response in responses)
    assert statuses == [200, 409, 409, 409, 409, 409]
    rejected = [response.json() for response in responses if response.status_code == 409]
    assert all(
        payload.get("error") in {"x402_tx_in_flight", "x402_tx_already_used"}
        for payload in rejected
    )
    assert fetcher.rpc_calls == 1
    assert fetcher.fetch_calls == 1
    assert len(db_rows(tmp_path, "SELECT tx_hash FROM x402_payments")) == 1
    assert len(db_rows(tmp_path, "SELECT tx_hash FROM x402_tx_reservations")) == 0

    with TestClient(app) as client:
        replay = client.post(
            "/v1/extract-metadata",
            json={"url": "https://example.com"},
            headers={"X-PAYMENT": tx_hash},
        )
        assert replay.status_code == 409
        assert replay.json()["error"] == "x402_tx_already_used"
    assert fetcher.rpc_calls == 1 and fetcher.fetch_calls == 1


def test_parallel_x402_topup_same_tx_credits_once(tmp_path: Path) -> None:
    rate = 60_000.0
    fetcher = ReceiptFetcher()
    fetcher.logs = [usdc_log(ADDR, usdc_micro_for_sats(500, rate))]
    tx_hash = "0x" + "a2" * 32
    settings = _x402_settings(tmp_path, rate)
    app = make_app(settings, fetcher=fetcher, auditor=FakeAuditor(), renderer=FakeRenderer())

    async def scenario() -> list[httpx.Response]:
        await asyncio.to_thread(app.state.store.initialize)
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            return await asyncio.gather(
                *(
                    client.post(
                        "/v1/topup",
                        json={"amount_sats": 500, "rail": "x402"},
                        headers={"X-PAYMENT": tx_hash},
                    )
                    for _ in range(5)
                )
            )

    responses = asyncio.run(scenario())
    assert sorted(response.status_code for response in responses) == [200, 409, 409, 409, 409]
    assert fetcher.rpc_calls == 1
    rows = db_rows(tmp_path, "SELECT credited_sats FROM x402_payments")
    assert len(rows) == 1 and rows[0]["credited_sats"] == 525


def test_x402_failed_pending_or_unavailable_verification_releases_reservation(tmp_path: Path) -> None:
    rate = 60_000.0
    fetcher = ReceiptFetcher()
    fetcher.logs = [usdc_log(ADDR, usdc_micro_for_sats(5, rate))]
    tx_pending = "0x" + "a3" * 32
    tx_rpc = "0x" + "a4" * 32
    settings = _x402_settings(tmp_path, rate)
    app = make_app(settings, fetcher=fetcher, auditor=FakeAuditor(), renderer=FakeRenderer())
    with TestClient(app) as client:
        fetcher.pending = True
        pending = client.post(
            "/v1/extract-metadata",
            json={"url": "https://example.com"},
            headers={"X-PAYMENT": tx_pending},
        )
        assert pending.status_code == 402
        assert pending.json()["error"] == "x402_tx_pending"
        assert fetcher.rpc_calls == 1 and fetcher.fetch_calls == 0
        assert len(db_rows(tmp_path, "SELECT tx_hash FROM x402_tx_reservations")) == 0

        fetcher.pending = False
        fetcher.rpc_error = FetchError("simulated Base RPC outage")
        unavailable = client.post(
            "/v1/extract-metadata",
            json={"url": "https://example.com"},
            headers={"X-PAYMENT": tx_rpc},
        )
        assert unavailable.status_code == 503
        assert unavailable.json()["error"] == "x402_rpc_unavailable"
        assert fetcher.rpc_calls == 2 and fetcher.fetch_calls == 0
        assert len(db_rows(tmp_path, "SELECT tx_hash FROM x402_tx_reservations")) == 0

        fetcher.rpc_error = None
        retried = client.post(
            "/v1/extract-metadata",
            json={"url": "https://example.com"},
            headers={"X-PAYMENT": tx_rpc},
        )
        assert retried.status_code == 200, retried.text
        assert fetcher.rpc_calls == 3 and fetcher.fetch_calls == 1

        fetcher.pending = True
        pending_retry = client.post(
            "/v1/extract-metadata",
            json={"url": "https://example.com"},
            headers={"X-PAYMENT": tx_pending},
        )
        assert pending_retry.status_code == 402
        assert pending_retry.json()["error"] == "x402_tx_pending"
        assert len(db_rows(tmp_path, "SELECT tx_hash FROM x402_tx_reservations")) == 0
        fetcher.pending = False


def test_x402_downstream_failure_releases_reservation_and_allows_retry(tmp_path: Path) -> None:
    rate = 60_000.0
    fetcher = ReceiptFetcher()
    fetcher.logs = [usdc_log(ADDR, usdc_micro_for_sats(5, rate))]
    tx_hash = "0x" + "a5" * 32
    settings = _x402_settings(tmp_path, rate)
    app = make_app(settings, fetcher=fetcher, auditor=FakeAuditor(), renderer=FakeRenderer())
    with TestClient(app, raise_server_exceptions=False) as client:
        fetcher.error = RuntimeError("simulated downstream crash")
        failed = client.post(
            "/v1/extract-metadata",
            json={"url": "https://example.com"},
            headers={"X-PAYMENT": tx_hash},
        )
        assert failed.status_code == 500
        assert fetcher.rpc_calls == 1 and fetcher.fetch_calls == 1
        assert len(db_rows(tmp_path, "SELECT tx_hash FROM x402_tx_reservations")) == 0
        assert len(db_rows(tmp_path, "SELECT tx_hash FROM x402_payments")) == 0

        fetcher.error = None
        retried = client.post(
            "/v1/extract-metadata",
            json={"url": "https://example.com"},
            headers={"X-PAYMENT": tx_hash},
        )
        assert retried.status_code == 200, retried.text
        assert fetcher.rpc_calls == 2 and fetcher.fetch_calls == 2
        assert len(db_rows(tmp_path, "SELECT tx_hash FROM x402_payments")) == 1


def test_x402_reservation_lease_expiry_and_owner_release(tmp_path: Path) -> None:
    db_path = tmp_path / "api_state.db"
    store = StateStore(db_path, 15.0, fallback_btc_eur_rate=75_000.0)
    store.initialize()
    tx_hash = "0x" + "a6" * 32
    first = store.x402_reserve_tx(tx_hash, ttl_seconds=30)
    assert first["status"] == "reserved"
    assert store.x402_reserve_tx(tx_hash)["status"] == "in_flight"
    with closing(sqlite3.connect(db_path)) as conn:
        conn.execute(
            "UPDATE x402_tx_reservations SET expires_at = 1 WHERE tx_hash = ?", (tx_hash,)
        )
        conn.commit()
    second = store.x402_reserve_tx(tx_hash)
    assert second["status"] == "reserved"
    assert store.x402_release_tx_reservation(tx_hash, str(first["reservation_id"])) is False
    assert store.x402_reserve_tx(tx_hash)["status"] == "in_flight"
    assert store.x402_release_tx_reservation(tx_hash, str(second["reservation_id"])) is True
    assert store.x402_reserve_tx(tx_hash)["status"] == "reserved"


def test_x402_receipt_transaction_hash_binding_and_rpc_url_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rate = 60_000.0
    tx_hash = "0x" + "b1" * 32
    required = usdc_micro_for_sats(5, rate)
    fetcher = ReceiptFetcher()
    fetcher.logs = [usdc_log(ADDR, required)]
    fetcher.transaction_hash = "0x" + "ff" * 32
    settings = _x402_settings(tmp_path, rate)

    with pytest.raises(X402RpcUnavailable) as mismatch:
        asyncio.run(verify_usdc_transfer(fetcher, settings, tx_hash, required_micro=required))
    assert mismatch.value.details.get("error") == "x402_rpc_invalid"
    assert fetcher.rpc_calls == 1

    fetcher.transaction_hash = None
    fetcher.omit_transaction_hash = True
    with pytest.raises(X402RpcUnavailable) as missing:
        asyncio.run(verify_usdc_transfer(fetcher, settings, tx_hash, required_micro=required))
    assert missing.value.details.get("error") == "x402_rpc_invalid"
    assert fetcher.rpc_calls == 2

    fetcher.omit_transaction_hash = False
    fetcher.transaction_hash = tx_hash.upper()
    ok = asyncio.run(verify_usdc_transfer(fetcher, settings, tx_hash, required_micro=required))
    assert ok["ok"] is True

    real_fetcher = ReceiptFetcher()
    monkeypatch.setattr("app.security.SafeFetcher", ReceiptFetcher)
    local_settings = _x402_settings(tmp_path / "local", rate, x402_base_rpc_url="https://127.0.0.1:8545")
    with pytest.raises(X402RpcUnavailable) as blocked:
        asyncio.run(verify_usdc_transfer(real_fetcher, local_settings, tx_hash, required_micro=required))
    assert blocked.value.details.get("error") == "x402_rpc_invalid"
    assert real_fetcher.rpc_calls == 0

    override_settings = _x402_settings(
        tmp_path / "override",
        rate,
        x402_allow_private_rpc=True,
        x402_base_rpc_url="http://127.0.0.1:8545",
    )
    override_fetcher = ReceiptFetcher()
    override_fetcher.logs = [usdc_log(ADDR, required)]
    allowed = asyncio.run(
        verify_usdc_transfer(override_fetcher, override_settings, tx_hash, required_micro=required)
    )
    assert allowed["ok"] is True


def test_x402_unexpected_rpc_exception_returns_503_and_releases_reservation(tmp_path: Path) -> None:
    rate = 60_000.0
    fetcher = ReceiptFetcher()
    fetcher.logs = [usdc_log(ADDR, usdc_micro_for_sats(500, rate))]
    tx_paid = "0x" + "b2" * 32
    tx_topup = "0x" + "b3" * 32
    settings = _x402_settings(tmp_path, rate)
    app = make_app(settings, fetcher=fetcher, auditor=FakeAuditor(), renderer=FakeRenderer())
    with TestClient(app, raise_server_exceptions=False) as client:
        fetcher.rpc_error = RuntimeError("rpc transport crashed")
        paid = client.post(
            "/v1/extract-metadata",
            json={"url": "https://example.com"},
            headers={"X-PAYMENT": tx_paid},
        )
        assert paid.status_code == 503
        assert paid.json()["error"] == "x402_rpc_unavailable"
        topup = client.post(
            "/v1/topup",
            json={"amount_sats": 500, "rail": "x402"},
            headers={"X-PAYMENT": tx_topup},
        )
        assert topup.status_code == 503
        assert topup.json()["error"] == "x402_rpc_unavailable"
        assert fetcher.rpc_calls == 2 and fetcher.fetch_calls == 0
        assert db_rows(tmp_path, "SELECT tx_hash FROM x402_tx_reservations") == []

        fetcher.rpc_error = None
        retried = client.post(
            "/v1/extract-metadata",
            json={"url": "https://example.com"},
            headers={"X-PAYMENT": tx_paid},
        )
        assert retried.status_code == 200, retried.text
        assert fetcher.rpc_calls == 3 and fetcher.fetch_calls == 1
        assert db_rows(tmp_path, "SELECT tx_hash FROM x402_tx_reservations") == []


def test_x402_accounting_rejects_excess_leftover_and_underbooked_received_sats(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "api_state.db", 15.0, fallback_btc_eur_rate=75_000.0)
    store.initialize()
    tx_base = "0x" + "c1" * 32
    with pytest.raises(StateStoreError):
        store.x402_settle_single(
            tx_hash=tx_base,
            payer=ADDR,
            paid_micro_usdc=100,
            endpoint="/v1/extract-metadata",
            amount_sats=5,
            received_sats=40,
            leftover={
                "payment_id": "p1",
                "payment_hash": "h1",
                "amount_sats": 36,
                "balance_sats": 36,
                "expires_at": int(time.time()) + 3600,
            },
        )
    assert store.x402_payment_seen(tx_base) is False
    with pytest.raises(StateStoreError):
        store.x402_settle_single(
            tx_hash="0x" + "c2" * 32,
            payer=ADDR,
            paid_micro_usdc=100,
            endpoint="/v1/extract-metadata",
            amount_sats=40,
            received_sats=5,
        )
    with pytest.raises(StateStoreError):
        store.x402_credit_topup(
            tx_hash="0x" + "c3" * 32,
            payer=ADDR,
            paid_micro_usdc=100,
            amount_sats=500,
            credited_sats=1050,
            received_sats=500,
            payment_id="p2",
            payment_hash="h2",
            expires_at=int(time.time()) + 3600,
        )
    with pytest.raises(StateStoreError):
        store.x402_credit_topup(
            tx_hash="0x" + "c4" * 32,
            payer=ADDR,
            paid_micro_usdc=100,
            amount_sats=500,
            credited_sats=525,
            received_sats=400,
            payment_id="p3",
            payment_hash="h3",
            expires_at=int(time.time()) + 3600,
        )
    assert db_rows(tmp_path, "SELECT tx_hash FROM x402_payments") == []


def test_watch_target_and_webhook_reject_private_loopback_and_public_base(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, rate_limit_requests=10_000)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor(), renderer=FakeRenderer())
    blocked = [
        ("https://example.com/", "http://127.0.0.1/hook"),
        ("https://example.com/", "https://127.0.0.1/hook"),
        ("https://example.com/", "https://[::1]/hook"),
        ("https://example.com/", "http://169.254.169.254/hook"),
        ("https://example.com/", PUBLIC_BASE + "/hook"),
        (PUBLIC_BASE + "/watch-target", "https://hooks.example.com/notify"),
    ]
    with TestClient(app) as client:
        for target, webhook in blocked:
            response = client.post(
                "/v1/watch",
                json={
                    "url": target,
                    "duration": "7d",
                    "notify": "webhook",
                    "webhook_url": webhook,
                },
                headers={"Accept": "application/json"},
            )
            assert response.status_code == 403, (target, webhook, response.text)
            payload = response.json()
            assert payload["error"] == "ssrf_blocked", (target, webhook, payload)
            assert payload["charged_sats"] == 0
        assert db_rows(tmp_path, "SELECT watch_id FROM watches") == []

        valid = paid_post(
            client,
            "/v1/watch",
            {
                "url": "https://example.com",
                "duration": "7d",
                "notify": "webhook",
                "webhook_url": "https://hooks.example.com/notify",
            },
        )
        assert valid.status_code == 200, valid.text
        watch_id = valid.json()["watch_id"]
        row = db_rows(tmp_path, "SELECT webhook_url, notify FROM watches WHERE watch_id = ?", (watch_id,))
        assert row == [{"webhook_url": "https://hooks.example.com/notify", "notify": "webhook"}]


def test_watch_webhook_blocks_private_and_redirects_without_following(tmp_path: Path) -> None:
    fetcher = WebhookFetcher([302, 200])
    store = StateStore(tmp_path / "api_state.db", 15.0, fallback_btc_eur_rate=75_000.0)
    store.initialize()

    private_watch = _watch_record("w_" + "1" * 16, webhook_url="https://127.0.0.1/hook")
    store.create_watch(private_watch)
    blocked = asyncio.run(
        deliver_watch_webhook(
            private_watch,
            {"checked_at": time.time() + 1000, "reasons": ["content_changed"]},
            fetcher=fetcher,
            store=store,
        )
    )
    assert blocked["delivered"] is False and blocked["reason"] == "ssrf_blocked"
    assert fetcher.calls == []

    with self_host_scope(PUBLIC_BASE, ""):
        self_watch = _watch_record("w_" + "2" * 16, webhook_url=PUBLIC_BASE + "/hook")
        store.create_watch(self_watch)
        blocked_self = asyncio.run(
            deliver_watch_webhook(
                self_watch,
                {"checked_at": time.time() + 1000, "reasons": ["content_changed"]},
                fetcher=fetcher,
                store=store,
            )
        )
    assert blocked_self["delivered"] is False and blocked_self["reason"] == "ssrf_blocked"
    assert fetcher.calls == []

    redirect_watch = _watch_record("w_" + "3" * 16)
    store.create_watch(redirect_watch)
    base = time.time() + 1000
    redirected = asyncio.run(
        deliver_watch_webhook(
            redirect_watch,
            {"checked_at": base, "reasons": ["content_changed"]},
            fetcher=fetcher,
            store=store,
        )
    )
    assert redirected["delivered"] is False
    assert len(fetcher.calls) == 1
    assert fetcher.calls[0]["method"] == "POST"
    assert fetcher.calls[0]["url"] == "https://hooks.example.com/notify"
    retry = asyncio.run(
        deliver_watch_webhook(
            redirect_watch,
            {"checked_at": base + 1.0, "reasons": ["content_changed"]},
            fetcher=fetcher,
            store=store,
        )
    )
    assert retry["delivered"] is True
    assert len(fetcher.calls) == 2


def test_watch_webhook_cooldown_and_lifetime_cap(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "api_state.db", 15.0, fallback_btc_eur_rate=75_000.0)
    store.initialize()
    fetcher = WebhookFetcher()
    watch = _watch_record("w_" + "4" * 16)
    store.create_watch(watch)
    base = time.time() + 1000.0

    async def scenario() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
        first = await deliver_watch_webhook(
            watch,
            {"checked_at": base, "reasons": ["content_changed"]},
            fetcher=fetcher,
            store=store,
        )
        inside = await deliver_watch_webhook(
            watch,
            {"checked_at": base + 899.0, "reasons": ["content_changed"]},
            fetcher=fetcher,
            store=store,
        )
        after = await deliver_watch_webhook(
            watch,
            {"checked_at": base + 900.0, "reasons": ["content_changed"]},
            fetcher=fetcher,
            store=store,
        )
        return first, inside, after

    first, inside, after = asyncio.run(scenario())
    assert first["delivered"] is True
    assert inside["delivered"] is False and inside["reason"] == "cooldown"
    assert after["delivered"] is True
    assert len(fetcher.calls) == 2

    capped_watch = _watch_record("w_" + "5" * 16)
    store.create_watch(capped_watch)
    capped_fetcher = WebhookFetcher()

    async def cap_scenario() -> dict[str, Any]:
        cap_base = time.time() + 1000.0
        for index in range(50):
            result = await deliver_watch_webhook(
                capped_watch,
                {"checked_at": cap_base + index * 901.0, "reasons": ["content_changed"]},
                fetcher=capped_fetcher,
                store=store,
            )
            assert result["delivered"] is True, (index, result)
        return await deliver_watch_webhook(
            capped_watch,
            {"checked_at": cap_base + 50 * 901.0, "reasons": ["content_changed"]},
            fetcher=capped_fetcher,
            store=store,
        )

    capped = asyncio.run(cap_scenario())
    assert capped["delivered"] is False and capped["reason"] == "delivery_limit_reached"
    assert len(capped_fetcher.calls) == 50
    rows = db_rows(
        tmp_path,
        "SELECT webhook_delivery_count FROM watches WHERE watch_id = ?",
        (capped_watch["watch_id"],),
    )
    assert rows == [{"webhook_delivery_count": 50}]


def test_watch_check_blocks_self_host_target_without_fetching(tmp_path: Path) -> None:
    fetcher = FakeFetcher()
    with self_host_scope(PUBLIC_BASE, ""):
        result = asyncio.run(
            perform_watch_check(
                {"url": PUBLIC_BASE + "/watch", "domain": "api.example.test"},
                fetcher=fetcher,
                now=time.time(),
            )
        )
    assert result["error"] == "ssrf_blocked"
    assert fetcher.calls == []


def test_create_watch_limit_is_atomic_and_cleans_expired_watches(tmp_path: Path) -> None:
    db_path = tmp_path / "api_state.db"
    store = StateStore(db_path, 15.0, fallback_btc_eur_rate=75_000.0)
    store.initialize()

    def create(index: int) -> str:
        watch = _watch_record(f"w_{index:016x}")
        watch["notify"] = "none"
        watch["webhook_url"] = ""
        try:
            store.create_watch(watch)
            return "created"
        except StateStoreError as exc:
            return str(exc)

    with ThreadPoolExecutor(max_workers=16) as pool:
        results = list(pool.map(create, range(260)))
    assert results.count("created") == 250
    assert results.count("watch_limit_reached") == 10
    assert store.count_active_watches() == 250

    with closing(sqlite3.connect(db_path)) as conn:
        conn.execute("UPDATE watches SET expires_at = 1 WHERE watch_id = ?", ("w_0000000000000000",))
        conn.commit()
    replacement = _watch_record("w_ffffffffffffffff")
    replacement["notify"] = "none"
    replacement["webhook_url"] = ""
    store.create_watch(replacement)
    assert store.count_active_watches() == 250
    status_row = db_rows(
        tmp_path,
        "SELECT status FROM watches WHERE watch_id = ?",
        ("w_0000000000000000",),
    )
    assert status_row == [{"status": "expired"}]


def test_watch_state_hides_claim_internals_and_uses_injected_clock(tmp_path: Path) -> None:
    clock = [1_000_000.0]
    store = StateStore(
        tmp_path / "api_state.db", 15.0, fallback_btc_eur_rate=75_000.0,
        clock=lambda: clock[0],
    )
    store.initialize()
    watch = _watch_record("w_clock")
    watch["expires_at"] = 1_000_500.0
    store.create_watch(watch)
    assert store.claim_watch_webhook("w_clock")["allowed"] is True
    data = store.get_watch("w_clock", "w_clock")
    assert data is not None and data["active"] is True
    assert "webhook_claim_id" not in data
    assert "webhook_claim_expires_at" not in data
    assert store.count_active_watches() == 1
    clock[0] += 501.0
    assert store.count_active_watches() == 0
    expired = store.get_watch("w_clock", "w_clock")
    assert expired is not None and expired["active"] is False


def test_report_page_escapes_title_target_findings_and_forbids_scripts(tmp_path: Path) -> None:
    markup = "<script>alert('xss')</script><img src=x onerror=alert(1)>\"'&"
    title = "Proof " + markup
    target = 'https://example.com/"><svg/onload=alert(2)>'
    summary = "Summary <script>alert(3)</script>"
    finding_message = "Finding <iframe srcdoc=alert(4)>"
    finding_code = "code</code><script>alert(5)</script>"
    finding_text = "<img src=x onerror=alert(6)>"
    report_id = "rpt_0123456789abcdef"
    report = {
        "report_id": report_id,
        "kind": "site_report",
        "title": title,
        "target": target,
        "score": 85,
        "summary": summary,
        "content_sha256": "a" * 64,
        "fetched_at_utc": "2026-12-28T00:00:00Z",
        "expires_at": "2027-01-04T00:00:00Z",
        "report_url": PUBLIC_BASE + "/report/" + report_id,
        "findings": [
            {"severity": "high", "code": finding_code, "message": finding_message},
            finding_text,
        ],
        "security_headers": {"strict-transport-security": {"present": True, "ok": True}},
    }
    settings = make_settings(tmp_path)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor(), renderer=FakeRenderer())
    with TestClient(app) as client:
        stored = app.state.store.store_public_report(report)
        assert stored is True
        response = client.get(f"/report/{report_id}")
    assert response.status_code == 200
    csp = response.headers["content-security-policy"]
    assert "default-src 'none'" in csp
    assert "script-src 'none'" in csp
    page = response.text
    assert "<script>alert(" not in page
    assert "<svg/onload=" not in page
    assert "<iframe srcdoc=" not in page
    assert "<img src=x" not in page
    for raw_value in (title, target, summary, finding_message, finding_code, finding_text):
        assert html.escape(raw_value, quote=True) in page
        assert raw_value not in page
    assert "onclick=" not in page.lower()
    assert "javascript:" not in page.lower()


def test_global_pipeline_and_batch_concurrency_is_bounded() -> None:
    class ProbeFetcher:
        def __init__(self) -> None:
            self.active = 0
            self.max_active = 0
            self.calls = 0

        async def fetch(self, url: str, *, require_html: bool = True) -> FetchedPage:
            self.active += 1
            self.calls += 1
            self.max_active = max(self.max_active, self.active)
            try:
                await asyncio.sleep(0.03)
                return FetchedPage(
                    requested_url=url,
                    url=url,
                    status_code=200,
                    content_type="text/html",
                    text="<html><head><title>Example</title></head><body>Hello world</body></html>",
                    size_bytes=64,
                    headers={},
                )
            finally:
                self.active -= 1

    async def scenario() -> tuple[int, int]:
        probe = ProbeFetcher()
        await asyncio.gather(
            *(
                run_batch_markdown(
                    fetcher=probe,
                    urls=[f"https://example.com/{batch}/{item}" for item in range(5)],
                    max_concurrency=4,
                )
                for batch in range(4)
            )
        )
        return probe.max_active, probe.calls

    max_active, calls = asyncio.run(scenario())
    assert calls == 20
    assert 2 <= max_active <= 8
    assert max_active == 8


def test_global_pipeline_auditor_and_search_concurrency_is_bounded() -> None:
    class Tracker:
        def __init__(self) -> None:
            self.active = 0
            self.max_active = 0

        def enter(self) -> None:
            self.active += 1
            self.max_active = max(self.max_active, self.active)

        def leave(self) -> None:
            self.active -= 1

    class ProbeAuditor:
        def __init__(self, tracker: Tracker) -> None:
            self.tracker = tracker

        async def audit(self, domain: str) -> dict[str, Any]:
            self.tracker.enter()
            try:
                await asyncio.sleep(0.03)
                return {"domain": domain, "score": 90, "findings": [], "tls": {"days_remaining": 60}}
            finally:
                self.tracker.leave()

    class ProbeSearch:
        def __init__(self, tracker: Tracker) -> None:
            self.tracker = tracker

        async def search_with_backend(self, query: str, max_results: int = 3, allow_paid_providers: bool = True):
            self.tracker.enter()
            try:
                await asyncio.sleep(0.03)
                hits = [
                    SimpleNamespace(
                        rank=index,
                        title=f"Hit {index}",
                        url=f"https://example.com/{index}",
                        snippet="example",
                    )
                    for index in range(1, 4)
                ]
                return hits, "probe"
            finally:
                self.tracker.leave()

    class ProbeFetcher:
        async def fetch(self, url: str, *, require_html: bool = True) -> FetchedPage:
            return FetchedPage(
                requested_url=url,
                url=url,
                status_code=200,
                content_type="text/html",
                text="<html><head><title>Example</title></head><body>Hello world</body></html>",
                size_bytes=64,
                headers={},
            )

    class ProbeRenderer:
        async def screenshot(self, url: str, fmt: str = "pdf", full_page: bool = False):
            return SimpleNamespace(content=b"%PDF-1.4\n%%EOF\n", url=url, height_px=0)

    async def audit_scenario() -> int:
        tracker = Tracker()
        await asyncio.gather(
            *(
                run_domain_deep_dive(
                    auditor=ProbeAuditor(tracker),
                    fetcher=ProbeFetcher(),
                    renderer=ProbeRenderer(),
                    url=f"https://example.com/{index}",
                )
                for index in range(12)
            )
        )
        return tracker.max_active

    async def search_scenario() -> int:
        tracker = Tracker()
        await asyncio.gather(
            *(
                run_research_brief(
                    search_service=ProbeSearch(tracker),
                    fetcher=ProbeFetcher(),
                    query=f"query {index}",
                )
                for index in range(12)
            )
        )
        return tracker.max_active

    assert asyncio.run(audit_scenario()) == 8
    assert asyncio.run(search_scenario()) == 8


def test_global_renderer_concurrency_is_bounded_across_pipelines() -> None:
    class ProbeFetcher:
        def __init__(self, tracker: "Tracker") -> None:
            self.tracker = tracker

        async def fetch(self, url: str, *, require_html: bool = True) -> FetchedPage:
            self.tracker.enter()
            try:
                await asyncio.sleep(0.01)
                return FetchedPage(
                    requested_url=url,
                    url=url,
                    status_code=200,
                    content_type="text/html",
                    text="<html><head><title>Example</title></head><body>Hello</body></html>",
                    size_bytes=40,
                    headers={},
                )
            finally:
                self.tracker.leave()

    class Tracker:
        def __init__(self) -> None:
            self.active = 0
            self.max_active = 0

        def enter(self) -> None:
            self.active += 1
            self.max_active = max(self.max_active, self.active)

        def leave(self) -> None:
            self.active -= 1

    class ProbeRenderer:
        def __init__(self, tracker: Tracker) -> None:
            self.tracker = tracker
            self.calls = 0

        async def screenshot(self, url: str, fmt: str = "pdf", full_page: bool = False):
            self.tracker.enter()
            self.calls += 1
            try:
                await asyncio.sleep(0.03)
                return SimpleNamespace(content=b"%PDF-1.4\n%%EOF\n", url=url, height_px=0)
            finally:
                self.tracker.leave()

    class ProbeAuditor:
        async def audit(self, domain: str) -> dict[str, Any]:
            return {"domain": domain, "score": 90, "findings": [], "tls": {"days_remaining": 60}}

    async def scenario() -> tuple[int, int]:
        tracker = Tracker()
        renderer = ProbeRenderer(tracker)
        fetcher = ProbeFetcher(tracker)
        auditor = ProbeAuditor()
        await asyncio.gather(
            *(
                run_domain_deep_dive(
                    auditor=auditor,
                    fetcher=fetcher,
                    renderer=renderer,
                    url=f"https://example.com/{index}",
                )
                for index in range(12)
            )
        )
        return tracker.max_active, renderer.calls

    max_active, render_calls = asyncio.run(scenario())
    assert render_calls == 12
    assert 2 <= max_active <= 8
    assert max_active == 8

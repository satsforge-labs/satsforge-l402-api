"""SatFetch v1.3.0 Batch 3 abort-safety, partial settlement and checkout protection tests."""

from __future__ import annotations

import asyncio
import json
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from starlette.requests import Request

from app.billing import BillingState, build_billing_send_wrapper
from app.errors import FetchError, LightningError, RenderUnavailableError, UpstreamTimeoutError
from app.state_store import StateStore
from app.state_store_base import INVOICE_BUCKET_ALERT_EVENT
from app.x402 import X402QuoteService, usdc_micro_for_sats
from test_suite import (
    FakeAuditor,
    FakeFetcher,
    FakeLightningBackend,
    FakeRenderer,
    auth_headers,
    db_rows,
    make_app,
    make_settings,
    prepaid_session,
    request_challenge,
)
from test_v120_release import ADDR, FakeSearch, FakeX402Fetcher, usdc_log


class _PartialX402Fetcher(FakeX402Fetcher):
    def __init__(self) -> None:
        super().__init__()
        self.fail_fragments: tuple[str, ...] = ()

    async def fetch(self, url: str, *, require_html: bool = True):
        self.calls.append({"url": url, "require_html": require_html})
        if any(fragment in url for fragment in self.fail_fragments):
            raise FetchError("simulated upstream failure")
        return await super().fetch(url, require_html=require_html)


class _SlowFetcher(FakeFetcher):
    def __init__(self, delay: float = 0.2) -> None:
        super().__init__()
        self.delay = delay
        self.started = asyncio.Event()

    async def fetch(self, url: str, *, require_html: bool = True):
        self.started.set()
        await asyncio.sleep(self.delay)
        return await super().fetch(url, require_html=require_html)


class _SlowX402Fetcher(_PartialX402Fetcher):
    def __init__(self, delay: float = 0.2) -> None:
        super().__init__()
        self.delay = delay
        self.started = asyncio.Event()

    async def fetch(self, url: str, *, require_html: bool = True):
        self.started.set()
        await asyncio.sleep(self.delay)
        return await super().fetch(url, require_html=require_html)


class _FailingLightningBackend(FakeLightningBackend):
    def __init__(self, status_code: int, reason: str) -> None:
        super().__init__()
        self.status_code = status_code
        self.reason = reason

    async def create_invoice(self, *, amount_sats: int, memo: str, expiry_seconds: int):
        raise LightningError(
            f"simulated Lightning failure ({self.status_code})",
            reason=self.reason,
            retry_after_seconds=7,
            status_code=self.status_code,
        )


def _ephemeral_count(tmp_path: Path, table: str) -> int:
    with closing(sqlite3.connect(tmp_path / "ephemeral.db")) as conn:
        row = conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()
    return int(row[0])


def _assert_partial_refund_token(
    client: TestClient, response: Any, refunded_sats: int
) -> None:
    token = response.headers.get("x-l402-prepaid-token")
    assert token, response.headers
    assert response.headers.get("x-l402-balance-remaining") == str(refunded_sats)
    assert response.headers.get("x-l402-refunded-sats") == str(refunded_sats)
    assert response.headers.get("x-l402-fair-billing") == "partial_pro_rata"
    used = client.post(
        "/v1/extract-metadata",
        json={"url": "https://example.com"},
        headers={"Authorization": f"L402 {token}"},
    )
    assert used.status_code == 200, used.text
    assert used.headers.get("x-l402-charged-sats") == "5"
    assert used.headers.get("x-l402-balance-remaining") == str(refunded_sats - 5)


def _assert_zero_response(response: Any, *, fair_reason: str) -> None:
    assert response.status_code == 502, response.text
    body = response.json()
    assert body.get("charged_sats") == 0
    assert body.get("partial") is False
    assert body.get("refunded_sats") == 0
    assert response.headers.get("x-l402-charged-sats") == "0"
    assert response.headers.get("x-l402-fair-billing") == fair_reason


def _assert_full_response(response: Any, *, price_sats: int) -> None:
    assert response.status_code == 200, response.text
    body = response.json()
    assert body.get("partial") is False
    assert body.get("charged_sats") == price_sats
    assert body.get("refunded_sats") == 0
    assert body.get("fair_billing_reason") is None
    assert response.headers.get("x-l402-charged-sats") == str(price_sats)
    assert "x-l402-fair-billing" not in response.headers
    assert "x-l402-refunded-sats" not in response.headers


@pytest.mark.parametrize("rail", ["single", "prepaid", "x402"])
@pytest.mark.parametrize("surface", ["batch", "research"])
def test_multi_source_zero_partial_full_matrix_all_rails(
    tmp_path: Path, surface: str, rail: str
) -> None:
    rate = 60_000.0
    if surface == "batch":
        path = "/v1/batch-markdown"
        payload: dict[str, Any] = {
            "urls": [
                "https://example.com/ok1",
                "https://example.com/ok2",
                "https://example.com/fail",
            ]
        }
        partial_fragment = "/fail"
        price = 40
        partial_charged = 26
        refunded = 14
    else:
        path = "/v1/pipeline"
        payload = {"mode": "research_brief", "query": "example domain"}
        partial_fragment = "/3"
        price = 110
        partial_charged = 73
        refunded = 37
    fair_zero = "all_urls_failed" if surface == "batch" else "all_parts_failed"

    if rail == "x402":
        settings = make_settings(
            tmp_path,
            x402_receiving_address=ADDR,
            x402_base_rpc_fallback_url="",
            fallback_btc_usd_rate=rate,
            rate_limit_requests=10_000,
            free_calls_per_window=0,
        )
    else:
        settings = make_settings(
            tmp_path, rate_limit_requests=10_000, free_calls_per_window=0
        )
    fetcher = _PartialX402Fetcher()
    app = make_app(
        settings,
        fetcher=fetcher,
        auditor=FakeAuditor(),
        renderer=FakeRenderer(),
        search_service=FakeSearch(),
    )
    tx_counter = [0]

    def fresh_x402() -> tuple[dict[str, str], str]:
        tx_counter[0] += 1
        tx_hash = "0x" + f"{tx_counter[0]:02x}" * 32
        fetcher.logs = [usdc_log(ADDR, usdc_micro_for_sats(price, rate))]
        return {"X-PAYMENT": tx_hash}, tx_hash

    with TestClient(app) as client:
        prepaid_auth: dict[str, str] = {}
        prepaid_id = ""
        initial_balance = 0
        if rail == "prepaid":
            topup_challenge, prepaid_id = prepaid_session(client, 500)
            prepaid_auth = auth_headers(topup_challenge)
            initial_balance = int(app.state.store.prepaid_balance(prepaid_id) or 0)
        initial_receipts = db_rows(tmp_path, "SELECT COUNT(*) AS n FROM receipts")[0]["n"]

        # 0/N: full release with zero charge.
        fetcher.fail_fragments = ("https://example.com",)
        if rail == "single":
            zero_auth = auth_headers(request_challenge(client, path, payload))
            zero = client.post(path, json=payload, headers=zero_auth)
            _assert_zero_response(zero, fair_reason=fair_zero)
            assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM tokens") == [{"n": 0}]
            assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM payments") == [{"n": 0}]
            assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM receipts") == [
                {"n": 0}
            ]
            assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM ledger_events") == [
                {"n": 0}
            ]
            fetcher.fail_fragments = ()
            recovered = client.post(path, json=payload, headers=zero_auth)
            _assert_full_response(recovered, price_sats=price)
            assert db_rows(
                tmp_path,
                "SELECT status, COUNT(*) AS n FROM tokens GROUP BY status",
            ) == [{"status": "spent", "n": 1}]
            assert db_rows(
                tmp_path,
                "SELECT amount_sats FROM payments WHERE kind = 'single'",
            ) == [{"amount_sats": price}]
            initial_receipts = 1
        elif rail == "prepaid":
            zero = client.post(path, json=payload, headers=prepaid_auth)
            _assert_zero_response(zero, fair_reason=fair_zero)
            assert app.state.store.prepaid_balance(prepaid_id) == initial_balance
            assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM prepaid_holds") == [
                {"n": 0}
            ]
            assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM prepaid_charges") == [
                {"n": 0}
            ]
            assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM receipts") == [
                {"n": initial_receipts}
            ]
        else:
            zero_headers, zero_tx = fresh_x402()
            zero = client.post(path, json=payload, headers=zero_headers)
            _assert_zero_response(zero, fair_reason=fair_zero)
            assert db_rows(
                tmp_path, "SELECT COUNT(*) AS n FROM x402_tx_reservations"
            ) == [{"n": 0}]
            assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM x402_payments") == [
                {"n": 0}
            ]
            assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM receipts") == [
                {"n": 0}
            ]
            assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM ledger_events") == [
                {"n": 0}
            ]
            fetcher.fail_fragments = ()
            recovered = client.post(path, json=payload, headers=zero_headers)
            _assert_full_response(recovered, price_sats=price)
            assert db_rows(
                tmp_path,
                "SELECT credited_sats FROM x402_payments WHERE tx_hash = ?",
                (zero_tx,),
            ) == [{"credited_sats": price}]
            assert db_rows(
                tmp_path, "SELECT COUNT(*) AS n FROM x402_tx_reservations"
            ) == [{"n": 0}]

        # k/N: explicit partial fields, pro-rata charge and refunded credit.
        fetcher.fail_fragments = (partial_fragment,)
        if rail == "single":
            partial_auth = auth_headers(request_challenge(client, path, payload))
            partial = client.post(path, json=payload, headers=partial_auth)
            assert partial.status_code == 200, partial.text
            body = partial.json()
            assert body["partial"] is True
            assert body["charged_sats"] == partial_charged
            assert body["refunded_sats"] == refunded
            assert body["fair_billing_reason"] == "partial_pro_rata"
            if surface == "batch":
                assert body["succeeded"] == 2 and body["total"] == 3
            else:
                assert body["succeeded"] == 2 and body["source_count"] == 3
            assert partial.headers.get("x-l402-charged-sats") == str(partial_charged)
            assert partial.headers.get("x-l402-refunded-sats") == str(refunded)
            assert partial.headers.get("x-l402-fair-billing") == "partial_pro_rata"
            assert db_rows(
                tmp_path,
                "SELECT amount_sats, balance_sats FROM prepaid_macaroons",
            ) == [{"amount_sats": refunded, "balance_sats": refunded}]
            _assert_partial_refund_token(client, partial, refunded)
        elif rail == "prepaid":
            partial = client.post(path, json=payload, headers=prepaid_auth)
            assert partial.status_code == 200, partial.text
            body = partial.json()
            assert body["partial"] is True
            assert body["charged_sats"] == partial_charged
            assert body["refunded_sats"] == refunded
            assert body["fair_billing_reason"] == "partial_pro_rata"
            if surface == "batch":
                assert body["succeeded"] == 2 and body["total"] == 3
            else:
                assert body["succeeded"] == 2 and body["source_count"] == 3
            assert partial.headers.get("x-l402-charged-sats") == str(partial_charged)
            assert partial.headers.get("x-l402-refunded-sats") == str(refunded)
            assert partial.headers.get("x-l402-fair-billing") == "partial_pro_rata"
            assert partial.headers.get("x-l402-balance-remaining") == str(
                initial_balance - partial_charged
            )
            assert (
                app.state.store.prepaid_balance(prepaid_id)
                == initial_balance - partial_charged
            )
            assert db_rows(
                tmp_path, "SELECT amount_sats FROM prepaid_charges"
            ) == [{"amount_sats": partial_charged}]
        else:
            partial_headers, partial_tx = fresh_x402()
            partial = client.post(path, json=payload, headers=partial_headers)
            assert partial.status_code == 200, partial.text
            body = partial.json()
            assert body["partial"] is True
            assert body["charged_sats"] == partial_charged
            assert body["refunded_sats"] == refunded
            assert body["fair_billing_reason"] == "partial_pro_rata"
            if surface == "batch":
                assert body["succeeded"] == 2 and body["total"] == 3
            else:
                assert body["succeeded"] == 2 and body["source_count"] == 3
            assert partial.headers.get("x-l402-charged-sats") == str(partial_charged)
            assert partial.headers.get("x-l402-refunded-sats") == str(refunded)
            assert partial.headers.get("x-l402-fair-billing") == "partial_pro_rata"
            assert db_rows(
                tmp_path,
                "SELECT credited_sats, received_sats FROM x402_payments WHERE tx_hash = ?",
                (partial_tx,),
            ) == [{"credited_sats": partial_charged, "received_sats": price}]
            assert db_rows(
                tmp_path,
                "SELECT amount_sats, balance_sats FROM prepaid_macaroons",
            ) == [{"amount_sats": refunded, "balance_sats": refunded}]
            _assert_partial_refund_token(client, partial, refunded)

        # N/N: full price with explicit non-partial settlement fields.
        fetcher.fail_fragments = ()
        if rail == "single":
            full_auth = auth_headers(request_challenge(client, path, payload))
            full = client.post(path, json=payload, headers=full_auth)
            _assert_full_response(full, price_sats=price)
            assert full.headers.get("x-l402-receipt")
            assert "x-l402-prepaid-token" not in full.headers
            assert db_rows(
                tmp_path,
                "SELECT status, COUNT(*) AS n FROM tokens WHERE status = 'spent'",
            ) == [{"status": "spent", "n": 3}]
        elif rail == "prepaid":
            full = client.post(path, json=payload, headers=prepaid_auth)
            _assert_full_response(full, price_sats=price)
            expected_balance = initial_balance - partial_charged - price
            assert full.headers.get("x-l402-balance-remaining") == str(expected_balance)
            assert app.state.store.prepaid_balance(prepaid_id) == expected_balance
            assert db_rows(
                tmp_path,
                "SELECT amount_sats FROM prepaid_charges ORDER BY rowid",
            ) == [
                {"amount_sats": partial_charged},
                {"amount_sats": price},
            ]
        else:
            full_headers, full_tx = fresh_x402()
            full = client.post(path, json=payload, headers=full_headers)
            _assert_full_response(full, price_sats=price)
            assert "x-l402-prepaid-token" not in full.headers
            assert full.headers.get("x-l402-receipt")
            assert db_rows(
                tmp_path,
                "SELECT credited_sats FROM x402_payments WHERE tx_hash = ?",
                (full_tx,),
            ) == [{"credited_sats": price}]
        assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM prepaid_holds") == [
            {"n": 0}
        ]
        assert _ephemeral_count(tmp_path, "paid_quota_reservations") == 0


def test_billing_wrapper_never_settles_truncated_or_oversized_stream() -> None:
    async def scenario() -> None:
        # A mid-stream abort must not settle or emit a partial 2xx response.
        state = BillingState()
        sent: list[dict[str, Any]] = []
        settled: list[bytes] = []
        released: list[bool] = []

        async def send(message: dict[str, Any]) -> None:
            sent.append(message)

        async def settle(body: bytes) -> dict[str, str] | None:
            settled.append(body)
            return {"X-L402-Charged-Sats": "40"}

        async def release() -> None:
            released.append(True)

        async def send_state_error() -> None:
            sent.append({"type": "state_error"})

        wrapper = build_billing_send_wrapper(
            scope={"type": "http"},
            send=send,
            state=state,
            settle=settle,
            release=release,
            send_state_error=send_state_error,
        )
        await wrapper({"type": "http.response.start", "status": 200, "headers": []})
        await wrapper(
            {
                "type": "http.response.body",
                "body": b'{"partial":',
                "more_body": True,
            }
        )
        assert settled == [] and sent == [] and state.finalized is False
        await release()
        assert released == [True]

        # Complete buffered body settles once and emits the complete response.
        state = BillingState()
        sent = []
        settled = []
        wrapper = build_billing_send_wrapper(
            scope={"type": "http"},
            send=send,
            state=state,
            settle=settle,
            release=release,
            send_state_error=send_state_error,
        )
        await wrapper({"type": "http.response.start", "status": 200, "headers": []})
        await wrapper({"type": "http.response.body", "body": b"hello ", "more_body": True})
        assert settled == [] and sent == []
        await wrapper({"type": "http.response.body", "body": b"world", "more_body": False})
        assert settled == [b"hello world"]
        assert state.finalized is True
        assert len(sent) == 2
        assert sent[0]["type"] == "http.response.start"
        assert sent[1]["body"] == b"hello world"

        # Oversized complete body is released and never settled.
        overflow_state = BillingState()
        overflow_sent: list[dict[str, Any]] = []
        overflow_settled: list[bytes] = []
        overflow_released: list[bool] = []

        async def overflow_send(message: dict[str, Any]) -> None:
            overflow_sent.append(message)

        async def overflow_settle(body: bytes) -> dict[str, str] | None:
            overflow_settled.append(body)
            return {}

        async def overflow_release() -> None:
            overflow_released.append(True)

        overflow_wrapper = build_billing_send_wrapper(
            scope={"type": "http"},
            send=overflow_send,
            state=overflow_state,
            settle=overflow_settle,
            release=overflow_release,
            send_state_error=send_state_error,
            max_body_bytes=10,
        )
        await overflow_wrapper(
            {"type": "http.response.start", "status": 200, "headers": []}
        )
        await overflow_wrapper(
            {"type": "http.response.body", "body": b"123456", "more_body": True}
        )
        await overflow_wrapper(
            {"type": "http.response.body", "body": b"78901", "more_body": False}
        )
        assert overflow_settled == []
        assert overflow_released == [True]
        assert overflow_state.finalized is True and overflow_state.suppress is True
        assert overflow_sent[0]["type"] == "http.response.start"
        assert overflow_sent[0]["status"] == 502
        overflow_body = json.loads(overflow_sent[1]["body"])
        assert overflow_body["charged_sats"] == 0
        headers = {
            key.decode("latin-1").lower(): value.decode("latin-1")
            for key, value in overflow_sent[0]["headers"]
        }
        assert headers["x-l402-charged-sats"] == "0"
        assert headers["x-l402-fair-billing"] == "all_parts_failed"

    asyncio.run(scenario())


def test_remote_mcp_no_key_disconnect_releases_single_use_token(tmp_path: Path) -> None:
    settings = make_settings(
        tmp_path, rate_limit_requests=10_000, free_calls_per_window=0
    )
    fetcher = _SlowFetcher()
    app = make_app(
        settings,
        fetcher=fetcher,
        auditor=FakeAuditor(),
        renderer=FakeRenderer(),
    )
    body = {
        "jsonrpc": "2.0",
        "id": 71,
        "method": "tools/call",
        "params": {
            "name": "extract_metadata",
            "arguments": {"url": "https://example.com"},
        },
    }
    with TestClient(app) as client:
        challenge = request_challenge(
            client, "/v1/extract-metadata", {"url": "https://example.com"}
        )

    async def scenario() -> None:
        await asyncio.to_thread(app.state.store.initialize)
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://testserver"
        ) as client:
            task = asyncio.create_task(
                client.post(
                    "/mcp",
                    json=body,
                    headers={"Accept": "application/json", **auth_headers(challenge)},
                )
            )
            await asyncio.wait_for(fetcher.started.wait(), timeout=2.0)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
        assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM tokens") == [{"n": 0}]
        assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM payments") == [{"n": 0}]
        assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM receipts") == [{"n": 0}]
        assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM prepaid_holds") == [
            {"n": 0}
        ]
        assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM x402_payments") == [
            {"n": 0}
        ]
        assert _ephemeral_count(tmp_path, "paid_quota_reservations") == 0

    asyncio.run(scenario())


def test_remote_mcp_no_key_disconnect_releases_x402_reservation(tmp_path: Path) -> None:
    rate = 60_000.0
    fetcher = _SlowX402Fetcher()
    fetcher.logs = [usdc_log(ADDR, usdc_micro_for_sats(5, rate))]
    settings = make_settings(
        tmp_path,
        x402_receiving_address=ADDR,
        x402_base_rpc_fallback_url="",
        fallback_btc_usd_rate=rate,
        rate_limit_requests=10_000,
        free_calls_per_window=0,
    )
    app = make_app(
        settings,
        fetcher=fetcher,
        auditor=FakeAuditor(),
        renderer=FakeRenderer(),
    )
    body = {
        "jsonrpc": "2.0",
        "id": 72,
        "method": "tools/call",
        "params": {
            "name": "extract_metadata",
            "arguments": {"url": "https://example.com"},
        },
    }

    async def scenario() -> None:
        await asyncio.to_thread(app.state.store.initialize)
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://testserver"
        ) as client:
            task = asyncio.create_task(
                client.post(
                    "/mcp",
                    json=body,
                    headers={
                        "Accept": "application/json",
                        "X-PAYMENT": "0x" + "61" * 32,
                    },
                )
            )
            await asyncio.wait_for(fetcher.started.wait(), timeout=2.0)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
        assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM x402_payments") == [
            {"n": 0}
        ]
        assert db_rows(
            tmp_path, "SELECT COUNT(*) AS n FROM x402_tx_reservations"
        ) == [{"n": 0}]
        assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM payments") == [{"n": 0}]
        assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM receipts") == [{"n": 0}]
        assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM prepaid_holds") == [
            {"n": 0}
        ]
        assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM mcp_idempotency") == [
            {"n": 0}
        ]
        assert _ephemeral_count(tmp_path, "paid_quota_reservations") == 0

    asyncio.run(scenario())


def test_remote_mcp_no_key_probe_disconnect_releases_prepaid_hold(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = make_settings(tmp_path, rate_limit_requests=10_000)
    fetcher = _SlowFetcher()
    app = make_app(
        settings,
        fetcher=fetcher,
        auditor=FakeAuditor(),
        renderer=FakeRenderer(),
    )
    body = {
        "jsonrpc": "2.0",
        "id": 73,
        "method": "tools/call",
        "params": {
            "name": "extract_metadata",
            "arguments": {"url": "https://example.com"},
        },
    }
    with TestClient(app) as client:
        challenge, payment_id = prepaid_session(client, 100)

    async def fake_is_disconnected(self: Request) -> bool:
        return fetcher.started.is_set()

    monkeypatch.setattr(Request, "is_disconnected", fake_is_disconnected)

    async def scenario() -> None:
        await asyncio.to_thread(app.state.store.initialize)
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://testserver"
        ) as client:
            with pytest.raises(asyncio.CancelledError):
                await client.post(
                    "/mcp",
                    json=body,
                    headers={"Accept": "application/json", **auth_headers(challenge)},
                )
        assert fetcher.started.is_set()
        assert app.state.store.prepaid_balance(payment_id) == 100
        assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM prepaid_holds") == [
            {"n": 0}
        ]
        assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM prepaid_charges") == [
            {"n": 0}
        ]
        assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM receipts") == [{"n": 1}]
        assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM mcp_idempotency") == [
            {"n": 0}
        ]
        assert _ephemeral_count(tmp_path, "paid_quota_reservations") == 0

    asyncio.run(scenario())


def test_remote_mcp_idempotency_key_persists_response_after_disconnect(
    tmp_path: Path,
) -> None:
    settings = make_settings(tmp_path, rate_limit_requests=10_000)
    fetcher = _SlowFetcher()
    app = make_app(
        settings,
        fetcher=fetcher,
        auditor=FakeAuditor(),
        renderer=FakeRenderer(),
    )
    body = {
        "jsonrpc": "2.0",
        "id": 74,
        "method": "tools/call",
        "params": {
            "name": "extract_metadata",
            "arguments": {"url": "https://example.com"},
        },
    }
    with TestClient(app) as client:
        challenge, payment_id = prepaid_session(client, 100)

    headers = {
        "Accept": "application/json",
        **auth_headers(challenge),
        "Idempotency-Key": "mcp-prepaid-abort-key",
    }

    async def scenario() -> Any:
        await asyncio.to_thread(app.state.store.initialize)
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://testserver"
        ) as client:
            first = asyncio.create_task(client.post("/mcp", json=body, headers=headers))
            await asyncio.wait_for(fetcher.started.wait(), timeout=2.0)
            first.cancel()
            with pytest.raises(asyncio.CancelledError):
                await first
            cached = db_rows(
                tmp_path,
                "SELECT status_code, headers_json FROM mcp_idempotency",
            )
            assert len(cached) == 1 and cached[0]["status_code"] == 200
            cached_headers = json.loads(cached[0]["headers_json"])
            assert cached_headers.get("X-L402-Receipt")
            assert cached_headers.get("X-L402-Balance-Remaining") == "95"
            retry = await client.post("/mcp", json=body, headers=headers)
            return retry

    retry = asyncio.run(scenario())
    assert retry.status_code == 200, retry.text
    assert retry.json()["result"]["isError"] is False
    assert retry.headers.get("x-l402-receipt")
    assert retry.headers.get("x-l402-balance-remaining") == "95"
    assert app.state.store.prepaid_balance(payment_id) == 95
    assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM prepaid_charges") == [
        {"n": 1}
    ]
    assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM prepaid_holds") == [
        {"n": 0}
    ]
    assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM receipts") == [{"n": 2}]
    assert len(fetcher.calls) == 1


def test_anonymous_scan_flood_cannot_block_topup_checkout(tmp_path: Path) -> None:
    settings = make_settings(
        tmp_path,
        trust_proxy_headers=True,
        free_calls_per_window=0,
        rate_limit_requests=10_000,
        max_invoices_global_burst=10,
        max_invoices_global_per_hour=60,
        invoice_paying_reserve_percent=20,
    )
    app = make_app(
        settings,
        fetcher=FakeFetcher(),
        auditor=FakeAuditor(),
        renderer=FakeRenderer(),
    )
    with TestClient(app, client=("127.0.0.1", 40000)) as client:
        for index in range(8):
            response = client.post(
                "/v1/clean-markdown",
                json={"url": "https://example.com/article"},
                headers={"X-Forwarded-For": f"198.51.{100 + index}.1"},
            )
            assert response.status_code == 402, (index, response.text)
        blocked_scan = client.post(
            "/v1/clean-markdown",
            json={"url": "https://example.com/article"},
            headers={"X-Forwarded-For": "198.51.200.1"},
        )
        assert blocked_scan.status_code == 429, blocked_scan.text
        assert blocked_scan.json()["error"] == "invoice_rate_limited"

        first_topup = client.post(
            "/v1/topup",
            json={"amount_sats": 100},
            headers={"X-Forwarded-For": "203.0.113.10"},
        )
        assert first_topup.status_code == 402, first_topup.text
        assert first_topup.headers["www-authenticate"].startswith("L402 ")
        with closing(sqlite3.connect(tmp_path / "api_state.db")) as conn:
            tokens = float(
                conn.execute(
                    "SELECT tokens FROM invoice_bucket WHERE id = 1"
                ).fetchone()[0]
            )
        assert 0.99 <= tokens <= 1.15

        second_topup = client.post(
            "/v1/topup",
            json={"amount_sats": 100},
            headers={"X-Forwarded-For": "203.0.113.11"},
        )
        assert second_topup.status_code == 402, second_topup.text
        with closing(sqlite3.connect(tmp_path / "api_state.db")) as conn:
            tokens_after = float(
                conn.execute(
                    "SELECT tokens FROM invoice_bucket WHERE id = 1"
                ).fetchone()[0]
            )
        assert tokens_after <= 0.5

        third_topup = client.post(
            "/v1/topup",
            json={"amount_sats": 100},
            headers={"X-Forwarded-For": "203.0.113.12"},
        )
        assert third_topup.status_code == 429, third_topup.text
        assert third_topup.json()["error"] == "invoice_rate_limited"


def test_unpaid_network_open_and_hourly_caps_lift_after_first_payment(
    tmp_path: Path,
) -> None:
    clock = [1_700_000_000.0]
    db_path = tmp_path / "state.db"
    store = StateStore(
        db_path,
        clock=lambda: clock[0],
        invoice_global_burst=1000,
        invoice_global_refill_per_hour=1000.0,
        invoice_paying_reserve_fraction=0.0,
    )
    store.initialize()

    def reserve(ip: str):
        return store.reserve_invoice_slot(
            ip,
            "/v1/clean-markdown",
            10,
            "single",
            max_open=10,
            max_open_network=10,
            max_per_ip_hour=100,
            paying_reserve_fraction=0.0,
        )

    def consume(payment_id: str | None) -> None:
        assert payment_id
        with closing(sqlite3.connect(db_path)) as conn:
            conn.execute(
                "UPDATE challenges SET status = 'consumed' WHERE payment_id = ?",
                (payment_id,),
            )
            conn.commit()

    # Strict unpaid IPv4 /24 cap: three concurrent open invoices, fourth denied.
    for index in range(3):
        slot = reserve(f"198.51.100.{10 + index}")
        assert slot.allowed is True and slot.pending_id is not None
    blocked_v4 = reserve("198.51.100.99")
    assert blocked_v4.allowed is False

    # Strict unpaid IPv6 /48 cap across rotating /64 addresses.
    for host in (
        "2001:db8:1:2::10",
        "2001:db8:1:2::11",
        "2001:db8:1:2:1::12",
    ):
        slot = reserve(host)
        assert slot.allowed is True and slot.pending_id is not None
    blocked_v6 = reserve("2001:db8:1:ff::99")
    assert blocked_v6.allowed is False

    # Strict unpaid hourly cap: twelve new invoices, thirteenth denied.
    for index in range(12):
        slot = reserve(f"198.51.101.{20 + index}")
        assert slot.allowed is True, index
        consume(slot.pending_id)
    blocked_hourly = reserve("198.51.101.99")
    assert blocked_hourly.allowed is False
    assert 1 <= blocked_hourly.retry_after <= 3600

    # Settle one payment for a network to lift both strict unpaid caps.
    paid_ip = "203.0.113.5"
    paid_id = "paid-network-lift-1"
    saved = store.save_challenge(
        {
            "payment_id": paid_id,
            "client_ip": paid_ip,
            "endpoint": "/v1/extract-metadata",
            "amount_sats": 10,
            "kind": "single",
            "macaroon": "paid-macaroon",
            "invoice": "paid-invoice",
            "payment_hash": "b" * 64,
            "expires_at": int(clock[0]) + 3600,
            "invoice_expires_at": int(clock[0]) + 3600,
            "provider": "lnbits",
            "idempotency_key": "",
        }
    )
    assert saved is True
    assert (
        store.reserve_token(
            payment_id=paid_id,
            payment_hash="b" * 64,
            endpoint="/v1/extract-metadata",
            amount_sats=10,
            provider="lnbits",
        )
        == "reserved"
    )
    assert store.settle_token(paid_id, btc_eur_rate=60_000.0) is not None

    paid_open_slots = []
    for index in range(4):
        slot = reserve(f"203.0.113.{20 + index}")
        assert slot.allowed is True, index
        paid_open_slots.append(slot)
    for slot in paid_open_slots:
        consume(slot.pending_id)

    # Paying network exceeds the former 12/hour unpaid cap up to its configured cap.
    for index in range(13):
        slot = reserve(f"203.0.113.{60 + index}")
        assert slot.allowed is True, index
        consume(slot.pending_id)

    store.close()


def test_invoice_bucket_low_alert_is_below_15_percent_and_throttled_15_minutes(
    tmp_path: Path,
) -> None:
    clock = [1_700_000_000.0]
    alerts: list[tuple[str, str, dict[str, Any]]] = []
    db_path = tmp_path / "api_state.db"
    store = StateStore(
        db_path,
        clock=lambda: clock[0],
        alert_callback=lambda event, message, details: alerts.append(
            (event, message, details)
        ),
        invoice_global_burst=10,
        invoice_global_refill_per_hour=0.01,
        invoice_paying_reserve_fraction=0.0,
    )
    store.initialize()

    def reserve(ip: str):
        return store.reserve_invoice_slot(
            ip,
            "/v1/clean-markdown",
            10,
            "single",
            max_open=3,
            max_per_ip_hour=6,
            paying_reserve_fraction=0.0,
        )

    def set_bucket(tokens: float, now: float) -> None:
        with closing(sqlite3.connect(db_path)) as conn:
            conn.execute(
                "UPDATE invoice_bucket SET tokens = ?, updated_at = ? WHERE id = 1",
                (tokens, now),
            )
            conn.commit()

    for index in range(8):
        assert reserve(f"10.{index}.0.1").allowed is True
    assert alerts == []
    assert reserve("10.8.0.1").allowed is True
    assert len(alerts) == 1
    assert alerts[0][0] == INVOICE_BUCKET_ALERT_EVENT == "invoice_bucket_low"
    assert alerts[0][2]["usage_pct"] >= 85.0
    assert alerts[0][2]["tokens_remaining"] <= 1.5
    assert reserve("10.9.0.1").allowed is True
    assert len(alerts) == 1

    clock[0] += 899.0
    set_bucket(1.0, clock[0])
    assert reserve("10.10.0.1").allowed is True
    assert len(alerts) == 1

    clock[0] += 1.0
    set_bucket(1.0, clock[0])
    assert reserve("10.11.0.1").allowed is True
    assert len(alerts) == 2
    store.close()


@pytest.mark.parametrize(
    ("status_code", "reason"),
    [(429, "lightning_rate_limited"), (503, "lightning_unavailable")],
)
def test_x402_fail_open_checkout_when_lightning_rate_limited_or_unavailable(
    tmp_path: Path, status_code: int, reason: str
) -> None:
    rate = 60_000.0
    settings = make_settings(
        tmp_path,
        x402_receiving_address=ADDR,
        x402_base_rpc_fallback_url="",
        fallback_btc_usd_rate=rate,
        rate_limit_requests=10_000,
        free_calls_per_window=0,
    )
    fetcher = _PartialX402Fetcher()
    backend = _FailingLightningBackend(status_code, reason)
    app = make_app(
        settings,
        lightning_backend=backend,
        fetcher=fetcher,
        auditor=FakeAuditor(),
        renderer=FakeRenderer(),
    )
    with TestClient(app) as client:
        topup = client.post("/v1/topup", json={"amount_sats": 500})
        assert topup.status_code == 402, topup.text
        body = topup.json()
        assert body["error"] == "payment_required"
        assert body["lightning_status"] == "unavailable"
        assert body["payment_rail"] == "x402_base_usdc"
        assert "www-authenticate" not in topup.headers
        accepts = body["accepts"]
        assert accepts and accepts[0]["network"] == "eip155:8453"
        quote = accepts[0]["extra"]["quote"]
        assert body["x402_quote"] == quote
        assert body["quote"] == quote
        assert topup.headers.get("x-x402-quote") == quote
        verified = X402QuoteService(settings).verify(
            quote, endpoint="/v1/topup", amount_sats=500, price_sats=500
        )
        assert verified["endpoint"] == "/v1/topup"
        assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM challenges") == [
            {"n": 0}
        ]

        fetcher.logs = [usdc_log(ADDR, usdc_micro_for_sats(500, rate))]
        topup_tx = "0x" + "71" * 32
        paid_topup = client.post(
            "/v1/topup",
            json={"amount_sats": 500, "rail": "x402"},
            headers={"X-PAYMENT": topup_tx, "X-X402-Quote": quote},
        )
        assert paid_topup.status_code == 200, paid_topup.text
        credited = int(paid_topup.json()["credited_sats"])
        assert credited >= 500
        assert db_rows(
            tmp_path,
            "SELECT credited_sats FROM x402_payments WHERE tx_hash = ?",
            (topup_tx,),
        ) == [{"credited_sats": credited}]

        endpoint_challenge = client.post(
            "/v1/extract-metadata", json={"url": "https://example.com"}
        )
        assert endpoint_challenge.status_code == 402, endpoint_challenge.text
        endpoint_body = endpoint_challenge.json()
        assert endpoint_body["lightning_status"] == "unavailable"
        endpoint_accepts = endpoint_body["accepts"]
        assert endpoint_accepts and endpoint_accepts[0]["network"] == "eip155:8453"
        endpoint_quote = endpoint_accepts[0]["extra"]["quote"]
        assert endpoint_body["x402_quote"] == endpoint_quote
        assert endpoint_challenge.headers.get("x-x402-quote") == endpoint_quote
        X402QuoteService(settings).verify(
            endpoint_quote,
            endpoint="/v1/extract-metadata",
            price_sats=5,
        )
        assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM challenges") == [
            {"n": 0}
        ]

        fetcher.logs = [usdc_log(ADDR, usdc_micro_for_sats(5, rate))]
        pay_tx = "0x" + "72" * 32
        paid_call = client.post(
            "/v1/extract-metadata",
            json={"url": "https://example.com"},
            headers={"X-PAYMENT": pay_tx, "X-X402-Quote": endpoint_quote},
        )
        assert paid_call.status_code == 200, paid_call.text
        assert paid_call.headers.get("x-l402-charged-sats") == "5"
        assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM x402_payments") == [
            {"n": 2}
        ]

    disabled_settings = make_settings(
        tmp_path / "disabled",
        rate_limit_requests=10_000,
        free_calls_per_window=0,
    )
    disabled_app = make_app(
        disabled_settings,
        lightning_backend=_FailingLightningBackend(status_code, reason),
        fetcher=_PartialX402Fetcher(),
        auditor=FakeAuditor(),
        renderer=FakeRenderer(),
    )
    with TestClient(disabled_app) as disabled_client:
        unavailable = disabled_client.post("/v1/topup", json={"amount_sats": 500})
        assert unavailable.status_code == 503, unavailable.text
        assert unavailable.json()["error"] == "lightning_unavailable"


def test_single_target_timeout_and_render_unavailable_use_502_parts_contract(
    tmp_path: Path,
) -> None:
    settings = make_settings(
        tmp_path, rate_limit_requests=10_000, free_calls_per_window=0
    )
    fetcher = FakeFetcher(error=UpstreamTimeoutError("upstream slow"))
    renderer = FakeRenderer(error=RenderUnavailableError("renderer down"))
    app = make_app(
        settings,
        fetcher=fetcher,
        auditor=FakeAuditor(),
        renderer=renderer,
    )
    with TestClient(app) as client:
        clean_challenge = request_challenge(
            client, "/v1/clean-markdown", {"url": "https://example.com/article"}
        )
        clean_headers = auth_headers(clean_challenge)
        timed_out = client.post(
            "/v1/clean-markdown",
            json={"url": "https://example.com/article"},
            headers=clean_headers,
        )
        assert timed_out.status_code == 502, timed_out.text
        assert timed_out.json()["error"] == "upstream_timeout"
        assert timed_out.json()["charged_sats"] == 0
        assert timed_out.headers["x-l402-fair-billing"] == "all_parts_failed"
        assert timed_out.headers["x-l402-charged-sats"] == "0"
        assert "x-l402-receipt" not in timed_out.headers
        assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM payments") == [{"n": 0}]
        fetcher.error = None
        clean_retry = client.post(
            "/v1/clean-markdown",
            json={"url": "https://example.com/article"},
            headers=clean_headers,
        )
        assert clean_retry.status_code == 200, clean_retry.text

        render_payload = {"url": "https://example.com/app"}
        render_challenge = request_challenge(client, "/v1/render-extract", render_payload)
        render_headers = auth_headers(render_challenge)
        unavailable = client.post(
            "/v1/render-extract", json=render_payload, headers=render_headers
        )
        assert unavailable.status_code == 502, unavailable.text
        assert unavailable.json()["error"] == "render_unavailable"
        assert unavailable.json()["charged_sats"] == 0
        assert unavailable.headers["x-l402-fair-billing"] == "all_parts_failed"
        assert unavailable.headers["x-l402-charged-sats"] == "0"
        assert "x-l402-receipt" not in unavailable.headers
        renderer.error = None
        render_retry = client.post(
            "/v1/render-extract", json=render_payload, headers=render_headers
        )
        assert render_retry.status_code == 200, render_retry.text


def test_repeat_paying_network_cannot_drain_checkout_floor(tmp_path: Path) -> None:
    now = 1_700_000_000.0
    db_path = tmp_path / "floor.db"
    store = StateStore(
        db_path,
        clock=lambda: now,
        invoice_global_burst=10,
        invoice_global_refill_per_hour=0.01,
        invoice_paying_reserve_fraction=0.2,
    )
    store.initialize()
    try:
        paid_id = "repeat-payer"
        assert store.save_challenge(
            {
                "payment_id": paid_id,
                "client_ip": "198.51.100.55",
                "endpoint": "/v1/extract-metadata",
                "amount_sats": 5,
                "kind": "single",
                "macaroon": "paid-macaroon",
                "invoice": "paid-invoice",
                "payment_hash": "c" * 64,
                "expires_at": int(now) + 300,
                "invoice_expires_at": int(now) + 300,
                "provider": "lnbits",
            }
        )
        assert (
            store.reserve_token(
                payment_id=paid_id,
                payment_hash="c" * 64,
                endpoint="/v1/extract-metadata",
                amount_sats=5,
                provider="lnbits",
            )
            == "reserved"
        )
        assert store.settle_token(paid_id) is not None

        for index in range(8):
            slot = store.reserve_invoice_slot(
                f"198.51.{10 + index}.10",
                "/v1/clean-markdown",
                10,
                "single",
                max_open=3,
                max_per_ip_hour=6,
                max_open_prefix=12,
                max_prefix_per_hour=30,
            )
            assert slot.allowed is True, index

        repeat_paid = store.reserve_invoice_slot(
            "198.51.100.55",
            "/v1/clean-markdown",
            10,
            "single",
            max_open=3,
            max_per_ip_hour=6,
            max_open_prefix=12,
            max_prefix_per_hour=30,
        )
        assert repeat_paid.allowed is False and repeat_paid.retry_after >= 1
        fresh_scan = store.reserve_invoice_slot(
            "203.0.113.10",
            "/v1/clean-markdown",
            10,
            "single",
            max_open=3,
            max_per_ip_hour=6,
            max_open_prefix=12,
            max_prefix_per_hour=30,
        )
        assert fresh_scan.allowed is False

        for ip in ("203.0.113.20", "203.0.113.21"):
            checkout = store.reserve_invoice_slot(
                ip,
                "/v1/topup",
                100,
                "prepaid",
                max_open=3,
                max_per_ip_hour=6,
                max_open_prefix=12,
                max_prefix_per_hour=30,
            )
            assert checkout.allowed is True and checkout.pending_id is not None
        exhausted = store.reserve_invoice_slot(
            "203.0.113.22",
            "/v1/topup",
            100,
            "prepaid",
            max_open=3,
            max_per_ip_hour=6,
            max_open_prefix=12,
            max_prefix_per_hour=30,
        )
        assert exhausted.allowed is False
    finally:
        store.close()


def test_x402_settled_payment_marks_network_paying_and_lifts_unpaid_caps(
    tmp_path: Path,
) -> None:
    rate = 60_000.0
    settings = make_settings(
        tmp_path,
        trust_proxy_headers=True,
        x402_receiving_address=ADDR,
        x402_base_rpc_fallback_url="",
        fallback_btc_usd_rate=rate,
        rate_limit_requests=10_000,
        free_calls_per_window=0,
    )
    fetcher = FakeX402Fetcher()
    app = make_app(
        settings,
        fetcher=fetcher,
        auditor=FakeAuditor(),
        renderer=FakeRenderer(),
    )
    with TestClient(app, client=("127.0.0.1", 40000)) as client:
        tx_hash = "0x" + "81" * 32
        fetcher.logs = [usdc_log(ADDR, usdc_micro_for_sats(5, rate))]
        paid = client.post(
            "/v1/extract-metadata",
            json={"url": "https://example.com"},
            headers={
                "X-PAYMENT": tx_hash,
                "X-Forwarded-For": "198.51.100.55",
            },
        )
        assert paid.status_code == 200, paid.text
        assert db_rows(tmp_path, "SELECT network FROM paid_networks") == [
            {"network": "198.51.100.0/24"}
        ]
        for index in range(4):
            challenge = client.post(
                "/v1/clean-markdown",
                json={"url": "https://example.com/article"},
                headers={"X-Forwarded-For": f"198.51.100.{56 + index}"},
            )
            assert challenge.status_code == 402, (index, challenge.text)

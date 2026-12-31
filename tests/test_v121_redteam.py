"""SatFetch v1.2.2 red-team regression suite for Batch 2 and Batch 3 security fixes."""

from __future__ import annotations

import asyncio
import base64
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

import test_v119_features as tf
from app.catalog import ENDPOINTS, FIX_CONTRIBUTE_PATH, FIX_LOOKUP_PATH
from app.dvm import dry_run_preview, parse_job_request
from app.errors import AppError, FetchError, StateStoreError
from app.marketplace import MARKETPLACE_CALL_PREFIX, MARKETPLACE_REGISTER_PATH, MARKETPLACE_REGISTER_SPEC
from app.middleware_paid import (
    _ALWAYS_PAID_PATHS,
    _FREE_TIER_PATHS,
    _is_always_paid_path,
    _is_free_tier_path,
)
from app.receipts import RECEIPT_HEADER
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
    _SECP256K1_G,
    _SECP256K1_N,
    X402RpcUnavailable,
    _curve_mul,
    eip191_hash,
    usdc_micro_for_sats,
    verify_usdc_transfer,
)
from test_suite import (
    PUBLIC_BASE,
    TEST_PREIMAGE,
    FakeAuditor,
    FakeFetcher,
    FakeRenderer,
    auth_headers,
    db_rows,
    make_app,
    make_free_settings,
    make_settings,
    paid_post,
    prepaid_session,
    request_challenge,
)
from test_v120_release import ADDR, _npub_encode, usdc_log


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
        def receipt_result(requested: str) -> dict[str, Any] | None:
            if self.pending:
                return None
            result: dict[str, Any] = {
                "status": self.status,
                "logs": self.logs,
                "blockNumber": "0x10",
                "blockHash": "0x" + "8b" * 32,
            }
            if not self.omit_transaction_hash:
                result["transactionHash"] = (
                    self.transaction_hash if self.transaction_hash is not None else requested.lower()
                )
            return result

        if isinstance(payload, list):
            batch = []
            for item in payload:
                item = item if isinstance(item, dict) else {}
                params = item.get("params") if isinstance(item.get("params"), list) else []
                if item.get("method") == "eth_blockNumber":
                    result = "0x20"
                else:
                    result = receipt_result(str(params[0]) if params else "")
                batch.append({"jsonrpc": "2.0", "id": item.get("id", 1), "result": result})
            body = batch
        else:
            requested = ""
            if isinstance(payload, dict) and isinstance(payload.get("params"), list) and payload["params"]:
                requested = str(payload["params"][0])
            result = "0x20" if isinstance(payload, dict) and payload.get("method") == "eth_blockNumber" else receipt_result(requested)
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
    values: dict[str, Any] = {
        "x402_receiving_address": ADDR,
        "x402_base_rpc_fallback_url": "",
        "fallback_btc_usd_rate": rate,
        "rate_limit_requests": 10_000,
        "free_calls_per_window": 0,
    }
    values.update(overrides)
    return make_settings(tmp_path, **values)


def _bounty_settings(tmp_path: Path):
    return make_settings(
        tmp_path,
        fallback_btc_eur_rate=100_000_000.0,
        rate_limit_requests=10_000,
        free_calls_per_window=0,
    )


def _bounty_app(tmp_path: Path, *, settings: Any = None, fetcher: Any = None):
    return make_app(
        settings or _bounty_settings(tmp_path),
        fetcher=fetcher or FakeFetcher(),
        auditor=FakeAuditor(),
        renderer=FakeRenderer(),
    )


def _receipt_id_from_response(response: httpx.Response) -> str:
    token = response.headers[RECEIPT_HEADER]
    encoded = token.split(".", 1)[0]
    payload = json.loads(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)))
    return str(payload["receipt_id"])


def _nostr_identity(secret: int) -> tuple[str, str]:
    pubkey = tf._pubkey_x(secret)
    return pubkey, _npub_encode(pubkey)


EVM_OWNER_KEY = 1
EVM_OWNER_ADDRESS = "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf"


def _evm_sign(private_key: int, message: str) -> str:
    """Sign an EIP-191 personal_sign message with pure-Python secp256k1 for tests."""
    digest = int.from_bytes(eip191_hash(message), "big")
    nonce = 0x4242424242424242424242424242424242424242424242424242424242424242
    point = _curve_mul(nonce, _SECP256K1_G)
    assert point is not None
    r = point[0] % _SECP256K1_N
    s = (pow(nonce, -1, _SECP256K1_N) * (digest + r * private_key)) % _SECP256K1_N
    recovery_id = (point[1] & 1) | (2 if point[0] >= _SECP256K1_N else 0)
    return (r.to_bytes(32, "big") + s.to_bytes(32, "big") + bytes([27 + recovery_id])).hex()


def _evm_owner_proof(receipt_id: str, tx_hash: str, npub: str) -> str:
    message = f"satfetch-x402-owner:{receipt_id}:{tx_hash.lower()}:{npub}"
    return "evm_sig:0x" + _evm_sign(EVM_OWNER_KEY, message)


def _claim_body(
    receipt_id: str, secret: int, npub: str, payment_proof: str
) -> dict[str, str]:
    message = f"satfetch-bounty-claim:{receipt_id}:{npub}"
    return {
        "npub": npub,
        "receipt_id": receipt_id,
        "payment_proof": payment_proof,
        "signature": tf._schnorr_sign_digest(secret, hashlib.sha256(message.encode()).digest()),
    }


def _paid_with_challenge(
    client: TestClient, path: str, payload: dict[str, Any], *, extra_headers: dict[str, str] | None = None
) -> tuple[dict[str, Any], httpx.Response]:
    challenge = request_challenge(client, path, payload)
    headers = {**auth_headers(challenge), **(extra_headers or {})}
    response = client.post(path, json=payload, headers=headers)
    assert response.status_code == 200, response.text
    return challenge, response


def _three_paid_calls(
    client: TestClient, *, extra_headers: dict[str, str] | None = None
) -> tuple[dict[str, Any], httpx.Response]:
    payload = {"url": "https://example.com"}
    challenge: dict[str, Any] = {}
    response: httpx.Response | None = None
    for _ in range(3):
        challenge, response = _paid_with_challenge(
            client, "/v1/extract-metadata", payload, extra_headers=extra_headers
        )
    assert response is not None
    return challenge, response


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
        for index in range(30):
            result = await deliver_watch_webhook(
                capped_watch,
                {"checked_at": cap_base + index * 901.0, "reasons": ["content_changed"]},
                fetcher=capped_fetcher,
                store=store,
            )
            assert result["delivered"] is True, (index, result)
        return await deliver_watch_webhook(
            capped_watch,
            {"checked_at": cap_base + 30 * 901.0, "reasons": ["content_changed"]},
            fetcher=capped_fetcher,
            store=store,
        )

    capped = asyncio.run(cap_scenario())
    assert capped["delivered"] is False and capped["reason"] == "delivery_limit_reached"
    assert len(capped_fetcher.calls) == 30
    rows = db_rows(
        tmp_path,
        "SELECT webhook_delivery_count FROM watches WHERE watch_id = ?",
        (capped_watch["watch_id"],),
    )
    assert rows == [{"webhook_delivery_count": 30}]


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
        watch["url"] = f"https://w{index}.example.com/"
        watch["domain"] = f"w{index}.example.com"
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
        row = conn.execute(
            "SELECT watch_id FROM watches WHERE status = 'active' ORDER BY watch_id LIMIT 1"
        ).fetchone()
        assert row is not None
        expired_watch_id = str(row[0])
        conn.execute("UPDATE watches SET expires_at = 1 WHERE watch_id = ?", (expired_watch_id,))
        conn.commit()
    replacement = _watch_record("w_ffffffffffffffff")
    replacement["url"] = "https://replacement.example.com/"
    replacement["domain"] = "replacement.example.com"
    replacement["notify"] = "none"
    replacement["webhook_url"] = ""
    store.create_watch(replacement)
    assert store.count_active_watches() == 250
    status_row = db_rows(
        tmp_path,
        "SELECT status FROM watches WHERE watch_id = ?",
        (expired_watch_id,),
    )
    assert status_row == [{"status": "expired"}]


def test_bounty_claim_rejects_third_party_without_payment_proof(tmp_path: Path) -> None:
    app = _bounty_app(tmp_path)
    with TestClient(app) as client:
        _, paid = _three_paid_calls(client)
        receipt_id = _receipt_id_from_response(paid)
        _, attacker_npub = _nostr_identity(222)
        for wrong_proof in ("0" * 64, "wrong", "attacker-without-preimage"):
            denied = client.post(
                "/v1/bounty/claim",
                json=_claim_body(receipt_id, 222, attacker_npub, wrong_proof),
            )
            assert denied.status_code == 403
            body = denied.json()
            assert body["error"] == "receipt_not_owned"
            assert body["message"]
        missing = client.post(
            "/v1/bounty/claim",
            json={
                key: value
                for key, value in _claim_body(receipt_id, 222, attacker_npub, "0" * 64).items()
                if key != "payment_proof"
            },
        )
        assert missing.status_code == 422
    assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM bounty_pioneers") == [{"n": 0}]


def test_bounty_claim_accepts_l402_preimage_and_verify_receipt_hides_secrets(tmp_path: Path) -> None:
    app = _bounty_app(tmp_path)
    with TestClient(app) as client:
        challenge, paid = _three_paid_calls(client)
        receipt_token = paid.headers[RECEIPT_HEADER]
        receipt_id = _receipt_id_from_response(paid)
        verified = client.post("/v1/verify-receipt", json={"receipt": receipt_token})
        assert verified.status_code == 200
        body = verified.json()
        assert set(body) == {
            "valid", "receipt_id", "endpoint", "sats_charged", "ts", "ledger_anchored",
            "attestation_verified", "observation_attestation",
        }
        assert body["attestation_verified"] is True
        payment_hash = hashlib.sha256(bytes.fromhex(TEST_PREIMAGE)).hexdigest()
        for forbidden in (TEST_PREIMAGE, challenge["macaroon"], payment_hash):
            assert forbidden not in verified.text
        for key in ("preimage", "macaroon", "payment_hash", "tx_hash", "payer", "agent_npub"):
            assert key not in body

        _, npub = _nostr_identity(555)
        wrong = client.post(
            "/v1/bounty/claim",
            json=_claim_body(receipt_id, 555, npub, "f" * 64),
        )
        assert wrong.status_code == 403
        assert wrong.json()["error"] == "receipt_not_owned"
        claim = client.post(
            "/v1/bounty/claim",
            json=_claim_body(receipt_id, 555, npub, TEST_PREIMAGE),
        )
        assert claim.status_code == 200, claim.text
        assert claim.json()["status"] == "verified_pioneer"
        assert claim.json()["pioneer_badge"] == "100/100 Verified Pioneer"
    rows = db_rows(
        tmp_path,
        "SELECT payment_id, payment_hash, tx_hash, payer, agent_npub FROM receipts",
    )
    assert rows[0]["payment_id"]
    assert rows[0]["payment_hash"] == payment_hash
    assert rows[0]["tx_hash"] == "" and rows[0]["payer"] == "" and rows[0]["agent_npub"] == ""


def test_bounty_claim_accepts_l402_token_formats(tmp_path: Path) -> None:
    app = _bounty_app(tmp_path)
    with TestClient(app) as client:
        for index, secret in enumerate((601, 602)):
            if index == 0:
                challenge, paid = _three_paid_calls(client)
            else:
                challenge, paid = _paid_with_challenge(
                    client, "/v1/extract-metadata", {"url": "https://example.com"}
                )
            receipt_id = _receipt_id_from_response(paid)
            _, npub = _nostr_identity(secret)
            token = f"{challenge['macaroon']}:{challenge['demo_preimage']}"
            proof = f"L402 {token}" if index == 0 else token
            claim = client.post(
                "/v1/bounty/claim",
                json=_claim_body(receipt_id, secret, npub, proof),
            )
            assert claim.status_code == 200, claim.text
            assert claim.json()["status"] == "verified_pioneer"
            if index == 0:
                _, other_npub = _nostr_identity(604)
                replay = client.post(
                    "/v1/bounty/claim",
                    json=_claim_body(receipt_id, 604, other_npub, proof),
                )
                assert replay.status_code == 409
                assert replay.json()["error"] == "receipt_already_used"


def test_bounty_claim_accepts_prepaid_token_proof(tmp_path: Path) -> None:
    app = _bounty_app(tmp_path)
    with TestClient(app) as client:
        topup, _ = prepaid_session(client, 100)
        headers = auth_headers(topup)
        response: httpx.Response | None = None
        for _ in range(3):
            response = client.post(
                "/v1/extract-metadata",
                json={"url": "https://example.com"},
                headers=headers,
            )
            assert response.status_code == 200, response.text
        assert response is not None
        receipt_id = _receipt_id_from_response(response)
        _, npub = _nostr_identity(603)
        claim = client.post(
            "/v1/bounty/claim",
            json=_claim_body(receipt_id, 603, npub, headers["Authorization"]),
        )
        assert claim.status_code == 200, claim.text
        assert claim.json()["status"] == "verified_pioneer"
        rows = db_rows(tmp_path, "SELECT payment_hash, tx_hash FROM receipts ORDER BY created_at LIMIT 1")
        assert rows[0]["payment_hash"] == hashlib.sha256(bytes.fromhex(TEST_PREIMAGE)).hexdigest()
        assert rows[0]["tx_hash"] == ""


def test_bounty_claim_enforces_x_agent_npub_binding(tmp_path: Path) -> None:
    app = _bounty_app(tmp_path)
    _, owner_npub = _nostr_identity(701)
    _, attacker_npub = _nostr_identity(702)
    with TestClient(app) as client:
        _, paid = _three_paid_calls(client, extra_headers={"X-Agent-Npub": owner_npub})
        receipt_id = _receipt_id_from_response(paid)
        stolen = client.post(
            "/v1/bounty/claim",
            json=_claim_body(receipt_id, 702, attacker_npub, TEST_PREIMAGE),
        )
        assert stolen.status_code == 403
        assert stolen.json()["error"] == "receipt_not_owned"
        wrong_proof = client.post(
            "/v1/bounty/claim",
            json=_claim_body(receipt_id, 701, owner_npub, "0" * 64),
        )
        assert wrong_proof.status_code == 403
        assert wrong_proof.json()["error"] == "receipt_not_owned"
        claim = client.post(
            "/v1/bounty/claim",
            json=_claim_body(receipt_id, 701, owner_npub, TEST_PREIMAGE),
        )
        assert claim.status_code == 200, claim.text
        assert claim.json()["status"] == "verified_pioneer"
    rows = db_rows(tmp_path, "SELECT agent_npub, payment_hash FROM receipts")
    assert rows[0]["agent_npub"] == owner_npub
    assert rows[0]["payment_hash"] == hashlib.sha256(bytes.fromhex(TEST_PREIMAGE)).hexdigest()


def test_bounty_claim_accepts_x402_tx_hash_proof(tmp_path: Path) -> None:
    rate = 60_000.0
    fetcher = ReceiptFetcher()
    fetcher.logs = [usdc_log(ADDR, usdc_micro_for_sats(40, rate), payer=EVM_OWNER_ADDRESS)]
    tx_hash = "0x" + "d1" * 32
    app = make_app(
        _x402_settings(tmp_path, rate, fallback_btc_eur_rate=100_000_000.0),
        fetcher=fetcher,
        auditor=FakeAuditor(),
        renderer=FakeRenderer(),
    )
    with TestClient(app) as client:
        paid = client.post(
            "/v1/extract-metadata",
            json={"url": "https://example.com"},
            headers={"X-PAYMENT": tx_hash},
        )
        assert paid.status_code == 200, paid.text
        prepaid_token = paid.headers.get("x-l402-prepaid-token", "")
        assert prepaid_token
        for _ in range(2):
            extra = client.post(
                "/v1/extract-metadata",
                json={"url": "https://example.com"},
                headers={"Authorization": "L402 " + prepaid_token},
            )
            assert extra.status_code == 200, extra.text
        receipt_token = paid.headers[RECEIPT_HEADER]
        receipt_id = _receipt_id_from_response(paid)
        verified = client.post("/v1/verify-receipt", json={"receipt": receipt_token})
        assert verified.status_code == 200
        assert tx_hash[2:] not in verified.text.lower()
        assert "payment_hash" not in verified.json() and "tx_hash" not in verified.json()
        _, npub = _nostr_identity(801)
        for wrong_proof in (
            TEST_PREIMAGE,
            "0x" + ("d1" * 32).upper(),
            _evm_owner_proof(receipt_id, tx_hash, npub).replace("evm_sig:0x", "evm_sig:0x0", 1),
        ):
            denied = client.post(
                "/v1/bounty/claim",
                json=_claim_body(receipt_id, 801, npub, wrong_proof),
            )
            assert denied.status_code == 403
            assert denied.json()["error"] == "receipt_not_owned"
        claim = client.post(
            "/v1/bounty/claim",
            json=_claim_body(receipt_id, 801, npub, _evm_owner_proof(receipt_id, tx_hash, npub)),
        )
        assert claim.status_code == 200, claim.text
        assert claim.json()["status"] == "verified_pioneer"
    rows = db_rows(tmp_path, "SELECT payment_hash, tx_hash, payer, agent_npub FROM receipts")
    assert rows[0]["tx_hash"] == tx_hash
    assert rows[0]["payer"] == EVM_OWNER_ADDRESS.lower()
    assert rows[0]["payment_hash"] == tx_hash[2:]
    assert rows[0]["agent_npub"] == ""


def test_bounty_claim_l402_topup_receipt_binds_npub(tmp_path: Path) -> None:
    app = _bounty_app(tmp_path)
    _, owner_npub = _nostr_identity(901)
    _, attacker_npub = _nostr_identity(902)
    with TestClient(app) as client:
        challenge = request_challenge(client, "/v1/topup", {"amount_sats": 100})
        headers = {**auth_headers(challenge), "X-Agent-Npub": owner_npub}
        activated = client.post("/v1/topup", json={"amount_sats": 100}, headers=headers)
        assert activated.status_code == 200, activated.text
        topup_receipt_id = _receipt_id_from_response(activated)
        for _ in range(3):
            paid = client.post(
                "/v1/extract-metadata", json={"url": "https://example.com"}, headers=headers
            )
            assert paid.status_code == 200, paid.text
        proof = f"{challenge['macaroon']}:{challenge['demo_preimage']}"
        stolen = client.post(
            "/v1/bounty/claim",
            json=_claim_body(topup_receipt_id, 902, attacker_npub, proof),
        )
        assert stolen.status_code == 403
        assert stolen.json()["error"] == "receipt_not_owned"
        wrong_proof = client.post(
            "/v1/bounty/claim",
            json=_claim_body(topup_receipt_id, 901, owner_npub, "0" * 64),
        )
        assert wrong_proof.status_code == 403
        assert wrong_proof.json()["error"] == "receipt_not_owned"
        claim = client.post(
            "/v1/bounty/claim",
            json=_claim_body(topup_receipt_id, 901, owner_npub, proof),
        )
        assert claim.status_code == 200, claim.text
        assert claim.json()["status"] == "verified_pioneer"
    rows = db_rows(
        tmp_path,
        "SELECT payment_hash, tx_hash, agent_npub FROM receipts WHERE receipt_id = ?",
        (topup_receipt_id,),
    )
    assert rows[0]["payment_hash"] == hashlib.sha256(bytes.fromhex(TEST_PREIMAGE)).hexdigest()
    assert rows[0]["tx_hash"] == ""
    assert rows[0]["agent_npub"] == owner_npub


def test_bounty_claim_accepts_x402_topup_tx_hash_proof(tmp_path: Path) -> None:
    rate = 60_000.0
    fetcher = ReceiptFetcher()
    fetcher.logs = [usdc_log(ADDR, usdc_micro_for_sats(130, rate), payer=EVM_OWNER_ADDRESS)]
    tx_hash = "0x" + "e2" * 32
    app = _bounty_app(
        tmp_path,
        settings=_x402_settings(tmp_path, rate, fallback_btc_eur_rate=100_000_000.0),
        fetcher=fetcher,
    )
    with TestClient(app) as client:
        topup = client.post(
            "/v1/topup", json={"amount_sats": 100}, headers={"X-PAYMENT": tx_hash}
        )
        assert topup.status_code == 200, topup.text
        topup_receipt_id = _receipt_id_from_response(topup)
        prepaid_token = topup.headers["x-l402-prepaid-token"]
        for _ in range(3):
            paid = client.post(
                "/v1/extract-metadata",
                json={"url": "https://example.com"},
                headers={"Authorization": "L402 " + prepaid_token},
            )
            assert paid.status_code == 200, paid.text
        _, npub = _nostr_identity(903)
        denied = client.post(
            "/v1/bounty/claim",
            json=_claim_body(topup_receipt_id, 903, npub, TEST_PREIMAGE),
        )
        assert denied.status_code == 403
        assert denied.json()["error"] == "receipt_not_owned"
        message = f"satfetch-x402-owner:{topup_receipt_id}:{tx_hash}:{npub}"
        json_proof = json.dumps({"tx_hash": tx_hash.upper(), "signature": "0x" + _evm_sign(EVM_OWNER_KEY, message)})
        claim = client.post(
            "/v1/bounty/claim",
            json=_claim_body(topup_receipt_id, 903, npub, json_proof),
        )
        assert claim.status_code == 200, claim.text
        assert claim.json()["status"] == "verified_pioneer"
    rows = db_rows(
        tmp_path,
        "SELECT payment_hash, tx_hash, payer FROM receipts WHERE receipt_id = ?",
        (topup_receipt_id,),
    )
    assert rows[0]["tx_hash"] == tx_hash
    assert rows[0]["payer"] == EVM_OWNER_ADDRESS.lower()
    assert len(rows[0]["payment_hash"]) == 64


def test_bounty_claim_rejects_tampered_receipt_proof_fields(tmp_path: Path) -> None:
    app = _bounty_app(tmp_path)
    with TestClient(app) as client:
        _, paid = _three_paid_calls(client)
        receipt_id = _receipt_id_from_response(paid)
        _, attacker_npub = _nostr_identity(905)
        with closing(sqlite3.connect(str(tmp_path / "api_state.db"))) as conn:
            conn.execute(
                "UPDATE receipts SET payment_id = 'tampered', agent_npub = ?, "
                "payment_hash = ? WHERE receipt_id = ?",
                (attacker_npub, "f" * 64, receipt_id),
            )
            conn.commit()
        tampered = client.post(
            "/v1/bounty/claim",
            json=_claim_body(receipt_id, 905, attacker_npub, TEST_PREIMAGE),
        )
        assert tampered.status_code in (400, 403)
        assert tampered.json()["charged_sats"] == 0
        assert "not anchored" in tampered.text
    assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM bounty_pioneers") == [{"n": 0}]
    assert db_rows(
        tmp_path, "SELECT COUNT(*) AS n FROM integrity_events WHERE table_name = 'receipts'"
    ) == [{"n": 1}]
    assert app.state.store.verify_audit_chain() is False


def test_free_tier_allowlist_covers_every_endpoint_and_marketplace_path() -> None:
    assert _FREE_TIER_PATHS == frozenset(
        {"/v1/clean-markdown", "/v1/extract-metadata", "/v1/web-search", "/v1/dns-ssl-audit"}
    )
    assert _FREE_TIER_PATHS.isdisjoint(_ALWAYS_PAID_PATHS)
    endpoint_paths = {spec.path for spec in ENDPOINTS}
    assert endpoint_paths <= (_FREE_TIER_PATHS | _ALWAYS_PAID_PATHS)
    assert endpoint_paths & _ALWAYS_PAID_PATHS == endpoint_paths - _FREE_TIER_PATHS
    for path in (
        "/v1/render-extract",
        "/v1/screenshot-pdf",
        "/v1/site-report",
        "/v1/pdf-to-markdown",
        "/v1/pipeline",
        "/v1/watch",
        "/v1/batch-markdown",
        "/v1/vault/put",
        "/v1/webhook-box",
        "/v1/fix-lookup",
        "/v1/agent-reputation",
    ):
        assert path in _ALWAYS_PAID_PATHS
    assert MARKETPLACE_REGISTER_PATH in _ALWAYS_PAID_PATHS
    assert f"{MARKETPLACE_CALL_PREFIX}/{{slug}}" in _ALWAYS_PAID_PATHS
    assert _is_always_paid_path(MARKETPLACE_REGISTER_PATH)
    assert _is_always_paid_path(f"{MARKETPLACE_CALL_PREFIX}/example")
    assert not _is_always_paid_path("/v1/future-unclassified-endpoint")
    assert not _is_always_paid_path(f"{MARKETPLACE_CALL_PREFIX}/nested/path")
    assert _is_free_tier_path("/v1/clean-markdown")
    assert not _is_free_tier_path(f"{MARKETPLACE_CALL_PREFIX}/example")
    assert not _is_free_tier_path("/v1/future-unclassified-endpoint")


def test_free_tier_docs_match_runtime_allowlist() -> None:
    root = Path(__file__).resolve().parents[1]
    for name in ("README.md", "SECURITY.md", "THREAT_MODEL.md", "llms.txt", "llms-full.txt"):
        text = (root / name).read_text(encoding="utf-8")
        for endpoint in ("clean-markdown", "extract-metadata", "web-search", "dns-ssl-audit"):
            assert endpoint in text, (name, endpoint)
        assert "missing_authorization" in text, name


def test_free_tier_routes_all_non_light_endpoints_to_missing_authorization(tmp_path: Path) -> None:
    settings = make_free_settings(
        tmp_path,
        free_calls_per_window=20,
        free_domain_hourly_limit=0,
        rate_limit_requests=10_000,
        max_open_invoices_per_ip=100,
        max_open_invoices_per_network=100,
        max_invoices_per_ip_per_hour=1000,
        unpaid_max_open_invoices_per_network=100,
        unpaid_max_invoices_per_network_per_hour=1000,
        max_open_invoices_per_prefix=1000,
        max_invoices_per_prefix_per_hour=5000,
        max_invoices_global_burst=10_000,
        max_invoices_global_per_hour=10_000,
        invoice_paying_reserve_percent=0,
    )
    fetcher = FakeFetcher()
    app = make_app(settings, fetcher=fetcher, auditor=FakeAuditor(), renderer=FakeRenderer())
    headers = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) Batch4FreeTierTest/1.0"}
    with TestClient(app) as client:
        for spec in ENDPOINTS:
            if spec.path in _FREE_TIER_PATHS:
                continue
            response = client.post(spec.path, json=spec.input_example, headers=headers)
            assert response.status_code == 402, (spec.path, response.text)
            body = response.json()
            assert body.get("reason") == "missing_authorization", (spec.path, body)
            assert response.headers["www-authenticate"].startswith("L402 ")
        register = client.post(
            MARKETPLACE_REGISTER_PATH, json=MARKETPLACE_REGISTER_SPEC.input_example, headers=headers
        )
        assert register.status_code == 402, register.text
        assert register.json().get("reason") == "missing_authorization"
    assert fetcher.calls == []
    assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM free_calls") == [{"n": 0}]


def test_dvm_rejects_unsigned_and_forged_job_events() -> None:
    secret = tf._DVM_SECRET
    event = tf._dvm_event("clean_markdown", {"url": "https://example.com/article"})
    event_id = event["id"]
    job = parse_job_request(event)
    assert job["tool"] == "clean_markdown" and job["endpoint"] == "/v1/clean-markdown"
    unsigned = {key: value for key, value in event.items() if key != "sig"}
    with pytest.raises(AppError) as missing_sig:
        parse_job_request(unsigned)
    assert missing_sig.value.details.get("error") == "invalid_job_signature"
    assert dry_run_preview(unsigned)["accepted"] is False
    forged = {**event, "content": json.dumps({"tool": "site_report", "arguments": {"url": "https://example.com"}})}
    with pytest.raises(AppError) as bad_hash:
        parse_job_request(forged)
    assert bad_hash.value.details.get("error") == "invalid_job_id"
    with pytest.raises(AppError) as bad_sig:
        parse_job_request({**event, "sig": "11" * 64})
    assert bad_sig.value.details.get("error") == "invalid_job_signature"
    wrong_signer = tf._schnorr_sign_digest(secret + 1, bytes.fromhex(event_id))
    with pytest.raises(AppError) as wrong_key:
        parse_job_request({**event, "sig": wrong_signer})
    assert wrong_key.value.details.get("error") == "invalid_job_signature"
    with pytest.raises(AppError) as bad_tag_unicode:
        parse_job_request({**event, "tags": [["p", "\ud800"]]})
    assert bad_tag_unicode.value.details.get("error") == "invalid_job_event"
    with pytest.raises(AppError) as bad_content_unicode:
        parse_job_request({**event, "content": "\ud800"})
    assert bad_content_unicode.value.details.get("error") == "invalid_job_content"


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


def _contribute_fix(
    client: TestClient,
    headers: dict[str, str],
    payload: dict[str, Any],
    *,
    tier: str,
    min_tokens: int,
    max_tokens: int | None = None,
) -> dict[str, Any]:
    response = client.post(FIX_CONTRIBUTE_PATH, json=payload, headers=headers)
    assert response.status_code == 200, response.text
    data = response.json()
    assert data["tier"] == tier and len(data["voucher"]) == 32
    assert data["estimated_tokens"] >= min_tokens
    if max_tokens is not None:
        assert data["estimated_tokens"] <= max_tokens
    return data


def _approve_fixes(client: TestClient, *fix_ids: int) -> None:
    store = client.app.state.store
    for fix_id in fix_ids:
        assert store.fix_approve(fix_id) is True


def _voucher_used(state_dir: Path, voucher: str) -> Any:
    token_hash = hashlib.sha256(voucher.encode()).hexdigest()
    conn = sqlite3.connect(str(state_dir / "api_state.db"))
    try:
        row = conn.execute(
            "SELECT used_at FROM fix_vouchers WHERE token_hash = ?", (token_hash,)
        ).fetchone()
    finally:
        conn.close()
    return None if row is None else row[0]


def _short_fix_payload(index: int) -> dict[str, Any]:
    solution = (
        f"TinyPluginError runbook {index}: inspect the pending timer flag, clear stale callback handles "
        "and schedule one fresh interval check after configuration loads. Confirm the worker registers "
        "the callback before the first tick, then verify the retry counter starts at zero and increments "
        "once per attempt. Write a short diagnostic line with the timer state and interval so the next "
        "operator can confirm the recovery path."
    )
    while len(solution) < 760:
        solution += " Verify the timer state again and record the retry count for the next check."
    return {
        "error_pattern": f"TinyPluginError: retry timer did not start for job {index}",
        "ecosystem": "python",
        "title": f"Restart the tiny plugin retry timer {index}",
        "solution": solution,
        "tags": ["tinyplugin", "timer", "retry"],
    }


def _deep_fix_payload(index: int) -> dict[str, Any]:
    steps = (
        "Inspect the quasar widget generation counter, confirm active worker leases and freeze new writes "
        "for the affected namespace before changing any configuration value. Drain the stalled namespace "
        "by marking its generation counter obsolete, waiting for in-flight readers to release leases and "
        "recording each pending batch identifier in the recovery log. Rebuild the index in bounded batches, "
        "calculate checksum values for every batch and compare the final manifest with the source catalog "
        "before enabling traffic. Verify that retry queues are empty, that stale locks are cleared through "
        "the supported maintenance path and that the health probe reports ready on every node. Roll the fix "
        "forward to one node first, observe latency and error counters for ten minutes, then continue with "
        "the remaining nodes while preserving the recovery log for the post incident review. "
    )
    solution = steps
    while len(solution) < 5400:
        solution += steps
    return {
        "error_pattern": f"QuasarWidgetError: retry timer cache namespace invalidation lock stalled for shard {index}",
        "ecosystem": "python",
        "title": f"Recover the quasar widget cache lock {index}",
        "solution": solution,
        "tags": ["quasarwidget", "cache", "lock"],
    }


def test_fix_voucher_standard_tier_cannot_open_deep_without_spending_voucher(tmp_path: Path) -> None:
    with tf._client(tmp_path) as client:
        headers = {"User-Agent": "fix-redteam/1.0"}
        short = _short_fix_payload(1)
        short_data = _contribute_fix(
            client, headers, short, tier="standard", min_tokens=1, max_tokens=600
        )
        standard_voucher = short_data["voucher"]
        deep = _deep_fix_payload(1)
        deep_data = _contribute_fix(client, headers, deep, tier="deep", min_tokens=601)
        rows = db_rows(
            tmp_path,
            "SELECT f.tier, f.estimated_tokens, v.tier AS voucher_tier FROM fixes f "
            "JOIN fix_vouchers v ON v.fix_id = f.id WHERE f.id = ?",
            (short_data["fix_id"],),
        )
        assert rows == [
            {
                "tier": "standard",
                "estimated_tokens": short_data["estimated_tokens"],
                "voucher_tier": "standard",
            }
        ]
        deep_rows = db_rows(
            tmp_path,
            "SELECT f.tier, f.estimated_tokens, v.tier AS voucher_tier FROM fixes f "
            "JOIN fix_vouchers v ON v.fix_id = f.id WHERE f.id = ?",
            (deep_data["fix_id"],),
        )
        assert deep_rows[0]["tier"] == "deep" and deep_rows[0]["voucher_tier"] == "deep"
        _approve_fixes(client, short_data["fix_id"], deep_data["fix_id"])

        def voucher_unused() -> bool:
            return _voucher_used(tmp_path, standard_voucher) is None

        mixed = client.post(
            FIX_LOOKUP_PATH,
            json={
                "error_text": short["error_pattern"],
                "ecosystem": "python",
                "voucher": deep_data["voucher"],
            },
        )
        assert mixed.status_code == 200, mixed.text
        mixed_body = mixed.json()
        assert mixed_body["voucher_tier"] == "deep"
        mixed_ids = {fix["id"] for fix in mixed_body["fixes"]}
        assert {short_data["fix_id"], deep_data["fix_id"]} <= mixed_ids

        no_match = client.post(
            FIX_LOOKUP_PATH,
            json={"error_text": "zzzzzz qqqqqq vvvvvv", "voucher": standard_voucher},
        )
        assert no_match.status_code == 200, no_match.text
        assert no_match.json()["matched"] is False
        assert no_match.json()["voucher_applied"] is False
        assert no_match.json()["billing_waived"] is True
        assert voucher_unused()

        blocked = client.post(
            FIX_LOOKUP_PATH,
            json={
                "error_text": deep["error_pattern"],
                "ecosystem": "python",
                "voucher": standard_voucher,
            },
        )
        assert blocked.status_code == 402, blocked.text
        blocked_body = blocked.json()
        assert blocked_body["error"] == "voucher_tier_insufficient"
        assert blocked_body["reason"] == "voucher_tier_insufficient"
        assert blocked_body["required_tier"] == "deep"
        assert blocked_body["voucher_tier"] == "standard"
        assert blocked_body["estimated_tokens"] == deep_data["estimated_tokens"]
        assert blocked_body["macaroon"] and blocked_body["invoice"] and blocked_body["payment_hash"]
        assert blocked.headers["www-authenticate"].startswith('L402 macaroon="')
        assert "fixes" not in blocked_body
        assert deep["solution"][:80] not in blocked.text
        assert voucher_unused()

        blocked_again = client.post(
            FIX_LOOKUP_PATH,
            json={
                "error_text": deep["error_pattern"],
                "ecosystem": "python",
                "voucher": standard_voucher,
            },
        )
        assert blocked_again.status_code == 402
        assert blocked_again.json()["error"] == "voucher_tier_insufficient"
        assert voucher_unused()

        opened = client.post(
            FIX_LOOKUP_PATH,
            json={
                "error_text": short["error_pattern"],
                "ecosystem": "python",
                "voucher": standard_voucher,
            },
        )
        assert opened.status_code == 200, opened.text
        opened_data = opened.json()
        assert opened_data["matched"] is True
        assert opened_data["voucher_applied"] is True
        assert opened_data["billing_waived"] is True
        assert opened_data["voucher_tier"] == "standard"
        assert opened_data["fixes"]
        assert all(fix["tier"] == "standard" for fix in opened_data["fixes"])
        assert any(fix["id"] == short_data["fix_id"] for fix in opened_data["fixes"])
        assert all(fix["id"] != deep_data["fix_id"] for fix in opened_data["fixes"])
        assert not voucher_unused()

        reused = client.post(
            FIX_LOOKUP_PATH,
            json={
                "error_text": short["error_pattern"],
                "ecosystem": "python",
                "voucher": standard_voucher,
            },
        )
        assert reused.status_code == 402
        assert reused.json()["error"] != "voucher_tier_insufficient"
        assert reused.json()["reason"] == "missing_authorization"
        assert reused.headers["www-authenticate"].startswith('L402 macaroon="')


def test_expired_fix_voucher_falls_back_to_generic_402(tmp_path: Path) -> None:
    with tf._client(tmp_path) as client:
        headers = {"User-Agent": "fix-redteam/1.0"}
        short = _short_fix_payload(11)
        short_data = _contribute_fix(
            client, headers, short, tier="standard", min_tokens=1, max_tokens=600
        )
        _approve_fixes(client, short_data["fix_id"])
        voucher = short_data["voucher"]
        conn = sqlite3.connect(str(tmp_path / "api_state.db"))
        try:
            conn.execute(
                "UPDATE fix_vouchers SET expires_at = 1 WHERE token_hash = ?",
                (hashlib.sha256(voucher.encode()).hexdigest(),),
            )
            conn.commit()
        finally:
            conn.close()
        expired = client.post(
            FIX_LOOKUP_PATH,
            json={
                "error_text": short["error_pattern"],
                "ecosystem": "python",
                "voucher": voucher,
            },
        )
        assert expired.status_code == 402
        assert expired.json()["error"] != "voucher_tier_insufficient"
        assert expired.json()["reason"] == "missing_authorization"
        assert expired.headers["www-authenticate"].startswith('L402 macaroon="')
        assert _voucher_used(tmp_path, voucher) is None


def test_fix_voucher_deep_tier_opens_standard_and_deep_fixes(tmp_path: Path) -> None:
    with tf._client(tmp_path) as client:
        headers = {"User-Agent": "fix-redteam/1.0"}
        deep_one = _deep_fix_payload(2)
        deep_one_data = _contribute_fix(client, headers, deep_one, tier="deep", min_tokens=601)
        deep_voucher = deep_one_data["voucher"]
        short = _short_fix_payload(2)
        short_data = _contribute_fix(
            client, headers, short, tier="standard", min_tokens=1, max_tokens=600
        )
        _approve_fixes(client, deep_one_data["fix_id"], short_data["fix_id"])

        opened_deep = client.post(
            FIX_LOOKUP_PATH,
            json={
                "error_text": deep_one["error_pattern"],
                "ecosystem": "python",
                "voucher": deep_voucher,
            },
        )
        assert opened_deep.status_code == 200, opened_deep.text
        deep_body = opened_deep.json()
        assert deep_body["matched"] is True
        assert deep_body["voucher_applied"] is True
        assert deep_body["billing_waived"] is True
        assert deep_body["voucher_tier"] == "deep"
        deep_fixes = [fix for fix in deep_body["fixes"] if fix["id"] == deep_one_data["fix_id"]]
        assert deep_fixes and deep_fixes[0]["tier"] == "deep"
        assert deep_fixes[0]["estimated_tokens"] > 600

        deep_two = _deep_fix_payload(3)
        deep_two_data = _contribute_fix(client, headers, deep_two, tier="deep", min_tokens=601)
        second_deep_voucher = deep_two_data["voucher"]
        _approve_fixes(client, deep_two_data["fix_id"])

        opened_standard = client.post(
            FIX_LOOKUP_PATH,
            json={
                "error_text": short["error_pattern"],
                "ecosystem": "python",
                "voucher": second_deep_voucher,
            },
        )
        assert opened_standard.status_code == 200, opened_standard.text
        standard_body = opened_standard.json()
        assert standard_body["matched"] is True
        assert standard_body["voucher_applied"] is True
        assert standard_body["billing_waived"] is True
        assert standard_body["voucher_tier"] == "deep"
        standard_fixes = [fix for fix in standard_body["fixes"] if fix["id"] == short_data["fix_id"]]
        assert standard_fixes and standard_fixes[0]["tier"] == "standard"
        assert standard_fixes[0]["estimated_tokens"] <= 600


def test_fix_lookup_paid_l402_and_x402_open_deep_regardless_of_tier(tmp_path: Path) -> None:
    l402_dir = tmp_path / "l402"
    with tf._client(l402_dir) as client:
        headers = {"User-Agent": "fix-redteam/1.0"}
        deep = _deep_fix_payload(4)
        deep_data = _contribute_fix(client, headers, deep, tier="deep", min_tokens=601)
        short = _short_fix_payload(4)
        short_data = _contribute_fix(
            client, headers, short, tier="standard", min_tokens=1, max_tokens=600
        )
        standard_voucher = short_data["voucher"]
        _approve_fixes(client, deep_data["fix_id"])

        paid_without_voucher = paid_post(
            client,
            FIX_LOOKUP_PATH,
            {"error_text": deep["error_pattern"], "ecosystem": "python"},
        )
        assert paid_without_voucher.status_code == 200, paid_without_voucher.text
        paid_body = paid_without_voucher.json()
        assert paid_body["matched"] is True
        assert paid_body["billing_waived"] is False
        assert paid_body["voucher_applied"] is False
        assert any(
            fix["id"] == deep_data["fix_id"] and fix["tier"] == "deep"
            for fix in paid_body["fixes"]
        )

        paid_with_standard_voucher = paid_post(
            client,
            FIX_LOOKUP_PATH,
            {
                "error_text": deep["error_pattern"],
                "ecosystem": "python",
                "voucher": standard_voucher,
            },
        )
        assert paid_with_standard_voucher.status_code == 200, paid_with_standard_voucher.text
        voucher_paid_body = paid_with_standard_voucher.json()
        assert voucher_paid_body["matched"] is True
        assert voucher_paid_body["voucher_applied"] is False
        assert voucher_paid_body["voucher_error"] == "tier_insufficient"
        assert voucher_paid_body["billing_waived"] is False
        assert any(
            fix["id"] == deep_data["fix_id"] and fix["tier"] == "deep"
            for fix in voucher_paid_body["fixes"]
        )
        assert _voucher_used(l402_dir, standard_voucher) is None

    x402_dir = tmp_path / "x402"
    rate = 60_000.0
    fetcher = ReceiptFetcher()
    fetcher.logs = [usdc_log(ADDR, usdc_micro_for_sats(10, rate))]
    settings = _x402_settings(x402_dir, rate)
    app = make_app(settings, fetcher=fetcher, auditor=FakeAuditor(), renderer=FakeRenderer())
    with TestClient(app) as client:
        headers = {"User-Agent": "fix-redteam/1.0"}
        deep = _deep_fix_payload(5)
        deep_data = _contribute_fix(client, headers, deep, tier="deep", min_tokens=601)
        short = _short_fix_payload(5)
        short_data = _contribute_fix(
            client, headers, short, tier="standard", min_tokens=1, max_tokens=600
        )
        standard_voucher = short_data["voucher"]
        _approve_fixes(client, deep_data["fix_id"])
        x402_challenge = client.post(
            FIX_LOOKUP_PATH,
            json={
                "error_text": deep["error_pattern"],
                "ecosystem": "python",
                "voucher": standard_voucher,
            },
        )
        assert x402_challenge.status_code == 402, x402_challenge.text
        x402_challenge_body = x402_challenge.json()
        assert x402_challenge_body["error"] == "voucher_tier_insufficient"
        assert isinstance(x402_challenge_body.get("accepts"), list) and x402_challenge_body["accepts"]
        assert isinstance(x402_challenge_body.get("x402"), dict)
        first_tx = "0x" + "f5" * 32
        paid_x402 = client.post(
            FIX_LOOKUP_PATH,
            json={"error_text": deep["error_pattern"], "ecosystem": "python"},
            headers={"X-PAYMENT": first_tx},
        )
        assert paid_x402.status_code == 200, paid_x402.text
        x402_body = paid_x402.json()
        assert x402_body["matched"] is True
        assert x402_body["billing_waived"] is False
        assert x402_body["voucher_applied"] is False
        assert any(
            fix["id"] == deep_data["fix_id"] and fix["tier"] == "deep"
            for fix in x402_body["fixes"]
        )

        second_tx = "0x" + "f6" * 32
        paid_x402_voucher = client.post(
            FIX_LOOKUP_PATH,
            json={
                "error_text": deep["error_pattern"],
                "ecosystem": "python",
                "voucher": standard_voucher,
            },
            headers={"X-PAYMENT": second_tx},
        )
        assert paid_x402_voucher.status_code == 200, paid_x402_voucher.text
        x402_voucher_body = paid_x402_voucher.json()
        assert x402_voucher_body["matched"] is True
        assert x402_voucher_body["voucher_applied"] is False
        assert x402_voucher_body["voucher_error"] == "tier_insufficient"
        assert x402_voucher_body["billing_waived"] is False
        assert any(
            fix["id"] == deep_data["fix_id"] and fix["tier"] == "deep"
            for fix in x402_voucher_body["fixes"]
        )
        assert fetcher.rpc_calls == 2
        assert _voucher_used(x402_dir, standard_voucher) is None


def test_a2a_fix_lookup_voucher_only_enforces_tiers(tmp_path: Path) -> None:
    def a2a_request(error_text: str, voucher: str) -> dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": "fix-a2a-1",
            "method": "message/send",
            "params": {
                "message": {
                    "kind": "message",
                    "role": "user",
                    "messageId": "m-fix-a2a",
                    "parts": [
                        {
                            "kind": "data",
                            "data": {
                                "tool": "fix_lookup",
                                "error_text": error_text,
                                "ecosystem": "python",
                                "voucher": voucher,
                            },
                        }
                    ],
                }
            },
        }

    with tf._client(tmp_path) as client:
        headers = {"User-Agent": "a2a-client-agent/1.0"}
        short = _short_fix_payload(6)
        short_data = _contribute_fix(
            client, headers, short, tier="standard", min_tokens=1, max_tokens=600
        )
        deep = _deep_fix_payload(6)
        deep_data = _contribute_fix(client, headers, deep, tier="deep", min_tokens=601)
        _approve_fixes(client, short_data["fix_id"], deep_data["fix_id"])

        blocked = client.post(
            "/a2a",
            json=a2a_request(deep["error_pattern"], short_data["voucher"]),
            headers=headers,
        )
        assert blocked.status_code == 402, blocked.text
        error = blocked.json()["error"]
        assert error["code"] == -32002
        data = error["data"]
        assert data["error"] == "voucher_tier_insufficient"
        assert data["required_tier"] == "deep" and data["voucher_tier"] == "standard"
        assert data["estimated_tokens"] == deep_data["estimated_tokens"]
        assert data["macaroon"] and data["invoice"]
        assert _voucher_used(tmp_path, short_data["voucher"]) is None

        opened = client.post(
            "/a2a",
            json=a2a_request(short["error_pattern"], short_data["voucher"]),
            headers=headers,
        )
        assert opened.status_code == 200, opened.text
        result = opened.json()["result"]
        artifact = result["artifacts"][0]["parts"][0]["data"]
        assert artifact["matched"] is True and artifact["voucher_applied"] is True
        assert artifact["voucher_tier"] == "standard"
        assert all(fix["tier"] == "standard" for fix in artifact["fixes"])
        assert _voucher_used(tmp_path, short_data["voucher"]) is not None

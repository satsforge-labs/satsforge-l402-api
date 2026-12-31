"""SatFetch v1.2.3 x402 rate-lock quote, strict single-transfer and lease/reorg tests."""

from __future__ import annotations

import asyncio
import base64
import json
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr, ValidationError

from starlette.datastructures import Headers

from app.errors import StateStoreError
from app.eur import SatsUsdConverter
from app.state_store import StateStore
from app.x402 import (
    X402_QUOTE_PATH,
    X402QuoteExpired,
    X402QuoteInvalid,
    X402QuoteService,
    X402RpcUnavailable,
    build_x402_accepts,
    extract_x402_payment_details,
    sats_equivalent_for_micro,
    usdc_micro_for_sats,
    verify_usdc_transfer,
)
from test_suite import (
    FakeAuditor,
    FakeFetcher,
    FakeRenderer,
    db_rows,
    make_app,
    make_settings,
)
from test_v120_release import ADDR, usdc_log

RECEIPT_BLOCK = "0x10"
BLOCK_HASH = "0x" + "5a" * 32
OLD_SECRET = "1a2b3c4d5e6f708192a3b4c5d6e7f809"
NEW_SECRET = "9f8e7d6c5b4a39281706f5e4d3c2b1a0"


class QuoteRpcFetcher(FakeFetcher):
    """RPC fetcher with configurable block height, block hash and slow fetch."""

    def __init__(
        self,
        *,
        block_hash: str = BLOCK_HASH,
        receipt_block: str = RECEIPT_BLOCK,
        latest_block: str = "0x20",
        fetch_delay: float = 0.0,
    ) -> None:
        super().__init__()
        self.logs: list[dict[str, Any]] = []
        self.status = "0x1"
        self.block_hash = block_hash
        self.receipt_block = receipt_block
        self.latest_block = latest_block
        self.fetch_delay = fetch_delay
        self.rpc_calls = 0

    def _receipt(self, tx_hash: str) -> dict[str, Any]:
        return {
            "status": self.status,
            "logs": self.logs,
            "blockNumber": self.receipt_block,
            "blockHash": self.block_hash,
            "transactionHash": tx_hash,
        }

    async def request_json(self, method, url, *, headers=None, payload=None, **kw):
        self.rpc_calls += 1
        if isinstance(payload, list):
            batch = []
            for item in payload:
                item = item if isinstance(item, dict) else {}
                params = item.get("params") if isinstance(item.get("params"), list) else []
                if item.get("method") == "eth_blockNumber":
                    result: Any = self.latest_block
                else:
                    tx_hash = str(params[0]).lower() if params else "0x" + "11" * 32
                    result = self._receipt(tx_hash)
                batch.append({"jsonrpc": "2.0", "id": item.get("id", 1), "result": result})
            body: Any = batch
        else:
            item = payload if isinstance(payload, dict) else {}
            params = item.get("params") if isinstance(item.get("params"), list) else []
            if item.get("method") == "eth_blockNumber":
                result = self.latest_block
            else:
                tx_hash = str(params[0]).lower() if params else "0x" + "11" * 32
                result = self._receipt(tx_hash)
            body = {"jsonrpc": "2.0", "id": item.get("id", 1), "result": result}
        return SimpleNamespace(
            status_code=200,
            body=json.dumps(body).encode("utf-8"),
            headers={"content-type": "application/json"},
        )

    async def fetch(self, url: str, *, require_html: bool = True):
        if self.fetch_delay:
            await asyncio.sleep(self.fetch_delay)
        return await super().fetch(url, require_html=require_html)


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


def _get_quote(client: TestClient, endpoint: str = "/v1/extract-metadata", amount_sats: int | None = None) -> dict[str, Any]:
    payload: dict[str, Any] = {"endpoint": endpoint}
    if amount_sats is not None:
        payload["amount_sats"] = amount_sats
    response = client.post(X402_QUOTE_PATH, json=payload)
    assert response.status_code == 200, response.text
    return response.json()


def test_x402_quote_generation_embedding_rotation_and_revocation(tmp_path: Path) -> None:
    rate = 61_234.56
    settings = _x402_settings(tmp_path, rate)
    accepts = build_x402_accepts(
        settings, resource="/v1/extract-metadata", price_sats=5, btc_usd_rate=rate
    )
    entry = accepts[0]
    token = entry["extra"]["quote"]
    assert entry["quote_expires_at"] == entry["extra"]["quote_expires_at"]
    service = X402QuoteService(settings)
    payload = service.verify(token, endpoint="/v1/extract-metadata", price_sats=5)
    assert payload["endpoint"] == "/v1/extract-metadata"
    assert payload["price_sats"] == 5
    assert payload["required_micro_usdc"] == usdc_micro_for_sats(5, rate)
    assert payload["btc_usd_rate"] == rate
    assert payload["expires_at"] - payload["issued_at"] == 600
    assert payload["quote_id"] and len(payload["quote_id"]) == 16
    assert payload["kid"] == service.primary_kid

    app = make_app(
        settings, fetcher=QuoteRpcFetcher(), auditor=FakeAuditor(), renderer=FakeRenderer()
    )
    with TestClient(app) as client:
        quote = _get_quote(client)
        for key in (
            "quote",
            "x402_quote",
            "quote_id",
            "endpoint",
            "price_sats",
            "required_micro_usdc",
            "btc_usd_rate",
            "issued_at",
            "expires_at",
            "kid",
        ):
            assert key in quote, key
        assert quote["quote"] == quote["x402_quote"]
        assert quote["ttl_seconds"] == 600
        assert quote["expires_at"] - quote["issued_at"] == 600
        assert quote["endpoint"] == "/v1/extract-metadata" and quote["price_sats"] == 5
        topup = _get_quote(client, "/v1/topup", 500)
        assert topup["endpoint"] == "/v1/topup" and topup["price_sats"] == 500
        assert client.post(X402_QUOTE_PATH, json={"endpoint": "/v1/topup"}).status_code == 400
        assert (
            client.post(
                X402_QUOTE_PATH, json={"endpoint": "/v1/topup", "amount_sats": 123}
            ).status_code
            == 400
        )
        assert (
            client.post(X402_QUOTE_PATH, json={"endpoint": "/v1/not-real"}).status_code == 400
        )
        assert (
            client.post(
                X402_QUOTE_PATH,
                json={"endpoint": "/v1/extract-metadata", "amount_sats": 10},
            ).status_code
            == 400
        )
        schema_quote = _get_quote(client, "/v1/clean-markdown")
        schema_body = {"url": "https://example.com", "schema": {"title": "string"}}
        schema_quote_response = client.post(
            X402_QUOTE_PATH,
            json={"endpoint": "/v1/clean-markdown", "request": schema_body},
        )
        assert schema_quote_response.status_code == 200, schema_quote_response.text
        assert schema_quote_response.json()["price_sats"] == 25
        assert schema_quote["price_sats"] == 10
        diff_quote = client.post(
            X402_QUOTE_PATH,
            json={
                "endpoint": "/v1/diff",
                "request": {
                    "url": "https://example.com",
                    "render_js": True,
                },
            },
        )
        assert diff_quote.status_code == 200, diff_quote.text
        assert diff_quote.json()["price_sats"] == 45
        pipeline_quote = client.post(
            X402_QUOTE_PATH,
            json={
                "endpoint": "/v1/pipeline",
                "request": {"mode": "research_brief", "query": "example domain"},
            },
        )
        assert pipeline_quote.status_code == 200, pipeline_quote.text
        assert pipeline_quote.json()["price_sats"] == 110
        register_quote = client.post(
            X402_QUOTE_PATH, json={"endpoint": "/v1/marketplace/register"}
        )
        assert register_quote.status_code == 200, register_quote.text
        assert register_quote.json()["price_sats"] == 25
        bad_request = client.post(
            X402_QUOTE_PATH,
            json={
                "endpoint": "/v1/clean-markdown",
                "request": {"url": "https://example.com", "unknown": True},
            },
        )
        assert bad_request.status_code == 400
        challenge = client.post("/v1/extract-metadata", json={"url": "https://example.com"})
        assert challenge.status_code == 402
        body = challenge.json()
        embedded = body["accepts"][0]
        assert embedded["extra"]["quote"]
        assert embedded["quote_expires_at"] == embedded["extra"]["quote_expires_at"]
        assert body["x402"]["accepts"][0]["extra"]["quote"] == embedded["extra"]["quote"]
        service.verify(embedded["extra"]["quote"], endpoint="/v1/extract-metadata", price_sats=5)

        # A schema-mode quote obtained ahead of payment must match the resolved 25-sat spec.
        schema_payment = client.post(
            "/v1/clean-markdown",
            json=schema_body,
        )
        assert schema_payment.status_code == 402
        schema_challenge = schema_payment.json()
        assert schema_challenge["accepts"][0]["extra"]["quote"]
        quoted_schema = service.verify(
            schema_challenge["accepts"][0]["extra"]["quote"],
            endpoint="/v1/clean-markdown",
            price_sats=25,
        )
        assert quoted_schema["price_sats"] == 25

    disabled_settings = _x402_settings(
        tmp_path / "disabled", rate, x402_receiving_address=""
    )
    disabled_app = make_app(
        disabled_settings,
        fetcher=QuoteRpcFetcher(),
        auditor=FakeAuditor(),
        renderer=FakeRenderer(),
    )
    with TestClient(disabled_app) as client:
        disabled = client.post(X402_QUOTE_PATH, json={"endpoint": "/v1/extract-metadata"})
        assert disabled.status_code == 400
        assert disabled.json()["error"] == "x402_disabled"

    old_settings = _x402_settings(
        tmp_path / "keys", rate, l402_secret_key=SecretStr(OLD_SECRET)
    )
    old_service = X402QuoteService(old_settings)
    old_quote = old_service.issue(
        endpoint="/v1/extract-metadata",
        price_sats=5,
        required_micro_usdc=usdc_micro_for_sats(5, rate),
        btc_usd_rate=rate,
    )
    rotated_settings = _x402_settings(
        tmp_path / "rotated",
        rate,
        l402_secret_key=SecretStr(NEW_SECRET),
        l402_previous_secret_keys=OLD_SECRET,
    )
    rotated_service = X402QuoteService(rotated_settings)
    verified = rotated_service.verify(
        old_quote["quote"], endpoint="/v1/extract-metadata", price_sats=5
    )
    assert verified["kid"] == old_service.primary_kid
    revoked_settings = _x402_settings(
        tmp_path / "revoked",
        rate,
        l402_secret_key=SecretStr(NEW_SECRET),
        l402_previous_secret_keys=OLD_SECRET,
        l402_revoked_key_ids=old_service.primary_kid,
    )
    with pytest.raises(X402QuoteInvalid) as revoked:
        X402QuoteService(revoked_settings).verify(old_quote["quote"])
    assert revoked.value.error_code == "invalid_x402_quote"


def test_x402_quote_locks_rate_against_spikes_and_exact_sats(tmp_path: Path) -> None:
    clock = [1_800_000_000.0]
    rate = 61_234.56
    converter = SatsUsdConverter(rate, tickers=())
    fetcher = QuoteRpcFetcher()
    settings = _x402_settings(tmp_path, rate)
    app = make_app(
        settings,
        fetcher=fetcher,
        auditor=FakeAuditor(),
        renderer=FakeRenderer(),
        usd_converter=converter,
        now_fn=lambda: clock[0],
    )
    with TestClient(app) as client:
        quote = _get_quote(client)
        required = int(quote["required_micro_usdc"])
        assert quote["issued_at"] == int(clock[0])
        assert required == usdc_micro_for_sats(5, rate)
        converter._rate = 120_000.0
        assert sats_equivalent_for_micro(required, 120_000.0) < quote["price_sats"]
        fetcher.logs = [usdc_log(ADDR, required)]
        tx_quoted = "0x" + "a1" * 32
        envelope = base64.urlsafe_b64encode(
            json.dumps({"tx_hash": tx_quoted, "quote": quote["quote"]}).encode("utf-8")
        ).decode("ascii")
        paid = client.post(
            "/v1/extract-metadata",
            json={"url": "https://example.com"},
            headers={"X-PAYMENT": envelope},
        )
        assert paid.status_code == 200, paid.text
        assert paid.headers["x-l402-paid-sats"] == "5"
        assert "x-l402-prepaid-token" not in paid.headers
        row = db_rows(
            tmp_path,
            "SELECT paid_micro_usdc, credited_sats, received_sats, block_number, block_hash "
            "FROM x402_payments WHERE tx_hash = ?",
            (tx_quoted,),
        )
        assert row == [
            {
                "paid_micro_usdc": required,
                "credited_sats": 5,
                "received_sats": 5,
                "block_number": 16,
                "block_hash": BLOCK_HASH,
            }
        ]

        fetcher.logs = [usdc_log(ADDR, required)]
        tx_bare = "0x" + "a2" * 32
        underpaid = client.post(
            "/v1/extract-metadata",
            json={"url": "https://example.com"},
            headers={"X-PAYMENT": tx_bare},
        )
        assert underpaid.status_code == 402, underpaid.text
        assert underpaid.json()["error"] == "x402_underpaid"
        assert underpaid.json()["required_micro_usdc"] == usdc_micro_for_sats(5, 120_000.0)

        quote_topup = _get_quote(client, "/v1/topup", 500)
        converter._rate = 150_000.0
        fetcher.logs = [usdc_log(ADDR, int(quote_topup["required_micro_usdc"]))]
        tx_topup = "0x" + "a3" * 32
        topup = client.post(
            "/v1/topup",
            json={"amount_sats": 500, "rail": "x402"},
            headers={"X-PAYMENT": tx_topup, "X-X402-Quote": quote_topup["quote"]},
        )
        assert topup.status_code == 200, topup.text
        body = topup.json()
        assert body["amount_sats"] == 500
        assert body["paid_sats_equivalent"] == 500
        assert body["received_sats"] == 500
        assert body["overpayment_sats"] == 0
        assert body["credited_sats"] == 525
        topup_row = db_rows(
            tmp_path,
            "SELECT paid_micro_usdc, received_sats, block_number, block_hash "
            "FROM x402_payments WHERE tx_hash = ?",
            (tx_topup,),
        )
        assert topup_row == [
            {
                "paid_micro_usdc": int(quote_topup["required_micro_usdc"]),
                "received_sats": 500,
                "block_number": 16,
                "block_hash": BLOCK_HASH,
            }
        ]


def test_x402_quote_rejects_expired_tampered_and_mismatched(tmp_path: Path) -> None:
    clock = [1_800_000_000.0]
    rate = 60_000.0
    fetcher = QuoteRpcFetcher()
    fetcher.logs = [usdc_log(ADDR, usdc_micro_for_sats(5, rate))]
    settings = _x402_settings(tmp_path, rate)
    app = make_app(
        settings,
        fetcher=fetcher,
        auditor=FakeAuditor(),
        renderer=FakeRenderer(),
        now_fn=lambda: clock[0],
    )
    with TestClient(app) as client:
        quote = _get_quote(client)
        tampered = quote["quote"][:-1] + ("A" if quote["quote"][-1] != "A" else "B")
        bad = client.post(
            "/v1/extract-metadata",
            json={"url": "https://example.com"},
            headers={"X-PAYMENT": "0x" + "b1" * 32, "X-X402-Quote": tampered},
        )
        assert bad.status_code == 400, bad.text
        assert bad.json()["error"] == "invalid_x402_quote"
        assert db_rows(tmp_path, "SELECT tx_hash FROM x402_tx_reservations") == []

        wrong_quote = _get_quote(client, "/v1/clean-markdown")
        wrong = client.post(
            "/v1/extract-metadata",
            json={"url": "https://example.com"},
            headers={"X-PAYMENT": "0x" + "b2" * 32, "X-X402-Quote": wrong_quote["quote"]},
        )
        assert wrong.status_code == 400, wrong.text
        assert wrong.json()["error"] == "invalid_x402_quote"

        topup_quote = _get_quote(client, "/v1/topup", 500)
        wrong_amount = client.post(
            "/v1/topup",
            json={"amount_sats": 100, "rail": "x402"},
            headers={"X-PAYMENT": "0x" + "b3" * 32, "X-X402-Quote": topup_quote["quote"]},
        )
        assert wrong_amount.status_code == 400, wrong_amount.text
        assert wrong_amount.json()["error"] == "invalid_x402_quote"
        assert db_rows(tmp_path, "SELECT tx_hash FROM x402_tx_reservations") == []

        clock[0] += 600
        expired = client.post(
            "/v1/extract-metadata",
            json={"url": "https://example.com"},
            headers={"X-PAYMENT": "0x" + "b4" * 32, "X-X402-Quote": quote["quote"]},
        )
        assert expired.status_code == 400, expired.text
        assert expired.json()["error"] == "x402_quote_expired"
        assert db_rows(tmp_path, "SELECT tx_hash FROM x402_tx_reservations") == []

    service = X402QuoteService(settings, now_fn=lambda: 1_800_000_000.0)
    issued = service.issue(
        endpoint="/v1/extract-metadata",
        price_sats=5,
        required_micro_usdc=3000,
        btc_usd_rate=rate,
    )
    expiring = X402QuoteService(settings, now_fn=lambda: 1_800_000_600.0)
    with pytest.raises(X402QuoteExpired) as exc:
        expiring.verify(issued["quote"])
    assert exc.value.error_code == "x402_quote_expired"


def test_x402_payment_signature_envelope_and_header_quote_extraction() -> None:
    tx_hash = "0x" + "ab" * 32
    token = "header.payload"
    nested = base64.urlsafe_b64encode(
        json.dumps({"payload": {"tx_hash": tx_hash, "quote": token}}).encode("utf-8")
    ).decode("ascii")
    extracted = extract_x402_payment_details(Headers({"Payment-Signature": nested}))
    assert extracted == (tx_hash, None, token)
    header_only = extract_x402_payment_details(
        Headers({"X-PAYMENT": tx_hash, "X-X402-Quote": "quoted.token"})
    )
    assert header_only == (tx_hash, None, "quoted.token")


def test_x402_multi_transfer_policy_includes_zero_value_logs_and_returns_block_hash(
    tmp_path: Path,
) -> None:
    rate = 60_000.0
    required = usdc_micro_for_sats(5, rate)
    settings = _x402_settings(tmp_path, rate)
    tx_hash = "0x" + "c1" * 32
    fetcher = QuoteRpcFetcher()
    fetcher.logs = [usdc_log(ADDR, required), usdc_log(ADDR, 0)]
    ambiguous = asyncio.run(
        verify_usdc_transfer(fetcher, settings, tx_hash, required_micro=required)
    )
    assert ambiguous == {
        "ok": False,
        "error": "x402_ambiguous_multi_transfer",
        "message": (
            "Transaction contains multiple USDC transfers to the receiving address; "
            "submit one unambiguous transfer per payment."
        ),
    }

    fetcher.logs = [usdc_log(ADDR, 0)]
    zero_only = asyncio.run(
        verify_usdc_transfer(fetcher, settings, tx_hash, required_micro=required)
    )
    assert zero_only["ok"] is False and zero_only["error"] == "x402_underpaid"
    assert zero_only["paid_micro_usdc"] == 0

    fetcher.logs = [usdc_log(ADDR, required)]
    accepted = asyncio.run(
        verify_usdc_transfer(fetcher, settings, tx_hash, required_micro=required)
    )
    assert accepted["ok"] is True
    assert accepted["payer"] == "0x" + "cd" * 20
    assert accepted["paid_micro_usdc"] == required
    assert accepted["block_number"] == RECEIPT_BLOCK
    assert accepted["block_hash"] == BLOCK_HASH

    bad_fetcher = QuoteRpcFetcher(block_hash="0x1234")
    bad_fetcher.logs = [usdc_log(ADDR, required)]
    with pytest.raises(X402RpcUnavailable) as invalid_hash:
        asyncio.run(
            verify_usdc_transfer(bad_fetcher, settings, tx_hash, required_micro=required)
        )
    assert invalid_hash.value.details.get("error") == "x402_rpc_invalid"

    missing_fetcher = QuoteRpcFetcher(block_hash="")
    missing_fetcher.logs = [usdc_log(ADDR, required)]
    with pytest.raises(X402RpcUnavailable) as missing_hash:
        asyncio.run(
            verify_usdc_transfer(missing_fetcher, settings, tx_hash, required_micro=required)
        )
    assert missing_hash.value.details.get("error") == "x402_rpc_invalid"


def test_x402_confirmation_depth_defaults_to_three(tmp_path: Path) -> None:
    settings = _x402_settings(tmp_path)
    assert settings.x402_min_confirmations == 3
    with pytest.raises(ValidationError):
        _x402_settings(tmp_path / "bad_zero", x402_min_confirmations=0)
    with pytest.raises(ValidationError):
        _x402_settings(tmp_path / "bad_high", x402_min_confirmations=65)

    required = usdc_micro_for_sats(5, 60_000.0)
    tx_hash = "0x" + "d1" * 32
    fetcher = QuoteRpcFetcher(receipt_block="0x10", latest_block="0x11")
    fetcher.logs = [usdc_log(ADDR, required)]
    confirming = asyncio.run(
        verify_usdc_transfer(fetcher, settings, tx_hash, required_micro=required)
    )
    assert confirming == {
        "ok": False,
        "error": "x402_tx_confirming",
        "confirmations": 2,
        "required_confirmations": 3,
    }
    fetcher.latest_block = "0x12"
    accepted = asyncio.run(
        verify_usdc_transfer(fetcher, settings, tx_hash, required_micro=required)
    )
    assert accepted["ok"] is True
    assert accepted["block_hash"] == BLOCK_HASH


def test_x402_block_columns_migration_is_idempotent_and_persists_blocks(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "legacy_x402.db"
    with closing(sqlite3.connect(db_path)) as conn:
        conn.executescript(
            """
            CREATE TABLE x402_payments (
                tx_hash TEXT PRIMARY KEY,
                payment_rail TEXT NOT NULL DEFAULT 'x402_base_usdc',
                payer TEXT NOT NULL DEFAULT '',
                paid_micro_usdc INTEGER NOT NULL CHECK (paid_micro_usdc >= 0),
                credited_sats INTEGER NOT NULL CHECK (credited_sats > 0),
                received_sats INTEGER NOT NULL DEFAULT 0 CHECK (received_sats >= 0),
                endpoint TEXT NOT NULL,
                created_at REAL NOT NULL
            );
            INSERT INTO x402_payments VALUES (
                '0x' || 'ee' || '00', 'x402_base_usdc', '', 100, 5, 5,
                '/v1/extract-metadata', 1.0
            );
            """
        )
        conn.commit()
    store = StateStore(db_path, 15.0, fallback_btc_eur_rate=75_000.0)
    store.initialize()
    store.initialize()
    with closing(sqlite3.connect(db_path)) as conn:
        columns = {row[1] for row in conn.execute("PRAGMA table_info(x402_payments)").fetchall()}
        assert {"block_number", "block_hash"} <= columns
        legacy = conn.execute(
            "SELECT block_number, block_hash FROM x402_payments WHERE tx_hash = '0x' || 'ee' || '00'"
        ).fetchone()
        assert tuple(legacy) == (0, "")

    single_tx = "0x" + "e2" * 32
    reservation = store.x402_reserve_tx(single_tx)
    settled = store.x402_settle_single(
        tx_hash=single_tx,
        payer=ADDR,
        paid_micro_usdc=100,
        endpoint="/v1/extract-metadata",
        amount_sats=5,
        received_sats=5,
        claim_token=reservation["claim_token"],
        block_number="0x10",
        block_hash=BLOCK_HASH,
    )
    assert settled["settled"] is True
    topup_tx = "0x" + "e3" * 32
    topup_reservation = store.x402_reserve_tx(topup_tx)
    credited = store.x402_credit_topup(
        tx_hash=topup_tx,
        payer=ADDR,
        paid_micro_usdc=100,
        amount_sats=500,
        credited_sats=525,
        received_sats=500,
        payment_id="x402-block-topup",
        payment_hash="x402-block-topup-hash",
        expires_at=int(time.time()) + 3600,
        claim_token=topup_reservation["claim_token"],
        block_number=16,
        block_hash=BLOCK_HASH,
    )
    assert credited["settled"] is True
    with closing(sqlite3.connect(db_path)) as conn:
        rows = conn.execute(
            "SELECT tx_hash, block_number, block_hash FROM x402_payments "
            "WHERE tx_hash IN (?, ?) ORDER BY tx_hash",
            (single_tx, topup_tx),
        ).fetchall()
    assert {tuple(row) for row in rows} == {
        (single_tx, 16, BLOCK_HASH),
        (topup_tx, 16, BLOCK_HASH),
    }
    with pytest.raises(StateStoreError):
        store.x402_settle_single(
            tx_hash="0x" + "e4" * 32,
            payer=ADDR,
            paid_micro_usdc=100,
            endpoint="/v1/extract-metadata",
            amount_sats=5,
            received_sats=5,
            block_hash="0xnot-a-block-hash",
        )
    with pytest.raises(StateStoreError):
        store.x402_settle_single(
            tx_hash="0x" + "e5" * 32,
            payer=ADDR,
            paid_micro_usdc=100,
            endpoint="/v1/extract-metadata",
            amount_sats=5,
            received_sats=5,
            block_number="not-a-block-number",
        )


def test_x402_refresh_tx_lease_extends_only_active_claim(tmp_path: Path) -> None:
    db_path = tmp_path / "api_state.db"
    store = StateStore(db_path, 15.0, fallback_btc_eur_rate=75_000.0)
    store.initialize()
    tx_hash = "0x" + "f1" * 32
    reservation = store.x402_reserve_tx(tx_hash)
    claim_token = str(reservation["claim_token"])
    with closing(sqlite3.connect(db_path)) as conn:
        conn.execute(
            "UPDATE x402_tx_reservations SET expires_at = ? WHERE tx_hash = ?",
            (time.time() + 5.0, tx_hash),
        )
        conn.commit()
    started = time.time()
    assert store.x402_refresh_tx_lease(tx_hash, claim_token, extend_seconds=300) is True
    with closing(sqlite3.connect(db_path)) as conn:
        extended = conn.execute(
            "SELECT expires_at FROM x402_tx_reservations WHERE tx_hash = ?", (tx_hash,)
        ).fetchone()[0]
    assert float(extended) >= started + 290.0
    assert store.x402_refresh_tx_lease(tx_hash, "0" * 64, extend_seconds=300) is False
    with closing(sqlite3.connect(db_path)) as conn:
        conn.execute("UPDATE x402_tx_reservations SET expires_at = 1 WHERE tx_hash = ?", (tx_hash,))
        conn.commit()
    assert store.x402_refresh_tx_lease(tx_hash, claim_token) is False


def test_x402_refresh_tx_lease_prevents_expiry_during_slow_execution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rate = 60_000.0
    required = usdc_micro_for_sats(5, rate)
    fetcher = QuoteRpcFetcher(fetch_delay=0.8)
    fetcher.logs = [usdc_log(ADDR, required)]
    settings = _x402_settings(tmp_path, rate)
    app = make_app(settings, fetcher=fetcher, auditor=FakeAuditor(), renderer=FakeRenderer())
    db_path = tmp_path / "api_state.db"
    with TestClient(app) as client:
        store = app.state.store
        original_reserve = store.x402_reserve_tx
        original_refresh = store.x402_refresh_tx_lease
        refresh_calls: list[tuple[str, str, int]] = []

        def short_reserve(tx_hash: str, ttl_seconds: int = 300):
            result = original_reserve(tx_hash, ttl_seconds=ttl_seconds)
            if result.get("status") == "reserved":
                with closing(sqlite3.connect(db_path)) as conn:
                    conn.execute(
                        "UPDATE x402_tx_reservations SET expires_at = ? WHERE tx_hash = ?",
                        (time.time() + 0.25, tx_hash),
                    )
                    conn.commit()
            return result

        def recorded_refresh(tx_hash: str, claim_token: str, extend_seconds: int = 300):
            refresh_calls.append((tx_hash, claim_token, extend_seconds))
            return original_refresh(tx_hash, claim_token, extend_seconds=extend_seconds)

        monkeypatch.setattr(store, "x402_reserve_tx", short_reserve)
        monkeypatch.setattr(store, "x402_refresh_tx_lease", recorded_refresh)
        tx_hash = "0x" + "f2" * 32
        paid = client.post(
            "/v1/extract-metadata",
            json={"url": "https://example.com"},
            headers={"X-PAYMENT": tx_hash},
        )
        assert paid.status_code == 200, paid.text
        assert refresh_calls and refresh_calls[0][0] == tx_hash
        assert refresh_calls[0][2] == 300
        assert db_rows(
            tmp_path,
            "SELECT block_number, block_hash FROM x402_payments WHERE tx_hash = ?",
            (tx_hash,),
        ) == [{"block_number": 16, "block_hash": BLOCK_HASH}]
        assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM x402_tx_reservations") == [{"n": 0}]

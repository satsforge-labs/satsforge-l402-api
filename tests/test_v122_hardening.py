"""SatFetch v1.2.2 x402 single-transfer, lease, accounting and Compose hardening tests."""

from __future__ import annotations

import asyncio
import json
import sqlite3
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.accounting import verify_accounting_invariant
from app.catalog import MAX_ACTIVE_WATCHES_PER_DOMAIN, WATCH_MAX_CHECKS
from app.errors import FetchError, StateStoreError
from app.marketplace import marketplace_fee
from app.state_store import StateStore
from app.x402 import X402_USDC_CONTRACT, usdc_micro_for_sats, verify_usdc_transfer
from test_suite import (
    FakeAuditor,
    FakeFetcher,
    FakeRenderer,
    auth_headers,
    db_rows,
    make_app,
    make_settings,
    prepaid_session,
)
from test_v120_release import ADDR, FakeSearch, FakeX402Fetcher, usdc_log


class BatchRpcFetcher(FakeFetcher):
    """RPC fetcher returning JSON-RPC batch and loose single responses."""

    def __init__(
        self,
        *,
        logs: list[dict[str, Any]] | None = None,
        receipt_block: str = "0x10",
        latest_block: str = "0x20",
        status: str = "0x1",
        pending: bool = False,
    ) -> None:
        super().__init__()
        self.logs = list(logs or [])
        self.receipt_block = receipt_block
        self.latest_block = latest_block
        self.status = status
        self.pending = pending
        self.rpc_calls = 0

    def _receipt(self, tx_hash: str) -> dict[str, Any] | None:
        if self.pending:
            return None
        return {
            "status": self.status,
            "logs": self.logs,
            "blockNumber": self.receipt_block,
            "blockHash": "0x" + "b1" * 32,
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


def _transfer(to_addr: str = ADDR, micro: int = 1, contract: str = X402_USDC_CONTRACT) -> dict[str, Any]:
    return usdc_log(to_addr, micro, contract=contract)


def test_x402_single_transfer_invariant_rejects_dust_aggregation(tmp_path: Path) -> None:
    rate = 60_000.0
    required = usdc_micro_for_sats(5, rate)
    settings = _x402_settings(tmp_path, rate)
    tx_hash = "0x" + "21" * 32
    logs = [_transfer(micro=required), _transfer(micro=1)]
    fetcher = BatchRpcFetcher(logs=logs)
    result = asyncio.run(
        verify_usdc_transfer(fetcher, settings, tx_hash, required_micro=required)
    )
    assert result == {
        "ok": False,
        "error": "x402_ambiguous_multi_transfer",
        "message": (
            "Transaction contains multiple USDC transfers to the receiving address; "
            "submit one unambiguous transfer per payment."
        ),
    }
    assert fetcher.rpc_calls == 1

    fetcher.logs = []
    empty = asyncio.run(
        verify_usdc_transfer(fetcher, settings, tx_hash, required_micro=required)
    )
    assert empty == {
        "ok": False,
        "error": "x402_no_transfer",
        "message": "No USDC transfer to the receiving address was found in this transaction.",
    }

    fetcher.logs = [_transfer(micro=required)]
    accepted = asyncio.run(
        verify_usdc_transfer(fetcher, settings, tx_hash, required_micro=required)
    )
    assert accepted["ok"] is True
    assert accepted["payer"] == "0x" + "cd" * 20
    assert accepted["paid_micro_usdc"] == required
    assert fetcher.rpc_calls == 3


def test_x402_confirmation_depth_returns_confirming_and_releases_reservation(tmp_path: Path) -> None:
    rate = 60_000.0
    required = usdc_micro_for_sats(5, rate)
    settings = _x402_settings(tmp_path, rate)
    tx_hash = "0x" + "22" * 32
    fetcher = BatchRpcFetcher(logs=[_transfer(micro=required)], receipt_block="0x10", latest_block="0x0e")
    zero = asyncio.run(
        verify_usdc_transfer(fetcher, settings, tx_hash, required_micro=required)
    )
    assert zero == {
        "ok": False,
        "error": "x402_tx_confirming",
        "confirmations": 0,
        "required_confirmations": 3,
    }
    fetcher.latest_block = "0x10"
    one = asyncio.run(
        verify_usdc_transfer(fetcher, settings, tx_hash, required_micro=required)
    )
    assert one == {
        "ok": False,
        "error": "x402_tx_confirming",
        "confirmations": 1,
        "required_confirmations": 3,
    }

    app_tx = "0x" + "23" * 32
    app_fetcher = BatchRpcFetcher(logs=[_transfer(micro=required)], receipt_block="0x10", latest_block="0x10")
    app = make_app(
        _x402_settings(tmp_path / "app", rate),
        fetcher=app_fetcher,
        auditor=FakeAuditor(),
        renderer=FakeRenderer(),
    )
    with TestClient(app) as client:
        confirming = client.post(
            "/v1/extract-metadata",
            json={"url": "https://example.com"},
            headers={"X-PAYMENT": app_tx},
        )
        assert confirming.status_code == 402, confirming.text
        body = confirming.json()
        assert body["error"] == "x402_tx_confirming"
        assert body["confirmations"] == 1 and body["required_confirmations"] == 3
        assert db_rows(tmp_path / "app", "SELECT tx_hash FROM x402_tx_reservations") == []
        assert app_fetcher.rpc_calls == 1

        app_fetcher.latest_block = "0x12"
        retried = client.post(
            "/v1/extract-metadata",
            json={"url": "https://example.com"},
            headers={"X-PAYMENT": app_tx},
        )
        assert retried.status_code == 200, retried.text
        assert app_fetcher.rpc_calls == 2


def test_x402_permanently_rejected_hashes_are_sticky(tmp_path: Path) -> None:
    rate = 60_000.0
    required = usdc_micro_for_sats(5, rate)
    fetcher = BatchRpcFetcher(logs=[_transfer(micro=required)])
    app = make_app(
        _x402_settings(tmp_path, rate),
        fetcher=fetcher,
        auditor=FakeAuditor(),
        renderer=FakeRenderer(),
    )
    scenarios = [
        ("x402_ambiguous_multi_transfer", [_transfer(micro=required), _transfer(micro=1)], "0x1"),
        ("x402_no_transfer", [_transfer(to_addr="0x" + "99" * 20, micro=required)], "0x1"),
        ("x402_underpaid", [_transfer(micro=1)], "0x1"),
        ("x402_tx_failed", [_transfer(micro=required)], "0x0"),
    ]
    with TestClient(app) as client:
        calls = 0
        for index, (expected_error, logs, status) in enumerate(scenarios):
            tx_hash = "0x" + format(30 + index, "02x") * 32
            fetcher.logs = logs
            fetcher.status = status
            first = client.post(
                "/v1/extract-metadata",
                json={"url": "https://example.com"},
                headers={"X-PAYMENT": tx_hash},
            )
            assert first.status_code == 402, first.text
            assert first.json()["error"] == expected_error
            calls += 1
            assert fetcher.rpc_calls == calls
            rows = db_rows(
                tmp_path,
                "SELECT status, permanently_rejected, rejection_error FROM x402_tx_reservations "
                "WHERE tx_hash = ?",
                (tx_hash,),
            )
            assert rows == [
                {
                    "status": "permanently_rejected",
                    "permanently_rejected": 1,
                    "rejection_error": expected_error,
                }
            ]
            assert db_rows(tmp_path, "SELECT tx_hash FROM x402_payments WHERE tx_hash = ?", (tx_hash,)) == []

            fetcher.logs = [_transfer(micro=required)]
            fetcher.status = "0x1"
            retry = client.post(
                "/v1/extract-metadata",
                json={"url": "https://example.com"},
                headers={"X-PAYMENT": tx_hash},
            )
            assert retry.status_code == 402, retry.text
            assert retry.json()["error"] == expected_error
            assert retry.json()["permanently_rejected"] is True
            assert fetcher.rpc_calls == calls


def test_x402_expired_lease_claim_token_cannot_settle_or_credit(tmp_path: Path) -> None:
    db_path = tmp_path / "api_state.db"
    store = StateStore(db_path, 15.0, fallback_btc_eur_rate=75_000.0)
    store.initialize()
    single_tx = "0x" + "41" * 32
    first = store.x402_reserve_tx(single_tx)
    assert first["status"] == "reserved"
    token = str(first["claim_token"])
    assert len(token) == 64 and token == first["reservation_id"]
    with closing(sqlite3.connect(db_path)) as conn:
        lease = conn.execute(
            "SELECT expires_at - reserved_at FROM x402_tx_reservations WHERE tx_hash = ?",
            (single_tx,),
        ).fetchone()
        assert lease is not None and 299 <= float(lease[0]) <= 301
        conn.execute("UPDATE x402_tx_reservations SET expires_at = 1 WHERE tx_hash = ?", (single_tx,))
        conn.commit()
    late = store.x402_settle_single(
        tx_hash=single_tx,
        payer=ADDR,
        paid_micro_usdc=100,
        endpoint="/v1/extract-metadata",
        amount_sats=5,
        received_sats=5,
        claim_token=token,
    )
    assert late == {"settled": False, "replay": False, "claim_lost": True}
    assert store.x402_payment_seen(single_tx) is False
    replacement = store.x402_reserve_tx(single_tx)
    assert replacement["status"] == "reserved"
    assert replacement["claim_token"] != token
    stale = store.x402_settle_single(
        tx_hash=single_tx,
        payer=ADDR,
        paid_micro_usdc=100,
        endpoint="/v1/extract-metadata",
        amount_sats=5,
        received_sats=5,
        claim_token=token,
    )
    assert stale.get("claim_lost") is True and stale.get("settled") is False
    settled = store.x402_settle_single(
        tx_hash=single_tx,
        payer=ADDR,
        paid_micro_usdc=100,
        endpoint="/v1/extract-metadata",
        amount_sats=5,
        received_sats=5,
        claim_token=replacement["claim_token"],
    )
    assert settled["settled"] is True

    topup_tx = "0x" + "42" * 32
    topup_reservation = store.x402_reserve_tx(topup_tx)
    topup_token = str(topup_reservation["claim_token"])
    with closing(sqlite3.connect(db_path)) as conn:
        conn.execute("UPDATE x402_tx_reservations SET expires_at = 1 WHERE tx_hash = ?", (topup_tx,))
        conn.commit()
    topup_kwargs = dict(
        tx_hash=topup_tx,
        payer=ADDR,
        paid_micro_usdc=100,
        amount_sats=500,
        credited_sats=525,
        received_sats=500,
        payment_id="expired-topup-v122",
        payment_hash="expired-topup-hash",
        expires_at=int(time.time()) + 3600,
    )
    expired_credit = store.x402_credit_topup(**topup_kwargs, claim_token=topup_token)
    assert expired_credit.get("claim_lost") is True and expired_credit.get("settled") is False
    assert store.x402_payment_seen(topup_tx) is False
    fresh = store.x402_reserve_tx(topup_tx)
    stale_credit = store.x402_credit_topup(**topup_kwargs, claim_token=topup_token)
    assert stale_credit.get("claim_lost") is True and stale_credit.get("settled") is False
    credited = store.x402_credit_topup(**topup_kwargs, claim_token=fresh["claim_token"])
    assert credited["settled"] is True
    assert store.prepaid_balance("expired-topup-v122") == 525
    assert verify_accounting_invariant(store) is True


def test_multithreaded_cross_rail_leftover_and_parallel_prepaid_spend(tmp_path: Path) -> None:
    rate = 75_000.0
    store = StateStore(tmp_path / "api_state.db", 15.0, fallback_btc_eur_rate=rate)
    store.initialize()
    tx_hash = "0x" + "51" * 32
    reservation = store.x402_reserve_tx(tx_hash)
    leftover_id = "x402-leftover-v122"
    settled = store.x402_settle_single(
        tx_hash=tx_hash,
        payer=ADDR,
        paid_micro_usdc=usdc_micro_for_sats(40, rate),
        endpoint="/v1/extract-metadata",
        amount_sats=5,
        received_sats=40,
        btc_eur_rate=rate,
        leftover={
            "payment_id": leftover_id,
            "payment_hash": "leftover-hash-v122",
            "amount_sats": 35,
            "balance_sats": 35,
            "expires_at": int(time.time()) + 3600,
        },
        claim_token=reservation["claim_token"],
    )
    assert settled["settled"] is True
    lightning_topup = store.activate_prepaid(
        payment_id="lightning-topup-v122",
        payment_hash="lightning-topup-hash",
        amount_sats=500,
        provider="lightning_l402",
        btc_eur_rate=rate,
        expires_at=int(time.time()) + 3600,
    )
    assert lightning_topup.activated_now is True
    initial = store.report(btc_eur_rate=rate)
    assert initial["collected_cash_sats"] == 540
    assert initial["realized_revenue_sats"] == 5
    assert initial["deferred_revenue_sats"] == 535
    assert verify_accounting_invariant(store) is True

    stop_observer = threading.Event()

    def observe() -> int:
        checks = 0
        while not stop_observer.is_set():
            assert verify_accounting_invariant(store) is True
            checks += 1
        return checks

    def spend(payment_id: str, amount_sats: int) -> int:
        spent = 0
        deadline = time.time() + 10.0
        while time.time() < deadline:
            reservation = store.reserve_prepaid_hold(
                payment_id=payment_id, endpoint="/v1/extract-metadata", amount_sats=amount_sats
            )
            if not reservation.allowed:
                return spent
            if reservation.hold_id is None:
                time.sleep(0.002)
                continue
            charged = store.settle_prepaid_hold(reservation.hold_id, btc_eur_rate=rate)
            if charged is not None:
                spent += 1
            assert verify_accounting_invariant(store) is True
        raise AssertionError("parallel prepaid spend did not finish")

    try:
        with ThreadPoolExecutor(max_workers=9) as pool:
            observer = pool.submit(observe)
            workers = [pool.submit(spend, leftover_id, 5) for _ in range(8)]
            workers += [pool.submit(spend, "lightning-topup-v122", 25) for _ in range(8)]
            counts = [future.result() for future in workers]
            stop_observer.set()
            checks = observer.result()
    finally:
        stop_observer.set()
    assert checks > 0
    assert sum(counts[:8]) == 7
    assert sum(counts[8:]) == 21
    assert store.prepaid_balance(leftover_id) == 0
    assert store.prepaid_balance("lightning-topup-v122") == 0
    assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM prepaid_holds") == [{"n": 0}]
    final = store.report(btc_eur_rate=rate)
    assert final["collected_cash_sats"] == 540
    assert final["realized_revenue_sats"] == 540
    assert final["deferred_revenue_sats"] == 0
    assert verify_accounting_invariant(store) is True
    with closing(sqlite3.connect(tmp_path / "api_state.db")) as conn:
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("UPDATE prepaid_macaroons SET balance_sats = -1 WHERE payment_id = ?", (leftover_id,))
        conn.rollback()


def test_prepaid_hold_commits_once_and_balance_check_enforced(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "api_state.db", 15.0, fallback_btc_eur_rate=75_000.0)
    store.initialize()
    store.activate_prepaid(
        payment_id="hold-once-v122",
        payment_hash="hold-once-hash",
        amount_sats=100,
        provider="lightning_l402",
        expires_at=int(time.time()) + 3600,
    )
    hold = store.reserve_prepaid_hold(
        payment_id="hold-once-v122", endpoint="/v1/extract-metadata", amount_sats=5
    )
    assert hold.allowed is True and hold.hold_id
    first = store.settle_prepaid_hold(hold.hold_id)
    second = store.settle_prepaid_hold(hold.hold_id)
    assert first is not None and first.amount_sats == 5
    assert second is None
    assert store.prepaid_balance("hold-once-v122") == 95
    assert verify_accounting_invariant(store) is True
    with closing(sqlite3.connect(tmp_path / "api_state.db")) as conn:
        sql = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'prepaid_macaroons'"
        ).fetchone()[0]
        assert "CHECK (balance_sats >= 0)" in sql
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("UPDATE prepaid_macaroons SET balance_sats = -1 WHERE payment_id = 'hold-once-v122'")
        conn.rollback()


def test_x402_topup_rejects_inconsistent_credited_amount(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "api_state.db", 15.0, fallback_btc_eur_rate=75_000.0)
    store.initialize()
    with pytest.raises(StateStoreError):
        store.x402_credit_topup(
            tx_hash="0x" + "61" * 32,
            payer=ADDR,
            paid_micro_usdc=100,
            amount_sats=500,
            credited_sats=600,
            received_sats=1000,
            payment_id="undercredited-v122",
            payment_hash="undercredited-hash",
            expires_at=int(time.time()) + 3600,
        )
    assert db_rows(tmp_path, "SELECT tx_hash FROM x402_payments") == []


def test_legacy_database_upgrade_adds_check_constraints(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy.db"
    with closing(sqlite3.connect(db_path)) as conn:
        conn.executescript(
            """
            CREATE TABLE prepaid_macaroons (
                payment_id TEXT PRIMARY KEY,
                payment_hash TEXT NOT NULL,
                amount_sats INTEGER NOT NULL CHECK (amount_sats > 0),
                balance_sats INTEGER NOT NULL,
                realized_credit_sats INTEGER NOT NULL DEFAULT 0,
                provider TEXT NOT NULL,
                created_at REAL NOT NULL,
                activated_at REAL NOT NULL,
                expires_at INTEGER
            );
            CREATE INDEX idx_prepaid_macaroons_payment_hash ON prepaid_macaroons(payment_hash);
            CREATE TABLE prepaid_holds (
                hold_id TEXT PRIMARY KEY,
                payment_id TEXT NOT NULL REFERENCES prepaid_macaroons(payment_id),
                amount_sats INTEGER NOT NULL CHECK (amount_sats > 0),
                endpoint TEXT NOT NULL,
                created_at REAL NOT NULL
            );
            CREATE INDEX idx_prepaid_holds_payment ON prepaid_holds(payment_id);
            CREATE TABLE x402_tx_reservations (
                tx_hash TEXT PRIMARY KEY,
                reservation_id TEXT NOT NULL,
                reserved_at REAL NOT NULL,
                expires_at REAL NOT NULL
            );
            CREATE INDEX idx_x402_tx_reservations_expiry ON x402_tx_reservations(expires_at);
            CREATE TABLE escrows (
                escrow_id TEXT PRIMARY KEY,
                client_payment_id TEXT NOT NULL,
                executor_payment_id TEXT,
                amount_sats INTEGER NOT NULL CHECK (amount_sats > 0),
                fee_sats INTEGER NOT NULL CHECK (fee_sats > 0),
                description TEXT NOT NULL,
                expected_sha256 TEXT,
                verifier_pubkey TEXT,
                verifier_token_hash TEXT,
                status TEXT NOT NULL,
                result TEXT,
                result_sha256 TEXT,
                created_at REAL NOT NULL,
                expires_at REAL NOT NULL,
                updated_at REAL NOT NULL
            );
            CREATE INDEX idx_escrows_status ON escrows(status, expires_at);
            INSERT INTO prepaid_macaroons VALUES (
                'legacy-pay', 'legacy-hash', 500, 500, 0, 'lightning_l402', 1.0, 1.0, 9999999999
            );
            INSERT INTO prepaid_holds VALUES ('legacy-hold', 'legacy-pay', 5, '/v1/extract-metadata', 1.0);
            INSERT INTO x402_tx_reservations VALUES ('0x' || 'aa' || '00', 'legacy-res', 1.0, 9999999999.0);
            INSERT INTO escrows VALUES (
                'legacy-escrow', 'legacy-pay', NULL, 50, 5, 'legacy escrow', NULL, NULL, NULL,
                'open', NULL, NULL, 1.0, 9999999999.0, 1.0
            );
            """
        )
        conn.commit()
    store = StateStore(db_path, 15.0, fallback_btc_eur_rate=75_000.0)
    store.initialize()
    with closing(sqlite3.connect(db_path)) as conn:
        expected_constraints = {
            "prepaid_macaroons": ("check (balance_sats >= 0)", "check (bonus_remaining_sats <= balance_sats)"),
            "prepaid_holds": ("check (status = 'held')",),
            "x402_tx_reservations": ("check (status in ('reserved', 'permanently_rejected'))",),
            "escrows": ("check (funded_sats >= 0)",),
        }
        for table, tokens in expected_constraints.items():
            sql = str(
                conn.execute(
                    "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?", (table,)
                ).fetchone()[0]
            ).lower()
            for token in tokens:
                assert token in sql, (table, token)
        assert conn.execute("SELECT COUNT(*) FROM prepaid_macaroons").fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM prepaid_holds").fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM x402_tx_reservations").fetchone()[0] == 1
        assert conn.execute("SELECT funded_sats FROM escrows").fetchone()[0] == 50
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
        for statement in (
            "UPDATE prepaid_macaroons SET balance_sats = -1",
            "UPDATE prepaid_macaroons SET bonus_remaining_sats = 501",
            "UPDATE prepaid_holds SET status = 'released'",
            "UPDATE x402_tx_reservations SET status = 'invalid'",
            "UPDATE escrows SET funded_sats = -1",
        ):
            with pytest.raises(sqlite3.IntegrityError):
                conn.execute(statement)
            conn.rollback()
        indexes = {
            row[0]
            for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'index'").fetchall()
        }
        assert {
            "idx_prepaid_macaroons_payment_hash",
            "idx_prepaid_holds_payment",
            "idx_x402_tx_reservations_expiry",
            "idx_escrows_status",
        } <= indexes


def test_compose_env_and_config_share_base_mainnet_rpc_url(tmp_path: Path) -> None:
    root = Path(__file__).resolve().parents[1]
    compose = (root / "docker-compose.yml").read_text(encoding="utf-8")
    env_example = (root / ".env.example").read_text(encoding="utf-8")
    config_source = (root / "app" / "config.py").read_text(encoding="utf-8")
    for text in (compose, env_example, config_source):
        assert "https://mainnet.base.org" in text
        assert "https://base.org" not in text
    assert "X402_BASE_RPC_URL: ${X402_BASE_RPC_URL:-https://mainnet.base.org}" in compose
    assert "X402_MIN_CONFIRMATIONS: ${X402_MIN_CONFIRMATIONS:-3}" in compose
    assert "X402_MIN_CONFIRMATIONS=3" in env_example
    settings = make_settings(tmp_path)
    assert settings.x402_min_confirmations == 3
    with pytest.raises(ValidationError):
        make_settings(tmp_path, x402_min_confirmations=0)
    with pytest.raises(ValidationError):
        make_settings(tmp_path, x402_min_confirmations=65)


def _watch_payload(
    watch_id: str,
    *,
    domain: str = "example.com",
    duration_days: int = 30,
    price_sats: int = 150,
) -> dict[str, Any]:
    return {
        "watch_id": watch_id,
        "read_token_hash": "hash-" + watch_id,
        "url": f"https://{domain}/",
        "domain": domain,
        "duration_days": duration_days,
        "price_sats": price_sats,
        "notify": "none",
        "webhook_url": "",
        "nostr_npub": "",
        "expires_at": time.time() + 10_000_000.0,
        "payment_rail": "lightning_l402",
    }


def test_watch_domain_cap_and_max_checks_budgets(tmp_path: Path) -> None:
    assert MAX_ACTIVE_WATCHES_PER_DOMAIN == 3
    store = StateStore(tmp_path / "api_state.db", 15.0, fallback_btc_eur_rate=75_000.0)
    store.initialize()
    first_ids = ["w_" + format(index, "016x") for index in range(4)]
    created = store.create_watch(_watch_payload(first_ids[0], duration_days=7, price_sats=50))
    assert created["max_checks"] == WATCH_MAX_CHECKS["7d"] == 28
    store.create_watch(_watch_payload(first_ids[1]))
    store.create_watch(_watch_payload(first_ids[2]))
    with pytest.raises(StateStoreError, match="watch_domain_limit_reached"):
        store.create_watch(_watch_payload(first_ids[3]))
    other = store.create_watch(
        _watch_payload("w_" + "f" * 16, domain="other.example", duration_days=30)
    )
    assert other["max_checks"] == WATCH_MAX_CHECKS["30d"] == 120
    rows = db_rows(tmp_path, "SELECT watch_id, max_checks FROM watches WHERE domain = 'example.com'")
    assert {row["watch_id"]: row["max_checks"] for row in rows} == {
        first_ids[0]: 28,
        first_ids[1]: 120,
        first_ids[2]: 120,
    }
    with closing(sqlite3.connect(tmp_path / "api_state.db")) as conn:
        conn.execute("UPDATE watches SET expires_at = 1 WHERE watch_id = ?", (first_ids[0],))
        conn.commit()
    store.create_watch(_watch_payload(first_ids[3]))
    expired = db_rows(
        tmp_path, "SELECT status FROM watches WHERE watch_id = ?", (first_ids[0],)
    )
    assert expired == [{"status": "expired"}]


def _record_watch_result(
    store: StateStore,
    tmp_path: Path,
    watch_id: str,
    *,
    checked_at: float,
    error: str = "",
    http_status: int | None = 200,
    content_sha256: str | None = "a" * 64,
) -> dict[str, Any]:
    row = db_rows(
        tmp_path,
        "SELECT last_content_sha256, last_status, last_tls_days FROM watches WHERE watch_id = ?",
        (watch_id,),
    )[0]
    return store.record_watch_check(
        watch_id=watch_id,
        checked_at=checked_at,
        next_check_at=checked_at + 60.0,
        http_status=http_status,
        content_sha256=content_sha256,
        tls_days_remaining=60,
        changed=False,
        error=error,
        expected_content_sha256=row["last_content_sha256"],
        expected_http_status=row["last_status"],
        expected_tls_days=row["last_tls_days"],
    )


def test_watch_max_checks_exhaustion_expires_permanently(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "api_state.db", 15.0, fallback_btc_eur_rate=75_000.0)
    store.initialize()
    watch_id = "w_" + "1" * 16
    store.create_watch(_watch_payload(watch_id, duration_days=7, price_sats=50))
    base = time.time()
    last: dict[str, Any] = {}
    for index in range(27):
        last = _record_watch_result(store, tmp_path, watch_id, checked_at=base + index)
        assert last["status"] == "active"
    exhausted = _record_watch_result(store, tmp_path, watch_id, checked_at=base + 27)
    assert exhausted["status"] == "expired"
    assert exhausted["checks_completed"] == 28
    row = db_rows(
        tmp_path,
        "SELECT status, checks_completed, max_checks FROM watches WHERE watch_id = ?",
        (watch_id,),
    )
    assert row == [{"status": "expired", "checks_completed": 28, "max_checks": 28}]
    assert store.due_watches(now=base + 10_000) == []
    late = _record_watch_result(store, tmp_path, watch_id, checked_at=base + 28)
    assert late.get("updated") is False
    assert db_rows(
        tmp_path, "SELECT status FROM watches WHERE watch_id = ?", (watch_id,)
    ) == [{"status": "expired"}]


def test_watch_circuit_breaker_suspends_after_five_consecutive_failures(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "api_state.db", 15.0, fallback_btc_eur_rate=75_000.0)
    store.initialize()
    watch_id = "w_" + "2" * 16
    store.create_watch(_watch_payload(watch_id))
    base = time.time()
    for index in range(5):
        last = _record_watch_result(
            store,
            tmp_path,
            watch_id,
            checked_at=base + index,
            error="upstream_timeout",
            http_status=None,
            content_sha256=None,
        )
    assert last["status"] == "suspended_failing"
    assert last["consecutive_failures"] == 5
    row = db_rows(
        tmp_path,
        "SELECT status, consecutive_failures FROM watches WHERE watch_id = ?",
        (watch_id,),
    )
    assert row == [{"status": "suspended_failing", "consecutive_failures": 5}]
    assert store.due_watches(now=base + 10_000) == []
    with closing(sqlite3.connect(tmp_path / "api_state.db")) as conn:
        conn.execute("UPDATE watches SET expires_at = 1 WHERE watch_id = ?", (watch_id,))
        conn.commit()
    assert store.expire_watches() == 1
    assert db_rows(
        tmp_path, "SELECT status FROM watches WHERE watch_id = ?", (watch_id,)
    ) == [{"status": "expired"}]

    reset_id = "w_" + "3" * 16
    store.create_watch(_watch_payload(reset_id, domain="reset.example"))
    for index in range(4):
        _record_watch_result(
            store,
            tmp_path,
            reset_id,
            checked_at=base + index,
            error="temporary",
            http_status=None,
            content_sha256=None,
        )
    recovered = _record_watch_result(store, tmp_path, reset_id, checked_at=base + 4)
    assert recovered["status"] == "active" and recovered["consecutive_failures"] == 0
    for index in range(5):
        last_reset = _record_watch_result(
            store,
            tmp_path,
            reset_id,
            checked_at=base + 5 + index,
            error="temporary",
            http_status=None,
            content_sha256=None,
        )
        if index < 4:
            assert last_reset["status"] == "active"
    assert last_reset["status"] == "suspended_failing"


def test_try_negative_cache_blocks_retries_and_rate_limits(tmp_path: Path) -> None:
    fetcher = FakeFetcher(error=RuntimeError("renderer crashed"))
    settings = make_settings(tmp_path, rate_limit_requests=1000)
    app = make_app(settings, fetcher=fetcher, auditor=FakeAuditor(), renderer=FakeRenderer())
    with TestClient(app) as client:
        first = client.get("/v1/try/clean-markdown")
        assert first.status_code == 503, first.text
        assert first.headers.get("retry-after") == "60"
        assert first.headers.get("x-try-cache") == "negative"
        assert len(fetcher.calls) == 1
        second = client.get("/v1/try/clean-markdown")
        assert second.status_code == 503
        assert second.headers.get("x-try-cache") == "negative"
        assert len(fetcher.calls) == 1
        for _ in range(13):
            allowed = client.get("/v1/try/clean-markdown")
            assert allowed.status_code == 503
        blocked = client.get("/v1/try/clean-markdown")
        assert blocked.status_code == 429, blocked.text
        assert blocked.json()["error"] == "rate_limit_exceeded"
        assert blocked.headers.get("retry-after")
        assert len(fetcher.calls) == 1


def test_try_stale_fallback_serves_previous_sample_with_cooldown(tmp_path: Path) -> None:
    fetcher = FakeFetcher()
    settings = make_settings(tmp_path, rate_limit_requests=1000)
    app = make_app(settings, fetcher=fetcher, auditor=FakeAuditor(), renderer=FakeRenderer())
    with TestClient(app) as client:
        warm = client.get("/v1/try/extract-metadata")
        assert warm.status_code == 200 and warm.json()["cached"] is False
        assert len(fetcher.calls) == 1
        with closing(sqlite3.connect(tmp_path / "api_state.db")) as conn:
            conn.execute(
                "UPDATE try_cache SET created_at = created_at - 90000 WHERE tool = 'extract-metadata'"
            )
            conn.commit()
        fetcher.error = RuntimeError("upstream down")
        stale = client.get("/v1/try/extract-metadata")
        assert stale.status_code == 200, stale.text
        assert stale.headers.get("x-try-cache") == "stale"
        assert stale.json()["cached"] is True and stale.json().get("stale") is True
        assert len(fetcher.calls) == 2
        cooldown = client.get("/v1/try/extract-metadata")
        assert cooldown.status_code == 200
        assert cooldown.headers.get("x-try-cache") == "stale"
        assert len(fetcher.calls) == 2


class _SlowX402Fetcher(FakeX402Fetcher):
    def __init__(self, delay: float = 0.25) -> None:
        super().__init__()
        self.delay = delay
        self.started = asyncio.Event()

    async def fetch(self, url: str, *, require_html: bool = True):
        self.started.set()
        await asyncio.sleep(self.delay)
        return await super().fetch(url, require_html=require_html)


def test_remote_mcp_abort_is_shielded_and_idempotent(tmp_path: Path) -> None:
    rate = 60_000.0
    fetcher = _SlowX402Fetcher()
    fetcher.logs = [usdc_log(ADDR, usdc_micro_for_sats(40, rate))]
    settings = make_settings(
        tmp_path,
        x402_receiving_address=ADDR,
        fallback_btc_usd_rate=rate,
        rate_limit_requests=1000,
        free_calls_per_window=0,
    )
    app = make_app(settings, fetcher=fetcher, auditor=FakeAuditor(), renderer=FakeRenderer())
    body = {
        "jsonrpc": "2.0",
        "id": 77,
        "method": "tools/call",
        "params": {"name": "extract_metadata", "arguments": {"url": "https://example.com"}},
    }
    headers = {
        "Accept": "application/json",
        "X-PAYMENT": "0x" + "41" * 32,
        "Idempotency-Key": "mcp-abort-key-1234",
    }

    async def scenario() -> tuple[Any, Any, list[int]]:
        await asyncio.to_thread(app.state.store.initialize)
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            first = asyncio.create_task(client.post("/mcp", json=body, headers=headers))
            await asyncio.wait_for(fetcher.started.wait(), timeout=2.0)
            first.cancel()
            with pytest.raises(asyncio.CancelledError):
                await first
            with closing(sqlite3.connect(tmp_path / "ephemeral.db")) as conn:
                pending_quota = conn.execute(
                    "SELECT COUNT(*) FROM paid_quota_reservations"
                ).fetchone()[0]
            assert pending_quota == 0
            assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM prepaid_holds") == [{"n": 0}]
            assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM x402_tx_reservations") == [{"n": 0}]
            assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM x402_payments") == [{"n": 1}]
            retry_headers = {key: value for key, value in headers.items() if key != "X-PAYMENT"}
            retry = await client.post("/mcp", json=body, headers=retry_headers)
            return retry, len(fetcher.calls), [len(fetcher.calls)]

    retry, calls_after_retry, call_marks = asyncio.run(scenario())
    assert calls_after_retry == 1 and call_marks == [1]
    assert retry.status_code == 200, retry.text
    assert retry.json()["result"]["isError"] is False
    assert retry.json()["result"]["structuredContent"]["title"]
    assert retry.headers.get("x-l402-receipt")
    assert retry.headers.get("x-l402-prepaid-token")
    assert retry.headers.get("x-l402-balance-remaining") == "35"
    assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM x402_payments") == [{"n": 1}]
    assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM mcp_idempotency") == [{"n": 1}]


def test_remote_mcp_pre_disconnect_returns_499_without_touching_hold(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = make_settings(tmp_path, rate_limit_requests=1000)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor(), renderer=FakeRenderer())
    body = {
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tools/call",
        "params": {"name": "extract_metadata", "arguments": {"url": "https://example.com"}},
    }
    with TestClient(app) as client:
        challenge, payment_id = prepaid_session(client, 100)

        async def _disconnected(self: Any) -> bool:
            return True

        monkeypatch.setattr(
            "starlette.requests.Request.is_disconnected", _disconnected
        )
        response = client.post(
            "/mcp",
            json=body,
            headers={**auth_headers(challenge), "Accept": "application/json"},
        )
        assert response.status_code == 499, response.text
        assert app.state.store.prepaid_balance(payment_id) == 100
        assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM prepaid_holds") == [{"n": 0}]
        assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM prepaid_charges") == [{"n": 0}]


def test_marketplace_fee_invariant_and_parallel_payouts_never_overdraw(tmp_path: Path) -> None:
    for price in (10, 25, 51, 100, 1234, 2000):
        fee, maker = marketplace_fee(price)
        assert fee == max(5, (price * 10 + 99) // 100)
        assert fee + maker == price
    store = StateStore(tmp_path / "api_state.db", 15.0, fallback_btc_eur_rate=75_000.0)
    store.initialize()
    assert store.marketplace_register(
        slug="bad-price",
        name="Bad Price",
        description="Invalid low price tool.",
        target_url="https://tool.example.com/api",
        price_sats=9,
        maker_token_hash="hash-bad",
    ).get("error") == "invalid_price"
    registered = store.marketplace_register(
        slug="demo-tool",
        name="Demo Tool",
        description="Parallel payout test tool.",
        target_url="https://tool.example.com/api",
        price_sats=2000,
        payout_lightning_address="maker@example.com",
        maker_token_hash="hash-demo",
    )
    assert registered["ok"] is True
    recorded = store.marketplace_record_call("demo-tool", 2000, payment_id="pay-demo-1")
    assert recorded["ok"] is True
    assert recorded["fee_sats"] == 200 and recorded["maker_sats"] == 1800
    calls = db_rows(tmp_path, "SELECT payment_id, tx_hash FROM marketplace_calls")
    assert calls == [{"payment_id": "pay-demo-1", "tx_hash": ""}]
    with ThreadPoolExecutor(max_workers=12) as pool:
        results = list(pool.map(lambda _: store.marketplace_request_payout("demo-tool"), range(12)))
    successes = [result for result in results if result.get("ok")]
    assert len(successes) == 1
    assert successes[0]["amount_sats"] == 1800
    earnings = store.marketplace_earnings("demo-tool")
    assert earnings is not None and earnings["available_sats"] == 0
    assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM marketplace_payouts") == [{"n": 1}]
    with closing(sqlite3.connect(tmp_path / "api_state.db")) as conn:
        schema = str(
            conn.execute(
                "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'marketplace_earnings'"
            ).fetchone()[0]
        ).lower()
        assert "check (available_sats >= 0)" in schema
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "UPDATE marketplace_earnings SET available_sats = -1 WHERE slug = 'demo-tool'"
            )
        conn.rollback()


class _PartialFailFetcher(FakeFetcher):
    def __init__(self, fail_fragments: tuple[str, ...]) -> None:
        super().__init__()
        self.fail_fragments = fail_fragments

    async def fetch(self, url: str, *, require_html: bool = True):
        self.calls.append({"url": url, "require_html": require_html})
        if any(fragment in url for fragment in self.fail_fragments):
            raise FetchError("simulated upstream failure")
        return await super().fetch(url, require_html=require_html)


def test_batch_partial_pro_rata_refund_and_all_failed_returns_502(tmp_path: Path) -> None:
    fetcher = _PartialFailFetcher(("https://example.com/fail",))
    settings = make_settings(tmp_path, rate_limit_requests=1000, free_calls_per_window=0)
    app = make_app(settings, fetcher=fetcher, auditor=FakeAuditor(), renderer=FakeRenderer())
    with TestClient(app) as client:
        challenge, payment_id = prepaid_session(client, 100)
        headers = auth_headers(challenge)
        partial = client.post(
            "/v1/batch-markdown",
            json={"urls": ["https://example.com/ok", "https://example.com/fail"]},
            headers=headers,
        )
        assert partial.status_code == 200, partial.text
        assert partial.json()["succeeded"] == 1 and partial.json()["total"] == 2
        assert partial.headers.get("x-l402-charged-sats") == "20"
        assert partial.headers.get("x-l402-fair-billing") == "partial_pro_rata"
        assert partial.headers.get("x-l402-balance-remaining") == "80"
        assert store_balance(tmp_path) == 80
        assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM prepaid_holds") == [{"n": 0}]
        failed = client.post(
            "/v1/batch-markdown",
            json={"urls": ["https://example.com/fail"]},
            headers=headers,
        )
        assert failed.status_code == 502, failed.text
        assert failed.headers.get("x-l402-charged-sats") == "0"
        assert failed.headers.get("x-l402-fair-billing") == "all_urls_failed"
        assert store_balance(tmp_path) == 80
        assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM prepaid_holds") == [{"n": 0}]
        charges = db_rows(
            tmp_path,
            "SELECT amount_sats FROM prepaid_charges WHERE payment_id = ?",
            (payment_id,),
        )
        assert charges == [{"amount_sats": 20}]


def test_fair_billing_parses_large_partial_responses() -> None:
    from app.catalog import BATCH_MARKDOWN_PATH, ENDPOINTS_BY_PATH
    from app.middleware_paid import _fair_billing

    payload = json.dumps(
        {"total": 2, "succeeded": 1, "results": [{"markdown": "x" * 300_000}]}
    ).encode("utf-8")
    spec = ENDPOINTS_BY_PATH[BATCH_MARKDOWN_PATH]
    assert _fair_billing(spec, payload) == (20, "partial_pro_rata", 20)


def store_balance(tmp_path: Path) -> int:
    rows = db_rows(tmp_path, "SELECT balance_sats FROM prepaid_macaroons LIMIT 1")
    return int(rows[0]["balance_sats"])


def test_pipeline_partial_research_refund_and_deep_dive_all_or_nothing(tmp_path: Path) -> None:
    fetcher = _PartialFailFetcher(("https://example.com/2",))
    settings = make_settings(tmp_path, rate_limit_requests=1000, free_calls_per_window=0)
    app = make_app(
        settings,
        fetcher=fetcher,
        auditor=FakeAuditor(),
        renderer=FakeRenderer(),
        search_service=FakeSearch(),
    )
    with TestClient(app) as client:
        challenge, payment_id = prepaid_session(client, 500)
        headers = auth_headers(challenge)
        brief = client.post(
            "/v1/pipeline",
            json={"mode": "research_brief", "query": "example domain"},
            headers=headers,
        )
        assert brief.status_code == 200, brief.text
        assert brief.json()["succeeded"] == 2 and brief.json()["source_count"] == 3
        assert brief.headers.get("x-l402-charged-sats") == "73"
        assert brief.headers.get("x-l402-fair-billing") == "partial_pro_rata"
        assert brief.headers.get("x-l402-balance-remaining") == "452"
        assert store_balance(tmp_path) == 452
        assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM prepaid_holds") == [{"n": 0}]
        charges = db_rows(
            tmp_path,
            "SELECT amount_sats FROM prepaid_charges WHERE payment_id = ?",
            (payment_id,),
        )
        assert charges == [{"amount_sats": 73}]

    failing_app = make_app(
        make_settings(tmp_path / "deep", rate_limit_requests=1000, free_calls_per_window=0),
        fetcher=FakeFetcher(),
        auditor=FakeAuditor(error=RuntimeError("dns down")),
        renderer=FakeRenderer(),
    )
    with TestClient(failing_app) as client:
        challenge, _payment_id = prepaid_session(client, 100)
        failed = client.post(
            "/v1/pipeline",
            json={"mode": "domain_deep_dive", "domain": "example.com"},
            headers=auth_headers(challenge),
        )
        assert failed.status_code == 502, failed.text
        assert failed.headers.get("x-l402-charged-sats") == "0"
        assert failed.headers.get("x-l402-fair-billing") == "all_parts_failed"
        assert store_balance(tmp_path / "deep") == 100
        assert db_rows(tmp_path / "deep", "SELECT COUNT(*) AS n FROM prepaid_holds") == [{"n": 0}]
        assert db_rows(tmp_path / "deep", "SELECT COUNT(*) AS n FROM prepaid_charges") == [{"n": 0}]

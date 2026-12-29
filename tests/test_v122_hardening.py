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

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.accounting import verify_accounting_invariant
from app.errors import StateStoreError
from app.state_store import StateStore
from app.x402 import X402_USDC_CONTRACT, usdc_micro_for_sats, verify_usdc_transfer
from test_suite import FakeAuditor, FakeFetcher, FakeRenderer, db_rows, make_app, make_settings
from test_v120_release import ADDR, usdc_log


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
    return make_settings(
        tmp_path,
        x402_receiving_address=ADDR,
        fallback_btc_usd_rate=rate,
        rate_limit_requests=10_000,
        free_calls_per_window=0,
        **overrides,
    )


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
    fetcher = BatchRpcFetcher(logs=[_transfer(micro=required)], receipt_block="0x10", latest_block="0x0f")
    zero = asyncio.run(
        verify_usdc_transfer(fetcher, settings, tx_hash, required_micro=required)
    )
    assert zero == {
        "ok": False,
        "error": "x402_tx_confirming",
        "confirmations": 0,
        "required_confirmations": 2,
    }
    fetcher.latest_block = "0x10"
    one = asyncio.run(
        verify_usdc_transfer(fetcher, settings, tx_hash, required_micro=required)
    )
    assert one == {
        "ok": False,
        "error": "x402_tx_confirming",
        "confirmations": 1,
        "required_confirmations": 2,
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
        assert body["confirmations"] == 1 and body["required_confirmations"] == 2
        assert db_rows(tmp_path / "app", "SELECT tx_hash FROM x402_tx_reservations") == []
        assert app_fetcher.rpc_calls == 1

        app_fetcher.latest_block = "0x11"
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
    assert "X402_MIN_CONFIRMATIONS: ${X402_MIN_CONFIRMATIONS:-2}" in compose
    assert "X402_MIN_CONFIRMATIONS=2" in env_example
    settings = make_settings(tmp_path)
    assert settings.x402_min_confirmations == 2
    with pytest.raises(ValidationError):
        make_settings(tmp_path, x402_min_confirmations=0)
    with pytest.raises(ValidationError):
        make_settings(tmp_path, x402_min_confirmations=65)

"""Batch C v1.2.2 regressions: EVM proof, replay/TTL, TOCTOU, guards and routes."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import re
import sqlite3
import struct
import time
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.catalog import (
    ESCROW_SUBMIT_PATH,
    REPORT_TTL_SECONDS,
    VAULT_DELETE_PATH,
    VAULT_GET_PATH,
    VAULT_PUT_PATH,
)
from app.config import APP_VERSION
from app.discovery import build_mcp_manifest
from app.errors import HostResolutionError
from app.http_guards import API_CSP, SECURITY_HEADERS
from app.marketplace import (
    MARKETPLACE_CALL_PREFIX,
    MARKETPLACE_REGISTER_PATH,
)
from app.middleware_helpers import _is_scripting_user_agent
from app.receipts import payment_proof_matches
from app.security import RawResponse
from app.state_store import StateStore
from app.x402 import (
    evm_address_from_public_key,
    keccak256,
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
    request_challenge,
)
from test_v120_release import ADDR, usdc_log
from test_v121_redteam import _nostr_identity

HIGH_INVOICE_LIMITS = {
    "max_open_invoices_per_ip": 100,
    "max_open_invoices_per_network": 100,
    "max_invoices_per_ip_per_hour": 1000,
    "unpaid_max_open_invoices_per_network": 100,
    "unpaid_max_invoices_per_network_per_hour": 1000,
    "max_open_invoices_per_prefix": 1000,
    "max_invoices_per_prefix_per_hour": 5000,
    "max_invoices_global_burst": 10_000,
    "max_invoices_global_per_hour": 10_000,
    "invoice_paying_reserve_percent": 0,
}

EVM_OWNER_ADDRESS = "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf"


def test_batch_c_pure_python_keccak_and_eip191_owner_proof() -> None:
    assert keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    assert keccak256(b"abc").hex() == "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
    key_one_public = bytes.fromhex(
        "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"
    )
    assert evm_address_from_public_key(key_one_public) == EVM_OWNER_ADDRESS
    assert evm_address_from_public_key(b"\x04" + key_one_public) == EVM_OWNER_ADDRESS

    tx_hash = "0x" + "a1" * 32
    record = {
        "ledger_anchored": True,
        "payment_rail": "x402_base_usdc",
        "tx_hash": tx_hash,
        "payer": EVM_OWNER_ADDRESS,
        "receipt_id": "rpt_0123456789abcdef",
        "agent_npub": "",
    }
    mismatched_json = json.dumps({"tx_hash": "0x" + "b2" * 32, "signature": "0x" + "00" * 65})
    missing_tx_json = json.dumps({"signature": "0x" + "00" * 65})
    for proof in (tx_hash, TEST_PREIMAGE, mismatched_json, missing_tx_json, "evm_sig:0x" + "00" * 65):
        assert payment_proof_matches(record, proof, l402_service=None) is False


def test_batch_c_replay_guard_ttl_digest_and_strict_vault_report_ttl(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "api_state.db", 15.0, fallback_btc_eur_rate=75_000.0)
    store.initialize()
    clock = [1_000_000.0]
    store._now = lambda: clock[0]  # type: ignore[method-assign]

    assert store.signature_replay_register(
        action="vault_put",
        pubkey="a" * 64,
        canonical_payload='{"note_id":"n1"}',
        signature="b" * 128,
    ) is True
    assert store.signature_replay_register(
        action="vault_put",
        pubkey="a" * 64,
        canonical_payload='{"note_id":"n1"}',
        signature="b" * 128,
    ) is False
    with closing(sqlite3.connect(str(tmp_path / "api_state.db"))) as conn:
        row = conn.execute(
            "SELECT digest, expires_at - created_at FROM signature_replay_guard"
        ).fetchone()
    assert row is not None and len(row[0]) == 64 and row[1] == pytest.approx(600.0)
    clock[0] += 600.0
    assert store.signature_replay_register(
        action="vault_put",
        pubkey="a" * 64,
        canonical_payload='{"note_id":"n1"}',
        signature="b" * 128,
    ) is True

    pubkey = "c" * 64
    put = store.vault_put(
        pubkey=pubkey,
        note_id="note-ttl",
        ciphertext="YQ==",
        alg="AES-256-GCM",
        content_sha256=hashlib.sha256(b"a").hexdigest(),
        size_bytes=1,
        ttl_seconds=60,
    )
    assert put["ok"] is True
    assert store.vault_get(pubkey, "note-ttl")["ok"] is True
    clock[0] += 60.0
    assert store.vault_get(pubkey, "note-ttl")["ok"] is False
    assert store.vault_delete(pubkey, "note-ttl") is False
    rewritten = store.vault_put(
        pubkey=pubkey,
        note_id="note-ttl",
        ciphertext="Yg==",
        alg="AES-256-GCM",
        content_sha256=hashlib.sha256(b"b").hexdigest(),
        size_bytes=1,
        ttl_seconds=60,
    )
    assert rewritten["ok"] is True and store.vault_get(pubkey, "note-ttl")["ok"] is True

    report_id = "rpt_" + "0123456789abcdef"
    report = {
        "report_id": report_id,
        "kind": "site_report",
        "target": "https://example.com",
        "score": 80,
        "content_sha256": "d" * 64,
        "fetched_at_utc": "2026-12-29T00:00:00Z",
    }
    assert store.store_public_report(report) is True
    assert store.get_public_report(report_id) is not None
    clock[0] += REPORT_TTL_SECONDS
    assert store.get_public_report(report_id) is None


def test_batch_c_escrow_and_vault_endpoints_expire_on_the_second(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, free_calls_per_window=0, rate_limit_requests=10_000, fallback_btc_eur_rate=100_000_000.0)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor(), renderer=FakeRenderer())
    with TestClient(app) as client:
        clock = [time.time()]
        store = app.state.store
        store._now = lambda: clock[0]  # type: ignore[method-assign]

        ch1 = request_challenge(client, "/v1/topup", {"amount_sats": 100})
        assert client.post("/v1/topup", json={"amount_sats": 100}, headers=auth_headers(ch1)).status_code == 200
        ch2 = request_challenge(client, "/v1/topup", {"amount_sats": 100})
        assert client.post("/v1/topup", json={"amount_sats": 100}, headers=auth_headers(ch2)).status_code == 200
        created = client.post(
            "/v1/escrow/create",
            json={"amount_sats": 20, "description": "exact second expiry", "verifier_token": "token-12345678", "ttl_seconds": 60},
            headers=auth_headers(ch1),
        )
        assert created.status_code == 200, created.text
        escrow_id = created.json()["escrow_id"]
        clock[0] += 60.0
        late = client.post(
            ESCROW_SUBMIT_PATH,
            json={"escrow_id": escrow_id, "result": "too late"},
            headers=auth_headers(ch2),
        )
        assert late.status_code == 410
        assert late.json()["error"] == "escrow_expired"

        pubkey_hex, _ = _nostr_identity(1234)
        import test_v119_features as tf

        secret = 1234
        note_id = "exact-ttl-note"
        ciphertext = base64.b64encode(b"secret note").decode("ascii")
        msg = f"satsforge-vault:v1:put:{pubkey_hex}:{note_id}:{hashlib.sha256(ciphertext.encode()).hexdigest()}"
        put_resp = paid_post(
            client,
            VAULT_PUT_PATH,
            {
                "pubkey": pubkey_hex,
                "note_id": note_id,
                "ciphertext": ciphertext,
                "alg": "AES-256-GCM",
                "ttl_seconds": 60,
                "signature": tf._sign_message(secret, msg),
            },
        )
        assert put_resp.status_code == 200, put_resp.text
        get_msg = f"satsforge-vault:v1:get:{pubkey_hex}:{note_id}"
        clock[0] += 60.0
        expired_get = client.post(
            VAULT_GET_PATH,
            json={"pubkey": pubkey_hex, "note_id": note_id, "signature": tf._sign_message(secret, get_msg)},
        )
        assert expired_get.status_code == 404
        delete_msg = f"satsforge-vault:v1:delete:{pubkey_hex}:{note_id}"
        expired_delete = client.post(
            VAULT_DELETE_PATH,
            json={"pubkey": pubkey_hex, "note_id": note_id, "signature": tf._sign_message(secret, delete_msg)},
        )
        assert expired_delete.status_code == 200 and expired_delete.json()["deleted"] is False


def test_batch_c_report_share_uses_144_bit_id_and_old_ids_still_work(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, free_calls_per_window=0, rate_limit_requests=1000)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor(), renderer=FakeRenderer())
    with TestClient(app) as client:
        shared = paid_post(client, "/v1/report/share", {"url": "https://example.com"})
        assert shared.status_code == 200, shared.text
        body = shared.json()
        report_id = body["report_id"]
        assert re.fullmatch(r"rpt_[A-Za-z0-9_-]{24}", report_id), report_id
        assert len(report_id) == 28
        assert client.get(f"/report/{report_id}").status_code == 200
        old = {**body, "report_id": "rpt_0123456789abcdef"}
        old.pop("report_url", None)
        assert app.state.store.store_public_report(old) is True
        assert client.get("/report/rpt_0123456789abcdef").status_code == 200
        assert client.get("/report/rpt_not-valid").status_code == 404


def test_batch_c_marketplace_revalidates_target_at_call_time_and_alias_is_paid(tmp_path: Path) -> None:
    class Resolver:
        def __init__(self) -> None:
            self.private_hosts: set[str] = set()

        async def resolve_public_ips(self, host: str, port: int = 443) -> list[str]:
            if host in self.private_hosts:
                raise HostResolutionError("private address")
            return ["93.184.216.34"]

    class Provider:
        def __init__(self) -> None:
            self.calls: list[dict[str, Any]] = []

        async def request_json(self, method: str, url: str, *, headers: Any = None, payload: Any = None) -> RawResponse:
            self.calls.append({"method": method, "url": url, "payload": payload})
            return RawResponse(status=200, headers={"Content-Type": "application/json"}, body=b'{"ok":true}', url=url)

        async def close(self) -> None:
            return None

    resolver = Resolver()
    provider = Provider()
    app = make_app(
        make_settings(tmp_path, free_calls_per_window=999),
        fetcher=FakeFetcher(),
        auditor=FakeAuditor(),
        renderer=FakeRenderer(),
        marketplace_fetcher=provider,
        marketplace_resolver=resolver,
    )
    with TestClient(app) as client:
        payload = {
            "slug": "reval-tool",
            "name": "Reval Tool",
            "description": "Echoes JSON payloads for TOCTOU checks.",
            "target_url": "https://tool.example.com/api",
            "price_sats": 25,
            "payout_macaroon_key": "maker-secret-key-1234",
            "payout_lightning_address": "maker@example.com",
        }
        assert paid_post(client, MARKETPLACE_REGISTER_PATH, payload).status_code == 200
        alias = client.post("/v1/marketplace/reval-tool", json={"x": 1}, headers={"User-Agent": "Mozilla/5.0 Firefox/128.0"})
        assert alias.status_code == 402
        resolver.private_hosts.add("tool.example.com")
        blocked = paid_post(client, f"{MARKETPLACE_CALL_PREFIX}/reval-tool", {"x": 1})
        assert blocked.status_code == 502
        assert provider.calls == []


def test_batch_c_scripting_user_agents_get_402_missing_authorization(tmp_path: Path) -> None:
    markers = (
        "curl/8.0",
        "python-requests/2.32",
        "python-httpx/0.27",
        "httpx/0.27",
        "aiohttp/3.9",
        "python-urllib/3.12",
        "urllib3/2.2",
        "node-fetch/3",
        "undici/6",
        "axios/1.6",
        "got/14",
        "superagent/9",
        "okhttp/4",
        "java/17",
        "apache-httpclient/5",
        "ruby/3.3",
        "php/8.3",
        "guzzlehttp/7",
        "perl/5.38",
        "libwww-perl/6",
        "powershell/7",
        "invoke-webrequest/1",
        "scrapy/2.11",
        "HeadlessChrome/120",
        "phantomjs/2",
        "playwright/1.40",
        "puppeteer/21",
        "selenium/4",
        "",
    )
    for marker in markers:
        assert _is_scripting_user_agent(marker) is True, marker
    assert _is_scripting_user_agent("Mozilla/5.0 (compatible; SealKeeperBot/1.0)") is False
    settings = make_free_settings(
        tmp_path,
        free_calls_per_window=20,
        free_domain_hourly_limit=0,
        rate_limit_requests=1000,
        **HIGH_INVOICE_LIMITS,
    )
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor(), renderer=FakeRenderer())
    with TestClient(app) as client:
        response = client.post(
            "/v1/extract-metadata",
            json={"url": "https://example.com"},
            headers={"User-Agent": "node-fetch/3.3"},
        )
        assert response.status_code == 402
        assert response.json()["reason"] == "missing_authorization"


def test_batch_c_x402_fallback_rpc_on_network_and_5xx(tmp_path: Path) -> None:
    rate = 60_000.0
    required = usdc_micro_for_sats(5, rate)
    tx_hash = "0x" + "e1" * 32

    class Fetcher:
        def __init__(self, mode: str) -> None:
            self.mode = mode
            self.calls: list[str] = []

        async def request_json(self, method: str, url: str, *, headers: Any = None, payload: Any = None) -> Any:
            self.calls.append(url)
            if url == "https://primary.example/rpc":
                if self.mode == "network":
                    raise RuntimeError("primary down")
                return SimpleNamespace(status_code=503, body=b"", headers={})
            batch = [
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {
                        "status": "0x1",
                        "logs": [usdc_log(ADDR, required)],
                        "blockNumber": "0x10",
                        "blockHash": "0x" + "9c" * 32,
                        "transactionHash": tx_hash,
                    },
                },
                {"jsonrpc": "2.0", "id": 2, "result": "0x20"},
            ]
            return SimpleNamespace(
                status_code=200,
                body=json.dumps(batch).encode("utf-8"),
                headers={"content-type": "application/json"},
            )

    for mode in ("network", "5xx"):
        fetcher = Fetcher(mode)
        settings = make_settings(
            tmp_path / mode,
            x402_receiving_address=ADDR,
            fallback_btc_usd_rate=rate,
            x402_base_rpc_url="https://primary.example/rpc",
            x402_base_rpc_fallback_url="https://fallback.example/rpc",
        )
        result = asyncio.run(verify_usdc_transfer(fetcher, settings, tx_hash, required_micro=required))
        assert result["ok"] is True
        assert fetcher.calls == ["https://primary.example/rpc", "https://fallback.example/rpc"]


def test_batch_c_honeypot_headers_routes_health_and_apple_icon(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, public_base_url="https://api.example.test")
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor(), renderer=FakeRenderer())
    with TestClient(app, base_url="https://testserver") as client:
        trap = client.get("/.env")
        assert trap.status_code == 404
        for name, value in SECURITY_HEADERS.items():
            assert trap.headers.get(name) == value, name
        assert trap.headers["content-security-policy"] == API_CSP
        assert "no-store" in trap.headers["cache-control"]
        assert trap.headers["strict-transport-security"].startswith("max-age=")
        assert "x-powered-by" not in trap.headers

        health = client.get("/health")
        healthz = client.get("/healthz")
        assert health.status_code == healthz.status_code == 200
        assert health.json()["version"] == healthz.json()["version"] == APP_VERSION

        for path in ("/submit", "/submit-tool"):
            redirect = client.get(path, follow_redirects=False)
            assert redirect.status_code == 307
            assert redirect.headers["location"].startswith("/app")
            assert "marketplace" in redirect.headers["location"]

        for path in ("/apple-touch-icon.png", "/apple-touch-icon-precomposed.png"):
            icon = client.get(path)
            assert icon.status_code == 200
            assert icon.headers["content-type"].startswith("image/png")
            raw = icon.content
            assert raw.startswith(b"\x89PNG\r\n\x1a\n")
            width, height = struct.unpack(">II", raw[16:24])
            assert (width, height) == (180, 180)

    http_settings = make_settings(tmp_path / "http", public_base_url="http://api.example.test")
    http_app = make_app(http_settings, fetcher=FakeFetcher(), auditor=FakeAuditor(), renderer=FakeRenderer())
    with TestClient(http_app, base_url="https://testserver") as client:
        secure_trap = client.get("/.env")
        assert secure_trap.status_code == 404
        assert "strict-transport-security" in secure_trap.headers


def test_batch_c_remote_mcp_forwards_agent_npub(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, free_calls_per_window=0, rate_limit_requests=10_000)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor(), renderer=FakeRenderer())
    _, npub = _nostr_identity(1401)
    with TestClient(app) as client:
        challenge = request_challenge(client, "/v1/topup", {"amount_sats": 100})
        activated = client.post("/v1/topup", json={"amount_sats": 100}, headers=auth_headers(challenge))
        assert activated.status_code == 200, activated.text
        headers = {**auth_headers(challenge), "X-Agent-Npub": npub, "User-Agent": "SealKeeperBot/1.0"}
        response = client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "extract_metadata", "arguments": {"url": "https://example.com"}},
            },
            headers=headers,
        )
        assert response.status_code == 200, response.text
        assert response.json()["result"]["isError"] is False
    rows = db_rows(tmp_path, "SELECT agent_npub FROM receipts")
    assert any(row["agent_npub"] == npub for row in rows)


def test_batch_c_a2a_agent_card_default_examples_return_200(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, free_calls_per_window=0, rate_limit_requests=10_000)
    app = make_app(
        settings,
        fetcher=FakeFetcher(),
        auditor=FakeAuditor(),
        renderer=FakeRenderer(),
    )
    with TestClient(app) as client:
        card = client.get("/.well-known/agent.json").json()
        challenge = request_challenge(client, "/v1/topup", {"amount_sats": 5000})
        activated = client.post("/v1/topup", json={"amount_sats": 5000}, headers=auth_headers(challenge))
        assert activated.status_code == 200, activated.text
        headers = {**auth_headers(challenge), "User-Agent": "SealKeeperBot/1.0"}
        for skill in card["skills"]:
            example = json.loads(skill["examples"][0])
            envelope = {
                "jsonrpc": "2.0",
                "id": f"batch-c-{skill['id']}",
                "method": "message/send",
                "params": {
                    "message": {
                        "kind": "message",
                        "role": "user",
                        "messageId": "m",
                        "contextId": "c",
                        "parts": [{"kind": "data", "data": example}],
                    }
                },
            }
            response = client.post("/a2a", json=envelope, headers=headers)
            if skill["id"] == "attestation_diff":
                # The default example references a placeholder baseline id that is not in the ledger.
                assert response.status_code == 404, (skill["id"], response.status_code, response.text)
                assert "attestation_not_found" in response.text
            else:
                assert response.status_code == 200, (skill["id"], response.status_code, response.text)
        for tool in card.get("free_tools", []):
            name = tool["name"]
            example = dict(tool.get("input_example") or {})
            example.setdefault("tool", name)
            envelope = {
                "jsonrpc": "2.0",
                "id": f"batch-c-free-{name}",
                "method": "message/send",
                "params": {
                    "message": {
                        "kind": "message",
                        "role": "user",
                        "messageId": "m",
                        "contextId": "c",
                        "parts": [{"kind": "data", "data": example}],
                    }
                },
            }
            response = client.post("/a2a", json=envelope, headers=headers)
            if name == "attestation_verify":
                # The default example references a placeholder attestation id that is not in the ledger.
                assert response.status_code == 404, (name, response.status_code, response.text)
                assert "attestation_not_found" in response.text
            else:
                assert response.status_code == 200, (name, response.status_code, response.text)


def test_batch_c_readme_workflow_manifest_and_verify_live_sync(tmp_path: Path) -> None:
    root = Path(__file__).resolve().parents[1]
    readme = (root / "README.md").read_text(encoding="utf-8")
    assert len(readme.splitlines()) < 200
    assert readme.splitlines()[1] == "mcp-name: io.github.satsforge-labs/satsforge-l402-api"
    assert "1.2.3" in (root / "pyproject.toml").read_text(encoding="utf-8")
    server = json.loads((root / "server.json").read_text(encoding="utf-8"))
    assert server["version"] == "1.2.3"
    assert server["packages"][0]["version"] == "1.2.3"
    release = (root / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    assert "tags:" in release and "'v*'" in release
    assert "contents: write" in release
    assert "generate_release_notes: true" in release
    assert re.search(r"uses:\s+\S+@[0-9a-f]{40}\b", release)
    verify = (root / "scripts" / "verify_live.py").read_text(encoding="utf-8")
    assert "from app.config import APP_VERSION as EXPECTED_VERSION" in verify
    assert "1.2.3" not in verify

    manifest = build_mcp_manifest(make_settings(tmp_path))
    tools = {tool["name"]: tool for tool in (*manifest["tools"], *manifest["free_tools"])}
    for name in (
        "escrow_verify",
        "vault_delete",
        "vault_get",
        "agent_reputation",
        "fix_contribute",
        "fix_lookup",
        "webhook_box",
        "escrow_submit",
    ):
        tool = tools[name]
        assert len(tool["description"]) >= 80, name
        schema = tool["input_schema"]
        assert schema.get("description"), name
        for prop_name, prop in (schema.get("properties") or {}).items():
            assert prop.get("description"), (name, prop_name)


def test_batch_c_verify_live_accepts_actual_discovery_shape(tmp_path: Path) -> None:
    import importlib.util

    script_path = Path(__file__).resolve().parents[1] / "scripts" / "verify_live.py"
    spec = importlib.util.spec_from_file_location("batch_c_verify_live", script_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    settings = make_settings(tmp_path, x402_receiving_address="0x" + "ab" * 20)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor(), renderer=FakeRenderer())

    class _LocalClient:
        base_url = "https://api.example.test"

        def __init__(self, test_client: TestClient) -> None:
            self._client = test_client

        def request(self, path: str, *, method: str = "GET", accept: str = "application/json", json_body: Any | None = None):
            response = self._client.request(
                method, path, headers={"Accept": accept}, json=json_body
            )
            return response.status_code, {key.lower(): value for key, value in response.headers.items()}, response.content

        def json(self, path: str) -> Any:
            status, _headers, body = self.request(path)
            assert status == 200, (path, status)
            return json.loads(body.decode("utf-8"))

        def text(self, path: str, *, accept: str = "text/plain") -> tuple[str, dict[str, str]]:
            status, headers, body = self.request(path, accept=accept)
            assert status == 200, (path, status)
            return body.decode("utf-8", errors="replace"), headers

    with TestClient(app) as client:
        adapter = _LocalClient(client)
        module.check_seo(adapter)
        module.check_discovery(adapter)
        module.check_try(adapter)
        module.check_honeypot(adapter)

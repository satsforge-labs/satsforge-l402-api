"""Cross-cutting security invariants: ledger rekey, malicious input, CSP, proxy, SSRF, renderer."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import sqlite3
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

import app.renderer_service as renderer_service
import app.seccomp as seccomp
from app.http_guards import get_client_ip
from app.ledger import drop_integrity_triggers
from app.receipts import RECEIPT_HEADER
from app.renderer_auth import HEADER_NONCE, HEADER_SIGNATURE, HEADER_TIMESTAMP, sign_render_request
from app.renderer_service import RENDERER_TOKEN_HEADER, RendererSettings, create_renderer_app
from app.security import is_ip_blocked
from app.state_store import StateStore, StateStoreError
from test_suite import (
    FakeAuditor,
    FakeFetcher,
    FakeRenderer,
    TEST_SECRET,
    auth_headers,
    clear_invalid_requests,
    db_rows,
    make_app,
    make_settings,
    paid_post,
    request_challenge,
)


def test_rekey_ledger_is_idempotent_and_receipts_stay_anchored(tmp_path: Path) -> None:
    new_secret = "rekey-primary-secret-0123456789abcdef"
    settings = make_settings(tmp_path, rate_limit_requests=1000)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        response = paid_post(client, "/v1/extract-metadata", {"url": "https://example.com/article"})
        assert response.status_code == 200
        token = response.headers[RECEIPT_HEADER.lower()]
        head = token.split(".", 1)[0]
        padded = head + "=" * (-len(head) % 4)
        receipt_id = json.loads(base64.urlsafe_b64decode(padded))["receipt_id"]

    store = StateStore(
        tmp_path / "api_state.db",
        ledger_hmac_key=new_secret,
        ledger_previous_hmac_keys=(TEST_SECRET,),
    )
    store.initialize()
    assert store.verify_audit_chain() is True
    first = store.rekey_ledger()
    assert first["rows"] == 1 and len(first["key_id"]) == 16
    hashes_after_first = db_rows(tmp_path, "SELECT id, row_hash FROM ledger_events ORDER BY id")
    second = store.rekey_ledger()
    assert second["rows"] == 1 and second["key_id"] == first["key_id"]
    assert second["last_hash"] == first["last_hash"]
    hashes_after_second = db_rows(tmp_path, "SELECT id, row_hash FROM ledger_events ORDER BY id")
    assert hashes_after_second == hashes_after_first
    assert store.verify_audit_chain() is True
    lookup = store.receipt_lookup(receipt_id)
    assert lookup is not None and lookup["ledger_anchored"] is True
    assert lookup["endpoint"] == "/v1/extract-metadata" and lookup["sats_charged"] == 5
    # No false tamper events were recorded during either rekey.
    assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM integrity_events") == [{"n": 0}]
    store.close()

    strict = StateStore(tmp_path / "api_state.db", ledger_hmac_key=new_secret)
    assert strict.verify_audit_chain() is True
    strict.close()


def _paid_receipt_token(directory: Path) -> str:
    directory.mkdir(parents=True, exist_ok=True)
    settings = make_settings(directory, rate_limit_requests=1000)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        response = paid_post(client, "/v1/extract-metadata", {"url": "https://example.com/article"})
        assert response.status_code == 200
        return response.headers[RECEIPT_HEADER.lower()]


def test_ledger_tamper_fails_closed_for_audit_and_receipt_lookup(tmp_path: Path) -> None:
    token = _paid_receipt_token(tmp_path / "sats-tamper")
    conn = sqlite3.connect(str(tmp_path / "sats-tamper" / "api_state.db"))
    drop_integrity_triggers(conn)
    conn.execute("UPDATE ledger_events SET sats = 99999 WHERE id = 1")
    conn.commit()
    conn.close()

    directory = tmp_path / "sats-tamper"
    app = make_app(make_settings(directory, rate_limit_requests=1000), fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        result = client.post("/v1/verify-receipt", json={"receipt": token})
        assert result.status_code == 400
        assert _strip_agent_fields(result.json()) == {"error": "invalid_receipt", "message": "The receipt is invalid or unknown."}
    assert app.state.store.verify_audit_chain() is False


def test_verify_receipt_fails_closed_on_row_hash_and_corrupt_rows(tmp_path: Path) -> None:
    # Row-hash tampering must not report ledger_anchored even when the receipt row itself is intact.
    token = _paid_receipt_token(tmp_path / "row-hash")
    conn = sqlite3.connect(str(tmp_path / "row-hash" / "api_state.db"))
    drop_integrity_triggers(conn)
    conn.execute("UPDATE ledger_events SET row_hash = ? WHERE id = 1", ("f" * 64,))
    conn.commit()
    conn.close()
    directory = tmp_path / "row-hash"
    app = make_app(make_settings(directory, rate_limit_requests=1000), fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        result = client.post("/v1/verify-receipt", json={"receipt": token})
        assert result.status_code == 400
        assert _strip_agent_fields(result.json()) == {"error": "invalid_receipt", "message": "The receipt is invalid or unknown."}
    assert app.state.store.verify_audit_chain() is False

    # Non-ASCII or malformed stored receipt fields must return the uniform 400, never a 500.
    corrupt_token = _paid_receipt_token(tmp_path / "corrupt-fields")
    conn = sqlite3.connect(str(tmp_path / "corrupt-fields" / "api_state.db"))
    conn.execute("UPDATE receipts SET response_sha256 = '\u00e9', endpoint = '\u00e9'")
    conn.commit()
    conn.close()
    corrupt_dir = tmp_path / "corrupt-fields"
    corrupt_app = make_app(
        make_settings(corrupt_dir, rate_limit_requests=1000), fetcher=FakeFetcher(), auditor=FakeAuditor()
    )
    with TestClient(corrupt_app, raise_server_exceptions=False) as client:
        result = client.post("/v1/verify-receipt", json={"receipt": corrupt_token})
        assert result.status_code == 400
        assert _strip_agent_fields(result.json()) == {"error": "invalid_receipt", "message": "The receipt is invalid or unknown."}

    typed_token = _paid_receipt_token(tmp_path / "bad-sats")
    conn = sqlite3.connect(str(tmp_path / "bad-sats" / "api_state.db"))
    conn.execute("UPDATE receipts SET sats_charged = 'not-a-number'")
    conn.commit()
    conn.close()
    typed_dir = tmp_path / "bad-sats"
    typed_app = make_app(
        make_settings(typed_dir, rate_limit_requests=1000), fetcher=FakeFetcher(), auditor=FakeAuditor()
    )
    with TestClient(typed_app, raise_server_exceptions=False) as client:
        result = client.post("/v1/verify-receipt", json={"receipt": typed_token})
        assert result.status_code == 400
        assert _strip_agent_fields(result.json()) == {"error": "invalid_receipt", "message": "The receipt is invalid or unknown."}


def test_verify_receipt_returns_503_when_state_store_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = make_settings(tmp_path, rate_limit_requests=1000)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        response = paid_post(client, "/v1/extract-metadata", {"url": "https://example.com/article"})
        token = response.headers[RECEIPT_HEADER.lower()]

        def failing_lookup(receipt_id: str) -> Any:
            raise StateStoreError("state database offline")

        monkeypatch.setattr(app.state.store, "receipt_lookup", failing_lookup)
        result = client.post("/v1/verify-receipt", json={"receipt": token})
        assert result.status_code == 503
        assert result.json()["error"] == "state_unavailable"
        assert result.headers["retry-after"] == "5"


def test_malicious_inputs_never_trigger_500(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, rate_limit_requests=1000, trust_proxy_headers=True)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    deep: Any = "x"
    for _ in range(80):
        deep = {"a": deep}
    with TestClient(app, raise_server_exceptions=False) as client:
        # Activate the 5,000-sat bundle so paid endpoint fuzz payloads reach schema validation.
        topup = request_challenge(client, "/v1/topup", {"amount_sats": 5000})
        activated = client.post("/v1/topup", json={"amount_sats": 5000}, headers=auth_headers(topup))
        assert activated.status_code == 200, activated.text
        paid_auth = auth_headers(topup)
        paid_paths = {
            "/v1/extract-metadata",
            "/v1/dns-ssl-audit",
            "/v1/web-search",
            "/v1/clean-markdown",
            "/v1/render-extract",
        }
        requests: list[tuple[str, dict[str, Any]]] = [
            ("/v1/extract-metadata", {"json": {"url": "https://example.com/\u0000bad"}}),
            ("/v1/extract-metadata", {"json": {"url": "https://example.com/" + "\U0001f600" * 4000}}),
            ("/v1/extract-metadata", {"json": {"url": "https://exa\u202emple.com/x"}}),
            ("/v1/extract-metadata", {"content": b"\xff\xfe{\x00}", "headers": {"Content-Type": "application/json"}}),
            ("/v1/extract-metadata", {"content": b'{"url":"https://example.com/\\ud800"}', "headers": {"Content-Type": "application/json"}}),
            ("/v1/extract-metadata", {"content": b"[" * 5000, "headers": {"Content-Type": "application/json"}}),
            ("/v1/extract-metadata", {"json": deep}),
            ("/v1/extract-metadata", {"json": ["https://example.com"]}),
            ("/v1/dns-ssl-audit", {"json": {"domain": "a" * 5000 + ".com"}}),
            ("/v1/dns-ssl-audit", {"json": {"domain": "\u0000\u202e"}}),
            ("/v1/web-search", {"json": {"query": "x" * 10_000 + "\u0000"}}),
            ("/v1/clean-markdown", {"json": {"url": "file:///etc/passwd"}}),
            ("/v1/clean-markdown", {"content": b'{"url":"https://example.com/\\ud800"}', "headers": {"Content-Type": "application/json"}}),
            ("/v1/render-extract", {"json": {"url": "https://example.com", "selectors": deep}}),
            ("/v1/topup", {"json": {"amount_sats": "9" * 400}}),
            ("/v1/topup", {"json": {"amount_sats": True}}),
            ("/v1/verify-receipt", {"json": {"receipt": "\u0000.\u0000"}}),
            ("/v1/verify-receipt", {"json": {"receipt": "A" * 3000 + ".B"}}),
            ("/v1/verify-receipt", {"content": b"[" * 4000, "headers": {"Content-Type": "application/json"}}),
            ("/v1/verify-receipt", {"content": b"\xff\xfe", "headers": {"Content-Type": "application/json"}}),
            ("/v1/verify-receipt", {"content": b'{"receipt":"\\ud800.a"}', "headers": {"Content-Type": "application/json"}}),
            ("/v1/verify-receipt", {"json": {"receipt": {"nested": deep}}}),
            ("/a2a", {"json": {"jsonrpc": "2.0", "id": 1, "method": "message/send", "params": {"message": deep}}}),
        ]
        for index, (path, kwargs) in enumerate(requests):
            clear_invalid_requests(tmp_path)
            request_kwargs = dict(kwargs)
            extra_headers = request_kwargs.pop("headers", {})
            headers = {
                "User-Agent": f"malformed-probe-{index}/1.0",
                "X-Forwarded-For": "not-an-ip",
                **extra_headers,
            }
            if path in paid_paths:
                headers.update(paid_auth)
            response = client.post(path, headers=headers, **request_kwargs)
            assert response.status_code < 500, (path, index, response.status_code, response.text[:200])
            if path in paid_paths:
                assert response.status_code in (400, 422), (path, index, response.status_code, response.text[:200])
        assert app.state.store.total_sats == 5000
        weird_headers = {
            "Authorization": "L402 " + "A" * 8000 + ":" + "B" * 8000,
            "X-Forwarded-For": "127.0.0.1, not-an-ip, " + "999.999.999.999" * 50,
            "User-Agent": "SatFetch/1.0 (" + ";" * 300,
            "Accept": "application/json" + ";q=" + "9" * 200,
            RECEIPT_HEADER: "x." * 500,
        }
        response = client.post(
            "/v1/extract-metadata",
            json={"url": "https://example.com/article"},
            headers=weird_headers,
        )
        assert response.status_code in (401, 402, 422, 429), response.status_code
        assert client.get("/v1/verify-receipt").status_code in (404, 405)
        assert client.get("/does-not-exist").status_code == 404


def test_page_csp_hashes_match_inline_scripts_and_api_csp_is_locked_down(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        for path in ("/topup", "/playground"):
            page = client.get(path)
            assert page.status_code == 200, path
            csp = page.headers["content-security-policy"]
            assert csp.startswith("default-src 'none'")
            plain_scripts = re.findall(r"<script>(.*?)</script>", page.text, re.DOTALL)
            assert len(plain_scripts) == 1, path
            all_blocks = re.findall(r"<script[^>]*>(.*?)</script>", page.text, re.DOTALL | re.IGNORECASE)
            assert len(all_blocks) == (7 if path == "/topup" else 6), path
            for block in all_blocks:
                digest = base64.b64encode(hashlib.sha256(block.encode("utf-8")).digest()).decode("ascii")
                assert f"'sha256-{digest}'" in csp, path
            assert "unsafe-inline" not in csp.split("script-src ", 1)[1].split(";", 1)[0]
            assert "<iframe" not in page.text and "onerror=" not in page.text and "onclick=" not in page.text

        badge = client.get("/badge/sustainability.svg")
        assert badge.status_code == 200
        assert badge.headers["content-type"].startswith("image/svg+xml")
        assert "<script" not in badge.text.lower()
        assert badge.headers["content-security-policy"].startswith("default-src 'none'")

        api = client.post("/v1/verify-receipt", json={"receipt": "a.b"})
        assert api.status_code == 400
        assert api.headers["content-security-policy"].startswith("default-src 'none'")
        assert api.headers["x-content-type-options"] == "nosniff"
        assert api.headers["cache-control"] == "no-store"


def test_proxy_trust_ignores_untrusted_forwarded_headers() -> None:
    def scope(peer: str, forwarded: str | None = None) -> dict[str, Any]:
        data: dict[str, Any] = {"type": "http", "client": (peer, 12345), "headers": []}
        if forwarded is not None:
            data["headers"].append((b"x-forwarded-for", forwarded.encode("ascii")))
        return data

    spoofed = scope("203.0.113.9", "1.2.3.4")
    assert get_client_ip(spoofed, False) == "203.0.113.9"
    assert get_client_ip(spoofed, True, trusted_proxy_ips="127.0.0.1") == "203.0.113.9"
    trusted = scope("127.0.0.1", "1.2.3.4, 198.51.100.7")
    assert get_client_ip(trusted, True, trusted_proxy_ips="127.0.0.1") == "198.51.100.7"
    assert get_client_ip(trusted, True, trusted_proxy_ips="10.0.0.1") == "127.0.0.1"
    bad = scope("127.0.0.1", "999.999.999.999")
    assert get_client_ip(bad, True, trusted_proxy_ips="127.0.0.1") == "127.0.0.1"
    ipv6_peer = scope("2001:db8:1:2::5", "not-an-ip")
    ipv6_bucket = get_client_ip(ipv6_peer, True, trusted_proxy_ips="127.0.0.1")
    assert ipv6_bucket.endswith("/48") and ipv6_bucket.startswith("2001:db8:1")


def test_nat64_6to4_teredo_and_mapped_addresses_are_blocked() -> None:
    for blocked in (
        "127.0.0.1",
        "10.0.0.1",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "::1",
        "fe80::1",
        "fc00::1",
        "64:ff9b::7f00:1",
        "64:ff9b:1::7f00:1",
        "::ffff:127.0.0.1",
        "2002:7f00:1::1",
        "2001:0:4136:e378:8000:63bf:3fff:fdd2",
    ):
        assert is_ip_blocked(blocked) is True, blocked
    assert is_ip_blocked("93.184.216.34") is False
    assert is_ip_blocked("2606:4700:4700::1111") is False


def test_renderer_nonce_cache_is_bounded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(renderer_service, "MAX_PENDING_NONCES", 2)
    now = 1_800_000_000.0
    settings = RendererSettings(
        _env_file=None,
        renderer_internal_token=SecretStr("sidecar-bound-token"),
    )
    app = create_renderer_app(settings, renderer=FakeRenderer(), clock=lambda: now)
    body = b'{"url":"https://example.com/page"}'
    ts = str(int(now))

    def post(client: TestClient, nonce: str) -> Any:
        signature = sign_render_request("sidecar-bound-token", ts, nonce, body)
        return client.post(
            "/internal/render",
            content=body,
            headers={
                RENDERER_TOKEN_HEADER: "sidecar-bound-token",
                "Content-Type": "application/json",
                HEADER_TIMESTAMP: ts,
                HEADER_NONCE: nonce,
                HEADER_SIGNATURE: signature,
            },
        )

    with TestClient(app) as client:
        assert post(client, "nonce-00000001").status_code == 200
        assert post(client, "nonce-00000002").status_code == 200
        # Cache is full: the third nonce evicts the oldest entry instead of growing without bound.
        assert post(client, "nonce-00000003").status_code == 200
        assert post(client, "nonce-00000003").status_code == 401
        assert post(client, "nonce-00000002").status_code == 401
        assert post(client, "nonce-00000001").status_code == 200


def test_seccomp_profile_blocks_namespaces_tiocsti_and_prctl() -> None:
    profile = seccomp.load_profile()
    assert seccomp.validate_profile(profile) == []
    assert seccomp.TIOCSTI == 0x5412
    assert seccomp.CLONE_NEWTIME == 0x80


def test_topup_activation_requires_valid_payment_before_receipt(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, rate_limit_requests=1000)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        challenge = request_challenge(client, "/v1/topup", {"amount_sats": 5000})
        wrong = client.post(
            "/v1/topup",
            json={"amount_sats": 5000},
            headers={"Authorization": f"L402 {challenge['macaroon']}:{'0' * 64}"},
        )
        assert wrong.status_code == 401
        assert RECEIPT_HEADER.lower() not in wrong.headers
        assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM receipts") == [{"n": 0}]
        assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM ledger_events") == [{"n": 0}]


def test_verify_receipt_rejects_row_hash_tampering_without_waiting_for_integrity_loop(
    tmp_path: Path,
) -> None:
    settings = make_settings(tmp_path, rate_limit_requests=1000)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        paid = paid_post(client, "/v1/extract-metadata", {"url": "https://example.com/article"})
        assert paid.status_code == 200, paid.text
        token = paid.headers[RECEIPT_HEADER.lower()]
        conn = sqlite3.connect(str(tmp_path / "api_state.db"))
        try:
            drop_integrity_triggers(conn)
            conn.execute("UPDATE ledger_events SET row_hash = ? WHERE id = 1", ("f" * 64,))
            conn.commit()
        finally:
            conn.close()
        result = client.post("/v1/verify-receipt", json={"receipt": token})
        assert result.status_code == 400
        assert _strip_agent_fields(result.json()) == {"error": "invalid_receipt", "message": "The receipt is invalid or unknown."}


_AGENT_ERROR_FIELDS = {"agent_instruction", "fault_source", "charged_sats", "retryable", "working_example"}


def _strip_agent_fields(body):
    if not isinstance(body, dict):
        return body
    return {key: value for key, value in body.items() if key not in _AGENT_ERROR_FIELDS}

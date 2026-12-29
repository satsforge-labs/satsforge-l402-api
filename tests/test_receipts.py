"""Execution and payment receipt tests (X-L402-Receipt and POST /v1/verify-receipt)."""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import json
import re
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

import app.cli as cli
from app.catalog import ENDPOINTS_BY_PATH
from app.errors import RenderUnavailableError
from app.receipts import (
    RECEIPT_HEADER,
    VERIFY_RECEIPT_PATH,
    ReceiptService,
    build_receipt,
    key_id,
    normalized_request_target,
)
from test_suite import (

    PUBLIC_BASE,
    FakeAuditor,
    FakeFetcher,
    FakeLightningBackend,
    FakeRenderer,
    auth_headers,
    clear_invalid_requests,
    db_rows,
    make_app,
    make_free_settings,
    make_settings,
    paid_post,
    request_challenge,
)

INVALID_BODY = {"error": "invalid_receipt", "message": "The receipt is invalid or unknown."}

_AGENT_ERROR_FIELDS = {"agent_instruction", "fault_source", "charged_sats", "retryable", "working_example"}


def _base_error(body: dict) -> dict:
    return {key: value for key, value in body.items() if key not in _AGENT_ERROR_FIELDS}
A2A_HEADERS = {"User-Agent": "a2a-receipt-agent/1.0"}
PAID_ENDPOINT = "/v1/extract-metadata"
PAID_PAYLOAD = {"url": "https://example.com/article"}


def _decode_payload(token: str) -> dict[str, Any]:
    head = token.split(".", 1)[0]
    padded = head + "=" * (-len(head) % 4)
    return json.loads(base64.urlsafe_b64decode(padded))


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _a2a_envelope(tool: str, arguments: dict[str, Any], *, request_id: Any = "receipt-a2a") -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "method": "message/send",
        "params": {
            "message": {
                "kind": "message",
                "role": "user",
                "messageId": "msg-1",
                "parts": [{"kind": "data", "data": {"tool": tool, **arguments}}],
            }
        },
    }


def _verify(client: TestClient, token: str, **extra: Any) -> Any:
    return client.post(VERIFY_RECEIPT_PATH, json={"receipt": token, **extra})


def test_single_use_paid_call_emits_anchored_verifiable_receipt(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, rate_limit_requests=1000)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        response = paid_post(client, PAID_ENDPOINT, PAID_PAYLOAD)
        assert response.status_code == 200, response.text
        token = response.headers[RECEIPT_HEADER.lower()]
        payload = _decode_payload(token)
        assert set(payload) == {
            "v",
            "receipt_id",
            "endpoint",
            "target_sha256",
            "response_sha256",
            "sats_charged",
            "ts",
            "kid",
            "observation_attestation",
        }
        assert payload["v"] == 1
        assert re.fullmatch(r"[0-9a-f]{16}", payload["receipt_id"])
        assert payload["endpoint"] == PAID_ENDPOINT
        assert payload["sats_charged"] == 5
        assert payload["kid"] == key_id(settings.l402_secret_key.get_secret_value())
        assert payload["response_sha256"] == hashlib.sha256(response.content).hexdigest()
        normalized = normalized_request_target(
            ENDPOINTS_BY_PATH[PAID_ENDPOINT],
            json.dumps(PAID_PAYLOAD).encode("utf-8"),
        )
        assert normalized == "https://example.com/article?"
        assert payload["target_sha256"] == hashlib.sha256(normalized.encode("utf-8")).hexdigest()
        # Receipts never carry the raw target URL, query, IP or credentials.
        assert "example.com" not in json.dumps(payload)
        assert token.count(".") == 1

        verified = _verify(client, token, response_sha256=payload["response_sha256"])
        assert verified.status_code == 200, verified.text
        assert verified.json() == {
            "valid": True,
            "receipt_id": payload["receipt_id"],
            "endpoint": PAID_ENDPOINT,
            "sats_charged": 5,
            "ts": payload["ts"],
            "ledger_anchored": True,
            "attestation_verified": True,
            "observation_attestation": payload["observation_attestation"],
        }
        assert payload["observation_attestation"]["content_sha256"] == payload["response_sha256"]
        assert re.fullmatch(r"[0-9a-f]{64}", payload["observation_attestation"]["url_commitment"])
        assert verified.headers["content-security-policy"].startswith("default-src 'none'")
        assert verified.headers["cache-control"] == "no-store"

        mismatch = _verify(client, token, response_sha256="0" * 64)
        assert mismatch.status_code == 400 and _base_error(mismatch.json()) == INVALID_BODY

    ledger_rows = db_rows(
        tmp_path, "SELECT receipt_id FROM ledger_events WHERE receipt_id = ?", (payload["receipt_id"],)
    )
    assert ledger_rows == [{"receipt_id": payload["receipt_id"]}]
    receipt_rows = db_rows(tmp_path, "SELECT * FROM receipts WHERE receipt_id = ?", (payload["receipt_id"],))
    assert len(receipt_rows) == 1
    stored = receipt_rows[0]
    assert stored["response_sha256"] == payload["response_sha256"]
    assert stored["target_sha256"] == payload["target_sha256"]
    assert stored["sats_charged"] == 5
    assert stored["kid"] == payload["kid"]
    assert stored["ledger_event_id"] is not None
    assert "example.com" not in json.dumps(stored)


def test_receipt_header_absent_on_free_tier_and_tampered_calls(tmp_path: Path) -> None:
    free_settings = make_free_settings(tmp_path / "free")
    (tmp_path / "free").mkdir()
    free_app = make_app(free_settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(free_app) as client:
        free = client.post(
            PAID_ENDPOINT,
            json=PAID_PAYLOAD,
            headers={"User-Agent": "Mozilla/5.0 SatFetchReceiptTest/1.1.5"},
        )
        assert free.status_code == 200, free.text
        assert RECEIPT_HEADER.lower() not in free.headers

    failed_dir = tmp_path / "failed"
    failed_dir.mkdir()
    failed_settings = make_settings(failed_dir, rate_limit_requests=1000)
    failed_app = make_app(
        failed_settings,
        fetcher=FakeFetcher(),
        auditor=FakeAuditor(),
        renderer=FakeRenderer(error=RenderUnavailableError("renderer unavailable")),
    )
    with TestClient(failed_app) as client:
        challenge = request_challenge(
            client,
            "/v1/render-extract",
            {"url": "https://example.com/app", "selectors": {"price": ".price"}},
        )
        failed = client.post(
            "/v1/render-extract",
            json={"url": "https://example.com/app", "selectors": {"price": ".price"}},
            headers=auth_headers(challenge),
        )
        assert failed.status_code >= 400
        assert RECEIPT_HEADER.lower() not in failed.headers
        assert failed_app.state.store.total_sats == 0
    assert db_rows(failed_dir, "SELECT COUNT(*) AS n FROM receipts") == [{"n": 0}]
    assert db_rows(failed_dir, "SELECT COUNT(*) AS n FROM ledger_events") == [{"n": 0}]


def test_prepaid_call_and_topup_activation_emit_receipts(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, rate_limit_requests=1000)
    app = make_app(
        settings,
        fetcher=FakeFetcher(),
        auditor=FakeAuditor(),
        lightning_backend=FakeLightningBackend(),
    )
    with TestClient(app) as client:
        topup = request_challenge(client, "/v1/topup", {"amount_sats": 5000})
        activated = client.post("/v1/topup", json={"amount_sats": 5000}, headers=auth_headers(topup))
        assert activated.status_code == 200, activated.text
        topup_token = activated.headers[RECEIPT_HEADER.lower()]
        topup_payload = _decode_payload(topup_token)
        assert topup_payload["endpoint"] == "/v1/topup"
        assert topup_payload["sats_charged"] == 5000
        assert topup_payload["response_sha256"] == hashlib.sha256(activated.content).hexdigest()
        topup_verified = _verify(
            client, topup_token, response_sha256=topup_payload["response_sha256"]
        )
        assert topup_verified.status_code == 200, topup_verified.text
        assert topup_verified.json()["endpoint"] == "/v1/topup"
        assert topup_verified.json()["sats_charged"] == 5000
        assert topup_verified.json()["ledger_anchored"] is True

        paid = client.post("/v1/dns-ssl-audit", json={"domain": "example.com"}, headers=auth_headers(topup))
        assert paid.status_code == 200, paid.text
        assert paid.headers["x-l402-balance-remaining"] == "5485"
        paid_token = paid.headers[RECEIPT_HEADER.lower()]
        paid_payload = _decode_payload(paid_token)
        assert paid_payload["endpoint"] == "/v1/dns-ssl-audit"
        assert paid_payload["sats_charged"] == 15
        assert paid_payload["response_sha256"] == hashlib.sha256(paid.content).hexdigest()
        assert paid_payload["target_sha256"] == hashlib.sha256(b"example.com").hexdigest()
        assert paid_payload["receipt_id"] != topup_payload["receipt_id"]
        assert "example.com" not in json.dumps(paid_payload)
        paid_verified = _verify(client, paid_token, response_sha256=paid_payload["response_sha256"])
        assert paid_verified.status_code == 200, paid_verified.text
        assert paid_verified.json()["sats_charged"] == 15
        assert paid_verified.json()["receipt_id"] == paid_payload["receipt_id"]

        # Replaying the activated macaroon on /v1/topup reports the balance, no fresh receipt.
        again = client.post("/v1/topup", json={"amount_sats": 5000}, headers=auth_headers(topup))
        assert again.status_code == 200, again.text
        assert RECEIPT_HEADER.lower() not in again.headers
        assert again.json()["balance_sats"] == 5485

    assert len(db_rows(tmp_path, "SELECT receipt_id FROM receipts")) == 2
    anchored = db_rows(tmp_path, "SELECT receipt_id FROM ledger_events WHERE receipt_id IS NOT NULL")
    assert {row["receipt_id"] for row in anchored} == {
        topup_payload["receipt_id"],
        paid_payload["receipt_id"],
    }


def test_a2a_paid_calls_emit_receipts(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, rate_limit_requests=1000)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor(), renderer=FakeRenderer())
    envelope = _a2a_envelope("extract_metadata", PAID_PAYLOAD)
    with TestClient(app) as client:
        challenge_response = client.post("/a2a", json=envelope, headers=A2A_HEADERS)
        assert challenge_response.status_code == 402, challenge_response.text
        data = challenge_response.json()["error"]["data"]
        paid = client.post(
            "/a2a",
            json=envelope,
            headers={
                **A2A_HEADERS,
                "Authorization": f"L402 {data['macaroon']}:{data['demo_preimage']}",
            },
        )
        assert paid.status_code == 200, paid.text
        token = paid.headers[RECEIPT_HEADER.lower()]
        payload = _decode_payload(token)
        assert payload["endpoint"] == PAID_ENDPOINT
        assert payload["sats_charged"] == 5
        assert payload["response_sha256"] == hashlib.sha256(paid.content).hexdigest()
        verified = _verify(client, token, response_sha256=payload["response_sha256"])
        assert verified.status_code == 200, verified.text
        assert verified.json()["receipt_id"] == payload["receipt_id"]

        topup = request_challenge(client, "/v1/topup", {"amount_sats": 500})
        activated = client.post("/v1/topup", json={"amount_sats": 500}, headers=auth_headers(topup))
        assert activated.status_code == 200
        prepaid_envelope = _a2a_envelope(
            "extract_metadata", {"url": "https://example.com/article-2"}, request_id="prepaid-a2a"
        )
        prepaid = client.post(
            "/v1/message:send",
            json=prepaid_envelope,
            headers={**A2A_HEADERS, **auth_headers(topup)},
        )
        assert prepaid.status_code == 200, prepaid.text
        prepaid_token = prepaid.headers[RECEIPT_HEADER.lower()]
        prepaid_payload = _decode_payload(prepaid_token)
        assert prepaid_payload["endpoint"] == PAID_ENDPOINT
        assert prepaid_payload["sats_charged"] == 5
        assert prepaid_payload["response_sha256"] == hashlib.sha256(prepaid.content).hexdigest()
        prepaid_verified = _verify(client, prepaid_token)
        assert prepaid_verified.status_code == 200, prepaid_verified.text
        assert prepaid_verified.json()["sats_charged"] == 5

    assert len(db_rows(tmp_path, "SELECT receipt_id FROM receipts")) == 3


def test_verify_receipt_rejects_tampering_unknown_and_malformed(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, rate_limit_requests=1000)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        response = paid_post(client, PAID_ENDPOINT, PAID_PAYLOAD)
        assert response.status_code == 200, response.text
        token = response.headers[RECEIPT_HEADER.lower()]
        head, signature = token.split(".", 1)

        service = ReceiptService(settings)
        _forged_payload, forged = build_receipt(
            service,
            endpoint=PAID_ENDPOINT,
            target_text="forged",
            response_body=b'{"forged":true}',
            sats_charged=5,
            ts=1_800_000_000,
        )
        unknown = _verify(client, forged)
        assert unknown.status_code == 400 and _base_error(unknown.json()) == INVALID_BODY

        payload = _decode_payload(token)
        payload["sats_charged"] = 50
        tampered_head = _b64url(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8"))
        tampered = _verify(client, f"{tampered_head}.{signature}")
        assert tampered.status_code == 400 and _base_error(tampered.json()) == INVALID_BODY

        flipped = ("A" if signature[0] != "A" else "B") + signature[1:]
        bad_signature = _verify(client, f"{head}.{flipped}")
        assert bad_signature.status_code == 400 and _base_error(bad_signature.json()) == INVALID_BODY

        for bad_token in (
            "not-a-token",
            f"{head}.{signature}=",
            f"{head}..{signature}",
            "a.b",
            "A" * 2049 + ".B",
        ):
            clear_invalid_requests(tmp_path)
            result = _verify(client, bad_token)
            assert result.status_code in (400, 422), (bad_token, result.status_code)
            body = result.json()
            assert body.get("error") in {"invalid_receipt", "validation_error"}
            assert "message" in body

        for bad_body in (
            {},
            {"receipt": token, "extra": True},
            {"receipt": 123},
            {"receipt": token, "response_sha256": "xyz"},
            {"receipt": token, "response_sha256": "A" * 64},
            {"receipt": token + "\x00"},
        ):
            clear_invalid_requests(tmp_path)
            result = client.post(VERIFY_RECEIPT_PATH, json=bad_body)
            assert result.status_code == 422, (bad_body, result.status_code)
            assert result.json()["error"] == "validation_error"

        # The genuine receipt still verifies after all rejected attempts.
        clear_invalid_requests(tmp_path)
        assert _verify(client, token).status_code == 200


def test_receipt_key_rotation_and_kid_revocation(tmp_path: Path) -> None:
    old_secret = "receipt-old-secret-0123456789abcdef"
    new_secret = "receipt-new-secret-0123456789abcdef"
    old_settings = make_settings(
        tmp_path, rate_limit_requests=1000, l402_secret_key=SecretStr(old_secret)
    )
    old_app = make_app(old_settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(old_app) as client:
        old_response = paid_post(client, PAID_ENDPOINT, PAID_PAYLOAD)
        assert old_response.status_code == 200
        old_token = old_response.headers[RECEIPT_HEADER.lower()]
    old_payload = _decode_payload(old_token)
    assert old_payload["kid"] == key_id(old_secret)

    rotated_settings = make_settings(
        tmp_path,
        rate_limit_requests=1000,
        l402_secret_key=SecretStr(new_secret),
        l402_previous_secret_keys=old_secret,
    )
    rotated_app = make_app(rotated_settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(rotated_app) as client:
        still_valid = _verify(client, old_token)
        assert still_valid.status_code == 200, still_valid.text
        assert still_valid.json()["receipt_id"] == old_payload["receipt_id"]
        new_response = paid_post(client, PAID_ENDPOINT, PAID_PAYLOAD)
        assert new_response.status_code == 200
        new_token = new_response.headers[RECEIPT_HEADER.lower()]
        assert _decode_payload(new_token)["kid"] == key_id(new_secret)
        assert _verify(client, new_token).status_code == 200

    revoked_settings = make_settings(
        tmp_path,
        rate_limit_requests=1000,
        l402_secret_key=SecretStr(new_secret),
        l402_previous_secret_keys=old_secret,
        l402_revoked_key_ids=key_id(old_secret),
    )
    revoked_app = make_app(revoked_settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(revoked_app) as client:
        revoked = _verify(client, old_token)
        assert revoked.status_code == 400 and _base_error(revoked.json()) == INVALID_BODY
        assert _verify(client, new_token).status_code == 200


def test_csv_export_includes_receipt_id(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    settings = make_settings(tmp_path, rate_limit_requests=1000)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        response = paid_post(client, PAID_ENDPOINT, PAID_PAYLOAD)
        assert response.status_code == 200
        receipt_id = _decode_payload(response.headers[RECEIPT_HEADER.lower()])["receipt_id"]
        monkeypatch.setattr(cli, "Settings", lambda: settings)
        monkeypatch.setattr(cli, "_store", lambda current: app.state.store)
        cli._export_csv()
        output = capsys.readouterr().out

    parsed = list(csv.reader(io.StringIO(output)))
    assert parsed[0] == [
        "timestamp",
        "event_type",
        "endpoint",
        "sats",
        "btc_eur_rate",
        "eur_amount",
        "row_hash",
        "receipt_id",
    ]
    assert len(parsed) == 2
    row = parsed[1]
    assert len(row) == 8 and len(row[6]) == 64
    assert row[1] == "single" and row[2] == PAID_ENDPOINT and row[3] == "5"
    assert row[7] == receipt_id


def test_receipts_documented_in_discovery_llms_and_openapi(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        discovery = client.get("/.well-known/l402.json").json()
        llms = client.get("/llms.txt").text
        openapi = client.get("/openapi.json").json()
    assert discovery["receipts"]["header"] == RECEIPT_HEADER
    assert discovery["receipts"]["verify"]["url"] == f"{PUBLIC_BASE}{VERIFY_RECEIPT_PATH}"
    assert discovery["receipts"]["verify"]["method"] == "POST"
    assert discovery["receipts"]["verify"]["free"] is True
    assert discovery["receipts"]["algorithm"] == "HMAC-SHA256"
    assert "/v1/verify-receipt" in llms and "X-L402-Receipt" in llms
    operation = openapi["paths"][VERIFY_RECEIPT_PATH]["post"]
    assert operation["summary"]
    response_headers = openapi["paths"][PAID_ENDPOINT]["post"]["responses"]["200"]["headers"]
    assert RECEIPT_HEADER in response_headers
    assert "X-L402-Receipt" in openapi["info"]["description"]

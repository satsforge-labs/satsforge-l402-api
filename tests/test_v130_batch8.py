"""Red-team tests for Batch 8: workflow composer, webhook box HMAC/wait and table extractor."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from app.catalog import TABLE_EXTRACT_PATH, WEBHOOK_BOX_PATH, WORKFLOW_PATH
from app.errors import FetchError
from app.search_service import SearchHit
from test_suite import (
    FakeAuditor,
    FakeFetcher,
    FakeRenderer,
    auth_headers,
    make_app,
    make_settings,
    prepaid_session,
    request_challenge,
)


WORKFLOW_HTML = """<!doctype html>
<html><head><title>Lightning Article</title></head>
<body><article><h1>Lightning Article</h1>
<p>Lightning payments settle instantly on SatFetch.</p>
</article></body></html>
"""


class StaticSearch:
    def __init__(self, url: str = "https://example.com/article") -> None:
        self.url = url
        self.calls: list[tuple[str, int]] = []

    async def search_with_backend(
        self, query: str, max_results: int = 5, *, allow_paid_providers: bool = True
    ) -> tuple[list[SearchHit], str]:
        self.calls.append((query, max_results))
        return [SearchHit("Example Article", self.url, "Lightning snippet", 1)], "duckduckgo_lite"


class SelectiveFailFetcher(FakeFetcher):
    def __init__(self, *, fail_fragments: tuple[str, ...] = (), failures: int = 0, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.fail_fragments = fail_fragments
        self.remaining_failures = failures

    async def fetch(self, url: str, *, require_html: bool = True):
        if self.remaining_failures > 0:
            self.remaining_failures -= 1
            self.calls.append({"url": url, "require_html": require_html})
            raise FetchError("simulated upstream failure")
        if any(fragment in url for fragment in self.fail_fragments):
            self.calls.append({"url": url, "require_html": require_html})
            raise FetchError("simulated upstream failure")
        return await super().fetch(url, require_html=require_html)


def _app(tmp_path: Path, *, fetcher: Any = None, renderer: Any = None, search: Any = None):
    settings = make_settings(tmp_path, rate_limit_requests=1000, free_calls_per_window=0)
    kwargs: dict[str, Any] = {
        "fetcher": fetcher or FakeFetcher(html=WORKFLOW_HTML),
        "auditor": FakeAuditor(),
        "renderer": renderer or FakeRenderer(html=WORKFLOW_HTML),
        "search_service": search or StaticSearch(),
    }
    return make_app(settings, **kwargs), settings


def test_workflow_dynamic_pricing_chaining_and_prevalidation(tmp_path: Path) -> None:
    app, _ = _app(tmp_path)
    payload = {
        "steps": [
            {"id": "s1", "tool": "web_search", "input": {"query": "lightning l402", "max_results": 3}},
            {
                "id": "s2",
                "tool": "fact_verify",
                "input": {
                    "url": "$s1.results[0].url",
                    "claims": ["Lightning payments settle instantly on SatFetch."],
                },
            },
        ]
    }
    with TestClient(app) as client:
        challenge = request_challenge(client, WORKFLOW_PATH, payload)
        assert challenge["price_sats"] == 45
        paid = client.post(WORKFLOW_PATH, json=payload, headers=auth_headers(challenge))
        assert paid.status_code == 200, paid.text
        body = paid.json()
        assert body["partial"] is False and body["charged_sats"] == 45 and body["refunded_sats"] == 0
        assert paid.headers.get("x-l402-charged-sats") == "45"
        assert body["results"]["s2"]["url"] == "https://example.com/article"
        assert body["results"]["s2"]["results"]
        assert body["results"]["s1"]["results"][0]["url"] == "https://example.com/article"

        # A render_js table step prices at 45 and combines with metadata at 5.
        render_payload = {
            "steps": [
                {"id": "t1", "tool": "table_extract", "input": {"url": "https://example.com/t", "render_js": True}},
                {"id": "m1", "tool": "extract_metadata", "input": {"url": "$t1.url"}},
            ]
        }
        render_challenge = request_challenge(client, WORKFLOW_PATH, render_payload)
        assert render_challenge["price_sats"] == 50

        # Pre-payment validation rejects nested tools, unknown tools and bad step counts.
        for bad in (
            {"steps": [{"id": "a", "tool": "workflow", "input": {}}, {"id": "b", "tool": "web_search", "input": {"query": "x"}}]},
            {"steps": [{"id": "a", "tool": "web_search", "input": {"query": "x"}}, {"id": "b", "tool": "marketplace", "input": {}}]},
            {"steps": [{"id": "a", "tool": "web_search", "input": {"query": "x"}}]},
            {
                "steps": [
                    {"id": f"s{i}", "tool": "web_search", "input": {"query": "x"}}
                    for i in range(1, 6)
                ]
            },
        ):
            rejected = client.post(WORKFLOW_PATH, json=bad)
            assert rejected.status_code == 422, (bad, rejected.text)

        # Unresolved reference after a successful first step returns 422 and releases the token.
        missing_ref = {
            "steps": [
                {"id": "s1", "tool": "web_search", "input": {"query": "x"}},
                {"id": "s2", "tool": "fact_verify", "input": {"url": "$s1.results[0].missing", "claims": ["x"]}},
            ]
        }
        ref_challenge = request_challenge(client, WORKFLOW_PATH, missing_ref)
        ref_auth = auth_headers(ref_challenge)
        unresolved = client.post(WORKFLOW_PATH, json=missing_ref, headers=ref_auth)
        assert unresolved.status_code == 422, unresolved.text
        retry_payload = {
            "steps": [
                {"id": "s1", "tool": "web_search", "input": {"query": "x"}},
                {
                    "id": "s2",
                    "tool": "fact_verify",
                    "input": {"url": "$s1.results[0].url", "claims": ["Lightning payments settle instantly."]},
                },
            ]
        }
        reused = client.post(WORKFLOW_PATH, json=retry_payload, headers=ref_auth)
        assert reused.status_code == 200, reused.text


def test_workflow_prepayment_rejects_malformed_refs_and_typed_templates(tmp_path: Path) -> None:
    nested = tmp_path / "prevalidation"
    nested.mkdir()
    app, _ = _app(nested)
    with TestClient(app) as client:
        # Malformed references fail validation before any payment challenge is issued.
        for bad_reference in ("$s1..url", "$s1.", "$s1[100]", "$s1", "$s1.results[abc]"):
            bad_ref_payload = {
                "steps": [
                    {"id": "s1", "tool": "extract_metadata", "input": {"url": "https://example.com"}},
                    {
                        "id": "s2",
                        "tool": "fact_verify",
                        "input": {"url": bad_reference, "claims": ["x"]},
                    },
                ]
            }
            rejected_ref = client.post(WORKFLOW_PATH, json=bad_ref_payload)
            assert rejected_ref.status_code == 422, (bad_reference, rejected_ref.text)

        # Templates are rejected in typed non-string fields so dynamic pricing cannot be bypassed.
        for typed_field in (
            {"render_js": "$s1.title"},
            {"render_js": "$s1.url", "max_tables": "$s1.word_count"},
        ):
            typed_payload = {
                "steps": [
                    {"id": "s1", "tool": "extract_metadata", "input": {"url": "https://example.com"}},
                    {
                        "id": "s2",
                        "tool": "table_extract",
                        "input": {"url": "$s1.url", **typed_field},
                    },
                ]
            }
            typed_rejected = client.post(WORKFLOW_PATH, json=typed_payload)
            assert typed_rejected.status_code == 422, (typed_field, typed_rejected.text)


def test_workflow_ssrf_validation_on_substituted_url(tmp_path: Path) -> None:
    fetcher = FakeFetcher(html=WORKFLOW_HTML)
    search = StaticSearch(url="http://169.254.169.254/latest/meta-data/")
    app, _ = _app(tmp_path, fetcher=fetcher, search=search)
    payload = {
        "steps": [
            {"id": "s1", "tool": "web_search", "input": {"query": "metadata"}},
            {"id": "s2", "tool": "extract_metadata", "input": {"url": "$s1.results[0].url"}},
        ]
    }
    with TestClient(app) as client:
        challenge = request_challenge(client, WORKFLOW_PATH, payload)
        blocked = client.post(WORKFLOW_PATH, json=payload, headers=auth_headers(challenge))
        assert blocked.status_code == 403, blocked.text
        assert blocked.json()["error"] == "ssrf_blocked"
        assert fetcher.calls == []


def test_workflow_partial_pro_rata_refund_and_step1_failure_zero_charge(tmp_path: Path) -> None:
    search = StaticSearch(url="https://example.com/fail")
    fetcher = SelectiveFailFetcher(html=WORKFLOW_HTML, fail_fragments=("/fail",))
    app, _ = _app(tmp_path, fetcher=fetcher, search=search)
    payload = {
        "steps": [
            {"id": "s1", "tool": "web_search", "input": {"query": "x"}},
            {"id": "s2", "tool": "fact_verify", "input": {"url": "$s1.results[0].url", "claims": ["x"]}},
        ]
    }
    with TestClient(app) as client:
        challenge = request_challenge(client, WORKFLOW_PATH, payload)
        partial = client.post(WORKFLOW_PATH, json=payload, headers=auth_headers(challenge))
        assert partial.status_code == 200, partial.text
        body = partial.json()
        assert body["partial"] is True
        assert body["succeeded"] == 1 and body["total"] == 2
        assert body["charged_sats"] == 22 and body["refunded_sats"] == 23
        assert body["fair_billing_reason"] == "partial_pro_rata"
        assert body["failed_step"]["id"] == "s2"
        assert partial.headers.get("x-l402-charged-sats") == "22"
        assert partial.headers.get("x-l402-refunded-sats") == "23"
        assert partial.headers.get("x-l402-fair-billing") == "partial_pro_rata"
        token = partial.headers.get("x-l402-prepaid-token")
        assert token
        assert partial.headers.get("x-l402-balance-remaining") == "23"
        reused = client.post(
            "/v1/extract-metadata",
            json={"url": "https://example.com/ok"},
            headers={"Authorization": f"L402 {token}"},
        )
        assert reused.status_code == 200, reused.text
        assert reused.headers.get("x-l402-balance-remaining") == "18"

    # A first-step upstream failure is a 502 at 0 sats and leaves the token usable.
    second_dir = tmp_path / "step1"
    second_dir.mkdir()
    flaky = SelectiveFailFetcher(html=WORKFLOW_HTML, failures=1)
    app2, _ = _app(second_dir, fetcher=flaky)
    payload2 = {
        "steps": [
            {"id": "s1", "tool": "fact_verify", "input": {"url": "https://example.com/data", "claims": ["x"]}},
            {"id": "s2", "tool": "extract_metadata", "input": {"url": "$s1.url"}},
        ]
    }
    with TestClient(app2) as client:
        challenge = request_challenge(client, WORKFLOW_PATH, payload2)
        headers = auth_headers(challenge)
        failed = client.post(WORKFLOW_PATH, json=payload2, headers=headers)
        assert failed.status_code == 502, failed.text
        failed_body = failed.json()
        assert failed_body["charged_sats"] == 0 and failed_body["refunded_sats"] == 0
        assert failed_body["partial"] is False
        assert failed.headers.get("x-l402-charged-sats") == "0"
        retried = client.post(WORKFLOW_PATH, json=payload2, headers=headers)
        assert retried.status_code == 200, retried.text
        assert retried.json()["charged_sats"] == 30
        assert retried.json()["results"]["s2"]["url"] == "https://example.com/data"


def _decode_receipt(token: str) -> dict[str, Any]:
    encoded = token.split(".", 1)[0]
    padding = "=" * (-len(encoded) % 4)
    return json.loads(base64.urlsafe_b64decode(encoded + padding))


def _secret_rows(db_path: Path) -> list[dict[str, Any]]:
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        return [dict(row) for row in conn.execute("SELECT * FROM webhook_boxes").fetchall()]
    finally:
        conn.close()


def test_webhook_hmac_verification_true_false_and_encrypted_secret(tmp_path: Path) -> None:
    app, settings = _app(tmp_path)
    secret = "whsec_batch8_redteam_secret"
    with TestClient(app) as client:
        hmac_payload = {"hmac_secret": secret, "hmac_header": "x-hub-signature-256"}
        created = request_challenge(client, WEBHOOK_BOX_PATH, hmac_payload)
        paid = client.post(
            WEBHOOK_BOX_PATH,
            json=hmac_payload,
            headers=auth_headers(created),
        )
        assert paid.status_code == 200, paid.text
        box = paid.json()
        assert box["hmac_enabled"] is True and box["hmac_header"] == "x-hub-signature-256"
        assert secret not in json.dumps(box)
        assert box["wait_url"].endswith(f"/v1/webhook-box/{box['box_id']}/wait")
        rows = _secret_rows(settings.state_db_path)
        assert len(rows) == 1
        stored = rows[0]["hmac_secret_enc"]
        assert stored and secret not in json.dumps(rows[0])
        assert rows[0]["hmac_header"] == "x-hub-signature-256"
        box_id = box["box_id"]

        body1 = b'{"event":"paid","id":1}'
        signature1 = hmac.new(secret.encode("utf-8"), body1, hashlib.sha256).hexdigest()
        ok_prefixed = client.post(
            f"/hook/{box_id}",
            content=body1,
            headers={"X-Hub-Signature-256": f"sha256={signature1}"},
        )
        assert ok_prefixed.status_code == 200
        assert ok_prefixed.json()["signature_verified"] is True

        body2 = b'{"event":"paid","id":2}'
        signature2 = hmac.new(secret.encode("utf-8"), body2, hashlib.sha256).hexdigest()
        ok_raw = client.post(
            f"/hook/{box_id}",
            content=body2,
            headers={"X-Hub-Signature-256": signature2.upper()},
        )
        assert ok_raw.status_code == 200
        assert ok_raw.json()["signature_verified"] is True

        body3 = b'{"event":"paid","id":3}'
        tampered = hmac.new(secret.encode("utf-8"), body3, hashlib.sha256).hexdigest()
        tampered = ("0" if tampered[0] != "0" else "1") + tampered[1:]
        bad = client.post(
            f"/hook/{box_id}",
            content=body3,
            headers={"X-Hub-Signature-256": f"sha256={tampered}"},
        )
        assert bad.status_code == 200
        assert bad.json()["signature_verified"] is False

        missing = client.post(f"/hook/{box_id}", content=b'{"event":"paid","id":4}')
        assert missing.status_code == 200
        assert missing.json()["signature_verified"] is False

        inspected = client.get(
            f"{WEBHOOK_BOX_PATH}/{box_id}", headers={"X-Read-Token": box["read_token"]}
        )
        assert inspected.status_code == 200
        info = inspected.json()
        assert info["hmac_enabled"] is True and info["hmac_header"] == "x-hub-signature-256"
        assert [item["signature_verified"] for item in info["requests"]] == [True, True, False, False]

        # A box without a configured secret records false even if a signature header is sent.
        plain = request_challenge(client, WEBHOOK_BOX_PATH, {})
        plain_box = client.post(WEBHOOK_BOX_PATH, json={}, headers=auth_headers(plain)).json()
        assert plain_box["hmac_enabled"] is False
        plain_hook = client.post(
            f"/hook/{plain_box['box_id']}",
            content=body1,
            headers={"X-Hub-Signature-256": f"sha256={signature1}"},
        )
        assert plain_hook.json()["signature_verified"] is False

        bad_header = client.post(WEBHOOK_BOX_PATH, json={"hmac_header": "x-hub-signature-256"})
        assert bad_header.status_code == 422


def test_webhook_wait_timeout_wakeup_since_sequence_and_rate_limit(tmp_path: Path) -> None:
    app, _ = _app(tmp_path)
    with TestClient(app) as client:
        created = request_challenge(client, WEBHOOK_BOX_PATH, {})
        box = client.post(WEBHOOK_BOX_PATH, json={}, headers=auth_headers(created)).json()
        box_id = box["box_id"]
        wait_path = f"{WEBHOOK_BOX_PATH}/{box_id}/wait"
        auth = {"X-Read-Token": box["read_token"]}

        # The read token must be sent in X-Read-Token; query-string credentials are rejected.
        query_token = client.get(
            wait_path, params={"read_token": box["read_token"], "timeout": "1"}
        )
        assert query_token.status_code == 401, query_token.text

        started = time.monotonic()
        timeout = client.get(wait_path, params={"timeout": "1"}, headers=auth)
        elapsed = time.monotonic() - started
        assert timeout.status_code == 200, timeout.text
        assert timeout.json()["timed_out"] is True
        assert timeout.json()["requests"] == []
        assert elapsed >= 0.85

        # Wake-up: a webhook posted while wait is polling returns immediately.
        posted: dict[str, Any] = {}

        def send_hook() -> None:
            time.sleep(0.25)
            posted["response"] = client.post(f"/hook/{box_id}", content=b'{"event":"wake"}')

        timer = threading.Thread(target=send_hook, daemon=True)
        timer.start()
        started = time.monotonic()
        woke = client.get(wait_path, params={"since_sequence": "0", "timeout": "5"}, headers=auth)
        wake_elapsed = time.monotonic() - started
        timer.join(timeout=3)
        assert posted["response"].status_code == 200
        assert woke.status_code == 200, woke.text
        woke_body = woke.json()
        assert woke_body["timed_out"] is False and woke_body["new_count"] == 1
        assert woke_body["requests"][0]["body"] == '{"event":"wake"}'
        assert woke_body["requests"][0]["sequence"] == 1
        assert wake_elapsed < 3.5

        # since_sequence filters already-read requests and still returns immediately when new exist.
        client.post(f"/hook/{box_id}", content=b'{"event":"second"}')
        since = client.get(wait_path, params={"since_sequence": "1", "timeout": "5"}, headers=auth)
        assert since.status_code == 200
        assert since.json()["new_count"] == 1
        assert since.json()["requests"][0]["sequence"] == 2

        # Timeout is clamped below to 1s and invalid values are rejected.
        clamped = client.get(wait_path, params={"since_sequence": "2", "timeout": "0"}, headers=auth)
        assert clamped.status_code == 200 and clamped.json()["timeout_seconds"] == 1.0
        invalid = client.get(wait_path, params={"timeout": "nan"}, headers=auth)
        assert invalid.status_code == 422

        # 20 waits per minute per network; each returns quickly because a request is already present.
        statuses = [
            client.get(wait_path, params={"since_sequence": "0", "timeout": "1"}, headers=auth).status_code
            for _ in range(20)
        ]
        # Four earlier waits consumed slots; once 20 permitted calls are made the bucket rejects.
        final = client.get(wait_path, params={"since_sequence": "0", "timeout": "1"}, headers=auth)
        assert statuses.count(200) + statuses.count(429) == 20
        assert 429 in statuses
        assert final.status_code == 429
        assert final.headers.get("retry-after")

        wrong = client.get(
            f"{WEBHOOK_BOX_PATH}/{box_id}/wait", headers={"X-Read-Token": "0" * 32}
        )
        assert wrong.status_code in (401, 429)


def test_table_extract_typed_bounded_deterministic_and_attested(tmp_path: Path) -> None:
    html = """<!doctype html><html><body>
<table>
<caption> Pricing plans </caption>
<thead><tr><th>Plan</th><th>Price</th><th>Active</th><th colspan="2">Limits</th></tr></thead>
<tbody>
<tr><td>Starter</td><td>1,250</td><td>true</td><td>5</td><td>false</td></tr>
<tr><td>Pro</td><td>19.50</td><td>FALSE</td><td rowspan="100000">40</td><td>true</td></tr>
<tr><td>Mega</td><td colspan="999999">free</td><td>yes</td></tr>
</tbody>
</table>
<table><tr><td>Headless A</td><td>Headless B</td></tr><tr><td>7</td><td>8</td></tr></table>
<table><tr><td>third</td></tr></table>
</body></html>"""
    app, settings = _app(tmp_path, fetcher=FakeFetcher(html=html))
    payload = {"url": "https://example.com/tables", "render_js": False, "max_tables": 2}
    with TestClient(app) as client:
        challenge = request_challenge(client, TABLE_EXTRACT_PATH, payload)
        assert challenge["price_sats"] == 20
        first = client.post(TABLE_EXTRACT_PATH, json=payload, headers=auth_headers(challenge))
        assert first.status_code == 200, first.text
        body = first.json()
        assert body["table_count"] == 2 and body["tables_truncated"] is True
        assert body["render_js"] is False
        assert body["content_sha256"] == hashlib.sha256(html.encode("utf-8")).hexdigest()
        assert body["fetched_at_utc"].endswith("Z")
        first_table = body["tables"][0]
        assert first_table["caption"] == "Pricing plans"
        assert first_table["headers"][:3] == ["Plan", "Price", "Active"]
        assert first_table["headers"][3] == "Limits"
        assert 5 <= len(first_table["headers"]) <= 50
        assert first_table["truncated"] is True
        assert first_table["row_count"] == len(first_table["rows"]) == 3
        assert all(len(row) == len(first_table["headers"]) for row in first_table["rows"])
        assert first_table["rows"][0][:5] == ["Starter", 1250, True, 5, False]
        assert first_table["rows"][1][0] == "Pro" and first_table["rows"][1][1] == 19.5
        assert first_table["rows"][1][2] is False
        # Huge rowspan and colspan are clamped; no hostile cell expansion beyond caps.
        assert all(len(row) == len(first_table["headers"]) <= 50 for row in first_table["rows"])
        assert first_table["rows"][2][0] == "Mega"
        assert first_table["rows"][2][1] == "free"
        assert first_table["row_count"] <= 200
        second_table = body["tables"][1]
        assert second_table["headers"] == ["column_1", "column_2"]
        assert second_table["rows"] == [["Headless A", "Headless B"], [7, 8]]

        # Repeat the request: all table JSON and content hash must be identical.
        second = client.post(TABLE_EXTRACT_PATH, json=payload, headers=auth_headers(request_challenge(client, TABLE_EXTRACT_PATH, payload)))
        assert second.status_code == 200, second.text
        second_body = second.json()
        for key in ("tables", "table_count", "tables_truncated", "content_sha256", "requested_url", "url"):
            assert second_body[key] == body[key]

        # Observation attestation is carried in X-L402-Receipt and verifies against the HTML hash.
        receipt_header = first.headers.get("x-l402-receipt")
        assert receipt_header
        receipt = _decode_receipt(receipt_header)
        attestation = receipt["observation_attestation"]
        assert attestation["content_sha256"] == body["content_sha256"]
        assert attestation["fetched_at_utc"] == body["fetched_at_utc"]
        assert attestation["canonical_sha256"] == body["content_sha256"
        ]
        verify = client.post(
            "/v1/verify-receipt",
            json={
                "receipt": receipt_header,
                "response_sha256": receipt["response_sha256"],
                "expected_url": "https://example.com/tables",
            },
        )
        assert verify.status_code == 200, verify.text
        assert verify.json()["valid"] is True and verify.json()["attestation_verified"] is True

        # render_js pricing is 45 sats and uses the renderer.
        js_payload = {"url": "https://example.com/js-tables", "render_js": True, "max_tables": 1}
        js_challenge = request_challenge(client, TABLE_EXTRACT_PATH, js_payload)
        assert js_challenge["price_sats"] == 45
        js_response = client.post(TABLE_EXTRACT_PATH, json=js_payload, headers=auth_headers(js_challenge))
        assert js_response.status_code == 200, js_response.text
        assert js_response.json()["render_js"] is True

        # Invalid bounds and non-boolean render_js are rejected before payment.
        assert client.post(TABLE_EXTRACT_PATH, json={"url": "https://example.com/t", "max_tables": 21}).status_code == 422
        assert client.post(TABLE_EXTRACT_PATH, json={"url": "https://example.com/t", "render_js": "yes"}).status_code == 422
        assert client.post(TABLE_EXTRACT_PATH, json={"url": "http://127.0.0.1/t"}).status_code == 403

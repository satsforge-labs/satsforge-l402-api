"""v1.3.0 Batch 5 red-team tests.

Covers diff baseline hash verification and canonicalization, the append-only
observation attestation proof layer, the deterministic fact-claim verifier and
multi-agent prepaid delegation sub-tokens with accounting invariants.
"""

from __future__ import annotations

import base64
import hashlib
import json
import sqlite3
import time
import unicodedata
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from app.catalog import (
    ATTESTATIONS_FEED_PATH,
    ATTESTATION_DIFF_PATH,
    ATTESTATION_VERIFY_BATCH_PATH,
    ATTESTATION_VERIFY_PATH,
    FACT_VERIFY_PATH,
    PREPAID_DELEGATE_PATH,
    PREPAID_DELEGATE_REVOKE_PATH,
)
from app.accounting import compute_accounting
from app.receipts import ReceiptService
from app.semantic_diff import canonicalize_diff_markdown, compute_semantic_diff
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

HIGH_INVOICE_LIMITS = {
    "max_open_invoices_per_ip": 100,
    "max_open_invoices_per_network": 100,
    "max_invoices_per_ip_per_hour": 1000,
    "unpaid_max_open_invoices_per_network": 100,
    "unpaid_max_invoices_per_network_per_hour": 1000,
    "max_open_invoices_per_prefix": 1000,
    "max_invoices_per_prefix_per_hour": 5000,
    "max_invoices_global_burst": 10000,
    "max_invoices_global_per_hour": 10000,
    "invoice_paying_reserve_percent": 0,
}

BASE_HTML = """<!doctype html><html><head><title>Pricing</title></head><body><article>
<h1>Pricing</h1>
<p>Starter plan costs $9 per month.</p>
<h2>Plans</h2>
<p>The Pro plan costs $19 per month and includes 10,000 requests.</p>
<h2>Launch</h2>
<p>The launch date is 2026-03-15.</p>
</article></body></html>"""


def _settings(tmp_path: Path, **overrides: Any):
    values = {**HIGH_INVOICE_LIMITS, "free_calls_per_window": 0}
    values.update(overrides)
    return make_settings(tmp_path, **values)


def _app(
    tmp_path: Path,
    *,
    html: str = BASE_HTML,
    renderer: FakeRenderer | None = None,
    search_service: Any | None = None,
    **overrides: Any,
):
    settings = _settings(tmp_path, **overrides)
    fetcher = FakeFetcher(html=html)
    kwargs: dict[str, Any] = {
        "fetcher": fetcher,
        "auditor": FakeAuditor(),
        "renderer": renderer or FakeRenderer(),
    }
    if search_service is not None:
        kwargs["search_service"] = search_service
    app = make_app(settings, **kwargs)
    return app, settings, fetcher


def _paid_post(client: TestClient, path: str, payload: dict[str, Any]):
    challenge = request_challenge(client, path, payload)
    response = client.post(path, json=payload, headers=auth_headers(challenge))
    return challenge, response


def _prepaid_auth(client: TestClient, amount_sats: int = 500) -> dict[str, str]:
    challenge, _ = prepaid_session(client, amount_sats)
    return auth_headers(challenge)


def _decode_receipt(token: str) -> dict[str, Any]:
    encoded = token.split(".", 1)[0]
    padding = "=" * (-len(encoded) % 4)
    return json.loads(base64.urlsafe_b64decode(encoded + padding))


def _npub_encode(pubkey_hex: str) -> str:
    charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

    def polymod(values):
        gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
        chk = 1
        for value in values:
            top = chk >> 25
            chk = ((chk & 0x1FFFFFF) << 5) ^ value
            for index in range(5):
                chk ^= gen[index] if ((top >> index) & 1) else 0
        return chk

    def hrp_expand(hrp):
        return [ord(ch) >> 5 for ch in hrp] + [0] + [ord(ch) & 31 for ch in hrp]

    data: list[int] = []
    acc = 0
    bits = 0
    for byte in bytes.fromhex(pubkey_hex):
        acc = (acc << 8) | byte
        bits += 8
        while bits >= 5:
            bits -= 5
            data.append((acc >> bits) & 31)
    if bits:
        data.append((acc << (5 - bits)) & 31)
    values = hrp_expand("npub") + data
    pm = polymod(values + [0, 0, 0, 0, 0, 0]) ^ 1
    checksum = [(pm >> 5 * (5 - index)) & 31 for index in range(6)]
    return "npub1" + "".join(charset[digit] for digit in data + checksum)


# ---------------------------------------------------------------------------
# 1. Diff baseline verification and canonicalization
# ---------------------------------------------------------------------------


def test_canonicalize_diff_markdown_normalizes_unicode_controls_and_noise() -> None:
    raw = "Ｃａｆé\u200b\u202e \r\n  Price   $9 \r\nUpdated 2026-01-01T00:00:00Z\r\nAccept all cookies"
    other = "Café\nPrice $9\nUpdated 2026-12-31T23:59:59Z\nAccept all cookies"
    canonical = canonicalize_diff_markdown(raw, ignore_noise=True)
    assert unicodedata.normalize("NFKC", "Ｃａｆé") in canonical
    assert "\u200b" not in canonical and "\u202e" not in canonical
    assert "\r" not in canonical
    assert canonical == canonicalize_diff_markdown(other, ignore_noise=True)
    assert canonical == "Café\nPrice $9\nUpdated <TIMESTAMP>"
    assert "cookie" not in canonical.lower()
    # Deterministic idempotence.
    assert canonicalize_diff_markdown(canonical, ignore_noise=True) == canonical
    # ignore_noise=False keeps the timestamp and cookie line.
    noisy = canonicalize_diff_markdown(raw, ignore_noise=False)
    assert "2026-01-01T00:00:00Z" in noisy and "cookie" in noisy.lower()
    semantic = compute_semantic_diff(raw, other, ignore_noise=True)
    assert semantic["changed"] is False
    assert semantic["canonical_sha256"] == hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def test_diff_rejects_baseline_hash_mismatch_with_422(tmp_path: Path) -> None:
    app, _, fetcher = _app(tmp_path)
    baseline = "# Pricing\nStarter plan costs $9 per month.\n"
    wrong = "0" * 64
    with TestClient(app) as client:
        _, response = _paid_post(
            client,
            "/v1/diff",
            {
                "url": "https://example.com/pricing",
                "baseline_markdown": baseline,
                "baseline_sha256": wrong,
                "ignore_noise": True,
            },
        )
        assert response.status_code == 422, response.text
        assert response.json()["error"] == "baseline_hash_mismatch"
        # A canonical baseline digest is accepted together with baseline_markdown.
        canonical_baseline = canonicalize_diff_markdown(baseline, ignore_noise=True)
        canonical_sha = hashlib.sha256(canonical_baseline.encode("utf-8")).hexdigest()
        _, accepted = _paid_post(
            client,
            "/v1/diff-monitor",
            {
                "url": "https://example.com/pricing",
                "baseline_markdown": baseline,
                "baseline_sha256": canonical_sha,
                "ignore_noise": True,
            },
        )
        assert accepted.status_code == 200, accepted.text
        body = accepted.json()
        assert body["current_sha256"] != body["canonical_sha256"]
        assert body["baseline_sha256"] == canonical_sha
        assert body["baseline_canonical_sha256"] == canonical_sha
        assert body["canonical_sha256"] != body["baseline_canonical_sha256"]
        assert body["hash_matched"] is False
        assert len(fetcher.calls) == 1


def test_diff_hash_only_ignore_noise_uses_canonical_digest(tmp_path: Path) -> None:
    first_html = (
        "<!doctype html><html><head><title>Pricing</title></head><body><article>"
        "<h1>Pricing</h1><p>Starter plan costs $9 per month.</p>"
        "<p>Updated 2026-01-01T00:00:00Z</p><p>Accept all cookies</p></article></body></html>"
    )
    second_html = (
        "<!doctype html><html><head><title>Pricing</title></head><body><article>"
        "<h1>Pricing</h1><p>Starter plan costs $9 per month.</p>"
        "<p>Updated 2026-12-31T23:59:59Z</p><p>Cookie settings</p></article></body></html>"
    )
    app, _, fetcher = _app(tmp_path, html=first_html)
    with TestClient(app) as client:
        _, first = _paid_post(
            client,
            "/v1/diff",
            {"url": "https://example.com/pricing", "ignore_noise": True},
        )
        assert first.status_code == 200, first.text
        first_body = first.json()
        canonical_sha = first_body["canonical_sha256"]
        assert canonical_sha != first_body["current_sha256"]
        _, changed_hash = _paid_post(
            client,
            "/v1/diff",
            {
                "url": "https://example.com/pricing",
                "baseline_sha256": "0" * 64,
                "ignore_noise": True,
            },
        )
        assert changed_hash.status_code == 200, changed_hash.text
        assert changed_hash.json()["changed"] is True
        assert changed_hash.json()["change_ratio"] == 1.0
        fetcher._html = second_html
        _, second = _paid_post(
            client,
            "/v1/diff",
            {
                "url": "https://example.com/pricing",
                "baseline_sha256": canonical_sha,
                "ignore_noise": True,
            },
        )
        assert second.status_code == 200, second.text
        second_body = second.json()
        assert second_body["hash_matched"] is True
        assert second_body["changed"] is False
        assert second_body["change_ratio"] == 0.0
        assert second_body["canonical_sha256"] == canonical_sha
        assert second_body["current_sha256"] != first_body["current_sha256"]
        assert second_body["added_lines"] == [] and second_body["removed_lines"] == []


# ---------------------------------------------------------------------------
# 2. Proof layer: ledger, verification, feed, chained diff, consumptions
# ---------------------------------------------------------------------------


def test_observation_attestation_ledger_verify_batch_and_feed(tmp_path: Path) -> None:
    app, settings, _ = _app(tmp_path)
    npub = _npub_encode("11" * 32)
    with TestClient(app) as client:
        challenge = request_challenge(client, "/v1/clean-markdown", {"url": "https://example.com/pricing"})
        paid = client.post(
            "/v1/clean-markdown",
            json={"url": "https://example.com/pricing"},
            headers={**auth_headers(challenge), "X-Agent-Npub": npub},
        )
        assert paid.status_code == 200, paid.text
        receipt = _decode_receipt(paid.headers["x-l402-receipt"])
        attestation = receipt["observation_attestation"]
        assert attestation["aud"] == "satfetch:observation:v1"
        assert attestation["usage"] == "escrow_or_receipt_verify"
        assert attestation["expires_at_utc"] > attestation["fetched_at_utc"]
        assert attestation["canonical_sha256"]
        assert attestation["domain_commitment"]
        assert attestation["subject_commitment"]
        assert attestation["chain_parent_id"] is None
        assert "https://example.com" not in json.dumps(attestation)
        # Receipt verification still passes with the extended attestation.
        verify_receipt = client.post(
            "/v1/verify-receipt",
            json={"receipt": paid.headers["x-l402-receipt"], "response_sha256": receipt["response_sha256"]},
        )
        assert verify_receipt.status_code == 200, verify_receipt.text
        assert verify_receipt.json()["valid"] is True
        # Stored row and chain are present.
        row = app.state.store.get_observation_attestation(attestation["attestation_id"])
        assert row is not None
        assert row["endpoint"] == "/v1/clean-markdown"
        assert row["content_sha256"] == attestation["content_sha256"]
        assert app.state.store.verify_observation_chain() is True

        # Full-object verify, with URL/content/subject expectations.
        verified = client.post(
            ATTESTATION_VERIFY_PATH,
            json={
                "attestation": attestation,
                "expected_url": "https://example.com/pricing",
                "expected_content_sha256": attestation["content_sha256"],
                "expected_subject_npub": npub,
            },
        )
        assert verified.status_code == 200, verified.text
        vbody = verified.json()
        assert vbody["valid"] is True and vbody["ledger_anchored"] is True
        assert vbody["chain_valid"] is True
        assert vbody["attestation_id"] == attestation["attestation_id"]
        assert "url" not in vbody
        # Lookup by attestation_id.
        by_id = client.post(ATTESTATION_VERIFY_PATH, json={"attestation_id": attestation["attestation_id"]})
        assert by_id.status_code == 200, by_id.text
        assert by_id.json()["valid"] is True
        # Expectation mismatches fail without echoing the expected URL.
        wrong_url = client.post(
            ATTESTATION_VERIFY_PATH,
            json={"attestation_id": attestation["attestation_id"], "expected_url": "https://example.com/other"},
        )
        assert wrong_url.status_code == 400 and wrong_url.json()["error"] == "attestation_url_mismatch"
        wrong_content = client.post(
            ATTESTATION_VERIFY_PATH,
            json={"attestation_id": attestation["attestation_id"], "expected_content_sha256": "0" * 64},
        )
        assert wrong_content.status_code == 400 and wrong_content.json()["error"] == "attestation_content_mismatch"
        wrong_subject = client.post(
            ATTESTATION_VERIFY_PATH,
            json={
                "attestation_id": attestation["attestation_id"],
                "expected_subject_npub": _npub_encode("22" * 32),
            },
        )
        assert wrong_subject.status_code == 400 and wrong_subject.json()["error"] == "attestation_subject_mismatch"
        # Tampered object fails signature verification.
        tampered = dict(attestation)
        tampered["content_sha256"] = "0" * 64
        tampered_result = client.post(ATTESTATION_VERIFY_PATH, json={"attestation": tampered})
        assert tampered_result.status_code == 400 and tampered_result.json()["valid"] is False
        # Unknown id is 404.
        unknown = client.post(ATTESTATION_VERIFY_PATH, json={"attestation_id": "0" * 16})
        assert unknown.status_code == 404 and unknown.json()["error"] == "attestation_not_found"

        # Batch verification: mixed valid and tampered items.
        batch = client.post(
            ATTESTATION_VERIFY_BATCH_PATH,
            json={"items": [attestation, tampered, {"attestation_id": attestation["attestation_id"]}]},
        )
        assert batch.status_code == 200, batch.text
        batch_body = batch.json()
        assert batch_body["total"] == 3
        assert batch_body["valid_count"] == 2
        assert batch_body["invalid_count"] == 1
        assert [item["valid"] for item in batch_body["results"]] == [True, False, True]
        too_many = client.post(
            ATTESTATION_VERIFY_BATCH_PATH,
            json={"attestations": [{"attestation_id": attestation["attestation_id"]}] * 21},
        )
        assert too_many.status_code == 422

        # Public feed exposes commitments only, never plaintext URLs or bodies.
        feed = client.get(ATTESTATIONS_FEED_PATH, params={"limit": 50})
        assert feed.status_code == 200, feed.text
        feed_body = feed.json()
        assert feed_body["append_only"] is True
        assert feed_body["count"] >= 1
        assert feed_body["attestations"][0]["attestation_id"] == attestation["attestation_id"]
        assert "https://example.com" not in feed.text
        assert "Starter plan costs" not in feed.text
        filtered = client.get(
            ATTESTATIONS_FEED_PATH,
            params={"endpoint": "/v1/clean-markdown", "domain_commitment": attestation["domain_commitment"]},
        )
        assert filtered.status_code == 200
        assert all(item["endpoint"] == "/v1/clean-markdown" for item in filtered.json()["attestations"])
        assert filtered.json()["count"] >= 1


def test_observation_hash_chain_detects_tampering_and_web_search_persists(tmp_path: Path) -> None:
    class RecordingSearch:
        backend = "duckduckgo_lite"

        async def search_with_backend(self, query: str, max_results: int, *, allow_paid_providers: bool = True):
            return [SearchHit("Hit", "https://example.com/hit", "Snippet", 1)], "duckduckgo_lite"

    app, _, _ = _app(tmp_path, search_service=RecordingSearch())
    with TestClient(app) as client:
        _, paid = _paid_post(client, "/v1/web-search", {"query": "l402", "max_results": 3})
        assert paid.status_code == 200, paid.text
        receipt = _decode_receipt(paid.headers["x-l402-receipt"])
        attestation = receipt["observation_attestation"]
        assert attestation["endpoint"] == "/v1/web-search"
        row = app.state.store.get_observation_attestation(attestation["attestation_id"])
        assert row is not None and row["endpoint"] == "/v1/web-search"
        assert app.state.store.verify_observation_chain() is True
        # Feed pagination before cursor.
        first_page = client.get(ATTESTATIONS_FEED_PATH, params={"limit": 1})
        assert first_page.status_code == 200
        assert first_page.json()["attestations"][0]["attestation_id"] == attestation["attestation_id"]
        # Tamper a chained row: verification must fail.
        conn = sqlite3.connect(tmp_path / "api_state.db")
        conn.execute(
            "UPDATE observation_attestations SET row_hash = ? WHERE attestation_id = ?",
            ("0" * 64, attestation["attestation_id"]),
        )
        conn.commit()
        conn.close()
        assert app.state.store.verify_observation_chain() is False
        broken = client.post(ATTESTATION_VERIFY_PATH, json={"attestation_id": attestation["attestation_id"]})
        assert broken.status_code == 400
        assert broken.json()["error"] in ("attestation_chain_invalid", "attestation_ledger_mismatch")


def test_attestation_diff_chains_and_rejects_mismatch_and_replay(tmp_path: Path) -> None:
    app, _, fetcher = _app(tmp_path)
    with TestClient(app) as client:
        _, baseline_paid = _paid_post(client, "/v1/clean-markdown", {"url": "https://example.com/pricing"})
        assert baseline_paid.status_code == 200, baseline_paid.text
        baseline_markdown = baseline_paid.json()["markdown"]
        baseline = _decode_receipt(baseline_paid.headers["x-l402-receipt"])["observation_attestation"]
        baseline_id = baseline["attestation_id"]

        # Updated live page.
        fetcher._html = BASE_HTML.replace("$9 per month", "$12 per month") + "<p>New annual plan added.</p>"
        # Wrong URL is rejected before content comparison.
        _, wrong_url = _paid_post(
            client,
            ATTESTATION_DIFF_PATH,
            {
                "url": "https://example.com/other",
                "baseline_attestation_id": baseline_id,
                "baseline_markdown": baseline_markdown,
            },
        )
        assert wrong_url.status_code == 422, wrong_url.text
        assert wrong_url.json()["error"] == "attestation_url_mismatch"
        # Wrong baseline content is rejected.
        _, wrong_content = _paid_post(
            client,
            ATTESTATION_DIFF_PATH,
            {
                "url": "https://example.com/pricing",
                "baseline_attestation_id": baseline_id,
                "baseline_markdown": baseline_markdown + "tampered",
            },
        )
        assert wrong_content.status_code == 422, wrong_content.text
        assert wrong_content.json()["error"] == "attestation_content_mismatch"
        # Correct diff succeeds and appends a chained child attestation.
        _, diff_response = _paid_post(
            client,
            ATTESTATION_DIFF_PATH,
            {
                "url": "https://example.com/pricing",
                "baseline_attestation_id": baseline_id,
                "baseline_markdown": baseline_markdown,
                "ignore_noise": True,
            },
        )
        assert diff_response.status_code == 200, diff_response.text
        body = diff_response.json()
        assert body["chain_parent_id"] == baseline_id
        assert body["baseline_attestation_id"] == baseline_id
        child = body["observation_attestation"]
        assert child["chain_parent_id"] == baseline_id
        assert child["attestation_id"] != baseline_id
        assert child["endpoint"] == ATTESTATION_DIFF_PATH
        assert child["content_sha256"] == body["current_sha256"]
        assert child["canonical_sha256"] == body["canonical_sha256"]
        assert body["changed"] is True
        assert "$12" in " ".join(body["added_lines"]) or "$12" in " ".join(body["removed_lines"])
        assert app.state.store.verify_observation_chain() is True
        verified_child = client.post(
            ATTESTATION_VERIFY_PATH,
            json={
                "attestation_id": child["attestation_id"],
                "expected_url": "https://example.com/pricing",
            },
        )
        assert verified_child.status_code == 200, verified_child.text
        assert verified_child.json()["attestation"]["chain_parent_id"] == baseline_id
        # Replaying the consumed baseline is rejected.
        _, replay = _paid_post(
            client,
            ATTESTATION_DIFF_PATH,
            {
                "url": "https://example.com/pricing",
                "baseline_attestation_id": baseline_id,
                "baseline_markdown": baseline_markdown,
            },
        )
        assert replay.status_code == 409, replay.text
        assert replay.json()["error"] == "attestation_already_bound"
        # The header receipt for the diff is itself chained to the baseline and commits
        # to the same live page content hash as the response body.
        header = _decode_receipt(diff_response.headers["x-l402-receipt"])["observation_attestation"]
        assert header["endpoint"] == ATTESTATION_DIFF_PATH
        assert header["chain_parent_id"] == baseline_id
        assert header["content_sha256"] == body["current_sha256"]
        assert header["canonical_sha256"] == body["canonical_sha256"]
        header_verified = client.post(
            ATTESTATION_VERIFY_PATH,
            json={
                "attestation_id": header["attestation_id"],
                "expected_url": "https://example.com/pricing",
                "expected_content_sha256": body["current_sha256"],
            },
        )
        assert header_verified.status_code == 200, header_verified.text
        assert header_verified.json()["valid"] is True
        assert app.state.store.verify_observation_chain() is True


def test_cross_scope_attestation_consumption_replay_is_rejected(tmp_path: Path) -> None:
    app, settings, fetcher = _app(tmp_path)
    with TestClient(app) as client:
        client_auth = _prepaid_auth(client, 500)
        executor_auth = _prepaid_auth(client, 100)
        _, baseline_paid = _paid_post(client, "/v1/clean-markdown", {"url": "https://example.com/pricing"})
        source_attestation = _decode_receipt(baseline_paid.headers["x-l402-receipt"])["observation_attestation"]
        # Ensure the observation timestamp is not earlier than the escrow creation second.
        future_fetched = (datetime.now(timezone.utc) + timedelta(seconds=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
        baseline = ReceiptService(settings).sign_observation_attestation(
            endpoint="/v1/clean-markdown",
            target_text="https://example.com/pricing",
            content_sha256=source_attestation["content_sha256"],
            canonical_sha256=source_attestation["canonical_sha256"],
            fetched_at_utc=future_fetched,
        )
        app.state.store.record_observation_attestation(baseline)
        created = client.post(
            "/v1/escrow/create",
            json={
                "amount_sats": 50,
                "description": "Cross-scope consumption test",
                "expected_sha256": baseline["content_sha256"],
                "verifier_token": "verifier-token-123",
            },
            headers=client_auth,
        )
        assert created.status_code == 200, created.text
        escrow_id = created.json()["escrow_id"]
        submitted = client.post(
            "/v1/escrow/submit",
            json={"escrow_id": escrow_id, "result": "different"},
            headers=executor_auth,
        )
        assert submitted.status_code == 200, submitted.text
        verified = client.post(
            "/v1/escrow/verify",
            json={
                "escrow_id": escrow_id,
                "approve": True,
                "verifier_token": "verifier-token-123",
                "observation_attestation": baseline,
            },
        )
        assert verified.status_code == 200, verified.text
        assert verified.json()["released"] is True
        assert verified.json()["attestation_bound"] is True
        row = sqlite3.connect(tmp_path / "api_state.db")
        consumption = row.execute(
            "SELECT scope, consumer_ref FROM attestation_consumptions WHERE attestation_id = ?",
            (baseline["attestation_id"],),
        ).fetchone()
        row.close()
        assert consumption is not None and consumption[0] == "escrow"
        # Same attestation cannot be consumed in the attestation_diff scope.
        fetcher._html = BASE_HTML.replace("$9", "$10")
        _, diff_replay = _paid_post(
            client,
            ATTESTATION_DIFF_PATH,
            {"url": "https://example.com/pricing", "baseline_attestation_id": baseline["attestation_id"]},
        )
        assert diff_replay.status_code == 409, diff_replay.text
        assert diff_replay.json()["error"] == "attestation_already_bound"
        # And a second escrow verification cannot rebind it either.
        assert app.state.store.consume_attestation(
            attestation_id=baseline["attestation_id"], scope="escrow", consumer_ref="other-escrow"
        )["ok"] is False


# ---------------------------------------------------------------------------
# 3. Deterministic fact-claim verifier
# ---------------------------------------------------------------------------


def test_fact_verify_supported_contradicted_not_found_and_zero_hallucination(tmp_path: Path) -> None:
    app, _, _ = _app(tmp_path)
    with TestClient(app) as client:
        _, clean = _paid_post(client, "/v1/clean-markdown", {"url": "https://example.com/pricing"})
        assert clean.status_code == 200, clean.text
        markdown = clean.json()["markdown"]
        claims = [
            "The Pro plan costs $19 per month.",
            "The Pro plan costs $29 per month.",
            "The Enterprise plan costs $99 per month.",
            "The launch date is 2026-03-15.",
            "The launch date is 2026-03-16.",
        ]
        _, response = _paid_post(
            client,
            FACT_VERIFY_PATH,
            {"url": "https://example.com/pricing", "claims": claims, "render_js": False},
        )
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["render_js"] is False
        assert hashlib.sha256(markdown.encode("utf-8")).hexdigest() == body["content_sha256"]
        assert body["fetched_at_utc"].endswith("Z")
        assert body["claims"] == body["results"]
        results = body["claims"]
        assert [item["claim"] for item in results] == claims
        by_claim = {item["claim"]: item for item in results}
        supported = by_claim["The Pro plan costs $19 per month."]
        assert supported["verdict"] == "supported"
        assert 0.0 <= supported["confidence"] <= 1.0
        assert supported["quote"] and supported["quote"] in markdown
        assert len(supported["quote"]) <= 300
        assert supported["section_heading"] == "Plans"
        numeric_mismatch = by_claim["The Pro plan costs $29 per month."]
        assert numeric_mismatch["verdict"] == "contradicted"
        assert numeric_mismatch["quote"] and "$19" in numeric_mismatch["quote"]
        missing = by_claim["The Enterprise plan costs $99 per month."]
        assert missing["verdict"] == "not_found"
        assert missing["confidence"] == 0.0
        assert missing["quote"] is None
        date_supported = by_claim["The launch date is 2026-03-15."]
        assert date_supported["verdict"] == "supported"
        assert date_supported["quote"] and date_supported["quote"] in markdown
        date_mismatch = by_claim["The launch date is 2026-03-16."]
        assert date_mismatch["verdict"] == "contradicted"
        # Every returned quote is verbatim from the page or null.
        for item in results:
            assert item["verdict"] in ("supported", "contradicted", "not_found")
            assert 0.0 <= item["confidence"] <= 1.0
            if item["verdict"] == "not_found":
                assert item["quote"] is None
            else:
                assert item["quote"] and item["quote"] in markdown and len(item["quote"]) <= 300
        # Receipt header is signed and anchored in the ledger.
        receipt_token = response.headers["x-l402-receipt"]
        receipt = _decode_receipt(receipt_token)
        attestation = receipt["observation_attestation"]
        assert attestation["endpoint"] == FACT_VERIFY_PATH
        assert attestation["content_sha256"] == body["content_sha256"]
        assert attestation["canonical_sha256"] == body["canonical_sha256"]
        assert app.state.store.get_observation_attestation(attestation["attestation_id"]) is not None
        verified_fact = client.post(
            ATTESTATION_VERIFY_PATH,
            json={
                "attestation_id": attestation["attestation_id"],
                "expected_url": "https://example.com/pricing",
                "expected_content_sha256": body["content_sha256"],
            },
        )
        assert verified_fact.status_code == 200, verified_fact.text
        assert verified_fact.json()["valid"] is True
        verify_receipt = client.post(
            "/v1/verify-receipt",
            json={"receipt": receipt_token, "response_sha256": receipt["response_sha256"]},
        )
        assert verify_receipt.status_code == 200 and verify_receipt.json()["valid"] is True

        # Validation bounds: 0/11 claims, oversized claim, non-boolean render_js.
        for bad_payload in (
            {"url": "https://example.com/pricing", "claims": []},
            {"url": "https://example.com/pricing", "claims": ["claim"] * 11},
            {"url": "https://example.com/pricing", "claims": ["x" * 301]},
            {"url": "https://example.com/pricing", "claims": ["ok"], "render_js": "yes"},
        ):
            challenge = client.post(FACT_VERIFY_PATH, json=bad_payload)
            assert challenge.status_code in (402, 422)
        # Always paid, including render_js, with dynamic price.
        challenge = request_challenge(client, FACT_VERIFY_PATH, {"url": "https://example.com/app", "claims": ["ok"], "render_js": True})
        assert challenge["price_sats"] == 50
        challenge_static = request_challenge(client, FACT_VERIFY_PATH, {"url": "https://example.com/app", "claims": ["ok"]})
        assert challenge_static["price_sats"] == 25


def test_fact_verify_render_js_and_no_quote_hallucination_on_empty_page(tmp_path: Path) -> None:
    renderer = FakeRenderer(html="<html><head><title>App</title></head><body><h1>App</h1><p>Rendered price is $42.</p></body></html>")
    app, _, fetcher = _app(tmp_path, html="<html><body><p>Static wrong $1</p></body></html>", renderer=renderer)
    with TestClient(app) as client:
        _, response = _paid_post(
            client,
            FACT_VERIFY_PATH,
            {"url": "https://example.com/app", "claims": ["The rendered price is $42."], "render_js": True},
        )
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["render_js"] is True
        assert body["claims"][0]["verdict"] == "supported"
        assert renderer.calls == [("https://example.com/app", None)]
        assert fetcher.calls == []
        # Claims absent from a real page are never invented.
        empty_html = "<html><body><h1>Welcome</h1><p>This portal describes our company.</p></body></html>"
        app2, _, _ = _app(tmp_path / "empty", html=empty_html)
        with TestClient(app2) as client2:
            _, empty = _paid_post(
                client2,
                FACT_VERIFY_PATH,
                {"url": "https://example.com/empty", "claims": ["Revenue grew 500% in 2025."]},
            )
            assert empty.status_code == 200, empty.text
            result = empty.json()["claims"][0]
            assert result["verdict"] == "not_found"
            assert result["quote"] is None
            assert result["confidence"] == 0.0


# ---------------------------------------------------------------------------
# 4. Multi-agent prepaid delegation sub-tokens
# ---------------------------------------------------------------------------


def test_prepaid_delegation_caps_allowlists_nested_and_revoke_accounting(tmp_path: Path) -> None:
    app, _, _ = _app(tmp_path)
    with TestClient(app) as client:
        parent_auth = _prepaid_auth(client, 500)
        store = app.state.store
        assert store.verify_accounting_invariant() is True

        # Validation bounds.
        for bad in (
            {"max_sats": 9},
            {"max_sats": 5001},
            {"max_sats": 100, "ttl_seconds": 59},
            {"max_sats": 100, "ttl_seconds": 86401},
            {"max_sats": 100, "allowed_endpoints": ["/admin"]},
            {"max_sats": 100, "allowed_domains": ["https://example.com"]},
        ):
            response = client.post(PREPAID_DELEGATE_PATH, json=bad, headers=parent_auth)
            assert response.status_code == 422, (bad, response.status_code, response.text)
        # Insufficient parent balance leaves balances untouched.
        insufficient = client.post(PREPAID_DELEGATE_PATH, json={"max_sats": 5000}, headers=parent_auth)
        assert insufficient.status_code == 402, insufficient.text
        assert insufficient.json()["error"] == "insufficient_prepaid_balance"
        assert store.verify_accounting_invariant() is True

        delegated = client.post(
            PREPAID_DELEGATE_PATH,
            json={
                "max_sats": 100,
                "ttl_seconds": 3600,
                "allowed_endpoints": ["/v1/clean-markdown"],
                "allowed_domains": ["example.com"],
            },
            headers=parent_auth,
        )
        assert delegated.status_code == 200, delegated.text
        child = delegated.json()
        assert child["authorization"].startswith("L402 ")
        assert child["l402_token"]
        assert child["fee_sats"] == 5
        assert child["max_sats"] == 100
        assert child["balance_sats"] == 100
        # 500-sat top-up credits a 5% bonus (525 spendable sats).
        assert child["parent_balance_sats"] == 420
        assert child["allowed_endpoints"] == ["/v1/clean-markdown"]
        assert child["allowed_domains"] == ["example.com"]
        assert store.verify_accounting_invariant() is True
        assert store.prepaid_balance(child["payment_id"]) == 100
        assert store.prepaid_balance(child["parent_payment_id"]) == 420
        child_auth = {"Authorization": child["authorization"]}

        # Allowed endpoint and domain succeed and deduct from the child cap.
        allowed = client.post(
            "/v1/clean-markdown",
            json={"url": "https://example.com/pricing"},
            headers=child_auth,
        )
        assert allowed.status_code == 200, allowed.text
        assert allowed.headers["x-l402-balance-remaining"] == "90"
        assert store.prepaid_balance(child["payment_id"]) == 90
        # Endpoint allowlist violation.
        forbidden_endpoint = client.post(
            "/v1/extract-metadata",
            json={"url": "https://example.com/pricing"},
            headers=child_auth,
        )
        assert forbidden_endpoint.status_code == 403, forbidden_endpoint.text
        assert forbidden_endpoint.json()["error"] == "delegated_endpoint_forbidden"
        # Domain allowlist violation.
        forbidden_domain = client.post(
            "/v1/clean-markdown",
            json={"url": "https://other.example/pricing"},
            headers=child_auth,
        )
        assert forbidden_domain.status_code == 403, forbidden_domain.text
        assert forbidden_domain.json()["error"] == "delegated_domain_forbidden"
        # Nested sub-delegation is forbidden.
        nested = client.post(
            PREPAID_DELEGATE_PATH,
            json={"max_sats": 20},
            headers=child_auth,
        )
        assert nested.status_code == 403, nested.text
        assert nested.json()["error"] == "delegated_endpoint_forbidden"
        assert nested.json().get("reason") == "nested_delegation_forbidden"
        assert store.verify_accounting_invariant() is True

        # Tiny cap is enforced to zero on the next call.
        tiny = client.post(
            PREPAID_DELEGATE_PATH,
            json={"max_sats": 10, "allowed_endpoints": ["/v1/clean-markdown"]},
            headers=parent_auth,
        )
        assert tiny.status_code == 200, tiny.text
        tiny_body = tiny.json()
        tiny_auth = {"Authorization": tiny_body["authorization"]}
        first = client.post("/v1/clean-markdown", json={"url": "https://example.com/pricing"}, headers=tiny_auth)
        assert first.status_code == 200, first.text
        assert first.headers["x-l402-balance-remaining"] == "0"
        second = client.post("/v1/clean-markdown", json={"url": "https://example.com/pricing"}, headers=tiny_auth)
        assert second.status_code == 402, second.text
        assert second.json()["reason"] == "prepaid_insufficient_balance"
        assert store.prepaid_balance(tiny_body["payment_id"]) == 0
        assert store.verify_accounting_invariant() is True
        # Parent paid 5 fee + 10 for tiny and 5 fee + 100 for child: 420 - 15 = 405.
        assert store.prepaid_balance(child["parent_payment_id"]) == 405

        # Revoke returns unused child sats to the parent and disables the child token.
        revoked = client.post(
            PREPAID_DELEGATE_REVOKE_PATH,
            json={"child_payment_id": child["payment_id"]},
            headers=parent_auth,
        )
        assert revoked.status_code == 200, revoked.text
        revoke_body = revoked.json()
        assert revoke_body["status"] == "revoked"
        assert revoke_body["returned_sats"] == 90
        assert revoke_body["parent_balance_sats"] == 495
        assert store.prepaid_balance(child["payment_id"]) == 0
        assert store.verify_accounting_invariant() is True
        inactive = client.post(
            "/v1/clean-markdown",
            json={"url": "https://example.com/pricing"},
            headers=child_auth,
        )
        assert inactive.status_code == 403, inactive.text
        assert inactive.json()["error"] == "delegated_token_inactive"
        repeated = client.post(
            PREPAID_DELEGATE_REVOKE_PATH,
            json={"child_payment_id": child["payment_id"]},
            headers=parent_auth,
        )
        assert repeated.status_code == 200
        assert repeated.json()["already_revoked"] is True
        assert repeated.json()["returned_sats"] == 0
        # Revoking the tiny child returns its zero balance and keeps the invariant.
        tiny_revoke = client.post(
            PREPAID_DELEGATE_REVOKE_PATH,
            json={"child_payment_id": tiny_body["payment_id"]},
            headers=parent_auth,
        )
        assert tiny_revoke.status_code == 200 and tiny_revoke.json()["returned_sats"] == 0
        assert store.verify_accounting_invariant() is True


def test_delegated_token_allowlists_apply_to_escrow_routes(tmp_path: Path) -> None:
    app, _, _ = _app(tmp_path)
    with TestClient(app) as client:
        parent_auth = _prepaid_auth(client, 500)
        store = app.state.store
        # Endpoint allowlist blocks escrow even though escrow spends prepaid credit.
        endpoint_only = client.post(
            PREPAID_DELEGATE_PATH,
            json={"max_sats": 50, "allowed_endpoints": ["/v1/clean-markdown"]},
            headers=parent_auth,
        )
        assert endpoint_only.status_code == 200, endpoint_only.text
        endpoint_child = endpoint_only.json()
        endpoint_auth = {"Authorization": endpoint_child["authorization"]}
        blocked_endpoint = client.post(
            "/v1/escrow/create",
            json={
                "amount_sats": 10,
                "description": "Delegated escrow attempt",
                "expected_sha256": "0" * 64,
            },
            headers=endpoint_auth,
        )
        assert blocked_endpoint.status_code == 403, blocked_endpoint.text
        assert blocked_endpoint.json()["error"] == "delegated_endpoint_forbidden"
        assert store.prepaid_balance(endpoint_child["payment_id"]) == 50
        # Domain-only allowlist fails closed on escrow because no target domain exists.
        domain_only = client.post(
            PREPAID_DELEGATE_PATH,
            json={"max_sats": 50, "allowed_domains": ["example.com"]},
            headers=parent_auth,
        )
        assert domain_only.status_code == 200, domain_only.text
        domain_child = domain_only.json()
        domain_auth = {"Authorization": domain_child["authorization"]}
        blocked_domain = client.post(
            "/v1/escrow/create",
            json={
                "amount_sats": 10,
                "description": "Delegated escrow attempt",
                "expected_sha256": "0" * 64,
            },
            headers=domain_auth,
        )
        assert blocked_domain.status_code == 403, blocked_domain.text
        assert blocked_domain.json()["error"] == "delegated_domain_forbidden"
        assert store.prepaid_balance(domain_child["payment_id"]) == 50
        # Explicit escrow endpoint allowance with no domain restriction is permitted.
        escrow_child = client.post(
            PREPAID_DELEGATE_PATH,
            json={"max_sats": 100, "allowed_endpoints": ["/v1/escrow/create", "/v1/escrow/submit"]},
            headers=parent_auth,
        )
        assert escrow_child.status_code == 200, escrow_child.text
        escrow_child_body = escrow_child.json()
        escrow_auth = {"Authorization": escrow_child_body["authorization"]}
        created = client.post(
            "/v1/escrow/create",
            json={
                "amount_sats": 10,
                "description": "Delegated escrow allowed",
                "expected_sha256": "0" * 64,
            },
            headers=escrow_auth,
        )
        assert created.status_code == 200, created.text
        assert created.json()["escrow_id"]
        assert store.prepaid_balance(escrow_child_body["payment_id"]) < 100
        assert store.verify_accounting_invariant() is True


def test_prepaid_delegation_rejects_unauthorized_and_tracks_accounting_report(tmp_path: Path) -> None:
    app, _, _ = _app(tmp_path)
    with TestClient(app) as client:
        # Missing/invalid auth on delegate and revoke.
        assert client.post(PREPAID_DELEGATE_PATH, json={"max_sats": 50}).status_code == 401
        assert client.post(
            PREPAID_DELEGATE_PATH, json={"max_sats": 50}, headers={"Authorization": "L402 bad:bad"}
        ).status_code == 401
        assert client.post(PREPAID_DELEGATE_REVOKE_PATH, json={}).status_code == 401
        def accounting_snapshot() -> dict[str, Any]:
            conn = sqlite3.connect(tmp_path / "api_state.db")
            conn.row_factory = sqlite3.Row
            try:
                return compute_accounting(conn, 75_000.0, time.time())
            finally:
                conn.close()

        # Delegation flow with a parent top-up containing bonus credit.
        parent_auth = _prepaid_auth(client, 5000)
        store = app.state.store
        before = accounting_snapshot()
        assert before["collected_cash_sats"] == before["realized_revenue_sats"] + before["deferred_revenue_sats"]
        delegated = client.post(
            PREPAID_DELEGATE_PATH,
            json={"max_sats": 1000, "ttl_seconds": 120, "allowed_endpoints": ["/v1/clean-markdown"]},
            headers=parent_auth,
        )
        assert delegated.status_code == 200, delegated.text
        child = delegated.json()
        after = accounting_snapshot()
        assert after["collected_cash_sats"] == after["realized_revenue_sats"] + after["deferred_revenue_sats"]
        assert after["deferred_revenue_sats"] < before["deferred_revenue_sats"]
        assert after["realized_revenue_sats"] == before["realized_revenue_sats"] + 5
        assert after["realized_revenue_eur"] > before["realized_revenue_eur"]
        assert store.verify_accounting_invariant() is True
        # Revoke via the child token itself is allowed.
        token = child["l402_token"]
        revoke_self = client.post(
            PREPAID_DELEGATE_REVOKE_PATH,
            headers={"Authorization": f"L402 {token}"},
        )
        assert revoke_self.status_code == 200, revoke_self.text
        assert revoke_self.json()["returned_sats"] == 1000
        final_report = accounting_snapshot()
        assert final_report["collected_cash_sats"] == (
            final_report["realized_revenue_sats"] + final_report["deferred_revenue_sats"]
        )
        assert store.verify_accounting_invariant() is True

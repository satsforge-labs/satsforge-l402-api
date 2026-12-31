"""v1.2.2 Batch G regression tests for the four AI-native capabilities.

Covers deterministic token-budget compaction, the shared noise-aware semantic
diff engine, signed Web Proof Oracle observation attestations with escrow
binding and replay blocking, and zero-hallucination schema extraction on
clean-markdown and render-extract (including the dynamic 25-sat paid price).
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import time
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.catalog import DIFF_PATH, DIFF_MONITOR_PATH
from app.compaction import compact_markdown, split_markdown_sections, tokenize_query
from app.escrow import verify_escrow_observation_attestation
from app.extraction import run_clean_markdown
from app.models import (
    BatchMarkdownRequest,
    CleanMarkdownRequest,
    DiffMonitorRequest,
    DiffRequest,
    PdfToMarkdownRequest,
    RenderExtractRequest,
)
from app.receipts import (
    OBSERVATION_ATTESTATION_SCHEME,
    ReceiptService,
    canonical_url_for_commitment,
    url_commitment,
    verify_url_commitment,
)
from app.semantic_diff import compute_semantic_diff, filter_dynamic_noise
from test_suite import (
    TEST_SECRET,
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


def _settings(tmp_path: Path, **overrides: Any):
    values = {**HIGH_INVOICE_LIMITS, "free_calls_per_window": 0}
    values.update(overrides)
    return make_settings(tmp_path, **values)


def _app(tmp_path: Path, *, html: str | None = None, renderer: FakeRenderer | None = None, **overrides: Any):
    settings = _settings(tmp_path, **overrides)
    fetcher = FakeFetcher(html=html) if html is not None else FakeFetcher()
    app = make_app(
        settings,
        fetcher=fetcher,
        auditor=FakeAuditor(),
        renderer=renderer or FakeRenderer(),
    )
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


def _long_html(sections: list[tuple[str, str]], repeat: int = 25) -> str:
    rendered = [
        f"<h2>{title}</h2><p>{body} " + (body + " ") * repeat + "</p>"
        for title, body in sections
    ]
    return (
        "<!doctype html><html><head><title>Compaction Fixture</title></head>"
        "<body><article><h1>Compaction Fixture</h1>" + "".join(rendered) + "</article></body></html>"
    )


# ---------------------------------------------------------------------------
# 1. Token-budgeted context compaction
# ---------------------------------------------------------------------------


def test_compaction_model_validation_and_focus_tokenizer_has_no_regex() -> None:
    assert tokenize_query("Pricing, API pricing   API!") == ["pricing", "api"]
    assert len(tokenize_query(" ".join(f"term{i}" for i in range(100)))) == 32
    # Regex metacharacters are ordinary characters for the splitter and are fast.
    terms = tokenize_query("(a+)+$ [pricing] {api}")
    assert terms == ["a", "pricing", "api"]
    assert tokenize_query(None) == []

    for bad in (249, 16_001, True, 250.0, "250"):
        with pytest.raises(Exception):
            CleanMarkdownRequest(url="https://example.com", max_tokens=bad)
    for bad in ("x" * 257, "pricing\nnext", "pricing\x00next", "pricing\tnext"):
        with pytest.raises(Exception):
            CleanMarkdownRequest(url="https://example.com", focus_query=bad)

    assert CleanMarkdownRequest(url="https://example.com", max_tokens=250).max_tokens == 250
    assert CleanMarkdownRequest(url="https://example.com", max_tokens=16_000).max_tokens == 16_000
    assert CleanMarkdownRequest(url="https://example.com", focus_query=" pricing api ").focus_query == "pricing api"
    for model, payload in (
        (RenderExtractRequest, {"url": "https://example.com"}),
        (PdfToMarkdownRequest, {"url": "https://example.com/doc.pdf"}),
        (BatchMarkdownRequest, {"urls": ["https://example.com"]}),
    ):
        parsed = model(**payload, max_tokens=500, focus_query="pricing")
        assert parsed.max_tokens == 500 and parsed.focus_query == "pricing"
        with pytest.raises(Exception):
            model(**payload, focus_query="bad\x07query")


def test_compaction_bm25_selection_hash_budget_and_determinism() -> None:
    sections = "\n\n".join(
        [
            "# Shipping\n" + ("shipping delivery parcel tracking " * 40),
            "# Pricing API\n" + ("pricing api usage tier quota " * 40),
            "# History\n" + ("company history founders office " * 40),
        ]
    )
    result = compact_markdown(sections, max_tokens=250, focus_query="pricing api")
    assert result["truncated"] is True
    assert result["full_content_sha256"] == hashlib.sha256(sections.encode("utf-8")).hexdigest()
    assert result["returned_tokens"] == min(250, len(result["markdown"]) // 4)
    assert len(result["markdown"]) <= 250 * 4
    assert "Pricing API" in result["markdown"]
    assert "pricing api" in result["markdown"]
    assert compact_markdown(sections, max_tokens=250, focus_query="pricing api") == result

    short = "# Tiny\nSmall doc."
    unchanged = compact_markdown(short, max_tokens=250)
    assert unchanged["markdown"] == short
    assert unchanged["truncated"] is False
    assert unchanged["returned_tokens"] == len(short) // 4
    assert unchanged["full_content_sha256"] == hashlib.sha256(short.encode("utf-8")).hexdigest()

    plain = compact_markdown(sections)
    assert plain["truncated"] is False and plain["markdown"] == sections
    assert split_markdown_sections(sections)[1]["heading"] == "# Pricing API"


def test_compaction_hard_deadline_on_max_input_and_no_redos() -> None:
    huge = ("\n\n".join(f"# Section {i}\n" + ("alpha beta gamma delta " * 60) for i in range(2200)))[:1_500_000]
    assert len(huge) >= 1_000_000
    started = time.perf_counter()
    result = compact_markdown(huge, max_tokens=250, focus_query="(pricing)+$ " + "api " * 30)
    elapsed = time.perf_counter() - started
    assert elapsed <= 0.25, f"compaction exceeded 250ms: {elapsed:.3f}s"
    assert result["truncated"] is True
    assert len(result["markdown"]) <= 250 * 4
    assert result["full_content_sha256"] == hashlib.sha256(huge.encode("utf-8")).hexdigest()

    # Many headings must not create unbounded blocks or stall the parser.
    headings = ("# x\n" * 300_000)[:1_500_000]
    started = time.perf_counter()
    result = compact_markdown(headings, max_tokens=250, focus_query="x")
    assert time.perf_counter() - started <= 0.25
    assert result["truncated"] is True


def test_clean_markdown_compaction_endpoint_fields_and_trust_header(tmp_path: Path) -> None:
    html = _long_html(
        [
            ("Shipping", "shipping delivery parcel tracking record"),
            ("Pricing", "pricing api usage tier quota billing"),
            ("History", "company history founders office archive"),
        ]
    )
    app, _, _ = _app(tmp_path, html=html)
    full_markdown = str(asyncio.run(run_clean_markdown(html, "https://example.com/docs"))["markdown"])
    assert len(full_markdown) > 1000
    payload = {
        "url": "https://example.com/docs",
        "max_tokens": 250,
        "focus_query": "pricing api",
    }
    with TestClient(app) as client:
        _, response = _paid_post(client, "/v1/clean-markdown", payload)
    assert response.status_code == 200, response.text
    body = response.json()
    assert response.headers["x-content-trust"] == "untrusted"
    assert body["truncated"] is True
    assert body["returned_tokens"] <= 250
    assert body["full_content_sha256"] == hashlib.sha256(full_markdown.encode("utf-8")).hexdigest()
    assert "Pricing" in body["markdown"]
    assert len(body["markdown"]) <= 1000


def test_render_extract_and_pdf_and_batch_compaction(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    html = _long_html(
        [
            ("Shipping", "shipping delivery parcel tracking record"),
            ("Pricing", "pricing api usage tier quota billing"),
        ]
    )
    renderer = FakeRenderer(html=html)
    app, _, _ = _app(tmp_path, html=html, renderer=renderer)
    with TestClient(app) as client:
        _, rendered = _paid_post(
            client,
            "/v1/render-extract",
            {"url": "https://example.com/app", "max_tokens": 250, "focus_query": "pricing"},
        )
        assert rendered.status_code == 200, rendered.text
        render_body = rendered.json()
        assert render_body["truncated"] is True
        assert render_body["returned_tokens"] <= 250
        assert render_body["full_content_sha256"]
        assert render_body["markdown"]
        assert renderer.calls

        _, batch = _paid_post(
            client,
            "/v1/batch-markdown",
            {"urls": ["https://example.com/a"], "max_tokens": 250, "focus_query": "pricing"},
        )
        assert batch.status_code == 200, batch.text
        entry = batch.json()["results"][0]
        assert entry["ok"] is True and entry["truncated"] is True
        assert entry["returned_tokens"] <= 250 and entry["full_content_sha256"]

    async def fake_pdf(fetcher: Any, url: str) -> dict[str, Any]:
        return {
            "requested_url": url,
            "url": url,
            "markdown": "\n\n".join(
                ["# Shipping\n" + "shipping parcel " * 60, "# Pricing\n" + "pricing api " * 60]
            ),
            "word_count": 240,
            "markdown_characters": 1500,
            "page_count": 1,
            "truncated": False,
            "content_sha256": "a" * 64,
        }

    import app.main as main_module

    monkeypatch.setattr(main_module, "convert_pdf_to_markdown", fake_pdf)
    app_pdf, _, _ = _app(tmp_path / "pdf", html=html)
    with TestClient(app_pdf) as client:
        _, pdf = _paid_post(
            client,
            "/v1/pdf-to-markdown",
            {"url": "https://example.com/doc.pdf", "max_tokens": 250, "focus_query": "pricing"},
        )
        assert pdf.status_code == 200, pdf.text
        pdf_body = pdf.json()
        assert pdf_body["truncated"] is True
        assert pdf_body["returned_tokens"] <= 250
        assert "Pricing" in pdf_body["markdown"]


# ---------------------------------------------------------------------------
# 2. Semantic diff and noise filtering
# ---------------------------------------------------------------------------


def test_noise_filter_and_semantic_diff_sections_and_numeric_changes() -> None:
    baseline = (
        "# Pricing\n"
        "Starter plan: $9/month\n"
        "Updated 2025-01-01T10:00:00Z\n"
        "Posted 2 hours ago\n"
        "Request 123e4567-e89b-12d3-a456-426614174000\n"
        "Nonce: deadbeefcafebabe12345678\n"
        "We use cookies to improve your experience\n"
        "\n# Features\n"
        "Fast deterministic extraction\n"
    )
    current = (
        "# Pricing\n"
        "Starter plan: $19/month\n"
        "Updated 2026-12-29T09:30:00Z\n"
        "Posted 5 minutes ago\n"
        "Request 223e4567-e89b-12d3-a456-426614174999\n"
        "Nonce: 0123456789abcdef01234567\n"
        "We use cookies to improve your experience\n"
        "\n# Features\n"
        "Fast deterministic extraction\n"
        "\n# Security\n"
        "Signed receipts with Schnorr proofs\n"
    )
    noised = filter_dynamic_noise(baseline)
    assert "2025-01-01" not in noised and "2 hours ago" not in noised
    assert "123e4567" not in noised and "deadbeef" not in noised
    assert "We use cookies" not in noised
    assert "Starter plan: $9/month" in noised

    result = compute_semantic_diff(current, baseline, ignore_noise=True)
    assert result["changed"] is True
    assert result["ignore_noise"] is True
    assert result["added_sections"] == ["# Security"]
    assert result["removed_sections"] == []
    assert result["numeric_changes"]
    change = result["numeric_changes"][0]
    assert change["section"] == "# Pricing"
    assert "$9" in str(change["before"]) or "$9" in str(change["from"])
    assert "$19" in str(change["after"]) or "$19" in str(change["to"])
    assert (change["before_value"], change["after_value"]) == (9.0, 19.0)
    assert result["hash_matched"] is False

    # When only dynamic noise changed, noise-aware diff reports no change.
    quiet = compute_semantic_diff(current, baseline, ignore_noise=True)
    noise_only_current = baseline.replace("$9/month", "$9/month").replace(
        "2 hours ago", "9 minutes ago"
    )
    same = compute_semantic_diff(noise_only_current, baseline, ignore_noise=True)
    assert same["changed"] is False
    assert same["hash_matched"] is True
    assert result["current_sha256"] == hashlib.sha256(current.encode("utf-8")).hexdigest()
    assert quiet["changed"] is True

    removed = compute_semantic_diff("# Features\nFast deterministic extraction\n", baseline, ignore_noise=True)
    assert "# Pricing" in removed["removed_sections"]


def test_diff_endpoint_prices_paid_only_noise_sections_and_render_js(tmp_path: Path) -> None:
    current_html = (
        "<!doctype html><html><head><title>Pricing</title></head><body><article>"
        "<h2>Pricing</h2><p>Starter plan: $19/month</p>"
        "<p>Updated 2026-12-29T09:30:00Z</p><p>2 hours ago</p>"
        "<h2>Security</h2><p>Signed receipts with Schnorr proofs</p>"
        "</article></body></html>"
    )
    settings = _settings(tmp_path, free_calls_per_window=10)
    renderer = FakeRenderer(html=current_html)
    app = make_app(settings, fetcher=FakeFetcher(html=current_html), auditor=FakeAuditor(), renderer=renderer)
    baseline = filter_dynamic_noise(
        "Pricing\nStarter plan: $9/month\nUpdated 2025-01-01T09:30:00Z\n2 hours ago\n"
    )
    payload = {
        "url": "https://example.com/pricing",
        "baseline_markdown": baseline,
        "ignore_noise": True,
    }
    with TestClient(app) as client:
        headers = {"User-Agent": "Mozilla/5.0 SatFetchTest/1.2.2"}
        unauthenticated = client.post(DIFF_PATH, json=payload, headers=headers)
        assert unauthenticated.status_code == 402
        assert unauthenticated.json()["price_sats"] == 20
        challenge = request_challenge(client, DIFF_PATH, payload)
        assert challenge["price_sats"] == 20
        response = client.post(DIFF_PATH, json=payload, headers=auth_headers(challenge))
        assert response.status_code == 200, response.text
        assert response.headers["x-content-trust"] == "untrusted"
        assert response.headers["cache-control"] == "no-store"
        body = response.json()
        assert body["changed"] is True
        assert body["ignore_noise"] is True and body["render_js"] is False
        assert "Security" in " ".join(body["added_sections"])
        assert body["numeric_changes"]
        assert body["current_sha256"] == hashlib.sha256(
            str(asyncio.run(run_clean_markdown(current_html, "https://example.com/pricing"))["markdown"]).encode("utf-8")
        ).hexdigest()
        assert body["baseline_sha256"]
        assert not renderer.calls

        render_payload = {"url": "https://example.com/pricing", "render_js": True, "ignore_noise": True}
        render_challenge = request_challenge(client, DIFF_PATH, render_payload)
        assert render_challenge["price_sats"] == 45
        rendered = client.post(DIFF_PATH, json=render_payload, headers=auth_headers(render_challenge))
        assert rendered.status_code == 200, rendered.text
        assert rendered.json()["render_js"] is True
        assert renderer.calls

        monitor_payload = {"url": "https://example.com/pricing", "previous_markdown": baseline, "ignore_noise": True}
        monitor_challenge = request_challenge(client, DIFF_MONITOR_PATH, monitor_payload)
        assert monitor_challenge["price_sats"] == 20
        monitor_render = request_challenge(
            client, DIFF_MONITOR_PATH, {**monitor_payload, "render_js": True}
        )
        assert monitor_render["price_sats"] == 45
        monitor = client.post(DIFF_MONITOR_PATH, json=monitor_payload, headers=auth_headers(monitor_challenge))
        assert monitor.status_code == 200, monitor.text
        assert monitor.json()["added_sections"] == body["added_sections"]


def test_diff_request_validation_and_hash_only_mode() -> None:
    parsed = DiffRequest(url="https://example.com", baseline_markdown="# Old", ignore_noise=True)
    assert parsed.baseline_markdown == "# Old" and parsed.ignore_noise is True
    assert parsed.render_js is False
    assert DiffMonitorRequest(url="https://example.com").ignore_noise is False
    with pytest.raises(Exception):
        DiffRequest(url="https://example.com", baseline_sha256="ABC")
    with pytest.raises(Exception):
        DiffRequest(url="https://example.com", baseline_markdown="x" * 100_001)
    with pytest.raises(Exception):
        DiffRequest(url="https://example.com", baseline_markdown="bad\x00markdown")
    with pytest.raises(Exception):
        DiffRequest(url="https://example.com", ignore_noise="true")  # type: ignore[arg-type]

    current = "# Pricing\nStarter: $19/month\n"
    digest = hashlib.sha256(current.encode("utf-8")).hexdigest()
    same = compute_semantic_diff(current, baseline_sha256=digest)
    assert same["changed"] is False and same["baseline_state"] == "hash_only"
    assert same["hash_matched"] is True
    different = compute_semantic_diff(current, baseline_sha256="0" * 64)
    assert different["changed"] is True and different["hash_matched"] is False


# ---------------------------------------------------------------------------
# 3. Web Proof Oracle observation attestations and escrow binding
# ---------------------------------------------------------------------------


def test_url_commitment_canonicalization_and_helpers() -> None:
    canonical = canonical_url_for_commitment("HTTPS://Example.COM:443/path?b=2&a=1#fragment")
    assert canonical == "https://example.com/path?b=2&a=1"
    assert canonical_url_for_commitment("http://Example.com:80") == "http://example.com/"
    assert canonical_url_for_commitment("https://example.com/a?") == "https://example.com/a"
    secret = "unit-test-secret"
    commitment = url_commitment("HTTPS://EXAMPLE.com:443/path?b=2&a=1#frag", secret)
    assert len(commitment) == 64
    assert verify_url_commitment("https://example.com/path?b=2&a=1", commitment, secret) is True
    assert verify_url_commitment("https://example.com/path?b=3&a=1", commitment, secret) is False
    assert verify_url_commitment("https://example.com/path", commitment, secret) is False
    assert verify_url_commitment("https://example.com/path?b=2&a=1", "not-hex", secret) is False


def test_paid_receipt_observation_attestation_and_public_verification(tmp_path: Path) -> None:
    url = "https://example.com/pricing?plan=pro&token=query-secret"
    html = (
        "<!doctype html><html><head><title>Pricing</title></head><body><article>"
        "<h1>Pricing</h1><p>Pro plan costs $19 per month.</p></article></body></html>"
    )
    app, _, _ = _app(tmp_path, html=html)
    with TestClient(app) as client:
        _, response = _paid_post(client, "/v1/clean-markdown", {"url": url})
        assert response.status_code == 200, response.text
        token = response.headers["x-l402-receipt"]
        payload = _decode_receipt(token)
        attestation = payload["observation_attestation"]
        assert attestation["attestation_id"] and len(attestation["attestation_id"]) == 16
        assert attestation["scheme"] == OBSERVATION_ATTESTATION_SCHEME
        assert attestation["endpoint"] == "/v1/clean-markdown"
        assert len(attestation["kid"]) == 8
        assert attestation["content_sha256"] == hashlib.sha256(response.content).hexdigest()
        assert attestation["content_sha256"] == payload["response_sha256"]
        assert len(attestation["hmac_sha256"]) == 64
        assert len(attestation["schnorr_signature"]) == 128
        assert len(attestation["schnorr_pubkey"]) == 64
        assert attestation["fetched_at_utc"].endswith("Z")
        # Raw URL, query, host and IP must never appear in the receipt or attestation.
        serialized = json.dumps(payload)
        assert "example.com" not in serialized
        assert "query-secret" not in serialized
        assert "plan=pro" not in serialized
        assert "127.0.0.1" not in serialized

        # Verification is public and free, without Authorization.
        verified = client.post("/v1/verify-receipt", json={"receipt": token})
        assert verified.status_code == 200, verified.text
        form = verified.json()
        assert form["valid"] is True and form["attestation_verified"] is True
        assert form["observation_attestation"] == attestation
        assert "query-secret" not in verified.text

        matched = client.post(
            "/v1/verify-receipt",
            json={
                "receipt": token,
                "response_sha256": payload["response_sha256"],
                "expected_url": "HTTPS://EXAMPLE.COM:443/pricing?plan=pro&token=query-secret#ignored",
            },
        )
        assert matched.status_code == 200, matched.text
        assert matched.json()["attestation_verified"] is True

        wrong_url = client.post(
            "/v1/verify-receipt",
            json={"receipt": token, "expected_url": "https://example.com/pricing?plan=basic"},
        )
        assert wrong_url.status_code == 400
        assert wrong_url.json()["error"] == "invalid_observation_attestation"

        tampered = dict(attestation)
        tampered["content_sha256"] = "0" * 64
        service = client.app.state.receipts
        assert service.verify_observation_attestation(tampered) is False
        tampered_sig = dict(attestation)
        tampered_sig["schnorr_signature"] = "00" * 64
        assert service.verify_observation_attestation(tampered_sig) is False
        assert service.verify_observation_attestation(attestation, expected_url=url) is True
        assert service.verify_observation_attestation(attestation, expected_url="https://example.com/other") is False

        # Replay/copying the attestation into a modified receipt body is rejected at verification.
        tampered_payload = dict(payload)
        tampered_payload["observation_attestation"] = tampered
        # Use the service to sign a token with a mismatched attestation; signature is valid,
        # but verify-receipt must reject because the attestation itself is invalid.
        forged = service.sign(tampered_payload)
        rejected = client.post("/v1/verify-receipt", json={"receipt": forged})
        assert rejected.status_code == 400


def test_attestation_key_rotation_previous_secret_and_revocation(tmp_path: Path) -> None:
    state_dir = tmp_path / "shared"
    state_dir.mkdir()
    old_settings = _settings(state_dir)
    new_settings = _settings(
        state_dir,
        l402_secret_key="rotated-primary-secret-key-for-tests-1234567890",
        l402_previous_secret_keys=TEST_SECRET,
    )
    old_service = ReceiptService(old_settings)
    new_service = ReceiptService(new_settings)
    old_attestation = old_service.sign_observation_attestation(
        endpoint="/v1/clean-markdown",
        target_text="https://example.com/pricing?plan=pro",
        content_sha256="a" * 64,
        fetched_at_utc="2026-12-29T10:00:00Z",
    )
    assert old_attestation["kid"] == old_service.primary_kid
    assert new_service.verify_observation_attestation(
        old_attestation, expected_url="https://example.com/pricing?plan=pro"
    ) is True
    assert new_service.verify_observation_attestation(
        old_attestation, expected_url="https://example.com/other"
    ) is False

    revoked_settings = _settings(
        tmp_path / "revoked",
        l402_secret_key=new_settings.l402_secret_key.get_secret_value(),
        l402_previous_secret_keys=TEST_SECRET,
        l402_revoked_key_ids=old_service.primary_kid,
    )
    revoked_service = ReceiptService(revoked_settings)
    assert revoked_service.verify_observation_attestation(old_attestation) is False

    # The HTTP verifier still accepts a receipt signed before rotation while the
    # previous key is active, and returns the same signed attestation.
    old_app, _, _ = _app(state_dir)
    with TestClient(old_app) as client:
        _, paid = _paid_post(client, "/v1/clean-markdown", {"url": "https://example.com/pricing"})
        assert paid.status_code == 200, paid.text
        token = paid.headers["x-l402-receipt"]
        old_attestation_payload = _decode_receipt(token)["observation_attestation"]
    new_app = make_app(new_settings, fetcher=FakeFetcher(), auditor=FakeAuditor(), renderer=FakeRenderer())
    with TestClient(new_app) as client:
        result = client.post("/v1/verify-receipt", json={"receipt": token})
        assert result.status_code == 200, result.text
        assert result.json()["attestation_verified"] is True
        assert result.json()["observation_attestation"] == old_attestation_payload
    assert new_service.verify_observation_attestation(old_attestation) is True


def test_escrow_verification_binds_attestation_and_blocks_replay(tmp_path: Path) -> None:
    url = "https://example.com/report"
    html = "<!doctype html><html><head><title>Report</title></head><body><article><h1>Report</h1><p>Verified report body.</p></article></body></html>"
    app, _, _ = _app(tmp_path, html=html)
    with TestClient(app) as client:
        client_auth = _prepaid_auth(client, 500)
        executor_auth = _prepaid_auth(client, 100)

        def create_escrow(expected: str | None = None) -> str:
            payload: dict[str, Any] = {
                "amount_sats": 50,
                "description": "Verify observed content",
                "verifier_token": "verifier-secret-123",
            }
            if expected is not None:
                payload["expected_sha256"] = expected
            created = client.post("/v1/escrow/create", json=payload, headers=client_auth)
            assert created.status_code == 200, created.text
            return str(created.json()["escrow_id"])

        def submit(escrow_id: str, result: str) -> None:
            submitted = client.post(
                "/v1/escrow/submit",
                json={"escrow_id": escrow_id, "result": result},
                headers=executor_auth,
            )
            assert submitted.status_code == 200, submitted.text
            assert submitted.json()["status"] == "submitted"

        # Escrows exist before the observation so the signed fetched_at_utc is
        # never older than escrow.created_at.
        wrong_escrow = create_escrow("b" * 64)
        good_escrow = create_escrow()
        replay_escrow = create_escrow()
        nocommit_escrow = create_escrow()
        _, paid = _paid_post(client, "/v1/clean-markdown", {"url": url})
        assert paid.status_code == 200, paid.text
        attestation = _decode_receipt(paid.headers["x-l402-receipt"])["observation_attestation"]
        content_sha256 = attestation["content_sha256"]
        submit(wrong_escrow, "wrong result")
        submit(good_escrow, "different submitted result")
        submit(replay_escrow, "another different result")
        submit(nocommit_escrow, "no commitment result")

        # Mismatched escrow expected_sha256 is rejected, even if the caller also
        # supplies matching expected_content_sha256 (no weakening of commitments).
        mismatch = client.post(
            "/v1/escrow/verify",
            json={
                "escrow_id": wrong_escrow,
                "approve": True,
                "verifier_token": "verifier-secret-123",
                "observation_attestation": attestation,
                "expected_content_sha256": content_sha256,
            },
        )
        assert mismatch.status_code == 400
        assert mismatch.json()["error"] == "attestation_content_mismatch"

        # A wrong expected_url is rejected before binding.
        wrong_url = client.post(
            "/v1/escrow/verify",
            json={
                "escrow_id": good_escrow,
                "approve": True,
                "verifier_token": "verifier-secret-123",
                "observation_attestation": attestation,
                "expected_content_sha256": content_sha256,
                "expected_url": "https://example.com/not-the-report",
            },
        )
        assert wrong_url.status_code == 400
        assert wrong_url.json()["error"] == "attestation_url_mismatch"

        # An escrow without expected_sha256 must not accept an attestation with no
        # content commitment in the request; otherwise any fresh attestation passes.
        no_commitment = client.post(
            "/v1/escrow/verify",
            json={
                "escrow_id": nocommit_escrow,
                "approve": True,
                "verifier_token": "verifier-secret-123",
                "observation_attestation": attestation,
            },
        )
        assert no_commitment.status_code == 400
        assert no_commitment.json()["error"] == "attestation_content_commitment_required"
        info_after_no_commitment = client.app.state.store.escrow_verification_info(nocommit_escrow)
        assert info_after_no_commitment is not None and info_after_no_commitment["status"] == "submitted"

        approved = client.post(
            "/v1/escrow/verify",
            json={
                "escrow_id": good_escrow,
                "approve": True,
                "verifier_token": "verifier-secret-123",
                "observation_attestation": attestation,
                "expected_content_sha256": content_sha256,
                "expected_url": url,
            },
        )
        assert approved.status_code == 200, approved.text
        approved_body = approved.json()
        assert approved_body["attestation_bound"] is True
        assert approved_body["attestation_id"] == attestation["attestation_id"]
        assert approved_body["released"] is True

        # The bound attestation cannot be reused for a second escrow, even with
        # a valid verifier token and matching content hash.
        replay = client.post(
            "/v1/escrow/verify",
            json={
                "escrow_id": replay_escrow,
                "approve": True,
                "verifier_token": "verifier-secret-123",
                "observation_attestation": attestation,
                "expected_content_sha256": content_sha256,
                "expected_url": url,
            },
        )
        assert replay.status_code == 409
        assert replay.json()["error"] == "attestation_already_bound"
        info_after_replay = client.app.state.store.escrow_verification_info(replay_escrow)
        assert info_after_replay is not None and info_after_replay["status"] == "submitted"


def test_escrow_rejects_stale_invalid_and_tampered_attestations(tmp_path: Path) -> None:
    url = "https://example.com/report"
    html = "<!doctype html><html><head><title>Report</title></head><body><article><h1>Report</h1><p>Body.</p></article></body></html>"
    app, settings, _ = _app(tmp_path, html=html)
    with TestClient(app) as client:
        _, paid = _paid_post(client, "/v1/clean-markdown", {"url": url})
        current = _decode_receipt(paid.headers["x-l402-receipt"])["observation_attestation"]
        client_auth = _prepaid_auth(client, 500)
        executor_auth = _prepaid_auth(client, 100)
        created = client.post(
            "/v1/escrow/create",
            json={
                "amount_sats": 50,
                "description": "Attestation checks",
                "expected_sha256": current["content_sha256"],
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
        assert submitted.status_code == 200 and submitted.json()["status"] == "submitted"

        service = ReceiptService(settings)
        stale = service.sign_observation_attestation(
            endpoint="/v1/clean-markdown",
            target_text=url,
            content_sha256=current["content_sha256"],
            fetched_at_utc="2000-01-01T00:00:00Z",
        )
        stale_response = client.post(
            "/v1/escrow/verify",
            json={
                "escrow_id": escrow_id,
                "approve": True,
                "verifier_token": "verifier-token-123",
                "observation_attestation": stale,
            },
        )
        assert stale_response.status_code == 400
        assert stale_response.json()["error"] == "attestation_stale"

        tampered = dict(current)
        tampered["content_sha256"] = "c" * 64
        tampered_response = client.post(
            "/v1/escrow/verify",
            json={
                "escrow_id": escrow_id,
                "approve": True,
                "verifier_token": "verifier-token-123",
                "observation_attestation": tampered,
            },
        )
        assert tampered_response.status_code == 400
        assert tampered_response.json()["error"] == "invalid_observation_attestation"

        missing = client.post(
            "/v1/escrow/verify",
            json={
                "escrow_id": escrow_id,
                "approve": True,
                "verifier_token": "verifier-token-123",
                "expected_url": url,
            },
        )
        assert missing.status_code == 400
        assert missing.json()["error"] == "invalid_observation_attestation"

        info = client.app.state.store.escrow_verification_info(escrow_id)
        assert info is not None and info["status"] == "submitted"


# ---------------------------------------------------------------------------
# 4. Zero-hallucination schema extraction
# ---------------------------------------------------------------------------


SCHEMA_HTML = """<!doctype html>
<html><head><title>Widget</title>
<meta name="description" content="Deterministic widget.">
<script type="application/ld+json">
{"@context":"https://schema.org","@type":"Product","name":"Widget JSON-LD","offers":{"price":"19.99","priceCurrency":"USD"}}
</script></head><body>
<article><h1>Widget</h1>
<p class="price">$21.50</p>
<p>Warranty: none</p>
</article></body></html>"""


def test_clean_markdown_schema_wrappers_zero_hallucination_and_dynamic_price(tmp_path: Path) -> None:
    settings = _settings(tmp_path, free_calls_per_window=10)
    app = make_app(settings, fetcher=FakeFetcher(html=SCHEMA_HTML), auditor=FakeAuditor(), renderer=FakeRenderer())
    payload = {
        "url": "https://example.com/widget",
        "schema": {
            "price": "number",
            "missing_metric": "number",
            "ghost_field": "string",
        },
        "selectors": {"price": ".price", "ghost_field": ".does-not-exist"},
    }
    with TestClient(app) as client:
        # Schema mode is always paid (no free tier) and dynamically priced at 25 sats.
        browser = {"User-Agent": "Mozilla/5.0 SatFetchSchemaTest/1.2.2"}
        challenge_response = client.post("/v1/clean-markdown", json=payload, headers=browser)
        assert challenge_response.status_code == 402, challenge_response.text
        assert challenge_response.json()["price_sats"] == 25

        _, response = _paid_post(client, "/v1/clean-markdown", payload)
        assert response.status_code == 200, response.text
        body = response.json()
        assert response.headers["x-content-trust"] == "untrusted"
        assert body["fields"]["price"]["found"] is True
        assert body["fields"]["price"]["value"] == 21.5
        assert body["fields"]["missing_metric"] == {"value": None, "found": False}
        assert body["fields"]["ghost_field"] == {"value": None, "found": False}
        assert set(body["fields"]) == {"price", "missing_metric", "ghost_field"}
        assert set(body["missing_fields"]) == {"missing_metric", "ghost_field"}
        assert "price" in body["sources"]

        # Plain clean-markdown without schema remains on the free tier.
        plain_payload = {"url": "https://example.com/widget"}
        plain = client.post("/v1/clean-markdown", json=plain_payload, headers=browser)
        assert plain.status_code == 200, plain.text
        assert plain.json()["fields"] is None


def test_schema_validation_limits_and_render_extract_schema(tmp_path: Path) -> None:
    too_many = {f"field_{i}": "string" for i in range(26)}
    with TestClient(_app(tmp_path / "validation")[0]) as client:
        for bad_payload in (
            {"url": "https://example.com", "schema": too_many},
            {"url": "https://example.com", "schema": {}},
            {"url": "https://example.com", "schema": {"a": "date"}},
            {"url": "https://example.com", "schema": {"a": "string"}, "selectors": {"b": "p"}},
            {"url": "https://example.com", "schema": {"a": "string"}, "selectors": {"a": "div:has(div:has(p))"}},
            {"url": "https://example.com", "selectors": {"a": "p"}},
        ):
            # Validation happens before payment; these are rejected without a 402.
            response = client.post("/v1/clean-markdown", json=bad_payload)
            assert response.status_code == 422, (bad_payload, response.status_code, response.text)

    renderer = FakeRenderer(html=SCHEMA_HTML)
    app = make_app(
        _settings(tmp_path / "render"),
        fetcher=FakeFetcher(html=SCHEMA_HTML),
        auditor=FakeAuditor(),
        renderer=renderer,
    )
    payload = {
        "url": "https://example.com/app",
        "schema": {"price": "number", "ghost_field": "string"},
        "selectors": {"price": ".price", "ghost_field": ".missing"},
        "max_tokens": 500,
        "focus_query": "widget price",
    }
    with TestClient(app) as client:
        _, response = _paid_post(client, "/v1/render-extract", payload)
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["fields"]["price"] == {"value": 21.5, "found": True}
        assert body["fields"]["ghost_field"] == {"value": None, "found": False}
        assert body["missing_fields"] == ["ghost_field"]
        assert body["structured"] is None
        assert body["full_content_sha256"] and body["returned_tokens"] >= 0
        assert response.headers["x-content-trust"] == "untrusted"


def test_compaction_endpoints_validation_rejects_bad_limits_and_controls(tmp_path: Path) -> None:
    with TestClient(_app(tmp_path / "clean")[0]) as client:
        for bad_payload in (
            {"url": "https://example.com", "max_tokens": 249},
            {"url": "https://example.com", "focus_query": "pricing\napi"},
            {"url": "https://example.com", "focus_query": "pricing\x00api"},
        ):
            response = client.post("/v1/clean-markdown", json=bad_payload)
            assert response.status_code == 422, (bad_payload, response.status_code, response.text)
    for path, base_payload in (
        ("/v1/render-extract", {"url": "https://example.com"}),
        ("/v1/pdf-to-markdown", {"url": "https://example.com/doc.pdf"}),
        ("/v1/batch-markdown", {"urls": ["https://example.com"]}),
    ):
        with TestClient(_app(tmp_path / path.strip("/").replace("/", "_"))[0]) as client:
            for extra in ({"max_tokens": 249}, {"max_tokens": 16001}, {"max_tokens": True}, {"focus_query": "bad\tquery"}, {"focus_query": "x" * 257}):
                response = client.post(path, json={**base_payload, **extra})
                assert response.status_code == 422, (path, extra, response.status_code, response.text)

"""Fair-billing suite: HTTP 200 charges once; failures charge 0 sats and accepted free calls consume quota."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.errors import (
    FetchError,
    SSRFBlockedError,
    UpstreamTimeoutError,
    UpstreamTooLargeError,
)

from test_suite import (
    TEST_PREIMAGE,
    FakeAuditor,
    FakeFetcher,
    FakeLightningBackend,
    FakeRenderer,
    auth_headers,
    make_app,
    make_settings,
    request_challenge,
)


def _paid_app(tmp_path: Path, fetcher: Any | None = None):
    settings = make_settings(tmp_path, free_calls_per_window=0)
    backend = FakeLightningBackend()
    app = make_app(
        settings,
        lightning_backend=backend,
        fetcher=fetcher or FakeFetcher(),
        auditor=FakeAuditor(),
        renderer=FakeRenderer(),
    )
    return app, backend


def test_http_200_charges_exactly_once_and_replay_is_refused(tmp_path: Path) -> None:
    app, _backend = _paid_app(tmp_path)
    payload = {"url": "https://example.com/article"}
    with TestClient(app) as client:
        challenge = request_challenge(client, "/v1/clean-markdown", payload)
        headers = auth_headers(challenge, TEST_PREIMAGE)
        first = client.post("/v1/clean-markdown", json=payload, headers=headers)
        assert first.status_code == 200, first.text
        assert first.headers["x-l402-paid-sats"] == "10"
        assert "x-l402-topup-hint" in first.headers and "/topup" in first.headers["x-l402-topup-hint"]
        replay = client.post("/v1/clean-markdown", json=payload, headers=headers)
        assert replay.status_code == 401
        assert _strip_agent_fields(replay.json()) == {"error": "unauthorized", "message": "Invalid or expired L402 credentials."}
        payments = app.state.store.payment_count
        assert payments == 1
        assert app.state.store.total_sats == 10


@pytest.mark.parametrize(
    "error, expected_status",
    [
        (SSRFBlockedError("blocked"), 403),
        (FetchError("upstream failed"), 502),
        (UpstreamTimeoutError("timed out"), 504),
        (UpstreamTooLargeError("too large"), 502),
    ],
)
def test_failed_single_use_call_charges_zero_and_token_stays_unused(
    tmp_path: Path, error: Exception, expected_status: int
) -> None:
    fetcher = FakeFetcher()
    app, _backend = _paid_app(tmp_path, fetcher)
    payload = {"url": "https://example.com/article"}
    with TestClient(app) as client:
        challenge = request_challenge(client, "/v1/clean-markdown", payload)
        headers = auth_headers(challenge, TEST_PREIMAGE)
        fetcher.error = error
        failed = client.post("/v1/clean-markdown", json=payload, headers=headers)
        # Some errors map to 4xx/5xx; none of them may charge.
        assert failed.status_code == expected_status, failed.text
        assert app.state.store.payment_count == 0
        assert app.state.store.total_sats == 0
        # The same token is still usable after the upstream recovers.
        fetcher.error = None
        ok = client.post("/v1/clean-markdown", json=payload, headers=headers)
        assert ok.status_code == 200, ok.text
        assert app.state.store.payment_count == 1
        assert app.state.store.total_sats == 10


def test_invalid_input_charges_zero_free_calls_and_zero_sats(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, free_calls_per_window=5, free_domain_hourly_limit=0)
    app = make_app(settings, lightning_backend=FakeLightningBackend(), fetcher=FakeFetcher(), auditor=FakeAuditor(), renderer=FakeRenderer())
    with TestClient(app) as client:
        for payload in (
            {"url": "not-a-url"},
            {"url": "http://127.0.0.1/"},
            {"url": "https://example.com/" + "a" * 2049},
            {"url": "https://example.com/article", "extra": True},
            {"url": "https://example.com/\x00"},
        ):
            response = client.post("/v1/clean-markdown", json=payload)
            assert response.status_code in (400, 403, 422), response.text
        quota = app.state.store.free_quota("203.0.113.9", "/v1/clean-markdown")
        assert quota.remaining == 5
        assert app.state.store.payment_count == 0

        # Skip the free tier with a scripting User-Agent so this checks paid-token billing only.
        challenge_response = client.post(
            "/v1/clean-markdown",
            json={"url": "https://example.com/article"},
            headers={"User-Agent": "python-requests/2.0"},
        )
        assert challenge_response.status_code == 402, challenge_response.text
        headers = auth_headers(challenge_response.json(), TEST_PREIMAGE)
        bad = client.post("/v1/clean-markdown", json={"url": "http://127.0.0.1/"}, headers=headers)
        assert bad.status_code in (400, 403, 422)
        assert app.state.store.payment_count == 0
        ok = client.post("/v1/clean-markdown", json={"url": "https://example.com/article"}, headers=headers)
        assert ok.status_code == 200
        assert app.state.store.payment_count == 1


def test_failed_free_call_consumes_a_free_slot(tmp_path: Path) -> None:
    fetcher = FakeFetcher(error=UpstreamTimeoutError("slow upstream"))
    settings = make_settings(tmp_path, free_calls_per_window=5, free_domain_hourly_limit=0)
    app = make_app(settings, lightning_backend=FakeLightningBackend(), fetcher=fetcher, auditor=FakeAuditor(), renderer=FakeRenderer())
    payload = {"url": "https://example.com/article"}
    with TestClient(app) as client:
        failed = client.post("/v1/clean-markdown", json=payload)
        assert failed.status_code == 504
        assert app.state.store.free_quota("testclient", "/v1/clean-markdown").remaining == 4
        fetcher.error = None
        ok = client.post("/v1/clean-markdown", json=payload)
        assert ok.status_code == 200
        assert ok.headers["x-free-calls-remaining"] == "3"
        assert app.state.store.payment_count == 0


def test_failed_prepaid_call_leaves_balance_untouched(tmp_path: Path) -> None:
    fetcher = FakeFetcher()
    app, _backend = _paid_app(tmp_path, fetcher)
    with TestClient(app) as client:
        challenge = request_challenge(client, "/v1/topup", {"amount_sats": 5000})
        auth = auth_headers(challenge, TEST_PREIMAGE)
        activation = client.post("/v1/topup", json={"amount_sats": 5000}, headers=auth)
        assert activation.status_code == 200, activation.text
        assert activation.headers["x-l402-balance-remaining"] == "5500"
        fetcher.error = FetchError("upstream failed")
        failed = client.post("/v1/clean-markdown", json={"url": "https://example.com/a"}, headers=auth)
        assert failed.status_code == 502
        assert app.state.store.report()["prepaid_outstanding_sats"] == 5500
        fetcher.error = None
        ok = client.post("/v1/clean-markdown", json={"url": "https://example.com/a"}, headers=auth)
        assert ok.status_code == 200
        assert ok.headers["x-l402-balance-remaining"] == "5490"
        assert app.state.store.report()["prepaid_outstanding_sats"] == 5490
        assert app.state.store.payment_count == 1


_AGENT_ERROR_FIELDS = {"agent_instruction", "fault_source", "charged_sats", "retryable", "working_example"}


def _strip_agent_fields(body):
    if not isinstance(body, dict):
        return body
    return {key: value for key, value in body.items() if key not in _AGENT_ERROR_FIELDS}

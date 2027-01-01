"""v1.3.0 Batch 4 red-team tests: adversarial load hardening.

Covers watch byte budgets and churn backoff, network-bound 20-bit URL-safety
proof of work and rate limits, /v1/try exponential negative backoff with stale
refresh deadlines, LLMs Audit probe deadline, compaction combining-mark
sanitization/non-empty fallback and strict structured-extract selector caps.
"""

from __future__ import annotations

import asyncio
import hashlib
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest
from bs4 import BeautifulSoup
from bs4.element import Tag
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app import main as main_module
from app.catalog import (
    WATCH_CHECK_BYTES_CAP,
    WATCH_TOTAL_BYTES_BUDGETS,
    WATCH_WEBHOOK_MAX_DELIVERIES,
)
from app.compaction import (
    compact_markdown,
    sanitize_combining_marks,
    tokenize_query,
    truncate_head_word_boundary,
)
from app.models import StructuredExtractRequest
from app.new_weapons import (
    MAX_STRUCTURED_DOM_NODES,
    _cap_soup_nodes,
    extract_schema_fields,
)
from app.state_store import StateStore
from app.v12_service import perform_watch_check
from test_suite import (
    FakeAuditor,
    FakeFetcher,
    FakeRenderer,
    auth_headers,
    make_app,
    make_settings,
    request_challenge,
)
from test_v122_new_weapons import SameOriginAuditFetcher, _rich_pages, _settings as new_weapon_settings


def _db_rows(path: Path, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
    with closing(sqlite3.connect(path)) as conn:
        conn.row_factory = sqlite3.Row
        return [dict(row) for row in conn.execute(sql, params).fetchall()]


def _watch_payload(watch_id: str, token: str, *, duration_days: int = 30) -> dict[str, Any]:
    return {
        "watch_id": watch_id,
        "read_token_hash": hashlib.sha256(token.encode("utf-8")).hexdigest(),
        "url": "https://example.com/",
        "domain": "example.com",
        "duration_days": duration_days,
        "price_sats": 150 if duration_days >= 30 else 50,
        "notify": "none",
        "webhook_url": "",
        "nostr_npub": "",
        "expires_at": time.time() + 10_000_000.0,
        "payment_rail": "lightning_l402",
    }


def _record_watch_check(
    store: StateStore,
    db_path: Path,
    watch_id: str,
    *,
    checked_at: float,
    changed: bool,
    content_sha256: str | None,
    bytes_used: int = 0,
    error: str = "",
    http_status: int | None = 200,
) -> dict[str, Any]:
    row = _db_rows(
        db_path,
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
        changed=changed,
        error=error,
        expected_content_sha256=row["last_content_sha256"],
        expected_http_status=row["last_status"],
        expected_tls_days=row["last_tls_days"],
        bytes_used=bytes_used,
    )


def _solve_pow(challenge: str, zeros: int) -> str:
    prefix = "0" * zeros
    nonce = 0
    while True:
        if hashlib.sha256(f"{challenge}:{nonce}".encode()).hexdigest().startswith(prefix):
            return str(nonce)
        nonce += 1


def test_watch_budget_exhaustion_caps_bytes_and_sets_budget_exhausted(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, rate_limit_requests=1000)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor(), renderer=FakeRenderer())
    db_path = path = tmp_path / "api_state.db"
    with TestClient(app) as client:
        store = app.state.store
        watch_id = "w_" + "1" * 16
        token = "budget-watch-token"
        created = store.create_watch(_watch_payload(watch_id, token, duration_days=7))
        assert created["max_total_bytes"] == WATCH_TOTAL_BYTES_BUDGETS["7d"] == 5_242_880
        assert WATCH_CHECK_BYTES_CAP == 262_144
        base = time.time()
        first = _record_watch_check(
            store,
            db_path,
            watch_id,
            checked_at=base,
            changed=False,
            content_sha256="a" * 64,
            bytes_used=10_000_000,
        )
        assert first["bytes_used"] == WATCH_CHECK_BYTES_CAP
        assert first["status"] == "active"
        per_check_charges = first["bytes_used"]
        last: dict[str, Any] = first
        for index in range(1, 20):
            last = _record_watch_check(
                store,
                db_path,
                watch_id,
                checked_at=base + index,
                changed=False,
                content_sha256="a" * 64,
                bytes_used=per_check_charges,
            )
        assert last["bytes_used"] == 5_242_880
        assert last["status"] == "budget_exhausted"
        assert store.due_watches(now=base + 10_000) == []
        rows = _db_rows(
            db_path,
            "SELECT status, bytes_used, max_total_bytes, consecutive_changes FROM watches WHERE watch_id = ?",
            (watch_id,),
        )
        assert rows == [
            {
                "status": "budget_exhausted",
                "bytes_used": 5_242_880,
                "max_total_bytes": 5_242_880,
                "consecutive_changes": 0,
            }
        ]
        read = client.get(f"/v1/watch/{watch_id}", params={"read_token": token})
        assert read.status_code == 200, read.text
        body = read.json()
        assert body["status"] == "budget_exhausted" and body["active"] is False
        assert body["bytes_used"] == 5_242_880
        assert body["max_total_bytes"] == 5_242_880
        assert body["churn_throttled"] is False

    with closing(sqlite3.connect(path)) as conn:
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("UPDATE watches SET bytes_used = -1 WHERE watch_id = ?", (watch_id,))
        conn.rollback()
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("UPDATE watches SET max_total_bytes = 0 WHERE watch_id = ?", (watch_id,))
        conn.rollback()


def test_watch_churn_exponential_backoff_and_reset(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, rate_limit_requests=1000)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor(), renderer=FakeRenderer())
    db_path = tmp_path / "api_state.db"
    with TestClient(app) as client:
        store = app.state.store
        watch_id = "w_" + "2" * 16
        token = "churn-watch-token"
        created = store.create_watch(_watch_payload(watch_id, token, duration_days=30))
        assert created["max_total_bytes"] == WATCH_TOTAL_BYTES_BUDGETS["30d"] == 20_971_520
        base = time.time()
        expected_hours = [None, None, 6, 12, 24, 48, 48]
        for index, hours in enumerate(expected_hours):
            result = _record_watch_check(
                store,
                db_path,
                watch_id,
                checked_at=base + index * 100.0,
                changed=True,
                content_sha256=format(index + 1, "064x"),
                bytes_used=1024,
            )
            if hours is None:
                assert result["next_check_at"] == base + index * 100.0 + 60.0
                assert result["churn_throttled"] is False
            else:
                assert result["next_check_at"] == base + index * 100.0 + hours * 3600.0
                assert result["churn_throttled"] is True
        rows = _db_rows(
            db_path,
            "SELECT consecutive_changes, bytes_used, status FROM watches WHERE watch_id = ?",
            (watch_id,),
        )
        assert rows == [{"consecutive_changes": 7, "bytes_used": 7 * 1024, "status": "active"}]
        read = client.get(f"/v1/watch/{watch_id}", params={"read_token": token})
        assert read.status_code == 200, read.text
        body = read.json()
        assert body["churn_throttled"] is True
        assert body["bytes_used"] == 7 * 1024
        assert body["max_total_bytes"] == 20_971_520

        reset_at = base + 1000.0
        reset = _record_watch_check(
            store,
            db_path,
            watch_id,
            checked_at=reset_at,
            changed=False,
            content_sha256=format(7, "064x"),
            bytes_used=512,
        )
        assert reset["consecutive_changes"] == 0
        assert reset["churn_throttled"] is False
        assert reset["next_check_at"] == reset_at + 60.0
        after = client.get(f"/v1/watch/{watch_id}", params={"read_token": token}).json()
        assert after["churn_throttled"] is False


def test_watch_check_caps_oversized_upstream_and_returns_byte_usage(tmp_path: Path) -> None:
    big_html = "<html><body>" + ("x" * (WATCH_CHECK_BYTES_CAP + 1024)) + "</body></html>"
    fetcher = FakeFetcher(html=big_html)
    result = asyncio.run(
        perform_watch_check(
            {"url": "https://example.com/", "domain": "example.com"},
            fetcher=fetcher,
            now=time.time(),
        )
    )
    assert result["error"] == "response_too_large"
    assert result["bytes_used"] == WATCH_CHECK_BYTES_CAP
    assert result["content_sha256"] is None


def test_url_safety_pow_difficulty_network_binding_and_rate_limit(tmp_path: Path) -> None:
    assert main_module.URL_SAFETY_POW_HEX_ZEROS == 5
    assert main_module.URL_SAFETY_POW_BITS == 20
    assert main_module.URL_SAFETY_CHALLENGE_TTL_SECONDS == 120
    assert main_module.URL_SAFETY_RATE_LIMIT_PER_MINUTE == 6
    assert main_module.URL_SAFETY_RATE_LIMIT_PER_HOUR == 30
    settings = make_settings(
        tmp_path,
        rate_limit_requests=1000,
        trust_proxy_headers=True,
        trusted_proxy_header="CF-Connecting-IP",
    )
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor(), renderer=FakeRenderer())
    with TestClient(app, client=("127.0.0.1", 50000)) as client:
        headers_a = {"CF-Connecting-IP": "203.0.113.10"}
        challenge = client.get("/v1/url-safety", headers=headers_a)
        assert challenge.status_code == 200, challenge.text
        payload = challenge.json()
        assert payload["pow_difficulty_hex_zeros"] == 5
        assert payload["pow_difficulty_bits"] == 20
        assert payload["expires_in_seconds"] == 120
        nonce = _solve_pow(payload["pow_challenge"], 5)
        digest = hashlib.sha256(f"{payload['pow_challenge']}:{nonce}".encode()).hexdigest()
        assert digest.startswith("00000")
        checked = client.post(
            "/v1/url-safety",
            json={
                "url": "https://example.com",
                "pow_challenge": payload["pow_challenge"],
                "pow_nonce": nonce,
            },
            headers=headers_a,
        )
        assert checked.status_code == 200, checked.text
        assert checked.json()["pow_verified"] is True

        headers_b = {"CF-Connecting-IP": "192.0.2.5"}
        headers_c = {"CF-Connecting-IP": "198.51.100.30"}
        challenge_b = client.get("/v1/url-safety", headers=headers_b)
        assert challenge_b.status_code == 200
        cross = client.post(
            "/v1/url-safety",
            json={
                "url": "https://example.com",
                "pow_challenge": challenge_b.json()["pow_challenge"],
                "pow_nonce": "0",
            },
            headers=headers_c,
        )
        assert cross.status_code == 400, cross.text
        assert "network" in cross.json()["message"].lower() or cross.json()["error"] in ("bad_request", "invalid_pow_challenge")

        headers_d = {"CF-Connecting-IP": "203.0.114.99"}
        for _ in range(6):
            allowed = client.get("/v1/url-safety", headers=headers_d)
            assert allowed.status_code == 200, allowed.text
        blocked = client.get("/v1/url-safety", headers=headers_d)
        assert blocked.status_code == 429, blocked.text
        assert blocked.json()["error"] == "rate_limit_exceeded"
        assert int(blocked.headers["retry-after"]) >= 1

        # GET challenges and POST checks share one 6/minute bucket per network.
        headers_mixed = {"CF-Connecting-IP": "203.0.115.99"}
        for _ in range(5):
            allowed_mixed = client.get("/v1/url-safety", headers=headers_mixed)
            assert allowed_mixed.status_code == 200, allowed_mixed.text
        sixth = client.post(
            "/v1/url-safety",
            json={
                "url": "https://example.com",
                "pow_challenge": "v1.1.0123456789abcdef.deadbeefdeadbeefdeadbeefdeadbeef",
                "pow_nonce": "0",
            },
            headers=headers_mixed,
        )
        assert sixth.status_code == 400, sixth.text
        blocked_shared = client.get("/v1/url-safety", headers=headers_mixed)
        assert blocked_shared.status_code == 429, blocked_shared.text
        assert blocked_shared.json()["error"] == "rate_limit_exceeded"


class _SlowTryFetcher(FakeFetcher):
    def __init__(self) -> None:
        super().__init__()
        self.delay = 0.0
        self.attempts = 0

    async def fetch(self, url: str, *, require_html: bool = True):
        self.attempts += 1
        if self.delay:
            await asyncio.sleep(self.delay)
        return await super().fetch(url, require_html=require_html)


def test_try_exponential_negative_backoff_and_success_reset(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert main_module.TRY_NEGATIVE_BACKOFF_SECONDS == (60.0, 120.0, 300.0)
    assert main_module.TRY_STALE_REFRESH_TIMEOUT_SECONDS == 3.5
    fetcher = FakeFetcher(error=RuntimeError("renderer crashed"))
    settings = make_settings(tmp_path / "negative", rate_limit_requests=1000)
    app = make_app(settings, fetcher=fetcher, auditor=FakeAuditor(), renderer=FakeRenderer())
    db_path = tmp_path / "negative" / "api_state.db"
    with TestClient(app) as client:
        delays: list[int] = []
        for expected in (60, 120, 300, 300):
            response = client.get("/v1/try/extract-metadata")
            assert response.status_code == 503, response.text
            assert response.headers.get("x-try-cache") == "negative"
            assert response.headers.get("retry-after") == str(expected)
            delays.append(int(response.headers["retry-after"]))
            with closing(sqlite3.connect(db_path)) as conn:
                conn.execute(
                    "UPDATE try_cache SET negative_until = 0, refresh_after = 0 "
                    "WHERE tool = 'extract-metadata'"
                )
                conn.commit()
        assert delays == [60, 120, 300, 300]
        assert len(fetcher.calls) == 4
        fetcher.error = None
        recovered = client.get("/v1/try/extract-metadata")
        assert recovered.status_code == 200, recovered.text
        assert recovered.json()["cached"] is False
        rows = _db_rows(
            db_path,
            "SELECT negative_count, negative_until, refresh_after FROM try_cache "
            "WHERE tool = 'extract-metadata'",
        )
        assert rows[0]["negative_count"] == 0
        assert rows[0]["negative_until"] == 0 and rows[0]["refresh_after"] == 0

    slow = _SlowTryFetcher()
    settings_stale = make_settings(tmp_path / "stale", rate_limit_requests=1000)
    app_stale = make_app(
        settings_stale, fetcher=slow, auditor=FakeAuditor(), renderer=FakeRenderer()
    )
    stale_db = tmp_path / "stale" / "api_state.db"
    with TestClient(app_stale) as client:
        warm = client.get("/v1/try/extract-metadata")
        assert warm.status_code == 200 and warm.json()["cached"] is False
        with closing(sqlite3.connect(stale_db)) as conn:
            conn.execute(
                "UPDATE try_cache SET created_at = created_at - 90000 "
                "WHERE tool = 'extract-metadata'"
            )
            conn.commit()
        slow.delay = 5.0
        monkeypatch.setattr(main_module, "TRY_STALE_REFRESH_TIMEOUT_SECONDS", 0.05)
        started = time.perf_counter()
        stale = client.get("/v1/try/extract-metadata")
        elapsed = time.perf_counter() - started
        assert stale.status_code == 200, stale.text
        assert stale.headers.get("x-try-cache") == "stale"
        assert stale.json()["cached"] is True and stale.json().get("stale") is True
        assert elapsed < 1.0, f"stale refresh timeout did not fire: {elapsed:.3f}s"
        assert slow.attempts == 2
        rows = _db_rows(
            stale_db,
            "SELECT negative_count FROM try_cache WHERE tool = 'extract-metadata'",
        )
        assert rows == [{"negative_count": 1}]


def test_llms_audit_probe_timeout_returns_partial_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert main_module.LLMS_AUDIT_PROBE_TIMEOUT_SECONDS == 4.0
    fetcher = SameOriginAuditFetcher(_rich_pages(), delay=0.5)
    app = make_app(
        new_weapon_settings(tmp_path),
        fetcher=fetcher,
        auditor=FakeAuditor(),
        renderer=FakeRenderer(),
    )
    monkeypatch.setattr(main_module, "LLMS_AUDIT_PROBE_TIMEOUT_SECONDS", 0.05)
    with TestClient(app) as client:
        payload = {"url": "https://example.com"}
        challenge = request_challenge(client, "/v1/llms-audit", payload)
        started = time.perf_counter()
        response = client.post(
            "/v1/llms-audit", json=payload, headers=auth_headers(challenge)
        )
        elapsed = time.perf_counter() - started
    assert response.status_code == 200, response.text
    assert elapsed < 2.0, f"LLMs Audit probe timeout was not enforced: {elapsed:.3f}s"
    body = response.json()
    assert body["ai_readiness_score"] < 100
    assert body["checks"]["llms_txt"]["passed"] is False
    assert len(fetcher.calls) >= 1


def test_compaction_combining_marks_dedupe_and_nonempty_fallback() -> None:
    raw = "Heading\n" + "a" + ("\u0301" * 500) + " b"
    cleaned = sanitize_combining_marks(raw)
    assert cleaned == "Heading\na\u0301\u0301 b"

    pathological = "x" + ("\u0301" * 4000) + " " + ("word " * 400)
    result = compact_markdown(pathological, max_tokens=250)
    assert result["markdown"]
    assert len(result["markdown"]) <= 250 * 4
    assert result["markdown"].count("\u0301") <= 2
    assert result["full_content_sha256"] == hashlib.sha256(pathological.encode("utf-8")).hexdigest()
    assert result["returned_tokens"] <= 250

    blank_head = ("\n" * 1500) + "meaningful content after newlines"
    fallback = compact_markdown(blank_head, max_tokens=250)
    assert fallback["markdown"].strip()
    assert len(fallback["markdown"]) <= 250 * 4
    assert truncate_head_word_boundary("alpha beta gamma", 8) == "alpha"
    assert truncate_head_word_boundary("alpha beta gamma", 50) == "alpha beta gamma"

    sections = "\n\n".join(
        [
            "# Shipping\n" + ("shipping delivery parcel tracking " * 30),
            "# Pricing API\n" + ("pricing api usage tier quota " * 30),
            "# History\n" + ("company history founders office " * 30),
        ]
    )
    assert tokenize_query("pricing pricing PRICING api") == ["pricing", "api"]
    assert compact_markdown(
        sections, max_tokens=250, focus_query="pricing pricing api API"
    ) == compact_markdown(sections, max_tokens=250, focus_query="pricing api")


def test_selector_complexity_rejection() -> None:
    valid = "div > p + span a[x][y]"
    parsed = StructuredExtractRequest.model_validate(
        {
            "url": "https://example.com/product",
            "schema": {"title": "string"},
            "selectors": {"title": valid},
        }
    )
    assert parsed.selectors == {"title": valid}

    bad_selectors = [
        "div div div div div",
        "a[x][y][z]",
        "a[href*='x']",
        "a[class~='x']",
        "a[lang|='en']",
        "a[href *= 'x']",
        "div:has(p)",
        "div:not(p)",
        "div:is(p)",
        "div:where(p)",
        "div:NOT(p)",
    ]
    for selector in bad_selectors:
        with pytest.raises(ValidationError):
            StructuredExtractRequest.model_validate(
                {
                    "url": "https://example.com/product",
                    "schema": {"title": "string"},
                    "selectors": {"title": selector},
                }
            )


def test_structured_extract_selector_dedupe_dom_cap_and_budget(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    original_select = Tag.select
    calls: list[str] = []

    def counting_select(self: Any, selector: str, limit: int = 0, **kwargs: Any) -> Any:
        calls.append(selector)
        if limit:
            return original_select(self, selector, limit=limit, **kwargs)
        return original_select(self, selector, **kwargs)

    monkeypatch.setattr(Tag, "select", counting_select)
    html = '<html><body><p class="same">One</p><p class="same">Two</p></body></html>'
    extracted = extract_schema_fields(
        html,
        "https://example.com",
        {"first": "string", "second": "string", "third": "string"},
        {"first": "p.same", "second": "p.same", "third": "p.same"},
        "",
    )
    assert calls.count("p.same") == 1
    assert extracted["fields"]["first"] == "One"
    assert extracted["fields"]["second"] == "One"

    slow_calls: list[str] = []

    def slow_select(self: Any, selector: str, limit: int = 0, **kwargs: Any) -> Any:
        slow_calls.append(selector)
        time.sleep(0.06)
        if limit:
            return original_select(self, selector, limit=limit, **kwargs)
        return original_select(self, selector, **kwargs)

    monkeypatch.setattr(Tag, "select", slow_select)
    schema = {f"field{i}": "string" for i in range(20)}
    selectors = {f"field{i}": f"p.item{i}" for i in range(20)}
    started = time.perf_counter()
    extract_schema_fields(
        '<html><body><p class="item0">Zero</p></body></html>',
        "https://example.com",
        schema,
        selectors,
        "",
    )
    elapsed = time.perf_counter() - started
    assert elapsed < 1.0, f"selector budget exceeded wall time: {elapsed:.3f}s"
    assert 1 <= len(slow_calls) <= 8

    monkeypatch.setattr(Tag, "select", original_select)
    assert MAX_STRUCTURED_DOM_NODES == 15_000
    huge_html = "<html><body>" + ("<i></i>" * 16_000) + "</body></html>"
    capped = _cap_soup_nodes(BeautifulSoup(huge_html, "html.parser"))
    assert len(capped.find_all(True)) <= 15_000


def test_watch_7d_webhook_delivery_cap_is_15(tmp_path: Path) -> None:
    assert WATCH_WEBHOOK_MAX_DELIVERIES == {"7d": 15, "30d": 30}
    settings = make_settings(tmp_path, rate_limit_requests=1000)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor(), renderer=FakeRenderer())
    db_path = tmp_path / "api_state.db"
    with TestClient(app) as client:
        store = app.state.store
        watch_id = "w_" + "3" * 16
        token = "webhook-cap-watch-token"
        store.create_watch(_watch_payload(watch_id, token, duration_days=7))
        with closing(sqlite3.connect(db_path)) as conn:
            conn.execute(
                "UPDATE watches SET webhook_delivery_count = 15 WHERE watch_id = ?",
                (watch_id,),
            )
            conn.commit()
        claim = store.claim_watch_webhook(watch_id, now=time.time() + 1.0)
        assert claim == {"allowed": False, "reason": "delivery_limit_reached"}

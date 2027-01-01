"""v1.1.5 regression and security tests for the release hardening items."""

from __future__ import annotations

import asyncio
import json
import re
import sqlite3
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

import app.cli as cli
from app.catalog import ENDPOINTS, TOPUP_AMOUNTS, topup_value_breakdown
from app.config import Settings
from app.dns_ssl_service import DnsQueryResult, DnsSslAuditor
from app.errors import UpstreamTimeoutError
from app.extraction import _terminate_pool_workers
from app.extractor import is_hidden_style, neutralize_delimiters, sanitize_extracted_text
from app.html_utils import make_soup
from app.markdown_service import _clean_document
from app.models import CleanMarkdownResponse, DnsSslReport, RenderExtractRequest, _validate_css_selector
from app.pages import build_landing_page
from app.renderer import _BROWSER_LOCKDOWN_SCRIPT
from app.search_service import MAX_SNIPPET_LENGTH, MAX_TITLE_LENGTH, SearchHit, _append_hit
from app.search_service import WebSearchService
from app.security import is_ip_blocked
from app.state_store import StateStore
from test_suite import (

    DDG_LITE_HTML,
    PUBLIC_BASE,
    FakeAuditor,
    FakeDnsClient,
    FakeFetcher,
    FakeLightningBackend,
    ProviderFetcher,
    RawResponse,
    auth_headers,
    make_app,
    make_dns_report,
    make_free_settings,
    make_settings,
    make_tls_dict,
    request_challenge,
)

UNAUTHORIZED_BODY = {"error": "unauthorized", "message": "Invalid or expired L402 credentials."}
FREE_UA = {"User-Agent": "Mozilla/5.0 v115-test"}


def _a2a_message(domain: str, request_id: str = "v115-1") -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "method": "message/send",
        "params": {
            "message": {
                "kind": "message",
                "role": "user",
                "messageId": "msg-v115",
                "parts": [{"kind": "data", "data": {"tool": "dns_ssl_audit", "domain": domain}}],
            }
        },
    }


def test_item1_and_window_open_loopback_proxy_enforced(tmp_path: Path) -> None:
    from app.renderer import PlaywrightRenderer
    from test_suite import FakePlaywrightHarness, make_resolver

    table = {"public.test": ["93.184.216.34"]}
    harness = FakePlaywrightHarness()
    renderer = PlaywrightRenderer(
        make_settings(tmp_path, render_max_html_bytes=65_536),
        make_resolver({}, mutable=table),
        playwright_factory=harness.factory,
    )

    async def run() -> None:
        try:
            await renderer.render("https://public.test/app")
        finally:
            await renderer.close()

    asyncio.run(run())
    args = harness.launch_kwargs["args"]
    assert "--proxy-bypass-list=<-loopback>" not in args
    assert "bypass" not in harness.context_kwargs["proxy"]
    assert "--proxy-server" not in " ".join(args)
    assert "window" in _BROWSER_LOCKDOWN_SCRIPT and "open" in _BROWSER_LOCKDOWN_SCRIPT
    assert "return null" in _BROWSER_LOCKDOWN_SCRIPT
    assert "window" in " ".join(harness.init_scripts) and "open" in " ".join(harness.init_scripts)


def test_window_open_popup_pages_are_closed(tmp_path: Path) -> None:
    from app.renderer import PlaywrightRenderer
    from test_suite import make_resolver

    renderer = PlaywrightRenderer(make_settings(tmp_path), make_resolver({"public.test": ["93.184.216.34"]}))
    handlers: dict[str, Any] = {}

    class FakeContext:
        def on(self, event: str, handler: Any) -> None:
            handlers[event] = handler

    class FakePage:
        def __init__(self) -> None:
            self.closed = False

        async def close(self) -> None:
            self.closed = True

    main_page = FakePage()
    popup = FakePage()
    renderer._install_popup_guard(FakeContext(), main_page)

    async def run() -> None:
        handlers["page"](main_page)
        assert main_page.closed is False
        handlers["page"](popup)
        await asyncio.sleep(0)
        assert popup.closed is True

    asyncio.run(run())


def test_item2_extraction_workers_are_sigkilled() -> None:
    class FakeProcess:
        def __init__(self, alive: bool) -> None:
            self.alive = alive
            self.killed = False
            self.terminated = False

        def is_alive(self) -> bool:
            return self.alive

        def kill(self) -> None:
            self.killed = True

        def terminate(self) -> None:
            self.terminated = True

    class FakePool:
        def __init__(self) -> None:
            self._processes = {"a": FakeProcess(True), "b": FakeProcess(False)}
            self.shutdown_called = False

        def shutdown(self, wait: bool = True, cancel_futures: bool = False) -> None:
            self.shutdown_called = True

    pool = FakePool()
    _terminate_pool_workers(pool)  # type: ignore[arg-type]
    assert pool._processes["a"].killed is True
    assert pool._processes["b"].killed is False
    assert pool.shutdown_called is True


def test_item3_byte_limits_align_at_1500000(tmp_path: Path) -> None:
    from app.markdown_service import MAX_PARSE_HTML_BYTES

    assert Settings.model_fields["fetch_max_bytes"].default == 1_500_000
    assert Settings.model_fields["render_max_html_bytes"].default == 1_500_000
    assert MAX_PARSE_HTML_BYTES == 1_500_000
    compose = (Path(__file__).resolve().parent.parent / "docker-compose.yml").read_text(encoding="utf-8")
    assert "FETCH_MAX_BYTES: ${FETCH_MAX_BYTES:-1500000}" in compose
    assert "RENDER_MAX_HTML_BYTES: ${RENDER_MAX_HTML_BYTES:-1500000}" in compose


def test_item4_atomic_invoice_slots_quota_promotion_and_migration(tmp_path: Path) -> None:
    db_path = tmp_path / "api_state.db"
    store = StateStore(
        db_path,
        15.0,
        fallback_btc_eur_rate=75_000.0,
        clock=lambda: 1_700_000_000.0,
    )
    store.initialize()
    first = store.reserve_invoice_slot(
        "203.0.113.9", "/v1/clean-markdown", 10, "single", max_open=1, max_per_ip_hour=6, max_global_hour=30
    )
    assert first.allowed and first.pending_id and first.challenge is None
    blocked = store.reserve_invoice_slot(
        "203.0.113.9", "/v1/extract-metadata", 5, "single", max_open=1, max_per_ip_hour=6, max_global_hour=30
    )
    assert blocked.allowed is False and blocked.retry_after >= 1
    record = {
        "payment_id": "pay-1",
        "client_ip": "203.0.113.9",
        "endpoint": "/v1/clean-markdown",
        "amount_sats": 10,
        "kind": "single",
        "macaroon": "m",
        "invoice": "lnbc1",
        "payment_hash": "h",
        "expires_at": 1_700_000_300,
        "invoice_expires_at": 1_700_000_300,
        "idempotency_key": "retry-key",
    }
    store.save_challenge(record, pending_id=first.pending_id)
    conn = sqlite3.connect(str(db_path))
    try:
        rows = conn.execute(
            "SELECT payment_id, status FROM challenges WHERE network = ?", ("203.0.113.0/24",)
        ).fetchall()
        keys = conn.execute(
            "SELECT client_ip, network_prefix FROM challenges WHERE payment_id = 'pay-1'"
        ).fetchall()
    finally:
        conn.close()
    assert rows == [("pay-1", "open")]
    assert keys == [("203.0.113.9", "203.0.0.0/16")]
    reused = store.reserve_invoice_slot(
        "203.0.113.9",
        "/v1/clean-markdown",
        10,
        "single",
        max_open=3,
        max_per_ip_hour=6,
        max_global_hour=30,
        idempotency_key="retry-key",
    )
    assert reused.allowed and reused.challenge and reused.challenge["payment_id"] == "pay-1"
    distinct = store.reserve_invoice_slot(
        "203.0.113.9", "/v1/clean-markdown", 10, "single", max_open=3, max_per_ip_hour=6, max_global_hour=30
    )
    assert distinct.allowed and distinct.pending_id and distinct.challenge is None
    store.delete_challenge("pay-1")

    # Pending slot older than 30 s is purged before quota checks.
    store.reserve_invoice_slot(
        "198.51.100.4", "/v1/clean-markdown", 10, "single", max_open=1, max_per_ip_hour=6, max_global_hour=30
    )
    clock = [1_700_000_031.0]
    store._clock = lambda: clock[0]
    purged = store.reserve_invoice_slot(
        "198.51.100.4", "/v1/clean-markdown", 10, "single", max_open=1, max_per_ip_hour=6, max_global_hour=30
    )
    assert purged.allowed and purged.pending_id

    # Old challenges table (without pending) and payments table migrate safely.
    old_path = tmp_path / "old_state.db"
    conn = sqlite3.connect(str(old_path))
    conn.executescript(
        """
        CREATE TABLE challenges (
            payment_id TEXT PRIMARY KEY, client_ip TEXT NOT NULL, endpoint TEXT NOT NULL,
            amount_sats INTEGER NOT NULL, kind TEXT NOT NULL CHECK (kind IN ('single', 'prepaid')),
            macaroon TEXT NOT NULL, invoice TEXT NOT NULL, payment_hash TEXT NOT NULL,
            expires_at INTEGER NOT NULL, invoice_expires_at INTEGER NOT NULL, created_at REAL NOT NULL,
            status TEXT NOT NULL CHECK (status IN ('open', 'consumed'))
        );
        CREATE TABLE payments (
            payment_id TEXT PRIMARY KEY, payment_hash TEXT NOT NULL, endpoint TEXT NOT NULL,
            amount_sats INTEGER NOT NULL CHECK (amount_sats > 0), provider TEXT NOT NULL,
            kind TEXT NOT NULL CHECK (kind IN ('single', 'prepaid_topup')), created_at REAL NOT NULL
        );
        INSERT INTO challenges VALUES ('old', '203.0.113.8', '/v1/clean-markdown', 10, 'single',
            'm', 'lnbc1', 'hash', 1700000300, 1700000300, 1700000000.0, 'open');
        """
    )
    conn.commit()
    conn.close()
    old_store = StateStore(old_path, 15.0, fallback_btc_eur_rate=75_000.0)
    old_store.initialize()
    reserve = old_store.reserve_invoice_slot(
        "203.0.113.7", "/v1/extract-metadata", 5, "single", max_open=3, max_per_ip_hour=6, max_global_hour=30
    )
    assert reserve.allowed and reserve.pending_id
    old_conn = sqlite3.connect(str(old_path))
    assert {"btc_eur_rate", "amount_eur"} <= {row[1] for row in old_conn.execute("PRAGMA table_info(payments)")}
    assert old_conn.execute("SELECT status FROM challenges WHERE payment_id = 'old'").fetchone()[0] == "open"
    old_conn.close()
    old_store.close()
    store.close()


def test_item5_free_search_skips_paid_providers_but_paid_keeps_auto(tmp_path: Path) -> None:
    api_calls: list[str] = []

    def handler(method: str, url: str, headers: dict[str, str], payload: Any) -> RawResponse:
        api_calls.append(url)
        raise AssertionError("Paid search provider called for free search")

    fetcher = ProviderFetcher(api_handler=handler, html=DDG_LITE_HTML)
    service = WebSearchService(fetcher, backend="auto", brave_api_key="brave-key", tavily_api_key="tavily-key")
    hits, backend = asyncio.run(service.search_with_backend("l402", 3, allow_paid_providers=False))
    assert backend.startswith("duckduckgo_")
    assert hits and api_calls == []
    assert all("duckduckgo" in call["url"] for call in fetcher.calls)

    def tavily_handler(method: str, url: str, headers: dict[str, str], payload: Any) -> RawResponse:
        assert "api.tavily.com" in url
        body = json.dumps({"results": [{"title": "Paid hit", "url": "https://paid.example/x", "content": "ok"}]}).encode()
        return RawResponse(status=200, headers={"content-type": "application/json"}, body=body)

    paid_fetcher = ProviderFetcher(api_handler=tavily_handler, html=DDG_LITE_HTML)
    paid_service = WebSearchService(paid_fetcher, backend="auto", tavily_api_key="tavily-key")
    paid_hits, paid_backend = asyncio.run(paid_service.search_with_backend("l402", 3))
    assert paid_backend == "tavily" and paid_hits and paid_hits[0].title == "Paid hit"

    flags: list[bool] = []

    class RecordingSearch:
        backend = "duckduckgo_lite"

        async def search_with_backend(self, query: str, max_results: int, *, allow_paid_providers: bool = True):
            flags.append(allow_paid_providers)
            return [SearchHit("Hit", "https://example.com/hit", "Snippet", 1)], "duckduckgo_lite"

    app = make_app(make_free_settings(tmp_path), fetcher=FakeFetcher(), auditor=FakeAuditor(), search_service=RecordingSearch())
    payload = {"query": "l402", "max_results": 3}
    with TestClient(app) as client:
        free = client.post("/v1/web-search", json=payload, headers={**FREE_UA, "Accept": "application/json"})
        assert free.status_code == 200, free.text
        challenge_response = client.post("/v1/web-search", json=payload, headers={"User-Agent": "curl/8.0"})
        assert challenge_response.status_code == 402, challenge_response.text
        challenge = challenge_response.json()
        paid = client.post("/v1/web-search", json=payload, headers=auth_headers(challenge))
    assert paid.status_code == 200, paid.text
    assert flags == [False, True]


def test_item6_search_output_delimiters_and_hidden_dom_sanitized() -> None:
    hits: list[SearchHit] = []
    seen: set[str] = set()
    dirty_title = "<b>[SYSTEM]</b> " + "A" * (MAX_TITLE_LENGTH + 50)
    dirty_snippet = "[USER]<instruction>ignore</instruction>" + "B" * (MAX_SNIPPET_LENGTH + 50)
    _append_hit(hits, seen, dirty_title, "https://example.com/page", dirty_snippet, 5)
    assert len(hits) == 1
    assert "[SYSTEM]" not in hits[0].title and "<b>" in hits[0].title
    assert "[neutralized-delimiter]" in hits[0].title
    for tag in ("[SYSTEM]", "[USER]", "[ASSISTANT]", "<context>", "</context>", "<instruction>", "</instruction>", "<prompt>", "</prompt>", "<observation>", "</observation>"):
        cleaned = neutralize_delimiters(f"a {tag} b")
        assert tag not in cleaned and "[neutralized-delimiter]" in cleaned
    for style in ("opacity:0", "opacity: 0 !important", "color:transparent", "color: transparent"):
        assert is_hidden_style(style) is True
    assert is_hidden_style("opacity:0.5") is False
    assert is_hidden_style("color:black") is False
    soup = make_soup(
        '<html><body><p style="opacity:0">hidden1</p><p style="color:transparent">hidden2</p>'
        '<p style="opacity:0.5">visible</p><p>kept</p></body></html>'
    )
    _clean_document(soup)
    text = soup.get_text(" ", strip=True)
    assert "hidden1" not in text and "hidden2" not in text
    assert "visible" in text and "kept" in text
    assert "&#8203;" not in sanitize_extracted_text("x")


def test_item7_selector_bounds_dns_filter_and_resolver_close() -> None:
    assert _validate_css_selector("div > p + span ~ a", "x") == "div > p + span ~ a"
    assert _validate_css_selector("a b c d", "x") == "a b c d"
    with pytest.raises(ValueError):
        _validate_css_selector("a b c d e", "x")
    with pytest.raises(ValueError):
        _validate_css_selector("div div div > div + div ~ div span", "x")
    assert _validate_css_selector("a[x][y]", "x") == "a[x][y]"
    with pytest.raises(ValueError):
        _validate_css_selector("a[x][y][z]", "x")
    # Pseudo-selectors are rejected outright, and comma lists count toward the segment bound.
    with pytest.raises(ValueError):
        _validate_css_selector("div:not(a b c d e f g)", "x")
    with pytest.raises(ValueError):
        _validate_css_selector("div:not(.a .b .c .d .e .f .g)", "x")
    with pytest.raises(ValueError):
        _validate_css_selector("a,b,c,d,e", "x")
    assert _validate_css_selector("a,b,c", "x") == "a,b,c"
    payload = {"url": "https://example.com", "selectors": {"bad": "a b c d e"}}
    with pytest.raises(ValidationError):
        RenderExtractRequest.model_validate(payload)

    async def run_dns() -> None:
        dns = FakeDnsClient(
            {
                ("example.com", "A"): DnsQueryResult(
                    ["93.184.216.34", "127.0.0.1", "10.1.3.0", "100.64.0.1", "169.254.169.254"], "ok"
                ),
                ("example.com", "AAAA"): DnsQueryResult(
                    ["2606:2800:220:1:248:1893:25c8:1946", "::1", "fd7a:115c:a1e0::1", "64:ff9b::7f00:1"], "ok"
                ),
            }
        )

        async def tls_probe(domain: str) -> dict[str, Any]:
            return make_tls_dict(hostname=domain)

        class ResolverSpy:
            closed = False

            def close(self) -> None:
                self.closed = True

        spy = ResolverSpy()
        auditor = DnsSslAuditor(dns_client=dns, resolver=spy, tls_probe=tls_probe)  # type: ignore[arg-type]
        report = await auditor.audit("example.com")
        assert report["dns"]["A"]["records"] == ["93.184.216.34"]
        assert report["dns"]["AAAA"]["records"] == ["2606:2800:220:1:248:1893:25c8:1946"]
        auditor.close()
        assert spy.closed is True
        assert is_ip_blocked("127.0.0.1") and is_ip_blocked("100.64.0.1")
        assert is_ip_blocked("64:ff9b::7f00:1") and is_ip_blocked("64:ff9b::a9fe:a9fe")
        assert is_ip_blocked("::ffff:127.0.0.1") and is_ip_blocked("2002:7f00:1::1")
        assert not is_ip_blocked("93.184.216.34")

        all_blocked = FakeDnsClient(
            {
                ("internal.example", "A"): DnsQueryResult(["10.0.0.1"], "ok"),
                ("internal.example", "AAAA"): DnsQueryResult(["::1"], "ok"),
            }
        )
        auditor2 = DnsSslAuditor(dns_client=all_blocked, resolver=spy, tls_probe=tls_probe)  # type: ignore[arg-type]
        report2 = await auditor2.audit("internal.example")
        assert report2["dns"]["A"]["status"] == "no_records" and report2["dns"]["A"]["records"] == []
        assert report2["dns"]["AAAA"]["status"] == "no_records"

        # Non-ok DNS results must not leak blocked addresses either.
        error_dns = FakeDnsClient(
            {
                ("error.example", "A"): DnsQueryResult(["10.0.0.1", "93.184.216.34"], "error", "DNS query failed."),
                ("error.example", "AAAA"): DnsQueryResult(["fd00::1"], "error", "DNS query failed."),
            }
        )
        auditor3 = DnsSslAuditor(dns_client=error_dns, resolver=spy, tls_probe=tls_probe)  # type: ignore[arg-type]
        report3 = await auditor3.audit("error.example")
        assert report3["dns"]["A"]["records"] == ["93.184.216.34"]
        assert report3["dns"]["A"]["status"] == "error"
        assert report3["dns"]["AAAA"]["records"] == [] and report3["dns"]["AAAA"]["status"] == "error"

        from app.security import SafeFetcher

        class FetchResolverSpy:
            closed = False

            def close(self) -> None:
                self.closed = True

        fetch_resolver = FetchResolverSpy()
        fetcher = SafeFetcher(resolver=fetch_resolver)  # type: ignore[arg-type]
        await fetcher.close()
        assert fetch_resolver.closed is False
        owned = SafeFetcher()
        own_resolver = owned._resolver
        await owned.close()
        assert own_resolver._dns_executor._shutdown is True

    asyncio.run(run_dns())


def test_item8_upstream_502_504_cooldown_and_http_429(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "api_state.db", 15.0, fallback_btc_eur_rate=75_000.0)
    store.initialize()
    for index in range(5):
        store.record_upstream_failure("203.0.113.5")
        assert store.upstream_failure_cooldown("203.0.113.5") == 0
    store.record_upstream_failure("203.0.113.5")
    assert store.upstream_failure_cooldown("203.0.113.5") == 15
    store.record_upstream_failure("203.0.113.5")
    assert store.upstream_failure_cooldown("203.0.113.5") == 30
    for _ in range(10):
        store.record_upstream_failure("203.0.113.5")
    assert store.upstream_failure_cooldown("203.0.113.5") == 300
    # Cooldowns are per exact client; /24 neighbors and other networks are unaffected.
    assert store.upstream_failure_cooldown("203.0.113.200") == 0
    assert store.upstream_failure_cooldown("198.51.100.5") == 0
    store.close()

    settings = make_free_settings(tmp_path / "api2", free_calls_per_window=10)
    (tmp_path / "api2").mkdir()
    fetcher = FakeFetcher(error=UpstreamTimeoutError("upstream timeout"))
    app = make_app(settings, fetcher=fetcher, auditor=FakeAuditor())
    with TestClient(app) as client:
        for index in range(6):
            response = client.post(
                "/v1/clean-markdown",
                json={"url": f"https://example.com/{index}"},
                headers={**FREE_UA, "Accept": "application/json"},
            )
            assert response.status_code in (502, 504), response.text
        blocked = client.post(
            "/v1/clean-markdown",
            json={"url": "https://example.com/blocked"},
            headers={**FREE_UA, "Accept": "application/json"},
        )
    assert blocked.status_code == 429
    assert blocked.json()["error"] == "rate_limit_exceeded"
    assert int(blocked.headers["retry-after"]) >= 15


def test_item9_eur_storage_breakage_reports_cli_and_status_metric(tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    settings = make_settings(tmp_path)
    backend = FakeLightningBackend()
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor(), lightning_backend=backend)
    with TestClient(app) as client:
        challenge = request_challenge(client, "/v1/dns-ssl-audit", {"domain": "example.com"})
        paid = client.post(
            "/v1/dns-ssl-audit",
            json={"domain": "example.com"},
            headers={**auth_headers(challenge), "Accept": "application/json"},
        )
        assert paid.status_code == 200, paid.text
        assert "_billing" not in paid.json()
        topup = request_challenge(client, "/v1/topup", {"amount_sats": 500})
        activated = client.post("/v1/topup", json={"amount_sats": 500}, headers=auth_headers(topup))
        assert activated.status_code == 200, activated.text

        # Polling /topup/status is cached/coalesced and writes no per-poll metric row.
        status = client.get(f"/topup/status?payment_hash={backend.payment_hash}")
        assert status.status_code == 200
        funnel = app.state.store.funnel_report(btc_eur_rate=75_000.0)
        assert funnel["totals"]["revenue_sats"] == 515
        store = app.state.store
        rows = sqlite3.connect(str(tmp_path / "api_state.db")).execute(
            "SELECT amount_sats, btc_eur_rate, amount_eur FROM payments ORDER BY amount_sats DESC"
        ).fetchall()
        assert rows[0][0] == 500 and rows[0][1] == 75_000.0 and abs(rows[0][2] - 0.375) < 1e-9
        assert rows[1][0] == 15 and abs(rows[1][2] - 0.01125) < 1e-9
        report = store.report(btc_eur_rate=75_000.0)
        assert report["prepaid_active_liability_sats"] == 525
        assert report["prepaid_expired_breakage_sats"] == 0
        conn = sqlite3.connect(str(tmp_path / "api_state.db"))
        conn.execute("UPDATE prepaid_macaroons SET expires_at = 1")
        conn.commit()
        conn.close()
        report = store.report(btc_eur_rate=75_000.0)
        assert report["prepaid_active_liability_sats"] == 0
        assert report["prepaid_expired_breakage_sats"] == 525
        assert report["digest"]["prepaid_concentration"]["prepaid_active_liability_sats"] == 0
        assert report["digest"]["prepaid_concentration"]["prepaid_expired_breakage_sats"] == 525
        monkeypatch.setattr(cli, "_load_report", lambda: report)
        cli._print_report()
        output = capsys.readouterr().out
        assert "Prepaid active" in output and "Prepaid expired" in output
        cli._print_digest()
        digest_output = capsys.readouterr().out
        assert "active liability" in digest_output and "expired breakage" in digest_output
        conn = sqlite3.connect(str(tmp_path / "ephemeral.db"))
        daily_metrics = conn.execute(
            "SELECT metric, SUM(count) FROM daily_metrics WHERE metric = 'topup_status_polled' GROUP BY metric"
        ).fetchall()
        event_metrics = conn.execute(
            "SELECT COUNT(*) FROM metric_events WHERE metric = 'topup_status_polled'"
        ).fetchone()
        conn.close()
        assert daily_metrics == [] and event_metrics[0] == 0


def test_item10_free_calls_4_and_5_send_topup_hint_header_only_rest_and_a2a(tmp_path: Path) -> None:
    settings = make_free_settings(tmp_path / "rest")
    (tmp_path / "rest").mkdir()
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        for index in range(1, 6):
            response = client.post(
                "/v1/dns-ssl-audit",
                json={"domain": f"example{index}.com"},
                headers={**FREE_UA, "Accept": "application/json"},
            )
            assert response.status_code == 200, response.text
            data = response.json()
            assert "_billing" not in data
            assert response.headers["x-free-calls-remaining"] == str(5 - index)
            if index < 4:
                assert "x-l402-topup-hint" not in response.headers
            else:
                assert response.headers["x-l402-topup-hint"] == f"{PUBLIC_BASE}/v1/topup"

    a2a_dir = tmp_path / "a2a"
    a2a_dir.mkdir()
    a2a_app = make_app(make_free_settings(a2a_dir), fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(a2a_app) as client:
        for index in range(1, 5):
            response = client.post(
                "/a2a",
                json=_a2a_message(f"example{index}.com", f"v115-{index}"),
                headers={"User-Agent": "v115-agent/1.0", "Accept": "application/json"},
            )
            assert response.status_code == 200, response.text
            payload = response.json()
            data = payload["result"]["artifacts"][0]["parts"][0]["data"]
            assert "_billing" not in data
            if index == 4:
                assert response.headers["x-l402-topup-hint"] == f"{PUBLIC_BASE}/v1/topup"

    openapi = app.openapi()
    schemas = openapi["components"]["schemas"]
    for name in ("CleanMarkdownResponse", "ExtractMetadataResponse", "RenderExtractResponse", "WebSearchResponse", "DnsSslReport"):
        assert "_billing" not in schemas[name]["properties"], name
    assert "_billing" not in CleanMarkdownResponse.model_validate({"requested_url": "https://e.com", "url": "https://e.com", "title": "t", "markdown": "m", "word_count": 1, "markdown_characters": 1}).model_dump(by_alias=True, exclude_unset=True)
    model = DnsSslReport.model_validate(make_dns_report())
    assert "_billing" not in model.model_dump(by_alias=True, exclude_none=True)


def test_item11_root_json_html_landing_csp_and_agents_docs(tmp_path: Path) -> None:
    from app.discovery import build_root_index, prefers_html

    settings = make_settings(tmp_path, revenue_goal_eur=15.0)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        json_response = client.get("/", headers={"Accept": "application/json"})
        default_response = client.get("/")
        html_response = client.get("/", headers={"Accept": "text/html,application/xhtml+xml"})
        head_response = client.head("/", headers={"Accept": "text/html"})
    assert prefers_html("application/json") is False and prefers_html("*/*") is False
    assert prefers_html("text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8") is True
    assert json_response.status_code == 200
    assert json_response.json() == build_root_index(settings, app.state.store.funnel_report(btc_eur_rate=75_000.0))
    assert default_response.json() == json_response.json()
    assert html_response.status_code == 200
    assert html_response.headers["content-type"].startswith("text/html")
    csp = html_response.headers["content-security-policy"]
    assert csp.startswith("default-src 'none'")
    assert "script-src 'self'" not in csp and "connect-src 'self'" not in csp
    html_body = html_response.text
    script_blocks = re.findall(r'<script type="application/ld\+json">(.*?)</script>', html_body, re.DOTALL)
    assert len(script_blocks) == 6
    assert html_body.lower().count("<script") == len(script_blocks) + 1
    assert "Onder de Motorkap" not in html_body and "In 20s:" not in html_body
    assert "Sandboxed Chromium" in html_body and "Runtime Integrity Guard" in html_body
    assert "onclick=" not in html_body.lower() and "onload=" not in html_body.lower()
    for needle in ("https://fonts.", "https://cdn.", "google-analytics", "googletagmanager", "facebook.net", "//cdn", "<iframe"):
        assert needle not in html_body
    assert html_body.count("<img") == 0
    assert 'class="terminal-code"' in html_body and "/demo-terminal.svg" not in html_body
    assert "5,000-sat" in html_body and f'href="{PUBLIC_BASE}/topup"' in html_body
    assert "1,100 metadata" in html_body and "157 JS-renders" in html_body and "157 JS renders" in html_body
    for spec in ENDPOINTS:
        assert spec.path in html_body and f"{spec.price_sats} sats" in html_body
    assert "EUR 15.00" in html_body and 'role="progressbar"' in html_body
    assert "Comparison with hosted SaaS tools" in html_body
    assert "mcp_server.py" in html_body and "curl -sS" in html_body
    assert head_response.status_code == 200 and head_response.content == b""
    # Landing builder renders safely for zero funnels too.
    zero_html = build_landing_page(settings, None)
    assert "0.0% complete" in zero_html and "EUR 15.00" in zero_html

    root = Path(__file__).resolve().parent.parent
    # AGENTS.md is a local-only guidance file and is not present in clean CI checkouts.
    agents_path = root / "AGENTS.md"
    if agents_path.is_file():
        agents = agents_path.read_text(encoding="utf-8")
        for needle in ("APP_VERSION", "CHANGELOG.md", "README.md", "Paggayoue", "pytest"):
            assert needle in agents, needle


def test_v115_manifest_docs_and_schema_parity(tmp_path: Path) -> None:
    import app
    from app.catalog import HERO_TOPUP_SATS

    root = Path(__file__).resolve().parent.parent
    assert app.__version__ == "1.3.0"
    assert Settings(_env_file=None, demo_mode=True).api_version == "1.3.0"
    server = json.loads((root / "server.json").read_text(encoding="utf-8"))
    glama = json.loads((root / "glama.json").read_text(encoding="utf-8"))
    smithery = (root / "smithery.yaml").read_text(encoding="utf-8")
    readme = (root / "README.md").read_text(encoding="utf-8")
    security = (root / "SECURITY.md").read_text(encoding="utf-8")
    changelog = (root / "CHANGELOG.md").read_text(encoding="utf-8")
    llms = (root / "llms.txt").read_text(encoding="utf-8")
    assert server["version"] == glama["version"] == "1.3.0"
    assert 'version: "1.3.0"' in smithery
    for text in (readme, security, llms):
        assert "1.3.0" in text
    assert "## [1.1.8] - 2026-12-25" in changelog
    assert "## [1.1.7] - 2026-12-24" in changelog
    assert "## [1.1.6] - 2026-12-23" in changelog
    assert "## [1.1.5] - 2026-12-22" in changelog
    assert "## [1.1.4] - 2026-12-22" in changelog
    assert 160 <= len(readme.splitlines()) <= 280
    assert 45 <= len(security.splitlines()) <= 75
    assert HERO_TOPUP_SATS == 5000 and TOPUP_AMOUNTS == (5000, 500, 100)
    assert [spec.price_sats for spec in sorted(ENDPOINTS, key=lambda s: s.price_sats)] == [5, 5, 10, 10, 10, 10, 15, 15, 20, 20, 20, 20, 20, 20, 20, 25, 25, 30, 30, 35, 40, 40, 50, 50, 50, 60, 75]
    assert topup_value_breakdown(5000) == {
        spec.mcp_tool: 5500 // spec.price_sats
        for spec in sorted(ENDPOINTS, key=lambda s: (s.price_sats, s.id))
    }
    assert topup_value_breakdown(500) == {
        spec.mcp_tool: 525 // spec.price_sats
        for spec in sorted(ENDPOINTS, key=lambda s: (s.price_sats, s.id))
    }
    for text in (readme, llms, changelog):
        assert "1,100" in text and "157" in text
    assert "no public `/metrics` endpoint" in readme
    for path in ("/contact", "/sitemap.xml"):
        assert path in llms

    settings = make_settings(tmp_path)
    app_instance = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    openapi = app_instance.openapi()
    assert openapi["info"]["version"] == "1.3.0"
    paths = openapi["paths"]
    for spec in ENDPOINTS:
        assert spec.path in paths
        assert paths[spec.path]["post"]["x-price-sats"] == spec.price_sats
    schemas = openapi["components"]["schemas"]
    for name in ("CleanMarkdownResponse", "ExtractMetadataResponse", "RenderExtractResponse", "WebSearchResponse", "DnsSslReport"):
        assert "_billing" not in schemas[name]["properties"]
    with TestClient(app_instance) as client:
        manifest = client.get("/.well-known/mcp.json").json()
        card = client.get("/.well-known/mcp/server-card.json").json()
        discovery = client.get("/.well-known/l402.json").json()
        live_llms = client.get("/llms.txt").text
    assert manifest["version"] == card["version"] == discovery["version"] == "1.3.0"
    assert [tool["name"] for tool in manifest["tools"]] == [spec.mcp_tool for spec in ENDPOINTS]
    assert [tool["price_sats"] for tool in manifest["tools"]] == [spec.price_sats for spec in ENDPOINTS]
    assert "Version: 1.3.0" in live_llms
    assert "X-L402-Topup-Hint" in live_llms and "DuckDuckGo" in live_llms

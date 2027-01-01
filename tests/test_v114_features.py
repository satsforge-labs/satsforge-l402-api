"""v1.1.4 regression tests: crawler routes, 402 quick top-up, topup quickstart, digest and A2A rotation."""

from __future__ import annotations

import base64
import hashlib
import html as html_lib
import json
import re
import sqlite3
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

import app.cli as cli
import app.revenue as revenue
from app.catalog import ENDPOINTS
from app.discovery import CONTACT_URL, GLAMA_URL, SECURITY_MD_URL, SITEMAP_PATHS, build_sitemap
from app.l402 import _key_id
from app.state_store import StateStore
from mcp_server import L402Client
from test_suite import (

    PUBLIC_BASE,
    TEST_SECRET,
    FakeAuditor,
    FakeFetcher,
    FakeLightningBackend,
    FakeRenderer,
    auth_headers,
    make_app,
    make_settings,
    request_challenge,
)

A2A_HEADERS = {"User-Agent": "v114-regression-agent/1.0"}
UNAUTHORIZED_BODY = {"error": "unauthorized", "message": "Invalid or expired L402 credentials."}
SECRET_OLD_KEY = "3a8e2f6c9d1b4e7052c9a3f6d8b1e4075c2f9a3d6e8b1c4075a2f9d3e6b8c1f4"


def _a2a_message(tool: str, arguments: dict[str, Any], request_id: str = "v114-1") -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "method": "message/send",
        "params": {
            "message": {
                "kind": "message",
                "role": "user",
                "messageId": "msg-v114",
                "parts": [{"kind": "data", "data": {"tool": tool, **arguments}}],
            }
        },
    }


def test_v114_sitemap_has_exact_public_urls_and_safe_xml(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        response = client.get("/sitemap.xml")
        head = client.head("/sitemap.xml")
        robots = client.get("/robots.txt")
        rejected_host = client.get("/sitemap.xml", headers={"Host": "evil.example"})
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/xml")
    assert response.headers["cache-control"] == "public, max-age=300"
    assert rejected_host.status_code == 400
    assert "evil.example" not in response.text and "evil.example" not in rejected_host.text
    root = ET.fromstring(response.text)
    namespace = {"s": "http://www.sitemaps.org/schemas/sitemap/0.9"}
    locs = [element.text for element in root.findall("s:url/s:loc", namespace)]
    assert locs == [f"{PUBLIC_BASE}{path}" for path in SITEMAP_PATHS]
    assert set(locs) == {
        f"{PUBLIC_BASE}/",
        f"{PUBLIC_BASE}/docs",
        f"{PUBLIC_BASE}/redoc",
        f"{PUBLIC_BASE}/topup",
        f"{PUBLIC_BASE}/playground",
        f"{PUBLIC_BASE}/proofs",
        f"{PUBLIC_BASE}/app",
        f"{PUBLIC_BASE}/pricing",
        f"{PUBLIC_BASE}/economics",
        f"{PUBLIC_BASE}/about",
        f"{PUBLIC_BASE}/contact",
        f"{PUBLIC_BASE}/terms",
        f"{PUBLIC_BASE}/privacy",
        f"{PUBLIC_BASE}/legal",
        f"{PUBLIC_BASE}/status",
        f"{PUBLIC_BASE}/llms.txt",
        f"{PUBLIC_BASE}/llms-full.txt",
        f"{PUBLIC_BASE}/robots.txt",
        f"{PUBLIC_BASE}/.well-known/security.txt",
        f"{PUBLIC_BASE}/openapi.json",
        f"{PUBLIC_BASE}/.well-known/ai-plugin.json",
        f"{PUBLIC_BASE}/.well-known/agent.json",
        f"{PUBLIC_BASE}/.well-known/agent-card.json",
        f"{PUBLIC_BASE}/.well-known/mcp.json",
        f"{PUBLIC_BASE}/.well-known/mcp/server-card.json",
        f"{PUBLIC_BASE}/.well-known/x402",
        f"{PUBLIC_BASE}/.well-known/x402.json",
        f"{PUBLIC_BASE}/.well-known/l402.json",
        f"{PUBLIC_BASE}/.well-known/satfetch-contract.json",
        f"{PUBLIC_BASE}/changelog",
        f"{PUBLIC_BASE}/tools/js-web-scraper",
        f"{PUBLIC_BASE}/tools/dns-ssl-checker",
        f"{PUBLIC_BASE}/tools/pdf-to-markdown",
        f"{PUBLIC_BASE}/tools/anonymous-screenshot",
        f"{PUBLIC_BASE}/tools/disposable-webhook",
        f"{PUBLIC_BASE}/tools/agent-memory-escrow",
        f"{PUBLIC_BASE}/tools/structured-extract",
        f"{PUBLIC_BASE}/tools/diff",
        f"{PUBLIC_BASE}/tools/diff-monitor",
        f"{PUBLIC_BASE}/tools/llms-audit",
        f"{PUBLIC_BASE}/sdk/satfetch.py",
        f"{PUBLIC_BASE}/sdk/satfetch.ts",
        f"{PUBLIC_BASE}/submit",
        f"{PUBLIC_BASE}/submit-tool",
    }
    assert head.status_code == 200
    assert head.content == b""
    assert head.headers["content-type"].startswith("application/xml")
    assert head.headers["cache-control"] == "public, max-age=300"
    assert head.headers.get("content-length") == response.headers.get("content-length")
    assert f"Sitemap: {PUBLIC_BASE}/sitemap.xml" in robots.text
    # XML escaping keeps a hostile base URL well-formed and does not inject elements.
    hostile = SimpleNamespace(public_base_url='https://api.example.test<inject>&x="y"')
    escaped = build_sitemap(hostile)  # type: ignore[arg-type]
    parsed = ET.fromstring(escaped)
    assert parsed.tag.endswith("urlset")
    assert "<inject>" not in escaped and "&lt;inject&gt;" in escaped and "&amp;x=" in escaped


def test_v114_contact_json_html_head_security_and_discovery_links(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        json_response = client.get("/contact")
        rejected_host = client.get("/contact", headers={"Host": "evil.example"})
        html_response = client.get("/contact", headers={"Accept": "text/html"})
        json_preferred = client.get("/contact", headers={"Accept": "application/json, text/html"})
        html_preferred = client.get("/contact", headers={"Accept": "application/json;q=0.5, text/html;q=0.9"})
        json_quality = client.get("/contact", headers={"Accept": "application/json;q=0.9, text/html;q=0.5"})
        html_forbidden = client.get("/contact", headers={"Accept": "text/html;q=0"})
        wildcard_with_html = client.get("/contact", headers={"Accept": "text/html, */*;q=0.8"})
        head = client.head("/contact")
    assert json_response.status_code == 200
    assert json_response.headers["content-type"].startswith("application/json")
    document = json_response.json()
    assert document["contact"] == CONTACT_URL
    assert document["issues"] == CONTACT_URL
    assert document["security"] == f"{PUBLIC_BASE}/legal"
    assert document["security_policy"] == SECURITY_MD_URL
    assert "SECURITY.md" in document["security_reporting"]["security_md"]
    assert "secrets" in document["security_reporting"]["note"].lower()
    assert document["discovery"]["contact"] == f"{PUBLIC_BASE}/contact"
    assert document["discovery"]["sitemap"] == f"{PUBLIC_BASE}/sitemap.xml"
    assert document["discovery"]["llms_txt"] == f"{PUBLIC_BASE}/llms.txt"
    assert rejected_host.status_code == 400
    assert "evil.example" not in json.dumps(document) and "evil.example" not in rejected_host.text
    assert json_preferred.headers["content-type"].startswith("application/json")
    assert json_preferred.json() == document
    assert html_preferred.headers["content-type"].startswith("text/html")
    assert json_quality.headers["content-type"].startswith("application/json")
    assert html_forbidden.headers["content-type"].startswith("application/json")
    assert wildcard_with_html.headers["content-type"].startswith("text/html")
    for response in (json_response, html_response, html_preferred, json_quality, html_forbidden):
        assert response.headers["vary"] == "Accept"
        assert response.headers["cache-control"] == "no-store"
    assert html_response.status_code == 200
    assert html_response.headers["content-type"].startswith("text/html")
    html_csp = html_response.headers["content-security-policy"]
    assert "default-src 'none'" in html_csp and "script-src 'sha256-" in html_csp
    assert 'type="application/ld+json"' in html_response.text and CONTACT_URL in html_response.text
    assert f"{PUBLIC_BASE}/legal" in html_response.text and SECURITY_MD_URL in html_response.text
    assert head.status_code == 200 and head.content == b""


def test_v114_quick_topup_in_every_402_and_openapi_schema(tmp_path: Path) -> None:
    settings = make_settings(
        tmp_path,
        max_open_invoices_per_ip=100,
        max_invoices_per_ip_per_hour=100,
        unpaid_max_open_invoices_per_network=100,
        unpaid_max_invoices_per_network_per_hour=100,
        max_invoices_global_per_hour=100,
    )
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor(), renderer=FakeRenderer())
    payloads = {
        "/v1/clean-markdown": {"url": "https://example.com/article"},
        "/v1/extract-metadata": {"url": "https://example.com/article"},
        "/v1/dns-ssl-audit": {"domain": "example.com"},
        "/v1/web-search": {"query": "l402"},
        "/v1/render-extract": {"url": "https://example.com/app"},
    }
    expected_quick = {
        "method": "POST",
        "url": f"{PUBLIC_BASE}/v1/topup",
        "body": {"amount_sats": 5000},
    }

    def check_quick_topup(body: dict[str, Any]) -> None:
        quick = body["quick_topup"]
        for key, value in expected_quick.items():
            assert quick[key] == value
        assert "5,000 sats" in quick["description"]
        assert "1,100 calls" in quick["description"]
        assert "Lightning invoice" in quick["description"]
        assert "evil.example" not in json.dumps(body)
        assert body["topup"]["recommended_sats"] == 5000
        assert body["topup"]["amounts_sats"][0] == 5000

    with TestClient(app) as client:
        for path, payload in payloads.items():
            response = client.post(path, json=payload)
            assert response.status_code == 402, (path, response.text)
            body = response.json()
            check_quick_topup(body)
            assert body["price_sats"] == next(spec.price_sats for spec in ENDPOINTS if spec.path == path)

        topup = client.post("/v1/topup", json={"amount_sats": 100})
        assert topup.status_code == 402, topup.text
        check_quick_topup(topup.json())
        assert topup.json()["price_sats"] == 100

        for a2a_path in ("/a2a", "/v1/message:send"):
            response = client.post(
                a2a_path,
                json=_a2a_message("extract_metadata", {"url": "https://example.com/article"}, request_id=a2a_path),
                headers=A2A_HEADERS,
            )
            assert response.status_code == 402, (a2a_path, response.text)
            error = response.json()["error"]
            assert error["code"] == -32002
            check_quick_topup(error["data"])
            assert error["data"]["payment_options"][1]["quick_topup"] == error["data"]["quick_topup"]

        schema = client.get("/openapi.json").json()
    for path in payloads:
        schema_402 = schema["paths"][path]["post"]["responses"]["402"]["content"]["application/json"]["schema"]
        assert "quick_topup" in schema_402["required"]
        assert schema_402["properties"]["quick_topup"]["required"] == ["method", "url", "body", "description"]
    topup_schema = schema["paths"]["/v1/topup"]["post"]["responses"]["402"]["content"]["application/json"]["schema"]
    assert "quick_topup" in topup_schema["properties"]
    a2a_schema = schema["paths"]["/a2a"]["post"]["responses"]["402"]["content"]["application/json"]["schema"]
    error_data = a2a_schema["properties"]["error"]["properties"]["data"]
    assert "quick_topup" in error_data["properties"]
    assert "quick_topup" in error_data["required"]


def test_v114_topup_quickstart_header_copy_and_sha256_csp(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        page = client.get("/topup")
    assert page.status_code == 200
    html = page.text
    assert "1-Minute Agent Quickstart" in html
    assert "Human buyer:" in html and "Lightning invoice QR code" in html
    for needle in ("MCP", "A2A", "Python", 'id="copy-auth"', "Copy Authorization header", "navigator.clipboard"):
        assert needle in html, needle
    assert "Authorization: L402 &lt;macaroon&gt;:&lt;preimage&gt;" in html
    assert "L402_MCP_AUTHORIZATION=L402 &lt;macaroon&gt;:&lt;preimage&gt;" in html
    assert "L402_MCP_AUTHORIZATION=Authorization:" not in html
    mcp_match = re.search(r'<pre id="quick-mcp">(.*?)</pre>', html)
    assert mcp_match is not None
    mcp_value = html_lib.unescape(mcp_match.group(1)).removeprefix("L402_MCP_AUTHORIZATION=")
    assert mcp_value == "L402 <macaroon>:<preimage>"
    parser_sample = mcp_value.replace("<macaroon>", "mac").replace("<preimage>", "a" * 64)
    assert L402Client._parse_prepaid_authorization(parser_sample) == f"L402 mac:{'a' * 64}"
    with pytest.raises(ValueError):
        L402Client._parse_prepaid_authorization("Authorization: L402 mac:" + "a" * 64)
    assert "disabled>Copy Authorization header" in html
    assert 'data-amount="100"' in html and 'data-amount="500"' in html and 'data-amount="5000"' in html
    assert "Recommended" in html and "5,000-sat Recommended Bundle" in html
    assert html.index('data-amount="100"') < html.index('data-amount="500"') < html.index('data-amount="5000"')
    assert "<script src=" not in html and "onclick=" not in html
    assert html.count("<link ") == 1 and 'rel="canonical"' in html
    assert html.count("<script") == 7
    script_src = next(part.strip() for part in page.headers["content-security-policy"].split(";") if part.strip().startswith("script-src"))
    assert "unsafe-inline" not in script_src
    match = re.search(r"<script>(.*?)</script>", html, re.DOTALL)
    assert match is not None
    digest = base64.b64encode(hashlib.sha256(match.group(1).encode("utf-8")).digest()).decode("ascii")
    assert f"'sha256-{digest}'" in script_src
    script_body = match.group(1)
    assert "copyAuthBtn.disabled = false" in script_body
    assert 'copyAuthBtn.addEventListener("click", copyAuthorization)' in script_body
    assert "setQuickstart(HEADER_PLACEHOLDER)" in script_body
    assert "setQuickstart(authValue)" in script_body
    assert 'document.execCommand("copy") === true' in script_body
    assert "L402_MCP_AUTHORIZATION=Authorization" not in script_body


def test_v114_revenue_digest_cli_last_24h_totals_goal_shares_and_concentration(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    now = time.time()
    old = now - 90_000.0  # 25 hours ago: counted in totals, not in the last 24 hours
    clock = [old]
    db = tmp_path / "api_state.db"
    store = StateStore(
        db,
        15.0,
        fallback_btc_eur_rate=75_000.0,
        clock=lambda: clock[0],
        free_tier_window_seconds=86_400,
        ledger_hmac_key=TEST_SECRET,
    )
    try:
        # Old activity outside the rolling 24-hour window.
        store.record_metric("free_call", "/v1/extract-metadata")
        store.record_metric("challenge_402", "/v1/extract-metadata")
        store.record_metric("topup_invoice", "/v1/topup")
        store.activate_prepaid(
            payment_id="old-topup",
            payment_hash="11" * 32,
            amount_sats=500,
            provider="fake",
            expires_at=int(now) + 2_592_000,
            btc_eur_rate=75_000.0,
        )
        assert store.reserve_token(
            payment_id="old-single",
            payment_hash="22" * 32,
            endpoint="/v1/extract-metadata",
            amount_sats=5,
            provider="fake",
        ) == "reserved"
        assert store.settle_token("old-single", btc_eur_rate=75_000.0) is not None

        # Current activity inside the rolling 24-hour window.
        clock[0] = now
        store.record_metric("free_call", "/v1/extract-metadata")
        store.record_metric("challenge_402", "/v1/clean-markdown")
        store.record_metric("topup_invoice", "/v1/topup")
        store.activate_prepaid(
            payment_id="new-topup",
            payment_hash="33" * 32,
            amount_sats=5000,
            provider="fake",
            expires_at=int(now) + 2_592_000,
            btc_eur_rate=75_000.0,
        )
        assert store.reserve_token(
            payment_id="new-single",
            payment_hash="44" * 32,
            endpoint="/v1/clean-markdown",
            amount_sats=10,
            provider="fake",
        ) == "reserved"
        assert store.settle_token("new-single", btc_eur_rate=75_000.0) is not None
        report = store.report(btc_eur_rate=75_000.0)
    finally:
        store.close()

    digest = report["digest"]
    assert digest["window_hours"] == 24
    last = digest["last_24h"]
    assert last["free_calls"] == 1
    assert last["challenges_402"] == 1
    assert last["topup_invoices_created"] == 1
    assert last["topup_activations"] == 1
    assert last["paid_calls"] == 2  # prepaid activation + clean-markdown call
    assert last["revenue_sats"] == 5010
    assert last["revenue_sats_by_endpoint"]["/v1/topup"] == 5000
    assert last["revenue_sats_by_endpoint"]["/v1/clean-markdown"] == 10
    total = digest["total"]
    assert total["free_calls"] == 2
    assert total["challenges_402"] == 2
    assert total["topup_invoices_created"] == 2
    assert total["topup_activations"] == 2
    assert total["paid_calls"] == 4  # two activations + two successful single-use calls
    assert total["revenue_sats"] == 5515
    assert total["topup_activations"] == report["conversion_funnel"]["prepaid_topup_activations"]
    assert total["revenue_sats_by_endpoint"]["/v1/topup"] == 5500
    assert total["revenue_sats_by_endpoint"]["/v1/extract-metadata"] == 5
    assert total["revenue_sats_by_endpoint"]["/v1/clean-markdown"] == 10
    assert total["revenue_share_by_endpoint"]["/v1/topup"] == pytest.approx(99.73, abs=0.01)
    assert digest["goal"]["goal_eur"] == 15.0
    assert digest["goal"]["goal_exceeded"] is False
    assert digest["goal"]["distance_to_goal_eur"] == report["eur_remaining_to_goal"]
    assert digest["prepaid_concentration"]["active_macaroons"] == 2
    assert digest["prepaid_concentration"]["largest_share_pct"] == pytest.approx(91.29)

    assert revenue._print_digest is cli._print_digest
    settings = make_settings(
        tmp_path,
        state_db_path=db,
        revenue_goal_eur=15.0,
        fallback_btc_eur_rate=75_000.0,
    )

    class _FixedConverter:
        async def refresh(self) -> Any:
            return SimpleNamespace(rate=75_000.0, source="fixed")

    monkeypatch.setattr(cli, "Settings", lambda: settings)
    monkeypatch.setattr(cli, "SatsEurConverter", lambda *args, **kwargs: _FixedConverter())
    cli.main(["--digest"])
    output = capsys.readouterr().out
    assert "Revenue digest (last 24h and total)" in output
    assert "Last 24h       : free calls 1 | 402 challenges 1 | top-up invoices 1 | activations 1 | paid calls 2 | revenue 5010 sats" in output
    assert "Total          : free calls 2 | 402 challenges 2 | top-up invoices 2 | activations 2 | paid calls 4 | revenue 5515 sats" in output
    assert f"EUR {report['total_eur']:.4f}" in output
    assert f"distance EUR {report['eur_remaining_to_goal']:.4f} to EUR 15.00 self-sustenance goal" in output
    assert f"last 24h /v1/topup {last['revenue_share_by_endpoint']['/v1/topup']:.2f}% (5000 sats)" in output
    assert f"total /v1/topup {total['revenue_share_by_endpoint']['/v1/topup']:.2f}% (5500 sats)" in output
    assert "2 active macaroons, largest share 91.29%, 6025 sats outstanding" in output


def test_v114_no_public_metrics_endpoint(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        response = client.get("/metrics")
        schema = client.get("/openapi.json").json()
    assert response.status_code == 404
    assert "/metrics" not in schema["paths"]
    assert all("/metrics" not in path for path in schema["paths"])


def test_v114_integrated_a2a_prepaid_macaroon_and_key_rotation(tmp_path: Path) -> None:
    db = tmp_path / "api_state.db"
    backend = FakeLightningBackend()
    old_settings = make_settings(
        tmp_path,
        state_db_path=db,
        free_calls_per_window=0,
        rate_limit_requests=1000,
        l402_secret_key=SecretStr(SECRET_OLD_KEY),
    )
    old_app = make_app(
        old_settings,
        fetcher=FakeFetcher(),
        auditor=FakeAuditor(),
        renderer=FakeRenderer(),
        lightning_backend=backend,
    )
    envelope = _a2a_message("extract_metadata", {"url": "https://example.com/article"}, request_id="rotation-1")
    with TestClient(old_app) as client:
        challenge = request_challenge(client, "/v1/topup", {"amount_sats": 5000})
        active = client.post("/v1/topup", json={"amount_sats": 5000}, headers=auth_headers(challenge))
        assert active.status_code == 200, active.text
    old_auth = auth_headers(challenge)

    rotated_settings = make_settings(
        tmp_path,
        state_db_path=db,
        free_calls_per_window=0,
        rate_limit_requests=1000,
        l402_secret_key=SecretStr(TEST_SECRET),
        l402_previous_secret_keys=SECRET_OLD_KEY,
    )
    rotated_app = make_app(
        rotated_settings,
        fetcher=FakeFetcher(),
        auditor=FakeAuditor(),
        renderer=FakeRenderer(),
        lightning_backend=backend,
    )
    with TestClient(rotated_app) as client:
        paid = client.post("/a2a", json=envelope, headers={**A2A_HEADERS, **old_auth})
        assert paid.status_code == 200, paid.text
        assert paid.headers["x-l402-paid-sats"] == "5"
        assert paid.headers["x-l402-balance-remaining"] == "5495"
        result = paid.json()["result"]["artifacts"][0]["parts"][0]["data"]
        assert result["tool"] == "extract_metadata" and result["title"] == "Paginatitel - Voorbeeldsite"

        # Tokens signed with the new primary key also work before the old kid is revoked.
        new_challenge = request_challenge(client, "/v1/topup", {"amount_sats": 100})
        new_active = client.post("/v1/topup", json={"amount_sats": 100}, headers=auth_headers(new_challenge))
        assert new_active.status_code == 200
        new_auth = auth_headers(new_challenge)
        second = client.post(
            "/v1/message:send",
            json=_a2a_message("extract_metadata", {"url": "https://example.com/article"}, request_id="rotation-2"),
            headers={**A2A_HEADERS, **new_auth},
        )
        assert second.status_code == 200, second.text
        assert second.headers["x-l402-balance-remaining"] == "95"

    revoked_settings = make_settings(
        tmp_path,
        state_db_path=db,
        free_calls_per_window=0,
        rate_limit_requests=1000,
        l402_secret_key=SecretStr(TEST_SECRET),
        l402_previous_secret_keys=SECRET_OLD_KEY,
        l402_revoked_key_ids=_key_id(SECRET_OLD_KEY),
    )
    revoked_app = make_app(
        revoked_settings,
        fetcher=FakeFetcher(),
        auditor=FakeAuditor(),
        renderer=FakeRenderer(),
        lightning_backend=backend,
    )
    with TestClient(revoked_app) as client:
        rejected = client.post("/a2a", json=envelope, headers={**A2A_HEADERS, **old_auth})
        assert rejected.status_code == 401
        assert _strip_agent_fields(rejected.json()) == UNAUTHORIZED_BODY
        assert rejected.headers["www-authenticate"] == "L402"
        still_valid = client.post(
            "/a2a",
            json=_a2a_message("extract_metadata", {"url": "https://example.com/article"}, request_id="rotation-3"),
            headers={**A2A_HEADERS, **new_auth},
        )
        assert still_valid.status_code == 200, still_valid.text
        assert still_valid.headers["x-l402-balance-remaining"] == "90"


def test_v114_metric_events_cleanup_keeps_seven_day_window(tmp_path: Path) -> None:
    now = time.time()
    clock = [now - 8 * 86_400.0]
    db = tmp_path / "api_state.db"
    store = StateStore(db, 15.0, fallback_btc_eur_rate=75_000.0, clock=lambda: clock[0])
    try:
        store.initialize()
        store.record_metric("free_call", "/v1/extract-metadata")
        clock[0] = now - 6 * 86_400.0
        store.record_metric("paid_call", "/v1/clean-markdown")
        clock[0] = now
        store.cleanup_transient_data()
    finally:
        store.close()
    conn = sqlite3.connect(tmp_path / "ephemeral.db")
    try:
        rows = conn.execute("SELECT metric, endpoint FROM metric_events ORDER BY id").fetchall()
    finally:
        conn.close()
    assert rows == [("paid_call", "/v1/clean-markdown")]


def test_v114_docs_contain_glama_link_and_release_notes() -> None:
    root = Path(__file__).resolve().parent.parent
    readme = (root / "README.md").read_text(encoding="utf-8")
    assert GLAMA_URL in readme
    assert "Version 1.3.0" in readme and "version-1.3.0" in readme
    assert 160 <= len(readme.splitlines()) <= 280
    changelog = (root / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "## [1.1.4] - 2026-12-22" in changelog
    assert "quick_topup" in changelog and "--digest" in changelog
    security = (root / "SECURITY.md").read_text(encoding="utf-8")
    assert "v1.3.0" in security and 45 <= len(security.splitlines()) <= 75
    llms = (root / "llms.txt").read_text(encoding="utf-8")
    assert "Version: 1.3.0" in llms and "/contact" in llms and "/sitemap.xml" in llms
    assert "no public `/metrics` endpoint" in readme


_AGENT_ERROR_FIELDS = {"agent_instruction", "fault_source", "charged_sats", "retryable", "working_example"}


def _strip_agent_fields(body):
    if not isinstance(body, dict):
        return body
    return {key: value for key, value in body.items() if key not in _AGENT_ERROR_FIELDS}

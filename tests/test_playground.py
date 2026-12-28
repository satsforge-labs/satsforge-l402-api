"""v1.1.5 playground tests: strict CSP, free-tier accounting, SSRF and discovery."""

from __future__ import annotations

import base64
import hashlib
import re
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from app.playground import build_playground_page, playground_script_sha256
from test_suite import (
    PUBLIC_BASE,
    FakeAuditor,
    FakeFetcher,
    FakeLightningBackend,
    db_rows,
    make_app,
    make_free_settings,
)

ROOT = Path(__file__).resolve().parent.parent
BROWSER_HEADERS = {
    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 SatFetchPlaygroundTest/1.1.5",
    "X-Playground-Client": "browser",
}


def test_playground_get_head_exact_sha256_csp_and_xss_safe_markup(tmp_path: Path) -> None:
    settings = make_free_settings(tmp_path)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        page = client.get("/playground")
        head = client.head("/playground")

    assert page.status_code == 200
    assert head.status_code == 200
    assert page.headers["content-type"].startswith("text/html")
    assert head.headers["content-type"].startswith("text/html")
    assert head.content == b""
    assert int(head.headers["content-length"]) == len(page.content)
    for response in (page, head):
        assert response.headers["x-content-type-options"] == "nosniff"
        assert response.headers["x-frame-options"] == "DENY"
    assert page.headers["cache-control"] == "no-store"
    assert page.headers["referrer-policy"] == "no-referrer"

    body = page.text
    assert body.count("<script") == 6
    match = re.search(r"<script>(.*?)</script>", body, re.DOTALL)
    assert match is not None
    script = match.group(1)
    digest = base64.b64encode(hashlib.sha256(script.encode("utf-8")).digest()).decode("ascii")
    expected_hash = f"sha256-{digest}"
    assert playground_script_sha256(settings) == expected_hash
    all_blocks = re.findall(r"<script[^>]*>(.*?)</script>", body, re.DOTALL | re.IGNORECASE)
    all_hashes = [
        "'sha256-" + base64.b64encode(hashlib.sha256(block.encode("utf-8")).digest()).decode("ascii") + "'"
        for block in all_blocks
    ]

    style_blocks = re.findall(r"<style[^>]*>(.*?)</style>", body, re.DOTALL | re.IGNORECASE)
    style_hashes = [
        "'sha256-" + base64.b64encode(hashlib.sha256(block.encode("utf-8")).digest()).decode("ascii") + "'"
        for block in style_blocks
    ]
    expected_csp = (
        "default-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; "
        f"connect-src 'self'; img-src 'self' data:; style-src {' '.join(style_hashes)}; "
        f"script-src {' '.join(all_hashes)}"
    )
    assert page.headers["content-security-policy"] == expected_csp
    assert head.headers["content-security-policy"] == expected_csp
    assert "unsafe-inline" not in expected_csp
    assert "unsafe-inline" not in expected_csp.split("style-src ", 1)[1].split(";", 1)[0]
    assert "'self'" not in expected_csp.split("style-src ", 1)[1].split(";", 1)[0]
    assert "unsafe-inline" not in expected_csp.split("script-src ", 1)[1].split(";", 1)[0]
    assert "'self'" not in expected_csp.split("script-src ", 1)[1].split(";", 1)[0]

    for needle in (
        "<script src",
        "<link rel=\"stylesheet\"",
        "https://fonts.",
        "cdn.",
        "google-analytics",
        "googletagmanager",
        "facebook.net",
        "//cdn",
        "<iframe",
        "onclick=",
        "onload=",
        "innerHTML",
        "outerHTML",
        "document.write",
        "eval(",
        "data-src",
        "topupLink",
    ):
        assert needle not in body, needle
    assert "[hidden] { display: none !important; }" in body
    for placeholder in (
        "__API_BASE__",
        "__MCP_COMMAND__",
        "__PLAYGROUND_UA__",
        "__HERO_SATS__",
        "__FREE_CALLS__",
        "__ENDPOINTS__",
    ):
        assert placeholder not in body, placeholder

    for needle in (
        'data-endpoint="/v1/extract-metadata"',
        'data-endpoint="/v1/dns-ssl-audit"',
        "Extract Metadata &middot; 5 sats (free trial)",
        "DNS &amp; SSL Audit &middot; 15 sats (free trial)",
        'value="https://example.com"',
        "https://example.com",
        "5,000-sat prepaid bundle",
        f'href="{PUBLIC_BASE}/topup"',
        'id="pg-result"',
        'id="pg-invoice"',
        'id="pg-qr"',
        'id="pg-topup-link"',
        'id="pg-curl"',
        'id="pg-mcp"',
        'id="pg-payment-status"',
        "textContent",
        "JSON.stringify",
        "satsforge-mcp",
        "uvx satsforge-mcp",
        "curl -sS -X POST",
        "SatFetch-Playground/1.2.1",
        '"X-Playground-Client": "browser"',
        "X-Playground-Client: browser",
        "browser's standard User-Agent",
        "/topup/status",
        "/topup/qr.svg",
        "requestSequence",
    ):
        assert needle in body, needle
    assert '"price": 5' in script and '"price": 15' in script
    assert '"tool": "extract_metadata"' in script and '"field": "domain"' in script
    assert '"defaultValue": "https://example.com"' in script and '"defaultValue": "example.com"' in script
    assert "innerHTML" not in script


def test_playground_hostile_base_url_cannot_break_out_of_script_or_links() -> None:
    hostile = SimpleNamespace(
        public_base_url='https://api.example.test</script><script>alert(1)</script>"',
        free_calls_per_window=5,
        free_tier_window_seconds=86_400,
        api_version="1.2.1",
    )
    page = build_playground_page(hostile)  # type: ignore[arg-type]
    assert page.count("<script") == 6
    assert "<script>alert(1)</script>" not in page
    assert "&lt;/script&gt;" in page
    match = re.search(r"<script>(.*?)</script>", page, re.DOTALL)
    assert match is not None
    assert "\\u003cscript\\u003ealert(1)\\u003c/script\\u003e" in match.group(1)


def test_playground_live_calls_use_exactly_one_free_slot_each_and_show_402_contract(
    tmp_path: Path,
) -> None:
    settings = make_free_settings(tmp_path)
    backend = FakeLightningBackend()
    app = make_app(
        settings,
        lightning_backend=backend,
        fetcher=FakeFetcher(),
        auditor=FakeAuditor(),
    )
    calls = [
        ("/v1/extract-metadata", {"url": "https://example.com"}),
        ("/v1/dns-ssl-audit", {"domain": "example.com"}),
        ("/v1/extract-metadata", {"url": "https://example.com/second"}),
        ("/v1/dns-ssl-audit", {"domain": "example.org"}),
        ("/v1/extract-metadata", {"url": "https://example.com/third"}),
    ]
    with TestClient(app) as client:
        page = client.get("/playground")
        assert page.status_code == 200
        assert db_rows(tmp_path, "SELECT * FROM free_calls") == []
        for index, (path, payload) in enumerate(calls):
            response = client.post(path, json=payload, headers=BROWSER_HEADERS)
            assert response.status_code == 200, (path, response.text)
            assert response.headers["x-free-calls-remaining"] == str(4 - index)
            assert response.headers["x-free-calls-limit"] == "5"
            assert "www-authenticate" not in response.headers
        rows = db_rows(tmp_path, "SELECT endpoint, status FROM free_calls ORDER BY id")
        assert len(rows) == 5
        assert all(row["status"] == "used" for row in rows)
        assert [row["endpoint"] for row in rows] == [path for path, _ in calls]
        assert backend.invoices == []

        exhausted = client.post(
            "/v1/extract-metadata",
            json={"url": "https://example.com/exhausted"},
            headers=BROWSER_HEADERS,
        )
        assert exhausted.status_code == 402
        assert exhausted.headers["x-free-calls-remaining"] == "0"
        assert exhausted.headers["www-authenticate"].startswith('L402 macaroon="')
        data = exhausted.json()
        assert data["error"] == "payment_required"
        assert data["reason"] == "free_tier_exhausted"
        assert data["price_sats"] == 5
        assert data["invoice"].startswith("ln")
        assert len(data["payment_hash"]) == 64
        assert data["topup"]["recommended_sats"] == 5000
        assert data["topup"]["amounts_sats"][0] == 5000
        assert data["quick_topup"]["body"] == {"amount_sats": 5000}
        assert data["topup_page"] == f"{PUBLIC_BASE}/topup"
        assert data["discovery"]["playground_page"] == f"{PUBLIC_BASE}/playground"
        assert len(backend.invoices) == 1

        status = client.get("/topup/status", params={"payment_hash": data["payment_hash"]})
        assert status.status_code == 200 and status.json()["paid"] is True
        assert len(db_rows(tmp_path, "SELECT * FROM free_calls")) == 5


def test_playground_ssrf_target_is_rejected_without_using_a_free_call(tmp_path: Path) -> None:
    settings = make_free_settings(tmp_path)
    fetcher = FakeFetcher()
    auditor = FakeAuditor()
    app = make_app(settings, fetcher=fetcher, auditor=auditor)
    with TestClient(app) as client:
        blocked = client.post(
            "/v1/extract-metadata",
            json={"url": "http://127.0.0.1/secret"},
            headers=BROWSER_HEADERS,
        )
        assert blocked.status_code == 403, blocked.text
        assert blocked.json()["error"] == "ssrf_blocked"
        assert "x-free-calls-remaining" not in blocked.headers
        assert fetcher.calls == []
        assert db_rows(tmp_path, "SELECT * FROM free_calls") == []

        blocked_audit = client.post(
            "/v1/dns-ssl-audit",
            json={"domain": "127.0.0.1"},
            headers=BROWSER_HEADERS,
        )
        assert blocked_audit.status_code == 400, blocked_audit.text
        assert blocked_audit.json()["error"] == "invalid_domain"
        assert auditor.calls == []
        assert db_rows(tmp_path, "SELECT * FROM free_calls") == []

        blocked_domain = client.post(
            "/v1/dns-ssl-audit",
            json={"domain": "localhost"},
            headers=BROWSER_HEADERS,
        )
        assert blocked_domain.status_code == 403, blocked_domain.text
        assert blocked_domain.json()["error"] == "ssrf_blocked"
        assert auditor.calls == []
        assert db_rows(tmp_path, "SELECT * FROM free_calls") == []

        allowed = client.post(
            "/v1/extract-metadata",
            json={"url": "https://example.com"},
            headers=BROWSER_HEADERS,
        )
        assert allowed.status_code == 200, allowed.text
        assert allowed.headers["x-free-calls-remaining"] == "4"
        assert len(fetcher.calls) == 1


def test_playground_copy_reflects_disabled_free_tier(tmp_path: Path) -> None:
    settings = make_free_settings(tmp_path, free_calls_per_window=0)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        page = client.get("/playground")
    assert page.status_code == 200
    body = page.text
    markup = body.split("<script>", 1)[0]
    assert "free trial disabled" in markup
    assert "free trial available" not in markup
    assert "free trial is disabled on this deployment" in markup
    assert "sats (paid)" in markup
    assert "sats (free trial)" not in markup
    script = body.split("<script>", 1)[1]
    assert '"price": 5' in script and '"price": 15' in script


def test_playground_dom_harness_click_success_402_polling_backoff_404_and_race(tmp_path: Path) -> None:
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js is not installed; the optional browser DOM harness cannot run here.")
    settings = make_free_settings(tmp_path)
    page = build_playground_page(settings)
    match = re.search(r"<script>(.*?)</script>", page, re.DOTALL)
    assert match is not None
    script_path = tmp_path / "playground.js"
    script_path.write_text(match.group(1), encoding="utf-8")
    harness = ROOT / "tests" / "playground_dom_harness.js"
    result = subprocess.run(
        [node, str(harness), str(script_path)],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "DOM_CHECK_OK" in result.stdout


def test_playground_is_listed_in_sitemap_discovery_navigation_and_docs(tmp_path: Path) -> None:
    settings = make_free_settings(tmp_path)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        index = client.get("/").json()
        l402 = client.get("/.well-known/l402.json").json()
        llms = client.get("/llms.txt").text
        sitemap = client.get("/sitemap.xml").text
        landing = client.get("/", headers={"Accept": "text/html"}).text
        topup = client.get("/topup").text
        openapi = client.get("/openapi.json").json()

    expected_url = f"{PUBLIC_BASE}/playground"
    assert index["discovery"]["playground_page"] == expected_url
    assert l402["discovery"]["playground_page"] == expected_url
    assert expected_url in llms
    assert f"<loc>{expected_url}</loc>" in sitemap
    assert f'href="{expected_url}"' in landing
    assert f'href="{expected_url}"' in topup
    assert "/playground" in openapi["paths"]
    assert openapi["paths"]["/playground"]["get"]["tags"] == ["discovery"]
    discovery_props = (
        openapi["paths"]["/v1/extract-metadata"]["post"]["responses"]["402"]["content"]["application/json"]
        ["schema"]["properties"]["discovery"]["properties"]
    )
    assert discovery_props["playground_page"] == {"type": "string"}

    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "/playground" in readme
    assert 160 <= len(readme.splitlines()) <= 280
    security = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
    assert "/playground" in security and 45 <= len(security.splitlines()) <= 75
    repository_llms = (ROOT / "llms.txt").read_text(encoding="utf-8")
    assert "https://satsforge.tail55ceab.ts.net/playground" in repository_llms
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    section = changelog.split("## [1.1.5]", 1)[1].split("## [1.1.4]", 1)[0]
    assert "/playground" in section and "5,000-sat" in section

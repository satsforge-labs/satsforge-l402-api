"""v1.2.2 release polish: host checks, search POST, cooldowns, keys and discovery."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import re
import secrets
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

from app.catalog import ENDPOINTS, ENDPOINTS_BY_PATH, MCP_UVX_COMMAND
from app.config import _validate_secret_value
from app.discovery import CONTACT_EMAIL, CONTACT_URL, build_llms_txt
from app.pages import build_landing_page
from app.http_guards import get_client_ip
from app.l402 import L402Service, derive_macaroon_key
from app.middleware_helpers import _request_fingerprint
from app.receipts import ReceiptService, build_receipt, key_id, legacy_key_id
from app.search_service import (
    SEARCH_BROWSER_ACCEPT,
    SEARCH_BROWSER_ACCEPT_LANGUAGE,
    WebSearchService,
    parse_html_results,
    parse_lite_results,
)
from test_suite import (
    PUBLIC_BASE,
    TEST_PREIMAGE,
    TEST_SECRET,
    FakeAuditor,
    FakeFetcher,
    FakeLightningBackend,
    FakeRenderer,
    make_app,
    make_free_settings,
    make_prod_settings,
    make_settings,
)

ROOT = Path(__file__).resolve().parent.parent

DDG_LITE_POST_HTML = """<html><body><table border="0">
<tr><td valign="top"><td><a rel="nofollow" href="https://github.com/l402-protocol/l402" class='result-link'>L402 Protocol</a></td></tr>
<tr><td><td class='result-snippet'>Lightning HTTP 402 specification and reference code</td></tr>
<tr><td valign="top"><td><a rel="nofollow" href="https://docs.l402.org/" class='result-link'>L402 Docs</a></td></tr>
<tr><td><td class='result-snippet'>Documentation for L402 clients and servers</td></tr>
</table></body></html>"""

DDG_HTML_POST_HTML = """<html><body><div id="links" class="results">
<div class="result results_links results_links_deep web-result ">
  <div class="links_main links_deep result__body">
    <h2 class="result__title"><a rel="nofollow" class="result__a" href="https://github.com/l402-protocol/l402">L402 Protocol</a></h2>
    <a class="result__snippet" href="https://github.com/l402-protocol/l402">Lightning HTTP 402 specification and reference code</a>
  </div>
</div>
<div class="result results_links results_links_deep web-result ">
  <div class="links_main links_deep result__body">
    <h2 class="result__title"><a rel="nofollow" class="result__a" href="https://docs.l402.org/">L402 Docs</a></h2>
    <a class="result__snippet" href="https://docs.l402.org/">Documentation for L402 clients and servers</a>
  </div>
</div>
</div></body></html>"""


class SearchFormFetcher:
    """Fake fetcher that records DuckDuckGo POST form requests."""

    def __init__(self, responses: dict[str, Any]) -> None:
        self._responses = responses
        self.form_calls: list[dict[str, Any]] = []

    async def fetch_form(
        self,
        url: str,
        data: dict[str, str],
        *,
        headers: dict[str, str] | None = None,
        require_html: bool = True,
    ) -> Any:
        self.form_calls.append(
            {"url": url, "data": dict(data), "headers": dict(headers or {}), "require_html": require_html}
        )
        item = self._responses[url]
        if isinstance(item, BaseException):
            raise item
        status, html = item
        return SimpleNamespace(status_code=status, text=html)


def test_duckduckgo_parsers_handle_live_post_markup() -> None:
    html_hits, html_recognized = parse_html_results(DDG_HTML_POST_HTML, 5)
    assert html_recognized is True
    assert [hit.url for hit in html_hits] == [
        "https://github.com/l402-protocol/l402",
        "https://docs.l402.org/",
    ]
    lite_hits, lite_recognized = parse_lite_results(DDG_LITE_POST_HTML, 5)
    assert lite_recognized is True
    assert [(hit.title, hit.url, hit.snippet) for hit in lite_hits] == [
        (
            "L402 Protocol",
            "https://github.com/l402-protocol/l402",
            "Lightning HTTP 402 specification and reference code",
        ),
        ("L402 Docs", "https://docs.l402.org/", "Documentation for L402 clients and servers"),
    ]


def test_free_search_posts_browser_form_and_falls_back_to_html() -> None:
    lite_url = "https://lite.duckduckgo.com/lite/"
    html_url = "https://html.duckduckgo.com/html/"
    fetcher = SearchFormFetcher(
        {
            lite_url: (202, "<html><body>anomaly-modal</body></html>"),
            html_url: (200, DDG_HTML_POST_HTML),
        }
    )
    service = WebSearchService(fetcher, backend="auto")
    hits, backend = asyncio.run(
        service.search_with_backend("l402 protocol", 3, allow_paid_providers=False)
    )
    assert backend == "duckduckgo_html" and len(hits) == 2
    calls = fetcher.form_calls
    assert [call["url"] for call in calls] == [lite_url, html_url]
    assert all(call["data"]["q"] == "l402 protocol" for call in calls)
    assert all(call["data"]["kl"] == "us-en" for call in calls)
    for call in calls:
        headers = call["headers"]
        assert headers["Accept"] == SEARCH_BROWSER_ACCEPT
        assert headers["Accept-Language"] == SEARCH_BROWSER_ACCEPT_LANGUAGE
        assert headers["User-Agent"].startswith("Mozilla/5.0 ")
        assert headers["Origin"] == "https://" + call["url"].split("/")[2]
        assert headers["Referer"].startswith(headers["Origin"])


def test_free_search_lite_post_returns_live_results(tmp_path: Path) -> None:
    fetcher = SearchFormFetcher(
        {"https://lite.duckduckgo.com/lite/": (200, DDG_LITE_POST_HTML)}
    )
    service = WebSearchService(fetcher, backend="auto")
    hits, backend = asyncio.run(
        service.search_with_backend("l402 protocol", 2, allow_paid_providers=False)
    )
    assert backend == "duckduckgo_lite"
    assert [hit.title for hit in hits] == ["L402 Protocol", "L402 Docs"]
    assert len(fetcher.form_calls) == 1


def test_duplicate_target_cooldown_has_distinct_reason_code(tmp_path: Path) -> None:
    settings = make_free_settings(tmp_path, free_domain_hourly_limit=0)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    payload = {"url": "https://example.com/article"}
    with TestClient(app) as client:
        for _ in range(5):
            response = client.post("/v1/clean-markdown", json=payload)
            assert response.status_code == 200, response.text
        blocked = client.post("/v1/clean-markdown", json=payload)
        assert blocked.status_code == 402
        assert blocked.json()["reason"] == "duplicate_target_cooldown"
        fingerprint = _request_fingerprint(
            ENDPOINTS_BY_PATH["/v1/clean-markdown"], json.dumps(payload).encode("utf-8")
        )
        other_ip = app.state.store.reserve_free_call_with_reason(
            "203.0.113.200",
            "/v1/clean-markdown",
            "example.com",
            fingerprint=fingerprint,
        )
        assert other_ip == (None, "duplicate_target_cooldown")

    quota_settings = make_free_settings(
        tmp_path / "quota", free_calls_per_window=1, free_domain_hourly_limit=0
    )
    quota_app = make_app(quota_settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(quota_app) as client:
        assert client.post("/v1/clean-markdown", json=payload).status_code == 200
        exhausted = client.post(
            "/v1/clean-markdown", json={"url": "https://example.com/other"}
        )
        assert exhausted.status_code == 402
        assert exhausted.json()["reason"] == "free_tier_exhausted"


def test_live_secret_entropy_and_hmac_kid(tmp_path: Path) -> None:
    weak = "01234567891011121314151617181920"
    with pytest.raises(ValueError, match="64 hexadecimal|entropy"):
        _validate_secret_value(weak, "L402_SECRET_KEY")
    with pytest.raises(ValueError, match="64 hexadecimal|entropy"):
        make_prod_settings(tmp_path / "weak", l402_secret_key=SecretStr(weak))
    repeated = "0123456789abcdef" * 2
    with pytest.raises(ValueError, match="repeats|64 hexadecimal|entropy"):
        _validate_secret_value(repeated, "L402_SECRET_KEY")
    strong_hex = secrets.token_hex(32)
    assert _validate_secret_value(strong_hex, "L402_SECRET_KEY") == strong_hex
    strong_token = secrets.token_urlsafe(24)
    assert _validate_secret_value(strong_token, "L402_SECRET_KEY") == strong_token

    expected_kid = hmac.new(strong_hex.encode(), b"l402-kid-v1", hashlib.sha256).hexdigest()[:8]
    assert key_id(strong_hex) == expected_kid
    assert legacy_key_id(strong_hex) == hashlib.sha256(strong_hex.encode()).hexdigest()[:8]
    assert key_id(strong_hex) != legacy_key_id(strong_hex)


def test_legacy_kid_tokens_and_receipts_still_verify(tmp_path: Path) -> None:
    from pymacaroons import Macaroon

    settings = make_settings(tmp_path, l402_secret_key=SecretStr(TEST_SECRET))
    old_kid = legacy_key_id(TEST_SECRET)
    payment_hash = hashlib.sha256(bytes.fromhex(TEST_PREIMAGE)).hexdigest()
    payment_id = "legacy-kid-token"
    macaroon = Macaroon(
        location=settings.public_base_url,
        identifier=f"l402:{payment_id}",
        key=derive_macaroon_key(TEST_SECRET, settings.demo_mode),
    )
    for key, value in {
        "payment_id": payment_id,
        "payment_hash": payment_hash,
        "amount_sats": "10",
        "resource": "/v1/clean-markdown",
        "expires_at": "4102444800",
        "kid": old_kid,
    }.items():
        macaroon.add_first_party_caveat(f"{key}={value}")
    service = L402Service(settings, FakeLightningBackend())
    parsed = service.parse_authorization(f"L402 {macaroon.serialize()}:{TEST_PREIMAGE}")
    assert parsed.valid is True and parsed.payment_id == payment_id

    receipts = ReceiptService(settings)
    payload, _token = build_receipt(
        receipts,
        endpoint="/v1/clean-markdown",
        target_text="https://example.com/a?",
        response_body=b'{"ok":true}',
        sats_charged=10,
        ts=1_800_000_000,
    )
    legacy_payload = {**payload, "kid": old_kid}
    legacy_token = receipts.sign(legacy_payload)
    assert receipts.verify(legacy_token) == legacy_payload
    revoked_settings = make_settings(
        tmp_path / "revoked",
        l402_secret_key=SecretStr(TEST_SECRET),
        l402_revoked_key_ids=old_kid,
    )
    assert ReceiptService(revoked_settings).verify(legacy_token) is None


def test_tailscale_forwarded_hops_require_non_tailnet_trusted_peer() -> None:
    def scope(peer: str, forwarded: str) -> dict[str, Any]:
        return {
            "type": "http",
            "client": (peer, 40000),
            "headers": [(b"x-forwarded-for", forwarded.encode("ascii"))],
        }

    direct = scope("100.64.1.5", "203.0.113.9")
    assert get_client_ip(direct, True, trusted_proxy_ips="127.0.0.1/32") == "100.64.1.5"
    assert (
        get_client_ip(direct, True, trusted_proxy_ips="127.0.0.1/32,100.64.0.0/10")
        == "203.0.113.9"
    )
    nested = scope("100.64.1.5", "198.51.100.7, 100.64.0.9")
    assert (
        get_client_ip(nested, True, trusted_proxy_ips="127.0.0.1/32,100.64.0.0/10")
        == "100.64.0.9"
    )
    assert (
        get_client_ip(
            nested,
            True,
            trusted_proxy_ips="127.0.0.1/32,100.64.0.0/10",
            trust_tailscale_proxy_hops=True,
        )
        == "100.64.0.9"
    )
    funnel = scope("127.0.0.1", "203.0.113.9, 100.64.0.5")
    # Strict default: CGNAT hops are never skipped without an explicit opt-in.
    assert get_client_ip(funnel, True, trusted_proxy_ips="127.0.0.1/32") == "100.64.0.5"
    assert (
        get_client_ip(
            funnel,
            True,
            trusted_proxy_ips="127.0.0.1/32",
            trust_tailscale_proxy_hops=True,
        )
        == "203.0.113.9"
    )


def test_host_validation_redirect_slashes_and_docs_switch(tmp_path: Path) -> None:
    demo_settings = make_settings(tmp_path / "demo")
    demo_app = make_app(demo_settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(demo_app) as client:
        assert client.get("/healthz").status_code == 200
        assert client.get("/healthz", headers={"Host": "api.example.test"}).status_code == 200
        assert client.get("/healthz", headers={"Host": "API.EXAMPLE.TEST:443"}).status_code == 200
        assert client.get("/healthz", headers={"Host": "evil.example"}).status_code == 400
        assert (
            client.get("/healthz", headers={"Host": "evil.example@api.example.test"}).status_code
            == 400
        )
        trailing = client.get("/healthz/", follow_redirects=False)
        assert trailing.status_code == 404 and "location" not in trailing.headers
        demo_robots = client.get("/robots.txt").text
        demo_sitemap = client.get("/sitemap.xml").text
        assert "Allow: /docs" in demo_robots
        assert f"{PUBLIC_BASE}/docs" in demo_sitemap and f"{PUBLIC_BASE}/redoc" in demo_sitemap
        assert client.get("/docs").status_code == 200
        assert client.get("/redoc").status_code == 200

    prod_settings = make_prod_settings(tmp_path / "prod")
    prod_app = make_app(
        prod_settings,
        fetcher=FakeFetcher(),
        auditor=FakeAuditor(),
        renderer=FakeRenderer(),
    )
    with TestClient(prod_app) as client:
        prod_docs = client.get("/docs")
        assert prod_docs.status_code == 200
        prod_docs_csp = prod_docs.headers["content-security-policy"]
        assert prod_docs_csp.startswith("default-src 'none'")
        assert "cdn.jsdelivr.net" not in prod_docs_csp and "unsafe-inline" not in prod_docs_csp
        assert client.head("/docs").status_code == 200
        assert client.get("/redoc").status_code == 404
        assert client.get("/openapi.json").status_code == 200
        prod_robots = client.get("/robots.txt").text
        prod_sitemap = client.get("/sitemap.xml").text
        assert "Allow: /docs" in prod_robots
        assert f"{PUBLIC_BASE}/docs" in prod_sitemap
        assert f"{PUBLIC_BASE}/redoc" not in prod_sitemap
        assert client.get("/healthz", headers={"Host": "evil.example"}).status_code == 400
        assert client.get("/healthz", headers={"Host": "api.example.test"}).status_code == 200
        dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        healthcheck = next(
            line
            for line in dockerfile.splitlines()
            if line.strip().startswith("CMD") and "healthz" in line and "PUBLIC_BASE_URL" in line
        )
        assert "'Host'" in healthcheck

    docs_settings = make_prod_settings(tmp_path / "docs", enable_api_docs=True)
    docs_app = make_app(
        docs_settings,
        fetcher=FakeFetcher(),
        auditor=FakeAuditor(),
        renderer=FakeRenderer(),
    )
    with TestClient(docs_app) as client:
        docs = client.get("/docs")
        assert docs.status_code == 200
        docs_csp = docs.headers["content-security-policy"]
        assert docs_csp.startswith("default-src 'none'")
        assert "cdn.jsdelivr.net" not in docs_csp and "unsafe-inline" not in docs_csp
        redoc = client.get("/redoc")
        assert redoc.status_code == 200
        assert "cdn.jsdelivr.net" not in redoc.headers["content-security-policy"]
        assert "cdn.jsdelivr.net" not in redoc.text.lower()


def test_security_txt_a2a_descriptor_and_mcp_dot_alias(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        for path in ("/.well-known/security.txt", "/security.txt"):
            response = client.get(path)
            assert response.status_code == 200
            assert response.headers["content-type"] == "text/plain; charset=utf-8"
            raw_lines = response.text.strip().splitlines()
            contacts = [line.split(": ", 1)[1] for line in raw_lines if line.startswith("Contact: ")]
            assert contacts == [CONTACT_URL, f"mailto:{CONTACT_EMAIL}"]
            lines = dict(line.split(": ", 1) for line in raw_lines if not line.startswith("Contact: "))
            assert lines["Policy"] == f"{PUBLIC_BASE}/legal"
            assert lines["Preferred-Languages"] == "en, nl"
            assert lines["Canonical"] == f"{PUBLIC_BASE}/.well-known/security.txt"
            expires = datetime.strptime(lines["Expires"], "%Y-%m-%dT%H:%M:%SZ").replace(
                tzinfo=timezone.utc
            )
            assert expires > datetime.now(timezone.utc)
        head = client.head("/.well-known/security.txt")
        assert head.status_code == 200 and head.content == b""
        robots = client.get("/robots.txt").text
        sitemap = client.get("/sitemap.xml").text
        assert "Allow: /.well-known/security.txt" in robots
        assert f"{PUBLIC_BASE}/.well-known/security.txt" in sitemap

        descriptor = client.get("/a2a")
        assert descriptor.status_code == 200
        data = descriptor.json()
        assert data["endpoint"] == f"{PUBLIC_BASE}/a2a"
        assert data["alias"] == f"{PUBLIC_BASE}/v1/message:send"
        assert data["transport"] == "JSON-RPC 2.0"
        assert data["http_method"] == "POST"
        for method in ("message/send", "tasks/send", "tools/call", "render_extract"):
            assert method in data["methods"]
        assert data["methods"][:3] == ["message/send", "tasks/send", "tools/call"]
        head_a2a = client.head("/a2a")
        assert head_a2a.status_code == 200 and head_a2a.content == b""

        manifest = client.get("/.well-known/mcp.json").json()
        assert client.get("/.mcp.json.").json() == manifest
        assert client.head("/.mcp.json.").status_code == 200


def test_docs_length_and_discovery_a2a_listing() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert 160 <= len(readme.splitlines()) <= 280
    settings = make_settings(Path("data/test-final-polish"))
    assert "/a2a" in build_llms_txt(settings)


def test_landing_page_hashed_jsonld_csp_and_zero_animation_javascript(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, revenue_goal_eur=15.0)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        response = client.get("/", headers={"Accept": "text/html"})
        head = client.head("/", headers={"Accept": "text/html"})
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert head.status_code == 200 and head.content == b""
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert "camera=()" in response.headers["permissions-policy"]
    assert response.headers["strict-transport-security"].startswith("max-age=")

    body = response.text
    csp = response.headers["content-security-policy"]
    assert csp.startswith("default-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; img-src 'self' data:; style-src ")
    assert "unsafe-inline" not in csp
    style_src = next(part.strip() for part in csp.split(";") if part.strip().startswith("style-src"))
    script_src = csp.split("script-src ", 1)[1]
    assert "'self'" not in script_src and "'unsafe-inline'" not in script_src
    style_blocks = re.findall(r"<style[^>]*>(.*?)</style>", body, re.DOTALL | re.IGNORECASE)
    assert len(style_blocks) == 1
    style_hashes = [base64.b64encode(hashlib.sha256(block.encode("utf-8")).digest()).decode("ascii") for block in style_blocks]
    assert re.findall(r"'sha256-([^']+)'", style_src) == style_hashes

    scripts = re.findall(r"<script([^>]*)>(.*?)</script>", body, re.DOTALL | re.IGNORECASE)
    assert len(scripts) == 7
    for attrs, payload in scripts[:6]:
        assert attrs.strip().lower() == 'type="application/ld+json"'
        assert "</" not in payload
    assert scripts[6][0].strip() == ""
    quickstart_script = scripts[6][1]
    for forbidden in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
        assert forbidden not in quickstart_script
    assert "walkthrough" not in body.lower() and "data-wt-seconds" not in body
    assert "In 20s:" not in body and "Onder de Motorkap" not in body
    assert "setInterval" not in quickstart_script
    assert body.lower().count("<script") == len(scripts)
    assert body.lower().count("</script>") == len(scripts)
    assert re.search(r"\son[a-z]+\s*=", body, re.IGNORECASE) is None
    assert "javascript:" not in body.lower()
    assert "<iframe" not in body.lower() and "<embed" not in body.lower() and "<object" not in body.lower()
    assert body.lower().count("<img") == 0
    assert "<form" not in body.lower()
    link_tags = re.findall(r"<link\b[^>]*>", body, re.IGNORECASE)
    assert link_tags == [f'<link rel="canonical" href="{PUBLIC_BASE}/">']
    assert "<base" not in body.lower()
    assert "src=" not in body.lower()
    assert "url(http" not in body.lower() and "@import" not in body.lower()
    for href in re.findall(r'href="([^"]+)"', body):
        assert href.startswith((PUBLIC_BASE, f"mailto:{CONTACT_EMAIL}", "https://github.com/satsforge-labs/satsforge-l402-api", "#")), href

    payloads = [payload for _attrs, payload in scripts[:6]]
    parsed = [json.loads(payload) for payload in payloads[:3]]
    assert [doc["@type"] for doc in parsed] == ["WebAPI", "SoftwareApplication", "FAQPage"]
    web_api, application, faq = parsed
    assert all(doc["@context"] == "https://schema.org" for doc in parsed)
    for doc in (web_api, application):
        assert doc["priceRange"] == "5-50 sat"
        assert doc["contactPoint"]["email"] == CONTACT_EMAIL
        assert "zero-KYC" in doc["description"]
    assert web_api["offers"]["priceCurrency"] == "USD"
    assert float(web_api["offers"]["lowPrice"]) > 0
    assert float(web_api["offers"]["highPrice"]) > float(web_api["offers"]["lowPrice"])
    offer_list = application["offers"]
    assert isinstance(offer_list, list) and offer_list
    assert all(offer["@type"] == "Offer" for offer in offer_list)
    assert {"USD", "BTC"} <= {offer["priceCurrency"] for offer in offer_list}
    assert any(offer["priceCurrency"] == "USD" and offer["price"] == "0" for offer in offer_list)
    assert any(offer["priceCurrency"] == "BTC" and offer["price"] == "0" for offer in offer_list)
    assert "prepaid bundles from 100 to 5,000 sats" in application["description"]
    assert CONTACT_EMAIL in json.dumps(parsed)
    assert [json.loads(payload)["@type"] for payload in payloads[3:]] == ["HowTo", "BreadcrumbList", "Organization"]
    questions = faq["mainEntity"]
    assert len(questions) >= 4
    assert all(question["@type"] == "Question" and question["acceptedAnswer"]["@type"] == "Answer" for question in questions)
    all_payloads = [payload for _attrs, payload in scripts]
    expected_hashes = [
        "'sha256-" + base64.b64encode(hashlib.sha256(payload.encode("utf-8")).digest()).decode("ascii") + "'"
        for payload in all_payloads
    ]
    assert script_src.strip() == " ".join(expected_hashes)

    assert f'<link rel="canonical" href="{PUBLIC_BASE}/">' in body
    for meta in (
        '<meta property="og:title"', '<meta property="og:description"', '<meta property="og:url"',
        '<meta property="og:type" content="website">', '<meta name="twitter:card"', '<meta name="twitter:title"',
        '<meta name="twitter:description"',
    ):
        assert meta in body
    assert "Web Tools & Agent Infrastructure — Pay Per Call with Bitcoin Lightning or USDC." in body
    assert "No account. No API key. No subscription. 5 free light calls/day, then 5–75 sats per successful call." in body
    assert f'href="{PUBLIC_BASE}/app">Open 1-Click Web App (/app)</a>' in body
    assert f'href="{PUBLIC_BASE}/topup">Top up 100 or 500 sats</a>' in body
    assert f'href="{PUBLIC_BASE}/playground">Try Live Playground</a>' in body
    assert MCP_UVX_COMMAND in body
    for spec in ENDPOINTS:
        assert spec.path in body and f"{spec.price_sats} sats" in body
    assert "$0.0040" in body and "$0.0080" in body and "$4.00" in body
    free_hours = round(settings.free_tier_window_seconds / 3600)
    assert f"{settings.free_calls_per_window} free light calls / {free_hours}h" in body
    assert "5,000-sat" in body and "1,000 metadata" in body and "142 JS-renders" in body
    assert 'role="progressbar"' in body and "EUR 15.00" in body and "0.0% complete" in body
    for card in ("Sandboxed Chromium", "SSRF DNS Pinning", "HMAC Hash-Chained Ledger", "Runtime Integrity Guard"):
        assert card in body
    assert "Startup in live mode or with <code>INTEGRITY_ENFORCE=true</code>" in body
    for path in ("/llms.txt", "/openapi.json", "/.well-known/agent-card.json", "/.well-known/security.txt", "/economics", "/legal"):
        assert f'href="{PUBLIC_BASE}{path}"' in body
    assert f'href="mailto:{CONTACT_EMAIL}"' in body and CONTACT_EMAIL in body
    for token in ("#0b1120", "#f1f5f9", "#111827", "#f8fafc", "#cbd5e1", "#f59e0b", "#0f172a", "#334155", "#1e293b", "#090d16", "surface-dark", "surface-vault"):
        assert token in body, token
    assert "Public Beta" in body and "1.2.2" in body


def test_landing_page_escapes_hostile_base_url_and_keeps_jsonld_safe() -> None:
    hostile_base = "https://api.example.test</script><script>alert(1)</script>"
    settings = SimpleNamespace(
        app_name="Test </title><script>alert(2)</script>",
        public_base_url=hostile_base,
        fallback_btc_eur_rate=75_000.0,
        fallback_btc_usd_rate=80_000.0,
        revenue_goal_eur=15.0,
        free_calls_per_window=5,
        free_tier_window_seconds=86_400,
    )
    page = build_landing_page(settings, None)
    assert "</script><script>alert(1)" not in page
    assert "<script>alert(2)" not in page
    assert "&lt;/script&gt;" in page
    scripts = re.findall(r"<script([^>]*)>(.*?)</script>", page, re.DOTALL | re.IGNORECASE)
    assert len(scripts) == 7
    for attrs, payload in scripts[:6]:
        assert attrs.strip().lower() == 'type="application/ld+json"'
        assert json.loads(payload)["@context"] == "https://schema.org"
    assert scripts[6][0].strip() == ""


def test_support_email_on_contact_legal_security_txt_and_docs(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        contact_json = client.get("/contact")
        contact_html = client.get("/contact", headers={"Accept": "text/html"})
        legal_json = client.get("/legal")
        legal_html = client.get("/legal", headers={"Accept": "text/html"})
        security_txt = client.get("/.well-known/security.txt")
        root_security_txt = client.get("/security.txt")
    assert contact_json.status_code == 200
    document = contact_json.json()
    assert document["email"] == CONTACT_EMAIL
    assert document["security_reporting"]["email"] == CONTACT_EMAIL
    assert document["security_reporting"]["mailto"] == f"mailto:{CONTACT_EMAIL}"
    assert document["contact"] == CONTACT_URL and document["issues"] == CONTACT_URL
    assert contact_html.status_code == 200 and CONTACT_EMAIL in contact_html.text
    assert f'href="mailto:{CONTACT_EMAIL}"' in contact_html.text
    assert '"@type":"WebAPI"' in contact_html.text
    for response in (contact_html, legal_html):
        plain_scripts = re.findall(r"<script>(.*?)</script>", response.text, re.DOTALL)
        assert plain_scripts == []
        assert 'id="walkthrough"' not in response.text and "In 20s:" not in response.text
        style_blocks = re.findall(r"<style[^>]*>(.*?)</style>", response.text, re.DOTALL | re.IGNORECASE)
        assert len(style_blocks) == 1
        digest = base64.b64encode(hashlib.sha256(style_blocks[0].encode("utf-8")).digest()).decode("ascii")
        assert f"'sha256-{digest}'" in response.headers["content-security-policy"]
        assert "unsafe-inline" not in response.headers["content-security-policy"]
    assert legal_json.status_code == 200 and legal_json.json()["contact_email"] == CONTACT_EMAIL
    assert CONTACT_EMAIL in legal_json.text
    assert legal_html.status_code == 200 and CONTACT_EMAIL in legal_html.text
    assert '"@type":"WebAPI"' in legal_html.text
    for response in (security_txt, root_security_txt):
        assert response.status_code == 200
        assert f"Contact: mailto:{CONTACT_EMAIL}" in response.text
        assert f"Contact: {CONTACT_URL}" in response.text
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    security = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    llms = (ROOT / "llms.txt").read_text(encoding="utf-8")
    for text in (readme, security, llms):
        assert CONTACT_EMAIL in text
    assert "landing" in changelog.lower() and CONTACT_EMAIL in changelog
    assert 160 <= len(readme.splitlines()) < 280
    assert "SECURITY.md" not in readme
    assert 45 <= len(security.splitlines()) <= 75

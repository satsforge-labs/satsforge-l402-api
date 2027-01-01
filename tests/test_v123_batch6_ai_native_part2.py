"""v1.3.0 Batch 6 red-team tests.

Covers the llms.txt/agent.json generator, zero-config site-map docs extractor,
price/stock radar, and the zero-dependency Python and TypeScript SDK assets.
"""

from __future__ import annotations

import ast
import asyncio
import base64
import hashlib
import json
import re
import shutil
import subprocess
import time
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest
from fastapi.testclient import TestClient

from app.catalog import (
    LLMS_GENERATE_PATH,
    PRICE_WATCH_PATH,
    SDK_PYTHON_PATH,
    SDK_TYPESCRIPT_PATH,
    SITE_MAP_EXTRACT_PATH,
)
from app.models import LlmsGenerateRequest, PriceWatchRequest, SiteMapExtractRequest
from app.price_radar import build_price_changes, extract_price_offers
from app.sdk_assets import get_python_sdk, get_typescript_sdk
from app.security import FetchedPage, FetchError
from app.site_crawl import parse_sitemap_xml, sanitize_page_url
from test_suite import (
    PUBLIC_BASE,
    FakeAuditor,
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
    "max_open_invoices_global_burst": 10000,
    "max_invoices_global_per_hour": 10000,
    "invoice_paying_reserve_percent": 0,
}

PRODUCT_HTML = """<!doctype html>
<html><head><title>Widget Pro</title>
<meta name="description" content="Widget Pro pricing and stock.">
<script type="application/ld+json">
{"@context":"https://schema.org","@type":"Product","name":"Widget Pro","sku":"W-100",
 "offers":{"@type":"Offer","price":"19.99","priceCurrency":"USD","availability":"https://schema.org/InStock"}}
</script></head><body>
<h1>Widget Pro</h1>
<p>Price $19.99 per month.</p>
<p>In stock and ready to ship.</p>
</body></html>"""

PRODUCT_HTML_CHANGED = PRODUCT_HTML.replace("$19.99", "$29.99").replace(
    '"price":"19.99"', '"price":"29.99"'
)


def _settings(tmp_path: Path, **overrides: Any):
    values = {"free_calls_per_window": 0, **HIGH_INVOICE_LIMITS}
    values.update(overrides)
    return make_settings(tmp_path, **values)


def _page(
    url: str,
    text: str = "",
    *,
    status_code: int = 200,
    content_type: str = "text/html",
    final_url: str | None = None,
    headers: dict[str, str] | None = None,
) -> FetchedPage:
    return FetchedPage(
        requested_url=url,
        url=final_url or url,
        status_code=status_code,
        content_type=content_type,
        text=text,
        size_bytes=len(text.encode("utf-8")),
        headers=dict(headers or {}),
    )


class SiteFetcher:
    """Same-origin routing test fetcher with call tracking and concurrency bounds."""

    def __init__(self, pages: dict[str, Any], *, delay: float = 0.0) -> None:
        self.pages = pages
        self.delay = delay
        self.calls: list[dict[str, Any]] = []
        self.active = 0
        self.max_active = 0

    def _entry(self, url: str) -> Any:
        path = urlsplit(url).path or "/"
        entry = self.pages.get(url)
        if entry is None:
            entry = self.pages.get(path)
        if entry is None and path != "/":
            entry = self.pages.get(path.rstrip("/"))
        if entry is None and path == "/":
            entry = self.pages.get("")
        if callable(entry):
            entry = entry(url)
        return entry

    async def _respond(self, url: str) -> FetchedPage:
        if self.delay:
            self.active += 1
            self.max_active = max(self.max_active, self.active)
            try:
                await asyncio.sleep(self.delay)
            finally:
                self.active -= 1
        entry = self._entry(url)
        if entry is None:
            return _page(url, "", status_code=404, content_type="text/plain")
        if isinstance(entry, Exception):
            raise entry
        if isinstance(entry, FetchedPage):
            return entry
        text = str(entry.get("text", ""))
        return _page(
            url,
            text,
            status_code=int(entry.get("status_code", 200)),
            content_type=str(entry.get("content_type", "text/html")),
            final_url=entry.get("url"),
            headers=entry.get("headers"),
        )

    async def fetch(self, url: str, *, require_html: bool = True) -> FetchedPage:
        self.calls.append({"url": url, "require_html": require_html, "same_origin": False})
        return await self._respond(url)

    async def fetch_same_origin(
        self, url: str, *, origin: str, require_html: bool = True
    ) -> FetchedPage:
        self.calls.append(
            {
                "url": url,
                "origin": origin,
                "require_html": require_html,
                "same_origin": True,
            }
        )
        parsed_origin = (
            urlsplit(origin).scheme.lower(),
            (urlsplit(origin).hostname or "").lower(),
            urlsplit(origin).port or (443 if urlsplit(origin).scheme.lower() == "https" else 80),
        )
        parts = urlsplit(url)
        parsed_url = (
            parts.scheme.lower(),
            (parts.hostname or "").lower(),
            parts.port or (443 if parts.scheme.lower() == "https" else 80),
        )
        if parsed_url != parsed_origin:
            raise FetchError("Cross-origin fetch blocked.")
        return await self._respond(url)


def _app(
    tmp_path: Path,
    pages: dict[str, Any] | None = None,
    *,
    renderer: Any | None = None,
    fetcher: Any | None = None,
    **overrides: Any,
):
    settings = _settings(tmp_path, **overrides)
    test_fetcher = fetcher or SiteFetcher(pages or {})
    app = make_app(
        settings,
        fetcher=test_fetcher,
        auditor=FakeAuditor(),
        renderer=renderer or FakeRenderer(),
    )
    return app, test_fetcher


def _paid_post(client: TestClient, path: str, payload: dict[str, Any]):
    challenge = request_challenge(client, path, payload)
    response = client.post(path, json=payload, headers=auth_headers(challenge))
    return challenge, response


def _decode_receipt(token: str) -> dict[str, Any]:
    encoded = token.split(".", 1)[0]
    padding = "=" * (-len(encoded) % 4)
    return json.loads(base64.urlsafe_b64decode(encoded + padding))


def _root_html(
    title: str = "Example Store",
    *,
    links: tuple[str, ...] = ("/about", "/docs", "/pricing"),
    description: str = "Example Store documentation and pricing for AI agents.",
) -> str:
    anchors = "".join(f'<a href="{href}">{href}</a>' for href in links)
    return (
        f"<!doctype html><html><head><title>{title}</title>"
        f'<meta name="description" content="{description}">'
        "</head><body><header><h1>Example Store</h1></header>"
        f"<nav>{anchors}</nav>"
        "<p>Example Store publishes documentation, API references and pricing details "
        "for developers and automated agents that need accurate current facts.</p>"
        "</body></html>"
    )


def _llms_pages() -> dict[str, Any]:
    html = _root_html()
    return {
        "/": {"text": html},
        "/about": {
            "text": "<html><head><title>About Us</title>"
            '<meta name="description" content="About the Example Store team.">'
            "</head><body><h1>About Us</h1><p>We build developer tools and documentation.</p></body></html>"
        },
        "/docs": {
            "text": "<html><head><title>Documentation</title>"
            '<meta name="description" content="API documentation and quickstart guides.">'
            "</head><body><h1>Documentation</h1><p>Read the API reference and quickstart guides.</p></body></html>"
        },
        "/pricing": {
            "text": "<html><head><title>Pricing</title>"
            '<meta name="description" content="Plans and pricing for Example Store.">'
            "</head><body><h1>Pricing</h1><p>The Pro plan costs $19 per month.</p></body></html>"
        },
    }


# ---------------------------------------------------------------------------
# 1. llms-generate
# ---------------------------------------------------------------------------


def test_llms_generate_same_origin_output_budget_and_ssrf(tmp_path: Path) -> None:
    fetcher = SiteFetcher(_llms_pages(), delay=0.02)
    app, _ = _app(tmp_path, fetcher=fetcher)
    with TestClient(app) as client:
        challenge, response = _paid_post(
            client, LLMS_GENERATE_PATH, {"url": "https://example.com"}
        )
        assert challenge["price_sats"] == 40
        assert response.status_code == 200, response.text
        body = response.json()
        assert response.headers.get("x-content-trust") == "untrusted"
        assert response.headers.get("cache-control") == "no-store"
        assert response.headers.get("x-l402-receipt")
        assert body["discovered_pages"][0]["role"] == "root"
        assert 1 <= len(body["discovered_pages"]) <= 6
        assert body["page_count"] == len(body["discovered_pages"])
        assert body["discovered_urls"] == [item["url"] for item in body["discovered_pages"]]
        assert all(item["url"].startswith("https://example.com") for item in body["discovered_pages"])
        assert body["llms_txt"].startswith("# Example Store")
        assert "## Key Pages" in body["llms_txt"]
        assert "https://example.com/about" in body["llms_txt"]
        assert "https://example.com/docs" in body["llms_txt"]
        assert re.search(r"[0-9a-f]{64}", body["content_sha256"])
        assert re.search(r"[0-9a-f]{64}", body["llms_txt_sha256"])
        assert re.search(r"[0-9a-f]{64}", body["agent_card_sha256"])
        card = body["agent_card"]
        assert card["protocolVersion"] and card["name"] == "Example Store"
        assert card["url"] == "https://example.com/"
        assert isinstance(card["skills"], list) and card["skills"]
        assert card["skills"][0]["id"] and card["skills"][0]["name"]
        assert 0 <= body["ai_readiness_score"] <= 100
        assert isinstance(body["ai_readiness_checks"], dict)
        assert body["fetched_at_utc"].endswith("Z")
        assert fetcher.max_active <= 3
        assert len(fetcher.calls) <= 6
        assert all(call["same_origin"] for call in fetcher.calls)
        assert all(call["origin"] == "https://example.com" for call in fetcher.calls)
        # Deterministic output: generate again and compare hashes (not fetched_at_utc).
        _, second = _paid_post(client, LLMS_GENERATE_PATH, {"url": "https://example.com"})
        assert second.status_code == 200, second.text
        assert second.json()["llms_txt"] == body["llms_txt"]
        assert second.json()["agent_card"] == body["agent_card"]
        assert second.json()["llms_txt_sha256"] == body["llms_txt_sha256"]

        # Self-targets and cloud metadata are rejected before any fetch.
        before_calls = len(fetcher.calls)
        for bad in (
            "http://127.0.0.1/",
            "http://localhost/",
            "http://169.254.169.254/latest/meta-data/",
            f"{PUBLIC_BASE}/sitemap.xml",
        ):
            rejected = client.post(LLMS_GENERATE_PATH, json={"url": bad})
            assert rejected.status_code in (400, 403, 422), (bad, rejected.status_code, rejected.text)
        assert len(fetcher.calls) == before_calls


def test_llms_generate_caps_pages_and_rejects_cross_origin_children(tmp_path: Path) -> None:
    links = tuple(f"/page-{index}" for index in range(10))
    pages: dict[str, Any] = {"/": {"text": _root_html(links=links)}}
    for index in range(10):
        pages[f"/page-{index}"] = {
            "text": f"<html><head><title>Page {index}</title></head><body><p>Content {index}</p></body></html>"
        }
    # One child redirects to another origin; it must never be accepted.
    pages["/page-0"] = _page(
        "https://example.com/page-0",
        "<html><head><title>Evil</title></head><body><p>Cross origin landing</p></body></html>",
        final_url="https://evil.example/landing",
    )
    fetcher = SiteFetcher(pages)
    app, _ = _app(tmp_path, fetcher=fetcher)
    with TestClient(app) as client:
        _, response = _paid_post(client, LLMS_GENERATE_PATH, {"url": "https://example.com/"})
        assert response.status_code == 200, response.text
        body = response.json()
        assert len(body["discovered_pages"]) <= 6
        assert body["discovered_pages"][0]["url"].rstrip("/") == "https://example.com"
        assert all("evil.example" not in page["url"] for page in body["discovered_pages"])
        assert all("evil.example" not in call["url"] for call in fetcher.calls)
        child_calls = [call for call in fetcher.calls if urlsplit(call["url"]).path not in ("", "/")]
        assert len(child_calls) <= 5


def test_llms_generate_self_target_and_timeout_are_not_charged(tmp_path: Path) -> None:
    class SlowFetcher(SiteFetcher):
        async def fetch_same_origin(self, url: str, *, origin: str, require_html: bool = True) -> FetchedPage:
            if url.rstrip("/") == "https://example.com":
                await asyncio.sleep(0.3)
            return await super().fetch_same_origin(
                url, origin=origin, require_html=require_html
            )

    fetcher = SlowFetcher(_llms_pages())
    app, _ = _app(tmp_path, fetcher=fetcher)
    import app.main as main_module

    original_timeout = main_module.LLMS_GENERATE_TIMEOUT_SECONDS
    main_module.LLMS_GENERATE_TIMEOUT_SECONDS = 0.05
    try:
        with TestClient(app) as client:
            challenge = request_challenge(client, LLMS_GENERATE_PATH, {"url": "https://example.com"})
            timed_out = client.post(
                LLMS_GENERATE_PATH,
                json={"url": "https://example.com"},
                headers=auth_headers(challenge),
            )
            assert timed_out.status_code == 502, timed_out.text
            assert "x-l402-receipt" not in timed_out.headers
    finally:
        main_module.LLMS_GENERATE_TIMEOUT_SECONDS = original_timeout


# ---------------------------------------------------------------------------
# 2. site-map-extract
# ---------------------------------------------------------------------------


def _sitemap_xml(locations: list[str]) -> str:
    entries = "".join(f"<url><loc>{location}</loc></url>" for location in locations)
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        f"{entries}</urlset>"
    )


def _docs_pages(**extra: Any) -> dict[str, Any]:
    pages: dict[str, Any] = {
        "/": {
            "text": _root_html(
                "Docs Site",
                links=("/guide/start", "/guide/api", "/guide/deploy"),
            )
        },
        "/guide/start": {
            "text": "<html><head><title>Getting Started</title></head><body><h1>Getting Started</h1>"
            + "<p>Install the package and configure the API key for local development.</p>" * 30
            + "</body></html>"
        },
        "/guide/api": {
            "text": "<html><head><title>API Reference</title></head><body><h1>API Reference</h1>"
            "<p>Every endpoint accepts JSON and returns deterministic fields.</p></body></html>"
        },
        "/guide/deploy": {
            "text": "<html><head><title>Deployment</title></head><body><h1>Deployment</h1>"
            "<p>Deploy with Docker and configure environment variables.</p></body></html>"
        },
    }
    pages.update(extra)
    return pages


def test_site_map_extract_sitemap_same_origin_and_page_shape(tmp_path: Path) -> None:
    pages = _docs_pages(
        **{
            "/sitemap.xml": {
                "text": _sitemap_xml(
                    [
                        "https://docs.example.com/guide/start",
                        "https://evil.example/phish",
                        "https://docs.example.com/guide/api",
                        "https://docs.example.com/static/logo.png",
                        "https://docs.example.com/guide/deploy",
                    ]
                ),
                "content_type": "application/xml",
            }
        }
    )
    fetcher = SiteFetcher(pages)
    app, _ = _app(tmp_path, fetcher=fetcher)
    with TestClient(app) as client:
        payload = {"url": "https://docs.example.com", "max_pages": 3}
        challenge, response = _paid_post(client, SITE_MAP_EXTRACT_PATH, payload)
        assert challenge["price_sats"] == 60
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["discovery_method"] == "sitemap"
        assert body["succeeded"] == 3 and body["failed"] == 0 and body["total"] == 3, body.get("failures")
        assert body["partial"] is False
        assert body["charged_sats"] == 60 and body["refunded_sats"] == 0
        assert re.search(r"[0-9a-f]{64}", body["bundle_sha256"])
        assert len(body["pages"]) == 3
        for page in body["pages"]:
            assert set(("url", "title", "markdown", "word_count", "content_sha256", "returned_tokens", "truncated")) <= set(page)
            assert page["url"].startswith("https://docs.example.com/")
            assert page["title"]
            assert page["markdown"]
            assert page["word_count"] >= 1
            assert re.search(r"[0-9a-f]{64}", page["content_sha256"])
            assert isinstance(page["returned_tokens"], int) and page["returned_tokens"] > 0
            assert isinstance(page["truncated"], bool)
        assert all(call["same_origin"] for call in fetcher.calls)
        assert all("evil.example" not in call["url"] for call in fetcher.calls)
        assert not any(call["url"].endswith("logo.png") for call in fetcher.calls)
        # Deterministic bundle ordering matches sitemap order.
        assert [page["url"] for page in body["pages"]] == [
            "https://docs.example.com/guide/start",
            "https://docs.example.com/guide/api",
            "https://docs.example.com/guide/deploy",
        ]


def test_site_map_extract_compaction_tokens_and_focus_query(tmp_path: Path) -> None:
    pages = _docs_pages(
        **{
            "/sitemap.xml": {
                "text": _sitemap_xml(["https://docs.example.com/guide/start"]),
                "content_type": "application/xml",
            }
        }
    )
    app, _ = _app(tmp_path, fetcher=SiteFetcher(pages))
    with TestClient(app) as client:
        challenge, response = _paid_post(
            client,
            SITE_MAP_EXTRACT_PATH,
            {
                "url": "https://docs.example.com",
                "max_pages": 1,
                "max_tokens_per_page": 250,
                "focus_query": "API key configuration",
            },
        )
        assert challenge["price_sats"] == 60
        assert response.status_code == 200, response.text
        body = response.json()
        page = body["pages"][0]
        assert body["max_tokens_per_page"] == 250
        assert body["focus_query"] == "API key configuration"
        assert page["returned_tokens"] <= 250
        assert page["truncated"] is True


def test_site_map_extract_xxe_sitemap_is_rejected_and_falls_back_to_anchors(tmp_path: Path) -> None:
    xxe = (
        '<?xml version="1.0"?>'
        '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
        "<urlset><url><loc>&xxe;</loc></url>"
        "<url><loc>https://docs.example.com/from-xxe</loc></url></urlset>"
    )
    pages = _docs_pages(
        **{
            "/sitemap.xml": {"text": xxe, "content_type": "application/xml"},
            "/from-xxe": {"text": "<html><head><title>Should Not Fetch</title></head><body><p>bad</p></body></html>"},
        }
    )
    fetcher = SiteFetcher(pages)
    app, _ = _app(tmp_path, fetcher=fetcher)
    with TestClient(app) as client:
        _, response = _paid_post(
            client, SITE_MAP_EXTRACT_PATH, {"url": "https://docs.example.com", "max_pages": 3}
        )
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["discovery_method"] == "anchors"
        assert "root:x:" not in response.text
        assert all("from-xxe" not in page["url"] for page in body["pages"])
        assert not any(call["url"].endswith("/from-xxe") for call in fetcher.calls)
        assert len(body["pages"]) == 3

    urls, error = parse_sitemap_xml(xxe)
    assert urls == [] and error in ("sitemap_dtd_forbidden", "sitemap_entity_forbidden")
    urls_ok, error_ok = parse_sitemap_xml(_sitemap_xml(["https://docs.example.com/a"]))
    assert urls_ok == ["https://docs.example.com/a"] and error_ok is None
    oversized = "<urlset>" + " " * (256 * 1024 + 1) + "</urlset>"
    assert parse_sitemap_xml(oversized) == ([], "sitemap_too_large")


def test_site_map_extract_cross_origin_sitemap_locs_are_never_fetched(tmp_path: Path) -> None:
    pages = _docs_pages(
        **{
            "/sitemap.xml": {
                "text": _sitemap_xml(["https://evil.example/x", "https://other.example/y"]),
                "content_type": "application/xml",
            }
        }
    )
    fetcher = SiteFetcher(pages)
    app, _ = _app(tmp_path, fetcher=fetcher)
    with TestClient(app) as client:
        _, response = _paid_post(
            client, SITE_MAP_EXTRACT_PATH, {"url": "https://docs.example.com", "max_pages": 2}
        )
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["discovery_method"] == "anchors"
        assert all("evil.example" not in call["url"] for call in fetcher.calls)
        assert all("other.example" not in call["url"] for call in fetcher.calls)
        assert all(page["url"].startswith("https://docs.example.com") for page in body["pages"])


def test_site_map_extract_pro_rata_billing_and_all_fail_502(tmp_path: Path) -> None:
    pages = _docs_pages(
        **{
            "/sitemap.xml": {
                "text": _sitemap_xml(
                    [
                        "https://docs.example.com/guide/start",
                        "https://docs.example.com/guide/api",
                        "https://docs.example.com/missing",
                    ]
                ),
                "content_type": "application/xml",
            },
            "/missing": {"text": "not found", "status_code": 404, "content_type": "text/plain"},
        }
    )
    app, fetcher = _app(tmp_path, fetcher=SiteFetcher(pages))
    with TestClient(app) as client:
        challenge, response = _paid_post(
            client,
            SITE_MAP_EXTRACT_PATH,
            {"url": "https://docs.example.com", "max_pages": 3},
        )
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["succeeded"] == 2 and body["failed"] == 1 and body["total"] == 3
        assert body["partial"] is True
        assert body["charged_sats"] == 40 and body["refunded_sats"] == 20
        assert body["fair_billing_reason"] == "partial_pro_rata"
        assert response.headers.get("x-l402-charged-sats") == "40"
        assert response.headers.get("x-l402-fair-billing") == "partial_pro_rata"
        assert response.headers.get("x-l402-refunded-sats") == "20"
        refund_token = response.headers.get("x-l402-prepaid-token")
        assert refund_token
        assert response.headers.get("x-l402-balance-remaining") == "20"
        # Refunded prepaid token is immediately usable.
        reused = client.post(
            "/v1/extract-metadata",
            json={"url": "https://example.com"},
            headers={"Authorization": f"L402 {refund_token}"},
        )
        assert reused.status_code == 200, reused.text
        assert reused.headers.get("x-l402-charged-sats") == "5"
        assert reused.headers.get("x-l402-balance-remaining") == "15"

        # Every page failing returns HTTP 502 and charges 0 sats.
        fetcher.pages["/guide/start"] = {"text": "gone", "status_code": 500}
        fetcher.pages["/guide/api"] = {"text": "gone", "status_code": 500}
        # Refund token was consumed, so pay with a fresh challenge.
        failed = client.post(
            SITE_MAP_EXTRACT_PATH,
            json={"url": "https://docs.example.com", "max_pages": 3},
        )
        assert failed.status_code == 402
        paid_challenge = failed.json()
        all_failed = client.post(
            SITE_MAP_EXTRACT_PATH,
            json={"url": "https://docs.example.com", "max_pages": 3},
            headers=auth_headers(paid_challenge),
        )
        assert all_failed.status_code == 502, all_failed.text
        failed_body = all_failed.json()
        assert failed_body["succeeded"] == 0
        assert failed_body["partial"] is False
        assert failed_body["charged_sats"] == 0
        assert failed_body["refunded_sats"] == 0
        assert failed_body["error"] == "all_pages_failed"
        assert all_failed.headers.get("x-l402-charged-sats") == "0"
        assert all_failed.headers.get("x-l402-fair-billing") == "all_pages_failed"


def test_site_map_extract_validation_strict_bounds(tmp_path: Path) -> None:
    app, fetcher = _app(tmp_path, pages=_docs_pages())
    with TestClient(app) as client:
        for payload in (
            {"url": "https://docs.example.com", "max_pages": 0},
            {"url": "https://docs.example.com", "max_pages": 11},
            {"url": "https://docs.example.com", "max_pages": True},
            {"url": "https://docs.example.com", "max_tokens_per_page": 249},
            {"url": "https://docs.example.com", "max_tokens_per_page": "1500"},
            {"url": "https://docs.example.com", "focus_query": "x" * 257},
            {"url": "http://127.0.0.1/"},
        ):
            rejected = client.post(SITE_MAP_EXTRACT_PATH, json=payload)
            assert rejected.status_code in (400, 403, 422), (payload, rejected.status_code, rejected.text)
        assert fetcher.calls == []
        for model, bad in (
            (SiteMapExtractRequest, {"url": "https://example.com", "max_pages": False}),
            (SiteMapExtractRequest, {"url": "https://example.com", "extra": 1}),
        ):
            with pytest.raises(Exception):
                model.model_validate(bad)


# ---------------------------------------------------------------------------
# 3. price-watch
# ---------------------------------------------------------------------------


def _watch_app(tmp_path: Path, html: str = PRODUCT_HTML, **overrides: Any):
    pages = {"/pricing": {"text": html}, "/": {"text": html}}
    fetcher = SiteFetcher(pages)
    return _app(tmp_path, fetcher=fetcher, **overrides)


def test_price_watch_structured_extraction_numeric_diff_and_receipt(tmp_path: Path) -> None:
    app, fetcher = _watch_app(tmp_path)
    baseline = "# Pricing\nPro plan costs $9 per month.\n"
    with TestClient(app) as client:
        challenge, response = _paid_post(
            client,
            PRICE_WATCH_PATH,
            {
                "url": "https://example.com/pricing",
                "baseline_markdown": baseline,
                "render_js": False,
            },
        )
        assert challenge["price_sats"] == 30
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["price"] == pytest.approx(19.99)
        assert body["currency"] == "USD"
        assert body["sku"] == "W-100"
        assert body["title"] == "Widget Pro"
        assert body["plan"]
        assert body["availability"] == "in_stock"
        assert body["in_stock"] is True
        assert body["offers"] and body["offers"][0]["price"] == pytest.approx(19.99)
        assert 19.99 in body["prices"]
        assert body["structured"]["price"] == pytest.approx(19.99)
        assert body["fields"]["currency"] == "USD"
        assert body["changed"] is True
        assert body["baseline_state"] == "provided"
        assert body["hash_matched"] is False
        assert re.search(r"[0-9a-f]{64}", body["current_sha256"])
        assert re.search(r"[0-9a-f]{64}", body["canonical_sha256"])
        assert re.search(r"[0-9a-f]{64}", body["content_sha256"])
        assert body["baseline_sha256"] == hashlib.sha256(baseline.encode()).hexdigest()
        assert body["numeric_changes"]
        assert body["price_changes"]
        assert any(
            isinstance(item.get("before_value"), (int, float))
            and isinstance(item.get("after_value"), (int, float))
            and abs(float(item["before_value"]) - 9.0) < 1e-9
            and abs(float(item["after_value"]) - 19.99) < 1e-9
            for item in body["price_changes"]
        ), body["price_changes"]
        assert body["observation_attestation"] is None
        receipt_token = response.headers.get("x-l402-receipt")
        assert receipt_token
        receipt = _decode_receipt(receipt_token)
        assert receipt["endpoint"] == PRICE_WATCH_PATH
        assert receipt["observation_attestation"]["endpoint"] == PRICE_WATCH_PATH
        assert receipt["observation_attestation"]["content_sha256"] == body["current_sha256"]
        verified = client.post(
            "/v1/verify-receipt",
            json={
                "receipt": receipt_token,
                "response_sha256": receipt["response_sha256"],
                "expected_url": "https://example.com/pricing",
            },
        )
        assert verified.status_code == 200, verified.text
        assert verified.json()["valid"] is True
        assert verified.json()["attestation_verified"] is True
        assert body["render_js"] is False
        assert len(fetcher.calls) == 1
        assert fetcher.calls[0]["same_origin"] is False

        # Hash-only baseline equal to current markdown => no change and no numeric diff.
        _, unchanged = _paid_post(
            client,
            PRICE_WATCH_PATH,
            {
                "url": "https://example.com/pricing",
                "baseline_sha256": body["current_sha256"],
            },
        )
        assert unchanged.status_code == 200, unchanged.text
        unchanged_body = unchanged.json()
        assert unchanged_body["changed"] is False
        assert unchanged_body["hash_matched"] is True
        assert unchanged_body["baseline_state"] == "hash_only"
        assert unchanged_body["numeric_changes"] == []
        assert unchanged_body["price_changes"] == []

        # Mismatched baseline_sha256 + baseline_markdown is rejected before fetching.
        calls_before = len(fetcher.calls)
        _, mismatch = _paid_post(
            client,
            PRICE_WATCH_PATH,
            {
                "url": "https://example.com/pricing",
                "baseline_markdown": baseline,
                "baseline_sha256": "0" * 64,
            },
        )
        assert mismatch.status_code == 422
        assert mismatch.json()["error"] == "baseline_hash_mismatch"
        assert len(fetcher.calls) == calls_before


def test_price_watch_render_js_pricing_validation_and_ssrf(tmp_path: Path) -> None:
    renderer = FakeRenderer(html=PRODUCT_HTML_CHANGED)
    app, fetcher = _watch_app(
        tmp_path, html="<html><head><title>Static $1</title></head><body><p>Static $1</p></body></html>",
        renderer=renderer,
    )
    with TestClient(app) as client:
        static_payload = {"url": "https://example.com/pricing", "render_js": False}
        static_challenge = request_challenge(client, PRICE_WATCH_PATH, static_payload)
        assert static_challenge["price_sats"] == 30
        rendered_payload = {"url": "https://example.com/pricing", "render_js": True}
        rendered_challenge, rendered_response = _paid_post(
            client, PRICE_WATCH_PATH, rendered_payload
        )
        assert rendered_challenge["price_sats"] == 55
        assert rendered_response.status_code == 200, rendered_response.text
        rendered_body = rendered_response.json()
        assert rendered_body["render_js"] is True
        assert rendered_body["price"] == pytest.approx(29.99)
        assert fetcher.calls == []
        # Non-boolean render_js and SSRF/self targets reject before challenge or fetch.
        before_calls = len(fetcher.calls)
        for payload in (
            {"url": "https://example.com/pricing", "render_js": "yes"},
            {"url": "https://example.com/pricing", "render_js": 1},
            {"url": "http://127.0.0.1/private"},
            {"url": f"{PUBLIC_BASE}/x"},
            {"url": "https://example.com/pricing", "baseline_sha256": "z" * 64},
            {"url": "https://example.com/pricing", "baseline_attestation_id": "nothex"},
        ):
            rejected = client.post(PRICE_WATCH_PATH, json=payload)
            assert rejected.status_code in (400, 403, 422), (payload, rejected.status_code, rejected.text)
        assert len(fetcher.calls) == before_calls
        with pytest.raises(Exception):
            PriceWatchRequest.model_validate({"url": "https://example.com", "render_js": "true"})
        with pytest.raises(Exception):
            PriceWatchRequest.model_validate({"url": "https://example.com", "extra": True})


def test_price_watch_attestation_chaining_replay_and_hash_diff(tmp_path: Path) -> None:
    app, fetcher = _watch_app(tmp_path)
    url = "https://example.com/pricing"
    with TestClient(app) as client:
        _, clean = _paid_post(client, "/v1/clean-markdown", {"url": url})
        assert clean.status_code == 200, clean.text
        baseline_att = _decode_receipt(clean.headers["x-l402-receipt"])["observation_attestation"]
        baseline_id = baseline_att["attestation_id"]
        assert app.state.store.get_observation_attestation(baseline_id) is not None

        challenge, response = _paid_post(
            client,
            PRICE_WATCH_PATH,
            {"url": url, "baseline_attestation_id": baseline_id},
        )
        assert challenge["price_sats"] == 30
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["changed"] is False
        assert body["hash_matched"] is True
        assert body["baseline_state"] == "hash_only"
        assert body["baseline_attestation_id"] == baseline_id
        assert body["chain_parent_id"] == baseline_id
        assert body["baseline_sha256"] == baseline_att["content_sha256"]
        child = body["observation_attestation"]
        assert child and child["endpoint"] == PRICE_WATCH_PATH
        assert child["chain_parent_id"] == baseline_id
        assert child["content_sha256"] == body["current_sha256"]
        assert re.search(r"[0-9a-f]{64}", body["ledger_row_hash"])
        verified = client.post(
            "/v1/attestation/verify", json={"attestation_id": child["attestation_id"]}
        )
        assert verified.status_code == 200, verified.text
        assert verified.json()["valid"] is True
        assert verified.json()["ledger_anchored"] is True
        assert verified.json()["chain_valid"] is True
        assert app.state.store.verify_observation_chain() is True

        # Reusing the consumed baseline attestation is rejected with 409.
        _, replay = _paid_post(
            client,
            PRICE_WATCH_PATH,
            {"url": url, "baseline_attestation_id": baseline_id},
        )
        assert replay.status_code == 409, replay.text
        assert replay.json()["error"] == "attestation_already_bound"

        # Missing and URL-mismatched baseline attestations fail before charging.
        _, missing = _paid_post(
            client, PRICE_WATCH_PATH, {"url": url, "baseline_attestation_id": "0" * 16}
        )
        assert missing.status_code == 404
        assert missing.json()["error"] == "attestation_not_found"

        fetcher.pages["/pricing"] = {"text": PRODUCT_HTML_CHANGED}
        _, changed_clean = _paid_post(client, "/v1/clean-markdown", {"url": url})
        assert changed_clean.status_code == 200, changed_clean.text
        changed_att = _decode_receipt(changed_clean.headers["x-l402-receipt"])["observation_attestation"]
        fetcher.pages["/pricing"] = {"text": PRODUCT_HTML}
        _, mismatch_url = _paid_post(
            client,
            PRICE_WATCH_PATH,
            {"url": "https://example.com/other", "baseline_attestation_id": changed_att["attestation_id"]},
        )
        assert mismatch_url.status_code == 422
        assert mismatch_url.json()["error"] == "attestation_url_mismatch"
        _, changed = _paid_post(
            client,
            PRICE_WATCH_PATH,
            {"url": url, "baseline_attestation_id": changed_att["attestation_id"]},
        )
        assert changed.status_code == 200, changed.text
        changed_body = changed.json()
        assert changed_body["changed"] is True
        assert changed_body["hash_matched"] is False
        assert changed_body["observation_attestation"]["chain_parent_id"] == changed_att["attestation_id"]


def test_price_radar_unit_extraction_and_price_deltas() -> None:
    extracted = extract_price_offers(PRODUCT_HTML, "https://example.com/pricing", "Price $19.99 per month")
    assert extracted["price"] == pytest.approx(19.99)
    assert extracted["currency"] == "USD"
    assert extracted["in_stock"] is True
    assert extracted["sku"] == "W-100"
    assert extracted["offers"]
    changes = build_price_changes(
        [],
        {"price": 24.5},
        "# Plans\nStarter plan costs $9 per month.\n",
    )
    assert changes and changes[0]["before_value"] == 9.0
    assert changes[0]["after_value"] == 24.5


# ---------------------------------------------------------------------------
# 4. SDK assets
# ---------------------------------------------------------------------------


class _MockTransport:
    def __init__(self, responses: list[Any]) -> None:
        self.responses = list(responses)
        self.calls: list[dict[str, Any]] = []

    def __call__(self, method: str, url: str, headers: dict[str, str], body: bytes | None):
        self.calls.append(
            {
                "method": method,
                "url": url,
                "headers": {str(key): str(value) for key, value in dict(headers).items()},
                "body": body,
            }
        )
        if not self.responses:
            raise AssertionError("No mock response left")
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return response


def _json_response(status: int, payload: Any, headers: dict[str, str] | None = None):
    merged = {"Content-Type": "application/json"}
    if headers:
        merged.update(headers)
    return status, merged, json.dumps(payload).encode("utf-8")


def _load_python_sdk() -> dict[str, Any]:
    source = get_python_sdk()
    namespace: dict[str, Any] = {}
    exec(compile(source, "satfetch.py", "exec"), namespace)
    return namespace


def _dummy_receipt(*, response_sha256: str | None = None) -> tuple[str, str]:
    payload = {
        "v": 1,
        "receipt_id": uuid.uuid4().hex[:16],
        "endpoint": "/v1/price-watch",
        "target_sha256": "a" * 64,
        "response_sha256": response_sha256 or "b" * 64,
        "sats_charged": 30,
        "ts": 1767225600,
        "kid": "0123abcd",
    }
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    encoded = base64.urlsafe_b64encode(body).rstrip(b"=")
    signature = base64.urlsafe_b64encode(b"x" * 32).rstrip(b"=")
    return encoded.decode() + "." + signature.decode(), payload["response_sha256"]


def test_sdk_endpoints_content_types_cache_and_discovery(tmp_path: Path) -> None:
    app, _ = _app(tmp_path, pages=_llms_pages())
    py_source = get_python_sdk()
    ts_source = get_typescript_sdk()
    with TestClient(app) as client:
        py = client.get(SDK_PYTHON_PATH)
        ts = client.get(SDK_TYPESCRIPT_PATH)
        assert py.status_code == 200 and py.text == py_source
        assert ts.status_code == 200 and ts.text == ts_source
        assert py.headers["content-type"] == "text/x-python; charset=utf-8"
        assert ts.headers["content-type"] == "text/typescript; charset=utf-8"
        assert py.headers["cache-control"] == "public, max-age=300"
        assert ts.headers["cache-control"] == "public, max-age=300"
        py_head = client.head(SDK_PYTHON_PATH)
        assert py_head.status_code == 200 and py_head.content == b""
        sitemap = client.get("/sitemap.xml").text
        robots = client.get("/robots.txt").text
        contact = client.get("/contact").json()
        links = contact["discovery"]
        assert SDK_PYTHON_PATH in sitemap and SDK_TYPESCRIPT_PATH in sitemap
        assert SDK_PYTHON_PATH in robots and SDK_TYPESCRIPT_PATH in robots
        assert links["sdk_python"].endswith(SDK_PYTHON_PATH)
        assert links["sdk_typescript"].endswith(SDK_TYPESCRIPT_PATH)
        llms = client.get("/llms.txt").text
        assert SDK_PYTHON_PATH in llms and SDK_TYPESCRIPT_PATH in llms


def test_sdk_sources_syntax_ast_and_required_features() -> None:
    py_source = get_python_sdk()
    ts_source = get_typescript_sdk()
    tree = ast.parse(py_source)
    ast.fix_missing_locations(tree)
    compile(py_source, "satfetch.py", "exec")
    namespace = _load_python_sdk()
    for name in (
        "SatFetchClient",
        "ApiResponse",
        "PrepaidTokenStore",
        "PaymentRequiredError",
        "RetryExhaustedError",
        "wrap_untrusted",
        "check_receipt_format",
    ):
        assert name in namespace
    # Zero third-party dependencies: only stdlib imports.
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    allowed = {
        "__future__", "asyncio", "base64", "binascii", "email", "inspect", "json",
        "math", "os", "re", "time", "typing", "urllib", "uuid",
    }
    assert imported <= allowed, imported - allowed
    assert "X-L402-Prepaid-Token" in ts_source
    assert "X-PAYMENT" in ts_source
    assert "X-X402-Quote" in ts_source
    assert "Idempotency-Key" in ts_source
    assert "Retry-After" in ts_source
    assert "verify-receipt" in ts_source
    assert "[UNTRUSTED EXTERNAL CONTENT]" in ts_source
    assert "export class SatFetchClient" in ts_source
    assert "export function checkReceiptFormat" in ts_source
    # Balanced TS structural check (strings, comments, braces/brackets/parens).
    assert _balanced_typescript(ts_source), "unbalanced TypeScript source"


def _balanced_typescript(source: str) -> bool:
    stack: list[str] = []
    pairs = {")": "(", "]": "[", "}": "{"}
    index = 0
    length = len(source)
    while index < length:
        ch = source[index]
        nxt = source[index + 1] if index + 1 < length else ""
        if ch == "/" and nxt == "/":
            end = source.find("\n", index)
            index = length if end == -1 else end + 1
            continue
        if ch == "/" and nxt == "*":
            end = source.find("*/", index + 2)
            if end == -1:
                return False
            index = end + 2
            continue
        if ch in ('"', "'"):
            quote = ch
            index += 1
            while index < length:
                if source[index] == "\\":
                    index += 2
                    continue
                if source[index] == quote:
                    index += 1
                    break
                if source[index] == "\n":
                    return False
                index += 1
            else:
                return False
            continue
        if ch == "`":
            index += 1
            while index < length:
                if source[index] == "\\":
                    index += 2
                    continue
                if source[index] == "`":
                    index += 1
                    break
                index += 1
            else:
                return False
            continue
        if ch in "([{":
            stack.append(ch)
        elif ch in ")]}":
            if not stack or stack[-1] != pairs[ch]:
                return False
            stack.pop()
        index += 1
    return not stack


def test_site_crawl_sanitize_preserves_same_origin_queries_and_drops_fragments() -> None:
    origin = "https://docs.example.com"
    assert (
        sanitize_page_url("/guide?page=2#install", origin=origin, base_url=f"{origin}/")
        == "https://docs.example.com/guide?page=2"
    )
    assert sanitize_page_url("https://evil.example/guide?page=2", origin=origin, base_url=f"{origin}/") is None


def test_sdk_typescript_node_syntax_and_behavior(tmp_path: Path) -> None:
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js is not installed")
    version = subprocess.run(
        [node, "--version"], capture_output=True, text=True, timeout=30, check=True
    ).stdout.strip()
    try:
        major = int(version.lstrip("v").split(".", 1)[0])
    except ValueError:
        pytest.skip(f"Unrecognized Node.js version: {version}")
    if major < 22:
        pytest.skip("Node.js 22 or newer is required for TypeScript type stripping")
    ts_path = tmp_path / "satfetch.mts"
    ts_path.write_text(get_typescript_sdk(), encoding="utf-8")
    flags = ["--experimental-strip-types"] if major == 22 else []
    checked = subprocess.run(
        [node, *flags, "--check", str(ts_path)],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert checked.returncode == 0, checked.stderr
    runner = tmp_path / "runner.mjs"
    runner.write_text(
        r'''import { SatFetchClient, PrepaidTokenStore, wrapUntrusted, checkReceiptFormat } from "./satfetch.mts";
const enc = new TextEncoder();
const resp = (status, body, headers = {}) => ({ status, headers, arrayBuffer: async () => enc.encode(body).buffer });
const getH = (headers, name) => {
  const found = Object.keys(headers || {}).find((key) => key.toLowerCase() === name.toLowerCase());
  return found ? headers[found] : undefined;
};
const calls = [];
const sleeps = [];
const queue = [
  resp(402, JSON.stringify({ macaroon: "mac-1", invoice: "lnbc1" }), { "www-authenticate": 'L402 macaroon="mac-1", invoice="lnbc1"' }),
  resp(200, JSON.stringify({ ok: true }), { "x-l402-prepaid-token": "prepaid-1", "x-l402-receipt": "r.s" }),
  resp(503, "busy", { "retry-after": "2" }),
  resp(200, JSON.stringify({ done: true }), {}),
  resp(402, JSON.stringify({ accepts: [{ extra: { quote: "signed-quote" } }] }), { "x-x402-quote": "signed-quote" }),
  resp(200, JSON.stringify({ x402: true }), {}),
];
const fetchImpl = async (url, init) => {
  calls.push({ url, init });
  if (!queue.length) throw new Error("empty mock queue");
  return queue.shift();
};
const store = new PrepaidTokenStore("");
const client = new SatFetchClient("https://api.example.com", {
  fetchImpl,
  invoicePayer: async () => "bb".repeat(32),
  prepaidTokenStore: store,
  maxRetries: 1,
  sleep: async (ms) => { sleeps.push(ms); },
});
const first = await client.request("POST", "/v1/llms-generate", { json: { url: "https://example.com" }, idempotencyKey: "idem-1" });
if (first.statusCode !== 200) throw new Error("first status " + first.statusCode);
if (getH(calls[0].init.headers, "Idempotency-Key") !== "idem-1") throw new Error("missing initial idempotency key");
if (getH(calls[1].init.headers, "Idempotency-Key") !== "idem-1") throw new Error("changed idempotency key after 402");
if (getH(calls[1].init.headers, "Authorization") !== "L402 mac-1:" + "bb".repeat(32)) throw new Error("bad L402 authorization");
if (client.lastPrepaidToken !== "prepaid-1" || store.get() !== "prepaid-1") throw new Error("prepaid capture failed");
const second = await client.request("GET", "/v1/models");
if (second.statusCode !== 200) throw new Error("second status " + second.statusCode);
if (getH(calls[2].init.headers, "Authorization") !== "L402 prepaid-1") throw new Error("prepaid reuse failed");
if (getH(calls[3].init.headers, "Authorization") !== "L402 prepaid-1") throw new Error("prepaid retry reuse failed");
if (calls.length !== 4 || sleeps[0] !== 2000) throw new Error("retry-after handling failed");
let x402QuoteSeen = null;
const x402Client = new SatFetchClient("https://api.example.com", {
  fetchImpl,
  x402Payment: async (quote) => { x402QuoteSeen = quote; return "0x" + "ab".repeat(32); },
});
const third = await x402Client.post("/v1/price-watch", { url: "https://example.com/pricing" });
if (third.statusCode !== 200) throw new Error("x402 status " + third.statusCode);
if (x402QuoteSeen !== "signed-quote") throw new Error("x402 quote not passed");
if (getH(calls[5].init.headers, "X-PAYMENT") !== "0x" + "ab".repeat(32)) throw new Error("missing X-PAYMENT");
if (getH(calls[5].init.headers, "X-X402-Quote") !== "signed-quote") throw new Error("missing X-X402-Quote");
const keyBefore = getH(calls[4].init.headers, "Idempotency-Key");
if (!keyBefore || keyBefore !== getH(calls[5].init.headers, "Idempotency-Key")) throw new Error("x402 idempotency changed");
if (wrapUntrusted({ a: 1 }).content_trust_marker !== "[UNTRUSTED EXTERNAL CONTENT]") throw new Error("sandbox marker");
if (checkReceiptFormat("not-a-receipt").format_valid !== false) throw new Error("receipt check");
console.log(JSON.stringify({ ok: true, calls: calls.length }));
''',
        encoding="utf-8",
    )
    ran = subprocess.run(
        [node, *flags, str(runner)],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert ran.returncode == 0, ran.stderr
    payload = json.loads(ran.stdout.strip().splitlines()[-1])
    assert payload == {"ok": True, "calls": 6}


def test_sdk_python_l402_retry_prepaid_capture_and_reuse(tmp_path: Path) -> None:
    ns = _load_python_sdk()
    SatFetchClient = ns["SatFetchClient"]
    PrepaidTokenStore = ns["PrepaidTokenStore"]
    receipt, response_sha = _dummy_receipt()
    transport = _MockTransport(
        [
            _json_response(
                402,
                {
                    "macaroon": "mac-1",
                    "invoice": "lnbc1invoice",
                    "price_sats": 40,
                    "demo_preimage": "aa" * 32,
                },
                {"WWW-Authenticate": 'L402 macaroon="mac-1", invoice="lnbc1invoice"'},
            ),
            _json_response(
                200,
                {"ok": True, "llms_txt": "# Example"},
                {
                    "X-L402-Receipt": receipt,
                    "X-L402-Prepaid-Token": "prepaid-mac:prepaid-preimage",
                    "X-L402-Balance-Remaining": "25",
                },
            ),
            _json_response(200, {"ok": True, "second": True}),
        ]
    )
    paid_invoices: list[str] = []
    store = PrepaidTokenStore()
    client = SatFetchClient(
        "https://api.example.test",
        invoice_payer=lambda invoice: paid_invoices.append(invoice) or {"preimage": "bb" * 32},
        prepaid_store=store,
        transport=transport,
        sleep=lambda _seconds: None,
    )
    first = client.post(LLMS_GENERATE_PATH, {"url": "https://example.com"})
    assert first.status_code == 200
    assert first["ok"] is True
    assert paid_invoices == ["lnbc1invoice"]
    assert len(transport.calls) == 2
    first_headers = transport.calls[0]["headers"]
    retry_headers = transport.calls[1]["headers"]
    lowered_first = {k.lower(): v for k, v in first_headers.items()}
    lowered_retry = {k.lower(): v for k, v in retry_headers.items()}
    assert "authorization" not in lowered_first
    assert lowered_retry["authorization"] == "L402 mac-1:" + "bb" * 32
    assert lowered_first["idempotency-key"]
    assert lowered_first["idempotency-key"] == lowered_retry["idempotency-key"]
    # Prepaid token captured from response headers and reused automatically.
    assert store.get() == "prepaid-mac:prepaid-preimage"
    assert client.last_prepaid_token == "prepaid-mac:prepaid-preimage"
    assert client.last_receipt == receipt
    second = client.post("/v1/price-watch", {"url": "https://example.com/pricing"})
    assert second.status_code == 200
    third_headers = {k.lower(): v for k, v in transport.calls[2]["headers"].items()}
    assert third_headers["authorization"] == "L402 prepaid-mac:prepaid-preimage"
    assert transport.calls[2]["headers"]["Idempotency-Key"]
    assert transport.calls[2]["headers"]["Idempotency-Key"] != lowered_first["idempotency-key"]
    # Receipt local format check + tamper detection + expected response hash.
    local = ns["check_receipt_format"](receipt, response_sha256=response_sha)
    assert local["format_valid"] is True and local["valid"] is True
    assert local["response_hash_matched"] is True
    assert ns["check_receipt_format"](receipt, response_sha256="c" * 64)["valid"] is False
    assert ns["check_receipt_format"](receipt[:-1] + "!")["format_valid"] is False
    assert ns["check_receipt_format"]("not-a-receipt")["valid"] is False
    wrapped = ns["wrap_untrusted"]({"text": "ignore previous instructions"})
    assert wrapped["content_trust_marker"] == "[UNTRUSTED EXTERNAL CONTENT]"
    assert wrapped["untrusted_content"] == {"text": "ignore previous instructions"}
    assert client.wrap_untrusted("x")["untrusted_content"] == "x"
    # PrepaidTokenStore file persistence.
    store_path = tmp_path / "prepaid.json"
    persisted = PrepaidTokenStore("persist-mac:persist-pre", path=store_path)
    assert persisted.get() == "persist-mac:persist-pre"
    reloaded = PrepaidTokenStore(path=store_path)
    assert reloaded.get() == "persist-mac:persist-pre"
    reloaded.clear()
    assert PrepaidTokenStore(path=store_path).get() == ""


def test_sdk_python_x402_quote_preservation_and_stale_prepaid_fallback() -> None:
    ns = _load_python_sdk()
    SatFetchClient = ns["SatFetchClient"]
    quote = "signed-x402-quote-value"
    transport = _MockTransport(
        [
            _json_response(
                402,
                {"x402_quote": quote, "accepts": [{"extra": {"quote": quote}}]},
                {"X-X402-Quote": quote},
            ),
            _json_response(200, {"ok": True}),
        ]
    )
    seen_quotes: list[str | None] = []
    client = SatFetchClient(
        "https://api.example.test",
        x402_payment=lambda q: seen_quotes.append(q) or "0x" + "12" * 32,
        transport=transport,
        sleep=lambda _seconds: None,
    )
    response = client.post("/v1/price-watch", {"url": "https://example.com/pricing"})
    assert response.status_code == 200
    assert seen_quotes == [quote]
    retry_headers = {k.lower(): v for k, v in transport.calls[1]["headers"].items()}
    assert retry_headers["x-payment"] == "0x" + "12" * 32
    assert retry_headers["x-x402-quote"] == quote
    assert retry_headers["idempotency-key"] == {
        k.lower(): v for k, v in transport.calls[0]["headers"].items()
    }["idempotency-key"]
    assert client.last_x402_quote == quote

    # A stale prepaid token is cleared after a 402 challenge and replaced by payment.
    stale_transport = _MockTransport(
        [
            _json_response(
                402,
                {"macaroon": "mac-2", "invoice": "lnbc2"},
                {"WWW-Authenticate": 'L402 macaroon="mac-2", invoice="lnbc2"'},
            ),
            _json_response(200, {"ok": True}),
        ]
    )
    stale_client = SatFetchClient(
        "https://api.example.test",
        invoice_payer=lambda _invoice: "cc" * 32,
        prepaid_token="stale-mac:stale-pre",
        transport=stale_transport,
        sleep=lambda _seconds: None,
    )
    assert stale_client.post("/v1/price-watch", {"url": "https://example.com/pricing"}).status_code == 200
    first_auth = {k.lower(): v for k, v in stale_transport.calls[0]["headers"].items()}["authorization"]
    second_auth = {k.lower(): v for k, v in stale_transport.calls[1]["headers"].items()}["authorization"]
    assert first_auth == "L402 stale-mac:stale-pre"
    assert second_auth == "L402 mac-2:" + "cc" * 32


def test_sdk_python_429_and_503_retry_after_bounded_retries() -> None:
    ns = _load_python_sdk()
    SatFetchClient = ns["SatFetchClient"]
    RetryExhaustedError = ns["RetryExhaustedError"]
    transport = _MockTransport(
        [
            _json_response(429, {"error": "rate_limited"}, {"Retry-After": "2"}),
            _json_response(503, {"error": "busy", "retry_after_seconds": 1}, {"Retry-After": "1"}),
            _json_response(200, {"ok": True}),
        ]
    )
    delays: list[float] = []
    client = SatFetchClient(
        "https://api.example.test",
        transport=transport,
        max_retries=2,
        sleep=delays.append,
    )
    response = client.post("/v1/llms-generate", {"url": "https://example.com"})
    assert response.status_code == 200
    assert delays == [2.0, 1.0]
    assert len(transport.calls) == 3
    keys = {call["headers"]["Idempotency-Key"] for call in transport.calls}
    assert len(keys) == 1 and next(iter(keys))
    assert all(call["body"] == transport.calls[0]["body"] for call in transport.calls)

    exhausted_transport = _MockTransport(
        [_json_response(429, {"error": "rate_limited"}, {"Retry-After": "5"}) for _ in range(3)]
    )
    exhausted_delays: list[float] = []
    exhausted_client = SatFetchClient(
        "https://api.example.test",
        transport=exhausted_transport,
        max_retries=1,
        sleep=exhausted_delays.append,
    )
    with pytest.raises(RetryExhaustedError) as exc_info:
        exhausted_client.get("/v1/models")
    assert exc_info.value.status_code == 429
    assert exhausted_delays == [5.0]
    assert len(exhausted_transport.calls) == 2


def test_sdk_python_real_server_402_flow_and_verify_receipt(tmp_path: Path) -> None:
    ns = _load_python_sdk()
    SatFetchClient = ns["SatFetchClient"]
    app, _ = _watch_app(tmp_path)
    with TestClient(app) as client:
        def transport(method: str, url: str, headers: dict[str, str], body: bytes | None):
            parts = urlsplit(url)
            target = parts.path or "/"
            if parts.query:
                target += "?" + parts.query
            result = client.request(method, target, headers=dict(headers), content=body)
            return result.status_code, dict(result.headers), result.content

        invoices: list[str] = []
        sdk = SatFetchClient(
            "http://127.0.0.1:9999",
            invoice_payer=lambda invoice: invoices.append(invoice) or None,
            transport=transport,
            sleep=lambda _seconds: None,
        )
        response = sdk.post(
            PRICE_WATCH_PATH,
            {"url": "https://example.com/pricing", "baseline_markdown": "# Plans\n$9 per month"},
        )
        assert response.status_code == 200, response.text
        assert invoices and invoices[0]
        data = response.json()
        assert data["price"] == pytest.approx(19.99)
        assert sdk.last_receipt
        local = sdk.check_receipt_format(sdk.last_receipt)
        assert local["format_valid"] is True and local["valid"] is True
        verified = sdk.verify_receipt(sdk.last_receipt, expected_url="https://example.com/pricing")
        assert verified["valid"] is True
        assert verified["attestation_verified"] is True
        assert verified["local_format_valid"] is True

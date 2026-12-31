"""v1.2.2 Batch E tests: structured-extract, diff-monitor and llms-audit.

Covers strict validation, SSRF/self-host blocking, render_js isolation, selector
limits, stateless diff behavior and bounds, deterministic AI-readiness scoring,
public share reports, MCP/A2A/OpenAPI/discovery/UI integration and Chromium
contrast regressions for the new English tool pages.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import time
from pathlib import Path
from urllib.parse import urlsplit

import pytest
from bs4 import BeautifulSoup
from fastapi.testclient import TestClient
from pydantic import ValidationError

import mcp_server
from app.catalog import ENDPOINTS, ENDPOINTS_BY_PATH
from app.models import DiffMonitorRequest, LlmsAuditRequest, RenderExtractRequest, StructuredExtractRequest
from app.new_weapons import (
    LLMS_CHECK_WEIGHTS,
    MAX_DIFF_LINES,
    build_llms_audit_result,
    compute_markdown_diff,
)
from app.security import FetchedPage, FetchError, RawResponse, SafeFetcher
from test_suite import (
    PUBLIC_BASE,
    FakeAuditor,
    FakeFetcher,
    FakeRenderer,
    auth_headers,
    make_app,
    make_settings,
    request_challenge,
)

ROOT = Path(__file__).resolve().parents[1]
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
SECURITY_HEADERS = {
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "content-security-policy": "default-src 'none'; frame-ancestors 'none'",
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
}
STRUCTURED_HTML = """<!doctype html>
<html><head>
<title>Product X</title>
<meta property="og:title" content="OG Widget">
<meta name="description" content="A sturdy widget for agent workflows.">
<meta property="og:url" content="https://example.com/products/widget">
<script type="application/ld+json">
{"@context":"https://schema.org","@type":"Product","name":"Widget JSON-LD",
 "sku":"W-100","keywords":["agent","widget"],"offers":{"price":"19.99","priceCurrency":"USD","availability":"https://schema.org/InStock"}}
</script>
</head><body>
<nav>Navigation that must not win extraction</nav>
<h1 class="headline">Widget Selector Headline</h1>
<p class="price">$21.50</p>
<p>Description: A deterministic widget built for AI agents.</p>
<ul>
  <li>Material: Steel</li>
  <li>Colors: red; green; blue</li>
</ul>
<h2>Features</h2>
<ul class="features"><li>Fast</li><li>Secure</li></ul>
<table><tr><th>Stock</th><td>yes</td></tr></table>
<div class="hidden" style="display:none">Hidden price: 999</div>
</body></html>"""


def _settings(tmp_path: Path, **overrides):
    values = {"free_calls_per_window": 0, **HIGH_INVOICE_LIMITS}
    values.update(overrides)
    return make_settings(tmp_path, **values)


def _paid_post(client: TestClient, path: str, payload: dict):
    challenge = request_challenge(client, path, payload)
    return client.post(path, json=payload, headers=auth_headers(challenge))


def _rich_root_html(title: str = "Example Store") -> str:
    paragraph = (
        "Example Store publishes detailed product documentation, pricing tables and API references so "
        "AI agents and language models can answer customer questions with accurate facts and current "
        "availability without guessing or scraping navigation clutter from the page."
    )
    repeated = " ".join([paragraph, paragraph, paragraph, paragraph])
    return (
        f"<!doctype html><html><head><title>{title}</title>"
        '<script type="application/ld+json">'
        '{"@context":"https://schema.org","@type":"Organization","name":"Example Store","url":"https://example.com"}'
        "</script></head><body>"
        f"<h1>Example Store for AI Agents</h1><p>{repeated}</p>"
        "<h2>Documentation</h2><p>Read the quickstart, pricing and API reference for autonomous agents.</p>"
        "</body></html>"
    )


def _rich_pages() -> dict[str, dict]:
    return {
        "/": {
            "text": _rich_root_html(),
            "content_type": "text/html",
            "headers": dict(SECURITY_HEADERS),
        },
        "/llms.txt": {
            "text": "# Example Store llms.txt\n> Machine-readable index for LLMs and AI agents.\n- https://example.com/docs\n",
            "content_type": "text/plain",
        },
        "/robots.txt": {
            "text": "User-agent: GPTBot\nAllow: /\n\nUser-agent: ClaudeBot\nAllow: /\n\nUser-agent: PerplexityBot\nAllow: /\n",
            "content_type": "text/plain",
        },
        "/.well-known/agent.json": {
            "text": json.dumps(
                {
                    "name": "Example Store Agent",
                    "description": "Agent card for example store tools.",
                    "url": "https://example.com",
                    "version": "1.0",
                    "skills": [{"id": "lookup", "name": "Lookup"}],
                }
            ),
            "content_type": "application/json",
        },
        "/.well-known/mcp.json": {
            "text": json.dumps(
                {
                    "name": "example-mcp",
                    "version": "1.0",
                    "tools": [{"name": "lookup", "description": "Look up catalog items."}],
                }
            ),
            "content_type": "application/json",
        },
    }


class AuditFetcher:
    """Same-origin routing fetcher for LLMs Audit tests with bounded concurrency tracking."""

    def __init__(self, pages: dict[str, dict], *, delay: float = 0.0) -> None:
        self.pages = pages
        self.delay = delay
        self.calls: list[dict] = []
        self.active = 0
        self.max_active = 0

    async def fetch(self, url: str, *, require_html: bool = True) -> FetchedPage:
        self.calls.append({"url": url, "require_html": require_html})
        path = urlsplit(url).path or "/"
        entry = self.pages.get(path)
        if entry is None:
            return FetchedPage(
                requested_url=url,
                url=url,
                status_code=404,
                content_type="text/plain",
                text="",
                size_bytes=0,
            )
        if self.delay and not require_html:
            self.active += 1
            self.max_active = max(self.max_active, self.active)
            try:
                await asyncio.sleep(self.delay)
            finally:
                self.active -= 1
        text = str(entry.get("text", ""))
        return FetchedPage(
            requested_url=url,
            url=str(entry.get("url", url)),
            status_code=int(entry.get("status_code", 200)),
            content_type=str(entry.get("content_type", "text/plain")),
            text=text,
            size_bytes=len(text.encode("utf-8")),
            headers=dict(entry.get("headers", {})),
        )


class SameOriginAuditFetcher(AuditFetcher):
    """Audit fetcher that exposes the production fetch_same_origin hook."""

    def __init__(self, pages: dict[str, dict], *, delay: float = 0.0) -> None:
        super().__init__(pages, delay=delay)
        self.origins: list[tuple[str, str]] = []

    async def fetch_same_origin(
        self, url: str, *, origin: str, require_html: bool = True
    ) -> FetchedPage:
        self.origins.append((url, origin))
        return await self.fetch(url, require_html=require_html)


# ---------------------------------------------------------------------------
# Structured Extract
# ---------------------------------------------------------------------------


def test_structured_extract_402_and_strict_validation(tmp_path: Path) -> None:
    fetcher = FakeFetcher(html=STRUCTURED_HTML)
    settings = _settings(tmp_path)
    app = make_app(settings, fetcher=fetcher, auditor=FakeAuditor(), renderer=FakeRenderer())
    valid = {"url": "https://example.com/product", "schema": {"title": "string", "price": "number"}}
    with TestClient(app) as client:
        unauth = client.post("/v1/structured-extract", json=valid)
        assert unauth.status_code == 402, unauth.text
        challenge = unauth.json()
        assert challenge["price_sats"] == 25 and challenge["endpoint"] == "/v1/structured-extract"
        assert unauth.headers["www-authenticate"].startswith('L402 macaroon="')
        assert fetcher.calls == []

        invalid_payloads = [
            {**valid, "extra": True},
            {"url": "https://example.com/product", "schema": {}},
            {"url": "https://example.com/product", "schema": {f"f{i}": "string" for i in range(26)}},
            {"url": "https://example.com/product", "schema": {"title": "object"}},
            {"url": "https://example.com/product", "schema": {"title": "string"}, "selectors": {"missing": ".x"}},
            {"url": "https://example.com/product", "schema": {"title": "string"}, "selectors": {"title": "div >> bad("}},
            {"url": "https://example.com/product", "schema": {"title": "string"}, "selectors": {"title": ":has(:has(a))"}},
            {"url": "https://example.com/product", "schema": {"title": "string"}, "selectors": {"title": "a" * 257}},
            {"url": "https://example.com/product", "schema": {"title": "string"}, "render_js": "yes"},
            {"url": "https://example.com/product", "schema": {"title": ["string"]}},
            {"url": "https://example.com/product", "schema": {"x" * 65: "string"}},
        ]
        for payload in invalid_payloads:
            response = client.post("/v1/structured-extract", json=payload)
            assert response.status_code == 422, (payload, response.status_code, response.text)
        assert fetcher.calls == []

        # 256-character selectors are valid while the older render-extract selector
        # policy keeps its 200-character ceiling.
        selector_256 = '.x[data-v="' + "a" * 243 + '"]'
        assert len(selector_256) == 256
        parsed = StructuredExtractRequest.model_validate(
            {"url": "https://example.com/product", "schema": {"title": "string"}, "selectors": {"title": selector_256}}
        )
        assert parsed.selectors == {"title": selector_256}
        parsed_space = StructuredExtractRequest.model_validate(
            {
                "url": "https://example.com/product",
                "schema": {"product name": "string"},
                "selectors": {"product name": "h1"},
            }
        )
        assert "product name" in parsed_space.schema_
        with pytest.raises(ValidationError):
            StructuredExtractRequest.model_validate(
                {"url": "https://example.com/product", "schema_": {"title": "string"}}
            )
        selector_257 = '.x[data-v="' + "a" * 244 + '"]'
        assert len(selector_257) == 257
        with pytest.raises(ValidationError):
            StructuredExtractRequest.model_validate(
                {"url": "https://example.com/product", "schema": {"title": "string"}, "selectors": {"title": selector_257}}
            )
        long_render_selector = ".x" + "[data-v='y']" * 1 + "a" * 190
        with pytest.raises(ValidationError):
            RenderExtractRequest.model_validate(
                {"url": "https://example.com/app", "selectors": {"title": long_render_selector[:201]}}
            )


def test_structured_extract_blocks_ssrf_and_self_host_before_fetch(tmp_path: Path) -> None:
    fetcher = FakeFetcher(html=STRUCTURED_HTML)
    renderer = FakeRenderer()
    app = make_app(_settings(tmp_path), fetcher=fetcher, auditor=FakeAuditor(), renderer=renderer)
    with TestClient(app) as client:
        for blocked_url in (
            "http://127.0.0.1/secret",
            "http://169.254.169.254/latest/meta-data",
            "http://[::1]/",
            f"{PUBLIC_BASE}/v1/structured-extract",
        ):
            blocked = client.post("/v1/structured-extract", json={"url": blocked_url, "schema": {"title": "string"}})
            assert blocked.status_code == 403, (blocked_url, blocked.status_code, blocked.text)
            assert blocked.json()["error"] == "ssrf_blocked"
    assert fetcher.calls == []
    assert renderer.calls == []


def test_structured_extract_typed_fields_selectors_and_headers(tmp_path: Path) -> None:
    fetcher = FakeFetcher(html=STRUCTURED_HTML)
    renderer = FakeRenderer()
    app = make_app(_settings(tmp_path), fetcher=fetcher, auditor=FakeAuditor(), renderer=renderer)
    payload = {
        "url": "https://example.com/product",
        "schema": {
            "title": "string",
            "price": "number",
            "in_stock": "boolean",
            "material": "string",
            "colors": "array",
            "link": "url",
            "description": "string",
            "sku": "string",
            "keywords": "array",
            "features": "array",
            "not_there": "string",
        },
        "selectors": {"title": "h1.headline", "price": ".price", "link": "a.product-link"},
    }
    with TestClient(app) as client:
        response = _paid_post(client, "/v1/structured-extract", payload)
    assert response.status_code == 200, response.text
    assert response.headers["x-content-trust"] == "untrusted"
    assert response.headers["cache-control"] == "no-store"
    body = response.json()
    assert body["render_js"] is False
    assert body["requested_url"] == "https://example.com/product"
    assert body["title"] == "Product X"
    assert body["fields"]["title"] == "Widget Selector Headline"
    assert body["sources"]["title"] == "selector"
    assert body["fields"]["price"] == 21.5
    assert body["sources"]["price"] == "selector"
    assert body["fields"]["in_stock"] is True
    assert body["fields"]["material"] == "Steel"
    assert body["fields"]["colors"] == ["red", "green", "blue"]
    assert body["fields"]["sku"] == "W-100"
    assert body["fields"]["keywords"] == ["agent", "widget"]
    assert body["sources"]["keywords"] == "json_ld"
    assert body["fields"]["features"] == ["Fast", "Secure"]
    assert body["fields"]["link"] == "https://example.com/products/widget"
    assert body["sources"]["link"] == "opengraph_meta"
    assert body["fields"]["description"] == "A sturdy widget for agent workflows."
    assert "not_there" not in body["fields"]
    assert body["missing_fields"] == ["not_there"]
    assert body["content_sha256"] == hashlib.sha256(STRUCTURED_HTML.encode("utf-8")).hexdigest()
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", body["fetched_at_utc"])
    assert renderer.calls == []
    assert len(fetcher.calls) == 1 and fetcher.calls[0]["url"] == "https://example.com/product"
    assert fetcher.calls[0]["require_html"] is True


def test_structured_extract_table_meta_arrays_and_printable_field_names(tmp_path: Path) -> None:
    html = """<!doctype html><html><head><title>Product Table</title>
    <meta property="product:name" content="Widget Name">
    <meta name="article:tag" content="alpha"><meta name="article:tag" content="beta">
    <meta name="keywords" content="one, two, three">
    </head><body><h1>Product Table</h1>
    <table><tr><th>Price</th><td>42</td></tr></table>
    <h2>Colors</h2><ul><li>red</li><li>green</li></ul>
    </body></html>"""
    fetcher = FakeFetcher(html=html)
    app = make_app(_settings(tmp_path), fetcher=fetcher, auditor=FakeAuditor(), renderer=FakeRenderer())
    payload = {
        "url": "https://example.com/product",
        "schema": {
            "product name": "string",
            "price": "number",
            "tags": "array",
            "keywords": "array",
            "colors": "array",
        },
    }
    with TestClient(app) as client:
        response = _paid_post(client, "/v1/structured-extract", payload)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["fields"]["product name"] == "Widget Name"
    assert body["fields"]["price"] == 42.0
    assert body["sources"]["price"] == "semantic_table"
    assert body["fields"]["tags"] == ["alpha", "beta"]
    assert body["fields"]["keywords"] == ["one", "two", "three"]
    assert body["fields"]["colors"] == ["red", "green"]
    assert body["missing_fields"] == []


def test_structured_extract_render_js_uses_isolated_renderer_only(tmp_path: Path) -> None:
    rendered_html = (
        "<html><head><title>Rendered Shop</title>"
        '<script type="application/ld+json">{"@type":"Product","name":"Rendered Widget","offers":{"price":"42"}}</script>'
        '</head><body><h1>Rendered Shop</h1><p class="price">$42.00</p></body></html>'
    )
    fetcher = FakeFetcher(html="<html><head><title>Static</title></head><body><p>No JS</p></body></html>")
    renderer = FakeRenderer(html=rendered_html)
    app = make_app(_settings(tmp_path), fetcher=fetcher, auditor=FakeAuditor(), renderer=renderer)
    payload = {
        "url": "https://example.com/app",
        "schema": {"title": "string", "price": "number"},
        "selectors": {"price": ".price"},
        "render_js": True,
    }
    with TestClient(app) as client:
        response = _paid_post(client, "/v1/structured-extract", payload)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["render_js"] is True
    assert body["fields"]["title"] == "Rendered Widget"
    assert body["fields"]["price"] == 42.0
    assert response.headers["x-content-trust"] == "untrusted"
    assert response.headers["cache-control"] == "no-store"
    assert renderer.calls == [("https://example.com/app", None)]
    assert fetcher.calls == []


# ---------------------------------------------------------------------------
# Diff Monitor
# ---------------------------------------------------------------------------


def test_diff_monitor_402_and_strict_validation(tmp_path: Path) -> None:
    fetcher = FakeFetcher(html=STRUCTURED_HTML)
    app = make_app(_settings(tmp_path), fetcher=fetcher, auditor=FakeAuditor(), renderer=FakeRenderer())
    with TestClient(app) as client:
        unauth = client.post("/v1/diff-monitor", json={"url": "https://example.com/pricing"})
        assert unauth.status_code == 402
        assert unauth.json()["price_sats"] == 20
        assert unauth.headers["www-authenticate"].startswith('L402 macaroon="')
        assert fetcher.calls == []

        for payload in (
            {"url": "https://example.com/pricing", "extra": 1},
            {"url": "https://example.com/pricing", "previous_sha256": "abc"},
            {"url": "https://example.com/pricing", "previous_sha256": "A" * 64},
            {"url": "https://example.com/pricing", "previous_markdown": "x" * 100_001},
            {"url": "https://example.com/pricing", "previous_markdown": "nul\x00byte"},
            {"url": "http://127.0.0.1/pricing"},
        ):
            response = client.post("/v1/diff-monitor", json=payload)
            assert response.status_code in (403, 422), (payload.get("url"), response.status_code, response.text)
        assert fetcher.calls == []
        # Exact 100,000-character snapshot is accepted by the strict model.
        accepted = DiffMonitorRequest.model_validate({"url": "https://example.com/pricing", "previous_markdown": "x" * 100_000})
        assert len(accepted.previous_markdown or "") == 100_000
        with pytest.raises(ValidationError):
            DiffMonitorRequest.model_validate({"url": "https://example.com/pricing", "previous_markdown": "x" * 100_001})


def test_diff_monitor_hash_match_diff_detection_and_statelessness(tmp_path: Path) -> None:
    fetcher = FakeFetcher(html=STRUCTURED_HTML)
    app = make_app(_settings(tmp_path), fetcher=fetcher, auditor=FakeAuditor(), renderer=FakeRenderer())
    with TestClient(app) as client:
        first = _paid_post(client, "/v1/diff-monitor", {"url": "https://example.com/pricing"})
        assert first.status_code == 200, first.text
        first_body = first.json()
        assert first.headers["x-content-trust"] == "untrusted"
        assert first.headers["cache-control"] == "no-store"
        assert first_body["changed"] is True
        assert first_body["hash_matched"] is False
        assert first_body["previous_sha256"] is None
        assert re.fullmatch(r"[0-9a-f]{64}", first_body["current_sha256"])
        assert first_body["content_sha256"] == hashlib.sha256(STRUCTURED_HTML.encode("utf-8")).hexdigest()
        assert len(first_body["added_lines"]) <= MAX_DIFF_LINES + 1
        assert first_body["added_count"] == len(first_body["added_lines"])
        assert first_body["removed_count"] == len(first_body["removed_lines"])
        assert 0.0 <= first_body["change_ratio"] <= 1.0
        current_sha = first_body["current_sha256"]

        matched = _paid_post(
            client,
            "/v1/diff-monitor",
            {"url": "https://example.com/pricing", "previous_sha256": current_sha},
        )
        assert matched.status_code == 200, matched.text
        matched_body = matched.json()
        assert matched_body["changed"] is False
        assert matched_body["hash_matched"] is True
        assert matched_body["previous_sha256"] == current_sha
        assert matched_body["current_sha256"] == current_sha
        assert matched_body["added_lines"] == [] and matched_body["removed_lines"] == []
        assert matched_body["added_count"] == 0 and matched_body["removed_count"] == 0
        assert matched_body["change_ratio"] == 0.0

        old_markdown = "# Old pricing\nStarter plan: $9/month\nLegacy feature line\n"
        changed = _paid_post(
            client,
            "/v1/diff-monitor",
            {"url": "https://example.com/pricing", "previous_markdown": old_markdown},
        )
        assert changed.status_code == 200, changed.text
        changed_body = changed.json()
        assert changed_body["changed"] is True
        assert changed_body["hash_matched"] is False
        assert changed_body["previous_sha256"] == hashlib.sha256(old_markdown.encode("utf-8")).hexdigest()
        assert changed_body["previous_sha256"] != changed_body["current_sha256"]
        assert changed_body["removed_count"] >= 1
        assert changed_body["added_count"] >= 1
        assert changed_body["removed_lines"] and changed_body["added_lines"]
        assert changed_body["added_count"] == len(changed_body["added_lines"])
        assert changed_body["removed_count"] == len(changed_body["removed_lines"])
        assert changed_body["change_ratio"] < 1.0

        wrong_hash = _paid_post(
            client,
            "/v1/diff-monitor",
            {"url": "https://example.com/pricing", "previous_sha256": "0" * 64},
        )
        assert wrong_hash.status_code == 200
        wrong_body = wrong_hash.json()
        assert wrong_body["changed"] is True and wrong_body["hash_matched"] is False
        assert wrong_body["change_ratio"] == 1.0
        assert wrong_body["added_lines"] == [] and wrong_body["removed_lines"] == []

    # Stateful storage tables must stay empty for this stateless endpoint.
    import sqlite3

    with sqlite3.connect(tmp_path / "api_state.db") as conn:
        tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        assert "public_reports" in tables
        reports = conn.execute("SELECT COUNT(*) FROM public_reports").fetchone()[0]
        snapshots = (
            conn.execute("SELECT COUNT(*) FROM watches").fetchone()[0] if "watches" in tables else 0
        )
    assert reports == 0 and snapshots == 0


def test_diff_monitor_diff_bomb_caps_at_200_lines(tmp_path: Path) -> None:
    current = "\n".join(f"new line {i}" for i in range(500))
    previous = "\n".join(f"old line {i}" for i in range(500))
    diff = compute_markdown_diff(current, previous)
    assert len(diff["added_lines"]) + len(diff["removed_lines"]) <= MAX_DIFF_LINES
    assert diff["added_count"] == len(diff["added_lines"])
    assert diff["removed_count"] == len(diff["removed_lines"])
    assert diff["diff_truncated"] is True
    assert 0.0 <= diff["change_ratio"] <= 1.0
    assert compute_markdown_diff(current, previous) == diff

    many_lines_html = "<html><head><title>Long</title></head><body><h1>Long Page</h1>" + "".join(
        f"<p>Paragraph number {i} with enough words to make a distinct markdown line.</p>" for i in range(180)
    ) + "</body></html>"
    fetcher = FakeFetcher(html=many_lines_html)
    app = make_app(_settings(tmp_path), fetcher=fetcher, auditor=FakeAuditor(), renderer=FakeRenderer())
    old_snapshot = "\n".join(f"old snapshot line {i}" for i in range(250))
    with TestClient(app) as client:
        response = _paid_post(
            client,
            "/v1/diff-monitor",
            {"url": "https://example.com/long", "previous_markdown": old_snapshot},
        )
    assert response.status_code == 200, response.text
    body = response.json()
    assert len(body["added_lines"]) + len(body["removed_lines"]) <= MAX_DIFF_LINES
    assert body["added_count"] == len(body["added_lines"])
    assert body["removed_count"] == len(body["removed_lines"])
    assert body["diff_truncated"] is True
    assert body["changed"] is True


def test_diff_monitor_bounds_repetitive_100k_bomb_and_keeps_marker_prefix_lines() -> None:
    previous = "a\n" * 50_000  # exactly 100,000 characters
    current_lines = ["a"] * 4 + ["b"] + ["a"] * 49_995
    current = "\n".join(current_lines) + "\n"
    assert len(previous) == len(current) == 100_000
    started = time.perf_counter()
    diff = compute_markdown_diff(current, previous)
    elapsed = time.perf_counter() - started
    assert elapsed < 1.0, elapsed
    assert "b" in diff["added_lines"]
    assert len(diff["added_lines"]) + len(diff["removed_lines"]) <= MAX_DIFF_LINES
    assert diff["diff_truncated"] is True
    assert compute_markdown_diff(current, previous) == diff

    # Lines whose content starts with -- or ++ must not be mistaken for file headers.
    removed_marker = compute_markdown_diff("keep", "--removed")
    assert removed_marker["removed_lines"] == ["--removed"]
    assert removed_marker["added_lines"] == ["keep"]
    added_marker = compute_markdown_diff("++added\nkeep", "keep")
    assert added_marker["added_lines"] == ["++added"]
    assert added_marker["removed_lines"] == []


# ---------------------------------------------------------------------------
# LLMs Audit
# ---------------------------------------------------------------------------


def test_llms_audit_402_ssrf_and_input_validation(tmp_path: Path) -> None:
    fetcher = AuditFetcher(_rich_pages())
    app = make_app(_settings(tmp_path), fetcher=fetcher, auditor=FakeAuditor(), renderer=FakeRenderer())
    with TestClient(app) as client:
        unauth = client.post("/v1/llms-audit", json={"url": "https://example.com"})
        assert unauth.status_code == 402
        assert unauth.json()["price_sats"] == 30
        assert unauth.headers["www-authenticate"].startswith('L402 macaroon="')
        for payload in (
            {"url": "https://example.com", "extra": True},
            {"url": "https://example.com", "share": "yes"},
            {"url": "http://127.0.0.1/"},
            {"url": "http://169.254.169.254/latest"},
            {"url": f"{PUBLIC_BASE}/"},
        ):
            response = client.post("/v1/llms-audit", json=payload)
            assert response.status_code in (403, 422), (payload, response.status_code, response.text)
        assert fetcher.calls == []
        with pytest.raises(ValidationError):
            LlmsAuditRequest.model_validate({"url": "https://example.com", "share": "true"})


def test_llms_audit_perfect_score_semaphore_and_bounded_subrequests(tmp_path: Path) -> None:
    fetcher = SameOriginAuditFetcher(_rich_pages(), delay=0.02)
    app = make_app(_settings(tmp_path), fetcher=fetcher, auditor=FakeAuditor(), renderer=FakeRenderer())
    with TestClient(app) as client:
        response = _paid_post(client, "/v1/llms-audit", {"url": "https://example.com"})
    assert response.status_code == 200, response.text
    assert response.headers["x-content-trust"] == "untrusted"
    assert response.headers["cache-control"] == "no-store"
    body = response.json()
    assert body["ai_readiness_score"] == 100
    assert body["checks"].keys() == set(LLMS_CHECK_WEIGHTS)
    for name, weight in LLMS_CHECK_WEIGHTS.items():
        check = body["checks"][name]
        assert check["weight"] == weight
        assert check["passed"] is True
        assert check["score"] == weight
        assert isinstance(check["detail"], str) and check["detail"]
    assert body["recommendations"] == []
    assert sum(LLMS_CHECK_WEIGHTS.values()) == 100
    assert body["content_sha256"] == hashlib.sha256(_rich_root_html().encode("utf-8")).hexdigest()
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", body["fetched_at_utc"])
    assert body["share"] is False and body["report_id"] is None and body["report_url"] is None

    # One root fetch plus at most four same-origin discovery probes.
    assert len(fetcher.calls) == 5
    assert fetcher.calls[0] == {"url": "https://example.com", "require_html": True}
    probe_calls = fetcher.calls[1:]
    assert len(probe_calls) <= 4
    assert {call["url"] for call in probe_calls} == {
        "https://example.com/llms.txt",
        "https://example.com/robots.txt",
        "https://example.com/.well-known/agent.json",
        "https://example.com/.well-known/mcp.json",
    }
    assert all(call["require_html"] is False for call in probe_calls)
    assert all(urlsplit(call["url"]).netloc == "example.com" for call in fetcher.calls)
    assert fetcher.max_active <= 4
    assert len(fetcher.origins) == 4
    assert all(origin == "https://example.com" for _url, origin in fetcher.origins)
    assert {url for url, _origin in fetcher.origins} == {call["url"] for call in probe_calls}


def test_safefetcher_same_origin_refuses_cross_origin_redirect_before_egress(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Resolver:
        async def resolve_public_ips(self, host: str, port: int) -> list[str]:
            return ["93.184.216.34"]

    async def scenario() -> None:
        fetcher = SafeFetcher(resolver=_Resolver())  # type: ignore[arg-type]
        calls: list[str] = []

        async def fake_fetch_once(target, **kwargs):  # type: ignore[no-untyped-def]
            calls.append(target.normalized)
            if target.normalized.endswith("/start"):
                return RawResponse(
                    status=302,
                    headers={"location": "https://evil.example/steal"},
                    body=b"",
                    url=target.normalized,
                )
            return RawResponse(
                status=200,
                headers={"content-type": "text/plain"},
                body=b"ok",
                url=target.normalized,
            )

        monkeypatch.setattr(fetcher, "_fetch_once", fake_fetch_once)
        with pytest.raises(FetchError) as exc:
            await fetcher.fetch_same_origin(
                "https://example.com/start", origin="https://example.com", require_html=False
            )
        assert exc.value.details.get("reason") == "cross_origin_redirect"
        assert calls == ["https://example.com/start"]

        with pytest.raises(FetchError):
            await fetcher.fetch_same_origin(
                "https://evil.example/start", origin="https://example.com", require_html=False
            )
        assert calls == ["https://example.com/start"]

    asyncio.run(scenario())


def test_llms_audit_rejects_placeholder_llms_partial_robot_block_and_generic_json() -> None:
    result = build_llms_audit_result(
        page_url="https://example.com",
        final_url="https://example.com",
        status_code=200,
        page_headers={},
        html="<html><body>bare</body></html>",
        markdown="bare",
        word_count=1,
        title="Bare",
        resources={
            "/llms.txt": {"ok": True, "text": "Not Found - plain placeholder text that is long enough"},
            "/robots.txt": {
                "ok": True,
                "text": "User-agent: GPTBot\nDisallow: /\n\nUser-agent: ClaudeBot\nAllow: /\n",
            },
            "/.well-known/agent.json": {
                "ok": True,
                "text": json.dumps({"name": "random-package", "version": "1.0"}),
            },
            "/.well-known/mcp.json": {
                "ok": True,
                "text": json.dumps({"name": "random-package", "version": "1.0"}),
            },
        },
    )
    assert result["ai_readiness_score"] == 0
    assert result["checks"]["llms_txt"]["passed"] is False
    assert result["checks"]["robots_ai_crawlers"]["passed"] is False
    assert result["checks"]["agent_or_mcp_discovery"]["passed"] is False
    assert result["checks"]["schema_json_ld"]["passed"] is False
    assert result["checks"]["clean_markdown_extractable"]["passed"] is False
    assert result["checks"]["https_and_security_headers"]["passed"] is False


def test_llms_audit_partial_score_cross_origin_redirect_discarded(tmp_path: Path) -> None:
    pages = _rich_pages()
    pages["/llms.txt"]["url"] = "https://evil.example/llms.txt"  # cross-origin final URL is discarded
    pages["/robots.txt"]["text"] = "User-agent: GPTBot\nDisallow: /\n"
    pages.pop("/.well-known/mcp.json")
    fetcher = AuditFetcher(pages)
    app = make_app(_settings(tmp_path), fetcher=fetcher, auditor=FakeAuditor(), renderer=FakeRenderer())
    with TestClient(app) as client:
        response = _paid_post(client, "/v1/llms-audit", {"url": "https://example.com"})
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["ai_readiness_score"] == 60
    assert body["checks"]["llms_txt"]["passed"] is False
    assert body["checks"]["robots_ai_crawlers"]["passed"] is False
    assert body["checks"]["schema_json_ld"]["passed"] is True
    assert body["checks"]["clean_markdown_extractable"]["passed"] is True
    assert body["checks"]["agent_or_mcp_discovery"]["passed"] is True
    assert body["checks"]["https_and_security_headers"]["passed"] is True
    assert body["checks"]["agent_or_mcp_discovery"]["found"] == ["/.well-known/agent.json"]
    assert len(body["recommendations"]) >= 2
    assert any("robots.txt" in rec for rec in body["recommendations"])
    assert any("llms.txt" in rec for rec in body["recommendations"])


def test_llms_audit_zero_score_deterministic_and_minimal_recommendations(tmp_path: Path) -> None:
    pages = {
        "/": {
            "text": "<html><head><title>Bare</title></head><body><p>Hi</p></body></html>",
            "content_type": "text/html",
        }
    }
    fetcher = AuditFetcher(pages)
    app = make_app(_settings(tmp_path), fetcher=fetcher, auditor=FakeAuditor(), renderer=FakeRenderer())
    with TestClient(app) as client:
        first = _paid_post(client, "/v1/llms-audit", {"url": "https://example.com"})
        second = _paid_post(client, "/v1/llms-audit", {"url": "https://example.com"})
    assert first.status_code == second.status_code == 200, first.text
    one, two = first.json(), second.json()
    assert one["ai_readiness_score"] == 0
    assert all(check["passed"] is False and check["score"] == 0 for check in one["checks"].values())
    assert one["checks"].keys() == two["checks"].keys()
    assert one["ai_readiness_score"] == two["ai_readiness_score"]
    assert one["summary"] == two["summary"]
    assert one["recommendations"] == two["recommendations"]
    assert len(one["recommendations"]) >= 4
    assert any("llms.txt" in rec for rec in one["recommendations"])
    assert any("agent.json" in rec or "mcp.json" in rec for rec in one["recommendations"])
    assert one["share"] is False and one["report_id"] is None
    assert first.headers["x-content-trust"] == "untrusted"
    assert first.headers["cache-control"] == "no-store"


def test_llms_audit_share_true_creates_escaped_script_none_report(tmp_path: Path) -> None:
    pages = _rich_pages()
    hostile_target = 'https://example.com/"><script>alert(1)</script>'
    pages["/"]["url"] = hostile_target
    fetcher = AuditFetcher(pages)
    app = make_app(_settings(tmp_path), fetcher=fetcher, auditor=FakeAuditor(), renderer=FakeRenderer())
    payload = {"url": "https://example.com", "share": True}
    with TestClient(app) as client:
        response = _paid_post(client, "/v1/llms-audit", payload)
        assert response.status_code == 200, response.text
        body = response.json()
        report_id = body["report_id"]
        assert report_id and re.fullmatch(r"rpt_[A-Za-z0-9_-]{24}", report_id)
        assert len(report_id.removeprefix("rpt_")) == 24  # 144 bits of entropy
        assert body["report_url"] == f"{PUBLIC_BASE}/report/{report_id}"
        assert body["expires_at"] and body["expires_at"].endswith("Z")
        assert isinstance(body["share"], dict) and body["share"]["report_id"] == report_id
        assert body["share"]["report_url"] == body["report_url"]
        assert body["share"]["expires_at"] == body["expires_at"]
        assert response.headers["x-content-trust"] == "untrusted"
        assert response.headers["cache-control"] == "no-store"
        report = client.get(f"/report/{report_id}")
        assert report.status_code == 200, report.text
        csp = report.headers["content-security-policy"]
        assert "default-src 'none'" in csp
        assert "script-src 'none'" in csp
        assert "unsafe-inline" not in csp
        script_directives = [part.strip() for part in csp.split(";") if part.strip().startswith("script-src")]
        assert script_directives == ["script-src 'none'"]
        assert "<script" not in report.text.lower()
        assert "<script>alert(1)</script>" not in report.text
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in report.text
        assert "x-robots-tag" in report.headers
        assert report.headers["x-robots-tag"] == "noindex, nofollow"
        # Verify stored finding formatting includes the weighted checks, escaped target and headers.
        assert "llms_txt" in report.text and "https_and_security_headers" in report.text
        assert "Security headers" in report.text
        assert "strict-transport-security" in report.text


# ---------------------------------------------------------------------------
# Ecosystem: MCP, A2A, OpenAPI, discovery, UI and docs
# ---------------------------------------------------------------------------


def test_mcp_stdio_tools_rich_descriptions_and_input_schema() -> None:
    tools = asyncio.run(mcp_server.mcp.list_tools())
    by_name = {tool.name: tool for tool in tools}
    expected = {
        "structured_extract": ("25 sats", ["url", "schema"]),
        "diff_monitor": ("20 sats", ["url"]),
        "llms_audit": ("30 sats", ["url"]),
    }
    for name, (price, required) in expected.items():
        assert name in by_name, name
        tool = by_name[name]
        description = tool.description or ""
        assert len(description) >= 700, (name, len(description))
        assert "Use this when" in description
        assert price in description
        assert "Args:" in description
        assert "Failed calls cost 0 sats" in description
        schema = tool.input_schema
        assert schema.get("type") == "object"
        assert schema.get("required") == required
        properties = schema.get("properties", {})
        for prop in required:
            assert prop in properties and properties[prop].get("type") or "anyOf" in properties[prop]
            assert properties[prop].get("description")
    structured = by_name["structured_extract"].input_schema["properties"]
    assert structured["selectors"].get("description")
    assert structured["render_js"].get("description")
    diff = by_name["diff_monitor"].input_schema["properties"]
    assert "100,000" in diff["previous_markdown"]["description"]
    assert "64 lowercase hex" in diff["previous_sha256"]["description"]
    assert "share" in by_name["llms_audit"].input_schema["properties"]


def test_ecosystem_catalog_discovery_a2a_openapi_and_ui(tmp_path: Path) -> None:
    expected = {
        "/v1/structured-extract": ("structured_extract", 25, "/tools/structured-extract"),
        "/v1/diff-monitor": ("diff_monitor", 20, "/tools/diff-monitor"),
        "/v1/llms-audit": ("llms_audit", 30, "/tools/llms-audit"),
    }
    for path, (tool, price, slug) in expected.items():
        spec = ENDPOINTS_BY_PATH[path]
        assert spec.mcp_tool == tool and spec.price_sats == price
        assert path in {item.path for item in ENDPOINTS}

    fetcher = AuditFetcher(_rich_pages())
    app = make_app(_settings(tmp_path), fetcher=fetcher, auditor=FakeAuditor(), renderer=FakeRenderer())
    openapi = app.openapi()
    paths = openapi["paths"]
    for path, (_tool, price, _slug) in expected.items():
        operation = paths[path]["post"]
        assert operation["x-price-sats"] == price
        assert "L402" in operation["description"] and "always paid" in operation["description"].lower()
        assert "402" in operation["responses"]
    schemas = openapi["components"]["schemas"]
    structured_schema = schemas["StructuredExtractRequest"]
    assert structured_schema["additionalProperties"] is False
    assert "schema" in structured_schema["properties"] and "schema_" not in structured_schema["properties"]
    assert structured_schema["properties"]["schema"]["minProperties"] == 1
    assert structured_schema["properties"]["schema"]["maxProperties"] == 25
    assert structured_schema["properties"]["selectors"]["additionalProperties"]["maxLength"] == 256
    def _string_prop(prop: dict, key: str):
        if key in prop:
            return prop[key]
        for branch in prop.get("anyOf", []):
            if key in branch:
                return branch[key]
        raise AssertionError((key, prop))

    diff_props = schemas["DiffMonitorRequest"]["properties"]
    assert _string_prop(diff_props["previous_markdown"], "maxLength") == 100000
    assert _string_prop(diff_props["previous_sha256"], "maxLength") == 64
    assert _string_prop(diff_props["previous_sha256"], "pattern") == "^[0-9a-f]{64}$"
    assert schemas["LlmsAuditRequest"]["properties"]["share"]["default"] is False

    with TestClient(app) as client:
        for path, price in (
            ("/.well-known/mcp.json", 0),
            ("/.well-known/agent.json", 0),
            ("/.well-known/x402", 0),
            ("/.well-known/l402.json", 0),
            ("/pricing", 0),
            ("/openapi.json", 0),
        ):
            response = client.get(path)
            assert response.status_code == 200, path
        mcp_manifest = client.get("/.well-known/mcp.json").json()
        by_name = {tool["name"]: tool for tool in mcp_manifest["tools"]}
        for path, (tool, price, _slug) in expected.items():
            entry = by_name[tool]
            assert entry["price_sats"] == price
            assert entry["endpoint"] == f"{PUBLIC_BASE}{path}"
            assert entry["input_schema"]["properties"]["url"]["description"]
            assert entry["description"]
        agent = client.get("/.well-known/agent.json").json()
        skills = {skill["id"]: skill for skill in agent["skills"]}
        for path, (tool, price, _slug) in expected.items():
            skill = skills[tool]
            assert skill["price_sats"] == price
            example = json.loads(skill["examples"][0])
            assert example["tool"] == tool
            assert example["url"].startswith("https://example.com")
            assert len(skill["examples"]) >= 2
            if tool == "structured_extract":
                assert example["schema"]["title"] == "string"
                assert set(example["schema"].values()) <= {"string", "number", "boolean", "array", "url"}
            if tool == "llms_audit":
                assert example["share"] is False
        x402 = client.get("/.well-known/x402").json()
        assert {entry["path"]: entry["price_sats"] for entry in x402["endpoints"]}["/v1/structured-extract"] == 25
        assert {entry["path"]: entry["price_sats"] for entry in x402["endpoints"]}["/v1/diff-monitor"] == 20
        assert {entry["path"]: entry["price_sats"] for entry in x402["endpoints"]}["/v1/llms-audit"] == 30
        for name in ("llms.txt", "llms-full.txt"):
            text = client.get(f"/{name}").text
            for path, (tool, price, _slug) in expected.items():
                assert path in text and tool in text and str(price) in text, (name, path)
        sitemap = client.get("/sitemap.xml").text
        for _path, (_tool, _price, slug) in expected.items():
            assert f"{PUBLIC_BASE}{slug}" in sitemap
        models = client.get("/v1/models").json()["data"]
        model_ids = {entry["id"]: (entry["endpoint"], entry["price_sats"]) for entry in models}
        for path, (tool, price, _slug) in expected.items():
            assert model_ids[tool][1] == price and model_ids[tool][0].endswith(path)

        # A2A JSON-RPC bridge exposes the new skills, tools/list entries and 402 envelope.
        rpc_tools = client.post("/a2a", json={"jsonrpc": "2.0", "id": "t", "method": "tools/list"}).json()["result"]["tools"]
        rpc_by_name = {tool["name"]: tool for tool in rpc_tools}
        for path, (tool, price, _slug) in expected.items():
            assert tool in rpc_by_name and rpc_by_name[tool]["price_sats"] == price
            envelope = {
                "jsonrpc": "2.0",
                "id": f"new-{tool}",
                "method": "message/send",
                "params": {
                    "message": {
                        "kind": "message",
                        "role": "user",
                        "messageId": "m-new",
                        "contextId": "c-new",
                        "parts": [
                            {
                                "kind": "data",
                                "data": {
                                    "tool": tool,
                                    "url": "https://example.com",
                                    "schema": {"title": "string"},
                                },
                            }
                        ],
                    }
                },
            }
            if tool == "llms_audit":
                envelope["params"]["message"]["parts"][0]["data"] = {"tool": tool, "url": "https://example.com", "share": False}
            if tool == "diff_monitor":
                envelope["params"]["message"]["parts"][0]["data"] = {"tool": tool, "url": "https://example.com"}
            rpc = client.post("/a2a", json=envelope)
            assert rpc.status_code == 402, (tool, rpc.status_code, rpc.text)
            error = rpc.json()["error"]
            assert error["code"] == -32002 and error["data"]["price_sats"] == price

        # English, high-level UI and tool landing pages.
        from test_v122_ui_contrast_and_english import DUTCH_LEAKS

        for slug, keyword in (
            ("structured-extract", "Structured Extract"),
            ("diff-monitor", "Diff Monitor"),
            ("llms-audit", "AI-Readiness"),
        ):
            route = f"/tools/{slug}"
            page = client.get(route, headers={"Accept": "text/html"})
            assert page.status_code == 200
            text = page.text
            for needle in (
                keyword,
                "USDC on Base",
                "x402",
                "L402",
                "Lightning",
                "USD",
                "EUR",
                "$0.002",
                "$0.05",
                "€0.002",
                "€0.04",
                "POST /v1/",
                "always paid" if slug != "llms-audit" else "Always paid",
            ):
                assert needle in text or needle.lower() in text.lower(), (slug, needle)
            csp = page.headers["content-security-policy"]
            assert "default-src 'none'" in csp and "unsafe-inline" not in csp
        app_page = client.get("/app", headers={"Accept": "text/html"}).text
        playground = client.get("/playground", headers={"Accept": "text/html"}).text
        for label in (
            "Structured Extract",
            "Diff Monitor",
            "AI-Readiness",
            "POST /v1/structured-extract",
            "POST /v1/diff-monitor",
            "POST /v1/llms-audit",
            "/tools/structured-extract",
            "/tools/diff-monitor",
            "/tools/llms-audit",
            "USDC on Base (x402)",
            "Lightning L402",
        ):
            assert label in app_page, ("app", label)
        for label in (
            "Structured Extract",
            "Diff Monitor",
            "LLMs Audit",
            "POST /v1/structured-extract",
            "POST /v1/diff-monitor",
            "POST /v1/llms-audit",
            "/tools/structured-extract",
            "/tools/diff-monitor",
            "/tools/llms-audit",
            "USDC on Base (x402)",
            "Bitcoin Lightning (L402)",
        ):
            assert label in playground, ("playground", label)
        for page_name, html in (("app", app_page), ("playground", playground)):
            visible = BeautifulSoup(html, "html.parser")
            for tag in visible(["script", "style"]):
                tag.decompose()
            lowered = re.sub(r"\s+", " ", visible.get_text(" ")).lower()
            for leak in DUTCH_LEAKS:
                assert leak not in lowered, (page_name, leak)

    # Static documentation, manifests and verification script stay in sync.
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert len(readme.splitlines()) < 200
    for needle in ("structured-extract", "diff-monitor", "llms-audit", "25", "20", "30", "USDC on Base"):
        assert needle in readme
    for name in ("CHANGELOG.md", "SECURITY.md", "THREAT_MODEL.md", "llms.txt", "llms-full.txt", "docs/index.html"):
        text = (ROOT / name).read_text(encoding="utf-8")
        for needle in ("structured-extract", "diff-monitor", "llms-audit"):
            assert needle in text, (name, needle)
    verify = (ROOT / "scripts/verify_live.py").read_text(encoding="utf-8")
    for needle in (
        '"/v1/structured-extract"',
        '"/v1/diff-monitor"',
        '"/v1/llms-audit"',
        '"previous_markdown"',
        '"share": False',
    ):
        assert needle in verify, needle


def test_new_tool_pages_and_app_section_pass_chromium_contrast_and_english(tmp_path: Path) -> None:
    from playwright.sync_api import sync_playwright
    from test_v122_ui_contrast_and_english import DUTCH_LEAKS, _launch_chromium

    fetcher = AuditFetcher(_rich_pages())
    app = make_app(_settings(tmp_path), fetcher=fetcher, auditor=FakeAuditor(), renderer=FakeRenderer())
    pages: dict[str, str] = {}
    with TestClient(app) as client:
        for path in ("/tools/structured-extract", "/tools/diff-monitor", "/tools/llms-audit", "/app", "/playground"):
            response = client.get(path, headers={"Accept": "text/html"})
            assert response.status_code == 200, path
            pages[path] = response.text
    failures: list[str] = []
    with sync_playwright() as playwright:
        browser = _launch_chromium(playwright)
        context = browser.new_context(viewport={"width": 1280, "height": 1800})
        blocked_external: list[str] = []

        def _route(route) -> None:  # type: ignore[no-untyped-def]
            url = route.request.url
            if url.startswith("http://") or url.startswith("https://"):
                blocked_external.append(url)
            route.abort()

        context.route("**/*", _route)
        for path, html in pages.items():
            page = context.new_page()
            page.set_content(html, wait_until="domcontentloaded")
            page.wait_for_timeout(120)
            body_text = re.sub(r"\s+", " ", page.inner_text("body")).lower()
            for leak in DUTCH_LEAKS:
                if leak in body_text:
                    failures.append(f"{path}: Dutch leak {leak!r}")
            result = page.evaluate(
                """() => {
                    function parseColor(value) {
                        const match = /rgba?\\(([^)]+)\\)/.exec(value || '');
                        if (!match) return null;
                        const parts = match[1].split(/[\\s,\\/]+/).filter(Boolean).map(Number);
                        if (parts.length < 3 || parts.slice(0, 3).some((n) => !Number.isFinite(n))) return null;
                        return { r: parts[0], g: parts[1], b: parts[2], a: parts.length > 3 ? parts[3] : 1 };
                    }
                    function effectiveBackground(el) {
                        let node = el;
                        while (node) {
                            const style = getComputedStyle(node);
                            const color = parseColor(style.backgroundColor);
                            if (color && color.a > 0.01) return { color: color, source: node.tagName };
                            node = node.parentElement;
                        }
                        return { color: { r: 255, g: 255, b: 255, a: 1 }, source: 'canvas' };
                    }
                    function luminance(color) {
                        const channel = (v) => {
                            const x = v / 255;
                            return x <= 0.03928 ? x / 12.92 : Math.pow((x + 0.055) / 1.055, 2.4);
                        };
                        return 0.2126 * channel(color.r) + 0.7152 * channel(color.g) + 0.0722 * channel(color.b);
                    }
                    function contrast(a, b) {
                        const l1 = luminance(a), l2 = luminance(b);
                        return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
                    }
                    const bad = [];
                    let checked = 0;
                    for (const el of document.querySelectorAll('body, body *')) {
                        if (!(el instanceof HTMLElement)) continue;
                        const text = (el.innerText || '').trim();
                        if (!text) continue;
                        const style = getComputedStyle(el);
                        if (style.display === 'none' || style.visibility === 'hidden' || Number(style.opacity) <= 0.01) continue;
                        const rect = el.getBoundingClientRect();
                        if (rect.width <= 0 || rect.height <= 0) continue;
                        checked += 1;
                        const fg = parseColor(style.color);
                        if (!fg) { bad.push({ tag: el.tagName, text: text.slice(0, 80), reason: 'color' }); continue; }
                        const bg = effectiveBackground(el).color;
                        const ratio = contrast(fg, bg);
                        if (ratio < 4.5) {
                            bad.push({ tag: el.tagName, text: text.slice(0, 90), ratio: Math.round(ratio * 100) / 100 });
                        }
                    }
                    return { checked: checked, failures: bad };
                }"""
            )
            if result["checked"] < 5:
                failures.append(f"{path}: only {result['checked']} visible text elements checked")
            for failure in result["failures"]:
                failures.append(f"{path}: {failure}")
            page.close()
        browser.close()
    assert not blocked_external
    assert not failures, "\n".join(failures[:40])

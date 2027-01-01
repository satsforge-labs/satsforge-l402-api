"""Regression coverage for v1.2.2 Google SEO and AI-agent discovery."""

from __future__ import annotations

import base64
import hashlib
import html
import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from bs4 import BeautifulSoup
from fastapi.testclient import TestClient

from app.catalog import ENDPOINTS, FREE_ROUTE_SPECS
from app.discovery import FREE_LIGHT_PATHS
from app.seo import OG_CARD_PATH, SEO_ROUTES, TOOL_SLUGS
from app.x402 import usdc_base_amount
from test_suite import (
    PUBLIC_BASE,
    FakeAuditor,
    FakeFetcher,
    FakeRenderer,
    make_app,
    make_settings,
)

ROOT = Path(__file__).resolve().parent.parent
PUBLIC_PAGES = {
    "/",
    "/app",
    "/playground",
    "/topup",
    "/pricing",
    "/about",
    "/contact",
    "/economics",
    "/legal",
    "/privacy",
    "/terms",
    "/status",
    "/docs",
    "/changelog",
    "/proofs",
    *[f"/tools/{slug}" for slug in TOOL_SLUGS],
}
CRAWLER_AGENTS = (
    "Googlebot",
    "Bingbot",
    "OAI-SearchBot",
    "ChatGPT-User",
    "ClaudeBot",
    "Claude-Web",
    "PerplexityBot",
    "Google-Extended",
    "Applebot-Extended",
)
PAID_PATHS = tuple(spec.path for spec in ENDPOINTS)
FREE_PATHS = tuple(spec.path for spec in FREE_ROUTE_SPECS)


def _client(tmp_path: Path, **overrides: Any) -> TestClient:
    settings = make_settings(tmp_path, **overrides)
    return TestClient(
        make_app(
            settings,
            fetcher=FakeFetcher(),
            auditor=FakeAuditor(),
            renderer=FakeRenderer(),
        )
    )


def _script_blocks(markup: str) -> list[tuple[str, str]]:
    return re.findall(r"<script([^>]*)>(.*?)</script>", markup, re.DOTALL | re.IGNORECASE)


def _csp_hashes(csp: str, directive: str) -> list[str]:
    part = next(piece.strip() for piece in csp.split(";") if piece.strip().startswith(directive))
    return re.findall(r"'sha256-([A-Za-z0-9+/=]+)'", part)


def test_public_pages_have_unique_metadata_jsonld_and_hashed_csp(tmp_path: Path) -> None:
    assert set(SEO_ROUTES) == PUBLIC_PAGES
    titles: set[str] = set()
    descriptions: set[str] = set()
    with _client(tmp_path) as client:
        for path in sorted(PUBLIC_PAGES):
            response = client.get(path, headers={"Accept": "text/html"})
            assert response.status_code == 200, path
            body = response.text
            soup = BeautifulSoup(body, "html.parser")
            title = soup.find("title").get_text()
            description = soup.find("meta", attrs={"name": "description"})["content"]
            assert title not in titles, path
            assert description not in descriptions, path
            titles.add(title)
            descriptions.add(description)
            canonical = f"{PUBLIC_BASE}/" if path == "/" else f"{PUBLIC_BASE}{path}"
            assert soup.find("link", rel="canonical")["href"] == canonical, path
            robots = soup.find("meta", attrs={"name": "robots"})["content"]
            assert robots.startswith("index, follow"), path
            assert soup.find("meta", attrs={"property": "og:title"})["content"] == title
            assert soup.find("meta", attrs={"property": "og:description"})["content"] == description
            assert soup.find("meta", attrs={"property": "og:url"})["content"] == canonical
            assert soup.find("meta", attrs={"property": "og:type"})["content"] in {"website", "article"}
            assert soup.find("meta", attrs={"property": "og:image"})["content"] == f"{PUBLIC_BASE}{OG_CARD_PATH}"
            assert soup.find("meta", attrs={"name": "twitter:card"})["content"] == "summary_large_image"

            payloads: list[dict[str, Any]] = []
            for attrs, payload in _script_blocks(body):
                if 'type="application/ld+json"' in attrs:
                    parsed = json.loads(payload)
                    assert parsed["@context"] == "https://schema.org"
                    payloads.append(parsed)
            types = {item["@type"] for item in payloads}
            assert {"WebAPI", "SoftwareApplication", "BreadcrumbList"} <= types, (path, types)
            if path in {"/", "/pricing"}:
                assert "FAQPage" in types, (path, types)
            if path != "/":
                crumbs = soup.find_all("nav", attrs={"aria-label": "Breadcrumb"})
                assert len(crumbs) == 1 and crumbs[0].find("a"), path

            lowered = body.lower()
            for forbidden in ("https://fonts.", "cdn.jsdelivr", "google-analytics", "googletagmanager", "<script src", "javascript:"):
                assert forbidden not in lowered, (path, forbidden)
            assert not re.search(r"\son[a-z]+\s*=", body, re.IGNORECASE), path
            csp = response.headers["content-security-policy"]
            assert csp.startswith("default-src 'none'"), path
            scripts = _script_blocks(body)
            assert scripts, path
            expected = [
                base64.b64encode(hashlib.sha256(payload.encode("utf-8")).digest()).decode("ascii")
                for _attrs, payload in scripts
            ]
            assert _csp_hashes(csp, "script-src") == expected, path
            assert "'unsafe-inline'" not in csp, path
    assert len(titles) == len(PUBLIC_PAGES) and len(descriptions) == len(PUBLIC_PAGES)


def test_google_site_verification_is_optional_escaped_and_homepage_only(tmp_path: Path) -> None:
    with _client(tmp_path / "default") as client:
        default_home = client.get("/", headers={"Accept": "text/html"}).text
        assert 'name="google-site-verification"' not in default_home

    token = 'verify"><script>alert(1)</script>&amp'
    with _client(tmp_path / "token", google_site_verification=f"  {token}  ") as client:
        home = client.get("/", headers={"Accept": "text/html"}).text
        assert f'<meta name="google-site-verification" content="{html.escape(token, quote=True)}">' in home
        assert '"><script>alert(1)' not in home
        for path in ("/pricing", "/docs", "/tools/js-web-scraper"):
            page = client.get(path, headers={"Accept": "text/html"}).text
            assert 'name="google-site-verification"' not in page, path


def test_report_and_error_pages_are_noindex(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor(), renderer=FakeRenderer())
    report_id = "rpt_0123456789abcdef"
    report = {
        "report_id": report_id,
        "kind": "site_report",
        "title": "Proof report",
        "target": "https://example.com",
        "score": 85,
        "summary": "Summary",
        "content_sha256": "a" * 64,
        "fetched_at_utc": "2026-12-28T00:00:00Z",
        "expires_at": "2027-01-04T00:00:00Z",
        "report_url": f"{PUBLIC_BASE}/report/{report_id}",
        "findings": [],
        "security_headers": {},
    }
    with TestClient(app) as client:
        assert app.state.store.store_public_report(report) is True
        page = client.get(f"/report/{report_id}")
        missing = client.get("/report/rpt_ffffffffffffffff")
        error = client.get("/does-not-exist", headers={"Accept": "text/html"})
        unknown_tool = client.get("/tools/not-a-tool", headers={"Accept": "text/html"})
    assert page.status_code == 200
    assert page.headers["x-robots-tag"] == "noindex, nofollow"
    page_soup = BeautifulSoup(page.text, "html.parser")
    assert page_soup.find("meta", attrs={"name": "robots"})["content"] == "noindex, nofollow"
    assert missing.status_code == 404
    assert missing.headers["x-robots-tag"] == "noindex, nofollow"
    missing_soup = BeautifulSoup(missing.text, "html.parser")
    assert missing_soup.find("meta", attrs={"name": "robots"})["content"] == "noindex, nofollow"
    for response in (error, unknown_tool):
        assert response.status_code == 404
        assert response.headers["x-robots-tag"] == "noindex, nofollow"
        if response.headers.get("content-type", "").startswith("text/html"):
            soup = BeautifulSoup(response.text, "html.parser")
            assert soup.find("meta", attrs={"name": "robots"})["content"] == "noindex, nofollow"


def test_robots_txt_allows_ai_agents_and_blocks_report_and_internal_paths(tmp_path: Path) -> None:
    with _client(tmp_path) as client:
        robots = client.get("/robots.txt")
    assert robots.status_code == 200 and robots.headers["content-type"].startswith("text/plain")
    text = robots.text
    blocks = [block for block in text.split("\n\n") if block.strip()]
    for agent in CRAWLER_AGENTS:
        block = next(item for item in blocks if item.startswith(f"User-agent: {agent}\n"))
        for allowed in ("/", "/docs", "/tools/*", "/llms.txt", "/llms-full.txt", "/openapi.json", "/.well-known/*"):
            assert f"Allow: {allowed}" in block, (agent, allowed)
        for denied in ("/report/", "/v1/", "/hook/", "/topup/status"):
            assert f"Disallow: {denied}" in block, (agent, denied)
    assert f"Sitemap: {PUBLIC_BASE}/sitemap.xml" in text
    assert "localhost" not in text and "127.0.0.1" not in text


def test_sitemap_lists_public_pages_tools_and_discovery_documents(tmp_path: Path) -> None:
    namespace = {"s": "http://www.sitemaps.org/schemas/sitemap/0.9"}
    with _client(tmp_path) as client:
        response = client.get("/sitemap.xml")
    assert response.status_code == 200 and response.headers["content-type"].startswith("application/xml")
    root = ET.fromstring(response.text)
    rows = root.findall("s:url", namespace)
    locs = {row.findtext("s:loc", namespaces=namespace) for row in rows}
    expected = set(PUBLIC_PAGES) | {"/llms.txt", "/llms-full.txt", "/openapi.json"}
    assert {f"{PUBLIC_BASE}{path}" for path in expected} <= locs
    assert len(locs) == len(rows)
    assert all("/report/" not in (loc or "") for loc in locs)
    for row in rows:
        assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", row.findtext("s:lastmod", namespaces=namespace) or "")
        priority = float(row.findtext("s:priority", namespaces=namespace) or "-1")
        assert 0.0 <= priority <= 1.0


def test_homepage_get_and_head_send_discovery_link_headers(tmp_path: Path) -> None:
    expected = {
        (f"{PUBLIC_BASE}/llms.txt", "alternate", "text/plain"),
        (f"{PUBLIC_BASE}/openapi.json", "service-desc", "application/openapi+json"),
        (f"{PUBLIC_BASE}/.well-known/mcp.json", "describedby", "application/json"),
        (f"{PUBLIC_BASE}/.well-known/agent.json", "describedby", "application/json"),
        (f"{PUBLIC_BASE}/.well-known/x402", "payment", "application/json"),
    }
    with _client(tmp_path) as client:
        responses = (
            client.get("/"),
            client.get("/", headers={"Accept": "text/html"}),
            client.head("/"),
            client.head("/", headers={"Accept": "text/html"}),
        )
    for response in responses:
        assert response.status_code == 200
        links = {
            (url, rel, media)
            for url, rel, media in re.findall(r'<([^>]+)>;\s*rel="([^"]+)";\s*type="([^"]+)"', response.headers["link"])
        }
        assert links == expected


def test_agent_discovery_documents_cover_prices_free_endpoints_vouchers_and_remote_mcp(tmp_path: Path) -> None:
    x402_address = "0x" + "ab" * 20
    with _client(tmp_path, x402_receiving_address=x402_address) as client:
        llms = client.get("/llms.txt").text
        llms_full = client.get("/llms-full.txt").text
        agent = client.get("/.well-known/agent.json").json()
        manifest = client.get("/.well-known/mcp.json").json()
        server_card = client.get("/.well-known/mcp/server-card.json").json()
        payment = client.get("/.well-known/x402").json()
    settings = make_settings(tmp_path)
    expected_usdc = {
        spec.path: usdc_base_amount(spec.price_sats, settings.fallback_btc_usd_rate)
        for spec in ENDPOINTS
    }
    agent_text = json.dumps(agent)
    manifest_text = json.dumps(manifest)
    server_text = json.dumps(server_card)
    for label, text in (
        ("llms", llms),
        ("llms-full", llms_full),
        ("agent", agent_text),
        ("mcp.json", manifest_text),
        ("server-card", server_text),
    ):
        for path in PAID_PATHS:
            assert path in text, (label, path)
        for path in FREE_LIGHT_PATHS + FREE_PATHS:
            assert path in text, (label, path)
        for needle in ("USDC", "Base", "standard", "deep", "POST /mcp"):
            assert needle in text, (label, needle)
    for path in FREE_PATHS:
        for text in (llms, llms_full):
            assert f"- POST {path}: 0" in text, path
        assert f"- POST {path}: 0" in (ROOT / "llms.txt").read_text(encoding="utf-8")
        assert f"- POST {path}: 0" in (ROOT / "llms-full.txt").read_text(encoding="utf-8")
    for label, items in (
        ("agent", agent["free_tools"]),
        ("mcp", manifest["free_tools"]),
        ("server-card", server_card["free_tools"]),
    ):
        free_prices = {item["endpoint"].removeprefix(PUBLIC_BASE): item["price_sats"] for item in items}
        assert all(free_prices[path] == 0 for path in FREE_PATHS), label
    assert {item["path"]: item["price_sats"] for item in payment["free_routes"]} == {
        spec.path: spec.price_sats for spec in FREE_ROUTE_SPECS
    }

    assert payment["x402"]["enabled"] is True
    assert payment["x402"]["network"] == "eip155:8453"
    assert payment["x402"]["asset"].startswith("0x833589")
    assert payment["x402"]["accepts"]
    assert payment["x402"]["remote_mcp"]["path"] == "/mcp"
    assert payment["x402"]["remote_mcp"]["method"] == "POST"
    assert set(payment["x402"]["fix_voucher_tiers"]) == {"standard", "deep"}
    assert set(payment["x402"]["free_light_endpoints"]) == set(FREE_LIGHT_PATHS)
    assert {entry["path"]: entry["price_sats"] for entry in payment["endpoints"]} == {
        spec.path: spec.price_sats for spec in ENDPOINTS
    }
    assert {entry["path"]: entry["price_usdc_base"] for entry in payment["x402"]["prices"]} == expected_usdc

    assert agent["remote_mcp"]["path"] == "/mcp"
    assert set(agent["fix_voucher_tiers"]) == {"standard", "deep"}
    assert {skill["endpoint"].removeprefix(PUBLIC_BASE): skill["price_usdc_base"] for skill in agent["skills"]} == expected_usdc
    assert agent["pricing"]["prices_usdc_base"] == expected_usdc

    assert manifest["remote"]["method"] == "POST" and manifest["remote"]["url"].endswith("/mcp")
    assert set(manifest["fix_voucher_tiers"]) == {"standard", "deep"}
    assert {tool["endpoint"].removeprefix(PUBLIC_BASE): tool["price_usdc_base"] for tool in manifest["tools"]} == expected_usdc
    assert manifest["payment"]["x402"]["enabled"] is True
    assert manifest["payment"]["x402"]["prices_usdc_base"] == expected_usdc
    assert server_card["remote"]["url"].endswith("/mcp")
    assert server_card["pricing"]["prices_usdc_base"] == expected_usdc
    assert server_card["x402"]["prices_usdc_base"] == expected_usdc

    for name in ("llms.txt", "llms-full.txt"):
        text = (ROOT / name).read_text(encoding="utf-8")
        for path in PAID_PATHS:
            assert path in text, (name, path)
        for path in FREE_LIGHT_PATHS + FREE_PATHS:
            assert path in text, (name, path)
        assert "/v1/escrow/status" not in text, name
        for needle in ("USDC", "Base", "eip155:8453", "standard", "deep", "POST /mcp", "GOOGLE_SITE_VERIFICATION"):
            assert needle in text, (name, needle)

    for name in ("README.md", "CHANGELOG.md", "SECURITY.md", "THREAT_MODEL.md", "PRIVACY.md", ".env.example"):
        assert "GOOGLE_SITE_VERIFICATION" in (ROOT / name).read_text(encoding="utf-8"), name

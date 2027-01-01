"""Extreme SEO, Rich Results and tool landing page tests (Extra Fase 3C)."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest
from bs4 import BeautifulSoup
from fastapi.testclient import TestClient

from app.discovery import SITEMAP_PATHS
from app.seo import OG_CARD_PATH, SEO_ROUTES, TOOL_SLUGS
from test_suite import (
    PUBLIC_BASE,
    FakeAuditor,
    FakeFetcher,
    FakeRenderer,
    make_app,
    make_settings,
)

PUBLIC_HTML_ROUTES = sorted(SEO_ROUTES.keys())
FAQ_ROUTES = ("/", "/app", "/pricing", "/proofs", "/topup")
TOOL_ROUTES = [f"/tools/{slug}" for slug in TOOL_SLUGS]


def _client(tmp_path: Path) -> TestClient:
    settings = make_settings(tmp_path)
    return TestClient(
        make_app(
            settings,
            fetcher=FakeFetcher(),
            auditor=FakeAuditor(),
            renderer=FakeRenderer(),
        )
    )


def _script_blocks(html: str) -> list[tuple[str, str]]:
    return re.findall(r"<script([^>]*)>(.*?)</script>", html, re.DOTALL | re.IGNORECASE)


def _csp_script_hashes(csp: str) -> list[str]:
    part = next(
        piece.strip() for piece in csp.split(";") if piece.strip().startswith("script-src")
    )
    return re.findall(r"'sha256-([A-Za-z0-9+/=]+)'", part)


def test_all_public_html_routes_have_unique_metadata_jsonld_and_exact_csp(tmp_path: Path) -> None:
    titles: set[str] = set()
    descriptions: set[str] = set()
    with _client(tmp_path) as client:
        for path in PUBLIC_HTML_ROUTES:
            response = client.get(path, headers={"Accept": "text/html"})
            assert response.status_code == 200, path
            assert response.headers["content-type"].startswith("text/html"), path
            html = response.text
            soup = BeautifulSoup(html, "html.parser")

            titles_here = soup.head.find_all("title", recursive=False) if soup.head else []
            assert len(titles_here) == 1, path
            title = titles_here[0].get_text()
            assert 40 <= len(title) <= 100, (path, len(title), title)
            assert "USDC" in title or "Dual-Rail" in title, (path, title)
            assert title not in titles, f"duplicate title on {path}"
            titles.add(title)

            descriptions_here = [
                tag
                for tag in soup.find_all("meta")
                if (tag.get("name") or "").lower() == "description"
            ]
            assert len(descriptions_here) == 1, path
            description = descriptions_here[0].get("content", "")
            assert 120 <= len(description) <= 280, (path, len(description), description)
            assert ("USDC" in description or "Dual-Rail" in description or "dual-rail" in description), (path, description)
            assert description not in descriptions, f"duplicate description on {path}"
            descriptions.add(description)

            canonical = [
                tag
                for tag in soup.find_all("link")
                if "canonical" in (tag.get("rel") or [])
            ]
            assert len(canonical) == 1, path
            expected_canonical = f"{PUBLIC_BASE}/" if path == "/" else f"{PUBLIC_BASE}{path}"
            assert canonical[0].get("href") == expected_canonical, path
            # No extra stylesheet/preconnect/external link tags.
            assert len(soup.find_all("link")) == 1, path

            robots = [
                tag
                for tag in soup.find_all("meta")
                if (tag.get("name") or "").lower() == "robots"
            ]
            assert len(robots) == 1, path
            assert (
                robots[0].get("content")
                == "index, follow, max-snippet:-1, max-image-preview:large"
            ), path

            meta_props = {
                tag.get("property"): tag.get("content")
                for tag in soup.find_all("meta")
                if tag.get("property")
            }
            for prop in (
                "og:title",
                "og:description",
                "og:type",
                "og:url",
                "og:site_name",
                "og:image",
            ):
                assert meta_props.get(prop), (path, prop)
            assert meta_props["og:title"] == title, path
            assert meta_props["og:description"] == description, path
            assert meta_props["og:url"] == expected_canonical, path
            assert meta_props["og:image"] == f"{PUBLIC_BASE}{OG_CARD_PATH}", path

            meta_names = {
                tag.get("name"): tag.get("content")
                for tag in soup.find_all("meta")
                if tag.get("name")
            }
            assert meta_names.get("twitter:card") == "summary_large_image", path
            assert meta_names.get("twitter:title") == title, path
            assert meta_names.get("twitter:description") == description, path
            assert meta_names.get("twitter:image") == f"{PUBLIC_BASE}{OG_CARD_PATH}", path

            h1s = soup.find_all("h1")
            assert len(h1s) == 1 and h1s[0].get_text(strip=True), path
            assert soup.find_all("h2"), path
            images = soup.find_all("img") + soup.find_all("svg")
            for image in images:
                assert image.get("alt") or image.get("aria-label") or image.find("title"), path
            breadcrumbs = soup.find_all("nav", attrs={"aria-label": "Breadcrumb"})
            assert len(breadcrumbs) == 1, path
            assert breadcrumbs[0].find_all("a"), path
            anchors = [a for a in soup.find_all("a") if a.get("href")]
            assert any(a.get("href") == f"{PUBLIC_BASE}/app" for a in anchors), path
            for anchor in anchors:
                href = anchor.get("href", "")
                assert not href.lower().startswith("javascript:"), (path, href)
                assert anchor.get_text(strip=True), (path, href)

            lower_html = html.lower()
            assert not re.search(r"\son[a-z]+\s*=", html, re.IGNORECASE), path
            assert "javascript:" not in lower_html, path
            for forbidden in (
                "https://fonts.",
                "cdn.jsdelivr",
                "google-analytics",
                "googletagmanager",
                "facebook.net",
                "//cdn",
                "<script src",
                "<iframe",
                "rel=\"stylesheet\"",
            ):
                assert forbidden not in lower_html, (path, forbidden)

            blocks = _script_blocks(html)
            assert blocks, path
            ld_docs: list[dict[str, Any]] = []
            for attrs, payload in blocks:
                if 'type="application/ld+json"' in attrs:
                    assert "application/ld+json" in attrs
                    parsed = json.loads(payload)
                    assert isinstance(parsed, dict), path
                    assert parsed.get("@context") == "https://schema.org", path
                    ld_docs.append(parsed)
            types = [doc["@type"] for doc in ld_docs]
            for required_type in (
                "WebAPI",
                "SoftwareApplication",
                "HowTo",
                "BreadcrumbList",
                "Organization",
            ):
                assert required_type in types, (path, required_type, types)
            if path in FAQ_ROUTES or path in TOOL_ROUTES:
                assert "FAQPage" in types, (path, types)
            for doc in ld_docs:
                if doc["@type"] == "FAQPage":
                    assert len(doc["mainEntity"]) >= 4, path
                    for question in doc["mainEntity"]:
                        assert question["@type"] == "Question"
                        assert question["name"].strip()
                        assert question["acceptedAnswer"]["@type"] == "Answer"
                        assert question["acceptedAnswer"]["text"].strip()
                if doc["@type"] == "HowTo":
                    assert len(doc["step"]) == 3, path
                    assert [step["position"] for step in doc["step"]] == [1, 2, 3]
                    for step in doc["step"]:
                        assert step["@type"] == "HowToStep"
                if doc["@type"] == "BreadcrumbList":
                    items = doc["itemListElement"]
                    assert items and items[0]["name"] == "Home"
                    assert [item["position"] for item in items] == list(
                        range(1, len(items) + 1)
                    )
                if doc["@type"] == "Organization":
                    assert doc["name"] == "SatFetch Labs"
                if doc["@type"] == "SoftwareApplication":
                    offers = doc["offers"]
                    assert isinstance(offers, list) and offers
                    assert all(offer["@type"] == "Offer" for offer in offers)
                    currencies = {offer["priceCurrency"] for offer in offers}
                    assert {"USD", "BTC"} <= currencies
                    free = [
                        offer
                        for offer in offers
                        if str(offer.get("price")) == "0"
                    ]
                    assert free, path
                    assert {"USD", "BTC"} <= {offer["priceCurrency"] for offer in free}
                    assert any(
                        offer["priceCurrency"] == "USD" and float(offer["price"]) > 0
                        for offer in offers
                    )
                    assert any(
                        offer["priceCurrency"] == "BTC" and float(offer["price"]) > 0
                        for offer in offers
                    )

            # CSP must exactly hash every script block, JSON-LD included.
            csp = response.headers["content-security-policy"]
            assert csp.startswith("default-src 'none'"), path
            script_src = next(
                piece.strip()
                for piece in csp.split(";")
                if piece.strip().startswith("script-src")
            )
            assert "'unsafe-inline'" not in script_src, path
            assert "'self'" not in script_src, path
            expected_hashes = [
                base64.b64encode(hashlib.sha256(payload.encode("utf-8")).digest()).decode("ascii")
                for _attrs, payload in blocks
            ]
            assert _csp_script_hashes(csp) == expected_hashes, path

    assert len(titles) == len(PUBLIC_HTML_ROUTES)
    assert len(descriptions) == len(PUBLIC_HTML_ROUTES)


def test_every_public_page_url_has_a_route(tmp_path: Path) -> None:
    assert set(PUBLIC_HTML_ROUTES) == {
        "/",
        "/app",
        "/playground",
        "/topup",
        "/pricing",
        "/about",
        "/economics",
        "/terms",
        "/privacy",
        "/legal",
        "/contact",
        "/status",
        "/docs",
        "/changelog",
        "/proofs",
        *TOOL_ROUTES,
    }
    assert len(TOOL_ROUTES) == 10


def test_sitemap_covers_every_public_page_with_valid_metadata(tmp_path: Path) -> None:
    namespace = {"s": "http://www.sitemaps.org/schemas/sitemap/0.9"}
    with _client(tmp_path) as client:
        response = client.get("/sitemap.xml")
        assert response.status_code == 200
        assert response.headers["content-type"].startswith("application/xml")
        root = ET.fromstring(response.text)
        rows = root.findall("s:url", namespace)
        locs = [row.findtext("s:loc", namespaces=namespace) for row in rows]
        expected_paths = list(SITEMAP_PATHS)
        assert locs == [f"{PUBLIC_BASE}{path}" for path in expected_paths]
        for path in PUBLIC_HTML_ROUTES:
            assert f"{PUBLIC_BASE}{path}" in locs, path
        assert len(locs) == len(set(locs))
        for row in rows:
            lastmod = row.findtext("s:lastmod", namespaces=namespace)
            assert lastmod, row.findtext("s:loc", namespaces=namespace)
            assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", lastmod)
            parsed = datetime.fromisoformat(lastmod.replace("Z", "+00:00"))
            assert parsed.tzinfo == timezone.utc
            changefreq = row.findtext("s:changefreq", namespaces=namespace)
            assert changefreq in {"always", "hourly", "daily", "weekly", "monthly", "yearly", "never"}
            priority = row.findtext("s:priority", namespaces=namespace)
            assert priority is not None
            value = float(priority)
            assert 0.0 <= value <= 1.0


def test_robots_txt_allows_search_and_ai_crawlers_and_blocks_private_paths(tmp_path: Path) -> None:
    with _client(tmp_path) as client:
        robots = client.get("/robots.txt")
        assert robots.status_code == 200
        assert robots.headers["content-type"].startswith("text/plain")
        text = robots.text
    blocks = [block for block in text.split("\n\n") if block.strip()]
    for agent in ("Googlebot", "Bingbot", "OAI-SearchBot", "ClaudeBot", "PerplexityBot"):
        block = next(item for item in blocks if item.startswith(f"User-agent: {agent}\n"))
        assert "Allow: /llms.txt" in block, agent
        assert "Allow: /sitemap.xml" in block, agent
        for public_path in (
            "/",
            "/app",
            "/playground",
            "/topup",
            "/pricing",
            "/about",
            "/economics",
            "/terms",
            "/privacy",
            "/legal",
            "/contact",
            "/changelog",
            "/proofs",
            "/tools/",
            *TOOL_ROUTES,
        ):
            assert f"Allow: {public_path}" in block, (agent, public_path)
        for private_path in ("/hook/", "/v1/", "/topup/status"):
            assert f"Disallow: {private_path}" in block, (agent, private_path)
    assert f"Sitemap: {PUBLIC_BASE}/sitemap.xml" in text
    assert "localhost" not in text and "127.0.0.1" not in text


def test_og_card_and_noindex_headers(tmp_path: Path) -> None:
    with _client(tmp_path) as client:
        card = client.get(OG_CARD_PATH)
        head = client.head(OG_CARD_PATH)
        assert card.status_code == 200 and head.status_code == 200 and head.content == b""
        assert card.headers["content-type"].startswith("image/svg+xml")
        svg = card.text
        assert 'width="1200"' in svg and 'height="630"' in svg
        assert 'viewBox="0 0 1200 630"' in svg
        assert "<script" not in svg.lower()
        assert "href=" not in svg.lower()
        assert "url(http" not in svg.lower() and "url(https" not in svg.lower()
        assert "url(//" not in svg.lower()
        stripped = svg.replace('xmlns="http://www.w3.org/2000/svg"', "")
        assert "http://" not in stripped and "https://" not in stripped

        for path in ("/v1/marketplace/tools", "/v1/topup", "/hook/does-not-exist", "/does-not-exist"):
            response = client.get(path)
            assert response.headers.get("x-robots-tag") == "noindex, nofollow", (path, response.status_code)
        unknown_tool = client.get("/tools/not-a-tool")
        assert unknown_tool.status_code == 404
        assert unknown_tool.headers.get("x-robots-tag") == "noindex, nofollow"


def test_visible_faq_matches_jsonld_faq_and_tool_examples_are_valid(tmp_path: Path) -> None:
    from app.catalog import ENDPOINTS_BY_PATH
    from app.request_validation import prevalidate_paid_request
    from app.seo import FAQ_BY_PATH, TOOL_PAGES, faq_ld

    settings = make_settings(tmp_path)
    for path in FAQ_ROUTES:
        faq = faq_ld(settings, path)
        assert faq is not None
        assert [item["name"] for item in faq["mainEntity"]] == [
            question for question, _answer in FAQ_BY_PATH[path]
        ], path
    for slug, page in TOOL_PAGES.items():
        spec = ENDPOINTS_BY_PATH[page["endpoint"]]
        prevalidate_paid_request(spec, json.dumps(page["example_body"]).encode("utf-8"))
        faq = faq_ld(settings, f"/tools/{slug}")
        assert faq is not None
        assert [item["name"] for item in faq["mainEntity"]] == [
            question for question, _answer in page["faq"]
        ], slug
    with _client(tmp_path) as client:
        for path in (*FAQ_ROUTES, *TOOL_ROUTES):
            html = client.get(path, headers={"Accept": "text/html"}).text
            soup = BeautifulSoup(html, "html.parser")
            visible = [heading.get_text(strip=True) for heading in soup.select(".faq-item h3")]
            blocks = [
                json.loads(payload)
                for attrs, payload in _script_blocks(html)
                if 'type="application/ld+json"' in attrs
            ]
            faq_doc = next(doc for doc in blocks if doc.get("@type") == "FAQPage")
            assert visible == [item["name"] for item in faq_doc["mainEntity"]], path


def test_public_page_internal_links_resolve_and_og_card_csp_locked(tmp_path: Path) -> None:
    from urllib.parse import urlsplit

    with _client(tmp_path) as client:
        card = client.get(OG_CARD_PATH)
        assert card.headers["content-security-policy"].startswith("default-src 'none'")
        checked: dict[str, int] = {}
        for path in PUBLIC_HTML_ROUTES:
            html = client.get(path, headers={"Accept": "text/html"}).text
            soup = BeautifulSoup(html, "html.parser")
            for anchor in soup.find_all("a", href=True):
                href = anchor["href"]
                if href.lower().startswith("mailto:"):
                    continue
                if href.startswith(PUBLIC_BASE):
                    target = href[len(PUBLIC_BASE):] or "/"
                elif href.startswith("/"):
                    target = href
                else:
                    continue
                clean = urlsplit(target).path or "/"
                if clean not in checked:
                    checked[clean] = client.get(clean).status_code
                assert checked[clean] == 200, (path, href, clean, checked[clean])
        for required in ("/", "/app", "/topup", "/pricing", "/about", "/llms.txt", "/sitemap.xml"):
            assert required in checked, required


def test_tool_landing_pages_are_rich_static_and_link_to_app(tmp_path: Path) -> None:
    with _client(tmp_path) as client:
        for path in TOOL_ROUTES:
            response = client.get(path, headers={"Accept": "text/html"})
            assert response.status_code == 200, path
            body = response.text
            soup = BeautifulSoup(body, "html.parser")
            assert len(soup.find_all("h1")) == 1, path
            assert len(soup.find_all("h2")) >= 4, path
            assert len(soup.find_all("h3")) >= 4, path
            app_links = [
                a for a in soup.find_all("a") if a.get("href") == f"{PUBLIC_BASE}/app"
            ]
            assert len(app_links) >= 2, path
            assert "FAQ" in body, path
            assert "<pre" in body, path
            assert 'type="application/ld+json"' in body, path
        about = client.get("/about", headers={"Accept": "text/html"}).text
        economics = client.get("/economics", headers={"Accept": "text/html"}).text
        app_page = client.get("/app", headers={"Accept": "text/html"}).text
        llms = client.get("/llms.txt").text
    assert "Community Marketplace" in about
    assert "Community Marketplace" in economics
    assert "Community Marketplace" in app_page
    assert "Community Marketplace" in llms
    assert "10%" in about and "10%" in economics and "10%" in llms
    assert "/v1/marketplace/register" in llms
    assert "/v1/marketplace/tools" in llms
    assert "/v1/marketplace/earnings" in llms

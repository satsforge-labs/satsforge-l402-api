"""Marketing, design-system, CSP and docs tests for the v1.2.2 web rebuild."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest
from bs4 import BeautifulSoup
from fastapi.testclient import TestClient

from app.seo import OG_CARD_PATH, SEO_ROUTES, TOOL_SLUGS
from test_suite import (
    PUBLIC_BASE,
    FakeAuditor,
    FakeFetcher,
    FakeRenderer,
    make_app,
    make_settings,
)

ROOT = Path(__file__).resolve().parent.parent
PUBLIC_HTML_ROUTES = sorted(SEO_ROUTES.keys())
QUICKSTART_LABELS = ("Claude Code", "Cursor", "Cline", "OpenClaw", "cURL", "Python", "TypeScript")
WELL_KNOWN_JSON = (
    "/.well-known/ai-plugin.json",
    "/.well-known/agent.json",
    "/.well-known/agent-card.json",
    "/.well-known/mcp.json",
    "/.well-known/mcp/server-card.json",
    "/.well-known/x402",
    "/.well-known/x402.json",
    "/.well-known/l402.json",
)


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


def _hashes(blocks: list[str]) -> list[str]:
    return [base64.b64encode(hashlib.sha256(block.encode("utf-8")).digest()).decode("ascii") for block in blocks]


def _directive(csp: str, name: str) -> str:
    return next(piece.strip() for piece in csp.split(";") if piece.strip().startswith(name))


def test_every_public_page_has_new_design_strict_csp_and_no_walkthrough(tmp_path: Path) -> None:
    with _client(tmp_path) as client:
        pages = {path: client.get(path, headers={"Accept": "text/html"}) for path in PUBLIC_HTML_ROUTES}
    assert len(pages) == 19
    for path, response in pages.items():
        assert response.status_code == 200, path
        html = response.text
        low = html.lower()
        assert "1.2.2" in html, path
        assert "Public Beta" in html, path
        assert "surface-dark" in html and "surface-vault" in html, path
        assert "surface-light" not in html, path
        for token in ("#0b1120", "#f1f5f9", "#111827", "#f8fafc", "#cbd5e1", "#f59e0b", "#0f172a", "#334155", "#1e293b", "#090d16"):
            assert token in html, (path, token)
        assert 'id="walkthrough"' not in html, path
        assert "data-wt-seconds" not in html, path
        assert "In 20s:" not in html, path
        assert "Onder de Motorkap" not in html, path
        assert "STEPS" not in html, path
        assert "TOTAL_SECONDS = 20" not in html, path
        for control in ('id="wt-play"', 'id="wt-pause"', 'id="wt-replay"', 'id="wt-step-btn"'):
            assert control not in html, (path, control)
        assert "innerHTML" not in html and "outerHTML" not in html and "insertAdjacentHTML" not in html, path
        assert re.search(r"\son[a-z]+\s*=", html, re.IGNORECASE) is None, path
        assert "javascript:" not in low, path
        for forbidden in (
            "<script src", '<link rel="stylesheet"', "https://fonts.", "cdn.jsdelivr",
            "google-analytics", "googletagmanager", "rel=\"stylesheet\"", "@import", "url(http",
        ):
            assert forbidden not in low, (path, forbidden)
        csp = response.headers["content-security-policy"]
        assert csp.startswith("default-src 'none'"), path
        assert "unsafe-inline" not in csp, path
        style_src = _directive(csp, "style-src")
        script_src = _directive(csp, "script-src")
        assert "'self'" not in style_src and "'self'" not in script_src
        style_blocks = re.findall(r"<style[^>]*>(.*?)</style>", html, re.DOTALL | re.IGNORECASE)
        script_blocks = re.findall(r"<script[^>]*>(.*?)</script>", html, re.DOTALL | re.IGNORECASE)
        assert re.findall(r"'sha256-([^']+)'", style_src) == _hashes(style_blocks), path
        assert re.findall(r"'sha256-([^']+)'", script_src) == _hashes(script_blocks), path
        assert len(style_blocks) >= 1 and len(script_blocks) >= 5, path
        soup = BeautifulSoup(html, "html.parser")
        assert soup.head.find("title") is not None
        assert soup.find("meta", attrs={"name": "description"}) is not None
        assert soup.find("link", rel="canonical") is not None
        jsonld = [json.loads(block) for block in re.findall(r'<script type="application/ld\+json">(.*?)</script>', html, re.DOTALL)]
        types = {doc.get("@type") for doc in jsonld}
        assert {"WebAPI", "SoftwareApplication", "BreadcrumbList"} <= types, path
        assert any(doc.get("@type") == "FAQPage" for doc in jsonld) or path in ("/about", "/economics", "/terms", "/privacy", "/legal", "/contact", "/playground", "/status", "/docs"), path
        versioned = [doc for doc in jsonld if doc.get("@type") in ("WebAPI", "SoftwareApplication") and doc.get("softwareVersion") == "1.2.2"]
        assert versioned, path


def test_landing_and_app_quickstart_switcher_with_copy_buttons(tmp_path: Path) -> None:
    with _client(tmp_path) as client:
        landing = client.get("/", headers={"Accept": "text/html"}).text
        app = client.get("/app", headers={"Accept": "text/html"}).text
    for html in (landing, app):
        assert 'id="ide-quickstart"' in html
        for label in QUICKSTART_LABELS:
            assert f">{label}</button>" in html, label
        assert html.count(">Copy</button>") == 7
        assert 'role="tablist"' in html and 'class="copy-btn"' in html
        assert "navigator.clipboard" in html
    assert "Web Tools & Agent Infrastructure — Pay Per Call with Bitcoin Lightning or USDC." in landing
    assert "No account. No API key. No subscription. 5 free light calls/day, then 5–75 sats per successful call." in landing
    assert "Open 1-Click Web App (/app)" in landing
    assert "Connect AI Agent (30s Quickstart)" in landing
    assert f'href="{PUBLIC_BASE}/app"' in landing


def test_app_tabs_free_samples_and_payment_box(tmp_path: Path) -> None:
    with _client(tmp_path) as client:
        app = client.get("/app", headers={"Accept": "text/html"}).text
    labels = (
        "Website Security Audit",
        "Clean Page / JS Chromium Reader",
        "All-in-1 Site Report",
        "PDF to Markdown",
        "Screenshot / PDF",
        "Web Search",
        "Disposable Webhook Box",
        "Community Marketplace",
    )
    for label in labels:
        assert label in app, label
    assert app.count('data-tab="') == 8
    assert app.count("Try Free Sample (0 sats)") == 8
    for amount in ("100", "500", "5000"):
        assert f'data-amount="{amount}"' in app
    assert "500 sats &rarr; 525 sats (+5% bonus)" in app
    assert "5,000 sats &rarr; 5,500 sats (+10% bonus)" in app
    for needle in ("WebLN", "localStorage", "Clear Local Balance", 'id="topup-qr"', 'id="pay-qr"', "window.webln"):
        assert needle in app, needle


def test_light_social_card_and_version_1_2_0_manifests(tmp_path: Path) -> None:
    with _client(tmp_path) as client:
        card = client.get(OG_CARD_PATH)
        badge = client.get("/badge/sustainability.svg")
        llms = client.get("/llms.txt")
        llms_full = client.get("/llms-full.txt")
        manifests = {path: client.get(path) for path in WELL_KNOWN_JSON}
    assert badge.status_code == 200
    for token in ("#FFFFFF", "#CBD5E1", "#F1F5F9", "#0B1120", "#F59E0B", "#10B981", "#0F172A"):
        assert token in badge.text, token
    for dark in ("#121212", "#1f1f1f", "#3a2f1c"):
        assert dark not in badge.text.lower(), dark
    assert "<script" not in badge.text.lower()
    assert card.status_code == 200
    card_svg = card.text
    for token in ("#0b1120", "#111827", "#334155", "#f8fafc", "#cbd5e1", "#f59e0b", "#090d16", "#38bdf8", "USDC on Base", "Lightning", "$0.002", "$0.05", "€0.002", "€0.04", "SUBMIT A TOOL"):
        assert token in card_svg, token
    assert "#f7931a" not in card_svg.lower()
    assert "<script" not in card_svg.lower()
    for response in (llms, llms_full):
        assert response.status_code == 200
        assert "1.2.2" in response.text and "1.1.8" not in response.text
    for path, response in manifests.items():
        assert response.status_code == 200, path
        assert "1.2.2" in response.text, path
        assert "1.1.8" not in response.text, path
    for name in ("pyproject.toml", "server.json", "glama.json", "smithery.yaml", "README.md", "SECURITY.md"):
        text = (ROOT / name).read_text(encoding="utf-8")
        assert "1.2.2" in text and "1.1.8" not in text, name
    assert {f"/tools/{slug}" for slug in TOOL_SLUGS} <= set(PUBLIC_HTML_ROUTES)


def test_docs_index_static_page_is_self_contained_and_hashed() -> None:
    docs = (ROOT / "docs" / "index.html").read_text(encoding="utf-8")
    assert 'const API_BASE = "https://' in docs
    assert "<script src" not in docs and "onclick=" not in docs and "javascript:" not in docs
    assert "innerHTML" not in docs and "outerHTML" not in docs
    assert 'id="walkthrough"' not in docs and "In 20s:" not in docs and "<animate" not in docs and "@keyframes" not in docs
    assert "Public Beta" in docs and "1.2.2" in docs
    for label in QUICKSTART_LABELS:
        assert f">{label}</button>" in docs, label
    assert docs.count(">Copy</button>") == 7
    assert "surface-dark" in docs and "surface-vault" in docs
    assert "surface-light" not in docs
    for token in ("#0b1120", "#f1f5f9", "#111827", "#f8fafc", "#cbd5e1", "#f59e0b", "#0f172a", "#334155"):
        assert token in docs, token
    for token in ("Submit Your Paid Tool", "Earn 90% per Call", "/v1/marketplace/register", "/submit-tool", "USDC on Base", "€0.002"):
        assert token in docs, token
    csp_match = re.search(r'<meta http-equiv="Content-Security-Policy" content="([^"]+)">', docs)
    assert csp_match is not None
    csp = csp_match.group(1).replace("&#x27;", "'")
    assert csp.startswith("default-src 'none'")
    assert "unsafe-inline" not in csp
    style_blocks = re.findall(r"<style[^>]*>(.*?)</style>", docs, re.DOTALL | re.IGNORECASE)
    script_blocks = re.findall(r"<script[^>]*>(.*?)</script>", docs, re.DOTALL | re.IGNORECASE)
    assert re.findall(r"'sha256-([^']+)'", _directive(csp, "style-src")) == _hashes(style_blocks)
    assert re.findall(r"'sha256-([^']+)'", _directive(csp, "script-src")) == _hashes(script_blocks)
    soup = BeautifulSoup(docs, "html.parser")
    assert soup.find("title") is not None
    assert soup.find("meta", attrs={"name": "description"}) is not None
    assert soup.find("link", rel="canonical") is not None
    jsonld = [json.loads(block.get_text()) for block in soup.find_all("script", type="application/ld+json")]
    assert len(jsonld) == 5
    assert {doc["@type"] for doc in jsonld} == {
        "WebAPI",
        "SoftwareApplication",
        "HowTo",
        "BreadcrumbList",
        "Organization",
    }
    assert all(doc.get("@context") == "https://schema.org" for doc in jsonld)
    for href in re.findall(r'href="([^"]+)"', docs):
        assert href.startswith(("https://satsforge.tail55ceab.ts.net", "https://github.com/", "mailto:", "#")), href


def test_every_executable_page_script_passes_node_syntax_check(tmp_path: Path) -> None:
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js is not installed; the JavaScript syntax check cannot run here.")
    with _client(tmp_path) as client:
        pages = {
            path: client.get(path, headers={"Accept": "text/html"}).text
            for path in ("/", "/app", "/playground", "/topup")
        }
    for path, html in pages.items():
        match = re.search(r"<script>(.*?)</script>", html, re.DOTALL)
        assert match is not None, path
        script_path = tmp_path / (path.strip("/").replace("/", "_") + ".js")
        script_path.write_text(match.group(1), encoding="utf-8")
        result = subprocess.run([node, "--check", str(script_path)], capture_output=True, text=True, timeout=30)
        assert result.returncode == 0, (path, result.stderr)

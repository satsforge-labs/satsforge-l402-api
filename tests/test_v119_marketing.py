"""Fase 5C marketing and UI redesign tests for v1.2.0."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.seo import OG_CARD_PATH, SEO_ROUTES, TOOL_SLUGS
from app.walkthrough import WALKTHROUGH_SCENARIOS, WALKTHROUGH_SECONDS
from test_suite import (
    PUBLIC_BASE,
    FakeAuditor,
    FakeFetcher,
    FakeRenderer,
    make_app,
    make_settings,
)

PUBLIC_HTML_ROUTES = sorted(SEO_ROUTES.keys())

EXPECTED_TITLES = {
    "/": "In 20s: Van Vraag -> HTTP 402 -> Lightning QR -> Direct Antwoord zonder Account",
    "/app": "In 20s: Kies een taak -> Scan QR of klik WebLN -> Download je schone rapport",
    "/playground": "In 20s: Hoe een AI-agent automatisch een 402-challenge oplost",
    "/topup": "In 20s: 1x 100 of 500 sats opwaarderen -> Honderden calls uitvoeren met één sleutel",
    "/pricing": "In 20s: Eerlijke micro-betalingen vanaf 5 sats zonder abonnement",
    "/economics": "In 20s: Eerlijke micro-betalingen vanaf 5 sats zonder abonnement",
    "/tools/js-web-scraper": "In 20s: Zware JavaScript-website -> Headless Chromium -> Schone Markdown",
    "/tools/dns-ssl-checker": "In 20s: Domein invoeren -> DNS, SPF, DMARC & TLS scan -> Rapportcijfer 9/10",
    "/tools/pdf-to-markdown": "In 20s: Rommelige PDF-link -> SSRF-veilige check -> Strakke Markdown",
    "/tools/anonymous-screenshot": "In 20s: Jouw IP blijft verborgen -> Sandboxed Screenshot/PDF + SHA-256 bewijs",
    "/tools/disposable-webhook": "In 20s: Tijdelijke URL maken -> Webhook opvangen -> Live inspecteren",
    "/tools/agent-memory-escrow": "In 20s: Agent Vault, Fix-Registry & Escrow tussen AI-agents",
    "/about": "In 20s: Zero-Payload-Logging & Cryptografische Server-Verificatie",
    "/privacy": "In 20s: Zero-Payload-Logging & Cryptografische Server-Verificatie",
    "/terms": "In 20s: Zero-Payload-Logging & Cryptografische Server-Verificatie",
    "/legal": "In 20s: Zero-Payload-Logging & Cryptografische Server-Verificatie",
    "/contact": "In 20s: Zero-Payload-Logging & Cryptografische Server-Verificatie",
}

HYBRID_TOKENS = (
    "color-scheme: light",
    "#0B1120",
    "#111827",
    "#F59E0B",
    "#10B981",
    "#38BDF8",
    "#F1F5F9",
    "#FFFFFF",
    "#CBD5E1",
    "#0F172A",
    "#2563EB",
)

FORBIDDEN_DARK = (
    "color-scheme: dark",
    "#080c11",
    "#05090d",
    "#0b0e14",
    "#141925",
    "#f7931a",
    "rgba(247, 147, 26",
)

CTA_LINKS = (
    f'href="{PUBLIC_BASE}/app">Start direct in /app</a>',
    f'href="{PUBLIC_BASE}/playground">Probeer gratis voorbeeld</a>',
    f'href="{PUBLIC_BASE}/pricing">Bekijk prijzen vanaf 5 sats</a>',
)

FORBIDDEN_SCRIPT_TOKENS = (
    "innerHTML",
    "outerHTML",
    "insertAdjacentHTML",
    "document.write",
    "eval(",
    "new Function",
    "javascript:",
)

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


def test_scenario_registry_covers_every_public_page_and_is_custom() -> None:
    assert set(WALKTHROUGH_SCENARIOS) == set(PUBLIC_HTML_ROUTES)
    assert set(EXPECTED_TITLES) == set(PUBLIC_HTML_ROUTES)
    assert WALKTHROUGH_SECONDS == 20
    seen_steps: set[tuple[tuple[str, str], ...]] = set()
    seen_nodes: set[tuple[tuple[str, str], ...]] = set()
    for path, scenario in WALKTHROUGH_SCENARIOS.items():
        assert scenario.title == EXPECTED_TITLES[path], path
        assert len(scenario.steps) == 5 and len(scenario.nodes) == 5, path
        assert scenario.steps not in seen_steps, path
        assert scenario.nodes not in seen_nodes, path
        seen_steps.add(scenario.steps)
        seen_nodes.add(scenario.nodes)


def test_every_public_page_has_light_theme_ctas_and_unique_20s_csp_safe_animation(
    tmp_path: Path,
) -> None:
    with _client(tmp_path) as client:
        pages = {
            path: client.get(path, headers={"Accept": "text/html"})
            for path in PUBLIC_HTML_ROUTES
        }
    assert len(pages) == 17
    scripts_by_path: dict[str, str] = {}
    for path, response in pages.items():
        assert response.status_code == 200, path
        html = response.text
        low = html.lower()
        assert "1.2.0" in html and "1.1.8" not in html, path
        for token in HYBRID_TOKENS:
            assert token.lower() in low, (path, token)
        for token in FORBIDDEN_DARK:
            assert token not in low, (path, token)
        assert EXPECTED_TITLES[path] in html, path
        ld_blocks = re.findall(
            r'<script type="application/ld\+json">(.*?)</script>', html, re.DOTALL
        )
        ld_docs = [json.loads(block) for block in ld_blocks]
        versioned = [
            doc
            for doc in ld_docs
            if doc.get("@type") in ("WebAPI", "SoftwareApplication")
            and doc.get("softwareVersion") == "1.2.0"
            and doc.get("version") == "1.2.0"
        ]
        assert versioned, path
        assert html.count('id="walkthrough"') == 1, path
        assert 'data-wt-seconds="20"' in html, path
        for control in ('id="wt-play"', 'id="wt-pause"', 'id="wt-replay"', 'id="wt-step-btn"'):
            assert control in html, (path, control)
        for label in (">Play<", ">Pause<", ">Replay<", ">Stap<"):
            assert label in html, (path, label)
        for cta in CTA_LINKS:
            assert cta in html, (path, cta)

        plain_scripts = re.findall(r"<script>(.*?)</script>", html, re.DOTALL)
        assert len(plain_scripts) == 1, path
        script = plain_scripts[0]
        assert "var STEPS" in script and "TOTAL_SECONDS = 20" in script, path
        assert 'getElementById("wt-pause")' in script and 'getElementById("wt-replay")' in script
        for token in FORBIDDEN_SCRIPT_TOKENS:
            assert token not in script, (path, token)
        assert script not in scripts_by_path.values(), path
        scripts_by_path[path] = script

        assert not re.search(r"\son[a-z]+\s*=", html, re.IGNORECASE), path
        assert "javascript:" not in low, path
        for forbidden in (
            "<script src",
            "<link rel=\"stylesheet\"",
            "https://fonts.",
            "cdn.jsdelivr",
            "google-analytics",
            "googletagmanager",
            "rel=\"stylesheet\"",
            "@import",
            "url(http",
        ):
            assert forbidden not in low, (path, forbidden)

        csp = response.headers["content-security-policy"]
        assert csp.startswith("default-src 'none'"), path
        script_src = next(
            piece.strip() for piece in csp.split(";") if piece.strip().startswith("script-src")
        )
        assert "'unsafe-inline'" not in script_src and "'self'" not in script_src, path
        all_blocks = re.findall(r"<script[^>]*>(.*?)</script>", html, re.DOTALL | re.IGNORECASE)
        expected_hashes = [
            base64.b64encode(hashlib.sha256(block.encode("utf-8")).digest()).decode("ascii")
            for block in all_blocks
        ]
        assert re.findall(r"'sha256-([A-Za-z0-9+/=]+)'", script_src) == expected_hashes, path

    # Shared-title pages still have distinct step content and distinct scripts.
    for group in (
        ("/pricing", "/economics"),
        ("/about", "/privacy", "/terms", "/legal", "/contact"),
    ):
        assert len({scripts_by_path[path] for path in group}) == len(group)


def test_light_social_card_and_version_1_1_9_manifests(tmp_path: Path) -> None:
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
    for token in ("#0B1120", "#111827", "#FFFFFF", "#CBD5E1", "#0F172A", "#F59E0B", "#10B981", "#38BDF8", "#2563EB"):
        assert token in card_svg, token
    assert "#f7931a" not in card_svg.lower()
    assert "<script" not in card_svg.lower()
    for response in (llms, llms_full):
        assert response.status_code == 200
        assert "1.2.0" in response.text and "1.1.8" not in response.text
    for path, response in manifests.items():
        assert response.status_code == 200, path
        assert "1.2.0" in response.text, path
        assert "1.1.8" not in response.text, path
    for name in ("pyproject.toml", "server.json", "glama.json", "smithery.yaml", "README.md", "SECURITY.md"):
        text = (Path(__file__).resolve().parent.parent / name).read_text(encoding="utf-8")
        assert "1.2.0" in text and "1.1.8" not in text, name
    tool_routes = {f"/tools/{slug}" for slug in TOOL_SLUGS}
    assert tool_routes <= set(PUBLIC_HTML_ROUTES)


def test_every_plain_animation_script_passes_node_syntax_check(tmp_path: Path) -> None:
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js is not installed; the JavaScript syntax check cannot run here.")
    with _client(tmp_path) as client:
        pages = {
            path: client.get(path, headers={"Accept": "text/html"}).text
            for path in PUBLIC_HTML_ROUTES
        }
    for path, html in pages.items():
        script = re.search(r"<script>(.*?)</script>", html, re.DOTALL).group(1)
        script_path = tmp_path / (path.strip("/").replace("/", "_").replace("-", "_") + ".js")
        script_path.write_text(script, encoding="utf-8")
        result = subprocess.run(
            [node, "--check", str(script_path)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert result.returncode == 0, (path, result.stderr)


def test_walkthrough_controls_play_pause_replay_step_and_20s_finish(tmp_path: Path) -> None:
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js is not installed; the optional DOM harness cannot run here.")
    with _client(tmp_path) as client:
        page = client.get("/", headers={"Accept": "text/html"}).text
    script = re.search(r"<script>(.*?)</script>", page, re.DOTALL).group(1)
    script_path = tmp_path / "walkthrough.js"
    script_path.write_text(script, encoding="utf-8")
    harness = Path(__file__).resolve().parent / "walkthrough_dom_harness.js"
    result = subprocess.run(
        [node, str(harness), str(script_path)],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "WT_DOM_CHECK_OK" in result.stdout

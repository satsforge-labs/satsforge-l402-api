"""Contrast, design-system and hardened-DOM checks for the rebuilt public HTML."""

from __future__ import annotations

import base64
import hashlib
import html as html_lib
import re
from pathlib import Path

from bs4 import BeautifulSoup
from fastapi.testclient import TestClient

from app.seo import SEO_ROUTES
from app.web_ui import DESIGN_CSS
from test_suite import (
    FakeAuditor,
    FakeFetcher,
    FakeRenderer,
    make_app,
    make_settings,
)

ROOT = Path(__file__).resolve().parent.parent


def _rgb(hex_color: str) -> tuple[float, float, float]:
    value = hex_color.strip().lstrip("#")
    if len(value) == 3:
        value = "".join(ch * 2 for ch in value)
    return tuple(int(value[i : i + 2], 16) / 255.0 for i in (0, 2, 4))  # type: ignore[return-value]


def _luminance(hex_color: str) -> float:
    channels = []
    for channel in _rgb(hex_color):
        channels.append(channel / 12.92 if channel <= 0.04045 else ((channel + 0.055) / 1.055) ** 2.4)
    return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2]


def _contrast(foreground: str, background: str) -> float:
    a, b = _luminance(foreground), _luminance(background)
    lighter, darker = max(a, b), min(a, b)
    return (lighter + 0.05) / (darker + 0.05)


def _css_rules(css: str) -> list[tuple[str, dict[str, str]]]:
    text = re.sub(r"/\*.*?\*/", "", css, flags=re.DOTALL)
    rules: list[tuple[str, dict[str, str]]] = []
    for selector, body in re.findall(r"([^{}]+)\{([^{}]*)\}", text):
        declarations: dict[str, str] = {}
        for part in body.split(";"):
            if ":" not in part:
                continue
            key, value = part.split(":", 1)
            declarations[key.strip().lower()] = value.strip()
        for one in selector.split(","):
            rules.append((one.strip(), declarations))
    return rules


def test_design_system_has_required_contrast_pairs() -> None:
    assert _contrast("#F8FAFC", "#0B1120") >= 7.0
    assert _contrast("#CBD5E1", "#0B1120") >= 7.0
    assert _contrast("#F59E0B", "#0B1120") >= 7.0
    assert _contrast("#E2E8F0", "#020617") >= 7.0
    assert _contrast("#0F172A", "#F8FAFC") >= 7.0
    assert _contrast("#334155", "#F8FAFC") >= 7.0
    assert _contrast("#0F172A", "#FFFFFF") >= 7.0
    assert _contrast("#92400E", "#FEF3C7") >= 4.5
    assert _contrast("#166534", "#DCFCE7") >= 4.5
    assert _contrast("#1E40AF", "#DBEAFE") >= 4.5
    for needle in (
        ".surface-dark {\n  background-color: #0B1120;\n  color: #F8FAFC;",
        ".surface-light { background-color: #F8FAFC; color: #0F172A; }",
        ".surface-light .card { background: #FFFFFF; color: #0F172A; border: 1px solid #CBD5E1;",
        ".surface-dark pre, .surface-dark pre code, .surface-dark .terminal-code { background: #020617; color: #E2E8F0;",
        ".badge-amber { background: #FEF3C7; color: #92400E;",
        ".badge-green { background: #DCFCE7; color: #166534;",
        ".badge-blue { background: #DBEAFE; color: #1E40AF;",
    ):
        assert needle in DESIGN_CSS, needle


def _assert_css_contrast(css: str) -> int:
    rules = _css_rules(css)
    checked = 0
    dark_scoped = ("hero", "hero-stat", "checklist", "terminal-", "dark-panel", ".beta-bar", "bonus-strip")
    for selector, declarations in rules:
        color = declarations.get("color", "")
        if not color.startswith("#"):
            continue
        background = declarations.get("background-color") or declarations.get("background", "")
        if not background.startswith("#"):
            background = ""
        if background:
            # Every explicit foreground/background pair in the design system, including
            # buttons, badges, status boxes, stat cards and form controls.
            assert _contrast(color, background) >= 4.5, (selector, color, background)
            checked += 1
        if selector.startswith(".surface-dark") or " .surface-dark " in f" {selector} ":
            bg = background or "#0B1120"
            assert _contrast(color, bg) >= 4.5, (selector, color, bg)
            checked += 1
        elif selector.startswith(".surface-light") or " .surface-light " in f" {selector} ":
            bg = background or "#F8FAFC"
            assert _contrast(color, bg) >= 4.5, (selector, color, bg)
            checked += 1
        elif not background:
            if _contrast(color, "#F8FAFC") < 4.5:
                # Light-on-dark utility rules must be scoped to a dark surface component.
                assert any(token in selector for token in dark_scoped), (selector, color)
                checked += 1
            else:
                checked += 1
    return checked


def test_every_dark_and_light_css_surface_rule_keeps_safe_text_contrast() -> None:
    checked = _assert_css_contrast(DESIGN_CSS)
    assert checked >= 45
    assert "color: #0F172A" not in "\n".join(
        body for selector, decls in _css_rules(DESIGN_CSS) if selector.startswith(".surface-dark") for body in [decls.get("color", "")]
    )
    docs = (ROOT / "docs" / "index.html").read_text(encoding="utf-8")
    docs_css = "\n".join(re.findall(r"<style[^>]*>(.*?)</style>", docs, re.DOTALL | re.IGNORECASE))
    assert _assert_css_contrast(docs_css) >= 45


def test_docs_index_static_page_is_served_with_hashed_csp(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor(), renderer=FakeRenderer())
    static = (ROOT / "docs" / "index.html").read_text(encoding="utf-8")
    with TestClient(app) as client:
        response = client.get("/docs/index.html", headers={"Accept": "text/html"})
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert response.text == static
    assert "const API_BASE" in response.text
    assert "surface-dark" in response.text
    soup = BeautifulSoup(response.text, "html.parser")
    assert not soup.select("[style]")
    assert soup.select(".surface-dark") and soup.select(".surface-light")
    meta = re.search(r'<meta http-equiv="Content-Security-Policy" content="([^"]+)">', static)
    assert meta is not None
    expected_csp = html_lib.unescape(meta.group(1))
    csp = response.headers["content-security-policy"]
    assert csp == expected_csp
    assert csp.startswith("default-src 'none'") and "unsafe-inline" not in csp
    style_blocks = re.findall(r"<style[^>]*>(.*?)</style>", static, re.DOTALL | re.IGNORECASE)
    script_blocks = re.findall(r"<script[^>]*>(.*?)</script>", static, re.DOTALL | re.IGNORECASE)
    assert re.findall(r"'sha256-([^']+)'", next(p for p in csp.split(";") if p.strip().startswith("style-src"))) == [
        base64.b64encode(hashlib.sha256(block.encode("utf-8")).digest()).decode("ascii") for block in style_blocks
    ]
    assert re.findall(r"'sha256-([^']+)'", next(p for p in csp.split(";") if p.strip().startswith("script-src"))) == [
        base64.b64encode(hashlib.sha256(block.encode("utf-8")).digest()).decode("ascii") for block in script_blocks
    ]


def test_all_public_html_pages_use_only_safe_color_contracts_and_no_inline_styles(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor(), renderer=FakeRenderer())
    with TestClient(app) as client:
        responses = {path: client.get(path, headers={"Accept": "text/html"}) for path in SEO_ROUTES}
        responses["/report/rpt_0000000000000000"] = client.get("/report/rpt_0000000000000000")
    for path, response in responses.items():
        html = response.text
        soup = BeautifulSoup(html, "html.parser")
        body = soup.body
        assert body is not None, path
        assert "surface-light" in (body.get("class") or []), path
        dark_surfaces = soup.select(".surface-dark")
        assert dark_surfaces, path
        for element in dark_surfaces:
            assert "surface-light" not in (element.get("class") or []), path
        assert not soup.select("[style]"), path
        assert not soup.select("font, link[rel=stylesheet], script[src]"), path
        css = "\n".join(style.get_text() for style in soup.find_all("style"))
        assert ".surface-dark" in css and ".surface-light" in css, path
        assert "background-color: #0B1120" in css and "color: #F8FAFC" in css, path
        assert "background-color: #F8FAFC; color: #0F172A" in css, path
        assert "unsafe-inline" not in response.headers.get("content-security-policy", "")
    # The report page is also rendered safely and has script-src 'none'.
    report_404 = responses["/report/rpt_0000000000000000"]
    assert report_404.status_code == 404
    assert "script-src 'none'" in report_404.headers["content-security-policy"]


def test_dynamic_pages_and_app_sources_have_no_dangerous_dom_sinks() -> None:
    forbidden = ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function")
    files = sorted((ROOT / "app").glob("*.py")) + [ROOT / "mcp_server.py"]
    for path in files:
        text = path.read_text(encoding="utf-8")
        rel = path.relative_to(ROOT).as_posix()
        for token in forbidden:
            if token in text:
                assert rel == "app/renderer.py" and token == "outerHTML", (rel, token)
    for name in ("app/pages.py", "app/topup_page.py", "app/app_page.py", "app/playground.py", "app/docs_page.py", "app/web_ui.py"):
        text = (ROOT / name).read_text(encoding="utf-8")
        assert "onclick" not in text, name
        assert "innerHTML" not in text, name
        assert "outerHTML" not in text, name
    docs = (ROOT / "docs" / "index.html").read_text(encoding="utf-8")
    for token in forbidden + ("onclick", "javascript:", "<animate", "@keyframes"):
        assert token not in docs, token
    svg_source = (ROOT / "app" / "terminal_demo.py").read_text(encoding="utf-8")
    for token in ("@keyframes", "<animate", "animation:", "opacity:0"):
        assert token not in svg_source, token


def test_docs_and_web_ui_templates_do_not_contain_legacy_animation_files() -> None:
    assert not (ROOT / "app" / "walkthrough.py").exists()
    assert not (ROOT / "app" / "page_theme.py").exists()
    for path in [*list((ROOT / "app").glob("*.py")), ROOT / "docs" / "index.html"]:
        text = path.read_text(encoding="utf-8")
        assert "WALKTHROUGH_CSS" not in text and "walkthrough_markup" not in text and "walkthrough_script" not in text, path
        assert "20-seconden" not in text and "20s-animatie" not in text, path

"""Strict v1.2.2 rendered-language, dual-rail prominence and Chromium contrast audit.

This test opens every public HTML route in headless Chromium (with all network
requests blocked), checks all visible text elements for WCAG contrast >= 4.5:1
and fails on any Dutch UI leak, missing USDC/USD/EUR positioning or missing
marketplace maker CTA.
"""

from __future__ import annotations

import os
import re
import shutil
from pathlib import Path

from bs4 import BeautifulSoup
from fastapi.testclient import TestClient
from playwright.sync_api import sync_playwright

from app.seo import SEO_ROUTES, TOOL_SLUGS
from app.web_ui import DESIGN_CSS
from test_suite import FakeAuditor, FakeFetcher, FakeRenderer, make_app, make_settings

ROOT = Path(__file__).resolve().parent.parent

PUBLIC_ROUTES: tuple[str, ...] = (
    "/",
    "/app",
    "/playground",
    "/topup",
    "/pricing",
    "/status",
    "/about",
    "/contact",
    "/economics",
    "/legal",
    "/privacy",
    "/terms",
    "/docs",
    "/changelog",
    "/proofs",
    *[f"/tools/{slug}" for slug in TOOL_SLUGS],
)
REPORT_ID = "rpt_0123456789abcdef"

DUTCH_LEAKS: tuple[str, ...] = (
    "onder de motorkap",
    "saldo",
    "kopieer",
    "wis ",
    "probeer",
    "gratis",
    "betalen",
    "factuur",
    "sleutel",
    "voorbeeld",
    "laad",
    "instellingen",
    "overzicht",
    "voorwaarden",
    "veiligheid",
    "contacteer",
    "mislukt",
    "opnieuw",
    "geen resultaten",
    "bezig met",
    "netwerkfout",
    "wacht op betaling",
    "vul een ",
    "activeren",
    "geactiveerd",
    "verlopen",
    "ontvangen",
    "aanvraag",
    "gegevens",
    "bestand",
    "zoekterm",
    "domein",
    "volledige json",
    "bevindingen",
    "samenvatting",
    "pagina's",
    "woorden:",
    "tekens:",
    "resultaten (",
    "derde partij",
    "prijs:",
    "platform-fee",
    "maker:",
    "aanroepen",
    "laden...",
    "kon niet worden geladen",
    "er zijn nog geen",
    "er is nog geen",
    "maak eerst",
    "start eerst",
    "beveiligingsheaders",
    "beveiligingsheaders",
    "tls geldig",
    "tls controleren",
    "geen kritieke",
    "geen hoge",
    "geen middelgrote",
    "spf aanwezig",
    "dmarc aanwezig",
)

USDC_ROUTES = ("/", "/pricing", "/app", "/topup")


def _client_for(tmp_path: Path) -> tuple[TestClient, object]:
    settings = make_settings(tmp_path)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor(), renderer=FakeRenderer())
    return TestClient(app), app


def _seed_report(app: object) -> str:
    report = {
        "report_id": REPORT_ID,
        "kind": "site_report",
        "title": "Proof report",
        "target": "https://example.com",
        "score": 85,
        "summary": "Verified site report for https://example.com with DNS, TLS and header checks.",
        "content_sha256": "a" * 64,
        "fetched_at_utc": "2026-12-28T00:00:00Z",
        "expires_at": "2027-01-04T00:00:00Z",
        "report_url": f"https://satsforge.tail55ceab.ts.net/report/{REPORT_ID}",
        "findings": [
            {"severity": "high", "code": "tls_test", "message": "Example high finding."},
            {"severity": "medium", "code": "header_test", "message": "Example medium finding."},
            {"severity": "low", "code": "dns_test", "message": "Example low finding."},
            {"severity": "info", "code": "info_test", "message": "Example info finding."},
        ],
        "security_headers": {
            "strict-transport-security": {"ok": True, "present": True},
            "content-security-policy": {"ok": False, "present": True},
            "x-frame-options": {"ok": False, "present": False},
        },
    }
    assert app.state.store.store_public_report(report) is True  # type: ignore[attr-defined]
    return REPORT_ID


def _collect_pages(tmp_path: Path) -> dict[str, str]:
    client, app = _client_for(tmp_path)
    pages: dict[str, str] = {}
    with client:
        report_id = _seed_report(app)
        for path in (*PUBLIC_ROUTES, f"/report/{report_id}"):
            response = client.get(path, headers={"Accept": "text/html"})
            assert response.status_code == 200, (path, response.status_code)
            pages[path] = response.text
        missing = client.get("/report/rpt_ffffffffffffffff")
        pages["/report/rpt_ffffffffffffffff"] = missing.text
    return pages


def _visible_text(html: str) -> str:
    soup = BeautifulSoup(html, "html.parser")
    for tag in soup(["script", "style"]):
        tag.decompose()
    return re.sub(r"\s+", " ", soup.get_text(" ")).strip()


def test_public_pages_are_100_percent_english_and_dual_rail_prominent(tmp_path: Path) -> None:
    assert set(SEO_ROUTES) == set(PUBLIC_ROUTES)
    pages = _collect_pages(tmp_path)
    for path, html in pages.items():
        text = _visible_text(html)
        lowered = text.lower()
        for leak in DUTCH_LEAKS:
            assert leak not in lowered, (path, leak, lowered[max(0, lowered.find(leak) - 60) : lowered.find(leak) + 80])

    for path in USDC_ROUTES:
        text = _visible_text(pages[path])
        lowered = text.lower()
        for token in ("USDC", "Base", "USD", "EUR", "$", "€", "x402", "L402", "Lightning", "eip155:8453"):
            assert token in text, (path, token)
        for amount in ("$0.002", "$0.05", "€0.002", "€0.04"):
            assert amount in text, (path, amount)
        assert "pay-per-call" in lowered or "pay per call" in lowered, path

    for path in ("/", "/app", "/topup"):
        text = _visible_text(pages[path])
        for token in ("USDC on Base", "X-PAYMENT", "eip155:8453", "Lightning", "L402"):
            assert token in text, (path, token)

    dual_rail_route_paths = ("/", "/pricing", "/app", "/topup", "/economics", *[f"/tools/{slug}" for slug in TOOL_SLUGS])
    for path in dual_rail_route_paths:
        text = _visible_text(pages[path])
        for token in ("USDC on Base", "x402", "L402", "Lightning", "USD", "EUR", "$0.002", "$0.05", "€0.002", "€0.04"):
            assert token in text, (path, token)

    for path in ("/", "/docs"):
        soup = BeautifulSoup(pages[path], "html.parser")
        hrefs = [anchor.get("href", "") for anchor in soup.find_all("a", href=True)]
        assert any(href.endswith("/submit") for href in hrefs), (path, hrefs)
        assert any(href.endswith("/submit-tool") for href in hrefs), (path, hrefs)
        text = _visible_text(pages[path])
        assert "Submit Your Paid Tool" in text and "Earn 90% per Call" in text, path
        assert "POST /v1/marketplace/register" in text, path

    client, app = _client_for(tmp_path / "sitemap")
    with client:
        _seed_report(app)
        sitemap = client.get("/sitemap.xml").text
        llms = client.get("/llms.txt").text
        llms_full = client.get("/llms-full.txt").text
    for path in ("/submit", "/submit-tool"):
        assert path in sitemap, path
    for text in (llms, llms_full):
        for needle in (
            "USDC on Base",
            "x402",
            "L402",
            "Lightning",
            "$0.002",
            "$0.05",
            "€0.002",
            "€0.04",
            "POST /v1/marketplace/register",
            "/submit",
            "/submit-tool",
        ):
            assert needle in text, needle


def test_design_system_css_declares_required_bank_vault_contrast_contract() -> None:
    css = DESIGN_CSS
    assert "background-color: #0b1120" in css
    assert "color: #f1f5f9" in css
    assert "background-color: #111827" in css
    assert "border: 1px solid #334155" in css
    assert "color: #f8fafc" in css
    assert "color: #cbd5e1" in css
    assert "color: #090d16" in css and "font-weight: 700" in css
    assert "background-color: #1e293b" in css and "border-color: #475569" in css
    assert "background-color: #0f172a" in css
    assert "#94a3b8" in css
    assert not re.search(r"(?:^|[;{\s])color\s*:\s*#(?:475569|64748b)\b", css, re.IGNORECASE)
    assert "placeholder" in css and "#94a3b8" in css


def _rgb(css_color: str) -> tuple[float, float, float]:
    match = re.search(r"rgba?\(([^)]+)\)", css_color or "")
    if not match:
        return (0.0, 0.0, 0.0)
    parts = [part for part in re.split(r"[\s,/]+", match.group(1).strip()) if part]
    r, g, b = (float(parts[0]), float(parts[1]), float(parts[2]))
    return (r / 255.0, g / 255.0, b / 255.0)


def _luminance(rgb: tuple[float, float, float]) -> float:
    def channel(value: float) -> float:
        return value / 12.92 if value <= 0.03928 else ((value + 0.055) / 1.055) ** 2.4

    return 0.2126 * channel(rgb[0]) + 0.7152 * channel(rgb[1]) + 0.0722 * channel(rgb[2])


def _contrast(fg: str, bg: str) -> float:
    a, b = _luminance(_rgb(fg)), _luminance(_rgb(bg))
    lighter, darker = max(a, b), min(a, b)
    return (lighter + 0.05) / (darker + 0.05)


def _launch_chromium(playwright) -> object:  # type: ignore[no-untyped-def]
    """Launch a real headless Chromium (bundled browser or system Chrome/Chromium/Edge)."""
    candidates: list[str] = []
    env_path = os.environ.get("PLAYWRIGHT_CHROMIUM_EXECUTABLE", "").strip()
    if env_path:
        candidates.append(env_path)
    try:
        bundled = playwright.chromium.executable_path
        if bundled and Path(bundled).is_file():
            candidates.append(bundled)
    except Exception:  # pragma: no cover - depends on local Playwright install
        pass
    for command in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome"):
        found = shutil.which(command)
        if found:
            candidates.append(found)
    candidates.extend(
        [
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        ]
    )
    try:
        return playwright.chromium.launch(headless=True)
    except Exception as first_error:  # pragma: no cover - fallback for system browsers
        for candidate in candidates:
            if Path(candidate).is_file():
                try:
                    return playwright.chromium.launch(headless=True, executable_path=candidate)
                except Exception:
                    continue
        raise first_error


def test_headless_chromium_rendered_pages_pass_language_and_wcag_contrast(tmp_path: Path) -> None:
    pages = _collect_pages(tmp_path)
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
            # Use a fresh page per route: a previous document's <meta> CSP must not
            # leak into the next set_content() document in the same page.
            page = context.new_page()
            page.set_content(html, wait_until="domcontentloaded")
            page.wait_for_timeout(120)
            body_text = page.inner_text("body")
            lowered = re.sub(r"\s+", " ", body_text).lower()
            for leak in DUTCH_LEAKS:
                if leak in lowered:
                    failures.append(f"{path}: Dutch leak {leak!r} in rendered body")
            attrs = page.evaluate(
                """() => Array.from(document.querySelectorAll('[placeholder],[aria-label],[title],[alt]'))
                    .flatMap((el) => ['placeholder','aria-label','title','alt'].map((name) => el.getAttribute(name)))
                    .filter((value) => typeof value === 'string' && value.trim() !== '')"""
            )
            attr_text = " ".join(attrs).lower()
            for leak in DUTCH_LEAKS:
                if leak in attr_text:
                    failures.append(f"{path}: Dutch leak {leak!r} in attribute")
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
                            const opacity = Number(style.opacity || '1');
                            if (color && color.a > 0.01) return { color: color, source: node.tagName };
                            if (color && color.a > 0.01 && opacity > 0) return { color: color, source: node.tagName };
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
                    function rgbText(c) { return `rgb(${Math.round(c.r)}, ${Math.round(c.g)}, ${Math.round(c.b)})`; }
                    const failures = [];
                    let checked = 0;
                    const elements = document.querySelectorAll('body, body *');
                    for (const el of elements) {
                        if (!(el instanceof HTMLElement)) continue;
                        const text = (el.innerText || '').trim();
                        if (!text) continue;
                        const style = getComputedStyle(el);
                        if (style.display === 'none' || style.visibility === 'hidden' || Number(style.opacity) <= 0.01) continue;
                        const rect = el.getBoundingClientRect();
                        if (rect.width <= 0 || rect.height <= 0) continue;
                        checked += 1;
                        const fg = parseColor(style.color);
                        if (!fg) {
                            failures.push({ tag: el.tagName, text: text.slice(0, 80), reason: 'unparseable color', color: style.color });
                            continue;
                        }
                        const bgInfo = effectiveBackground(el);
                        const bg = bgInfo.color;
                        const ratio = contrast(fg, bg);
                        const fgLum = luminance(fg), bgLum = luminance(bg);
                        if (ratio < 4.5 || (fgLum < 0.2 && bgLum < 0.2)) {
                            failures.push({
                                tag: el.tagName,
                                id: el.id || '',
                                cls: (typeof el.className === 'string' ? el.className : '').slice(0, 90),
                                text: text.replace(/\\s+/g, ' ').slice(0, 100),
                                color: style.color,
                                bg: rgbText(bg),
                                bgSource: bgInfo.source,
                                ratio: Math.round(ratio * 100) / 100,
                                bothDark: fgLum < 0.2 && bgLum < 0.2,
                            });
                        }
                    }
                    return { checked: checked, failures: failures };
                }"""
            )
            if result["checked"] < 5:
                failures.append(f"{path}: only {result['checked']} visible text elements checked")
            for failure in result["failures"]:
                failures.append(f"{path}: {failure}")
            page.close()
        browser.close()
    assert not blocked_external, f"External network requests were attempted: {blocked_external[:10]}"
    assert not failures, "\n".join(failures[:60])

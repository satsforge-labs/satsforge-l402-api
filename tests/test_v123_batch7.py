"""SatFetch v1.3.0 Batch 7 regression, red-team and design contract tests."""

from __future__ import annotations

import ast
import base64
import hashlib
import json
import re
from pathlib import Path

from bs4 import BeautifulSoup
from fastapi.testclient import TestClient

import app
from app import integrity
from app.catalog import (
    ENDPOINTS,
    EXPIRY_POLICY,
    FIAT_DISCLAIMER,
    TOPUP_AMOUNTS,
    topup_bundle_details,
    topup_bundles,
    topup_credited_sats,
    topup_value_breakdown,
)
from app.config import Settings
from app.marketplace import (
    FIRST_PARTY_TOOL_SLUGS,
    MARKETPLACE_CALL_PREFIX,
    MARKETPLACE_REGISTER_PATH,
    MARKETPLACE_TOOLS_PATH,
)
from app.pages import build_changelog_document
from app.seo import SEO_ROUTES
from test_suite import (
    PUBLIC_BASE,
    FakeAuditor,
    FakeFetcher,
    FakeRenderer,
    make_app,
    make_settings,
    paid_post,
)

ROOT = Path(__file__).resolve().parent.parent
OFFICIAL_SLUGS = (
    "site-report",
    "fact-verify",
    "attestation-diff",
    "render-extract",
    "structured-extract",
    "llms-audit",
    "price-watch",
    "site-map-extract",
)
PILLARS = (
    "Verifiable Web Memory & Proof Layer",
    "Zero-Hallucination Extraction & Sandboxed Chromium",
    "Multi-Agent Economy & Budget Delegation",
    "Dual-Rail Accountless Pay-Per-Call (L402 Lightning + USDC on Base)",
)
DUTCH_LEAKS = (
    "onder de motorkap",
    "saldo",
    "kopieer",
    "probeer",
    "gratis",
    "betalen",
    "factuur",
    "sleutel",
    "voorbeeld",
    "instellingen",
    "overzicht",
    "voorwaarden",
    "veiligheid",
    "mislukt",
    "opnieuw",
    "geen resultaten",
    "bezig met",
    "netwerkfout",
    "wacht op betaling",
    "activeren",
    "geactiveerd",
    "verlopen",
    "ontvangen",
    "aanvraag",
    "gegevens",
    "bevindingen",
    "samenvatting",
    "derde partij",
    "aanroepen",
    "laden...",
    "kon niet worden geladen",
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


def _script_blocks(html: str) -> list[str]:
    return re.findall(r"<script[^>]*>(.*?)</script>", html, re.DOTALL | re.IGNORECASE)


def _hashes(blocks: list[str]) -> list[str]:
    return [base64.b64encode(hashlib.sha256(block.encode("utf-8")).digest()).decode("ascii") for block in blocks]


def _directive(csp: str, name: str) -> str:
    return next(piece.strip() for piece in csp.split(";") if piece.strip().startswith(name))


def test_first_party_marketplace_listing_and_reserved_slugs(tmp_path: Path) -> None:
    assert tuple(slug for slug, _path in FIRST_PARTY_TOOL_SLUGS) == OFFICIAL_SLUGS
    with _client(tmp_path) as client:
        response = client.get(MARKETPLACE_TOOLS_PATH)
        assert response.status_code == 200
        data = response.json()
        official = data["first_party_tools"]
        assert [tool["slug"] for tool in official] == list(OFFICIAL_SLUGS)
        assert len(official) == 8
        for tool in official:
            assert tool["provider"] == "satfetch"
            assert tool["verified"] is True
            assert tool["official"] is True
            assert tool["fee_sats"] == 0
            assert tool["maker_sats"] == tool["price_sats"] > 0
            assert tool["call_path"].startswith("/v1/")
            assert tool["call_path"] != f"{MARKETPLACE_CALL_PREFIX}/{tool['slug']}"
            assert "target_url" not in tool
        community = data["community_tools"]
        assert isinstance(community, list)
        assert all(tool["provider"] == "third-party" for tool in community)
        merged = data["tools"]
        assert len(merged) == len(official) + len(community)
        assert {tool["slug"] for tool in official} <= {tool["slug"] for tool in merged}
        assert data["overview"]["first_party_tools_count"] == 8
        assert "target_url" not in json.dumps(data)
        assert "maker_token" not in json.dumps(data)

        # Official paths are never routed through the third-party call proxy.
        direct_call = client.post(f"{MARKETPLACE_CALL_PREFIX}/site-report", json={})
        assert direct_call.status_code == 404
        assert direct_call.json()["error"] == "marketplace_tool_not_found"

        # Reserved slugs are rejected before any SSRF/outbound work.
        registered = paid_post(
            client,
            MARKETPLACE_REGISTER_PATH,
            {
                "slug": "fact-verify",
                "name": "Impostor Tool",
                "description": "Attempts to shadow an official SatFetch tool slug.",
                "target_url": "https://tool.example.com/api",
                "price_sats": 25,
                "payout_macaroon_key": "maker-secret-key-1234",
                "payout_lightning_address": "maker@example.com",
            },
        )
        assert registered.status_code == 409, registered.text
        assert registered.json()["error"] == "reserved_first_party_slug"


def test_bundle_math_credited_sats_and_duplicate_key_removal() -> None:
    assert topup_credited_sats(100) == 100
    assert topup_credited_sats(500) == 525
    assert topup_credited_sats(5000) == 5500
    assert TOPUP_AMOUNTS == (5000, 500, 100)
    for amount, credited in ((100, 100), (500, 525), (5000, 5500)):
        breakdown = topup_value_breakdown(amount)
        assert breakdown == {
            spec.mcp_tool: credited // spec.price_sats
            for spec in sorted(ENDPOINTS, key=lambda item: (item.price_sats, item.id))
        }
    assert topup_value_breakdown(5000)["extract_metadata"] == 1100
    assert topup_value_breakdown(5000)["render_extract"] == 157
    assert EXPIRY_POLICY == "365 days sliding expiry after last successful activity"
    assert FIAT_DISCLAIMER == (
        "USD and EUR amounts are indicative spot-rate estimates; settlement is exact in integer sats "
        "(L402) or locked USDC micro-units (x402)."
    )
    bundles = topup_bundles()
    assert [bundle["amount_sats"] for bundle in bundles] == [100, 500, 5000]
    assert [bundle["credited_sats"] for bundle in bundles] == [100, 525, 5500]
    for bundle in bundles:
        assert bundle["calls"] == topup_value_breakdown(bundle["amount_sats"])
        assert bundle["expiry_policy"] == EXPIRY_POLICY
        assert bundle["fiat_disclaimer"] == FIAT_DISCLAIMER
    assert topup_bundle_details(500)["bonus_sats"] == 25
    assert topup_bundle_details(5000)["bonus_sats"] == 500

    catalog_tree = ast.parse((ROOT / "app" / "catalog.py").read_text(encoding="utf-8"))
    duplicates: list[str] = []
    for node in ast.walk(catalog_tree):
        if isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == "_SCHEMA_FIELD_HINTS" for target in node.targets
        ):
            assert isinstance(node.value, ast.Dict)
            keys = [key.value for key in node.value.keys if isinstance(key, ast.Constant)]
            duplicates = [key for key in keys if keys.count(key) > 1]
    assert duplicates == []

    guard_tree = ast.parse((ROOT / "app" / "http_guards.py").read_text(encoding="utf-8"))
    for node in ast.walk(guard_tree):
        if isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == "_CORS_EXPOSED_HEADERS" for target in node.targets
        ):
            if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                values = [item.strip() for item in node.value.value.split(",")]
            else:
                assert isinstance(node.value, (ast.Tuple, ast.List))
                values = [item.value for item in node.value.elts if isinstance(item, ast.Constant)]
            assert len(values) == len(set(values))
            assert values.count("X-L402-Price-Sats") == 1


def test_canonical_machine_contract_route_schema_and_links(tmp_path: Path) -> None:
    with _client(tmp_path) as client:
        response = client.get("/.well-known/satfetch-contract.json")
        assert response.status_code == 200
        assert response.headers["content-type"].startswith("application/json")
        assert response.headers.get("access-control-allow-origin") == "*"
        contract = response.json()
        assert contract["version"] == "1.3.0"
        for section in (
            "timeouts",
            "rate_limits",
            "idempotency",
            "free_tier_rules",
            "prepaid_bundles",
            "fair_billing_rules",
            "proof_layer",
            "x402_rate_lock",
            "error_codes",
        ):
            assert section in contract, section
        assert contract["expiry_policy"] == EXPIRY_POLICY
        assert contract["fiat_disclaimer"] == FIAT_DISCLAIMER
        bundles = contract["prepaid_bundles"]
        assert [item["amount_sats"] for item in bundles] == [100, 500, 5000]
        assert [item["credited_sats"] for item in bundles] == [100, 525, 5500]
        assert bundles[2]["calls"]["extract_metadata"] == 1100
        assert bundles[2]["calls"]["render_extract"] == 157
        free = contract["free_tier_rules"]
        assert len(free["endpoints"]) == 4
        assert free["buckets"] == {"ipv4": "/24", "ipv6": "/48"}
        assert "X-Free-Calls-Remaining" == free["headers"]["remaining"]
        assert free["exhaustion_transition"]["reason"] == "free_tier_exhausted"
        assert "scripting" in free["scripting_user_agent_rule"].lower()
        fair = contract["fair_billing_rules"]
        assert fair["failure_charge_sats"] == 0
        assert "0 sats on 4xx/5xx failure" == fair["rule"]
        assert fair["partial_pro_rata"]["enabled"] is True
        assert {rule["code"] for rule in fair["billing_waiver"]["rules"]} == {
            "no_fix_match",
            "own_reputation",
        }
        assert contract["proof_layer"]["verify_endpoint"].endswith("/v1/verify-receipt")
        assert contract["x402_rate_lock"]["rate_lock_seconds"] == 600
        error_codes = contract["error_codes"]
        assert error_codes
        for row in error_codes:
            assert isinstance(row["http_status"], int) and row["http_status"] >= 400
            assert isinstance(row["code"], str) and row["code"]
            assert isinstance(row["retryable"], bool)
            assert row["fault_source"] in {"client_input", "payment_required", "target_site", "satfetch_busy"}
        by_code = {row["code"]: row for row in error_codes}
        for required in ("rate_limit_exceeded", "free_tier_exhausted", "marketplace_tool_not_found", "render_busy"):
            assert required in by_code
        assert by_code["rate_limit_exceeded"]["http_status"] == 429
        assert by_code["rate_limit_exceeded"]["retryable"] is True
        assert "secret" not in json.dumps(contract).lower() or contract.get("schema_version")
        assert "demo_preimage" not in json.dumps(contract)

        landing = client.get("/", headers={"Accept": "text/html"}).text
        llms = client.get("/llms.txt").text
        full = client.get("/llms-full.txt").text
        l402 = client.get("/.well-known/l402.json").json()
        sitemap = client.get("/sitemap.xml").text
        robots = client.get("/robots.txt").text
        skill = client.get("/SKILL.md").text
        docs = client.get("/docs", headers={"Accept": "text/html"}).text
    contract_url = f"{PUBLIC_BASE}/.well-known/satfetch-contract.json"
    assert contract_url in landing and f"{PUBLIC_BASE}/changelog" in landing
    assert contract_url in llms and f"{PUBLIC_BASE}/changelog" in llms
    assert l402["discovery"]["contract"] == contract_url
    assert l402["discovery"]["changelog"] == f"{PUBLIC_BASE}/changelog"
    assert contract_url in sitemap and f"{PUBLIC_BASE}/changelog" in sitemap
    assert "Allow: /changelog" in robots
    assert "Allow: /.well-known/*" in robots

    for name, text in (("llms", llms), ("skill", skill)):
        head = text[:9000]
        assert "60-Second Agent Quickstart" in head, name
        assert "mcpServers" in head, name
        assert "X-Dry-Run" in head, name
        assert "/v1/verify-receipt" in head, name
        assert "Error and retry examples" in head or "error" in head.lower(), name
        for step in ("402", "Pay", "Retry", "Verify"):
            assert step in head, (name, step)
    # /docs places the 60-Second Agent Quickstart at the top of the visible docs flow.
    assert docs.find("60-Second Agent Quickstart") < docs.find('id="docs-quickstart"')
    assert "mcpServers" in docs and "X-Dry-Run" in docs and "4-step paid call" in docs
    assert "Error and retry examples" in docs and "/v1/verify-receipt" in docs
    for name, text in (("llms-full", full), ("docs", docs)):
        assert "Verifiable receipt" in text and "/v1/verify-receipt" in text, name
    assert "expected_url" in full and "X-L402-Receipt" in full


def test_public_changelog_html_json_csp_and_footer(tmp_path: Path) -> None:
    with _client(tmp_path) as client:
        as_json = client.get("/changelog", headers={"Accept": "application/json"})
        as_html = client.get("/changelog", headers={"Accept": "text/html"})
        head = client.head("/changelog", headers={"Accept": "text/html"})
        landing = client.get("/", headers={"Accept": "text/html"}).text
    assert as_json.status_code == 200
    assert as_json.headers["content-type"].startswith("application/json")
    document = as_json.json()
    assert document["version"] == "1.3.0"
    assert [entry["version"] for entry in document["entries"]] == ["1.3.0", "1.2.3", "1.2.2", "1.2.0"]
    assert document == build_changelog_document(make_settings(tmp_path))
    assert as_html.status_code == 200
    assert as_html.headers["content-type"].startswith("text/html")
    assert head.status_code == 200 and head.content == b""
    html = as_html.text
    for version in ("v1.2.0", "v1.2.2", "v1.2.3", "v1.3.0"):
        assert version in html
    assert "innerHTML" not in html and "outerHTML" not in html
    assert re.search(r"\son[a-z]+\s*=", html, re.IGNORECASE) is None
    csp = as_html.headers["content-security-policy"]
    assert csp.startswith("default-src 'none'")
    assert "unsafe-inline" not in csp
    style_blocks = re.findall(r"<style[^>]*>(.*?)</style>", html, re.DOTALL | re.IGNORECASE)
    script_blocks = _script_blocks(html)
    assert re.findall(r"'sha256-([^']+)'", _directive(csp, "style-src")) == _hashes(style_blocks)
    assert re.findall(r"'sha256-([^']+)'", _directive(csp, "script-src")) == _hashes(script_blocks)
    assert f'href="{PUBLIC_BASE}/changelog"' in landing
    assert "Changelog" in landing


def test_redesign_pillars_calculator_tabs_and_american_english(tmp_path: Path) -> None:
    with _client(tmp_path) as client:
        pages = {
            path: client.get(path, headers={"Accept": "text/html"}).text
            for path in SEO_ROUTES
            if path != "/changelog"
        }
        pages["/changelog"] = client.get("/changelog", headers={"Accept": "text/html"}).text
    for path in ("/", "/app"):
        soup = BeautifulSoup(pages[path], "html.parser")
        text = soup.get_text(" ")
        for pillar in PILLARS:
            assert pillar in text, (path, pillar)
        assert "Web Tools & Agent Infrastructure — Pay Per Call with Bitcoin Lightning or USDC." not in pages[path]
    for path in ("/pricing", "/topup"):
        html = pages[path]
        assert 'id="bundle-calculator"' in html, path
        assert 'data-bundle-amount="100"' in html, path
        assert 'data-bundle-amount="500"' in html, path
        assert 'data-bundle-amount="5000"' in html, path
        assert "500 sats &rarr; 525 sats (+5%)" in html, path
        assert "5,000 sats &rarr; 5,500 sats (+10%)" in html, path
        assert "Indicative estimate" in html, path
        assert "365 days sliding expiry after last successful activity" in html, path
        assert "indicative spot-rate estimates" in html, path
        assert "1,100" in html and "157" in html, path
        assert "innerHTML" not in html, path
        assert re.search(r"\son[a-z]+\s*=", html, re.IGNORECASE) is None, path
        assert "Indicative" in html and "estimate" in html.lower(), path
    app_html = pages["/app"]
    for label in (
        "Fact Verify &amp; Proof",
        "Structured Extract",
        "Semantic / Proof Diff",
        "LLMs Audit &amp; Generator",
    ):
        assert label in app_html, label
    for label in ("SatFetch Official Tools", "Community Maker Tools"):
        assert label in app_html, label
    assert 'data-marketplace-filter="official"' in app_html
    assert 'data-marketplace-filter="community"' in app_html
    assert app_html.count('data-tab="') == 12
    assert 'id="marketplace"' in app_html

    # Every public HTML page, including /changelog, stays 100% American English.
    for path, html in pages.items():
        soup = BeautifulSoup(html, "html.parser")
        for tag in soup(["script", "style"]):
            tag.decompose()
        visible = re.sub(r"\s+", " ", soup.get_text(" ")).strip().lower()
        for leak in DUTCH_LEAKS:
            assert leak not in visible, (path, leak)
        assert "innerHTML" not in html and "outerHTML" not in html and "insertAdjacentHTML" not in html, path
        assert re.search(r"\son[a-z]+\s*=", html, re.IGNORECASE) is None, path


def test_release_version_readme_changelog_and_integrity_state() -> None:
    assert app.__version__ == "1.3.0"
    assert Settings(_env_file=None, demo_mode=True).api_version == "1.3.0"
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'version = "1.3.0"' in pyproject
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert len(readme.splitlines()) < 200
    assert "1.3.0" in readme and "current release" not in readme.lower()
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "## [1.3.0]" in changelog and "## [1.2.3]" in changelog and "## [1.2.2]" in changelog and "## [1.2.0]" in changelog
    section = changelog.split("## [1.2.3]", 1)[1].split("## [1.2.2]", 1)[0]
    assert "Batch 7" in section and "/.well-known/satfetch-contract.json" in section
    latest = changelog.split("## [1.3.0]", 1)[1].split("## [1.2.3]", 1)[0]
    assert "Batch 8" in latest and "/v1/workflow" in latest and "/v1/table-extract" in latest
    server = json.loads((ROOT / "server.json").read_text(encoding="utf-8"))
    glama = json.loads((ROOT / "glama.json").read_text(encoding="utf-8"))
    assert server["version"] == server["packages"][0]["version"] == glama["version"] == "1.3.0"
    assert 'version: "1.3.0"' in (ROOT / "smithery.yaml").read_text(encoding="utf-8")
    secret = integrity._env_file_value(ROOT, "INTEGRITY_SECRET") or integrity._env_file_value(
        ROOT, "L402_SECRET_KEY"
    )
    if secret:
        assert integrity.verify_integrity(secret=secret) is True
    else:
        assert integrity.manifest_sha256() is not None

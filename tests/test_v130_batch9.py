"""SatFetch v1.3.0 Batch 9 regression and red-team tests for /proofs and sync."""

from __future__ import annotations

import ast
import asyncio
import base64
import hashlib
import json
import re
from pathlib import Path

from bs4 import BeautifulSoup
from fastapi.testclient import TestClient

import mcp_server
from app.catalog import ENDPOINTS, PROOFS_PATH, TABLE_EXTRACT_PATH, WORKFLOW_PATH
from app.discovery import (
    build_llms_full_txt,
    build_llms_txt,
    build_satfetch_contract,
)
from app.pages import build_changelog_document, build_proofs_page, proofs_script_sha256
from app.seo import FAQ_BY_PATH, SEO_ROUTES
from test_suite import (
    PUBLIC_BASE,
    FakeAuditor,
    FakeFetcher,
    FakeRenderer,
    make_app,
    make_settings,
)

ROOT = Path(__file__).resolve().parent.parent


def _client(tmp_path: Path) -> TestClient:
    settings = make_settings(tmp_path)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor(), renderer=FakeRenderer())
    return TestClient(app)


def _csp_directive(csp: str, name: str) -> str:
    return next(piece.strip() for piece in csp.split(";") if piece.strip().startswith(name))


def test_proofs_page_is_public_strict_csp_hashed_and_listed_in_discovery(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    with _client(tmp_path) as client:
        response = client.get(PROOFS_PATH, headers={"Accept": "text/html"})
        head = client.head(PROOFS_PATH)
        sitemap = client.get("/sitemap.xml").text
        robots = client.get("/robots.txt").text
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert response.headers["cache-control"] == "no-store"
    assert head.status_code == 200 and head.content == b""
    html = response.text
    csp = response.headers["content-security-policy"]
    assert csp == head.headers["content-security-policy"]
    assert csp.startswith("default-src 'none'")
    assert "connect-src 'self'" in csp
    assert "form-action 'self'" in csp
    assert "unsafe-inline" not in csp
    style_blocks = re.findall(r"<style[^>]*>(.*?)</style>", html, re.DOTALL | re.IGNORECASE)
    script_blocks = re.findall(r"<script[^>]*>(.*?)</script>", html, re.DOTALL | re.IGNORECASE)
    assert re.findall(r"'sha256-([^']+)'", _csp_directive(csp, "style-src")) == [
        base64.b64encode(hashlib.sha256(block.encode("utf-8")).digest()).decode("ascii")
        for block in style_blocks
    ]
    assert re.findall(r"'sha256-([^']+)'", _csp_directive(csp, "script-src")) == [
        base64.b64encode(hashlib.sha256(block.encode("utf-8")).digest()).decode("ascii")
        for block in script_blocks
    ]
    plain_scripts = re.findall(r"<script>(.*?)</script>", html, re.DOTALL)
    assert len(plain_scripts) == 1
    assert base64.b64encode(hashlib.sha256(plain_scripts[0].encode("utf-8")).digest()).decode("ascii") in csp
    assert f"{PUBLIC_BASE}/proofs" in sitemap
    assert "Allow: /proofs" in robots
    assert "/proofs" in SEO_ROUTES
    assert len(FAQ_BY_PATH["/proofs"]) >= 4
    soup = BeautifulSoup(html, "html.parser")
    assert soup.find("h1").get_text(" ", strip=True)
    assert len(soup.find_all("h2")) >= 4
    assert len(soup.find_all("form")) == 2
    assert f'href="{PUBLIC_BASE}/app"' in html
    assert f'href="{PUBLIC_BASE}/docs"' in html
    assert f'href="{PUBLIC_BASE}/changelog"' in html
    assert f'href="{PUBLIC_BASE}/proofs"' in html


def test_proofs_page_has_forms_feed_controls_and_dom_sink_safety(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    html = build_proofs_page(settings)
    plain = re.search(r"<script>(.*?)</script>", html, re.DOTALL).group(1)
    plain_digest = base64.b64encode(hashlib.sha256(plain.encode("utf-8")).digest()).decode("ascii")
    assert proofs_script_sha256(settings) == f"sha256-{plain_digest}"
    for needle in (
        'id="receipt-form"',
        'name="receipt"',
        'id="attestation-form"',
        'name="attestation_id"',
        'name="expected_url"',
        'name="response_sha256"',
        'id="proofs-result"',
        'id="proofs-status"',
        'id="feed-table"',
        'id="refresh-feed"',
        'id="feed-endpoint"',
        'id="feed-older"',
        'id="feed-status"',
        'id="verify-receipt-button"',
        'id="verify-attestation-button"',
    ):
        assert needle in html, needle
    assert "/v1/verify-receipt" in html
    assert "/v1/attestation/verify" in html
    assert "/v1/attestations?limit=50" in html
    assert "expected_content_sha256" in html
    assert "/proofs" in html
    assert "X-L402-Receipt" in html
    for token in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
        assert token not in html, token
    assert re.search(r"\son[a-z]+\s*=", html, re.IGNORECASE) is None
    assert "createElement" in html and "textContent" in html
    assert "javascript:" not in html.lower()
    source = (ROOT / "app" / "pages.py").read_text(encoding="utf-8")
    for token in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
        assert token not in source, token


def test_proofs_page_verifies_against_live_free_endpoints(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    with _client(tmp_path) as client:
        missing = client.post("/v1/verify-receipt", json={"receipt": "bad.token"})
        assert missing.status_code in (400, 401, 422)
        assert "receipt" in client.post("/v1/verify-receipt", json={"receipt": "bad.token"}).text.lower()
        bad_attestation = client.post("/v1/attestation/verify", json={"attestation_id": "0" * 16})
        assert bad_attestation.status_code in (400, 404, 422)
        feed = client.get("/v1/attestations?limit=50")
        assert feed.status_code == 200
        body = feed.json()
        assert body["feed"] == "observation_attestations"
        assert body["append_only"] is True
        assert isinstance(body["attestations"], list)
        assert body["limit"] == 50
        filtered = client.get("/v1/attestations?limit=5&endpoint=/v1/table-extract")
        assert filtered.status_code == 200
        assert filtered.json()["limit"] == 5
    assert settings.api_version == "1.3.0"


def test_contract_discovery_and_payment_documents_sync_workflow_and_table_extract(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    contract = build_satfetch_contract(settings)
    assert contract["version"] == "1.3.0"
    assert contract["links"]["proofs"] == f"{PUBLIC_BASE}/proofs"
    assert contract["links"]["proofs_page"] == f"{PUBLIC_BASE}/proofs"
    paths = {entry["path"]: entry for entry in contract["endpoints"]}
    assert WORKFLOW_PATH in paths and TABLE_EXTRACT_PATH in paths
    workflow = paths[WORKFLOW_PATH]
    assert workflow["method"] == "POST"
    assert workflow["dynamic_pricing"] is True
    assert workflow["min_steps"] == 2 and workflow["max_steps"] == 4
    assert workflow["min_price_sats"] == 10
    assert workflow["max_price_sats"] == 250
    assert workflow["partial_pro_rata"] is True
    assert set(workflow["allowed_tools"]) == {
        "web_search",
        "clean_markdown",
        "extract_metadata",
        "structured_extract",
        "table_extract",
        "fact_verify",
    }
    table = paths[TABLE_EXTRACT_PATH]
    assert table["price_sats"] == 20
    assert table["static_price_sats"] == 20
    assert table["render_js_price_sats"] == 45
    assert table["attested"] is True
    assert contract["workflow"]["path"] == WORKFLOW_PATH
    assert contract["workflow"]["min_price_sats"] == 10
    assert contract["workflow"]["max_price_sats"] == 250
    assert contract["table_extract"]["path"] == TABLE_EXTRACT_PATH
    assert contract["table_extract"]["render_js_price_sats"] == 45
    assert "/v1/workflow" in contract["fair_billing_rules"]["partial_pro_rata"]["endpoints"]
    proof = contract["proof_layer"]
    assert proof["explorer"] == f"{PUBLIC_BASE}/proofs"
    assert proof["explorer_path"] == "/proofs"
    assert proof["verify_endpoint"].endswith("/v1/verify-receipt")
    assert proof["verify_optional_fields"] == ["expected_url", "response_sha256"]
    assert "expected_content_sha256" in proof["attestation_verify_optional_fields"]
    assert proof["attestations_feed"] == f"{PUBLIC_BASE}/v1/attestations"

    with _client(tmp_path) as client:
        l402 = client.get("/.well-known/l402.json").json()
        x402 = client.get("/.well-known/x402").json()
        contract_http = client.get("/.well-known/satfetch-contract.json").json()
        llms = build_llms_txt(settings)
        llms_full = build_llms_full_txt(settings)
    assert contract_http["links"]["proofs"] == f"{PUBLIC_BASE}/proofs"
    l402_paths = {entry["path"] for entry in l402["endpoints"]}
    assert WORKFLOW_PATH in l402_paths and TABLE_EXTRACT_PATH in l402_paths
    assert l402["proofs_page"] == f"{PUBLIC_BASE}/proofs"
    assert l402["workflow"]["path"] == WORKFLOW_PATH
    assert l402["table_extract"]["render_js_price_sats"] == 45
    x402_prices = {entry["path"]: entry for entry in x402["x402"]["prices"]}
    assert WORKFLOW_PATH in x402_prices and TABLE_EXTRACT_PATH in x402_prices
    assert x402_prices[WORKFLOW_PATH]["dynamic_pricing"] is True
    assert x402_prices[WORKFLOW_PATH]["min_price_sats"] == 10
    assert x402_prices[WORKFLOW_PATH]["max_price_sats"] == 250
    assert x402_prices[TABLE_EXTRACT_PATH]["render_js_price_sats"] == 45
    assert f"{PUBLIC_BASE}/proofs" in llms
    assert "/v1/verify-receipt" in llms_full
    assert "/v1/attestation/verify" in llms_full
    assert "/v1/attestations?limit=50" in llms_full
    assert WORKFLOW_PATH in llms and TABLE_EXTRACT_PATH in llms


def test_mcp_tools_changelog_server_manifest_and_static_assets_are_synced(tmp_path: Path) -> None:
    registered = {tool.name for tool in asyncio.run(mcp_server.mcp.list_tools())}
    assert {"workflow", "table_extract"} <= registered
    tools = {tool.name: tool for tool in asyncio.run(mcp_server.mcp.list_tools())}
    assert "2-4" in (tools["workflow"].description or "") or "2 to 4" in (tools["workflow"].description or "")
    assert "20 sats" in (tools["table_extract"].description or "")
    assert "45 sats" in (tools["table_extract"].description or "")
    assert "response_sha256" in (tools["verify_receipt"].description or "")
    assert "response_sha256" in tools["verify_receipt"].input_schema["properties"]
    tree = ast.parse((ROOT / "app" / "discovery.py").read_text(encoding="utf-8"))
    triggers = None
    for node in tree.body:
        if isinstance(node, ast.AnnAssign) and getattr(node.target, "id", "") == "_ACTION_TRIGGERS":
            triggers = node.value
        elif isinstance(node, ast.Assign) and any(getattr(t, "id", "") == "_ACTION_TRIGGERS" for t in node.targets):
            triggers = node.value
    assert isinstance(triggers, ast.Dict)
    trigger_keys = [key.value for key in triggers.keys if isinstance(key, ast.Constant) and isinstance(key.value, str)]
    assert len(trigger_keys) == len(set(trigger_keys))
    assert {"workflow", "table_extract"} <= set(trigger_keys)
    server = json.loads((ROOT / "server.json").read_text(encoding="utf-8"))
    meta = server["_meta"]["io.modelcontextprotocol.registry/publisher-provided"]
    assert {"workflow", "table_extract"} <= set(meta["actionTriggers"])
    settings = make_settings(tmp_path)
    document = build_changelog_document(settings)
    assert document["version"] == "1.3.0"
    latest = document["entries"][0]
    assert latest["version"] == "1.3.0"
    serialized = json.dumps(latest)
    for needle in ("/proofs", "/v1/workflow", "/v1/table-extract", "Batch 9", "verify-receipt", "attestations"):
        assert needle in serialized, needle
    assert document["links"]["proofs"] == f"{PUBLIC_BASE}/proofs"
    with _client(tmp_path) as client:
        html = client.get("/changelog", headers={"Accept": "text/html"}).text
    assert "/proofs" in html and "/v1/workflow" in html and "/v1/table-extract" in html
    assert "Batch 9" in html
    docs = (ROOT / "docs" / "index.html").read_text(encoding="utf-8")
    assert "/proofs" in docs
    assert "Live Proof &amp; Receipt Explorer" in docs
    manifest_paths = {spec.path for spec in ENDPOINTS}
    assert WORKFLOW_PATH in manifest_paths and TABLE_EXTRACT_PATH in manifest_paths

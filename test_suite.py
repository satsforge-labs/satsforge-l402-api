"""Pytest suite for the L402 Web Tools API.

Run from the project root:  .venv/Scripts/python.exe -m pytest -q
"""

from __future__ import annotations

import asyncio
import copy
import gzip
import hashlib
import json
import logging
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

import app.lightning as lightning_module
import app.markdown_service as markdown_module
import mcp_server
from app.catalog import ENDPOINTS_BY_PATH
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
    SSRFBlockedError,
    TooManyRedirectsError,
    UnsupportedContentTypeError,
    UpstreamTooLargeError,
)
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
from app.revenue import RevenueTracker, build_revenue_report
from app.security import (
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

from bs4 import BeautifulSoup

PROJECT_ROOT = Path(__file__).resolve().parent
PUBLIC_BASE = "https://api.example.test"
TEST_PREIMAGE = "0123456789abcdef" * 4
OTHER_PREIMAGE = "fedcba9876543210" * 4
TEST_SECRET = "3f9a1c7e5b2d4f6a8c0e1d3b5a7c9e2f4d6b8a0c1e3f5a7b9d1c3e5f7a9b0d2c"
TEST_PAYMENT_HASH = hashlib.sha256(bytes.fromhex(TEST_PREIMAGE)).hexdigest()


# ---------------------------------------------------------------------------
# Fixtures and helpers
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _isolate_app_environment(monkeypatch: pytest.MonkeyPatch) -> None:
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
        "L402_MCP_DEMO_PREIMAGE",
    ):
        monkeypatch.delenv(name, raising=False)


def make_settings(tmp_path: Path, **overrides: Any) -> Settings:
    values: dict[str, Any] = {
        "_env_file": None,
        "public_base_url": PUBLIC_BASE,
        "demo_mode": True,
        "demo_preimage": SecretStr(TEST_PREIMAGE),
        "l402_secret_key": SecretStr(TEST_SECRET),
        "revenue_ledger_path": tmp_path / "revenue.jsonl",
        "rate_limit_requests": 1000,
        "rate_limit_window_seconds": 60,
        "trust_proxy_headers": False,
    }
    values.update(overrides)
    return Settings(**values)


def make_prod_settings(tmp_path: Path, **overrides: Any) -> Settings:
    values: dict[str, Any] = {
        "demo_mode": False,
        "lightning_provider": "lnbits",
        "lnbits_url": "https://lnbits.example.test",
        "lnbits_invoice_key": SecretStr("lnbits-invoice-key-for-tests"),
    }
    values.update(overrides)
    return make_settings(tmp_path, **values)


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
    def __init__(self, *, html: str | None = None, page: FetchedPage | None = None, error: Exception | None = None) -> None:
        self._html = html if html is not None else SAMPLE_ARTICLE_HTML
        self._page = page
        self.error = error
        self.calls: list[dict[str, Any]] = []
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
            )
        return FetchedPage(
            requested_url=url,
            url=url,
            status_code=200,
            content_type="text/html",
            text=self._html,
            size_bytes=len(self._html.encode("utf-8")),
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


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------


def test_env_example_is_valid_demo_configuration() -> None:
    settings = Settings(_env_file=str(PROJECT_ROOT / ".env.example"))
    assert settings.demo_mode is True
    assert settings.public_base_url == "http://localhost:8000"
    assert settings.revenue_goal_sats == 20000
    assert settings.trust_proxy_headers is False
    assert settings.demo_preimage.get_secret_value() == TEST_PREIMAGE
    assert settings.lnbits_invoice_key.get_secret_value().startswith("fake-")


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
    nwc_settings = make_prod_settings(tmp_path, lightning_provider="alby_nwc", alby_nwc_url=SecretStr(nwc_url))
    monkeypatch.setattr(lightning_module, "AlbyNwcBackend", lambda url: ("nwc-backend", url))
    assert create_lightning_backend(nwc_settings) == ("nwc-backend", nwc_url)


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
    app = create_app(settings, fetcher=fetcher, auditor=auditor)
    with TestClient(app) as client:
        index = client.get("/")
        assert index.status_code == 200
        index_data = index.json()
        assert index_data["demo_mode"] is True
        assert {item["path"]: item["price_sats"] for item in index_data["paid_endpoints"]} == {
            "/v1/clean-markdown": 10,
            "/v1/extract-metadata": 5,
            "/v1/dns-ssl-audit": 15,
        }
        assert index_data["discovery"]["llms_txt"] == f"{PUBLIC_BASE}/llms.txt"
        assert index.headers["x-content-type-options"] == "nosniff"
        assert index.headers["x-frame-options"] == "DENY"
        assert index.headers["referrer-policy"] == "no-referrer"

        health = client.get("/healthz")
        assert health.status_code == 200
        assert health.json() == {"status": "ok", "service": settings.app_name, "version": settings.api_version, "demo_mode": True}

        llms = client.get("/llms.txt")
        assert llms.status_code == 200
        assert llms.headers["content-type"].startswith("text/plain")
        text = llms.text
        assert text.startswith("# L402 Web Tools API")
        for needle in (
            f"Base URL: {PUBLIC_BASE}",
            "POST /v1/clean-markdown - 10 sats",
            "POST /v1/extract-metadata - 5 sats",
            "POST /v1/dns-ssl-audit - 15 sats",
            "WWW-Authenticate: L402 macaroon=\"...\", invoice=\"...\"",
            "Authorization: L402 <macaroon>:<preimage>",
            "HTTP 402",
            "DEMO_MODE=true",
            "mcp_server.py",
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
            "/v1/dns-ssl-audit": 15,
        }
        assert plugin_data["x-l402"]["demo_mode"] is True

        manifest = client.get("/.well-known/mcp.json")
        assert manifest.status_code == 200
        manifest_data = manifest.json()
        assert manifest_data["name"] == "l402-web-tools"
        assert [tool["name"] for tool in manifest_data["tools"]] == ["clean_markdown", "extract_metadata", "dns_ssl_audit"]
        assert [tool["price_sats"] for tool in manifest_data["tools"]] == [10, 5, 15]
        assert manifest_data["tools"][0]["endpoint"] == f"{PUBLIC_BASE}/v1/clean-markdown"
        assert manifest_data["tools"][2]["input_schema"]["required"] == ["domain"]
        assert manifest_data["server"]["command"] == "python"
        assert manifest_data["server"]["args"] == ["mcp_server.py"]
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
        for path, price in (("/v1/clean-markdown", 10), ("/v1/extract-metadata", 5), ("/v1/dns-ssl-audit", 15)):
            operation = schema["paths"][path]["post"]
            assert operation["x-price-sats"] == price
            assert operation["security"] == [{"L402": []}]
            assert "402" in operation["responses"]
            assert "503" in operation["responses"]
            assert "requestBody" in operation
        for free_path in ("/llms.txt", "/.well-known/ai-plugin.json", "/.well-known/mcp.json", "/healthz"):
            assert free_path in schema["paths"]
        for path in ("/v1/clean-markdown", "/v1/extract-metadata", "/v1/dns-ssl-audit"):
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
        assert "L402" in schema["info"]["description"]
        assert "DEMO_MODE=true" in schema["info"]["description"]


def test_discovery_production_mode_hides_demo_details(tmp_path: Path) -> None:
    settings = make_prod_settings(tmp_path)
    app = create_app(settings, lightning_backend=FakeLightningBackend(), fetcher=FakeFetcher(), auditor=FakeAuditor())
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
    app = create_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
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
        assert 0 < data["expires_in_seconds"] <= 600
        assert isinstance(data["instructions"], list) and len(data["instructions"]) == 3
        assert f"Authorization: L402 {data['macaroon']}:{TEST_PREIMAGE}" in " ".join(data["instructions"])
        assert data["discovery"] == {
            "llms_txt": f"{PUBLIC_BASE}/llms.txt",
            "openapi": f"{PUBLIC_BASE}/openapi.json",
            "mcp_manifest": f"{PUBLIC_BASE}/.well-known/mcp.json",
        }
        combined = response.text + www
        assert TEST_SECRET not in combined
        macaroon = Macaroon.deserialize(data["macaroon"])
        assert macaroon.location == PUBLIC_BASE
        assert macaroon.identifier.startswith("l402:")
        caveats = {c.caveat_id.split("=", 1)[0]: c.caveat_id.split("=", 1)[1] for c in macaroon.caveats}
        assert set(caveats) == {"payment_id", "payment_hash", "amount_sats", "resource", "expires_at"}
        assert caveats["resource"] == path and caveats["amount_sats"] == str(price)
        assert caveats["payment_hash"] == data["payment_hash"]
        assert response.headers["x-ratelimit-limit"] == "1000"


def test_demo_paid_flow_clean_markdown_logs_revenue_and_blocks_replay(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    fetcher = FakeFetcher()
    app = create_app(settings, fetcher=fetcher, auditor=FakeAuditor())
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

        ledger_lines = (tmp_path / "revenue.jsonl").read_text(encoding="utf-8").strip().splitlines()
        assert len(ledger_lines) == 1
        record = json.loads(ledger_lines[0])
        assert record["endpoint"] == "/v1/clean-markdown"
        assert record["amount_sats"] == 10
        assert record["provider"] == "demo"
        assert record["payment_hash"] == TEST_PAYMENT_HASH
        assert "preimage" not in json.dumps(record).lower()
        assert "preimage" not in ledger_lines[0]

        replay = client.post(
            "/v1/clean-markdown",
            json={"url": "https://example.com/article"},
            headers=auth_headers(challenge),
        )
        assert replay.status_code == 402
        assert replay.json()["reason"] == "token_already_used"
        assert replay.headers["www-authenticate"].startswith("L402 ")
        records = [json.loads(line) for line in (tmp_path / "revenue.jsonl").read_text(encoding="utf-8").splitlines()]
        assert len(records) == 1
        assert app.state.revenue.total_sats == 10
        assert app.state.revenue.payment_count == 1


def test_demo_paid_flow_extract_metadata(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    fetcher = FakeFetcher(html=METADATA_HTML)
    app = create_app(settings, fetcher=fetcher, auditor=FakeAuditor())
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
        assert app.state.revenue.total_sats == 5


def test_demo_paid_flow_dns_ssl_audit(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    auditor = FakeAuditor()
    app = create_app(settings, fetcher=FakeFetcher(), auditor=auditor)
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
        assert app.state.revenue.total_sats == 15


def test_invalid_mismatched_and_tampered_tokens_receive_402(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, rate_limit_requests=1000)
    app = create_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        challenge = request_challenge(client, "/v1/clean-markdown", {"url": "https://example.com/article"})
        url_payload = {"url": "https://example.com/article"}

        for header, reason in (
            ("Basic dXNlcjpwYXNz", "malformed_authorization"),
            ("L402 abcdef", "malformed_authorization"),
            (f"L402 {challenge['macaroon']}:{'0' * 64}", "invalid_preimage"),
            (f"L402 {challenge['macaroon'][:-6]}AAAAAA:{TEST_PREIMAGE}", "invalid_macaroon"),
        ):
            response = client.post("/v1/clean-markdown", json=url_payload, headers={"Authorization": header})
            assert response.status_code == 402, (header, response.text)
            assert response.json()["reason"] == reason

        wrong_resource = client.post("/v1/extract-metadata", json=url_payload, headers=auth_headers(challenge))
        assert wrong_resource.status_code == 402
        assert wrong_resource.json()["reason"] == "token_wrong_resource"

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
        assert wrong_price.status_code == 402
        assert wrong_price.json()["reason"] == "token_wrong_price"

        # None of the rejected tokens consumed the valid challenge or produced revenue.
        assert app.state.revenue.total_sats == 0
        valid = client.post("/v1/clean-markdown", json=url_payload, headers=auth_headers(challenge))
        assert valid.status_code == 200
        assert app.state.revenue.total_sats == 10


async def test_l402_service_expiry_macaroons_and_invalid_backend_invoice(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, invoice_expiry_seconds=300)
    clock = [1_700_000_000.0]
    revenue = RevenueTracker(tmp_path / "service-ledger.jsonl", 20_000)
    service = L402Service(settings, DemoBackend(TEST_PREIMAGE), revenue, now_fn=lambda: clock[0])
    spec = ENDPOINTS_BY_PATH["/v1/clean-markdown"]

    challenge = await service.create_challenge(spec)
    assert challenge.expires_at == 1_700_000_300
    assert challenge.expires_in_seconds == 300
    assert challenge.payment_hash == TEST_PAYMENT_HASH
    assert challenge.price_sats == 10 and challenge.resource == "/v1/clean-markdown"
    macaroon = Macaroon.deserialize(challenge.macaroon)
    caveat_keys = {caveat.caveat_id.split("=", 1)[0] for caveat in macaroon.caveats}
    assert caveat_keys == {"payment_id", "payment_hash", "amount_sats", "resource", "expires_at"}
    assert macaroon.identifier == "l402:" + dict(c.caveat_id.split("=", 1) for c in macaroon.caveats)["payment_id"]

    clock[0] += 301
    expired = await service.verify_authorization(f"L402 {challenge.macaroon}:{TEST_PREIMAGE}", spec)
    assert expired.valid is False and expired.reason == "token_expired"
    assert revenue.total_sats == 0

    fresh = await service.create_challenge(spec)
    ok = await service.verify_authorization(f"L402 {fresh.macaroon}:{TEST_PREIMAGE}", spec)
    assert ok.valid is True and ok.total_sats == 10
    replay = await service.verify_authorization(f"L402 {fresh.macaroon}:{TEST_PREIMAGE}", spec)
    assert replay.valid is False and replay.reason == "token_already_used"
    assert revenue.total_sats == 10

    class BadInvoiceBackend:
        provider_name = "bad"

        async def create_invoice(self, *, amount_sats: int, memo: str, expiry_seconds: int) -> Invoice:
            return Invoice(payment_hash="not-hex", invoice="lnbc1")

        async def get_payment_status(self, payment_hash: str) -> PaymentStatus:
            return PaymentStatus(paid=True, preimage=TEST_PREIMAGE)

        async def close(self) -> None:
            return None

    bad_service = L402Service(settings, BadInvoiceBackend(), RevenueTracker(tmp_path / "bad-ledger.jsonl", 100))
    with pytest.raises(LightningError):
        await bad_service.create_challenge(spec)


def test_real_provider_flow_failure_modes_and_lifecycle(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    settings = make_prod_settings(tmp_path)
    backend = FakeLightningBackend()
    fetcher = FakeFetcher()
    auditor = FakeAuditor()
    app = create_app(settings, lightning_backend=backend, fetcher=fetcher, auditor=auditor)
    payload = {"url": "https://example.com/article"}
    with TestClient(app) as client:
        first = client.post("/v1/clean-markdown", json=payload)
        assert first.status_code == 402
        data = first.json()
        assert data["demo_mode"] is False
        assert "demo_preimage" not in data
        assert "Pay the BOLT-11 invoice" in " ".join(data["instructions"])
        assert backend.invoices[-1]["amount_sats"] == 10
        assert backend.invoices[-1]["expiry_seconds"] == 600
        assert "Clean Markdown" in backend.invoices[-1]["memo"] and "10 sats" in backend.invoices[-1]["memo"]

        paid = client.post(
            "/v1/clean-markdown",
            json=payload,
            headers={"Authorization": f"L402 {data['macaroon']}:{TEST_PREIMAGE}"},
        )
        assert paid.status_code == 200, paid.text
        assert paid.headers["x-l402-paid-sats"] == "10"
        assert backend.status_calls == 1
        assert app.state.revenue.total_sats == 10
        record = json.loads((tmp_path / "revenue.jsonl").read_text(encoding="utf-8").splitlines()[0])
        assert record["provider"] == "fake"

        # Unpaid invoice: valid macaroon + preimage, backend says not settled.
        backend.paid = False
        unpaid_challenge = request_challenge(client, "/v1/clean-markdown", payload)
        unpaid = client.post("/v1/clean-markdown", json=payload, headers={"Authorization": f"L402 {unpaid_challenge['macaroon']}:{TEST_PREIMAGE}"})
        assert unpaid.status_code == 402
        assert unpaid.json()["reason"] == "payment_not_settled"
        assert app.state.revenue.total_sats == 10

        # Backend says paid but returns a different preimage.
        backend.paid = True
        backend.status_preimage = OTHER_PREIMAGE
        mismatch_challenge = request_challenge(client, "/v1/clean-markdown", payload)
        mismatch = client.post("/v1/clean-markdown", json=payload, headers={"Authorization": f"L402 {mismatch_challenge['macaroon']}:{TEST_PREIMAGE}"})
        assert mismatch.status_code == 402
        assert mismatch.json()["reason"] == "invalid_preimage"
        assert app.state.revenue.total_sats == 10
        backend.status_preimage = TEST_PREIMAGE

        # Invoice creation failure -> 503.
        backend.fail_create = True
        unavailable = client.post("/v1/clean-markdown", json=payload)
        assert unavailable.status_code == 503
        assert unavailable.json()["error"] == "lightning_unavailable"
        assert unavailable.headers["retry-after"] == "5"
        backend.fail_create = False

        # Settlement lookup failure -> 503 and no consumed token / no revenue.
        fail_challenge = request_challenge(client, "/v1/clean-markdown", payload)
        backend.fail_status = True
        failed = client.post("/v1/clean-markdown", json=payload, headers={"Authorization": f"L402 {fail_challenge['macaroon']}:{TEST_PREIMAGE}"})
        assert failed.status_code == 503
        assert failed.json()["error"] == "lightning_unavailable"
        assert app.state.revenue.total_sats == 10
        backend.fail_status = False

    assert backend.closed is True
    assert fetcher.closed is True
    assert auditor.closed is True


async def test_revenue_tracker_goal_boundary_logging_persistence_and_report(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    ledger = tmp_path / "nested" / "revenue.jsonl"
    tracker = RevenueTracker(ledger, goal_sats=20, goal_label="EUR 15 Level 1 goal")

    async def record(payment_id: str, amount: int, endpoint: str = "/v1/clean-markdown") -> Any:
        return await tracker.record_payment(
            payment_id=payment_id,
            payment_hash=TEST_PAYMENT_HASH,
            endpoint=endpoint,
            amount_sats=amount,
            provider="demo",
        )

    with caplog.at_level(logging.WARNING, logger="app.revenue"):
        first = await record("pay-1", 5)
        assert first.recorded is True and first.total_sats == 5 and first.milestone_reached_now is False
        duplicate = await record("pay-1", 5)
        assert duplicate.recorded is False and duplicate.total_sats == 5
        second = await record("pay-2", 15)
        assert second.recorded is True and second.total_sats == 20 and second.milestone_reached_now is False
        assert tracker.is_consumed("pay-1") and tracker.is_consumed("pay-2")
        assert "REVENUE MILESTONE REACHED" not in caplog.text

        crossing = await record("pay-3", 1, "/v1/extract-metadata")
        assert crossing.recorded is True and crossing.total_sats == 21 and crossing.milestone_reached_now is True
        assert "REVENUE MILESTONE REACHED" in caplog.text
        assert "21 sats" in caplog.text and "20 sats" in caplog.text and "EUR 15 Level 1 goal" in caplog.text

        after = await record("pay-4", 10)
        assert after.recorded is True and after.total_sats == 31 and after.milestone_reached_now is False

    milestone_messages = [msg for msg in caplog.messages if "REVENUE MILESTONE REACHED" in msg]
    assert len(milestone_messages) == 1

    stored = [json.loads(line) for line in ledger.read_text(encoding="utf-8").splitlines()]
    assert len(stored) == 4
    assert sum(item["amount_sats"] for item in stored) == 31
    assert all("preimage" not in line.lower() for line in ledger.read_text(encoding="utf-8").splitlines())

    # A malformed trailing line is ignored on reload.
    with ledger.open("a", encoding="utf-8") as handle:
        handle.write("not-json\n")
    reloaded = RevenueTracker(ledger, goal_sats=20)
    assert reloaded.total_sats == 31
    assert reloaded.payment_count == 4
    assert reloaded.is_consumed("pay-3")
    duplicate_after_reload = await reloaded.record_payment(
        payment_id="pay-3", payment_hash=TEST_PAYMENT_HASH, endpoint="/v1/clean-markdown", amount_sats=1, provider="demo"
    )
    assert duplicate_after_reload.recorded is False
    assert reloaded.total_sats == 31

    report = build_revenue_report(ledger, 20)
    assert report["payments"] == 4
    assert report["total_sats"] == 31
    assert report["goal_sats"] == 20
    assert report["goal_exceeded"] is True
    assert report["sats_remaining_to_goal"] == 0
    assert report["per_endpoint"]["/v1/clean-markdown"] == {"payments": 3, "sats": 31 - 1}
    assert report["per_endpoint"]["/v1/extract-metadata"] == {"payments": 1, "sats": 1}


def test_api_revenue_goal_milestone_is_logged_and_returned_as_header(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    settings = make_settings(tmp_path, revenue_goal_sats=20, rate_limit_requests=1000)
    app = create_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        with caplog.at_level(logging.WARNING, logger="app.revenue"):
            first = client.post("/v1/clean-markdown", json={"url": "https://example.com/article"}, headers=auth_headers(request_challenge(client, "/v1/clean-markdown", {"url": "https://example.com/article"})))
            assert first.status_code == 200
            assert "x-revenue-milestone" not in first.headers
            second = client.post("/v1/extract-metadata", json={"url": "https://example.com/article"}, headers=auth_headers(request_challenge(client, "/v1/extract-metadata", {"url": "https://example.com/article"})))
            assert second.status_code == 200
            assert "x-revenue-milestone" not in second.headers
            assert "REVENUE MILESTONE REACHED" not in caplog.text

            third = client.post("/v1/dns-ssl-audit", json={"domain": "example.com"}, headers=auth_headers(request_challenge(client, "/v1/dns-ssl-audit", {"domain": "example.com"})))
            assert third.status_code == 200
            assert third.headers["x-revenue-milestone"] == "level-1-20-sats"
            assert "REVENUE MILESTONE REACHED" in caplog.text
            assert "30 sats" in caplog.text

            fourth = client.post("/v1/extract-metadata", json={"url": "https://example.com/article"}, headers=auth_headers(request_challenge(client, "/v1/extract-metadata", {"url": "https://example.com/article"})))
            assert fourth.status_code == 200
            assert "x-revenue-milestone" not in fourth.headers
            assert len([msg for msg in caplog.messages if "REVENUE MILESTONE REACHED" in msg]) == 1
        assert app.state.revenue.total_sats == 35
        assert app.state.revenue.payment_count == 4


def test_rate_limit_per_ip_respects_trusted_proxy_headers(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, rate_limit_requests=2, rate_limit_window_seconds=60, trust_proxy_headers=True)
    app = create_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        ip_a = {"CF-Connecting-IP": "203.0.113.10"}
        first = client.get("/healthz", headers=ip_a)
        second = client.get("/healthz", headers=ip_a)
        assert first.status_code == 200 and second.status_code == 200
        assert first.headers["x-ratelimit-limit"] == "2"
        assert first.headers["x-ratelimit-remaining"] == "1"
        assert second.headers["x-ratelimit-remaining"] == "0"
        assert int(second.headers["x-ratelimit-reset"]) >= 1

        third = client.get("/healthz", headers=ip_a)
        assert third.status_code == 429
        assert third.json()["error"] == "rate_limit_exceeded"
        assert int(third.headers["retry-after"]) >= 1
        assert third.headers["x-ratelimit-remaining"] == "0"
        assert third.headers["x-content-type-options"] == "nosniff"

        other_ip = client.get("/healthz", headers={"CF-Connecting-IP": "203.0.113.11"})
        assert other_ip.status_code == 200

        # 402 challenges also count toward the rate limit for an IP.
        ip_c = {"CF-Connecting-IP": "203.0.113.12"}
        for _ in range(2):
            assert client.post("/v1/clean-markdown", json={"url": "https://example.com/a"}, headers=ip_c).status_code == 402
        limited = client.post("/v1/clean-markdown", json={"url": "https://example.com/a"}, headers=ip_c)
        assert limited.status_code == 429

        # An invalid proxy header falls back to the next trusted header or the socket peer.
        fallback = client.get("/healthz", headers={"CF-Connecting-IP": "niet-een-ip", "X-Forwarded-For": "198.51.100.7, 10.0.0.1"})
        assert fallback.status_code == 200


def test_rate_limit_ignores_spoofed_headers_when_proxy_headers_are_not_trusted(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, rate_limit_requests=2, trust_proxy_headers=False)
    app = create_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        assert client.get("/healthz", headers={"CF-Connecting-IP": "203.0.113.1"}).status_code == 200
        assert client.get("/healthz", headers={"CF-Connecting-IP": "203.0.113.2"}).status_code == 200
        blocked = client.get("/healthz", headers={"CF-Connecting-IP": "203.0.113.3", "X-Forwarded-For": "203.0.113.4"})
        assert blocked.status_code == 429


def test_max_payload_size_is_one_mebibyte(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    app = create_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    base = b'{"url":"https://example.com/article"}'
    with TestClient(app) as client:
        over_limit = base + b" " * (1_048_577 - len(base))
        response = client.post("/v1/clean-markdown", content=over_limit, headers={"Content-Type": "application/json"})
        assert response.status_code == 413
        assert response.json() == {
            "error": "payload_too_large",
            "message": "Request body exceeds the maximum size of 1048576 bytes.",
            "max_bytes": 1048576,
        }
        assert app.state.revenue.total_sats == 0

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
        assert app.state.revenue.total_sats == 10


def test_ssrf_checks_block_private_targets_at_the_api_boundary(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, rate_limit_requests=1000)
    app = create_app(settings)  # real SafeFetcher and real DnsSslAuditor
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
            response = paid_post(client, "/v1/clean-markdown", {"url": url})
            assert response.status_code == expected_status, (url, response.text)
            assert response.json()["error"] == expected_error

        for domain, expected_status, expected_error in (
            ("foo.local", 403, "ssrf_blocked"),
            ("localhost", 403, "ssrf_blocked"),
            ("127.0.0.1", 400, "invalid_domain"),
            ("https://example.com", 400, "invalid_domain"),
        ):
            response = paid_post(client, "/v1/dns-ssl-audit", {"domain": domain})
            assert response.status_code == expected_status, (domain, response.text)
            assert response.json()["error"] == expected_error


def test_validation_errors_are_machine_readable_and_do_not_leak_large_inputs(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, rate_limit_requests=1000)
    app = create_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        for body, expected_type, expected_loc in (
            ({"url": 123}, "string_type", ["body", "url"]),
            ({"url": "https://example.com", "extra": 1}, "extra_forbidden", ["body", "extra"]),
            ({}, "missing", ["body", "url"]),
        ):
            response = paid_post(client, "/v1/clean-markdown", body)
            assert response.status_code == 422
            data = response.json()
            assert data["error"] == "validation_error"
            assert data["details"][0]["type"] == expected_type
            assert data["details"][0]["loc"] == expected_loc

        huge_url = "https://example.com/" + "a" * 3000
        response = paid_post(client, "/v1/clean-markdown", {"url": huge_url})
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
    app = create_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    with TestClient(app) as client:
        not_found = client.get("/v1/unknown")
        assert not_found.status_code == 404
        assert not_found.json()["error"] == "not_found"

        wrong_method = client.get("/v1/clean-markdown")
        assert wrong_method.status_code == 405
        assert wrong_method.json()["error"] == "method_not_allowed"
        assert wrong_method.headers.get("allow") == "POST"

        redirect = client.post("/v1/clean-markdown/", json={"url": "https://example.com/a"}, follow_redirects=False)
        assert redirect.status_code in (301, 302, 307, 308)
        assert redirect.headers["location"].endswith("/v1/clean-markdown")
        assert redirect.status_code != 402
        assert app.state.revenue.total_sats == 0

        followed = client.post("/v1/clean-markdown/", json={"url": "https://example.com/a"})
        assert followed.status_code == 402


def test_unexpected_errors_return_generic_json_500_without_leaking_details(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    settings = make_settings(tmp_path)
    app = create_app(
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
    assert response.json() == {"error": "internal_error", "message": "An internal error occurred."}
    assert "secret-internal-detail" not in response.text
    assert "Traceback" not in response.text
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert "geolocation=()" in response.headers["permissions-policy"]
    assert response.headers["cache-control"] == "no-store"
    assert app.state.revenue.total_sats == 10
    assert "Unhandled error while processing POST /v1/clean-markdown" in caplog.text


def test_invalid_input_with_valid_token_keeps_token_unused_and_books_no_revenue(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, rate_limit_requests=1000)
    app = create_app(settings, fetcher=FakeFetcher(), auditor=FakeAuditor())
    ledger = tmp_path / "revenue.jsonl"
    with TestClient(app) as client:
        payload_ok = {"url": "https://example.com/article"}
        # Without Authorization the paywall still answers 402 first, even for invalid input.
        no_auth = client.post("/v1/clean-markdown", json={"url": 123})
        assert no_auth.status_code == 402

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
        assert app.state.revenue.total_sats == 0
        assert app.state.revenue.payment_count == 0
        assert not ledger.exists()

        # The same token still works with corrected input, and is single-use afterwards.
        ok = client.post("/v1/clean-markdown", json=payload_ok, headers=headers)
        assert ok.status_code == 200, ok.text
        assert ok.headers["x-l402-paid-sats"] == "10"
        assert app.state.revenue.total_sats == 10
        assert app.state.revenue.payment_count == 1
        again = client.post("/v1/clean-markdown", json=payload_ok, headers=headers)
        assert again.status_code == 402 and again.json()["reason"] == "token_already_used"
        assert app.state.revenue.total_sats == 10

        # Domain validation happens before redemption as well.
        domain_challenge = request_challenge(client, "/v1/dns-ssl-audit", {"domain": "example.com"})
        domain_headers = auth_headers(domain_challenge)
        bad_domain = client.post(
            "/v1/dns-ssl-audit", json={"domain": "https://example.com"}, headers=domain_headers
        )
        assert bad_domain.status_code == 400 and bad_domain.json()["error"] == "invalid_domain"
        assert app.state.revenue.total_sats == 10
        good_domain = client.post("/v1/dns-ssl-audit", json={"domain": "example.com"}, headers=domain_headers)
        assert good_domain.status_code == 200 and good_domain.headers["x-l402-paid-sats"] == "15"
        assert app.state.revenue.total_sats == 25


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
    app = create_app(settings, fetcher=FakeFetcher(html=SAMPLE_ARTICLE_HTML), auditor=FakeAuditor())
    transport = httpx.ASGITransport(app=app)
    client = mcp_server.L402Client(base_url=PUBLIC_BASE, transport=transport, demo_preimage="", nwc_url="", max_price_sats=100)

    clean = await client.post_paid("/v1/clean-markdown", {"url": "https://example.com/article"})
    assert clean["title"] == "Paginatitel - Voorbeeldsite"
    assert "# Grote kop" in clean["markdown"]
    assert app.state.revenue.total_sats == 10

    metadata = await client.post_paid("/v1/extract-metadata", {"url": "https://example.com/article"})
    assert metadata["title"] == "Paginatitel - Voorbeeldsite"
    assert isinstance(metadata["external_links"], list)
    assert app.state.revenue.total_sats == 15

    audit = await client.post_paid("/v1/dns-ssl-audit", {"domain": "example.com"})
    assert audit["score"] == 100
    assert app.state.revenue.total_sats == 30
    assert app.state.revenue.payment_count == 3

    lines = (tmp_path / "revenue.jsonl").read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 3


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
                        "invoice": "lnbc15n1realinvoice",
                        "price_sats": 15,
                        "demo_mode": False,
                    },
                    headers={"WWW-Authenticate": 'L402 macaroon="MACAROON", invoice="lnbc15n1realinvoice"'},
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
    assert "lnbc15n1realinvoice" in message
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
    assert paid_invoices == ["lnbc15n1realinvoice"]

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


async def test_mcp_server_exposes_three_tools_with_prices() -> None:
    tools = await mcp_server.mcp.list_tools()
    by_name = {tool.name: tool for tool in tools}
    assert set(by_name) == {"clean_markdown", "extract_metadata", "dns_ssl_audit"}
    assert by_name["clean_markdown"].input_schema["required"] == ["url"]
    assert by_name["extract_metadata"].input_schema["required"] == ["url"]
    assert by_name["dns_ssl_audit"].input_schema["required"] == ["domain"]
    assert "10 sats" in by_name["clean_markdown"].description
    assert "5 sats" in by_name["extract_metadata"].description
    assert "15 sats" in by_name["dns_ssl_audit"].description

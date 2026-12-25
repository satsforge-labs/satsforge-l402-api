"""SSRF regression suite: private targets, redirects, schemes, ports and IDN."""

from __future__ import annotations

from typing import Any

import pytest

from app.errors import (
    FetchError,
    HostResolutionError,
    InvalidDomainError,
    InvalidURLError,
    SSRFBlockedError,
    TooManyRedirectsError,
)
from app.security import (
    RawResponse,
    SafeFetcher,
    is_ip_blocked,
    parse_and_validate_url,
    validate_target,
)

from test_suite import make_resolver


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1/",
        "http://localhost/",
        "http://10.0.0.1/admin",
        "http://172.16.0.1/",
        "http://192.168.1.10/",
        "http://169.254.169.254/latest/meta-data/",
        "http://100.64.0.1/",
        "http://[::1]/",
        "http://[fe80::1]/",
        "http://[fc00::1]/",
        "http://[::ffff:127.0.0.1]/",
        "http://0.0.0.0/",
        "http://2130706433/",
        "http://user:pass@example.com/",
        "http://example.com:8080/",
        "http://example.com:22/",
        "https://example.com:8443/",
        "file:///etc/passwd",
        "ftp://example.com/file",
        "gopher://example.com/",
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "https://example.com/" + "a" * 2049,
    ],
)
def test_ssrf_target_validation_blocks_dangerous_urls(url: str) -> None:
    with pytest.raises((SSRFBlockedError, InvalidURLError)):
        parse_and_validate_url(url)


@pytest.mark.parametrize(
    "address",
    ["127.0.0.1", "10.1.2.3", "172.31.0.1", "192.168.0.1", "169.254.169.254", "::1", "fe80::1", "fd00::1", "0.0.0.0"],
)
def test_ip_blocklist_blocks_private_and_link_local(address: str) -> None:
    assert is_ip_blocked(address) is True


def test_ssrf_dns_rebinding_redirect_chain_and_hop_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    table = ["93.184.216.34"]
    resolver = make_resolver({}, mutable={"public.test": table, "private.test": ["127.0.0.1"]})
    fetcher = SafeFetcher(resolver=resolver, max_redirects=3)

    async def first_redirect(_target: Any) -> RawResponse:
        return RawResponse(302, {"location": "http://private.test/secret"}, b"")

    monkeypatch.setattr(fetcher, "_fetch_once", first_redirect)
    with pytest.raises(SSRFBlockedError):
        __import__("asyncio").run(fetcher.fetch("https://public.test/start"))

    calls = {"n": 0}

    async def endless_redirect(_target: Any) -> RawResponse:
        calls["n"] += 1
        return RawResponse(302, {"location": "https://public.test/again"}, b"")

    monkeypatch.setattr(fetcher, "_fetch_once", endless_redirect)
    with pytest.raises(TooManyRedirectsError):
        __import__("asyncio").run(fetcher.fetch("https://public.test/start"))
    # Three redirects are allowed; the fourth response triggers the error.
    assert calls["n"] == 4

    async def ok(_target: Any) -> RawResponse:
        return RawResponse(200, {"content-type": "text/html"}, b"<html><body>ok</body></html>")

    resolver2 = make_resolver({}, mutable={"public.test": ["93.184.216.34"]})
    fetcher2 = SafeFetcher(resolver=resolver2, max_redirects=3)
    monkeypatch.setattr(fetcher2, "_fetch_once", ok)
    page = __import__("asyncio").run(fetcher2.fetch("https://public.test/"))
    assert page.status_code == 200

    # DNS rebinding after validation: the pinned backend resolves again at connect time and
    # refuses a hostname that now points to a private address before any socket is opened.
    import asyncio

    from app.security import PinnedNetworkBackend

    dns_table = {"public.test": ["93.184.216.34"]}
    resolver3 = make_resolver({}, mutable=dns_table)
    assert asyncio.run(resolver3.resolve_public_ips("public.test", 443)) == ["93.184.216.34"]
    dns_table["public.test"] = ["127.0.0.1"]

    class InnerBackend:
        def __init__(self) -> None:
            self.calls = 0

        async def connect_tcp(self, **kwargs: Any) -> Any:
            self.calls += 1
            raise AssertionError("private rebinding address must never be dialed")

    inner = InnerBackend()
    pinned = PinnedNetworkBackend(resolver3, inner=inner)  # type: ignore[arg-type]
    with pytest.raises(SSRFBlockedError):
        asyncio.run(pinned.connect_tcp("public.test", 443, 1.0))
    assert inner.calls == 0
    assert HostResolutionError is not None and FetchError is not None


def test_ssrf_unicode_nfc_homograph_and_punycode_desync_lock() -> None:
    # Precomposed IDN labels are normalized to punycode; combining marks are rejected raw.
    target = validate_target("https://m\u00fcnchen.de/path")
    assert target.host == "xn--mnchen-3ya.de"
    with pytest.raises((SSRFBlockedError, InvalidURLError)):
        validate_target("https://mu\u0308nchen.de/path")
    # Mixed Latin + Cyrillic lookalikes are rejected.
    with pytest.raises((SSRFBlockedError, InvalidURLError)):
        validate_target("https://p\u0430ypal.com/")
    with pytest.raises((SSRFBlockedError, InvalidURLError)):
        validate_target("https://ex\u0430mple.com/")
    # Bidi overrides / zero-width characters in hostnames are rejected.
    with pytest.raises((SSRFBlockedError, InvalidURLError)):
        validate_target("https://exa\u202emple.com/")
    # DNS audit domain validation uses the same IDN lock.
    from app.dns_ssl_service import validate_domain

    with pytest.raises((SSRFBlockedError, InvalidDomainError)):
        validate_domain("p\u0430ypal.com")
    with pytest.raises((SSRFBlockedError, InvalidDomainError)):
        validate_domain("exa\u200bmple.com")


def test_ssrf_safe_resolver_rejects_private_answers() -> None:
    import asyncio

    resolver = make_resolver({}, mutable={"rebind.test": ["127.0.0.1"]})
    with pytest.raises((SSRFBlockedError, HostResolutionError)):
        asyncio.run(resolver.resolve_public_ips("rebind.test", 443))

    resolver2 = make_resolver({}, mutable={"public.test": ["169.254.169.254"]})
    with pytest.raises((SSRFBlockedError, HostResolutionError)):
        asyncio.run(resolver2.resolve_public_ips("public.test", 443))

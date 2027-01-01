"""ASGI guards: security headers, per-IP rate limiting and request body size limits."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import json
import logging
import math
import os
import time
from dataclasses import dataclass
from typing import Any, Callable
from urllib.parse import urlsplit

from starlette.datastructures import Headers, MutableHeaders
from starlette.responses import Response

from .catalog import (
    TOPUP_PAGE_PATH,
    TOPUP_QR_PATH,
    TOPUP_STATUS_PATH,
    is_error_rate_limited,
    is_topup_failure_cooldown_exempt,
)
from .config import normalize_cors_origin
from .errors import StateStoreError

logger = logging.getLogger("app.api")

BODY_READ_TIMEOUT_SECONDS = 10.0


SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}

API_CSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
HTML_CSP_BASE = (
    "default-src 'none'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
    "script-src 'none'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
)
# All documentation pages are self-hosted with zero external CDN references.


def encode_json_response(payload: dict[str, Any]) -> bytes:
    """Encode a JSON body once so receipts hash the exact bytes that are sent."""
    return json.dumps(
        payload, ensure_ascii=False, allow_nan=False, indent=None, separators=(",", ":")
    ).encode("utf-8")


async def _send_json(
    scope: dict[str, Any],
    receive: Callable[..., Any],
    send: Callable[..., Any],
    status_code: int,
    payload: dict[str, Any],
    headers: dict[str, str] | None = None,
) -> None:
    response = Response(
        content=encode_json_response(payload),
        status_code=status_code,
        headers=headers,
        media_type="application/json",
    )
    await response(scope, receive, send)


def parse_ip_literal(value: str | None) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse an IP from a header entry that may be bracketed and/or carry a port."""
    if not value:
        return None
    text = value.strip()
    if not text:
        return None
    # [2001:db8::1] or [2001:db8::1]:443
    if text.startswith("["):
        end = text.find("]")
        if end == -1:
            return None
        host = text[1:end]
        remainder = text[end + 1 :]
        if remainder and not (remainder.startswith(":") and remainder[1:].isdigit()):
            return None
        text = host
    else:
        try:
            return ipaddress.ip_address(text)
        except ValueError:
            pass
        # 203.0.113.7:443 (IPv4 with a port). A bare IPv6 address never has a single colon.
        if text.count(":") == 1 and "." in text:
            host_part, _, port_part = text.partition(":")
            if host_part and port_part.isdigit():
                text = host_part
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


IPv6_BUCKET_PREFIX = 48


def normalize_client_ip(value: str | None, *, ipv6_prefix: int = IPv6_BUCKET_PREFIX) -> str | None:
    """Normalize a client IP for quotas and rate limiting.

    IPv4 stays a single address (/32). IPv6 is reduced to ``ipv6_prefix`` (default /48),
    so every address inside one /48 shares the same free-tier and rate buckets. Invoice
    reuse asks for /64 to keep distinct hosts inside one /48 separate.
    """
    if not value:
        return None
    raw = value.strip()
    if not raw:
        return None
    try:
        prefix = int(ipv6_prefix)
    except (TypeError, ValueError):
        prefix = IPv6_BUCKET_PREFIX
    if not 1 <= prefix <= 128:
        prefix = IPv6_BUCKET_PREFIX
    # Already normalized IPv6 prefix: normalize again so callers stay idempotent.
    if raw.endswith(f"/{prefix}") and ":" in raw:
        try:
            network = ipaddress.IPv6Network(raw, strict=False)
            if network.prefixlen == prefix:
                return str(network)
        except ValueError:
            return None
    ip = parse_ip_literal(raw)
    if ip is None:
        return None
    if isinstance(ip, ipaddress.IPv6Address):
        mapped = ip.ipv4_mapped
        if mapped is not None:
            return str(mapped)
        return str(ipaddress.IPv6Network(f"{ip}/{prefix}", strict=False))
    return str(ip)


def _normalized_ip_network(
    raw: str,
    *,
    ipv4_prefix: int,
    ipv6_prefix: int,
) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    """Parse an IP literal or CIDR and map IPv4-mapped IPv6 to the IPv4 family."""
    if "/" not in raw:
        ip = parse_ip_literal(raw)
        if ip is None:
            return None
        if isinstance(ip, ipaddress.IPv6Address):
            mapped = ip.ipv4_mapped
            if mapped is not None:
                return ipaddress.IPv4Network(f"{mapped}/{ipv4_prefix}", strict=False)
            return ipaddress.IPv6Network(f"{ip}/{ipv6_prefix}", strict=False)
        return ipaddress.IPv4Network(f"{ip}/{ipv4_prefix}", strict=False)
    if ":" in raw:
        try:
            network = ipaddress.IPv6Network(raw, strict=False)
        except ValueError:
            return None
        if network.prefixlen == 128:
            mapped = network.network_address.ipv4_mapped
            if mapped is not None:
                return ipaddress.IPv4Network(f"{mapped}/{ipv4_prefix}", strict=False)
        return ipaddress.IPv6Network(
            f"{network.network_address}/{ipv6_prefix}", strict=False
        )
    try:
        network4 = ipaddress.IPv4Network(raw, strict=False)
    except ValueError:
        return None
    return ipaddress.IPv4Network(
        f"{network4.network_address}/{ipv4_prefix}", strict=False
    )


def normalize_network_ip(value: str | None) -> str | None:
    """Normalize a client IP to the free-tier/abuse network bucket.

    IPv4 is grouped by /24 and IPv6 by /48, so rotating addresses inside one cloud
    subnet cannot reset free-tier limits or schema-fuzzing cooldowns. Paid calls and
    burst rate limits keep using normalize_client_ip (IPv4 /32, IPv6 /48).
    """
    if not value:
        return None
    raw = value.strip()
    if not raw:
        return None
    network = _normalized_ip_network(raw, ipv4_prefix=24, ipv6_prefix=IPv6_BUCKET_PREFIX)
    return str(network) if network is not None else None


_PRIVACY_HMAC_KEY: str | None = None
_PRIVACY_HMAC_DEMO = False
_DEMO_PRIVACY_HMAC_KEY = "l402-demo-mode-identifier-hmac-fallback-v1"


def configure_privacy_hmac(secret_key: str | None, *, demo_mode: bool = False) -> None:
    """Configure the server-side HMAC key used for privacy-safe identifiers.

    Live mode must provide ``L402_SECRET_KEY``; the fixed fallback is only
    permitted when ``DEMO_MODE=true`` so demo installs still work out of the box.
    """
    global _PRIVACY_HMAC_KEY, _PRIVACY_HMAC_DEMO
    cleaned = str(secret_key or "").strip()
    _PRIVACY_HMAC_KEY = cleaned or None
    _PRIVACY_HMAC_DEMO = bool(demo_mode)


def _privacy_hmac_key() -> bytes:
    if _PRIVACY_HMAC_KEY:
        return _PRIVACY_HMAC_KEY.encode("utf-8")
    env_key = os.getenv("L402_SECRET_KEY", "").strip()
    if env_key:
        return env_key.encode("utf-8")
    demo_env = os.getenv("DEMO_MODE", "").strip().lower() in ("1", "true", "yes", "on")
    if _PRIVACY_HMAC_DEMO or demo_env:
        return _DEMO_PRIVACY_HMAC_KEY.encode("utf-8")
    raise RuntimeError(
        "L402_SECRET_KEY is required for privacy-safe HMAC identifiers outside DEMO_MODE=true."
    )


def _hmac_sha256_prefix(text: str) -> str:
    return hmac.new(_privacy_hmac_key(), text.encode("utf-8"), hashlib.sha256).hexdigest()[:32]


def hash_client_identifier(value: str) -> str:
    """Return a keyed, non-reversible HMAC-SHA256 key for a client identifier."""
    text = str(value or "").strip().lower()
    if not text:
        return ""
    return _hmac_sha256_prefix(text)


def hash_target_domain(value: str) -> str:
    """Hash a normalized target domain with the server-side HMAC key."""
    text = str(value or "").strip().lower().rstrip(".")
    if not text:
        return ""
    return _hmac_sha256_prefix(text)


def hash_request_fingerprint(value: str) -> str:
    """Hash a URL/payload fingerprint with the server-side HMAC key."""
    text = str(value or "").strip().lower()
    if not text:
        return ""
    return _hmac_sha256_prefix(text)


def classify_user_agent(value: str | None) -> str:
    """Collapse a User-Agent header to a coarse privacy-safe category."""
    ua = str(value or "").strip().lower()
    if not ua:
        return "other"
    if any(
        marker in ua
        for marker in (
            "mcp",
            "model context protocol",
            "satsforge-mcp",
            "claude",
            "cursor",
            "windsurf",
            "cline",
        )
    ):
        return "mcp-client"
    if any(
        marker in ua
        for marker in (
            "bot",
            "crawler",
            "spider",
            "slurp",
            "bingpreview",
            "facebookexternalhit",
            "applebot",
            "headless",
            "scrapy",
        )
    ):
        return "bot-crawler"
    if any(
        marker in ua
        for marker in (
            "mozilla/",
            "applewebkit",
            "chrome/",
            "chromium/",
            "firefox/",
            "safari/",
            "edg/",
            "opr/",
        )
    ):
        return "browser"
    if any(
        marker in ua
        for marker in (
            "curl",
            "wget",
            "python-requests",
            "python-httpx",
            "httpx",
            "aiohttp",
            "node-fetch",
            "axios",
            "undici",
            "go-http-client",
            "okhttp",
            "java/",
            "powershell",
            "httpie",
            "libwww",
            "postman",
            "insomnia",
            "php/",
            "node/",
            "deno",
            "bun/",
            "agent/",
        )
    ):
        return "script-client"
    return "other"


user_agent_category = classify_user_agent


def normalize_reuse_ip(value: str | None) -> str | None:
    """Return the exact invoice-reuse key: IPv4 /32 or IPv6 /64.

    Legacy /24 and /48 bucket strings return None so migrated rows stay isolated
    reuse keys; rate-limit and quota buckets keep using normalize_network_ip.
    """
    if not value:
        return None
    raw = value.strip()
    if not raw:
        return None
    if "/" in raw:
        if ":" in raw:
            try:
                network = ipaddress.IPv6Network(raw, strict=False)
            except ValueError:
                return None
            if network.prefixlen < 64:
                return None
            mapped = network.network_address.ipv4_mapped
            if mapped is not None and network.prefixlen == 128:
                return str(mapped)
            return str(
                ipaddress.IPv6Network(
                    f"{network.network_address}/64", strict=False
                )
            )
        try:
            network4 = ipaddress.IPv4Network(raw, strict=False)
        except ValueError:
            return None
        if network4.prefixlen != 32:
            return None
        return str(network4.network_address)
    ip = parse_ip_literal(raw)
    if ip is None:
        return None
    if isinstance(ip, ipaddress.IPv6Address):
        mapped = ip.ipv4_mapped
        if mapped is not None:
            return str(mapped)
        return str(ipaddress.IPv6Network(f"{ip}/64", strict=False))
    return str(ip)


def normalize_prefix_ip(value: str | None) -> str | None:
    """Return the coarse invoice prefix: IPv4 /16 or IPv6 /32."""
    if not value:
        return None
    raw = value.strip()
    if not raw:
        return None
    network = _normalized_ip_network(raw, ipv4_prefix=16, ipv6_prefix=32)
    return str(network) if network is not None else None


_TRUSTED_PROXY_HEADERS = frozenset({"x-forwarded-for", "cf-connecting-ip", "x-real-ip"})


DEFAULT_TRUSTED_PROXY_IPS = "127.0.0.1/32,::1/128"
# Tailscale's CGNAT range. These addresses are accepted only as proxy hops inside
# X-Forwarded-For when the direct socket peer is a local/Docker-bridge proxy.
_TAILSCALE_PROXY_NETWORK = ipaddress.ip_network("100.64.0.0/10")


def _is_tailscale_hop(value: str | None) -> bool:
    ip = parse_ip_literal(value)
    if ip is None:
        return False
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        else:
            return False
    return ip in _TAILSCALE_PROXY_NETWORK


def parse_trusted_proxy_networks(value: str | None) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    """Parse TRUSTED_PROXY_IPS. Invalid entries are ignored; an empty list trusts nothing."""
    if value is None:
        value = DEFAULT_TRUSTED_PROXY_IPS
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for entry in str(value).split(","):
        text = entry.strip()
        if not text:
            continue
        try:
            networks.append(ipaddress.ip_network(text, strict=False))
        except ValueError:
            continue
    return tuple(networks)


def _is_trusted_proxy_peer(
    peer_host: str,
    trusted_proxy_ips: str | None = None,
) -> bool:
    """Return True when the socket peer matches an explicitly trusted proxy network."""
    text = (peer_host or "").strip()
    if not text:
        return False
    ip = parse_ip_literal(text)
    if ip is None:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    networks = parse_trusted_proxy_networks(trusted_proxy_ips)
    return any(ip.version == network.version and ip in network for network in networks)


def get_client_ip(
    scope: dict[str, Any],
    trust_proxy_headers: bool,
    *,
    trusted_proxy_header: str = "X-Forwarded-For",
    trusted_proxy_hops: int = 1,
    trusted_proxy_ips: str | None = None,
    trust_tailscale_proxy_hops: bool = False,
    ipv6_prefix: int = IPv6_BUCKET_PREFIX,
) -> str:
    """Return the client IP. Proxy headers are used only when explicitly trusted.

    When enabled, only the single configured proxy header is read, and only when the
    socket peer matches TRUSTED_PROXY_IPS (loopback only by default). For X-Forwarded-For
    the hop counted from the right (TRUSTED_PROXY_HOPS) is used; leftmost client-controlled
    entries and all other proxy headers are ignored. Invalid or missing values fall back
    to the peer.
    """
    client = scope.get("client")
    peer_host = str(client[0]) if client and client[0] else "unknown"
    peer_ip = normalize_client_ip(peer_host, ipv6_prefix=ipv6_prefix) or peer_host
    peer_trusted = _is_trusted_proxy_peer(peer_host, trusted_proxy_ips)
    if trust_proxy_headers and peer_trusted and int(trusted_proxy_hops) >= 1:
        headers = Headers(scope=scope)
        header_name = (trusted_proxy_header or "").strip().lower()
        if header_name not in _TRUSTED_PROXY_HEADERS:
            return peer_ip
        if header_name == "x-forwarded-for":
            # Combine every header line in wire order; the proxy-appended entries are
            # at the right, so a duplicate header line cannot move the spoofed left value.
            parts: list[str] = []
            for raw_value in headers.getlist("x-forwarded-for"):
                parts.extend(part.strip() for part in raw_value.split(","))
            hops = int(trusted_proxy_hops)
            index = len(parts) - hops
            # Tailscale Funnel (100.64.0.0/10) may appear as a proxy hop between the
            # Docker bridge peer and the public client. Skip those hops only when the
            # operator opted in, the direct socket peer is an explicitly trusted proxy
            # that is not itself a tailnet peer; otherwise strict hop counting applies.
            skip_tailscale = bool(trust_tailscale_proxy_hops) and not _is_tailscale_hop(peer_host)
            skipped = 0
            while skip_tailscale and index >= 0 and _is_tailscale_hop(parts[index]) and skipped < 4:
                index -= 1
                skipped += 1
            if index >= 0:
                candidate = normalize_client_ip(parts[index], ipv6_prefix=ipv6_prefix)
                if candidate:
                    return candidate
            return peer_ip
        # Single-value headers: use the last non-empty header line, never the first.
        values = headers.getlist(header_name)
        for raw_value in reversed(values):
            candidate = normalize_client_ip(str(raw_value), ipv6_prefix=ipv6_prefix)
            if candidate:
                return candidate
            if str(raw_value).strip():
                break
    return peer_ip


def _host_header_name(value: str | None) -> str | None:
    """Return the normalized hostname from a Host header, or None when malformed."""
    raw = (value or "").strip().lower()
    if not raw or any(char.isspace() for char in raw):
        return None
    try:
        parts = urlsplit("//" + raw)
        parts.port
    except ValueError:
        return None
    if parts.username is not None or parts.password is not None:
        return None
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        return None
    hostname = (parts.hostname or "").rstrip(".")
    return hostname or None


class HostValidationMiddleware:
    """Reject requests whose Host header does not match PUBLIC_BASE_URL."""

    def __init__(self, app: Any, *, public_base_url: str, allow_test_hosts: bool = False) -> None:
        self.app = app
        base_host = (urlsplit(public_base_url).hostname or "").lower().rstrip(".")
        self._allowed_hosts = {base_host} if base_host else set()
        if allow_test_hosts:
            self._allowed_hosts.update({"localhost", "127.0.0.1", "testserver", "::1"})

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        host_values = Headers(scope=scope).getlist("host")
        hostname = _host_header_name(host_values[0]) if len(host_values) == 1 else None
        if hostname is None or hostname not in self._allowed_hosts:
            await _send_json(
                scope,
                receive,
                send,
                400,
                {"error": "invalid_host", "message": "The Host header is not allowed for this service."},
                headers={"Cache-Control": "no-store"},
            )
            return
        await self.app(scope, receive, send)


def l402_failure_token_id(authorization: str | None) -> str | None:
    """Return a stable per-token id for paid deployment failure budgets."""
    if not authorization:
        return None
    raw = authorization.strip()
    scheme, separator, credentials = raw.partition(" ")
    if not separator or scheme.upper() not in ("L402", "LSAT"):
        return None
    token = credentials.strip()
    if not token:
        return None
    macaroon_token = token.rsplit(":", 1)[0] if ":" in token else token
    try:
        from pymacaroons import Macaroon

        identifier = Macaroon.deserialize(macaroon_token).identifier
        if isinstance(identifier, bytes):
            identifier = identifier.decode("utf-8", errors="replace")
        if isinstance(identifier, str) and identifier.startswith("l402:"):
            payment_id = identifier.split(":", 1)[1].strip()
            if payment_id:
                return payment_id
    except Exception:
        pass
    return hashlib.sha256(token.encode("utf-8")).hexdigest()[:32]


@dataclass(frozen=True)
class RateLimitResult:
    allowed: bool
    limit: int
    remaining: int
    retry_after_seconds: float
    reset_after_seconds: float


STATIC_READ_PATHS = frozenset(
    {
        "/",
        TOPUP_PAGE_PATH,
        "/playground",
        "/proofs",
        "/app",
        "/about",
        "/economics",
        "/terms",
        "/privacy",
        "/legal",
        "/pricing",
        "/status",
        "/docs",
        "/docs/index.html",
        "/api/pricing",
        "/favicon.ico",
        "/robots.txt",
        "/sitemap.xml",
        "/security.txt",
        "/.well-known/security.txt",
        "/llms.txt",
        "/mcp.json",
        "/.mcp.json",
        "/.mcp.json.",
        "/a2a",
        "/.well-known/agent.json",
        "/.well-known/agent-card.json",
        "/.well-known/mcp.json",
        "/.well-known/mcp/server-card.json",
        "/.well-known/l402",
        "/.well-known/x402",
        "/.well-known/l402.json",
        "/.well-known/x402.json",
        "/.well-known/satfetch-contract.json",
        "/changelog",
        TOPUP_QR_PATH,
        TOPUP_STATUS_PATH,
        "/openapi.json",
        "/docs",
        "/redoc",
    }
)
TOPUP_QR_RATE_LIMIT = 30
READ_RATE_LIMIT_REQUESTS = 600


class SqliteRateLimiter:
    """Shared sliding-window limiter backed by the SQLite WAL state store.

    The state survives container restarts and is shared by every worker process,
    so a rate limit cannot be bypassed by scaling out or restarting the API.
    """

    def __init__(
        self, store: Any, limit: int, window_seconds: int, *, bucket_prefix: str = "burst"
    ) -> None:
        self._store = store
        self._limit = int(limit)
        self._window = float(window_seconds)
        self._bucket_prefix = bucket_prefix

    async def check(
        self,
        key: str,
        *,
        limit: int | None = None,
        window_seconds: int | float | None = None,
    ) -> RateLimitResult:
        actual_limit = self._limit if limit is None else int(limit)
        actual_window = self._window if window_seconds is None else float(window_seconds)
        # Client-IP keys are hashed before storage so raw addresses never land in SQLite.
        safe_key = hash_client_identifier(key)
        return await asyncio.to_thread(
            self._store.check_rate_limit,
            f"{self._bucket_prefix}:{safe_key}",
            limit=actual_limit,
            window_seconds=actual_window,
        )


HSTS_HEADER = "max-age=63072000; includeSubDomains; preload"


class SecurityHeadersMiddleware:
    def __init__(self, app: Any, *, hsts: bool = False, docs_enabled: bool = False) -> None:
        self.app = app
        self._hsts = hsts
        self._docs_enabled = bool(docs_enabled)

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = str(scope.get("path", ""))
        no_store_path = path == "/v1" or path.startswith("/v1/")
        headers_in = Headers(scope=scope)
        forwarded_proto = headers_in.get("x-forwarded-proto", "")
        https_request = (
            self._hsts
            or str(scope.get("scheme", "")).lower() == "https"
            or forwarded_proto.split(",")[-1].strip().lower() == "https"
        )

        async def send_wrapper(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                if "x-powered-by" in {key.lower() for key, _value in headers.raw}:
                    del headers["X-Powered-By"]
                for name, value in SECURITY_HEADERS.items():
                    headers[name] = value
                if https_request:
                    headers["Strict-Transport-Security"] = HSTS_HEADER
                status_code = int(message.get("status", 0))
                if no_store_path or status_code == 402:
                    headers["Cache-Control"] = "no-store"
                if path.startswith(("/v1/marketplace/call/", "/v1/marketplace/")) and not path.startswith(
                    ("/v1/marketplace/register", "/v1/marketplace/tools", "/v1/marketplace/earnings")
                ):
                    headers["X-Content-Trust"] = "untrusted"
                    headers["X-Marketplace-Provider"] = "third-party"
                if (
                    status_code >= 400
                    or path == "/v1"
                    or path.startswith("/v1/")
                    or path == "/hook"
                    or path.startswith("/hook/")
                    or path == "/topup/status"
                    or path == "/report"
                    or path.startswith("/report/")
                ):
                    headers["X-Robots-Tag"] = "noindex, nofollow"
                if "content-security-policy" not in headers:
                    content_type = headers.get("content-type", "").lower()
                    if content_type.startswith("text/html"):
                        headers["Content-Security-Policy"] = HTML_CSP_BASE
                    else:
                        headers["Content-Security-Policy"] = API_CSP
            await send(message)

        await self.app(scope, receive, send_wrapper)


class RateLimitMiddleware:
    def __init__(
        self,
        app: Any,
        *,
        limiter: Any,
        store: Any | None = None,
        trust_proxy_headers: bool = False,
        trusted_proxy_header: str = "X-Forwarded-For",
        trusted_proxy_hops: int = 1,
        trusted_proxy_ips: str | None = None,
        trust_tailscale_proxy_hops: bool = False,
        read_limiter: Any | None = None,
        error_limit: int = 20,
        error_window_seconds: int = 60,
    ) -> None:
        self.app = app
        self._limiter = limiter
        self._read_limiter = read_limiter
        self._store = store
        self._trust_proxy_headers = trust_proxy_headers
        self._trusted_proxy_header = trusted_proxy_header
        self._trusted_proxy_hops = trusted_proxy_hops
        self._trusted_proxy_ips = trusted_proxy_ips
        self._trust_tailscale_proxy_hops = bool(trust_tailscale_proxy_hops)
        self._error_limit = max(1, int(error_limit))
        self._error_window_seconds = max(1, int(error_window_seconds))

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        method = str(scope.get("method", "GET")).upper()
        path = str(scope.get("path", ""))
        if method in ("GET", "HEAD") and path in ("/healthz", "/health"):
            # Liveness must stay O(1) and DB-free: no rate-limit or cooldown reads.
            await self.app(scope, receive, send)
            return
        client_ip = get_client_ip(
            scope,
            self._trust_proxy_headers,
            trusted_proxy_header=self._trusted_proxy_header,
            trusted_proxy_hops=self._trusted_proxy_hops,
            trusted_proxy_ips=self._trusted_proxy_ips,
            trust_tailscale_proxy_hops=self._trust_tailscale_proxy_hops,
        )
        cooldown_ip = client_ip
        if ":" in client_ip:
            # Cooldowns use the exact client: IPv4 /32 or IPv6 /64, not the /24 or /48
            # quota bucket, so one noisy client cannot lock its neighbors.
            cooldown_ip = get_client_ip(
                scope,
                self._trust_proxy_headers,
                trusted_proxy_header=self._trusted_proxy_header,
                trusted_proxy_hops=self._trusted_proxy_hops,
                trusted_proxy_ips=self._trusted_proxy_ips,
                trust_tailscale_proxy_hops=self._trust_tailscale_proxy_hops,
                ipv6_prefix=64,
            )
        topup_exempt = is_topup_failure_cooldown_exempt(method, path)
        error_limited = is_error_rate_limited(path)
        headers_in = Headers(scope=scope)
        failure_token = l402_failure_token_id(headers_in.get("authorization"))
        attestation_multiplier = 1
        attestation_token = (headers_in.get("x-agent-attestation") or "").strip()
        if attestation_token and self._store is not None:
            multiplier_reader = getattr(self._store, "agent_attestation_multiplier", None)
            if callable(multiplier_reader):
                try:
                    attestation_multiplier = max(
                        1,
                        min(
                            5,
                            int(
                                await asyncio.to_thread(
                                    multiplier_reader,
                                    hashlib.sha256(attestation_token.encode("utf-8")).hexdigest(),
                                )
                            ),
                        ),
                    )
                except Exception:
                    attestation_multiplier = 1

        def _attested_limit(limiter: Any, base: int | None = None) -> int | None:
            if attestation_multiplier <= 1:
                return None
            raw = base if base is not None else int(getattr(limiter, "_limit", 0) or 0)
            return max(1, raw * attestation_multiplier)

        try:
            if self._store is not None:
                cooldown = await asyncio.to_thread(self._store.invalid_request_cooldown, cooldown_ip)
                if cooldown > 0:
                    # Blocked requests do not extend the cooldown, so one actor cannot lock a client forever.
                    retry_after = max(1, int(cooldown))
                    await _send_json(
                        scope,
                        receive,
                        send,
                        429,
                        {
                            "error": "rate_limit_exceeded",
                            "message": "Too many invalid requests. Slow down and retry later.",
                            "retry_after_seconds": retry_after,
                        },
                        headers={"Retry-After": str(retry_after)},
                    )
                    return
                if not topup_exempt:
                    failure_cooldown = await asyncio.to_thread(
                        self._store.upstream_failure_cooldown, cooldown_ip, token_id=failure_token
                    )
                    if failure_cooldown > 0:
                        # Uncharged upstream failures must not become a free stress test for Chromium
                        # or search providers. Blocked requests do not extend the cooldown.
                        retry_after = max(1, int(failure_cooldown))
                        await _send_json(
                            scope,
                            receive,
                            send,
                            429,
                            {
                                "error": "rate_limit_exceeded",
                                "message": "Too many upstream failures from this client. Slow down and retry later.",
                                "retry_after_seconds": retry_after,
                            },
                            headers={"Retry-After": str(retry_after)},
                        )
                        return
            if self._store is not None and error_limited:
                error_checker = getattr(self._store, "error_rate_cooldown", None)
                if callable(error_checker):
                    error_retry = await asyncio.to_thread(
                        error_checker,
                        cooldown_ip,
                        limit=self._error_limit,
                        window_seconds=self._error_window_seconds,
                    )
                    if error_retry > 0:
                        await _send_json(
                            scope,
                            receive,
                            send,
                            429,
                            {
                                "error": "rate_limit_exceeded",
                                "message": "Too many failed queries from this IP address. Retry later.",
                                "retry_after_seconds": int(error_retry),
                            },
                            headers={"Retry-After": str(int(error_retry))},
                        )
                        return
            status_lookup = method == "GET" and path == TOPUP_STATUS_PATH
            if status_lookup:
                # /topup/status has its own per-IP and per-hash buckets in TopupStatusService.
                result = None
            elif method in ("GET", "HEAD") and path == TOPUP_QR_PATH:
                result = await self._limiter.check(
                    f"topup_qr:{client_ip}",
                    limit=TOPUP_QR_RATE_LIMIT * attestation_multiplier,
                    window_seconds=60,
                )
            elif method in ("GET", "HEAD") and path in STATIC_READ_PATHS:
                check_limiter = self._read_limiter or self._limiter
                result = await check_limiter.check(client_ip, limit=_attested_limit(check_limiter))
            else:
                result = await self._limiter.check(client_ip, limit=_attested_limit(self._limiter))
        except StateStoreError:
            logger.warning("Rate limit state store unavailable; returning 503.")
            await _send_json(
                scope,
                receive,
                send,
                503,
                {"error": "state_unavailable", "message": "State storage is temporarily unavailable.", "retry_after_seconds": 5},
                headers={"Retry-After": "5"},
            )
            return
        rate_headers: dict[str, str] = {}
        if result is not None:
            rate_headers = {
                "X-RateLimit-Limit": str(result.limit),
                "X-RateLimit-Remaining": str(result.remaining),
                "X-RateLimit-Reset": str(max(1, math.ceil(result.reset_after_seconds))),
            }
            if not result.allowed:
                retry_after = max(1, math.ceil(result.retry_after_seconds))
                await _send_json(
                    scope,
                    receive,
                    send,
                    429,
                    {
                        "error": "rate_limit_exceeded",
                        "message": "Too many requests from this IP address. Retry later.",
                        "retry_after_seconds": retry_after,
                    },
                    headers={**rate_headers, "Retry-After": str(retry_after)},
                )
                return

        status_holder = {"status": 0}

        async def send_wrapper(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                status_holder["status"] = int(message.get("status", 0))
                headers = MutableHeaders(scope=message)
                for name, value in rate_headers.items():
                    headers[name] = value
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            status = status_holder["status"]
            if self._store is not None and status in (400, 405, 422):
                try:
                    await asyncio.to_thread(self._store.record_invalid_request, cooldown_ip)
                except Exception:
                    logger.warning("Could not record an invalid request for fuzzing backoff.")
            elif (
                self._store is not None
                and status in (502, 504)
                and not topup_exempt
                and str(scope.get("l402_auth") or "") in ("free", "single", "prepaid")
            ):
                # Only a request that passed the free-tier quota or paid auth check may
                # feed the upstream failure budget; unauthenticated errors never count.
                try:
                    await asyncio.to_thread(
                        self._store.record_upstream_failure, cooldown_ip, token_id=failure_token
                    )
                except Exception:
                    logger.warning("Could not record an upstream failure for the failure cooldown.")
            if self._store is not None and error_limited and status >= 500:
                try:
                    recorder = getattr(self._store, "record_error_query", None)
                    if callable(recorder):
                        await asyncio.to_thread(recorder, cooldown_ip)
                except Exception:
                    logger.warning("Could not record a failing paid query.")


HONEYPOT_PATHS = frozenset({"/.env", "/.git/config", "/wp-login.php", "/xmlrpc.php"})
HONEYPOT_BLOCK_SECONDS = 86_400


class HoneypotMiddleware:
    """Return a plain 404 for scanner trap paths and block that /24 or /48 from the free tier for 24 hours."""

    def __init__(
        self,
        app: Any,
        *,
        store: Any | None = None,
        trust_proxy_headers: bool = False,
        trusted_proxy_header: str = "X-Forwarded-For",
        trusted_proxy_hops: int = 1,
        trusted_proxy_ips: str | None = None,
        trust_tailscale_proxy_hops: bool = False,
        hsts: bool = False,
    ) -> None:
        self.app = app
        self._store = store
        self._trust_proxy_headers = trust_proxy_headers
        self._trusted_proxy_header = trusted_proxy_header
        self._trusted_proxy_hops = trusted_proxy_hops
        self._trusted_proxy_ips = trusted_proxy_ips
        self._trust_tailscale_proxy_hops = bool(trust_tailscale_proxy_hops)
        self._hsts = bool(hsts)

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = str(scope.get("path", ""))
        if path not in HONEYPOT_PATHS:
            await self.app(scope, receive, send)
            return
        if self._store is not None:
            try:
                client_ip = get_client_ip(
                    scope,
                    self._trust_proxy_headers,
                    trusted_proxy_header=self._trusted_proxy_header,
                    trusted_proxy_hops=self._trusted_proxy_hops,
                    trusted_proxy_ips=self._trusted_proxy_ips,
                    trust_tailscale_proxy_hops=self._trust_tailscale_proxy_hops,
                )
                network = normalize_network_ip(client_ip) or client_ip
                recorder = getattr(self._store, "honeypot_record", None)
                if callable(recorder):
                    await asyncio.to_thread(recorder, network, path)
            except Exception:
                logger.warning("Could not record a honeypot hit.")
        response_headers = {
            **SECURITY_HEADERS,
            "Content-Security-Policy": API_CSP,
            "Cache-Control": "no-store",
            "X-Robots-Tag": "noindex, nofollow",
        }
        forwarded_proto = Headers(scope=scope).get("x-forwarded-proto", "")
        if (
            self._hsts
            or str(scope.get("scheme", "")).lower() == "https"
            or forwarded_proto.split(",")[-1].strip().lower() == "https"
        ):
            response_headers["Strict-Transport-Security"] = HSTS_HEADER
        response = Response(
            content=encode_json_response({"error": "not_found", "message": "Not found."}),
            status_code=404,
            media_type="application/json",
            headers=response_headers,
        )
        await response(scope, receive, send)


class RequestLogMiddleware:
    """One structured, privacy-safe application log line per request.

    Raw client IPs are never logged; only the IPv4 /24 or IPv6 /48 network bucket.
    Successful GET /healthz requests are skipped so the log stays readable.
    """

    def __init__(
        self,
        app: Any,
        *,
        trust_proxy_headers: bool = False,
        trusted_proxy_header: str = "X-Forwarded-For",
        trusted_proxy_hops: int = 1,
        trusted_proxy_ips: str | None = None,
        trust_tailscale_proxy_hops: bool = False,
    ) -> None:
        self.app = app
        self._trust_proxy_headers = trust_proxy_headers
        self._trusted_proxy_header = trusted_proxy_header
        self._trusted_proxy_hops = trusted_proxy_hops
        self._trusted_proxy_ips = trusted_proxy_ips
        self._trust_tailscale_proxy_hops = bool(trust_tailscale_proxy_hops)

    @staticmethod
    def _clean(value: str, limit: int = 100) -> str:
        cleaned = "".join(ch if 0x20 <= ord(ch) < 0x7F else "?" for ch in (value or ""))
        return cleaned[:limit]

    @staticmethod
    def _log_path(scope: dict[str, Any]) -> str:
        """Return only the request path; query strings and fragments are never logged."""
        raw = scope.get("path")
        if not raw:
            raw_path = scope.get("raw_path")
            if isinstance(raw_path, (bytes, bytearray)):
                raw = bytes(raw_path).decode("latin-1", errors="replace")
            else:
                raw = str(raw_path or "")
        text = str(raw or "")
        return text.split("?", 1)[0].split("#", 1)[0]

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        started = time.perf_counter()
        status_holder = {"status": 0}
        method = str(scope.get("method", "GET")).upper()
        path = self._log_path(scope)
        headers = Headers(scope=scope)
        authorization = headers.get("authorization", "")
        user_agent = headers.get("user-agent", "")
        client_ip = get_client_ip(
            scope,
            self._trust_proxy_headers,
            trusted_proxy_header=self._trusted_proxy_header,
            trusted_proxy_hops=self._trusted_proxy_hops,
            trusted_proxy_ips=self._trusted_proxy_ips,
            trust_tailscale_proxy_hops=self._trust_tailscale_proxy_hops,
        )
        net_bucket = normalize_network_ip(client_ip) or "unknown"

        async def send_wrapper(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                status_holder["status"] = int(message.get("status", 0))
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        except Exception:
            # Unhandled exceptions are converted to 500 by the outer error handler.
            status_holder["status"] = 500
            raise
        finally:
            status = int(status_holder["status"] or 0)
            if not (method == "GET" and path in ("/healthz", "/health") and status == 200):
                elapsed_ms = int(round((time.perf_counter() - started) * 1000))
                auth_label = "l402" if authorization.strip().lower().startswith("l402") else "none"
                auth_context = str(scope.get("l402_auth") or auth_label)
                context = str(scope.get("l402_context") or "") or "-"
                logger.info(
                    "%s %s -> %s (%sms) auth=%s net=%s ua=%s context=%s",
                    method,
                    self._clean(path, 200),
                    status,
                    elapsed_ms,
                    self._clean(auth_context, 40),
                    net_bucket,
                    classify_user_agent(user_agent),
                    self._clean(context, 80),
                )


class BodySizeLimitMiddleware:
    """Reject request bodies larger than max_bytes (checked by header and by actual bytes)."""

    def __init__(self, app: Any, *, max_bytes: int) -> None:
        self.app = app
        self._max_bytes = int(max_bytes)

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        method = str(scope.get("method", "GET")).upper()
        headers = Headers(scope=scope)
        raw_length = headers.get("content-length")
        if raw_length is not None:
            try:
                declared = int(raw_length.strip())
            except ValueError:
                await _send_json(
                    scope,
                    receive,
                    send,
                    400,
                    {"error": "invalid_content_length", "message": "The Content-Length header is not valid."},
                )
                return
            if declared < 0:
                await _send_json(
                    scope,
                    receive,
                    send,
                    400,
                    {"error": "invalid_content_length", "message": "The Content-Length header is not valid."},
                )
                return
            if declared > self._max_bytes:
                await _send_json(
                    scope,
                    receive,
                    send,
                    413,
                    {
                        "error": "payload_too_large",
                        "message": f"Request body exceeds the maximum size of {self._max_bytes} bytes.",
                        "max_bytes": self._max_bytes,
                    },
                )
                return

        if method not in ("POST", "PUT", "PATCH", "DELETE"):
            await self.app(scope, receive, send)
            return

        chunks: list[bytes] = []
        total = 0
        try:
            async with asyncio.timeout(BODY_READ_TIMEOUT_SECONDS):
                while True:
                    message = await receive()
                    message_type = message.get("type")
                    if message_type == "http.disconnect":
                        return
                    if message_type != "http.request":
                        continue
                    chunk = message.get("body", b"") or b""
                    total += len(chunk)
                    if total > self._max_bytes:
                        await _send_json(
                            scope,
                            receive,
                            send,
                            413,
                            {
                                "error": "payload_too_large",
                                "message": f"Request body exceeds the maximum size of {self._max_bytes} bytes.",
                                "max_bytes": self._max_bytes,
                            },
                        )
                        return
                    chunks.append(chunk)
                    if not message.get("more_body", False):
                        break
        except TimeoutError:
            await _send_json(
                scope,
                receive,
                send,
                408,
                {"error": "request_timeout", "message": "Request body timed out."},
            )
            return

        body = b"".join(chunks)
        delivered = False

        async def replay_receive() -> dict[str, Any]:
            nonlocal delivered
            if not delivered:
                delivered = True
                return {"type": "http.request", "body": body, "more_body": False}
            return {"type": "http.disconnect"}

        scope["_satfetch_body_receive"] = receive
        await self.app(scope, replay_receive, send)


# ---------------------------------------------------------------------------
# API-only CORS (strict origin allowlist, wildcard only for public discovery)
# ---------------------------------------------------------------------------

_CORS_PUBLIC_EXACT_PATHS = frozenset(
    {
        "/openapi.json",
        "/llms.txt",
        "/llms-full.txt",
        "/v1/models",
        "/pricing",
        "/public-stats",
    }
)
_CORS_PROTECTED_EXACT_PATHS = frozenset({"/mcp", "/a2a", "/v1/message:send"})
_CORS_PUBLIC_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_CORS_PUBLIC_ALLOW_HEADERS = "Accept, Content-Type, X-Requested-With, X-MCP-Protocol-Version"
_CORS_DEMO_HOSTS = frozenset({"localhost", "127.0.0.1"})
_CORS_EXPOSED_HEADERS = (
    "WWW-Authenticate, X-L402-Price-Sats, X-L402-Pricing-Sats, X-L402-Paid-Sats, "
    "X-L402-Charged-Sats, X-L402-Balance-Remaining, X-L402-Receipt, X-L402-Topup-Hint, "
    "X-L402-Topup-Url, X-L402-App-Url, X-L402-Billing-Waiver, X-L402-Bonus-Sats, "
    "X-L402-Prepaid-Token, X-PAYMENT-RESPONSE, X-PAYMENT-REQUIRED, "
    "X-Free-Calls-Remaining, X-Free-Calls-Limit, X-Free-Calls-Reset, X-Revenue-Milestone, "
    "X-Dry-Run, X-Content-Trust, X-Prompt-Injection-Findings, X-Prompt-Injection-Count, "
    "Retry-After, Idempotency-Key"
)
_CORS_ALLOW_HEADERS = (
    "Authorization, Content-Type, Idempotency-Key, Accept, X-PAYMENT, PAYMENT-SIGNATURE, "
    "X-Dry-Run, X-Requested-With, X-MCP-Protocol-Version"
)


def is_cors_public_path(path: str, method: str) -> bool:
    """Return True for read-only discovery routes that may use wildcard CORS."""
    if str(method or "GET").upper() not in _CORS_PUBLIC_METHODS:
        return False
    raw = str(path or "")
    return raw in _CORS_PUBLIC_EXACT_PATHS or raw.startswith("/.well-known/")


def is_cors_protected_path(path: str) -> bool:
    """Return True for paid API/MCP routes that never use wildcard CORS."""
    raw = str(path or "")
    if raw in _CORS_PROTECTED_EXACT_PATHS:
        return True
    return raw.startswith("/v1/") or raw.startswith("/mcp/") or raw.startswith("/a2a/")


class ApiCorsMiddleware:
    """Strict CORS: public discovery is wildcard, paid API/MCP reflects allowlisted origins only."""

    def __init__(
        self,
        app: Any,
        *,
        public_base_url: str = "",
        cors_allowed_origins: str = "",
        demo_mode: bool = False,
    ) -> None:
        self.app = app
        self._demo_mode = bool(demo_mode)
        allowed: set[str] = set()
        base_origin = normalize_cors_origin(str(public_base_url or "").strip().rstrip("/"))
        if base_origin:
            allowed.add(base_origin)
        for entry in str(cors_allowed_origins or "").split(","):
            origin = normalize_cors_origin(entry.strip().rstrip("/"))
            if origin:
                allowed.add(origin)
        self._allowed_origins = frozenset(allowed)

    def _origin_allowed(self, origin: str) -> bool:
        normalized = normalize_cors_origin(origin)
        if normalized is None:
            return False
        if normalized in self._allowed_origins:
            return True
        if self._demo_mode:
            parts = urlsplit(normalized)
            return parts.scheme == "http" and (parts.hostname or "").lower() in _CORS_DEMO_HOSTS
        return False

    @staticmethod
    def _read_origin(scope: dict[str, Any]) -> tuple[str, bool]:
        origin = ""
        found = False
        for name, value in scope.get("headers") or []:
            if name.lower() == b"origin":
                found = True
                origin = value.decode("latin-1", errors="replace").strip()
                break
        return origin, found

    @staticmethod
    def _append_vary_origin(headers: list[tuple[bytes, bytes]]) -> None:
        vary_values = [
            value.decode("latin-1", errors="replace")
            for name, value in headers
            if name.lower() == b"vary"
        ]
        if any(
            part.strip().lower() == "origin"
            for value in vary_values
            for part in value.split(",")
        ):
            return
        headers.append((b"vary", b"Origin"))

    @staticmethod
    async def _send_preflight(
        headers: list[tuple[bytes, bytes]], send: Any
    ) -> None:
        await send({"type": "http.response.start", "status": 204, "headers": headers})
        await send({"type": "http.response.body", "body": b"", "more_body": False})

    @staticmethod
    async def _send_forbidden_preflight(send: Any) -> None:
        body = (
            b'{"error":"cors_origin_not_allowed",'
            b'"message":"Origin is not allowed for this API route."}'
        )
        await send(
            {
                "type": "http.response.start",
                "status": 403,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                    (b"cache-control", b"no-store"),
                    (b"vary", b"Origin"),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body, "more_body": False})

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        path = str(scope.get("path", ""))
        method = str(scope.get("method", "GET")).upper()
        public_read = is_cors_public_path(path, method)
        protected = is_cors_protected_path(path)
        if not public_read and not protected:
            await self.app(scope, receive, send)
            return
        origin, has_origin = self._read_origin(scope)
        if public_read:
            if method == "OPTIONS":
                if not has_origin:
                    await self.app(scope, receive, send)
                    return
                await self._send_preflight(
                    [
                        (b"access-control-allow-origin", b"*"),
                        (b"access-control-allow-methods", b"GET, HEAD, OPTIONS"),
                        (
                            b"access-control-allow-headers",
                            _CORS_PUBLIC_ALLOW_HEADERS.encode("ascii"),
                        ),
                        (b"access-control-max-age", b"600"),
                        (b"cache-control", b"no-store"),
                        (b"content-length", b"0"),
                    ],
                    send,
                )
                return

            async def send_public(message: dict[str, Any]) -> None:
                if message.get("type") == "http.response.start":
                    headers = [
                        (name, value)
                        for name, value in (message.get("headers") or [])
                        if name.lower()
                        not in {
                            b"access-control-allow-origin",
                            b"access-control-allow-credentials",
                            b"access-control-allow-headers",
                            b"access-control-allow-methods",
                            b"access-control-expose-headers",
                        }
                    ]
                    content_type = next(
                        (
                            value.decode("latin-1", errors="replace").lower()
                            for name, value in headers
                            if name.lower() == b"content-type"
                        ),
                        "",
                    )
                    if not content_type.startswith("text/html"):
                        headers.append((b"access-control-allow-origin", b"*"))
                    message = dict(message)
                    message["headers"] = headers
                await send(message)

            await self.app(scope, receive, send_public)
            return

        if method == "OPTIONS" and has_origin:
            if not self._origin_allowed(origin):
                await self._send_forbidden_preflight(send)
                return
            origin_bytes = origin.encode("latin-1", errors="replace")
            await self._send_preflight(
                [
                    (b"access-control-allow-origin", origin_bytes),
                    (b"vary", b"Origin"),
                    (b"access-control-allow-methods", b"GET, POST, OPTIONS"),
                    (b"access-control-allow-headers", _CORS_ALLOW_HEADERS.encode("ascii")),
                    (b"access-control-expose-headers", _CORS_EXPOSED_HEADERS.encode("ascii")),
                    (b"access-control-max-age", b"600"),
                    (b"cache-control", b"no-store"),
                    (b"content-length", b"0"),
                ],
                send,
            )
            return

        approved = bool(has_origin and origin and self._origin_allowed(origin))
        origin_bytes = origin.encode("latin-1", errors="replace")

        async def send_protected(message: dict[str, Any]) -> None:
            if message.get("type") == "http.response.start":
                headers = [
                    (name, value)
                    for name, value in (message.get("headers") or [])
                    if name.lower()
                    not in {
                        b"access-control-allow-origin",
                        b"access-control-allow-credentials",
                        b"access-control-allow-headers",
                        b"access-control-allow-methods",
                        b"access-control-expose-headers",
                    }
                ]
                if has_origin:
                    self._append_vary_origin(headers)
                if approved:
                    headers.append((b"access-control-allow-origin", origin_bytes))
                    headers.append((b"access-control-allow-methods", b"GET, POST, OPTIONS"))
                    headers.append(
                        (b"access-control-allow-headers", _CORS_ALLOW_HEADERS.encode("ascii"))
                    )
                    headers.append(
                        (b"access-control-expose-headers", _CORS_EXPOSED_HEADERS.encode("ascii"))
                    )
                message = dict(message)
                message["headers"] = headers
            await send(message)

        await self.app(scope, receive, send_protected)


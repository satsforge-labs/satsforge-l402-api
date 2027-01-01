"""Runtime configuration loaded from environment variables and an optional .env file."""

from __future__ import annotations

import ipaddress
import logging
import math
import re
from pathlib import Path
from typing import Literal
from urllib.parse import parse_qs, urlsplit

from pydantic import Field, SecretStr, ValidationInfo, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

APP_VERSION = "1.2.3"
BRAND_NAME: str = "SatFetch"
BRAND_TAGLINE: str = (
    "Pay-per-call web tools & agent infrastructure powered by Bitcoin Lightning (L402) and x402."
)

# Fake values used ONLY while DEMO_MODE=true. Production startup rejects placeholder secrets.
DEFAULT_DEMO_PREIMAGE = "0123456789abcdef" * 4
DEFAULT_L402_SECRET_KEY = "demo-only-insecure-secret-change-me-0000000000000000000000000000"
_INSECURE_SECRET_MARKERS = ("change-me", "replace-with", "insecure", "demo", "placeholder")
# Known CI/example values that must never pass production startup validation.
_KNOWN_PLACEHOLDER_SECRETS = frozenset(
    {
        "f5d329aa626e3217ee6f411c5ae39305063448fa031b98b8fdc4c99b759b5542",
        "4b82ae061c93d64577594f2726143355aebd048f4f2d471276f609f4a05859a0",
        "4bba82500a04107f26186ecbee352d4ab9194d59addb5d389517c06590e34583",
        "fake-lnbits-invoice-key-not-real",
        "replace-with-a-long-random-secret-at-least-32-characters",
    }
)


def normalize_cors_origin(value: str | None) -> str | None:
    """Return a canonical scheme://host[:port] origin, or None when invalid."""
    raw = str(value or "").strip()
    if not raw or len(raw) > 512:
        return None
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in raw):
        return None
    try:
        parts = urlsplit(raw)
        port = parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https") or not parts.hostname:
        return None
    if parts.username is not None or parts.password is not None:
        return None
    if parts.path or parts.query or parts.fragment:
        return None
    host = parts.hostname.lower()
    if ":" in host:
        host = f"[{host}]"
    if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
        port = None
    netloc = host if port is None else f"{host}:{port}"
    return f"{scheme}://{netloc}"


def _has_repeating_pattern(value: str) -> bool:
    """Return True when one repeating pattern covers at least half of the value."""
    length = len(value)
    if length < 2:
        return False
    threshold = length / 2.0
    for period in range(1, length // 2 + 1):
        matches = sum(1 for index in range(period, length) if value[index] == value[index - period])
        if matches >= threshold:
            return True
    return False


def _shannon_entropy_bits(value: str) -> float:
    """Return the total Shannon entropy of a string in bits."""
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for char in value:
        counts[char] = counts.get(char, 0) + 1
    length = float(len(value))
    return -sum((count / length) * math.log2(count / length) for count in counts.values()) * length


def _is_hex_string(value: str) -> bool:
    return bool(value) and all(char in "0123456789abcdefABCDEF" for char in value)


def _validate_secret_value(
    value: str,
    name: str,
    *,
    allow_placeholder: bool = False,
    require_strong_entropy: bool | None = None,
) -> str:
    """Reject short, low-entropy, repeating, placeholder and demo signing keys."""
    if require_strong_entropy is None:
        require_strong_entropy = name == "L402_SECRET_KEY"
    if len(value) < 32:
        raise ValueError(f"{name} must be at least 32 characters long.")
    if not allow_placeholder:
        lowered = value.lower()
        if (
            lowered == DEFAULT_DEMO_PREIMAGE
            or lowered in _KNOWN_PLACEHOLDER_SECRETS
            or any(marker in lowered for marker in _INSECURE_SECRET_MARKERS)
        ):
            raise ValueError(
                f"{name} contains a placeholder or demo value. "
                "Set a random secret of at least 32 characters before disabling DEMO_MODE."
            )
        if len(set(value)) < 10:
            raise ValueError(
                f"{name} uses too few unique characters. Set a random secret of at least 32 characters."
            )
        if _has_repeating_pattern(value):
            raise ValueError(
                f"{name} repeats a short pattern over at least half of its value. "
                "Set a random secret before disabling DEMO_MODE."
            )
        strong_hex = len(value) >= 64 and _is_hex_string(value)
        if require_strong_entropy and not strong_hex and _shannon_entropy_bits(value) < 128.0:
            raise ValueError(
                f"{name} needs at least 64 hexadecimal characters or 128 bits of entropy. "
                "Generate a random secret before disabling DEMO_MODE."
            )
    return value


def _valid_nwc_relay(value: str) -> bool:
    """Return True for a valid Nostr relay websocket URL."""
    try:
        parts = urlsplit(str(value).strip())
        parts.port
    except ValueError:
        return False
    return parts.scheme.lower() in ("ws", "wss") and bool(parts.hostname)


_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
MAX_PAYLOAD_LIMIT_BYTES = 1_048_576
logger = logging.getLogger("app.config")


class Settings(BaseSettings):
    """Application settings. Environment variables use the same names in upper case."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    app_name: str = BRAND_NAME
    api_version: str = Field(default_factory=lambda: APP_VERSION)
    public_base_url: str = "https://satsforge.tail55ceab.ts.net"
    # Optional comma-separated browser origins allowed for paid API/MCP CORS reflection.
    cors_allowed_origins: str = ""
    # Optional Google Search Console verification token, rendered only on the homepage.
    google_site_verification: str = ""
    # Optional comma-separated extra public hosts that outbound URL tools must block.
    extra_self_hosts: str = ""

    # Opt-in dual-rail x402 (USDC on Base mainnet -> prepaid L402 macaroon bridge).
    x402_receiving_address: str = ""
    # Test-only override that permits loopback/private RPC URLs and http://.
    x402_allow_private_rpc: bool = False
    x402_base_rpc_url: str = "https://mainnet.base.org"
    x402_base_rpc_fallback_url: str = "https://base.llamarpc.com"
    x402_min_confirmations: int = Field(default=3, ge=1, le=64)

    # Payment mode
    demo_mode: bool = False
    # Swagger UI and ReDoc load CDN assets; keep them off on the live domain by default.
    enable_api_docs: bool = False
    demo_preimage: SecretStr = SecretStr(DEFAULT_DEMO_PREIMAGE)
    l402_secret_key: SecretStr = SecretStr(DEFAULT_L402_SECRET_KEY)
    # Optional comma-separated previous keys (verify-only) and revoked 8-char key ids.
    l402_previous_secret_keys: str = ""
    l402_revoked_key_ids: str = ""
    invoice_expiry_seconds: int = Field(default=300, ge=60, le=86400)
    # A paid single-use token stays redeemable this long after its invoice expires.
    single_use_token_grace_seconds: int = Field(default=86_400, ge=86_400, le=604_800)

    # Real Lightning backend (used only when demo_mode is false)
    lightning_provider: Literal["lnbits", "alby_nwc"] = "lnbits"
    lnbits_url: str = ""
    lnbits_invoice_key: SecretStr = SecretStr("")
    lnbits_api_key: SecretStr = SecretStr("")
    alby_nwc_url: SecretStr = SecretStr("")
    # Hard timeout for every outbound Alby/NWC wallet call (make_invoice, lookup_invoice).
    nwc_timeout_seconds: float = Field(default=10.0, ge=1.0, le=60.0)

    # Revenue tracking, EUR milestone and SQLite state store
    revenue_goal_eur: float = Field(default=15.0, gt=0, le=1_000_000)
    fallback_btc_eur_rate: float = Field(default=75_000.0, gt=0, le=100_000_000)
    fallback_btc_usd_rate: float = Field(default=80_000.0, gt=0, le=100_000_000)
    btc_eur_cache_seconds: int = Field(default=900, ge=60, le=86_400)
    btc_eur_ticker_timeout_seconds: float = Field(default=5.0, ge=1.0, le=30.0)
    state_db_path: Path = Path("data/api_state.db")

    # Free tier: successful calls per client network (IPv4 /24, IPv6 /48) in a rolling window;
    # /v1/render-extract is always paid.
    free_calls_per_window: int = Field(default=5, ge=0, le=1000)
    free_tier_window_seconds: int = Field(default=86_400, ge=60, le=86_400)
    # Anti-abuse limits: global daily cap, web-search daily cap and per-domain hourly cap.
    # /v1/render-extract is always paid; free_render_daily_limit is accepted for legacy
    # .env compatibility but has no effect (render free calls are hard-coded to 0).
    free_global_daily_limit: int = Field(default=250, ge=0, le=100_000)
    free_web_search_daily_limit: int = Field(default=50, ge=0, le=100_000)
    free_domain_hourly_limit: int = Field(default=3, ge=0, le=1000)
    # Legacy compatibility only: render is always paid and the effective limit is 0.
    free_render_daily_limit: int = Field(default=0, ge=0, le=100)

    # Invoice anti-flooding: per client network (IPv4 /24, IPv6 /48) open/unsettled invoices,
    # hourly invoices per client network, a global token bucket for new pending invoices
    # (burst plus sustained hourly refill) and the NWC make_invoice concurrency limit.
    max_open_invoices_per_ip: int = Field(default=3, ge=1, le=100)
    max_open_invoices_per_network: int = Field(default=8, ge=1, le=100)
    max_invoices_per_ip_per_hour: int = Field(default=12, ge=1, le=1000)
    # Strict caps for networks that have not settled a first payment yet. They
    # are enforced independently of the raised paying-network configuration.
    unpaid_max_open_invoices_per_network: int = Field(default=3, ge=1, le=100)
    unpaid_max_invoices_per_network_per_hour: int = Field(default=12, ge=1, le=1000)
    max_invoices_global_burst: int = Field(default=120, ge=1, le=10_000)
    max_invoices_global_per_hour: int = Field(default=120, ge=1, le=10_000)
    invoice_concurrency: int = Field(default=2, ge=1, le=20)

    # Prepaid L402 macaroons (multi-use credit). 365 days sliding expiry after last successful activity.
    prepaid_macaroon_expiry_seconds: int = Field(default=31_536_000, ge=600, le=31_536_000)

    # Paid-user protection: per target domain hourly limit and daily paid search cap.
    paid_per_domain_hourly_limit: int = Field(default=60, ge=0, le=100_000)
    # Separate, more generous upper bound per target domain across all paying tokens.
    paid_domain_global_hourly_limit: int = Field(default=600, ge=0, le=1_000_000)
    paid_web_search_daily_cap: int = Field(default=500, ge=0, le=1_000_000)
    # paid_networks rows keep only a /24 or /48 bucket and expire after this TTL.
    paid_network_retention_days: int = Field(default=30, ge=1, le=3650)

    # Coarser invoice prefixes prevent one /16 (IPv4) or /32 (IPv6) from exhausting
    # the global bucket. A share of the global bucket stays reserved exclusively for
    # checkout (POST /v1/topup) and first-time payers.
    max_open_invoices_per_prefix: int = Field(default=12, ge=1, le=10_000)
    max_invoices_per_prefix_per_hour: int = Field(default=15, ge=1, le=100_000)
    invoice_paying_reserve_percent: int = Field(default=20, ge=0, le=90)

    # Optional webhook alert for circuit-breaker and integrity failures (empty = disabled).
    alert_webhook_url: str = ""

    # Runtime code-integrity guard. Live mode always verifies the signed manifest.
    integrity_enforce: bool = False
    integrity_secret: SecretStr = SecretStr("")

    # Limits
    rate_limit_requests: int = Field(default=60, ge=1, le=1_000_000)
    rate_limit_window_seconds: int = Field(default=60, ge=1, le=86400)
    max_payload_bytes: int = Field(default=MAX_PAYLOAD_LIMIT_BYTES, ge=1024, le=MAX_PAYLOAD_LIMIT_BYTES)
    # Separate per-IP limit for repeated failing paid queries.
    error_rate_limit_requests: int = Field(default=20, ge=1, le=100_000)
    error_rate_limit_window_seconds: int = Field(default=60, ge=1, le=3600)
    trust_proxy_headers: bool = False
    # When TRUST_PROXY_HEADERS=true: read proxy headers only from peers inside these
    # comma-separated CIDR networks. Default is loopback only (Tailscale Funnel reaches
    # the API through 127.0.0.1:8000); other private/Docker ranges are not trusted.
    trusted_proxy_ips: str = "127.0.0.1/32,::1/128"
    # "X-Forwarded-For" is the Tailscale Funnel default; the hop count selects the entry
    # counted from the right (1 = the hop appended by the local proxy).
    trusted_proxy_header: Literal["X-Forwarded-For", "CF-Connecting-IP", "X-Real-IP"] = "X-Forwarded-For"
    trusted_proxy_hops: int = Field(default=1, ge=0, le=20)
    # Opt-in: skip 100.64.0.0/10 Tailscale CGNAT hops in X-Forwarded-For. Strict by default.
    trust_tailscale_proxy_hops: bool = False

    # Outbound fetching and auditing
    fetch_timeout_seconds: float = Field(default=15.0, ge=1.0, le=60.0)
    fetch_connect_timeout_seconds: float = Field(default=5.0, ge=1.0, le=30.0)
    # Matches app.markdown_service.MAX_PARSE_HTML_BYTES so oversized HTML is rejected
    # while downloading, before the isolated parser worker touches it.
    fetch_max_bytes: int = Field(default=1_500_000, ge=65_536, le=10_000_000)
    fetch_max_redirects: int = Field(default=3, ge=0, le=10)
    fetch_max_concurrency: int = Field(default=4, ge=1, le=16)
    watch_interval_seconds: int = Field(default=21_600, ge=60, le=604_800)
    watch_max_active: int = Field(default=250, ge=1, le=10_000)
    dns_timeout_seconds: float = Field(default=5.0, ge=1.0, le=20.0)
    tls_timeout_seconds: float = Field(default=8.0, ge=1.0, le=30.0)
    user_agent: str = ""

    # Isolated renderer sidecar (POST /internal/render over the internal Docker network).
    renderer_url: str = ""
    renderer_internal_token: SecretStr = SecretStr("")

    # Headless browser rendering (POST /v1/render-extract)
    render_timeout_seconds: float = Field(default=6.0, ge=1.0, le=6.0)
    render_queue_timeout_seconds: float = Field(default=2.0, ge=0.1, le=2.0)
    render_wait_until: Literal["domcontentloaded", "load", "networkidle"] = "networkidle"
    # Matches app.markdown_service.MAX_PARSE_HTML_BYTES; checked on the isolated CDP DOM
    # byte count before page.content() and CPU parsing run.
    render_max_html_bytes: int = Field(default=1_500_000, ge=65_536, le=10_000_000)
    # Hard cap on all bytes relayed by the per-render validating proxy (request + response).
    render_max_session_bytes: int = Field(default=15_000_000, ge=1, le=200_000_000)
    # Hard cap on client-to-upstream request bytes per render session (256 KiB default).
    render_max_outbound_bytes: int = Field(default=262_144, ge=1024, le=10_000_000)
    # Maximum concurrent render sessions against the pooled warm Chromium browser.
    render_max_concurrency: int = Field(default=2, ge=1, le=2)
    # Recycled Chromium browser process after this many BrowserContexts (hard max 25).
    render_max_uses: int = Field(default=25, ge=1, le=25)
    # Renderer browser proxies chain through this controlled egress proxy in Docker.
    render_upstream_proxy_host: str = ""
    render_upstream_proxy_port: int = Field(default=8888, ge=1, le=65535)

    # Web search backend (POST /v1/web-search). "auto" uses Tavily (when configured), then
    # Brave (when configured), then DuckDuckGo Lite and DuckDuckGo HTML. Free-tier calls
    # skip Tavily and Brave and use DuckDuckGo only, preserving paid provider credits. The
    # DuckDuckGo values remain valid explicit backends.
    search_backend: Literal["auto", "duckduckgo_lite", "duckduckgo_html"] = "auto"
    brave_api_key: SecretStr = SecretStr("")
    brave_search_api_key: SecretStr = SecretStr("")
    tavily_api_key: SecretStr = SecretStr("")

    # Optional NIP-90 Data Vending Machine worker. Disabled when empty (dry-run only).
    nostr_dvm_nsec: SecretStr = SecretStr("")
    nostr_dvm_relays: str = "wss://relay.damus.io,wss://nos.lol"

    @field_validator("public_base_url")
    @classmethod
    def _validate_public_base_url(cls, value: str) -> str:
        value = value.strip().rstrip("/")
        if not value:
            raise ValueError("PUBLIC_BASE_URL must not be empty.")
        try:
            parts = urlsplit(value)
            parts.port  # triggers validation of an invalid port
        except ValueError as exc:
            raise ValueError("PUBLIC_BASE_URL is not a valid URL.") from exc
        if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
            raise ValueError("PUBLIC_BASE_URL must start with http:// or https:// and include a host.")
        if parts.username is not None or parts.password is not None:
            raise ValueError("PUBLIC_BASE_URL must not contain credentials.")
        if parts.query or parts.fragment or parts.path not in ("", "/"):
            raise ValueError("PUBLIC_BASE_URL must be a base URL without path, query or fragment.")
        return f"{parts.scheme.lower()}://{parts.netloc.lower()}"

    @field_validator("cors_allowed_origins")
    @classmethod
    def _validate_cors_allowed_origins(cls, value: str) -> str:
        origins: list[str] = []
        for raw in str(value or "").split(","):
            entry = raw.strip().rstrip("/")
            if not entry:
                continue
            origin = normalize_cors_origin(entry)
            if origin is None:
                raise ValueError(
                    "CORS_ALLOWED_ORIGINS entries must be scheme://host[:port] origins "
                    "without paths, query strings or credentials."
                )
            origins.append(origin)
        return ",".join(dict.fromkeys(origins))

    @field_validator("google_site_verification")
    @classmethod
    def _strip_google_site_verification(cls, value: str) -> str:
        return value.strip()

    @field_validator("lnbits_url")
    @classmethod
    def _strip_lnbits_url(cls, value: str) -> str:
        return value.strip().rstrip("/")

    @field_validator("extra_self_hosts")
    @classmethod
    def _strip_extra_self_hosts(cls, value: str) -> str:
        return value.strip()

    @field_validator("x402_receiving_address")
    @classmethod
    def _validate_x402_address(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            return ""
        if not re.fullmatch(r"0x[0-9a-fA-F]{40}", cleaned):
            raise ValueError("X402_RECEIVING_ADDRESS must be a 20-byte 0x-prefixed EVM address.")
        return cleaned

    @field_validator("x402_base_rpc_url", "x402_base_rpc_fallback_url")
    @classmethod
    def _validate_x402_rpc_url(cls, value: str, info: ValidationInfo) -> str:
        env_name = str(info.field_name or "x402_base_rpc_url").upper()
        cleaned = value.strip().rstrip("/")
        if not cleaned:
            if info.field_name == "x402_base_rpc_fallback_url":
                return ""
            raise ValueError(f"{env_name} must not be empty.")
        try:
            parts = urlsplit(cleaned)
            parts.port
        except ValueError as exc:
            raise ValueError(f"{env_name} is not a valid URL.") from exc
        allowed_schemes = ("http", "https") if bool(info.data.get("x402_allow_private_rpc")) else ("https",)
        if parts.scheme.lower() not in allowed_schemes or not parts.hostname:
            raise ValueError(f"{env_name} must be an https:// URL with a host.")
        if parts.username is not None or parts.password is not None:
            raise ValueError(f"{env_name} must not contain credentials.")
        return cleaned

    @field_validator("renderer_url")
    @classmethod
    def _validate_renderer_url(cls, value: str) -> str:
        value = value.strip().rstrip("/")
        if not value:
            return ""
        try:
            parts = urlsplit(value)
            parts.port
        except ValueError as exc:
            raise ValueError("RENDERER_URL is not a valid URL.") from exc
        if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
            raise ValueError("RENDERER_URL must start with http:// or https:// and include a host.")
        if parts.username is not None or parts.password is not None:
            raise ValueError("RENDERER_URL must not contain credentials.")
        if parts.query or parts.fragment or parts.path not in ("", "/"):
            raise ValueError("RENDERER_URL must be a base URL without path, query or fragment.")
        return f"{parts.scheme.lower()}://{parts.netloc}"

    @field_validator("renderer_internal_token")
    @classmethod
    def _strip_renderer_token(cls, value: SecretStr) -> SecretStr:
        return SecretStr(value.get_secret_value().strip())

    @field_validator("integrity_secret")
    @classmethod
    def _strip_integrity_secret(cls, value: SecretStr) -> SecretStr:
        return SecretStr(value.get_secret_value().strip())

    @field_validator("render_upstream_proxy_host")
    @classmethod
    def _strip_upstream_proxy_host(cls, value: str) -> str:
        return value.strip()

    @field_validator("alert_webhook_url")
    @classmethod
    def _validate_alert_webhook(cls, value: str) -> str:
        value = value.strip()
        if not value:
            return ""
        try:
            parts = urlsplit(value)
            parts.port
        except ValueError as exc:
            raise ValueError("ALERT_WEBHOOK_URL is not a valid URL.") from exc
        if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
            raise ValueError("ALERT_WEBHOOK_URL must start with http:// or https:// and include a host.")
        if parts.username is not None or parts.password is not None:
            raise ValueError("ALERT_WEBHOOK_URL must not contain credentials.")
        return value

    @field_validator("trusted_proxy_ips")
    @classmethod
    def _validate_trusted_proxy_ips(cls, value: str, info: ValidationInfo) -> str:
        entries = [part.strip() for part in value.split(",") if part.strip()]
        if not entries:
            # A warning is emitted at startup when headers are trusted without peers;
            # with header trust disabled an empty list remains a configuration error.
            if info.data.get("trust_proxy_headers"):
                return ""
            raise ValueError("TRUSTED_PROXY_IPS must list at least one IP or CIDR network.")
        normalized: list[str] = []
        for entry in entries:
            try:
                network = ipaddress.ip_network(entry, strict=False)
            except ValueError as exc:
                raise ValueError(f"TRUSTED_PROXY_IPS entry {entry!r} is not valid IP/CIDR.") from exc
            normalized.append(str(network))
        return ",".join(normalized)

    @field_validator("user_agent")
    @classmethod
    def _strip_user_agent(cls, value: str) -> str:
        return value.strip()

    @field_validator("l402_previous_secret_keys")
    @classmethod
    def _validate_previous_keys(cls, value: str) -> str:
        keys = [part.strip() for part in value.split(",") if part.strip()]
        for key in keys:
            _validate_secret_value(key, "Each L402_PREVIOUS_SECRET_KEYS entry", allow_placeholder=False)
        return ",".join(keys)

    @field_validator("l402_revoked_key_ids")
    @classmethod
    def _validate_revoked_kids(cls, value: str) -> str:
        kids = [part.strip().lower() for part in value.split(",") if part.strip()]
        if any(not re.fullmatch(r"[0-9a-f]{8}", kid) for kid in kids):
            raise ValueError("L402_REVOKED_KEY_IDS entries must be 8 hexadecimal characters.")
        return ",".join(dict.fromkeys(kids))

    @field_validator("lnbits_api_key", "lnbits_invoice_key")
    @classmethod
    def _strip_lnbits_key(cls, value: SecretStr) -> SecretStr:
        return SecretStr(value.get_secret_value().strip())

    @field_validator("brave_api_key", "brave_search_api_key", "tavily_api_key")
    @classmethod
    def _strip_api_key(cls, value: SecretStr) -> SecretStr:
        return SecretStr(value.get_secret_value().strip())

    @model_validator(mode="after")
    def _validate_runtime(self) -> "Settings":
        preimage = self.demo_preimage.get_secret_value().strip().lower()
        if not _HEX64_RE.fullmatch(preimage):
            raise ValueError("DEMO_PREIMAGE must be exactly 64 hexadecimal characters (32 bytes).")
        self.demo_preimage = SecretStr(preimage)

        secret = self.l402_secret_key.get_secret_value().strip()
        _validate_secret_value(
            secret,
            "L402_SECRET_KEY",
            allow_placeholder=self.demo_mode,
            require_strong_entropy=not self.demo_mode,
        )
        self.l402_secret_key = SecretStr(secret)

        if self.trust_proxy_headers:
            entries = [part.strip() for part in self.trusted_proxy_ips.split(",") if part.strip()]
            if not entries:
                logger.warning(
                    "TRUST_PROXY_HEADERS=true with empty TRUSTED_PROXY_IPS: proxy headers "
                    "will be ignored and the socket peer address is used."
                )
            if self.trusted_proxy_hops < 1:
                logger.warning(
                    "TRUST_PROXY_HEADERS=true with TRUSTED_PROXY_HOPS=%d < 1: proxy headers "
                    "will be ignored and the socket peer address is used.",
                    self.trusted_proxy_hops,
                )
        elif self.trusted_proxy_hops < 1:
            raise ValueError("TRUSTED_PROXY_HOPS must be at least 1.")

        if not self.demo_mode:
            renderer_token = self.renderer_internal_token.get_secret_value().strip()
            _validate_secret_value(renderer_token, "RENDERER_INTERNAL_TOKEN", allow_placeholder=False)
            self.renderer_internal_token = SecretStr(renderer_token)
            integrity_secret = self.integrity_secret.get_secret_value().strip()
            if integrity_secret:
                _validate_secret_value(
                    integrity_secret, "INTEGRITY_SECRET", allow_placeholder=False
                )
                self.integrity_secret = SecretStr(integrity_secret)
            if self.lightning_provider == "lnbits":
                if not self.lnbits_url:
                    raise ValueError("LNBITS_URL is required when LIGHTNING_PROVIDER=lnbits and DEMO_MODE=false.")
                try:
                    parts = urlsplit(self.lnbits_url)
                except ValueError as exc:
                    raise ValueError("LNBITS_URL is not a valid URL.") from exc
                if parts.scheme not in ("http", "https") or not parts.hostname:
                    raise ValueError("LNBITS_URL must start with http:// or https:// and include a host.")
                lnbits_key = self.resolved_lnbits_key
                if not lnbits_key:
                    raise ValueError(
                        "LNBITS_API_KEY or LNBITS_INVOICE_KEY is required when LIGHTNING_PROVIDER=lnbits and DEMO_MODE=false."
                    )
                _validate_secret_value(
                    lnbits_key,
                    "LNBITS_INVOICE_KEY or LNBITS_API_KEY",
                    allow_placeholder=False,
                )
            elif self.lightning_provider == "alby_nwc":
                nwc_url = self.alby_nwc_url.get_secret_value().strip()
                if not nwc_url.startswith("nostr+walletconnect://"):
                    raise ValueError(
                        "ALBY_NWC_URL must be a nostr+walletconnect:// connection string "
                        "when LIGHTNING_PROVIDER=alby_nwc and DEMO_MODE=false."
                    )
                try:
                    nwc_parts = urlsplit(nwc_url)
                except ValueError as exc:
                    raise ValueError("ALBY_NWC_URL is not a valid connection string.") from exc
                query = parse_qs(nwc_parts.query, keep_blank_values=True)
                relays = query.get("relay", [])
                if not relays or not all(_valid_nwc_relay(relay) for relay in relays):
                    raise ValueError(
                        "ALBY_NWC_URL must include a valid relay= query parameter (ws:// or wss:// URL)."
                    )
                secrets = query.get("secret", [])
                if len(secrets) != 1 or not _HEX64_RE.fullmatch(secrets[0].strip().lower()):
                    raise ValueError(
                        "ALBY_NWC_URL must include a 64-hex secret= query parameter."
                    )
                nwc_secret = secrets[0].strip().lower()
                if nwc_secret == "0" * 64 or nwc_secret in _KNOWN_PLACEHOLDER_SECRETS:
                    raise ValueError(
                        "ALBY_NWC_URL secret= must not be a placeholder or example value."
                    )
                self.alby_nwc_url = SecretStr(nwc_url)

        return self

    @property
    def resolved_lnbits_key(self) -> str:
        """Return the LNbits key from LNBITS_INVOICE_KEY or LNBITS_API_KEY."""
        return self.lnbits_invoice_key.get_secret_value().strip() or self.lnbits_api_key.get_secret_value().strip()

    @property
    def resolved_integrity_secret(self) -> str:
        """Return INTEGRITY_SECRET or fall back to L402_SECRET_KEY."""
        return self.integrity_secret.get_secret_value().strip() or self.l402_secret_key.get_secret_value().strip()

    @property
    def proxy_header_warnings(self) -> list[str]:
        """Return startup warnings for an unsafe TRUST_PROXY_HEADERS configuration."""
        warnings: list[str] = []
        if not self.trust_proxy_headers:
            return warnings
        entries = [part.strip() for part in self.trusted_proxy_ips.split(",") if part.strip()]
        if not entries:
            warnings.append(
                "TRUST_PROXY_HEADERS=true but TRUSTED_PROXY_IPS is empty; proxy headers are ignored."
            )
        if self.trusted_proxy_hops < 1:
            warnings.append(
                "TRUST_PROXY_HEADERS=true but TRUSTED_PROXY_HOPS is below 1; proxy headers are ignored."
            )
        return warnings

    @property
    def resolved_user_agent(self) -> str:
        return self.user_agent or f"{self.app_name}/{self.api_version} (+{self.public_base_url})"

    @property
    def resolved_brave_api_key(self) -> str:
        """Return the configured Brave key from BRAVE_SEARCH_API_KEY or BRAVE_API_KEY."""
        return self.brave_search_api_key.get_secret_value().strip() or self.brave_api_key.get_secret_value().strip()

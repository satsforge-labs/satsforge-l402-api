"""Runtime configuration loaded from environment variables and an optional .env file."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# Fake values used ONLY while DEMO_MODE=true. Production startup rejects placeholder secrets.
DEFAULT_DEMO_PREIMAGE = "0123456789abcdef" * 4
DEFAULT_L402_SECRET_KEY = "demo-only-insecure-secret-change-me-0000000000000000000000000000"
_INSECURE_SECRET_MARKERS = ("change-me", "replace-with", "insecure", "demo-only")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
MAX_PAYLOAD_LIMIT_BYTES = 1_048_576


class Settings(BaseSettings):
    """Application settings. Environment variables use the same names in upper case."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    app_name: str = "L402 Web Tools API"
    api_version: str = "1.0.0"
    public_base_url: str = "http://localhost:8000"

    # Payment mode
    demo_mode: bool = True
    demo_preimage: SecretStr = SecretStr(DEFAULT_DEMO_PREIMAGE)
    l402_secret_key: SecretStr = SecretStr(DEFAULT_L402_SECRET_KEY)
    invoice_expiry_seconds: int = Field(default=600, ge=60, le=86400)

    # Real Lightning backend (used only when demo_mode is false)
    lightning_provider: Literal["lnbits", "alby_nwc"] = "lnbits"
    lnbits_url: str = ""
    lnbits_invoice_key: SecretStr = SecretStr("")
    alby_nwc_url: SecretStr = SecretStr("")

    # Revenue tracking
    revenue_goal_sats: int = Field(default=20000, ge=1)
    revenue_ledger_path: Path = Path("data/revenue.jsonl")

    # Limits
    rate_limit_requests: int = Field(default=60, ge=1, le=1_000_000)
    rate_limit_window_seconds: int = Field(default=60, ge=1, le=86400)
    max_payload_bytes: int = Field(default=MAX_PAYLOAD_LIMIT_BYTES, ge=1024, le=MAX_PAYLOAD_LIMIT_BYTES)
    trust_proxy_headers: bool = False

    # Outbound fetching and auditing
    fetch_timeout_seconds: float = Field(default=15.0, ge=1.0, le=60.0)
    fetch_connect_timeout_seconds: float = Field(default=5.0, ge=1.0, le=30.0)
    fetch_max_bytes: int = Field(default=2_000_000, ge=65_536, le=10_000_000)
    fetch_max_redirects: int = Field(default=5, ge=0, le=10)
    dns_timeout_seconds: float = Field(default=5.0, ge=1.0, le=20.0)
    tls_timeout_seconds: float = Field(default=8.0, ge=1.0, le=30.0)
    user_agent: str = ""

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

    @field_validator("lnbits_url")
    @classmethod
    def _strip_lnbits_url(cls, value: str) -> str:
        return value.strip().rstrip("/")

    @field_validator("user_agent")
    @classmethod
    def _strip_user_agent(cls, value: str) -> str:
        return value.strip()

    @model_validator(mode="after")
    def _validate_runtime(self) -> "Settings":
        preimage = self.demo_preimage.get_secret_value().strip().lower()
        if not _HEX64_RE.fullmatch(preimage):
            raise ValueError("DEMO_PREIMAGE must be exactly 64 hexadecimal characters (32 bytes).")
        self.demo_preimage = SecretStr(preimage)

        secret = self.l402_secret_key.get_secret_value().strip()
        if len(secret) < 32:
            raise ValueError("L402_SECRET_KEY must be at least 32 characters long.")
        self.l402_secret_key = SecretStr(secret)

        if not self.demo_mode:
            lowered = secret.lower()
            if any(marker in lowered for marker in _INSECURE_SECRET_MARKERS):
                raise ValueError(
                    "L402_SECRET_KEY still contains a placeholder value. "
                    "Set a random secret of at least 32 characters before disabling DEMO_MODE."
                )

            if self.lightning_provider == "lnbits":
                if not self.lnbits_url:
                    raise ValueError("LNBITS_URL is required when LIGHTNING_PROVIDER=lnbits and DEMO_MODE=false.")
                try:
                    parts = urlsplit(self.lnbits_url)
                except ValueError as exc:
                    raise ValueError("LNBITS_URL is not a valid URL.") from exc
                if parts.scheme not in ("http", "https") or not parts.hostname:
                    raise ValueError("LNBITS_URL must start with http:// or https:// and include a host.")
                if not self.lnbits_invoice_key.get_secret_value().strip():
                    raise ValueError(
                        "LNBITS_INVOICE_KEY is required when LIGHTNING_PROVIDER=lnbits and DEMO_MODE=false."
                    )
            elif self.lightning_provider == "alby_nwc":
                nwc_url = self.alby_nwc_url.get_secret_value().strip()
                if not nwc_url.startswith("nostr+walletconnect://"):
                    raise ValueError(
                        "ALBY_NWC_URL must be a nostr+walletconnect:// connection string "
                        "when LIGHTNING_PROVIDER=alby_nwc and DEMO_MODE=false."
                    )
                self.alby_nwc_url = SecretStr(nwc_url)

        return self

    @property
    def resolved_user_agent(self) -> str:
        return self.user_agent or f"{self.app_name}/{self.api_version} (+{self.public_base_url})"


def load_settings() -> Settings:
    """Create settings from the current environment and .env file."""
    return Settings()

"""Pytest path setup for the modular test suites."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.config import Settings
from app.http_guards import configure_privacy_hmac

_HMAC_TEST_SECRET = "pytest-l402-hmac-key-7f3a9c2e5b1d4a6f8e0c2b4d6f8a0c2e"


@pytest.fixture(autouse=True)
def _isolate_environment(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Keep every test independent from a local .env or shell configuration."""
    for field_name in Settings.model_fields:
        monkeypatch.delenv(field_name.upper(), raising=False)
    for name in (
        "L402_API_BASE_URL",
        "L402_MCP_NWC_URL",
        "L402_MCP_NWC_URL_FILE",
        "L402_MCP_SESSION_STATE_PATH",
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
    monkeypatch.setenv("L402_MCP_SESSION_STATE_PATH", str(tmp_path / "mcp_session.json"))
    # Provide a per-test HMAC secret for direct StateStore unit tests and clear
    # any HMAC key configured by a previous app fixture.
    monkeypatch.setenv("L402_SECRET_KEY", _HMAC_TEST_SECRET)
    configure_privacy_hmac(None, demo_mode=False)

"""Pytest path setup for the modular test suites."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.config import Settings


@pytest.fixture(autouse=True)
def _isolate_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep every test independent from a local .env or shell configuration."""
    for field_name in Settings.model_fields:
        monkeypatch.delenv(field_name.upper(), raising=False)
    for name in (
        "L402_API_BASE_URL",
        "L402_MCP_NWC_URL",
        "L402_MCP_MAX_PRICE_SATS",
        "L402_MCP_MAX_SESSION_SATS",
        "L402_MCP_DEMO_PREIMAGE",
    ):
        monkeypatch.delenv(name, raising=False)

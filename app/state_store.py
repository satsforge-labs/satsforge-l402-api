"""SQLite state store for tokens, prepaid balances, free-tier usage and revenue.

The schema, constants and dataclasses live in ``app.state_store_base``. The
``StateStore`` facade combines focused mixins for connection handling, payments,
invoice billing, ledger integrity and reporting. Existing imports from
``app.state_store`` keep working.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .errors import StateStoreError
from .eur import DEFAULT_FALLBACK_BTC_EUR_RATE
from .http_guards import normalize_network_ip
from .ledger import REVISION_META_KEY
from .state_store_base import *  # noqa: F401,F403
from .state_store_base import (
    _INTEGRITY_TRIGGER_ACTIONS,
    _INTEGRITY_TRIGGER_TABLES,
    _integrity_trigger_sql,
)
from .state_store_billing import BillingMixin
from .state_store_core import CoreMixin
from .state_store_integrity import IntegrityMixin
from .state_store_marketplace import MarketplaceMixin
from .state_store_payments import PaymentsMixin
from .state_store_reports import ReportsMixin
from .state_store_v119 import V119Mixin
from .state_store_v12 import V12Mixin


class StateStore(
    CoreMixin,
    PaymentsMixin,
    BillingMixin,
    IntegrityMixin,
    ReportsMixin,
    V119Mixin,
    V12Mixin,
    MarketplaceMixin,
):
    """Durable SQLite state for tokens, prepaid balances, free tier and revenue."""


def verify_audit_chain(db_path: Path, ledger_hmac_key: str | None = None) -> bool:
    """Module-level convenience wrapper used by ``python -m app.revenue``."""
    store = StateStore(db_path, ledger_hmac_key=ledger_hmac_key)
    return store.verify_audit_chain()


def build_revenue_report(
    db_path: Path,
    goal_eur: float = 15.0,
    *,
    btc_eur_rate: float | None = None,
    rate_source: str = "fallback",
    fallback_btc_eur_rate: float = DEFAULT_FALLBACK_BTC_EUR_RATE,
) -> dict[str, Any]:
    """Build a read-only revenue summary for the CLI and tests."""
    store = StateStore(db_path, goal_eur, fallback_btc_eur_rate=fallback_btc_eur_rate)
    return store.report(btc_eur_rate=btc_eur_rate, rate_source=rate_source)

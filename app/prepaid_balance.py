"""Free, read-only prepaid L402 balance checks."""

from __future__ import annotations

import asyncio
import math
from dataclasses import dataclass
from typing import Any

from .catalog import build_quick_topup, prepaid_remaining_calls
from .config import Settings
from .http_guards import get_client_ip, normalize_network_ip
from .l402 import L402Service
from .middleware_helpers import _iso_epoch
from .state_store import StateStore, StateStoreError

PREPAID_BALANCE_RATE_LIMIT = 30
PREPAID_BALANCE_RATE_WINDOW_SECONDS = 60.0
UNAUTHORIZED_BODY: dict[str, str] = {
    "error": "unauthorized",
    "message": "Invalid or expired L402 credentials.",
}


@dataclass(frozen=True)
class PrepaidBalanceResult:
    status_code: int
    content: dict[str, Any]
    headers: dict[str, str]


def _unauthorized() -> PrepaidBalanceResult:
    return PrepaidBalanceResult(
        status_code=401,
        content=dict(UNAUTHORIZED_BODY),
        headers={"WWW-Authenticate": "L402", "Cache-Control": "no-store"},
    )


def _unavailable() -> PrepaidBalanceResult:
    return PrepaidBalanceResult(
        status_code=503,
        content={
            "error": "state_store_unavailable",
            "message": "The prepaid state could not be read. Try again shortly.",
            "retry_after_seconds": 5,
        },
        headers={"Retry-After": "5", "Cache-Control": "no-store"},
    )


def _rate_limited(retry_after: int) -> PrepaidBalanceResult:
    return PrepaidBalanceResult(
        status_code=429,
        content={
            "error": "rate_limit_exceeded",
            "message": "Too many prepaid balance checks. Retry later.",
            "retry_after_seconds": retry_after,
        },
        headers={"Retry-After": str(retry_after), "Cache-Control": "no-store"},
    )


async def check_prepaid_balance(
    *,
    scope: dict[str, Any],
    authorization: str | None,
    settings: Settings,
    l402_service: L402Service,
    store: StateStore,
) -> PrepaidBalanceResult:
    """Validate an active prepaid macaroon and return its balance without spending credit."""
    token = l402_service.parse_authorization(authorization)
    if not token.valid or token.kind != "prepaid" or not token.payment_id:
        return _unauthorized()
    payment_id = token.payment_id
    if not settings.demo_mode:
        try:
            is_demo = await asyncio.to_thread(store.token_uses_demo_provider, payment_id)
        except StateStoreError:
            return _unavailable()
        if is_demo:
            return _unauthorized()

    client_ip = get_client_ip(
        scope,
        settings.trust_proxy_headers,
        trusted_proxy_header=settings.trusted_proxy_header,
        trusted_proxy_hops=settings.trusted_proxy_hops,
        trusted_proxy_ips=settings.trusted_proxy_ips,
    )
    network = normalize_network_ip(client_ip) or client_ip or "unknown"
    try:
        rate = await asyncio.to_thread(
            store.check_rate_limit,
            f"prepaid_balance:{network}:{payment_id}",
            limit=PREPAID_BALANCE_RATE_LIMIT,
            window_seconds=PREPAID_BALANCE_RATE_WINDOW_SECONDS,
        )
    except StateStoreError:
        return _unavailable()
    if not rate.allowed:
        return _rate_limited(max(1, math.ceil(rate.retry_after_seconds)))

    try:
        details = await asyncio.to_thread(store.prepaid_details, payment_id)
    except StateStoreError:
        return _unavailable()
    if details is None:
        return _unauthorized()
    expires_at = details.get("expires_at")
    if expires_at is not None and int(l402_service.now()) > int(expires_at):
        return _unauthorized()
    expires_epoch = int(expires_at) if expires_at is not None else int(token.expires_at or 0)
    balance = int(details["balance_sats"])
    return PrepaidBalanceResult(
        status_code=200,
        content={
            "valid": True,
            "payment_id": payment_id,
            "balance_sats": balance,
            "initial_sats": int(details["initial_sats"]),
            "expires_at": _iso_epoch(expires_epoch),
            "remaining_calls": prepaid_remaining_calls(balance),
            "low_balance": balance < 100,
            "quick_topup": build_quick_topup(settings.public_base_url),
        },
        headers={"Cache-Control": "no-store", "X-L402-Balance-Remaining": str(balance)},
    )

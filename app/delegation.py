"""Shared delegated-token policy checks for prepaid child tokens.

Every code path that can spend prepaid balance must use these helpers so endpoint
and domain allowlists cannot be bypassed through alternate routes such as escrow.
"""

from __future__ import annotations

from typing import Any

_UNSET = object()


def normalize_delegated_domain(domain: str) -> str:
    host = str(domain or "").strip().lower().rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    if host and not host.isascii():
        try:
            host = host.encode("idna").decode("ascii").lower().rstrip(".")
        except UnicodeError:
            pass
    return host


def delegated_domain_allowed(target_domain: str, allowed_domains: list[str]) -> bool:
    target = normalize_delegated_domain(target_domain)
    if not target:
        return False
    for allowed in allowed_domains:
        base = normalize_delegated_domain(allowed)
        if not base:
            continue
        if target == base or target.endswith("." + base):
            return True
    return False


def delegation_policy_violation(
    delegation_info: dict[str, Any] | None,
    *,
    endpoint: str,
    target_domain: Any = _UNSET,
) -> tuple[str, str] | None:
    """Return (error_code, message) when a delegated token violates its policy.

    ``target_domain`` is optional: omit it when the route is still checking the
    endpoint allowlist before parsing the request body. Pass ``None`` when a route
    spends prepaid balance without a target domain; a domain-restricted child is
    then rejected because its domain bound cannot be satisfied.
    """
    if not isinstance(delegation_info, dict):
        return (
            "delegated_token_invalid",
            "The delegated token has no active delegation record.",
        )
    if str(delegation_info.get("status") or "") != "active":
        return (
            "delegated_token_inactive",
            "The delegated token is revoked or expired.",
        )
    allowed_endpoints = delegation_info.get("allowed_endpoints") or []
    if allowed_endpoints and str(endpoint) not in allowed_endpoints:
        return (
            "delegated_endpoint_forbidden",
            "This endpoint is not allowed for the delegated token.",
        )
    allowed_domains = delegation_info.get("allowed_domains") or []
    if allowed_domains and target_domain is not _UNSET:
        target = "" if target_domain is None else str(target_domain)
        if not delegated_domain_allowed(target, allowed_domains):
            return (
                "delegated_domain_forbidden",
                "The target domain is not allowed for the delegated token.",
            )
    return None

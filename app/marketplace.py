"""Community Marketplace: third-party L402 tools with a 10% platform fee.

All money values are integer satoshis. SatFetch keeps ``max(5, ceil(price * 10%))``
and credits the rest to the maker's withdrawable SQLite balance.
"""

from __future__ import annotations

import re
from typing import Any

from .catalog import ENDPOINTS_BY_PATH, EndpointSpec
from .errors import AppError, HostResolutionError, InvalidURLError
from .fix_registry import scan_contribution
from .security import pinned_host_resolution, self_hosts_for, validate_target

MARKETPLACE_REGISTER_PATH = "/v1/marketplace/register"
MARKETPLACE_TOOLS_PATH = "/v1/marketplace/tools"
MARKETPLACE_CALL_PREFIX = "/v1/marketplace/call"
MARKETPLACE_EARNINGS_PATH = "/v1/marketplace/earnings"

MARKETPLACE_REGISTER_FEE_SATS = 25
MARKETPLACE_FEE_PERCENT = 10
MARKETPLACE_FEE_MIN_SATS = 5
MARKETPLACE_MIN_PRICE_SATS = 10
MARKETPLACE_MAX_PRICE_SATS = 2000
MARKETPLACE_MAX_ACTIVE_TOOLS = 100
MARKETPLACE_RESPONSE_MAX_BYTES = 262144
MARKETPLACE_TIMEOUT_SECONDS = 10.0
MARKETPLACE_MAX_REQUEST_BYTES = 65536
MARKETPLACE_PAYOUT_MIN_SATS = 100
MARKETPLACE_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,39}$")

FIRST_PARTY_TOOL_SLUGS: tuple[tuple[str, str], ...] = (
    ("site-report", "/v1/site-report"),
    ("fact-verify", "/v1/fact-verify"),
    ("attestation-diff", "/v1/attestation/diff"),
    ("render-extract", "/v1/render-extract"),
    ("structured-extract", "/v1/structured-extract"),
    ("llms-audit", "/v1/llms-audit"),
    ("price-watch", "/v1/price-watch"),
    ("site-map-extract", "/v1/site-map-extract"),
)
RESERVED_FIRST_PARTY_SLUGS = frozenset(slug for slug, _path in FIRST_PARTY_TOOL_SLUGS)

_MISLEADING_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("misleading_free_sats", re.compile(r"\b(?:free|gratis)\s+(?:bitcoin|btc|sats?|satoshi)\b", re.I)),
    ("misleading_guarantee", re.compile(r"\b(?:guaranteed|risk[- ]free|double your|100%\s+profit)\b", re.I)),
    ("misleading_impersonation", re.compile(r"\bofficial\s+satsforge\b|\bsatsforge\s+official\b", re.I)),
    ("misleading_secret_request", re.compile(r"\b(?:seed\s+phrase|recovery\s+phrase|private\s+key|password|login)\b", re.I)),
    ("misleading_phishing", re.compile(r"\b(?:phishing|credential\s+harvest|steal\s+funds)\b", re.I)),
)

MARKETPLACE_REGISTER_SPEC = EndpointSpec(
    id="marketplace-register",
    path=MARKETPLACE_REGISTER_PATH,
    method="POST",
    name="Marketplace Register",
    price_sats=MARKETPLACE_REGISTER_FEE_SATS,
    summary="Register a public HTTPS tool in the Community Marketplace (25 sats anti-spam fee).",
    description=(
        "Register an external maker tool behind the SatFetch L402 paywall. The target_url must be a "
        "public HTTPS endpoint. SatFetch keeps a 10% platform fee (minimum 5 sats) per successful call "
        "and credits 90% to the maker's withdrawable SQLite balance. At most 100 active tools."
    ),
    input_field="marketplace_register",
    input_example={
        "slug": "my-tool",
        "name": "My Tool",
        "description": "A clear description of the JSON tool that callers invoke.",
        "target_url": "https://tools.example.com/api",
        "price_sats": 25,
        "payout_lightning_address": "maker@example.com",
    },
    input_schema={
        "type": "object",
        "properties": {
            "slug": {"type": "string", "pattern": r"^[a-z0-9][a-z0-9-]{1,39}$"},
            "name": {"type": "string", "minLength": 2, "maxLength": 60},
            "description": {"type": "string", "minLength": 10, "maxLength": 300},
            "target_url": {"type": "string", "format": "uri", "maxLength": 2048},
            "price_sats": {"type": "integer", "minimum": 10, "maximum": 2000},
            "payout_macaroon_key": {"type": "string", "minLength": 8, "maxLength": 200},
            "payout_lightning_address": {"type": "string", "maxLength": 260},
            "pubkey": {"type": "string", "pattern": r"^[0-9a-f]{64}$"},
        },
        "required": ["slug", "name", "description", "target_url", "price_sats"],
        "additionalProperties": False,
    },
    output_fields=("slug", "name", "price_sats", "maker_token", "status"),
    mcp_tool="marketplace_register",
)


def marketplace_slug_from_path(path: str) -> str | None:
    """Return the marketplace slug for the canonical call path or its short alias."""
    raw = str(path or "")
    call_prefix = MARKETPLACE_CALL_PREFIX + "/"
    if raw.startswith(call_prefix):
        slug = raw[len(call_prefix) :]
        return slug if slug and "/" not in slug else None
    alias_prefix = "/v1/marketplace/"
    if raw.startswith(alias_prefix):
        slug = raw[len(alias_prefix) :]
        reserved = {"register", "tools", "earnings", "call"}
        return slug if slug and "/" not in slug and slug not in reserved else None
    return None


def same_marketplace_host(url: str, base_url: str, extra_hosts: str = "") -> bool:
    """Return True when a marketplace target points at the API's own public hosts."""
    target = validate_target(url, block_self_host=False)
    return target.host in self_hosts_for(base_url, extra_hosts)


def marketplace_fee(price_sats: int) -> tuple[int, int]:
    """Return ``(platform_fee_sats, maker_sats)`` with an exact integer split."""
    price = int(price_sats)
    fee = max(MARKETPLACE_FEE_MIN_SATS, (price * 10 + 99) // 100)
    return fee, price - fee


def marketplace_call_spec(tool: dict[str, Any]) -> EndpointSpec:
    """Build the dynamic paid endpoint spec for one active marketplace tool."""
    slug = str(tool["slug"])
    name = str(tool["name"])
    description = str(tool["description"])
    price = int(tool["price_sats"])
    return EndpointSpec(
        id=f"marketplace-{slug}",
        path=f"{MARKETPLACE_CALL_PREFIX}/{slug}",
        method="POST",
        name=name,
        price_sats=price,
        summary=f"{name}: {description}"[:300],
        description=description,
        input_field="marketplace_call",
        input_example={"text": "hello"},
        input_schema={
            "type": "object",
            "additionalProperties": True,
            "description": "JSON object forwarded unchanged to the third-party tool.",
        },
        output_fields=("slug", "provider", "result", "content_sha256"),
        mcp_tool=f"marketplace_{slug.replace('-', '_')}",
    )


def scan_marketplace_listing(text: str) -> str | None:
    """Return a rejection label for forbidden or misleading marketplace text."""
    base = scan_contribution(text)
    if base is not None:
        return base
    for label, pattern in _MISLEADING_PATTERNS:
        if pattern.search(text):
            return label
    return None


async def validate_marketplace_target_pinned(
    url: str,
    resolver: Any,
    *,
    block_self_host: bool = False,
) -> tuple[str, tuple[str, ...]]:
    """Validate a target and return its normalized URL plus the validated IPs to pin."""
    raw = str(url or "").strip()
    # Registration rejects self-targets with a specific error; call time validation
    # blocks them in parse_and_validate_url as well as the explicit host check.
    target = validate_target(raw, block_self_host=block_self_host)
    if target.scheme != "https":
        raise InvalidURLError("Marketplace target_url must use https://.")
    try:
        resolved_ips = await resolver.resolve_public_ips(target.host, target.port)
    except HostResolutionError as exc:
        raise AppError(
            "Marketplace target_url must resolve to public IP addresses.",
            details={"error": "marketplace_target_not_public"},
        ) from exc
    except Exception as exc:
        raise AppError(
            "Marketplace target_url could not be resolved.",
            details={"error": "marketplace_target_unresolved"},
        ) from exc
    pinned = tuple(str(ip).strip() for ip in (resolved_ips or []) if str(ip).strip())
    if not pinned:
        raise AppError(
            "Marketplace target_url must resolve to public IP addresses.",
            details={"error": "marketplace_target_not_public"},
        )
    return target.normalized, pinned


async def validate_marketplace_target(url: str, resolver: Any, *, block_self_host: bool = False) -> str:
    """Validate a marketplace target: public HTTPS only, no private DNS answers."""
    normalized, _pinned_ips = await validate_marketplace_target_pinned(
        url, resolver, block_self_host=block_self_host
    )
    return normalized


async def fetch_marketplace_json(
    fetcher: Any,
    target_url: str,
    pinned_ips: tuple[str, ...] | list[str],
    *,
    headers: dict[str, str] | None = None,
    payload: dict[str, Any] | None = None,
) -> Any:
    """Fetch a marketplace target with its already validated IPs pinned for the scope."""
    target = validate_target(target_url, block_self_host=False)
    addresses = [str(ip) for ip in pinned_ips if str(ip).strip()]
    if not addresses:
        raise AppError(
            "Marketplace target_url must resolve to public IP addresses.",
            details={"error": "marketplace_target_not_public"},
        )
    with pinned_host_resolution(target.host, target.port, addresses):
        return await fetcher.request_json(
            "POST",
            target.normalized,
            headers=headers,
            payload=payload,
        )


def marketplace_public_tool(tool: dict[str, Any], base_url: str) -> dict[str, Any]:
    """Return the public listing view of one active third-party marketplace tool."""
    slug = str(tool["slug"])
    fee, maker = marketplace_fee(int(tool["price_sats"]))
    return {
        "slug": slug,
        "name": str(tool["name"]),
        "description": str(tool["description"]),
        "price_sats": int(tool["price_sats"]),
        "provider": "third-party",
        "verified": False,
        "official": False,
        "fee_sats": fee,
        "maker_sats": maker,
        "call_path": f"{MARKETPLACE_CALL_PREFIX}/{slug}",
        "call_url": f"{base_url}{MARKETPLACE_CALL_PREFIX}/{slug}",
        "method": "POST",
        "created_at": float(tool["created_at"]),
    }


def is_first_party_tool_slug(slug: str) -> bool:
    """Return True when a slug belongs to a SatFetch official flagship tool."""
    return str(slug or "") in RESERVED_FIRST_PARTY_SLUGS


def marketplace_first_party_tools(base_url: str) -> list[dict[str, Any]]:
    """Return the public listing views of the 8 SatFetch official flagship tools."""
    tools: list[dict[str, Any]] = []
    for slug, path in FIRST_PARTY_TOOL_SLUGS:
        spec = ENDPOINTS_BY_PATH[path]
        price = int(spec.price_sats)
        tools.append(
            {
                "slug": slug,
                "name": spec.name,
                "description": spec.summary,
                "price_sats": price,
                "provider": "satfetch",
                "verified": True,
                "official": True,
                "fee_sats": 0,
                "maker_sats": price,
                "call_path": spec.path,
                "call_url": f"{base_url}{spec.path}",
                "method": spec.method,
            }
        )
    return tools


def marketplace_overview() -> dict[str, Any]:
    """Static discovery description of the Community Marketplace."""
    return {
        "enabled": True,
        "name": "Community Marketplace",
        "description": (
            "Account-less L402 paywall-as-a-service for third-party makers and AI agents. "
            "Publish a public HTTPS JSON tool; SatFetch charges callers via L402 or prepaid credit."
        ),
        "register_path": MARKETPLACE_REGISTER_PATH,
        "register_fee_sats": MARKETPLACE_REGISTER_FEE_SATS,
        "tools_path": MARKETPLACE_TOOLS_PATH,
        "call_path": f"{MARKETPLACE_CALL_PREFIX}/{{slug}}",
        "earnings_path": MARKETPLACE_EARNINGS_PATH,
        "price_range_sats": [MARKETPLACE_MIN_PRICE_SATS, MARKETPLACE_MAX_PRICE_SATS],
        "max_active_tools": MARKETPLACE_MAX_ACTIVE_TOOLS,
        "platform_fee_percent": MARKETPLACE_FEE_PERCENT,
        "platform_fee_min_sats": MARKETPLACE_FEE_MIN_SATS,
        "maker_share_percent": 100 - MARKETPLACE_FEE_PERCENT,
        "first_party_tools_count": len(FIRST_PARTY_TOOL_SLUGS),
        "first_party_provider": "satfetch",
        "community_provider": "third-party",
        "max_response_bytes": MARKETPLACE_RESPONSE_MAX_BYTES,
        "timeout_seconds": MARKETPLACE_TIMEOUT_SECONDS,
        "app_section": "/app#marketplace",
    }

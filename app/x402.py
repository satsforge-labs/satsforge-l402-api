"""Opt-in dual-rail x402 support: USDC on Base mainnet verified on-chain.

The x402 rail is disabled unless ``X402_RECEIVING_ADDRESS`` is configured. A client
pays USD Coin (USDC, 6 decimals) on Base (``eip155:8453``) and receives either the
paid API result or a reusable prepaid L402 macaroon. Every transaction hash is
claimed once in SQLite under ``BEGIN IMMEDIATE`` so a payment can never be replayed.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import ipaddress
import json
import math
import re
import secrets
import time
from typing import Any, Callable
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field

from .bounded_json import BoundedJSONError, loads_bounded
from .catalog import (
    FIX_VOUCHER_TIER_NOTE,
    FIX_VOUCHER_TIERS,
    TABLE_EXTRACT_PATH,
    TABLE_EXTRACT_RENDER_JS_PRICE_SATS,
    WORKFLOW_MAX_PRICE_SATS,
    WORKFLOW_MIN_PRICE_SATS,
    WORKFLOW_PATH,
)
from .config import Settings
from .errors import AppError
from .input_policy import BLOCKED_HOSTNAMES, BLOCKED_SUFFIXES, is_blocked_ip


class X402RpcUnavailable(AppError):
    status_code = 503
    error_code = "x402_rpc_unavailable"


class X402QuoteInvalid(AppError):
    status_code = 400
    error_code = "invalid_x402_quote"


class X402QuoteExpired(AppError):
    status_code = 400
    error_code = "x402_quote_expired"

X402_NETWORK = "eip155:8453"
X402_USDC_CONTRACT = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
X402_USDC_DECIMALS = 6
X402_TRANSFER_TOPIC0 = (
    "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
)
X402_TX_HASH_RE = re.compile(r"^0x[0-9a-f]{64}$")
X402_HEADER_NAMES = ("x-payment", "payment-signature")
X402_QUOTE_HEADER = "X-X402-Quote"
X402_QUOTE_PATH = "/v1/x402/quote"
X402_QUOTE_TTL_SECONDS = 600
X402_QUOTE_VERSION = 1
X402_QUOTE_MAX_LENGTH = 2048
X402_BLOCK_HASH_RE = re.compile(r"^0x[0-9a-f]{64}$")
X402_TRANSIENT_VERIFICATION_ERRORS = frozenset({"x402_tx_pending", "x402_tx_confirming"})
_X402_QUOTE_ENDPOINT_RE = re.compile(r"^/[A-Za-z0-9._/-]{1,127}$")
_X402_QUOTE_ID_RE = re.compile(r"^[0-9a-f]{16}$")
_X402_QUOTE_KID_RE = re.compile(r"^[0-9a-f]{8}$")
_X402_QUOTE_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_X402_QUOTE_KEY_DOMAIN = b"satsforge-x402-quote-key-v1\x00"
_X402_QUOTE_SIG_DOMAIN = b"satsforge-x402-quote-sig-v1\x00"
_X402_QUOTE_FIELDS = frozenset(
    {
        "v",
        "quote_id",
        "endpoint",
        "price_sats",
        "required_micro_usdc",
        "btc_usd_rate",
        "issued_at",
        "expires_at",
        "kid",
    }
)

# Keccak-256 (Ethereum) and secp256k1 public-key recovery live here in pure Python so
# x402 bounty ownership checks need no external crypto dependency.
_KECCAK_ROUND_CONSTANTS: tuple[int, ...] = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)
_KECCAK_ROTATION_OFFSETS: tuple[tuple[int, ...], ...] = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)
_KECCAK_MASK = (1 << 64) - 1
_SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_SECP256K1_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)
_EVM_ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_EVM_SIGNATURE_RE = re.compile(r"^(?:0x)?[0-9a-fA-F]{130}$")


def _rotate_left_64(value: int, shift: int) -> int:
    if shift == 0:
        return value & _KECCAK_MASK
    return ((value << shift) | (value >> (64 - shift))) & _KECCAK_MASK


def _keccak_f1600(state: list[int]) -> None:
    for round_constant in _KECCAK_ROUND_CONSTANTS:
        c = [state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rotate_left_64(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(0, 25, 5):
                state[x + y] ^= d[x]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rotate_left_64(
                    state[x + 5 * y], _KECCAK_ROTATION_OFFSETS[x][y]
                )
        for x in range(5):
            for y in range(0, 25, 5):
                state[x + y] = b[x + y] ^ ((~b[(x + 1) % 5 + y]) & b[(x + 2) % 5 + y])
        state[0] ^= round_constant


def keccak256(data: bytes) -> bytes:
    """Return the Ethereum Keccak-256 digest (original 0x01 padding, not SHA3-256)."""
    rate = 136
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate:
        padded.append(0)
    padded[-1] |= 0x80
    state = [0] * 25
    for offset in range(0, len(padded), rate):
        block = padded[offset : offset + rate]
        for lane in range(rate // 8):
            state[lane] ^= int.from_bytes(block[lane * 8 : lane * 8 + 8], "little")
        _keccak_f1600(state)
    output = b"".join(lane.to_bytes(8, "little") for lane in state[: rate // 8])
    return output[:32]


def _curve_add(
    first: tuple[int, int] | None, second: tuple[int, int] | None
) -> tuple[int, int] | None:
    if first is None:
        return second
    if second is None:
        return first
    x1, y1 = first
    x2, y2 = second
    if x1 == x2 and (y1 + y2) % _SECP256K1_P == 0:
        return None
    if first == second:
        slope = (3 * x1 * x1) * pow(2 * y1, -1, _SECP256K1_P) % _SECP256K1_P
    else:
        slope = (y2 - y1) * pow(x2 - x1, -1, _SECP256K1_P) % _SECP256K1_P
    x3 = (slope * slope - x1 - x2) % _SECP256K1_P
    y3 = (slope * (x1 - x3) - y1) % _SECP256K1_P
    return x3, y3


def _curve_mul(scalar: int, point: tuple[int, int]) -> tuple[int, int] | None:
    result: tuple[int, int] | None = None
    addend: tuple[int, int] | None = point
    while scalar:
        if scalar & 1:
            result = _curve_add(result, addend)
        addend = _curve_add(addend, addend)
        scalar >>= 1
    return result


def evm_address_from_public_key(public_key: bytes) -> str:
    """Derive an EIP-55 checksummed address from an uncompressed secp256k1 point."""
    raw = bytes(public_key)
    if len(raw) == 65 and raw[0] == 0x04:
        raw = raw[1:]
    if len(raw) != 64:
        raise ValueError("public key must be a 64-byte uncompressed secp256k1 point")
    digest = keccak256(raw)[-20:].hex()
    checksum = keccak256(digest.encode("ascii")).hex()
    return "0x" + "".join(
        char.upper() if char in "abcdef" and int(checksum[index], 16) >= 8 else char
        for index, char in enumerate(digest)
    )


def eip191_hash(message: str) -> bytes:
    """Return the Keccak-256 digest of an EIP-191 personal_sign message."""
    encoded = str(message).encode("utf-8")
    return keccak256(b"\x19Ethereum Signed Message:\n" + str(len(encoded)).encode("ascii") + encoded)


def recover_evm_address(message: str, signature: str) -> str | None:
    """Recover the EIP-55 signer address from a 65-byte EIP-191 signature."""
    raw_signature = str(signature or "").strip()
    if not _EVM_SIGNATURE_RE.fullmatch(raw_signature):
        return None
    if raw_signature.startswith(("0x", "0X")):
        raw_signature = raw_signature[2:]
    try:
        sig_bytes = bytes.fromhex(raw_signature)
    except ValueError:
        return None
    if len(sig_bytes) != 65:
        return None
    r = int.from_bytes(sig_bytes[:32], "big")
    s = int.from_bytes(sig_bytes[32:64], "big")
    v = sig_bytes[64]
    if r <= 0 or r >= _SECP256K1_N or s <= 0 or s >= _SECP256K1_N:
        return None
    if v in (27, 28):
        recovery_id = v - 27
    elif v in (0, 1):
        recovery_id = v
    elif v >= 35:
        recovery_id = (v - 35) % 2
    else:
        return None
    x = r + (recovery_id // 2) * _SECP256K1_N
    if x >= _SECP256K1_P:
        return None
    y_squared = (pow(x, 3, _SECP256K1_P) + 7) % _SECP256K1_P
    y = pow(y_squared, (_SECP256K1_P + 1) // 4, _SECP256K1_P)
    if y * y % _SECP256K1_P != y_squared:
        return None
    if y % 2 != recovery_id % 2:
        y = _SECP256K1_P - y
    point_r = (x, y)
    digest = int.from_bytes(eip191_hash(message), "big")
    try:
        r_inverse = pow(r, -1, _SECP256K1_N)
        first = _curve_mul(s, point_r)
        second = _curve_mul((_SECP256K1_N - digest % _SECP256K1_N) % _SECP256K1_N, _SECP256K1_G)
        combined = _curve_add(first, second)
        public_key = _curve_mul(r_inverse, combined) if combined is not None else None
    except (ValueError, ZeroDivisionError):
        return None
    if public_key is None:
        return None
    return evm_address_from_public_key(public_key[0].to_bytes(32, "big") + public_key[1].to_bytes(32, "big"))


def x402_enabled(settings: Settings) -> bool:
    """Return True when a receiving address is configured."""
    return bool(str(getattr(settings, "x402_receiving_address", "") or "").strip())


def usdc_micro_for_sats(price_sats: int, btc_usd_rate: float) -> int:
    """Return the exact USDC micro-unit amount (6 decimals) for a sat price."""
    sats = max(0, int(price_sats))
    rate = float(btc_usd_rate)
    if sats <= 0 or not math.isfinite(rate) or rate <= 0:
        return 1
    usd = (sats / 100_000_000.0) * rate
    return max(1, int(math.ceil(usd * (10**X402_USDC_DECIMALS))))


def usdc_base_amount(price_sats: int, btc_usd_rate: float) -> str:
    """Return a display-ready USDC amount on Base for a sat price."""
    if int(price_sats) <= 0:
        return "0.000000"
    micro = usdc_micro_for_sats(price_sats, btc_usd_rate)
    return f"{micro / float(10**X402_USDC_DECIMALS):.6f}"


def sats_equivalent_for_micro(micro_usdc: int, btc_usd_rate: float) -> int:
    """Convert a paid USDC micro amount back to whole sats at the display rate."""
    micro = max(0, int(micro_usdc))
    rate = float(btc_usd_rate)
    if micro <= 0 or not math.isfinite(rate) or rate <= 0:
        return 0
    usd = micro / float(10**X402_USDC_DECIMALS)
    return int(math.floor((usd / rate) * 100_000_000.0))


class X402QuoteRequest(BaseModel):
    """Request body for the free POST /v1/x402/quote rate-lock endpoint."""

    model_config = ConfigDict(extra="forbid")

    endpoint: str = Field(
        ...,
        min_length=2,
        max_length=128,
        pattern=r"^/[A-Za-z0-9._/-]+$",
        description="Paid endpoint path such as /v1/extract-metadata, or /v1/topup.",
    )
    amount_sats: int | None = Field(
        default=None,
        ge=1,
        le=1_000_000,
        description=(
            "Required for /v1/topup (5000, 500 or 100). Optional for single endpoints "
            "when it equals the resolved endpoint price."
        ),
    )
    request: dict[str, Any] | None = Field(
        default=None,
        description=(
            "Optional JSON body of the eventual paid request. Used to resolve dynamic "
            "prices before signing, such as schema mode on /v1/clean-markdown, render_js "
            "on /v1/diff and /v1/diff-monitor, pipeline mode, or watch duration."
        ),
    )


def _quote_canonical(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _quote_b64encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _quote_b64decode(text: str) -> bytes | None:
    if not text or len(text) > 4096 or not _X402_QUOTE_B64URL_RE.fullmatch(text):
        return None
    padded = text + "=" * (-len(text) % 4)
    try:
        decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
    except (binascii.Error, ValueError, UnicodeEncodeError):
        return None
    # Reject non-canonical encodings whose unused trailing bits differ.
    if _quote_b64encode(decoded) != text:
        return None
    return decoded


class X402QuoteService:
    """Issues and verifies HMAC-SHA256 signed x402 rate-lock quote tokens.

    Quotes are signed with L402_SECRET_KEY, verify against L402_PREVIOUS_SECRET_KEYS
    during rotation and honor L402_REVOKED_KEY_IDS. The payload is canonical JSON
    bound to the endpoint, sats price, USDC micro amount, BTC/USD rate and timestamps.
    """

    def __init__(self, settings: Settings, now_fn: Callable[[], float] | None = None) -> None:
        from .receipts import key_id, legacy_key_id, parse_key_id_list, parse_secret_list

        self._now_fn = now_fn or time.time
        secret = settings.l402_secret_key.get_secret_value()
        self._secrets = tuple(
            dict.fromkeys([secret, *parse_secret_list(settings.l402_previous_secret_keys)])
        )
        self._signing_secret = secret
        self._key_id = key_id
        self._legacy_key_id = legacy_key_id
        self._secrets_by_kid: dict[str, str] = {}
        for item in self._secrets:
            self._secrets_by_kid[key_id(item)] = item
            self._secrets_by_kid.setdefault(legacy_key_id(item), item)
        self._revoked_kids = parse_key_id_list(settings.l402_revoked_key_ids)
        self.primary_kid = key_id(secret)

    def now(self) -> int:
        return int(self._now_fn())

    def _sign(self, payload_bytes: bytes, secret: str) -> bytes:
        key = hmac.new(secret.encode("utf-8"), _X402_QUOTE_KEY_DOMAIN, hashlib.sha256).digest()
        return hmac.new(key, _X402_QUOTE_SIG_DOMAIN + payload_bytes, hashlib.sha256).digest()

    def issue(
        self,
        *,
        endpoint: str,
        price_sats: int,
        required_micro_usdc: int,
        btc_usd_rate: float,
        ttl_seconds: int = X402_QUOTE_TTL_SECONDS,
    ) -> dict[str, Any]:
        """Create a signed rate-lock quote with a 600-second default TTL."""
        normalized_endpoint = str(endpoint or "").strip()
        if (
            not _X402_QUOTE_ENDPOINT_RE.fullmatch(normalized_endpoint)
            or ".." in normalized_endpoint
            or "//" in normalized_endpoint
        ):
            raise ValueError("x402 quote endpoint must be a clean absolute path.")
        price = int(price_sats)
        micro = int(required_micro_usdc)
        rate = float(btc_usd_rate)
        if price <= 0 or micro <= 0 or not math.isfinite(rate) or rate <= 0:
            raise ValueError("x402 quote amounts and rate must be positive.")
        ttl = max(1, min(X402_QUOTE_TTL_SECONDS, int(ttl_seconds)))
        issued_at = self.now()
        expires_at = issued_at + ttl
        payload: dict[str, Any] = {
            "v": X402_QUOTE_VERSION,
            "quote_id": secrets.token_hex(8),
            "endpoint": normalized_endpoint,
            "price_sats": price,
            "required_micro_usdc": micro,
            "btc_usd_rate": rate,
            "issued_at": issued_at,
            "expires_at": expires_at,
            "kid": self.primary_kid,
        }
        payload_bytes = _quote_canonical(payload)
        signature = self._sign(payload_bytes, self._signing_secret)
        token = f"{_quote_b64encode(payload_bytes)}.{_quote_b64encode(signature)}"
        return {
            **payload,
            "quote": token,
            "x402_quote": token,
            "ttl_seconds": ttl,
            "expires_in_seconds": ttl,
            "header": X402_QUOTE_HEADER,
        }

    def verify(
        self,
        token: Any,
        *,
        endpoint: str | None = None,
        amount_sats: int | None = None,
        price_sats: int | None = None,
    ) -> dict[str, Any]:
        """Verify a quote token and its endpoint/amount binding; return its payload."""

        def invalid(message: str = "The x402 quote is invalid or does not match this request.") -> X402QuoteInvalid:
            return X402QuoteInvalid(message, details={"error": "invalid_x402_quote"})

        if not isinstance(token, str):
            raise invalid()
        text = token.strip()
        if not text or len(text) > X402_QUOTE_MAX_LENGTH:
            raise invalid()
        parts = text.split(".")
        if len(parts) != 2:
            raise invalid()
        payload_bytes = _quote_b64decode(parts[0])
        signature = _quote_b64decode(parts[1])
        if (
            payload_bytes is None
            or signature is None
            or len(signature) != 32
            or len(payload_bytes) > 4096
        ):
            raise invalid()
        try:
            payload = loads_bounded(payload_bytes, max_bytes=4096, max_depth=4)
        except (BoundedJSONError, ValueError):
            raise invalid() from None
        if not isinstance(payload, dict) or set(payload.keys()) != _X402_QUOTE_FIELDS:
            raise invalid()
        quote_id = payload.get("quote_id")
        kid = payload.get("kid")
        rate_value = payload.get("btc_usd_rate")
        if (
            type(payload.get("v")) is not int
            or payload.get("v") != X402_QUOTE_VERSION
            or not isinstance(quote_id, str)
            or not _X402_QUOTE_ID_RE.fullmatch(quote_id)
            or not isinstance(payload.get("endpoint"), str)
            or not _X402_QUOTE_ENDPOINT_RE.fullmatch(str(payload.get("endpoint")))
            or type(payload.get("price_sats")) is not int
            or int(payload["price_sats"]) <= 0
            or type(payload.get("required_micro_usdc")) is not int
            or int(payload["required_micro_usdc"]) <= 0
            or isinstance(rate_value, bool)
            or not isinstance(rate_value, (int, float))
            or not math.isfinite(float(rate_value))
            or float(rate_value) <= 0
            or type(payload.get("issued_at")) is not int
            or int(payload["issued_at"]) <= 0
            or type(payload.get("expires_at")) is not int
            or int(payload["expires_at"]) <= int(payload["issued_at"])
            or int(payload["expires_at"]) - int(payload["issued_at"]) > X402_QUOTE_TTL_SECONDS
            or not isinstance(kid, str)
            or not _X402_QUOTE_KID_RE.fullmatch(kid)
        ):
            raise invalid()
        if kid in self._revoked_kids:
            raise invalid("The x402 quote signing key is revoked.")
        secret = self._secrets_by_kid.get(kid)
        if secret is None:
            raise invalid("The x402 quote signing key is unknown.")
        if (
            self._key_id(secret) in self._revoked_kids
            or self._legacy_key_id(secret) in self._revoked_kids
        ):
            raise invalid("The x402 quote signing key is revoked.")
        if not hmac.compare_digest(signature, self._sign(payload_bytes, secret)):
            raise invalid("The x402 quote signature is invalid.")
        now = self.now()
        if int(payload["issued_at"]) > now + 30:
            raise invalid("The x402 quote is not valid yet.")
        if now >= int(payload["expires_at"]):
            raise X402QuoteExpired(
                "The x402 quote expired. Request a new quote before paying.",
                details={"error": "x402_quote_expired"},
            )
        if endpoint is not None:
            expected_endpoint = str(endpoint).strip()
            if str(payload["endpoint"]) != expected_endpoint:
                raise invalid("The x402 quote was issued for a different endpoint.")
        if amount_sats is not None and int(payload["price_sats"]) != int(amount_sats):
            raise invalid("The x402 quote was issued for a different top-up amount.")
        if price_sats is not None and int(payload["price_sats"]) != int(price_sats):
            raise invalid("The x402 quote was issued for a different price.")
        return {**payload, "quote": text}


def build_x402_accepts(
    settings: Settings,
    *,
    resource: str,
    price_sats: int,
    btc_usd_rate: float,
    description: str = "",
    quote_service: X402QuoteService | None = None,
    now_fn: Callable[[], float] | None = None,
) -> list[dict[str, Any]]:
    """Build the x402 ``accepts`` array with an embedded signed rate-lock quote."""
    if not x402_enabled(settings):
        return []
    amount = usdc_micro_for_sats(price_sats, btc_usd_rate)
    base = str(settings.public_base_url).rstrip("/")
    resource_path = resource
    if resource.startswith(("http://", "https://")):
        resource_path = urlsplit(resource).path
    resource_path = resource_path or "/"
    extra: dict[str, Any] = {
        "name": "USD Coin",
        "symbol": "USDC",
        "version": "2",
        "decimals": X402_USDC_DECIMALS,
    }
    quote_expires_at: int | None = None
    if int(price_sats) > 0:
        quoter = quote_service if quote_service is not None else X402QuoteService(settings, now_fn=now_fn)
        quote = quoter.issue(
            endpoint=resource_path,
            price_sats=int(price_sats),
            required_micro_usdc=amount,
            btc_usd_rate=btc_usd_rate,
        )
        quote_expires_at = int(quote["expires_at"])
        extra["quote"] = quote["quote"]
        extra["quote_expires_at"] = quote_expires_at
    entry: dict[str, Any] = {
        "scheme": "exact",
        "network": X402_NETWORK,
        "amount": str(amount),
        "maxAmountRequired": str(amount),
        "asset": X402_USDC_CONTRACT,
        "payTo": str(settings.x402_receiving_address).strip(),
        "resource": resource if resource.startswith("http") else f"{base}{resource}",
        "description": description or f"SatFetch API call ({int(price_sats)} sats equivalent in USDC on Base)",
        "mimeType": "application/json",
        "maxTimeoutSeconds": 300,
        "extra": extra,
    }
    if quote_expires_at is not None:
        entry["quote_expires_at"] = quote_expires_at
    return [entry]


def x402_discovery_document(settings: Settings, btc_usd_rate: float, endpoints: list[dict[str, Any]]) -> dict[str, Any]:
    """Return the opt-in x402 discovery section for /.well-known/x402."""
    enabled = x402_enabled(settings)
    base = str(settings.public_base_url).rstrip("/")
    accepts: list[dict[str, Any]] = []
    if enabled:
        for entry in endpoints:
            accepts.extend(
                build_x402_accepts(
                    settings,
                    resource=str(entry.get("path") or ""),
                    price_sats=int(entry.get("price_sats") or 0),
                    btc_usd_rate=btc_usd_rate,
                    description=str(entry.get("summary") or ""),
                )
            )
    prices: list[dict[str, Any]] = []
    for entry in endpoints:
        path = str(entry.get("path") or "")
        price_sats = int(entry.get("price_sats") or 0)
        micro = 0 if price_sats <= 0 else usdc_micro_for_sats(price_sats, btc_usd_rate)
        price_entry: dict[str, Any] = {
            "method": "POST",
            "path": path,
            "endpoint": f"{base}{path}" if path.startswith("/") else path,
            "price_sats": price_sats,
            "price_usdc_base": usdc_base_amount(price_sats, btc_usd_rate),
            "amount_micro_usdc": micro,
        }
        if path == WORKFLOW_PATH:
            price_entry.update(
                {
                    "dynamic_pricing": True,
                    "min_price_sats": WORKFLOW_MIN_PRICE_SATS,
                    "max_price_sats": WORKFLOW_MAX_PRICE_SATS,
                    "price_rule": "sum of selected allowlisted step prices capped at max_price_sats",
                }
            )
        if path == TABLE_EXTRACT_PATH:
            price_entry.update(
                {
                    "render_js_price_sats": TABLE_EXTRACT_RENDER_JS_PRICE_SATS,
                    "render_js_price_usdc_base": usdc_base_amount(TABLE_EXTRACT_RENDER_JS_PRICE_SATS, btc_usd_rate),
                }
            )
        prices.append(price_entry)
    remote_mcp = {
        "url": f"{base}/mcp",
        "endpoint": "POST /mcp",
        "path": "/mcp",
        "method": "POST",
        "transport": "streamable-http",
        "protocol": "JSON-RPC 2.0",
        "headers": {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        },
        "authorization": "Authorization: L402 <macaroon>:<preimage>",
        "example": (
            f"curl -sS -X POST {base}/mcp -H 'Content-Type: application/json' -H 'Accept: application/json' "
            "-d '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{}}'"
        ),
    }
    examples = {
        "l402_curl": (
            f"curl -sS -X POST {base}/v1/extract-metadata -H 'Content-Type: application/json' "
            "-d '{\"url\":\"https://example.com\"}'"
        ),
        "x402_header": "X-PAYMENT: 0x<64-hex Base mainnet USDC transfer tx_hash>",
        "x402_quote": (
            f"curl -sS -X POST {base}{X402_QUOTE_PATH} -H 'Content-Type: application/json' "
            "-d '{\"endpoint\":\"/v1/extract-metadata\"}'"
        ),
        "remote_mcp_tools_call": (
            f"curl -sS -X POST {base}/mcp -H 'Content-Type: application/json' -H 'Accept: application/json' "
            "-H 'Authorization: L402 <macaroon>:<preimage>' "
            "-d '{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"extract_metadata\",\"arguments\":{\"url\":\"https://example.com\"}}}'"
        ),
    }
    return {
        "enabled": enabled,
        "version": 1,
        "x402Version": 1,
        "network": X402_NETWORK,
        "asset": X402_USDC_CONTRACT,
        "decimals": X402_USDC_DECIMALS,
        "currency": "USDC",
        "payTo": str(settings.x402_receiving_address).strip() if enabled else "",
        "receiving_address_configured": enabled,
        "accepts": accepts,
        "prices": prices,
        "free_light_endpoints": [
            "/v1/clean-markdown",
            "/v1/extract-metadata",
            "/v1/web-search",
            "/v1/dns-ssl-audit",
        ],
        "fix_voucher_tiers": FIX_VOUCHER_TIERS,
        "fix_voucher_note": FIX_VOUCHER_TIER_NOTE,
        "remote_mcp": remote_mcp,
        "examples": examples,
        "rails": ["l402_lightning", *(["x402_base_usdc"] if enabled else [])],
        "headers": {
            "payment": "X-PAYMENT or PAYMENT-SIGNATURE (Base mainnet tx_hash or base64 JSON payload with tx_hash)",
            "quote": f"{X402_QUOTE_HEADER} or the quote field inside the X-PAYMENT JSON envelope",
            "response": "X-PAYMENT-RESPONSE",
            "prepaid_token": "X-L402-Prepaid-Token",
        },
        "endpoints": {
            "topup": f"{base}/v1/topup",
            "topup_rail_value": "x402",
            "quote": f"{base}{X402_QUOTE_PATH}",
            "discovery": f"{base}/.well-known/x402",
        },
        "quote_ttl_seconds": X402_QUOTE_TTL_SECONDS,
        "note": (
            "x402 is disabled until X402_RECEIVING_ADDRESS is set. When enabled, confirmed USDC "
            "transfers on Base are credited through the same ledger (payment_rail=x402_base_usdc)."
            if not enabled
            else "Send X-PAYMENT with a confirmed Base USDC tx_hash. Each tx_hash is accepted once."
        ),
    }


def _decode_payment_header(raw: str) -> dict[str, Any] | None:
    """Decode an x402 payment header: raw tx hash or base64 JSON envelope."""
    text = (raw or "").strip()
    if not text:
        return None
    candidate = text
    if text.lower().startswith("0x") and len(text) == 66:
        return {"tx_hash": text.lower()}
    # x402 also allows a base64-encoded JSON envelope (with optional data: prefix).
    if text.startswith("data:"):
        text = text.split(",", 1)[-1]
    padded = text + "=" * (-len(text) % 4)
    try:
        decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
    except (binascii.Error, ValueError, UnicodeEncodeError):
        try:
            decoded = base64.b64decode(padded.encode("ascii"))
        except (binascii.Error, ValueError, UnicodeEncodeError):
            return None
    try:
        payload = loads_bounded(decoded, max_bytes=16_384, max_depth=12)
    except (BoundedJSONError, ValueError):
        return None
    if not isinstance(payload, dict):
        return None
    quote_value: Any = payload.get("quote") if "quote" in payload else None
    for key in ("tx_hash", "transactionHash", "transaction_hash", "hash"):
        value = payload.get(key)
        if isinstance(value, str) and X402_TX_HASH_RE.fullmatch(value.strip().lower()):
            return {"tx_hash": value.strip().lower(), "raw": payload, "quote": quote_value}
    nested = payload.get("payload")
    if isinstance(nested, dict):
        if "quote" in nested:
            quote_value = nested.get("quote")
        for key in ("tx_hash", "transactionHash", "transaction_hash", "hash"):
            value = nested.get(key)
            if isinstance(value, str) and X402_TX_HASH_RE.fullmatch(value.strip().lower()):
                return {"tx_hash": value.strip().lower(), "raw": payload, "quote": quote_value}
    # Some clients send the tx hash as the base64 payload string itself.
    if candidate.lower().startswith("0x") and X402_TX_HASH_RE.fullmatch(candidate.lower()):
        return {"tx_hash": candidate.lower()}
    return None


def extract_x402_payment_details(headers: Any) -> tuple[str | None, str | None, Any]:
    """Return ``(tx_hash, error, quote)`` from X-PAYMENT/PAYMENT-SIGNATURE and X-X402-Quote."""
    quote_header: Any = None
    if hasattr(headers, "get"):
        raw_quote = headers.get("x-x402-quote")
        if raw_quote is None:
            raw_quote = headers.get("X-X402-Quote")
        if raw_quote is not None:
            quote_text = str(raw_quote).strip()
            quote_header = quote_text or None
    for name in X402_HEADER_NAMES:
        raw = headers.get(name) if hasattr(headers, "get") else None
        if not raw:
            continue
        decoded = _decode_payment_header(str(raw))
        if decoded is not None:
            quote = decoded.get("quote")
            if isinstance(quote, str):
                quote = quote.strip() or None
            if quote is None:
                quote = quote_header
            return str(decoded["tx_hash"]), None, quote
        return (
            None,
            f"The {name} header is not a valid Base mainnet tx_hash or x402 payment payload.",
            None,
        )
    return None, None, quote_header


def extract_x402_payment(headers: Any) -> tuple[str | None, str | None]:
    """Return ``(tx_hash, error)`` from X-PAYMENT or PAYMENT-SIGNATURE headers."""
    tx_hash, error, _quote = extract_x402_payment_details(headers)
    return tx_hash, error


def _topic_address(topic: Any) -> str:
    if not isinstance(topic, str):
        return ""
    text = topic.strip().lower()
    if text.startswith("0x"):
        text = text[2:]
    if len(text) != 64:
        return ""
    return "0x" + text[-40:]


def _validated_rpc_url(settings: Settings, fetcher: Any, field: str = "x402_base_rpc_url") -> str:
    """Validate a Base RPC URL and reject loopback/private targets unless testing."""
    raw = str(getattr(settings, field, "") or "").strip()
    env_name = field.upper()
    if not raw or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise X402RpcUnavailable(
            f"The {env_name} URL is invalid.", details={"error": "x402_rpc_invalid"}
        )
    try:
        parts = urlsplit(raw)
        parts.port
    except ValueError as exc:
        raise X402RpcUnavailable(
            f"The {env_name} URL is invalid.", details={"error": "x402_rpc_invalid"}
        ) from exc
    from .security import SafeFetcher

    allow_test_target = bool(getattr(settings, "x402_allow_private_rpc", False)) or not isinstance(
        fetcher, SafeFetcher
    )
    scheme = parts.scheme.lower()
    if scheme not in (("http", "https") if allow_test_target else ("https",)):
        raise X402RpcUnavailable(
            f"The {env_name} URL is invalid.", details={"error": "x402_rpc_invalid"}
        )
    if parts.username is not None or parts.password is not None:
        raise X402RpcUnavailable(
            f"The {env_name} URL must not contain credentials.",
            details={"error": "x402_rpc_invalid"},
        )
    host = (parts.hostname or "").strip().rstrip(".").lower()
    if not host:
        raise X402RpcUnavailable(
            f"The {env_name} URL is invalid.", details={"error": "x402_rpc_invalid"}
        )
    blocked_host = host in BLOCKED_HOSTNAMES or host.endswith(BLOCKED_SUFFIXES)
    if not blocked_host:
        try:
            blocked_host = is_blocked_ip(ipaddress.ip_address(host))
        except ValueError:
            blocked_host = False
    if blocked_host and not allow_test_target:
        raise X402RpcUnavailable(
            f"The {env_name} URL must be a public host.", details={"error": "x402_rpc_invalid"}
        )
    return raw.rstrip("/")


def _parse_block_number(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, str):
        text = value.strip().lower()
        if text.startswith("0x") and len(text) > 2:
            try:
                number = int(text, 16)
            except ValueError:
                return None
            return number if number >= 0 else None
    if isinstance(value, dict):
        return _parse_block_number(value.get("blockNumber"))
    return None


_MISSING_RPC_RESULT = object()


def _rpc_result(body: Any, request_id: int) -> Any:
    if isinstance(body, list):
        for item in body:
            if not isinstance(item, dict) or str(item.get("id")) != str(request_id):
                continue
            if item.get("error") is not None:
                raise X402RpcUnavailable(
                    "The Base RPC endpoint returned an invalid response.",
                    details={"error": "x402_rpc_invalid"},
                )
            return item.get("result")
        return _MISSING_RPC_RESULT
    if isinstance(body, dict):
        if body.get("error") is not None:
            raise X402RpcUnavailable(
                "The Base RPC endpoint returned an invalid response.",
                details={"error": "x402_rpc_invalid"},
            )
        if "result" in body:
            return body.get("result")
    return _MISSING_RPC_RESULT


class _RetryableRpcError(Exception):
    """Internal signal for a network or 5xx failure where a fallback RPC may succeed."""


async def _rpc_json(fetcher: Any, settings: Settings, rpc_url: str, payload: Any) -> Any:
    try:
        response = await fetcher.request_json(
            "POST",
            rpc_url,
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "User-Agent": settings.resolved_user_agent,
            },
            payload=payload,
        )
    except X402RpcUnavailable:
        raise
    except Exception as exc:
        raise _RetryableRpcError("The Base RPC endpoint could not verify the payment. Try again shortly.") from exc
    try:
        status_code = int(getattr(response, "status_code", getattr(response, "status", 200)))
    except (TypeError, ValueError, AttributeError):
        raise X402RpcUnavailable(
            "The Base RPC endpoint returned an invalid response.",
            details={"error": "x402_rpc_invalid"},
        ) from None
    if status_code >= 500:
        raise _RetryableRpcError("The Base RPC endpoint could not verify the payment. Try again shortly.")
    if status_code != 200:
        raise X402RpcUnavailable(
            "The Base RPC endpoint could not verify the payment. Try again shortly.",
            details={"error": "x402_rpc_unavailable"},
        )
    try:
        raw_body = response.body
    except AttributeError as exc:
        raise X402RpcUnavailable(
            "The Base RPC endpoint returned an invalid response.",
            details={"error": "x402_rpc_invalid"},
        ) from exc
    try:
        return loads_bounded(raw_body, max_bytes=262_144, max_depth=16)
    except (BoundedJSONError, ValueError, TypeError, AttributeError) as exc:
        raise X402RpcUnavailable(
            "The Base RPC endpoint returned an invalid response.",
            details={"error": "x402_rpc_invalid"},
        ) from exc


async def verify_usdc_transfer(
    fetcher: Any,
    settings: Settings,
    tx_hash: str,
    *,
    required_micro: int,
) -> dict[str, Any]:
    """Verify one confirmed Base USDC Transfer receipt through bounded JSON-RPC.

    Network failures and HTTP 5xx responses from the primary RPC automatically retry
    once against X402_BASE_RPC_FALLBACK_URL when configured and different.
    """
    tx = str(tx_hash or "").strip().lower()
    if not X402_TX_HASH_RE.fullmatch(tx):
        raise AppError("Invalid Base transaction hash.", details={"error": "invalid_x402_tx_hash"})
    receiving = str(settings.x402_receiving_address).strip().lower()
    if not receiving:
        raise AppError("x402 is not enabled on this server.", details={"error": "x402_disabled"})
    primary_rpc_url = _validated_rpc_url(settings, fetcher)
    fallback_rpc_url = ""
    try:
        candidate_fallback = _validated_rpc_url(settings, fetcher, "x402_base_rpc_fallback_url")
        if candidate_fallback and candidate_fallback != primary_rpc_url:
            fallback_rpc_url = candidate_fallback
    except X402RpcUnavailable:
        fallback_rpc_url = ""
    try:
        return await _verify_usdc_transfer_on_rpc(
            fetcher, settings, tx, required_micro=required_micro, receiving=receiving, rpc_url=primary_rpc_url
        )
    except _RetryableRpcError as primary_error:
        if not fallback_rpc_url:
            raise X402RpcUnavailable(
                str(primary_error), details={"error": "x402_rpc_unavailable"}
            ) from primary_error
        try:
            return await _verify_usdc_transfer_on_rpc(
                fetcher,
                settings,
                tx,
                required_micro=required_micro,
                receiving=receiving,
                rpc_url=fallback_rpc_url,
            )
        except _RetryableRpcError as fallback_error:
            raise X402RpcUnavailable(
                str(fallback_error), details={"error": "x402_rpc_unavailable"}
            ) from fallback_error


async def _verify_usdc_transfer_on_rpc(
    fetcher: Any,
    settings: Settings,
    tx: str,
    *,
    required_micro: int,
    receiving: str,
    rpc_url: str,
) -> dict[str, Any]:
    receipt_request = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "eth_getTransactionReceipt",
        "params": [tx],
    }
    block_request = {"jsonrpc": "2.0", "id": 2, "method": "eth_blockNumber", "params": []}
    body = await _rpc_json(fetcher, settings, rpc_url, [receipt_request, block_request])
    receipt: Any
    current_block: int | None = None
    if isinstance(body, list):
        receipt = _rpc_result(body, 1)
        if receipt is _MISSING_RPC_RESULT:
            raise X402RpcUnavailable(
                "The Base RPC endpoint returned an invalid response.",
                details={"error": "x402_rpc_invalid"},
            )
        if receipt is not None:
            block_value = _rpc_result(body, 2)
            if block_value is not _MISSING_RPC_RESULT:
                current_block = _parse_block_number(block_value)
    else:
        # Legacy single-response mocks do not understand batch arrays; repeat the
        # receipt and block requests individually without relaxing any check.
        receipt_body = await _rpc_json(fetcher, settings, rpc_url, receipt_request)
        receipt = _rpc_result(receipt_body, 1)
        if receipt is _MISSING_RPC_RESULT:
            raise X402RpcUnavailable(
                "The Base RPC endpoint returned an invalid response.",
                details={"error": "x402_rpc_invalid"},
            )
        if receipt is not None:
            block_body = await _rpc_json(fetcher, settings, rpc_url, block_request)
            block_value = _rpc_result(block_body, 2)
            if block_value is not _MISSING_RPC_RESULT:
                current_block = _parse_block_number(block_value)
    if receipt is None:
        return {"ok": False, "error": "x402_tx_pending", "message": "The transaction is not confirmed yet."}
    if not isinstance(receipt, dict):
        raise X402RpcUnavailable(
            "The Base RPC endpoint returned an invalid receipt.",
            details={"error": "x402_rpc_invalid"},
        )
    receipt_tx_seen = False
    for field in ("transactionHash", "transaction_hash"):
        if field in receipt:
            receipt_tx_seen = True
            receipt_tx = receipt[field]
            if not isinstance(receipt_tx, str) or receipt_tx.lower() != tx:
                raise X402RpcUnavailable(
                    "The Base RPC receipt does not match the requested transaction.",
                    details={"error": "x402_rpc_invalid"},
                )
    if not receipt_tx_seen:
        raise X402RpcUnavailable(
            "The Base RPC receipt does not include the transaction hash.",
            details={"error": "x402_rpc_invalid"},
        )
    tx_block = _parse_block_number(receipt.get("blockNumber"))
    if tx_block is None:
        raise X402RpcUnavailable(
            "The Base RPC receipt does not include a valid block number.",
            details={"error": "x402_rpc_invalid"},
        )
    block_hash = str(receipt.get("blockHash") or "").strip().lower()
    if not X402_BLOCK_HASH_RE.fullmatch(block_hash):
        raise X402RpcUnavailable(
            "The Base RPC receipt does not include a valid block hash.",
            details={"error": "x402_rpc_invalid"},
        )
    if current_block is None:
        block_body = await _rpc_json(fetcher, settings, rpc_url, block_request)
        block_value = _rpc_result(block_body, 2)
        current_block = _parse_block_number(block_value) if block_value is not _MISSING_RPC_RESULT else None
    if current_block is None:
        raise X402RpcUnavailable(
            "The Base RPC endpoint returned an invalid block number.",
            details={"error": "x402_rpc_invalid"},
        )
    required_confirmations = int(getattr(settings, "x402_min_confirmations", 3))
    confirmations = max(0, current_block - tx_block + 1) if current_block >= tx_block else 0
    if confirmations < required_confirmations:
        return {
            "ok": False,
            "error": "x402_tx_confirming",
            "confirmations": confirmations,
            "required_confirmations": required_confirmations,
        }
    status = str(receipt.get("status") or "").lower()
    if status != "0x1":
        return {"ok": False, "error": "x402_tx_failed", "message": "The transaction did not succeed on-chain."}
    logs = receipt.get("logs")
    if not isinstance(logs, list):
        logs = []
    matching_transfers: list[tuple[int, str]] = []
    for log in logs:
        if not isinstance(log, dict):
            continue
        address = str(log.get("address") or "").strip().lower()
        if address != X402_USDC_CONTRACT.lower():
            continue
        topics = log.get("topics")
        if not isinstance(topics, list) or len(topics) < 3:
            continue
        if str(topics[0] or "").strip().lower() != X402_TRANSFER_TOPIC0:
            continue
        if _topic_address(topics[2]) != receiving:
            continue
        data = str(log.get("data") or "").strip().lower()
        if not data.startswith("0x") or len(data) < 3:
            continue
        try:
            value = int(data[2:66], 16)
        except ValueError:
            continue
        # Record every matching Transfer log, including value == 0, so one non-zero
        # transfer plus a zero-value transfer to the receiver is rejected as ambiguous.
        matching_transfers.append((value, _topic_address(topics[1])))
    if not matching_transfers:
        return {
            "ok": False,
            "error": "x402_no_transfer",
            "message": "No USDC transfer to the receiving address was found in this transaction.",
        }
    if len(matching_transfers) > 1:
        return {
            "ok": False,
            "error": "x402_ambiguous_multi_transfer",
            "message": "Transaction contains multiple USDC transfers to the receiving address; submit one unambiguous transfer per payment.",
        }
    paid_micro, payer = matching_transfers[0]
    if paid_micro < int(required_micro):
        return {
            "ok": False,
            "error": "x402_underpaid",
            "message": f"Paid {paid_micro} USDC micro-units; {int(required_micro)} required.",
            "paid_micro_usdc": paid_micro,
            "required_micro_usdc": int(required_micro),
        }
    return {
        "ok": True,
        "tx_hash": tx,
        "payer": payer,
        "paid_micro_usdc": paid_micro,
        "required_micro_usdc": int(required_micro),
        "block_number": str(receipt.get("blockNumber") or ""),
        "block_hash": block_hash,
    }

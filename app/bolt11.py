"""Pure-Python BOLT-11 invoice checks and spend tracking.

Shared by the MCP server and the example agent. No wallet call is made until the
invoice HRP, BIP-0173 Bech32 checksum and exact satoshi amount have been verified.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass

BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32_INDEX = {ch: i for i, ch in enumerate(BECH32_CHARSET)}
_BOLT11_PREFIXES = ("lnbcrt", "lnbc", "lntbs", "lntb", "lnsb")
_BOLT11_SAT_MULTIPLIERS = {"m": (100_000, 1), "u": (100, 1), "n": (1, 10), "p": (1, 10_000)}
SUPPORTED_NETWORKS = ("mainnet", "testnet", "regtest", "signet")
_NETWORK_HRP_PREFIXES: dict[str, tuple[str, ...]] = {
    "mainnet": ("lnbc",),
    "testnet": ("lntb",),
    "regtest": ("lnbcrt",),
    "signet": ("lntbs", "lnsb"),
}


def decode_bolt11_network(invoice: str) -> str:
    """Return the BOLT-11 HRP prefix (lnbc, lntb, lnbcrt, lntbs, lnsb) or raise ValueError."""
    hrp, _payload = verify_bech32(invoice)
    for prefix in _BOLT11_PREFIXES:
        if hrp.startswith(prefix):
            return prefix
    raise ValueError("invoice has an unsupported BOLT-11 prefix.")


def validate_invoice_network(invoice: str, network: str = "mainnet") -> str:
    """Reject invoices whose BOLT-11 network prefix does not match the configured network."""
    normalized = str(network or "mainnet").strip().lower()
    if normalized not in SUPPORTED_NETWORKS:
        raise ValueError(f"network must be one of {', '.join(SUPPORTED_NETWORKS)}.")
    prefix = decode_bolt11_network(invoice)
    if prefix not in _NETWORK_HRP_PREFIXES[normalized]:
        raise ValueError(
            f"invoice prefix '{prefix}' is not valid for {normalized}; expected "
            f"{' or '.join(_NETWORK_HRP_PREFIXES[normalized])}."
        )
    return prefix


def _bech32_polymod(values: list[int]) -> int:
    generators = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    checksum = 1
    for value in values:
        top = checksum >> 25
        checksum = ((checksum & 0x1FFFFFF) << 5) ^ value
        for index in range(5):
            if (top >> index) & 1:
                checksum ^= generators[index]
    return checksum


def _hrp_expand(hrp: str) -> list[int]:
    return [ord(ch) >> 5 for ch in hrp] + [0] + [ord(ch) & 31 for ch in hrp]


def bech32_checksum(hrp: str, data: list[int]) -> list[int]:
    """Return the six Bech32 checksum words for an HRP and 5-bit data words."""
    polymod = _bech32_polymod(_hrp_expand(hrp) + data + [0, 0, 0, 0, 0, 0]) ^ 1
    return [(polymod >> 5 * (5 - index)) & 31 for index in range(6)]


def encode_bolt11(hrp: str, payload_words: list[int]) -> str:
    """Build a checksummed BOLT-11 string from an HRP and 5-bit payload words."""
    words = list(payload_words) + bech32_checksum(hrp, payload_words)
    return hrp + "1" + "".join(BECH32_CHARSET[word] for word in words)


def verify_bech32(invoice: str) -> tuple[str, list[int]]:
    """Verify case rules, charset, BOLT-11 prefix and BIP-0173 checksum.

    Returns (lowercase_hrp, data_words_without_checksum) or raises ValueError.
    """
    if not isinstance(invoice, str) or not invoice:
        raise ValueError("invoice must be a non-empty string.")
    if len(invoice) > 8192:
        raise ValueError("invoice is too long.")
    if any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in invoice):
        raise ValueError("invoice contains whitespace, control or non-ASCII characters.")
    has_lower = any("a" <= ch <= "z" for ch in invoice)
    has_upper = any("A" <= ch <= "Z" for ch in invoice)
    if has_lower and has_upper:
        raise ValueError("invoice mixes upper-case and lower-case letters.")
    normalized = invoice.lower()
    separator = normalized.rfind("1")
    if separator <= 0:
        raise ValueError("invoice is missing the '1' separator.")
    hrp = normalized[:separator]
    data_text = normalized[separator + 1 :]
    if len(data_text) < 6:
        raise ValueError("invoice data part is too short for a Bech32 checksum.")
    prefix = next((candidate for candidate in _BOLT11_PREFIXES if hrp.startswith(candidate)), None)
    if prefix is None:
        raise ValueError("invoice must start with lnbc, lntb or lnbcrt.")
    if any(ch not in _BECH32_INDEX for ch in data_text):
        raise ValueError("invoice data part contains non-Bech32 characters.")
    words = [_BECH32_INDEX[ch] for ch in data_text]
    if _bech32_polymod(_hrp_expand(hrp) + words) != 1:
        raise ValueError("invoice Bech32 checksum is invalid.")
    payload = words[:-6]
    if len(payload) < 7:
        raise ValueError("invoice data part is too short for a timestamp.")
    return hrp, payload


def decode_bolt11_amount_sats(invoice: str) -> int:
    """Verify the Bech32 checksum and decode the BOLT-11 amount in satoshis.

    Supports lnbc, lntb and lnbcrt with the BOLT-11 m (milli), u (micro),
    n (nano) and p (pico) BTC multipliers before the '1' separator. Zero-amount
    invoices return 0. Malformed, mixed-case, wrong-prefix, bad-checksum and
    fractional sub-satoshi invoices raise ValueError.
    """
    hrp, _payload = verify_bech32(invoice)
    prefix = next(candidate for candidate in _BOLT11_PREFIXES if hrp.startswith(candidate))
    amount_part = hrp[len(prefix) :]
    if not amount_part:
        return 0
    multiplier = ""
    digits_part = amount_part
    if amount_part[-1].isalpha():
        multiplier = amount_part[-1]
        digits_part = amount_part[:-1]
        if multiplier not in _BOLT11_SAT_MULTIPLIERS:
            raise ValueError("invoice has an unsupported amount multiplier.")
    if not digits_part or not digits_part.isascii() or not digits_part.isdigit():
        raise ValueError("invoice has an invalid amount.")
    if len(digits_part) > 20:
        raise ValueError("invoice amount is too large.")
    if digits_part.startswith("0"):
        raise ValueError("invoice amount has leading zeros.")
    value = int(digits_part)
    if not multiplier:
        return value * 100_000_000
    factor, divisor = _BOLT11_SAT_MULTIPLIERS[multiplier]
    sats, remainder = divmod(value * factor, divisor)
    if remainder:
        raise ValueError("invoice amount is fractional and below one satoshi.")
    return sats


parse_bolt11_amount_sats = decode_bolt11_amount_sats


@dataclass(frozen=True)
class Bolt11Invoice:
    """Decoded BOLT-11 invoice fields needed before any wallet payment."""

    amount_sats: int
    payment_hash: str
    timestamp: int
    expiry_seconds: int
    expires_at: int


def _words_to_int(words: list[int]) -> int:
    value = 0
    for word in words:
        value = (value << 5) | int(word)
    return value


def decode_bolt11_invoice(invoice: str) -> Bolt11Invoice:
    """Decode amount, mandatory payment_hash, timestamp and expiry tag.

    The Bech32 checksum and amount are verified first. Tagged fields are parsed
    iteratively with strict bounds checks so a malformed or truncated field raises
    ValueError instead of producing a misleading expiry or payment hash.
    """
    _hrp, words = verify_bech32(invoice)
    amount_sats = decode_bolt11_amount_sats(invoice)
    # The BOLT-11 signature is always the final 104 five-bit words (65 bytes).
    # Tagged fields end strictly before it; treating signature words as tags lets
    # malformed or unsigned invoices spoof hashes and expiry values.
    if len(words) < 7 + 104:
        raise ValueError("invoice is missing the 104-word BOLT-11 signature.")
    tag_end = len(words) - 104
    signature_words = words[tag_end:]
    if not any(signature_words):
        raise ValueError("invoice signature is empty or unsigned.")
    timestamp = _words_to_int(words[:7])
    position = 7
    payment_hash: str | None = None
    expiry_seconds = 3600
    seen_unique: set[int] = set()
    while position < tag_end:
        if position + 3 > tag_end:
            raise ValueError("invoice has a truncated tagged field header.")
        field_type = words[position]
        length = (words[position + 1] << 5) | words[position + 2]
        position += 3
        if position + length > tag_end:
            raise ValueError("invoice has a truncated tagged field payload.")
        field_words = words[position : position + length]
        position += length
        if field_type == 1:
            if field_type in seen_unique:
                raise ValueError("invoice has a duplicate payment_hash field.")
            seen_unique.add(field_type)
            if length != 52:
                raise ValueError("invoice payment_hash field must contain 52 words.")
            raw = _words_to_int(field_words)
            if raw & 0xF:
                raise ValueError("invoice payment_hash field has non-zero padding bits.")
            payment_hash = (raw >> 4).to_bytes(32, "big").hex()
        elif field_type == 6:
            if field_type in seen_unique:
                raise ValueError("invoice has a duplicate expiry field.")
            seen_unique.add(field_type)
            if length < 1 or length > 13:
                raise ValueError("invoice expiry field has an invalid length.")
            value = _words_to_int(field_words)
            if value >= 1 << 64:
                raise ValueError("invoice expiry value does not fit in 64 bits.")
            expiry_seconds = value
    if position != tag_end:
        raise ValueError("invoice has malformed tagged field boundaries.")
    if payment_hash is None:
        raise ValueError("invoice is missing the payment_hash tagged field.")
    expires_at = timestamp + expiry_seconds
    if timestamp <= 0:
        raise ValueError("invoice timestamp is not valid.")
    return Bolt11Invoice(
        amount_sats=amount_sats,
        payment_hash=payment_hash,
        timestamp=timestamp,
        expiry_seconds=expiry_seconds,
        expires_at=expires_at,
    )


def decode_bolt11_payment_hash(invoice: str) -> str:
    """Return the lowercase 64-hex payment_hash encoded in a BOLT-11 invoice."""
    return decode_bolt11_invoice(invoice).payment_hash


def decode_bolt11_expiry(invoice: str) -> tuple[int, int]:
    """Return ``(timestamp, expires_at)`` from the BOLT-11 timestamp and expiry tag."""
    details = decode_bolt11_invoice(invoice)
    return details.timestamp, details.expires_at


class SessionSpendTracker:
    """Thread-safe cumulative sats tracker with reservations for concurrent calls."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._spent_sats = 0
        self._reserved_sats = 0

    @property
    def spent_sats(self) -> int:
        with self._lock:
            return self._spent_sats

    @property
    def reserved_sats(self) -> int:
        with self._lock:
            return self._reserved_sats

    def reserve(self, amount_sats: int, max_session_sats: int) -> bool:
        """Atomically reserve sats if spent + reserved + amount stays within the cap."""
        if amount_sats <= 0:
            return False
        with self._lock:
            if self._spent_sats + self._reserved_sats + amount_sats > max_session_sats:
                return False
            self._reserved_sats += amount_sats
            return True

    def release(self, amount_sats: int) -> None:
        with self._lock:
            self._reserved_sats = max(0, self._reserved_sats - amount_sats)

    def commit(self, amount_sats: int) -> None:
        with self._lock:
            self._reserved_sats = max(0, self._reserved_sats - amount_sats)
            self._spent_sats += amount_sats

    def reset(self) -> None:
        with self._lock:
            self._spent_sats = 0
            self._reserved_sats = 0

"""Pure-Python BOLT-11 invoice checks and spend tracking.

Shared by the MCP server and the example agent. No wallet call is made until the
invoice HRP, BIP-0173 Bech32 checksum and exact satoshi amount have been verified.
"""

from __future__ import annotations

import threading

BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32_INDEX = {ch: i for i, ch in enumerate(BECH32_CHARSET)}
_BOLT11_PREFIXES = ("lnbcrt", "lnbc", "lntb")
_BOLT11_SAT_MULTIPLIERS = {"m": (100_000, 1), "u": (100, 1), "n": (1, 10), "p": (1, 10_000)}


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

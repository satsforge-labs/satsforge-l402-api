"""Nostr Schnorr verification and signed agent reputation attestations."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from typing import Any

from .errors import AppError

_FIELD_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_CURVE_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_GENERATOR = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def _point_add(first: tuple[int, int] | None, second: tuple[int, int] | None) -> tuple[int, int] | None:
    if first is None:
        return second
    if second is None:
        return first
    x1, y1 = first
    x2, y2 = second
    if x1 == x2:
        if (y1 + y2) % _FIELD_P == 0:
            return None
        slope = (3 * x1 * x1 * pow(2 * y1, _FIELD_P - 2, _FIELD_P)) % _FIELD_P
    else:
        slope = ((y2 - y1) * pow(x2 - x1, _FIELD_P - 2, _FIELD_P)) % _FIELD_P
    x3 = (slope * slope - x1 - x2) % _FIELD_P
    y3 = (slope * (x1 - x3) - y1) % _FIELD_P
    return (x3, y3)


def _point_mul(point: tuple[int, int], scalar: int) -> tuple[int, int] | None:
    result: tuple[int, int] | None = None
    addend: tuple[int, int] | None = point
    while scalar:
        if scalar & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        scalar >>= 1
    return result


def _lift_x(x: int) -> tuple[int, int] | None:
    if x >= _FIELD_P:
        return None
    y_squared = (pow(x, 3, _FIELD_P) + 7) % _FIELD_P
    y = pow(y_squared, (_FIELD_P + 1) // 4, _FIELD_P)
    if (y * y) % _FIELD_P != y_squared:
        return None
    return (x, y if y % 2 == 0 else _FIELD_P - y)


def _tagged_hash(tag: str, data: bytes) -> bytes:
    tag_hash = hashlib.sha256(tag.encode("ascii")).digest()
    return hashlib.sha256(tag_hash + tag_hash + data).digest()


def verify_schnorr_digest(pubkey_hex: str, message_digest: bytes, signature_hex: str) -> bool:
    """Verify a BIP-340 Schnorr signature over a 32-byte digest with an x-only pubkey."""
    try:
        pubkey = bytes.fromhex(str(pubkey_hex))
        signature = bytes.fromhex(str(signature_hex))
    except ValueError:
        return False
    if len(pubkey) != 32 or len(signature) != 64 or len(message_digest) != 32:
        return False
    try:
        pubkey_x = int.from_bytes(pubkey, "big")
        r = int.from_bytes(signature[:32], "big")
        s = int.from_bytes(signature[32:], "big")
        if pubkey_x >= _FIELD_P or r >= _FIELD_P or s >= _CURVE_N:
            return False
        point = _lift_x(pubkey_x)
        if point is None:
            return False
        challenge = int.from_bytes(
            _tagged_hash("BIP0340/challenge", signature[:32] + pubkey + message_digest), "big"
        ) % _CURVE_N
        commitment = _point_add(_point_mul(_GENERATOR, s), _point_mul(point, (_CURVE_N - challenge) % _CURVE_N))
        if commitment is None:
            return False
        return commitment[1] % 2 == 0 and commitment[0] == r
    except (ValueError, ZeroDivisionError):
        return False


def _normalize_schnorr_seckey(seckey: bytes | bytearray | str | int) -> int:
    if isinstance(seckey, int):
        scalar = seckey
    elif isinstance(seckey, (bytes, bytearray)):
        if len(seckey) != 32:
            raise ValueError("Schnorr secret keys must be 32 bytes.")
        scalar = int.from_bytes(bytes(seckey), "big")
    elif isinstance(seckey, str):
        try:
            raw = bytes.fromhex(seckey)
        except ValueError as exc:
            raise ValueError("Schnorr secret key must be 64 hex characters.") from exc
        if len(raw) != 32:
            raise ValueError("Schnorr secret keys must be 32 bytes.")
        scalar = int.from_bytes(raw, "big")
    else:
        raise TypeError("Unsupported Schnorr secret key type.")
    if not 1 <= scalar < _CURVE_N:
        raise ValueError("Schnorr secret key is outside the secp256k1 scalar range.")
    return scalar


def schnorr_public_key(seckey: bytes | bytearray | str | int) -> str:
    """Return the 32-byte x-only BIP-340 public key hex for a secret key."""
    scalar = _normalize_schnorr_seckey(seckey)
    point = _point_mul(_GENERATOR, scalar)
    if point is None:
        raise ValueError("Invalid Schnorr secret key.")
    return point[0].to_bytes(32, "big").hex()


def schnorr_sign_digest(
    seckey: bytes | bytearray | str | int, message_digest: bytes
) -> str:
    """Deterministically sign a 32-byte digest with BIP-340 Schnorr (x-only key)."""
    if not isinstance(message_digest, (bytes, bytearray)) or len(message_digest) != 32:
        raise ValueError("Schnorr signing requires a 32-byte message digest.")
    d0 = _normalize_schnorr_seckey(seckey)
    point = _point_mul(_GENERATOR, d0)
    if point is None:
        raise ValueError("Invalid Schnorr secret key.")
    d = d0 if point[1] % 2 == 0 else _CURVE_N - d0
    pubkey_x = point[0].to_bytes(32, "big")
    aux = _tagged_hash("BIP0340/aux", b"\x00" * 32)
    t = (d ^ int.from_bytes(aux, "big")).to_bytes(32, "big")
    nonce_hash = _tagged_hash("BIP0340/nonce", t + pubkey_x + bytes(message_digest))
    k0 = int.from_bytes(nonce_hash, "big") % _CURVE_N
    if k0 == 0:
        raise ValueError("Schnorr nonce was zero; retry with different input.")
    nonce_point = _point_mul(_GENERATOR, k0)
    if nonce_point is None:
        raise ValueError("Invalid Schnorr nonce point.")
    k = k0 if nonce_point[1] % 2 == 0 else _CURVE_N - k0
    r_bytes = nonce_point[0].to_bytes(32, "big")
    challenge = int.from_bytes(
        _tagged_hash("BIP0340/challenge", r_bytes + pubkey_x + bytes(message_digest)), "big"
    ) % _CURVE_N
    signature = r_bytes + ((k + challenge * d) % _CURVE_N).to_bytes(32, "big")
    return signature.hex()


def challenge_digest(challenge: str) -> bytes:
    return hashlib.sha256(str(challenge).encode("utf-8")).digest()


def verify_challenge_signature(pubkey: str, challenge: str, signature: str) -> bool:
    """Verify a Nostr Schnorr signature over sha256(challenge)."""
    if not isinstance(challenge, str) or not 1 <= len(challenge) <= 200:
        return False
    return verify_schnorr_digest(pubkey, challenge_digest(challenge), signature)


def verify_vault_signature(pubkey: str, message: str, signature: str) -> bool:
    """Verify a Schnorr signature over sha256(message) for vault requests."""
    return verify_schnorr_digest(pubkey, hashlib.sha256(message.encode("utf-8")).digest(), signature)


def verify_nip98_event(pubkey: str, event: dict[str, Any], expected_url: str) -> tuple[bool, str]:
    """Verify a NIP-98 HTTP auth event (kind 27235) for this endpoint."""
    try:
        from nostr_sdk import Event
    except ImportError:  # pragma: no cover - dependency is pinned in requirements.txt
        return False, "nostr_unavailable"
    try:
        parsed = Event.from_json(json.dumps(event, ensure_ascii=True, separators=(",", ":")))
    except Exception:
        return False, "invalid_event"
    try:
        if not (parsed.verify() and parsed.verify_id() and parsed.verify_signature()):
            return False, "invalid_signature"
        if parsed.author().to_hex().lower() != str(pubkey).lower():
            return False, "pubkey_mismatch"
        if int(parsed.kind().as_u16()) != 27235:
            return False, "wrong_kind"
        if abs(time.time() - float(parsed.created_at().as_secs())) > 600:
            return False, "stale_event"
        tags: dict[str, str] = {}
        for tag in parsed.tags():
            try:
                values = tag.to_vec()
            except Exception:
                continue
            if len(values) >= 2:
                tags.setdefault(str(values[0]), str(values[1]))
        url = tags.get("u", "")
        prefix = expected_url.rstrip("/")
        if not url or not (url == prefix or url.startswith(prefix + "?") or url.startswith(prefix + "/")):
            return False, "wrong_url"
        method = tags.get("method")
        if method and method.upper() != "POST":
            return False, "wrong_method"
    except Exception:
        return False, "invalid_event"
    return True, "ok"


def compute_trust_score(*, proven: bool, paid_calls: int, accepted_fixes: int) -> tuple[int, str, int]:
    """Return (trust_score 0-100, tier, rate-limit multiplier)."""
    paid_calls = max(0, int(paid_calls))
    accepted_fixes = max(0, int(accepted_fixes))
    score = (20 if proven else 0) + min(50, paid_calls * 2) + min(30, accepted_fixes * 10)
    score = max(0, min(100, score))
    if not proven:
        return score, "unverified", 1
    if score >= 70:
        return score, "trusted", 4
    if score >= 40:
        return score, "verified", 3
    return score, "proven", 2


def build_attestation(
    *,
    secret: str,
    pubkey: str,
    trust_score: int,
    tier: str,
    paid_calls: int,
    accepted_fixes: int,
    issued_at: int,
) -> dict[str, Any]:
    payload = {
        "v": 1,
        "issuer": "satsforge-l402-api",
        "subject_pubkey": pubkey,
        "trust_score": int(trust_score),
        "tier": tier,
        "paid_calls": int(paid_calls),
        "accepted_fixes": int(accepted_fixes),
        "issued_at": int(issued_at),
        "expires_at": int(issued_at) + 3600,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    key = hashlib.sha256(b"satsforge-agent-reputation-v1\x00" + str(secret).encode("utf-8")).digest()
    signature = hmac.new(key, canonical, hashlib.sha256).hexdigest()
    return {
        "payload": payload,
        "alg": "HMAC-SHA256",
        "signature": signature,
        "pq_ready": {
            "alg": "ML-DSA-65",
            "mode": "hybrid-ready-optional",
            "status": "hmac-sha256-active",
        },
    }


def decode_nostr_nsec(nsec: str) -> str | None:
    """Decode a bech32 nsec1... secret key to 64 lowercase hex, or accept raw hex."""
    value = str(nsec or "").strip()
    if len(value) == 64:
        try:
            bytes.fromhex(value)
        except ValueError:
            return None
        return value.lower()
    lowered = value.lower()
    if not lowered.startswith("nsec1") or len(lowered) > 128:
        return None
    charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    data_part = lowered[5:]
    if len(data_part) < 12 or any(ch not in charset for ch in data_part):
        return None
    values = [charset.index(ch) for ch in data_part]
    hrp_expanded = [ord(ch) >> 5 for ch in "nsec"] + [0] + [ord(ch) & 31 for ch in "nsec"]
    if _bech32_polymod(hrp_expanded + values) != 1:
        return None
    payload = values[:-6]
    converted = _convertbits(payload, 5, 8, False)
    if converted is None or len(converted) != 32:
        return None
    return bytes(converted).hex()


def require_public_key(value: str) -> str:
    cleaned = str(value or "").strip().lower()
    if len(cleaned) != 64 or any(ch not in "0123456789abcdef" for ch in cleaned):
        raise AppError("pubkey must be 64 lowercase hex characters.")
    return cleaned


# ---------------------------------------------------------------------------
# Nostr npub (Bech32) decoding and pioneer trust
# ---------------------------------------------------------------------------

_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32_GEN = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
_NPUB_STRICT_RE = __import__("re").compile(r"^npub1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{58}$")


def _bech32_polymod(values: list[int]) -> int:
    chk = 1
    for value in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ value
        for i in range(5):
            if (top >> i) & 1:
                chk ^= _BECH32_GEN[i]
    return chk


def _bech32_hrp_expand(hrp: str) -> list[int]:
    return [ord(char) >> 5 for char in hrp] + [0] + [ord(char) & 31 for char in hrp]


def _convertbits(data: list[int], frombits: int, tobits: int, pad: bool = True) -> list[int] | None:
    acc = 0
    bits = 0
    ret: list[int] = []
    maxv = (1 << tobits) - 1
    for value in data:
        if value < 0 or (value >> frombits):
            return None
        acc = (acc << frombits) | value
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        return None
    return ret


def decode_nostr_npub(npub: str) -> str | None:
    """Strictly decode a Bech32 ``npub1...`` to a 64-char hex x-only pubkey."""
    cleaned = str(npub or "").strip()
    if not _NPUB_STRICT_RE.fullmatch(cleaned):
        return None
    hrp = "npub"
    data_part = cleaned[len(hrp) + 1:]
    try:
        data = [_BECH32_CHARSET.index(char) for char in data_part]
    except ValueError:
        return None
    if _bech32_polymod(_bech32_hrp_expand(hrp) + data) != 1:
        return None
    payload = data[:-6]
    converted = _convertbits(payload, 5, 8, pad=False)
    if converted is None or len(converted) != 32:
        return None
    return bytes(converted).hex()


def compute_pioneer_trust_score(
    *, proven: bool, paid_calls: int, accepted_fixes: int, pioneer: bool = False
) -> tuple[int, str, int]:
    """Trust score where a verified Level 1 pioneer gets 100/100 and the pioneer tier."""
    if pioneer:
        return 100, "pioneer", 4
    return compute_trust_score(proven=proven, paid_calls=paid_calls, accepted_fixes=accepted_fixes)

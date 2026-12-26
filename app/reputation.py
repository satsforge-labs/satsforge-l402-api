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


def require_public_key(value: str) -> str:
    cleaned = str(value or "").strip().lower()
    if len(cleaned) != 64 or any(ch not in "0123456789abcdef" for ch in cleaned):
        raise AppError("pubkey must be 64 lowercase hex characters.")
    return cleaned

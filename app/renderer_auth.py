"""HMAC replay protection helpers for the internal renderer endpoint."""

from __future__ import annotations

import hashlib
import hmac

HEADER_TIMESTAMP = "X-Renderer-Timestamp"
HEADER_NONCE = "X-Renderer-Nonce"
HEADER_SIGNATURE = "X-Renderer-Signature"
MAX_CLOCK_SKEW_SECONDS = 30


def body_sha256(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def sign_render_request(token: str, timestamp: str, nonce: str, body: bytes) -> str:
    message = f"{timestamp}\n{nonce}\n{body_sha256(body)}".encode("utf-8")
    return hmac.new(token.encode("utf-8"), message, hashlib.sha256).hexdigest()


def verify_render_request(
    token: str,
    timestamp: str | None,
    nonce: str | None,
    signature: str | None,
    body: bytes,
) -> str | None:
    """Return an error reason, or None when the signed request is fresh and valid."""
    if not timestamp or not nonce or not signature:
        return "missing replay protection headers"
    if not timestamp.isdigit() or len(timestamp) > 20:
        return "invalid renderer timestamp"
    if not (8 <= len(nonce) <= 128) or any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in nonce):
        return "invalid renderer nonce"
    if len(signature) != 64 or any(ch not in "0123456789abcdef" for ch in signature):
        return "invalid renderer signature format"
    expected = sign_render_request(token, timestamp, nonce, body)
    if not hmac.compare_digest(signature, expected):
        return "renderer signature mismatch"
    return None

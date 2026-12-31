"""Web Proof Oracle escrow binding helpers.

The functions in this module verify observation attestations against an escrow
task and bind each attestation to exactly one escrow.  The actual atomic write
lives in the state store and runs inside ``BEGIN IMMEDIATE``.
"""

from __future__ import annotations

import hmac
import math
from datetime import datetime, timezone
from typing import Any


def _parse_utc(value: str) -> float | None:
    try:
        parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        return parsed.timestamp()
    except (TypeError, ValueError):
        return None


def verify_escrow_observation_attestation(
    receipt_service: Any,
    attestation: Any,
    *,
    escrow_info: dict[str, Any],
    expected_url: str | None = None,
    expected_content_sha256: str | None = None,
) -> tuple[bool, str | None, str | None]:
    """Verify an attestation for an escrow task.

    Returns ``(ok, error_code, message)``.  Signature validity covers both the
    HMAC-SHA256 and BIP-340 Schnorr signatures plus key rotation and revocation.
    """
    if not isinstance(attestation, dict):
        return False, "invalid_observation_attestation", "The observation attestation is missing or malformed."
    # First verify the cryptographic envelope without external expectations.
    # Expiry is reported below as attestation_stale for compatibility with escrow callers.
    if not receipt_service.verify_observation_attestation(attestation, check_expiry=False):
        return False, "invalid_observation_attestation", "The observation attestation signature or shape is invalid."
    content_sha256 = str(attestation.get("content_sha256") or "")
    # Enforce every supplied content commitment: neither the escrow's
    # expected_sha256 nor a caller-supplied expected_content_sha256 may weaken
    # the other check.
    required_content_values = [
        value
        for value in (escrow_info.get("expected_sha256"), expected_content_sha256)
        if value
    ]
    if not required_content_values:
        return (
            False,
            "attestation_content_commitment_required",
            "The escrow has no expected_sha256; supply expected_content_sha256 to verify the attestation content.",
        )
    for required_content in required_content_values:
        if not hmac.compare_digest(content_sha256, str(required_content)):
            return False, "attestation_content_mismatch", "The attestation content_sha256 does not match the escrow content commitment."
    if expected_url is not None:
        if not receipt_service.verify_observation_attestation(
            attestation, expected_url=expected_url, check_expiry=False
        ):
            return False, "attestation_url_mismatch", "expected_url does not match the attestation url_commitment."
    created_at = escrow_info.get("created_at")
    fetched_at = str(attestation.get("fetched_at_utc") or "")
    fetched_epoch = _parse_utc(fetched_at)
    if fetched_epoch is None:
        return False, "invalid_observation_attestation", "The attestation fetched_at_utc timestamp is invalid."
    if isinstance(created_at, (int, float)) and fetched_epoch < math.floor(float(created_at)):
        return False, "attestation_stale", "The observation attestation predates the escrow creation time."
    from .receipts import observation_attestation_expired

    if observation_attestation_expired(attestation):
        return False, "attestation_stale", "The observation attestation has expired."
    return True, None, None


def bind_observation_attestation(store: Any, escrow_id: str, attestation_id: str) -> dict[str, Any]:
    """Atomically bind one attestation id to one escrow id under BEGIN IMMEDIATE."""
    return store.escrow_bind_attestation(escrow_id=escrow_id, attestation_id=attestation_id)

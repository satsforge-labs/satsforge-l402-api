"""HMAC-signed execution and payment receipts for successful paid calls.

A receipt token has the form ``<base64url(payload)>.<base64url(signature)>``.
The payload is compact JSON with these fields:

``v`` (1), ``receipt_id`` (16 hex), ``endpoint``, ``target_sha256``,
``response_sha256``, ``sats_charged``, ``ts`` (Unix seconds) and ``kid``
(8-hex key id of the signing key).

Raw URLs, queries, IP addresses, macaroons and preimages are never part of a
receipt. Verification runs in constant time for signatures and hashes and checks
the key id against ``L402_REVOKED_KEY_IDS``; previous keys in
``L402_PREVIOUS_SECRET_KEYS`` remain verify-only during rotation.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import uuid
from typing import Any
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field

from .bounded_json import BoundedJSONError, loads_bounded
from .catalog import EndpointSpec
from .config import Settings
from .x402 import recover_evm_address

RECEIPT_HEADER = "X-L402-Receipt"
RECEIPT_VERSION = 1
VERIFY_RECEIPT_PATH = "/v1/verify-receipt"
MAX_RECEIPT_LENGTH = 2048
_RECEIPT_KEY_DOMAIN = b"satsforge-l402-receipt-key-v1\x00"
_SIGNATURE_DOMAIN = b"satsforge-l402-receipt-sig-v1\x00"
_KID_DOMAIN = b"l402-kid-v1"
_HEX16_RE = re.compile(r"^[0-9a-f]{16}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_X402_TX_RE = re.compile(r"^0x[0-9a-f]{64}$", re.IGNORECASE)
_KID_RE = re.compile(r"^[0-9a-f]{8}$")
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{1,1024}\.[A-Za-z0-9_-]{1,128}$")
_PAYLOAD_KEYS = frozenset(
    {
        "v",
        "receipt_id",
        "endpoint",
        "target_sha256",
        "response_sha256",
        "sats_charged",
        "ts",
        "kid",
    }
)


class VerifyReceiptRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    receipt: str = Field(
        ...,
        min_length=3,
        max_length=MAX_RECEIPT_LENGTH,
        pattern=r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$",
        description="Receipt token from the X-L402-Receipt response header.",
    )
    response_sha256: str | None = Field(
        default=None,
        pattern=r"^[0-9a-f]{64}$",
        description="Optional SHA-256 of the response body to compare with the receipt.",
    )


class VerifyReceiptResponse(BaseModel):
    valid: bool
    receipt_id: str
    endpoint: str
    sats_charged: int
    ts: int
    ledger_anchored: bool


def key_id(secret: str) -> str:
    """Short HMAC-SHA256 public key id, shared by receipts and macaroon kid caveats."""
    return hmac.new(secret.encode("utf-8"), _KID_DOMAIN, hashlib.sha256).hexdigest()[:8]


def legacy_key_id(secret: str) -> str:
    """Previous raw SHA-256 key id, accepted only to verify tokens issued before rotation."""
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()[:8]


def parse_secret_list(value: str) -> tuple[str, ...]:
    """Parse a comma-separated secret list, dropping blanks and duplicates in order."""
    return tuple(
        dict.fromkeys(part.strip() for part in str(value or "").split(",") if part.strip())
    )


def parse_key_id_list(value: str) -> frozenset[str]:
    """Parse a comma-separated revoked key-id list into lowercase key ids."""
    return frozenset(
        part.strip().lower() for part in str(value or "").split(",") if part.strip()
    )


def derive_receipt_key(secret: str) -> bytes:
    """Derive the receipt signing key with a dedicated domain separator."""
    return hmac.new(secret.encode("utf-8"), _RECEIPT_KEY_DOMAIN, hashlib.sha256).digest()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def normalized_request_target(spec: EndpointSpec, body: bytes) -> str:
    """Return the normalized target string for a prevalidated endpoint body.

    URL targets keep scheme, lowercase host, path and query. Domain targets are
    lowercase without a trailing dot and search queries are lowercased and stripped.
    The raw body is never placed in a receipt; only its SHA-256 digest is exposed.
    """
    try:
        payload = loads_bounded(body, max_bytes=1024 * 1024, max_depth=32, reject_duplicate_keys=True)
    except (BoundedJSONError, ValueError):
        return ""
    if not isinstance(payload, dict):
        return ""
    if spec.input_field in ("url", "render") and isinstance(payload.get("url"), str):
        text = payload["url"].strip()
        try:
            parsed = urlsplit(text)
            host = (parsed.hostname or "").lower().rstrip(".")
            path = parsed.path or "/"
            return f"{parsed.scheme.lower()}://{host}{path}?{parsed.query}"
        except ValueError:
            return text
    if spec.input_field == "domain" and isinstance(payload.get("domain"), str):
        return payload["domain"].strip().lower().rstrip(".")
    if spec.input_field == "search" and isinstance(payload.get("query"), str):
        return payload["query"].strip().lower()
    if spec.input_field == "amount_sats":
        amount = payload.get("amount_sats")
        if isinstance(amount, int) and not isinstance(amount, bool):
            return f"amount_sats={amount}"
    return ""


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes | None:
    if not text or not _B64URL_RE.fullmatch(text):
        return None
    padding = (-len(text)) % 4
    if padding == 3:
        return None
    try:
        decoded = base64.urlsafe_b64decode(text + "=" * padding)
    except (ValueError, TypeError):
        return None
    if _b64url_encode(decoded) != text:
        return None
    return decoded


def _is_hex(value: Any, regex: re.Pattern[str]) -> bool:
    return isinstance(value, str) and bool(regex.fullmatch(value))


def _valid_payload(payload: Any) -> bool:
    if not isinstance(payload, dict) or set(payload.keys()) != _PAYLOAD_KEYS:
        return False
    if type(payload.get("v")) is not int or payload["v"] != RECEIPT_VERSION:
        return False
    if not _is_hex(payload.get("receipt_id"), _HEX16_RE):
        return False
    endpoint = payload.get("endpoint")
    if not isinstance(endpoint, str) or not endpoint.startswith("/") or len(endpoint) > 128:
        return False
    if not _is_hex(payload.get("target_sha256"), _HEX64_RE):
        return False
    if not _is_hex(payload.get("response_sha256"), _HEX64_RE):
        return False
    sats = payload.get("sats_charged")
    if type(sats) is not int or sats <= 0:
        return False
    ts = payload.get("ts")
    if type(ts) is not int or ts <= 0:
        return False
    if not _is_hex(payload.get("kid"), _KID_RE):
        return False
    return True


class ReceiptService:
    """Signs receipts with the primary secret and verifies against active and previous keys."""

    def __init__(self, settings: Settings) -> None:
        secret = settings.l402_secret_key.get_secret_value()
        self._secrets = tuple(
            dict.fromkeys([secret, *parse_secret_list(settings.l402_previous_secret_keys)])
        )
        self._keys = tuple(derive_receipt_key(item) for item in self._secrets)
        self._kids = tuple(key_id(item) for item in self._secrets)
        self._legacy_kids = tuple(legacy_key_id(item) for item in self._secrets)
        self._revoked_kids = parse_key_id_list(settings.l402_revoked_key_ids)
        self.primary_kid = self._kids[0]
        self._signing_key = self._keys[0]

    def sign(self, payload: dict[str, Any]) -> str:
        encoded = _b64url_encode(
            json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
                "utf-8"
            )
        )
        signature = hmac.new(
            self._signing_key, _SIGNATURE_DOMAIN + encoded.encode("ascii"), hashlib.sha256
        ).digest()
        return f"{encoded}.{_b64url_encode(signature)}"

    def verify(self, token: str) -> dict[str, Any] | None:
        """Verify a receipt token; return its payload or None for any invalid, revoked or unknown token."""
        raw = token if isinstance(token, str) else ""
        if len(raw) > MAX_RECEIPT_LENGTH or not _TOKEN_RE.fullmatch(raw):
            self._burn(raw)
            return None
        payload_text, _, signature_text = raw.partition(".")
        payload_bytes = _b64url_decode(payload_text)
        signature_bytes = _b64url_decode(signature_text)
        if payload_bytes is None or signature_bytes is None or len(signature_bytes) != 32:
            self._burn(raw)
            return None
        matched_index: int | None = None
        message = _SIGNATURE_DOMAIN + payload_text.encode("ascii")
        for index, key in enumerate(self._keys):
            expected = hmac.new(key, message, hashlib.sha256).digest()
            if hmac.compare_digest(signature_bytes, expected) and matched_index is None:
                matched_index = index
        if matched_index is None:
            return None
        try:
            payload = loads_bounded(payload_bytes, max_bytes=4096, max_depth=16, reject_duplicate_keys=True)
        except (BoundedJSONError, ValueError):
            return None
        if not _valid_payload(payload):
            return None
        current_kid = self._kids[matched_index]
        legacy_kid = self._legacy_kids[matched_index]
        token_kid = str(payload["kid"])
        if not (hmac.compare_digest(token_kid, current_kid) or hmac.compare_digest(token_kid, legacy_kid)):
            return None
        if token_kid in self._revoked_kids or current_kid in self._revoked_kids or legacy_kid in self._revoked_kids:
            return None
        return payload

    def _burn(self, raw: str) -> None:
        """Spend the same HMAC work on malformed tokens as on a real verification."""
        message = _SIGNATURE_DOMAIN + raw.encode("utf-8", errors="replace")
        for key in self._keys:
            hmac.new(key, message, hashlib.sha256).digest()


def build_receipt(
    service: ReceiptService,
    *,
    endpoint: str,
    target_text: str,
    response_body: bytes,
    sats_charged: int,
    ts: int,
    receipt_id: str | None = None,
) -> tuple[dict[str, Any], str]:
    """Build a receipt payload and its signed token."""
    if receipt_id is None:
        receipt_id = uuid.uuid4().hex[:16]
    payload: dict[str, Any] = {
        "v": RECEIPT_VERSION,
        "receipt_id": receipt_id,
        "endpoint": endpoint,
        "target_sha256": sha256_hex(target_text.encode("utf-8")),
        "response_sha256": sha256_hex(response_body),
        "sats_charged": int(sats_charged),
        "ts": int(ts),
        "kid": service.primary_kid,
    }
    return payload, service.sign(payload)


def receipt_store_fields(
    payload: dict[str, Any],
    *,
    payment_hash: str = "",
    tx_hash: str = "",
    payer: str = "",
    agent_npub: str = "",
) -> dict[str, Any]:
    """Return the fields StateStore needs to anchor a receipt and its payment proof."""
    return {
        "receipt_id": payload["receipt_id"],
        "target_sha256": payload["target_sha256"],
        "response_sha256": payload["response_sha256"],
        "kid": payload["kid"],
        "ts": int(payload["ts"]),
        "payment_hash": str(payment_hash or "").strip().lower(),
        "tx_hash": str(tx_hash or "").strip().lower(),
        "payer": str(payer or "").strip().lower(),
        "agent_npub": str(agent_npub or "").strip(),
    }


EVM_SIGNATURE_PREFIX = "evm_sig:"


def _evm_payment_signature(proof: str, tx_hash: str) -> str | None:
    """Return the EIP-191 signature from an x402 ownership proof, or None."""
    if proof.lower().startswith(EVM_SIGNATURE_PREFIX):
        return proof[len(EVM_SIGNATURE_PREFIX) :].strip()
    if proof.startswith("{"):
        try:
            payload = loads_bounded(
                proof.encode("utf-8"), max_bytes=4096, max_depth=8, reject_duplicate_keys=True
            )
        except (BoundedJSONError, UnicodeError, ValueError):
            return None
        if not isinstance(payload, dict):
            return None
        supplied_tx = next(
            (
                payload[key]
                for key in ("tx_hash", "transactionHash", "transaction_hash")
                if isinstance(payload.get(key), str)
            ),
            None,
        )
        if supplied_tx is None or not hmac.compare_digest(supplied_tx.strip().lower(), tx_hash):
            return None
        signature = payload.get("signature") or payload.get("sig")
        return signature.strip() if isinstance(signature, str) and signature.strip() else None
    return proof


def payment_proof_matches(
    record: dict[str, Any] | None,
    payment_proof: str,
    *,
    l402_service: Any,
    receipt_id: str = "",
    npub: str = "",
) -> bool:
    """Verify that payment_proof cryptographically proves ownership of the receipt payment."""
    if not isinstance(record, dict) or record.get("ledger_anchored") is not True:
        return False
    proof = str(payment_proof or "").strip()
    if not proof or len(proof) > 1024:
        return False
    tx_hash = str(record.get("tx_hash") or "").strip().lower()
    payment_rail = str(record.get("payment_rail") or "").strip().lower()
    if payment_rail == "x402_base_usdc" or tx_hash:
        payer = str(record.get("payer") or "").strip()
        if not _X402_TX_RE.fullmatch(tx_hash) or not re.fullmatch(r"^0x[0-9a-fA-F]{40}$", payer):
            return False
        signature = _evm_payment_signature(proof, tx_hash)
        if signature is None:
            return False
        canonical_receipt_id = str(receipt_id or record.get("receipt_id") or "").strip().lower()
        canonical_npub = str(npub or record.get("agent_npub") or "").strip()
        if not canonical_receipt_id:
            return False
        message = f"satfetch-x402-owner:{canonical_receipt_id}:{tx_hash}:{canonical_npub}"
        recovered = recover_evm_address(message, signature)
        return bool(recovered and hmac.compare_digest(recovered.lower(), payer.lower()))
    payment_hash = str(record.get("payment_hash") or "").strip().lower()
    if not _HEX64_RE.fullmatch(payment_hash):
        return False
    if _HEX64_RE.fullmatch(proof.lower()):
        try:
            digest = hashlib.sha256(bytes.fromhex(proof)).hexdigest()
        except ValueError:
            return False
        return hmac.compare_digest(digest, payment_hash)
    raw_token = proof
    scheme, separator, credentials = proof.partition(" ")
    if separator and scheme.upper() in ("L402", "LSAT"):
        raw_token = credentials.strip()
    if not raw_token:
        return False
    token = l402_service.parse_authorization(f"L402 {raw_token}")
    payment_id = str(record.get("payment_id") or "")
    return bool(
        token.valid
        and token.payment_id
        and token.payment_hash
        and payment_id
        and hmac.compare_digest(str(token.payment_hash).lower(), payment_hash)
        and hmac.compare_digest(str(token.payment_id), payment_id)
    )


def receipt_matches_record(payload: dict[str, Any], record: dict[str, Any] | None) -> bool:
    """Compare a verified payload with a stored receipt row in constant time.

    Stored fields are validated first so a locally corrupted or tampered state.db
    row yields the uniform invalid-receipt response instead of a server error.
    """
    if not isinstance(record, dict) or record.get("ledger_anchored") is not True:
        return False
    endpoint = record.get("endpoint")
    target_sha256 = record.get("target_sha256")
    response_sha256 = record.get("response_sha256")
    sats = record.get("sats_charged")
    if not all(isinstance(value, str) for value in (endpoint, target_sha256, response_sha256)):
        return False
    if not _HEX64_RE.fullmatch(target_sha256) or not _HEX64_RE.fullmatch(response_sha256):
        return False
    if type(sats) is not int or sats <= 0:
        return False
    try:
        stored = (
            endpoint.encode("ascii"),
            target_sha256.encode("ascii"),
            response_sha256.encode("ascii"),
        )
        expected = (
            str(payload["endpoint"]).encode("ascii"),
            str(payload["target_sha256"]).encode("ascii"),
            str(payload["response_sha256"]).encode("ascii"),
        )
    except (UnicodeEncodeError, KeyError):
        return False
    return (
        hmac.compare_digest(stored[0], expected[0])
        and hmac.compare_digest(stored[1], expected[1])
        and hmac.compare_digest(stored[2], expected[2])
        and sats == int(payload["sats_charged"])
    )

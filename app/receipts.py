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
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .bounded_json import BoundedJSONError, loads_bounded
from .catalog import (
    ATTESTATION_DIFF_PATH,
    ATTESTATIONS_FEED_PATH,
    ATTESTATION_VERIFY_BATCH_PATH,
    ATTESTATION_VERIFY_PATH,
    FACT_VERIFY_PATH,
    PREPAID_DELEGATE_PATH,
    PREPAID_DELEGATE_REVOKE_PATH,
    EndpointSpec,
)
from .config import Settings
from .input_policy import reject_control_chars
from .reputation import (
    decode_nostr_nsec,
    schnorr_public_key,
    schnorr_sign_digest,
    verify_schnorr_digest,
)
from .x402 import recover_evm_address

RECEIPT_HEADER = "X-L402-Receipt"
RECEIPT_VERSION = 1
VERIFY_RECEIPT_PATH = "/v1/verify-receipt"
MAX_RECEIPT_LENGTH = 4096
OBSERVATION_ATTESTATION_SCHEME = "hmac-sha256+bip340-schnorr"
ATTESTATION_AUD = "satfetch:observation:v1"
ATTESTATION_USAGE = "escrow_or_receipt_verify"
ATTESTATION_TTL_DAYS = 7
OBSERVATION_HASH_DOMAIN = b"satsforge-observation-chain-v1\x00"
_ATTESTATION_ID_RE = re.compile(r"^[0-9a-f]{16}$")
_ISO_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_HEX128_RE = re.compile(r"^[0-9a-f]{128}$")
_ATTESTATION_SIGNED_KEYS = (
    "attestation_id",
    "kid",
    "endpoint",
    "url_commitment",
    "content_sha256",
    "canonical_sha256",
    "domain_commitment",
    "fetched_at_utc",
    "expires_at_utc",
    "aud",
    "usage",
    "chain_parent_id",
    "subject_commitment",
)
_ATTESTATION_KEYS = frozenset(
    {
        *_ATTESTATION_SIGNED_KEYS,
        "scheme",
        "hmac_sha256",
        "schnorr_signature",
        "schnorr_pubkey",
    }
)
OBSERVATION_ATTESTATION_KEYS = _ATTESTATION_KEYS
_RECEIPT_KEY_DOMAIN = b"satsforge-l402-receipt-key-v1\x00"
_SIGNATURE_DOMAIN = b"satsforge-l402-receipt-sig-v1\x00"
_KID_DOMAIN = b"l402-kid-v1"
_HEX16_RE = re.compile(r"^[0-9a-f]{16}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_X402_TX_RE = re.compile(r"^0x[0-9a-f]{64}$", re.IGNORECASE)
_KID_RE = re.compile(r"^[0-9a-f]{8}$")
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{1,3072}\.[A-Za-z0-9_-]{1,128}$")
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
_PAYLOAD_KEYS_WITH_ATTESTATION = _PAYLOAD_KEYS | {"observation_attestation"}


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
    expected_url: str | None = Field(
        default=None,
        min_length=8,
        max_length=2048,
        description=(
            "Optional URL to verify against the observation attestation url_commitment; "
            "the server recomputes HMAC-SHA256 with its secret and never echoes the URL."
        ),
    )

    @field_validator("expected_url", mode="before")
    @classmethod
    def _clean_expected_url(cls, value: Any) -> Any:
        if value is None:
            return None
        if isinstance(value, str):
            reject_control_chars(value, "The expected_url")
            return value.strip()
        return value


class VerifyReceiptResponse(BaseModel):
    valid: bool
    receipt_id: str
    endpoint: str
    sats_charged: int
    ts: int
    ledger_anchored: bool
    observation_attestation: dict[str, Any] | None = None
    attestation_verified: bool = False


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
    if spec.input_field in (
        "url",
        "render",
        "structured_extract",
        "diff_monitor",
        "llms_audit",
        "attestation_diff",
        "fact_verify",
        "llms_generate",
        "site_map_extract",
        "price_watch",
        "table_extract",
    ) and isinstance(payload.get("url"), str):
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


def canonical_url_for_commitment(url: str) -> str:
    """Canonical URL form used for privacy-preserving HMAC URL commitments."""
    text = str(url or "").strip()
    if not text:
        return ""
    try:
        parsed = urlsplit(text)
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").lower().rstrip(".")
        if not scheme or not host:
            return text
        port = parsed.port
        port_part = ""
        if port is not None and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
            port_part = f":{port}"
        path = parsed.path or "/"
        query = parsed.query
        return f"{scheme}://{host}{port_part}{path}" + (f"?{query}" if query else "")
    except ValueError:
        return text


def url_commitment(url: str, secret: str | bytes) -> str:
    """HMAC-SHA256 of the canonical URL; never exposes the raw URL in an attestation."""
    key = secret.encode("utf-8") if isinstance(secret, str) else bytes(secret)
    canonical = canonical_url_for_commitment(url).encode("utf-8", errors="ignore")
    return hmac.new(key, canonical, hashlib.sha256).hexdigest()


def normalized_domain(value: str) -> str:
    """Normalize a URL or bare domain into a lowercase ASCII hostname."""
    text = str(value or "").strip()
    if not text:
        return ""
    candidate = text if "://" in text else f"//{text}"
    try:
        host = (urlsplit(candidate).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""
    if not host:
        return ""
    if not host.isascii():
        try:
            host = host.encode("idna").decode("ascii").lower().rstrip(".")
        except UnicodeError:
            pass
    return host


def domain_commitment(domain: str, secret: str | bytes) -> str:
    """HMAC-SHA256 of the normalized domain; never exposes the raw domain."""
    key = secret.encode("utf-8") if isinstance(secret, str) else bytes(secret)
    canonical = normalized_domain(domain).encode("utf-8", errors="ignore")
    return hmac.new(key, canonical, hashlib.sha256).hexdigest()


def verify_domain_commitment(domain: str, commitment: str, secret: str | bytes) -> bool:
    if not isinstance(commitment, str) or not _HEX64_RE.fullmatch(commitment):
        return False
    return hmac.compare_digest(domain_commitment(domain, secret), commitment)


def normalized_subject(subject: str) -> str:
    value = str(subject or "").strip()
    if value.startswith("0x"):
        return value.lower()
    return value


def subject_commitment(subject: str, secret: str | bytes) -> str:
    """HMAC-SHA256 of a subject identifier when present (empty string otherwise)."""
    key = secret.encode("utf-8") if isinstance(secret, str) else bytes(secret)
    value = normalized_subject(subject).encode("utf-8", errors="ignore")
    return hmac.new(key, value, hashlib.sha256).hexdigest()


def verify_subject_commitment(subject: str, commitment: str, secret: str | bytes) -> bool:
    if not isinstance(commitment, str) or not _HEX64_RE.fullmatch(commitment):
        return False
    return hmac.compare_digest(subject_commitment(subject, secret), commitment)


def verify_url_commitment(url: str, commitment: str, secret: str | bytes) -> bool:
    """Recompute the URL commitment from a verifier-supplied URL in constant time."""
    if not isinstance(commitment, str) or not _HEX64_RE.fullmatch(commitment):
        return False
    expected = url_commitment(url, secret)
    return hmac.compare_digest(expected, commitment)


def _canonical_attestation_bytes(attestation: dict[str, Any]) -> bytes:
    core = {key: attestation[key] for key in _ATTESTATION_SIGNED_KEYS}
    return json.dumps(core, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _parse_iso_utc(value: Any) -> datetime | None:
    if not isinstance(value, str) or not _ISO_UTC_RE.fullmatch(value):
        return None
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def attestation_expiry_for(fetched_at_utc: str, *, days: int = ATTESTATION_TTL_DAYS) -> str:
    parsed = _parse_iso_utc(fetched_at_utc)
    if parsed is None:
        raise ValueError("fetched_at_utc must be an ISO-8601 UTC timestamp.")
    return (parsed + timedelta(days=int(days))).strftime("%Y-%m-%dT%H:%M:%SZ")


def observation_attestation_from_row(row: dict[str, Any]) -> dict[str, Any]:
    """Rebuild the signed attestation object from one ledger row."""
    return {
        **{key: row.get(key) for key in _ATTESTATION_SIGNED_KEYS},
        "scheme": OBSERVATION_ATTESTATION_SCHEME,
        "hmac_sha256": row.get("hmac_sha256"),
        "schnorr_signature": row.get("schnorr_signature"),
        "schnorr_pubkey": row.get("schnorr_pubkey"),
    }


def observation_attestation_expired(
    attestation: dict[str, Any], *, now_utc: datetime | None = None
) -> bool:
    expires = _parse_iso_utc(attestation.get("expires_at_utc"))
    if expires is None:
        return True
    now = now_utc or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    return now.astimezone(timezone.utc) > expires


def observation_row_hash(
    prev_hash: str, fields: dict[str, Any], key: str | bytes
) -> str:
    """HMAC-SHA256 over the previous row hash and every persisted attestation field."""
    key_bytes = key.encode("utf-8") if isinstance(key, str) else bytes(key)
    material = {
        "prev_hash": str(prev_hash),
        **{name: fields.get(name) for name in _OBSERVATION_ROW_FIELDS},
    }
    encoded = json.dumps(
        material, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")
    return hmac.new(key_bytes, OBSERVATION_HASH_DOMAIN + encoded, hashlib.sha256).hexdigest()


_OBSERVATION_ROW_FIELDS = (
    "attestation_id",
    "endpoint",
    "url_commitment",
    "domain_commitment",
    "content_sha256",
    "canonical_sha256",
    "fetched_at_utc",
    "expires_at_utc",
    "chain_parent_id",
    "aud",
    "usage",
    "kid",
    "hmac_sha256",
    "schnorr_signature",
    "schnorr_pubkey",
    "subject_commitment",
)


def valid_observation_attestation_shape(value: Any) -> bool:
    if not isinstance(value, dict) or set(value.keys()) != _ATTESTATION_KEYS:
        return False
    if not _is_hex(value.get("attestation_id"), _ATTESTATION_ID_RE):
        return False
    if not _is_hex(value.get("kid"), _KID_RE):
        return False
    endpoint = value.get("endpoint")
    if not isinstance(endpoint, str) or not endpoint.startswith("/") or len(endpoint) > 128:
        return False
    if not _is_hex(value.get("url_commitment"), _HEX64_RE):
        return False
    if not _is_hex(value.get("content_sha256"), _HEX64_RE):
        return False
    if not _is_hex(value.get("canonical_sha256"), _HEX64_RE):
        return False
    if not _is_hex(value.get("domain_commitment"), _HEX64_RE):
        return False
    fetched_at = value.get("fetched_at_utc")
    fetched_dt = _parse_iso_utc(fetched_at)
    if fetched_dt is None:
        return False
    expires_at = value.get("expires_at_utc")
    expires_dt = _parse_iso_utc(expires_at)
    if expires_dt is None or expires_dt <= fetched_dt:
        return False
    if value.get("aud") != ATTESTATION_AUD or value.get("usage") != ATTESTATION_USAGE:
        return False
    chain_parent_id = value.get("chain_parent_id")
    if chain_parent_id is not None and not _is_hex(chain_parent_id, _ATTESTATION_ID_RE):
        return False
    subject_value = value.get("subject_commitment")
    if subject_value is not None and not _is_hex(subject_value, _HEX64_RE):
        return False
    if value.get("scheme") != OBSERVATION_ATTESTATION_SCHEME:
        return False
    if not _is_hex(value.get("hmac_sha256"), _HEX64_RE):
        return False
    if not _is_hex(value.get("schnorr_signature"), _HEX128_RE):
        return False
    if not _is_hex(value.get("schnorr_pubkey"), _HEX64_RE):
        return False
    return True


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
    if not isinstance(payload, dict) or set(payload.keys()) not in (
        _PAYLOAD_KEYS,
        _PAYLOAD_KEYS_WITH_ATTESTATION,
    ):
        return False
    if "observation_attestation" in payload and not valid_observation_attestation_shape(
        payload.get("observation_attestation")
    ):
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
        self._secret_by_kid: dict[str, str] = {}
        for secret, kid, legacy_kid in zip(self._secrets, self._kids, self._legacy_kids):
            self._secret_by_kid[kid] = secret
            self._secret_by_kid.setdefault(legacy_kid, secret)
        self._nostr_seed: bytes | None = None
        nsec_value = settings.nostr_dvm_nsec.get_secret_value().strip()
        if nsec_value:
            nsec_hex = decode_nostr_nsec(nsec_value)
            if nsec_hex:
                self._nostr_seed = bytes.fromhex(nsec_hex)

    def _schnorr_seed_for_secret(self, secret: str) -> bytes:
        if self._nostr_seed is not None:
            return self._nostr_seed
        digest = hmac.new(
            secret.encode("utf-8"), b"satsforge-observation-schnorr-v1", hashlib.sha256
        ).digest()
        scalar = int.from_bytes(digest, "big") % (
            0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141 - 1
        ) + 1
        return scalar.to_bytes(32, "big")

    def _attestation_secret(self, kid: str) -> str | None:
        if not isinstance(kid, str) or kid in self._revoked_kids:
            return None
        secret = self._secret_by_kid.get(kid)
        if secret is None:
            return None
        if key_id(secret) in self._revoked_kids or legacy_key_id(secret) in self._revoked_kids:
            return None
        return secret

    def sign_observation_attestation(
        self,
        *,
        endpoint: str,
        target_text: str,
        content_sha256: str,
        fetched_at_utc: str,
        attestation_id: str | None = None,
        canonical_sha256: str | None = None,
        domain: str | None = None,
        aud: str = ATTESTATION_AUD,
        usage: str = ATTESTATION_USAGE,
        expires_at_utc: str | None = None,
        chain_parent_id: str | None = None,
        subject_text: str = "",
        subject_npub: str = "",
        subject_payer: str = "",
    ) -> dict[str, Any]:
        """Create a signed Web Proof Oracle observation attestation."""
        secret = self._secrets[0]
        expiry = expires_at_utc or attestation_expiry_for(fetched_at_utc)
        subject_value = normalized_subject(
            subject_text or subject_npub or subject_payer
        )
        core: dict[str, Any] = {
            "attestation_id": attestation_id or uuid.uuid4().hex[:16],
            "kid": self.primary_kid,
            "endpoint": endpoint,
            "url_commitment": url_commitment(target_text, secret),
            "content_sha256": content_sha256,
            "canonical_sha256": canonical_sha256 or content_sha256,
            "domain_commitment": domain_commitment(
                domain if domain is not None else target_text, secret
            ),
            "fetched_at_utc": fetched_at_utc,
            "expires_at_utc": expiry,
            "aud": aud,
            "usage": usage,
            "chain_parent_id": chain_parent_id,
            "subject_commitment": (
                subject_commitment(subject_value, secret) if subject_value else None
            ),
        }
        canonical = json.dumps(core, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
            "utf-8"
        )
        hmac_hex = hmac.new(secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
        seed = self._schnorr_seed_for_secret(secret)
        schnorr_signature = schnorr_sign_digest(seed, hashlib.sha256(canonical).digest())
        return {
            **core,
            "scheme": OBSERVATION_ATTESTATION_SCHEME,
            "hmac_sha256": hmac_hex,
            "schnorr_signature": schnorr_signature,
            "schnorr_pubkey": schnorr_public_key(seed),
        }

    def verify_observation_attestation(
        self,
        attestation: Any,
        *,
        expected_endpoint: str | None = None,
        expected_content_sha256: str | None = None,
        expected_url: str | None = None,
        expected_subject_npub: str | None = None,
        check_expiry: bool = True,
        now_utc: datetime | None = None,
    ) -> bool:
        """Verify both HMAC-SHA256 and BIP-340 Schnorr signatures on an attestation."""
        if not valid_observation_attestation_shape(attestation):
            return False
        assert isinstance(attestation, dict)
        secret = self._attestation_secret(str(attestation["kid"]))
        if secret is None:
            return False
        if check_expiry and observation_attestation_expired(attestation, now_utc=now_utc):
            return False
        if expected_endpoint is not None and not hmac.compare_digest(
            str(attestation["endpoint"]), expected_endpoint
        ):
            return False
        if expected_content_sha256 is not None and not hmac.compare_digest(
            str(attestation["content_sha256"]), expected_content_sha256
        ):
            return False
        if expected_url is not None and not verify_url_commitment(
            expected_url, str(attestation["url_commitment"]), secret
        ):
            return False
        if expected_subject_npub is not None:
            commitment = attestation.get("subject_commitment")
            if not isinstance(commitment, str) or not verify_subject_commitment(
                expected_subject_npub, commitment, secret
            ):
                return False
        canonical = _canonical_attestation_bytes(attestation)
        expected_hmac = hmac.new(secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(str(attestation["hmac_sha256"]), expected_hmac):
            return False
        seed = self._schnorr_seed_for_secret(secret)
        if not hmac.compare_digest(str(attestation["schnorr_pubkey"]), schnorr_public_key(seed)):
            return False
        return verify_schnorr_digest(
            str(attestation["schnorr_pubkey"]),
            hashlib.sha256(canonical).digest(),
            str(attestation["schnorr_signature"]),
        )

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
            payload = loads_bounded(payload_bytes, max_bytes=8192, max_depth=16, reject_duplicate_keys=True)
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
    agent_npub: str = "",
    payer: str = "",
    canonical_sha256: str | None = None,
    chain_parent_id: str | None = None,
    observation_attestation: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], str]:
    """Build a receipt payload and its signed token."""
    if receipt_id is None:
        receipt_id = uuid.uuid4().hex[:16]
    response_sha256 = sha256_hex(response_body)
    fetched_at_utc = datetime.fromtimestamp(int(ts), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if isinstance(observation_attestation, dict) and valid_observation_attestation_shape(
        observation_attestation
    ):
        attestation = dict(observation_attestation)
    else:
        attestation = service.sign_observation_attestation(
            endpoint=endpoint,
            target_text=target_text,
            content_sha256=response_sha256,
            canonical_sha256=canonical_sha256,
            fetched_at_utc=fetched_at_utc,
            chain_parent_id=chain_parent_id,
            subject_text=normalized_subject(agent_npub or payer),
        )
    payload: dict[str, Any] = {
        "v": RECEIPT_VERSION,
        "receipt_id": receipt_id,
        "endpoint": endpoint,
        "target_sha256": sha256_hex(target_text.encode("utf-8")),
        "response_sha256": response_sha256,
        "sats_charged": int(sats_charged),
        "ts": int(ts),
        "kid": service.primary_kid,
        "observation_attestation": attestation,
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
        "observation_attestation": payload.get("observation_attestation"),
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

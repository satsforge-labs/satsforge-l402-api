"""L402 (LSAT) challenges and token verification using real macaroons.

Two token kinds share the same wire format ``Authorization: L402 <macaroon>:<preimage>``:

- Single-use token: bound to one endpoint and its price. It unlocks exactly one
  successful request.
- Prepaid token: created by ``POST /v1/topup`` for 5,000, 500 or 100 sats. After
  the invoice is paid and the token is activated, it can be reused on any paid
  endpoint. Each successful call deducts that endpoint's price from the balance.

A macaroon is signed with ``L402_SECRET_KEY`` and carries first-party caveats
only. This module never logs, stores or returns a preimage.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import time
import uuid
from dataclasses import dataclass, field
from typing import Callable

from pymacaroons import Macaroon, Verifier

from .catalog import TOPUP_AMOUNTS, TOPUP_PATH, EndpointSpec
from .config import Settings
from .errors import LightningError
from .lightning import LightningBackend
from .receipts import key_id as _key_id
from .receipts import legacy_key_id as _legacy_key_id
from .receipts import parse_key_id_list, parse_secret_list

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_KID_RE = re.compile(r"^[0-9a-f]{8}$")
_SINGLE_CAVEAT_KEYS = frozenset({"payment_id", "payment_hash", "amount_sats", "resource", "expires_at"})
_PREPAID_CAVEAT_KEYS = frozenset(
    {"kind", "payment_id", "payment_hash", "amount_sats", "resource", "expires_at", "invoice_expires_at"}
)
_DELEGATED_PREPAID_CAVEAT_KEYS = _PREPAID_CAVEAT_KEYS | frozenset(
    {"delegated", "parent_payment_id", "max_sats"}
)
_ALLOWED_CAVEAT_KEYS = (
    _SINGLE_CAVEAT_KEYS
    | _PREPAID_CAVEAT_KEYS
    | _DELEGATED_PREPAID_CAVEAT_KEYS
    | frozenset({"kid"})
)

# _key_id is shared with receipts (imported above) so macaroons and receipts use the same kid.

DEMO_MACAROON_KEY_LABEL = b"satsforge-l402-demo-macaroon-key-v1"
PREPAID_RESOURCE = "prepaid"


def derive_macaroon_key(secret: str, demo_mode: bool) -> str:
    """Return the mode-specific macaroon signing key.

    Live macaroons keep using the configured key so existing production tokens stay
    valid after an upgrade. Demo macaroons use a key derived with a fixed domain
    label, so a demo signature can never verify in live mode (and vice versa).
    """
    if not demo_mode:
        return secret
    return hmac.new(secret.encode("utf-8"), DEMO_MACAROON_KEY_LABEL, hashlib.sha256).hexdigest()


@dataclass(frozen=True)
class PaymentChallenge:
    macaroon: str
    invoice: str
    payment_hash: str
    price_sats: int
    resource: str
    expires_at: int
    expires_in_seconds: int
    kind: str = "single"
    invoice_expires_at: int | None = None
    invoice_expires_in_seconds: int | None = None
    provider: str = ""


@dataclass(frozen=True)
class ParsedToken:
    valid: bool
    reason: str | None = None
    kind: str = "single"
    payment_id: str | None = None
    payment_hash: str | None = None
    amount_sats: int | None = None
    resource: str | None = None
    expires_at: int | None = None
    invoice_expires_at: int | None = None
    delegated: bool = False
    parent_payment_id: str | None = None
    max_sats: int | None = None
    preimage: str | None = field(default=None, repr=False)


@dataclass(frozen=True)
class BackendCheck:
    ok: bool
    reason: str | None = None


def _normalize_hash(value: str, source: str) -> str:
    normalized = value.strip().lower()
    if not _HEX64_RE.fullmatch(normalized):
        raise LightningError(f"{source} returned an invalid payment hash.")
    return normalized


def _normalize_preimage(value: str) -> str:
    normalized = value.strip().lower()
    if not _HEX64_RE.fullmatch(normalized):
        raise ValueError("Preimage must be 64 hex characters.")
    return normalized


def _quote_header_value(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\r", "").replace("\n", "")


def build_www_authenticate(challenge: PaymentChallenge) -> str:
    """Build the standard L402 WWW-Authenticate challenge header."""
    return (
        f'L402 macaroon="{_quote_header_value(challenge.macaroon)}", '
        f'invoice="{_quote_header_value(challenge.invoice)}"'
    )


class L402Service:
    """Creates L402 challenges and verifies macaroons and Lightning settlements."""

    def __init__(
        self,
        settings: Settings,
        backend: LightningBackend,
        now_fn: Callable[[], float] | None = None,
    ) -> None:
        self._settings = settings
        self._backend = backend
        self._now = now_fn or time.time
        self._demo_mode = bool(settings.demo_mode)
        self._secret = settings.l402_secret_key.get_secret_value()
        # Only the primary key signs; previous keys are verify-only for zero-downtime rotation.
        self._raw_verify_secrets: tuple[str, ...] = tuple(
            dict.fromkeys(
                [self._secret, *parse_secret_list(settings.l402_previous_secret_keys)]
            )
        )
        self._signing_secret = derive_macaroon_key(self._secret, self._demo_mode)
        self._verify_pairs: tuple[tuple[str, str], ...] = tuple(
            (raw, derive_macaroon_key(raw, self._demo_mode))
            for raw in self._raw_verify_secrets
        )
        self._verify_secrets: tuple[str, ...] = tuple(derived for _raw, derived in self._verify_pairs)
        self._revoked_kids = parse_key_id_list(settings.l402_revoked_key_ids)
        self._primary_kid = _key_id(self._secret)
        # Fixed macaroon used solely to equalize verification cost on malformed inputs.
        self._dummy_macaroon = Macaroon(
            location=self._settings.public_base_url,
            identifier="l402:dummy",
            key=self._signing_secret,
        )

    @property
    def settings(self) -> Settings:
        return self._settings

    @property
    def backend(self) -> LightningBackend:
        return self._backend

    def now(self) -> int:
        """Current Unix time in seconds using the configured clock."""
        return int(self._now())

    def _create_macaroon(self, payment_id: str, caveats: dict[str, str]) -> str:
        macaroon = Macaroon(
            location=self._settings.public_base_url,
            identifier=f"l402:{payment_id}",
            key=self._signing_secret,
        )
        for key, value in caveats.items():
            macaroon.add_first_party_caveat(f"{key}={value}")
        return macaroon.serialize()

    def _burn_macaroon_verify(self) -> None:
        """Spend the same HMAC verification work as a real macaroon signature check."""
        for candidate_secret in self._verify_secrets:
            verifier = Verifier()
            try:
                verifier.verify(self._dummy_macaroon, candidate_secret)
            except Exception:
                pass

    def _burn_timing(self, preimage: str | None = None, *, verify: bool = False) -> None:
        """Spend the same crypto work on every authentication failure path."""
        if verify:
            self._burn_macaroon_verify()
        candidate = preimage or ("0" * 64)
        try:
            digest = hashlib.sha256(bytes.fromhex(candidate)).hexdigest()
        except ValueError:
            digest = hashlib.sha256(b"0" * 32).hexdigest()
        hmac.compare_digest(digest, "0" * 64)

    async def _create_invoice(self, amount_sats: int, memo: str) -> tuple[str, str, int, str]:
        now = int(self._now())
        requested_expiry = now + int(self._settings.invoice_expiry_seconds)
        invoice = await self._backend.create_invoice(
            amount_sats=amount_sats,
            memo=memo,
            expiry_seconds=int(self._settings.invoice_expiry_seconds),
        )
        payment_hash = _normalize_hash(invoice.payment_hash, "Lightning backend")
        if not isinstance(invoice.invoice, str) or not invoice.invoice.strip():
            raise LightningError("Lightning backend did not return a payment request.")
        expires_at = requested_expiry
        if invoice.expires_at is not None:
            expires_at = min(expires_at, int(invoice.expires_at))
        if expires_at <= now:
            raise LightningError("Lightning backend returned an already expired invoice.")
        provider = (
            str(getattr(invoice, "provider", "") or "").strip()
            or str(getattr(self._backend, "provider_name", "") or "").strip()
        )
        if not self._demo_mode and provider.lower() == "demo":
            raise LightningError("Demo Lightning provider is disabled when DEMO_MODE=false.")
        return invoice.invoice.strip(), payment_hash, expires_at, provider

    async def create_challenge(self, spec: EndpointSpec) -> PaymentChallenge:
        """Create a single-use L402 challenge for one paid endpoint."""
        now = int(self._now())
        memo = f"{self._settings.app_name}: {spec.name} ({spec.price_sats} sats)"
        invoice_text, payment_hash, invoice_expires_at, provider = await self._create_invoice(spec.price_sats, memo)
        token_expires_at = invoice_expires_at + int(self._settings.single_use_token_grace_seconds)
        payment_id = uuid.uuid4().hex
        macaroon = self._create_macaroon(
            payment_id,
            {
                "payment_id": payment_id,
                "payment_hash": payment_hash,
                "amount_sats": str(spec.price_sats),
                "resource": spec.path,
                "expires_at": str(token_expires_at),
                "kid": self._primary_kid,
            },
        )
        return PaymentChallenge(
            macaroon=macaroon,
            invoice=invoice_text,
            payment_hash=payment_hash,
            price_sats=spec.price_sats,
            resource=spec.path,
            expires_at=token_expires_at,
            expires_in_seconds=max(1, token_expires_at - now),
            kind="single",
            invoice_expires_at=invoice_expires_at,
            invoice_expires_in_seconds=max(1, invoice_expires_at - now),
            provider=provider,
        )

    async def create_topup_challenge(self, amount_sats: int) -> PaymentChallenge:
        """Create a prepaid top-up challenge: one invoice bound to one multi-use macaroon."""

        if amount_sats not in TOPUP_AMOUNTS:
            raise ValueError("Unsupported top-up amount.")
        now = int(self._now())
        memo = f"{self._settings.app_name}: prepaid top-up ({amount_sats} sats)"
        invoice_text, payment_hash, invoice_expires_at, provider = await self._create_invoice(amount_sats, memo)
        token_expires_at = now + int(self._settings.prepaid_macaroon_expiry_seconds)
        payment_id = uuid.uuid4().hex
        macaroon = self._create_macaroon(
            payment_id,
            {
                "kind": "prepaid",
                "payment_id": payment_id,
                "payment_hash": payment_hash,
                "amount_sats": str(amount_sats),
                "resource": PREPAID_RESOURCE,
                "expires_at": str(token_expires_at),
                "invoice_expires_at": str(invoice_expires_at),
                "kid": self._primary_kid,
            },
        )
        return PaymentChallenge(
            macaroon=macaroon,
            invoice=invoice_text,
            payment_hash=payment_hash,
            price_sats=amount_sats,
            resource=TOPUP_PATH,
            expires_at=token_expires_at,
            expires_in_seconds=max(1, token_expires_at - now),
            kind="prepaid",
            invoice_expires_at=invoice_expires_at,
            invoice_expires_in_seconds=max(1, invoice_expires_at - now),
            provider=provider,
        )

    def create_prepaid_token(
        self,
        *,
        caveat_amount_sats: int = 100,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Mint a reusable prepaid macaroon for the x402 rail.

        ``caveat_amount_sats`` must be a supported top-up denomination because the
        macaroon parser enforces that bound; the real credited balance lives in the
        database and may include top-up bonuses or overpayment remainder.
        """
        if caveat_amount_sats not in TOPUP_AMOUNTS:
            raise ValueError("Unsupported top-up denomination for the prepaid caveat.")
        now_s = time.time() if now is None else float(now)
        now_i = int(now_s)
        expires_at = now_i + int(self._settings.prepaid_macaroon_expiry_seconds)
        payment_id = uuid.uuid4().hex
        preimage = secrets.token_hex(32)
        payment_hash = hashlib.sha256(bytes.fromhex(preimage)).hexdigest()
        macaroon = self._create_macaroon(
            payment_id,
            {
                "kind": "prepaid",
                "payment_id": payment_id,
                "payment_hash": payment_hash,
                "amount_sats": str(caveat_amount_sats),
                "resource": PREPAID_RESOURCE,
                "expires_at": str(expires_at),
                "invoice_expires_at": str(expires_at),
                "kid": self._primary_kid,
            },
        )
        return {
            "payment_id": payment_id,
            "payment_hash": payment_hash,
            "preimage": preimage,
            "macaroon": macaroon,
            "token": f"{macaroon}:{preimage}",
            "expires_at": expires_at,
            "created_at": now_s,
        }

    def create_delegated_prepaid_token(
        self,
        *,
        parent_payment_id: str,
        max_sats: int,
        ttl_seconds: int = 3600,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Mint a bounded child prepaid macaroon for multi-agent delegation."""
        amount = int(max_sats)
        if amount < 10 or amount > 5000:
            raise ValueError("Delegated max_sats must be between 10 and 5000.")
        ttl = int(ttl_seconds)
        if ttl < 60 or ttl > 86400:
            raise ValueError("Delegated ttl_seconds must be between 60 and 86400.")
        now_s = float(self._now()) if now is None else float(now)
        now_i = int(now_s)
        expires_at = now_i + ttl
        payment_id = uuid.uuid4().hex
        preimage = secrets.token_hex(32)
        payment_hash = hashlib.sha256(bytes.fromhex(preimage)).hexdigest()
        macaroon = self._create_macaroon(
            payment_id,
            {
                "kind": "prepaid",
                "payment_id": payment_id,
                "payment_hash": payment_hash,
                "amount_sats": str(amount),
                "resource": PREPAID_RESOURCE,
                "expires_at": str(expires_at),
                "invoice_expires_at": str(expires_at),
                "delegated": "1",
                "parent_payment_id": str(parent_payment_id),
                "max_sats": str(amount),
                "kid": self._primary_kid,
            },
        )
        return {
            "payment_id": payment_id,
            "payment_hash": payment_hash,
            "preimage": preimage,
            "macaroon": macaroon,
            "token": f"{macaroon}:{preimage}",
            "expires_at": expires_at,
            "created_at": now_s,
            "parent_payment_id": str(parent_payment_id),
            "max_sats": amount,
        }

    def parse_authorization(self, authorization: str | None, *, for_activation: bool = False) -> ParsedToken:
        """Verify the macaroon signature, caveats, expiry and preimage hash locally.

        This method does not touch the database or the Lightning backend. Set
        ``for_activation=True`` for ``POST /v1/topup`` so a top-up challenge cannot be
        activated after its Lightning invoice expired.
        """
        if not authorization or not authorization.strip():
            self._burn_timing(verify=True)
            return ParsedToken(valid=False, reason="missing_authorization")
        scheme, separator, credentials = authorization.strip().partition(" ")
        if not separator or scheme.upper() not in ("L402", "LSAT"):
            self._burn_timing(verify=True)
            return ParsedToken(valid=False, reason="malformed_authorization")
        credentials = credentials.strip()
        if ":" not in credentials:
            self._burn_timing(verify=True)
            return ParsedToken(valid=False, reason="malformed_authorization")
        macaroon_token, preimage_raw = credentials.rsplit(":", 1)
        if not macaroon_token or not preimage_raw:
            self._burn_timing(verify=True)
            return ParsedToken(valid=False, reason="malformed_authorization")

        try:
            preimage = _normalize_preimage(preimage_raw)
        except ValueError:
            self._burn_timing(verify=True)
            return ParsedToken(valid=False, reason="invalid_preimage")

        try:
            macaroon = Macaroon.deserialize(macaroon_token)
        except Exception:
            self._burn_timing(preimage, verify=True)
            return ParsedToken(valid=False, reason="invalid_macaroon")

        def allow_known_caveat(predicate: str) -> bool:
            if "=" not in predicate:
                return False
            key = predicate.split("=", 1)[0]
            return key in _ALLOWED_CAVEAT_KEYS

        verified_secret: str | None = None
        try:
            # pymacaroons compares the computed HMAC signature with hmac.compare_digest.
            for raw_secret, candidate_secret in self._verify_pairs:
                verifier = Verifier()
                verifier.satisfy_general(allow_known_caveat)
                try:
                    if verifier.verify(macaroon, candidate_secret):
                        verified_secret = raw_secret
                        break
                except Exception:
                    continue
        except Exception:
            verified_secret = None
        if verified_secret is None:
            self._burn_timing(preimage)
            return ParsedToken(valid=False, reason="invalid_macaroon")

        caveats: dict[str, str] = {}
        for caveat in macaroon.caveats:
            caveat_id = getattr(caveat, "caveat_id", None)
            if not isinstance(caveat_id, str) or "=" not in caveat_id:
                self._burn_timing(preimage)
                return ParsedToken(valid=False, reason="invalid_macaroon")
            # Third-party caveats carry a location or verification id and are never issued by this API.
            if getattr(caveat, "location", None) is not None or getattr(caveat, "vid", None) is not None:
                self._burn_timing(preimage)
                return ParsedToken(valid=False, reason="invalid_macaroon")
            key, value = caveat_id.split("=", 1)
            if key not in _ALLOWED_CAVEAT_KEYS or key in caveats:
                self._burn_timing(preimage)
                return ParsedToken(valid=False, reason="invalid_macaroon")
            caveats[key] = value

        kid = caveats.get("kid")
        computed_kid = _key_id(verified_secret)
        legacy_kid = _legacy_key_id(verified_secret)
        # Always check both key id forms against the revocation list, including legacy
        # macaroons that predate the optional kid caveat or raw SHA-256 key ids.
        if computed_kid in self._revoked_kids or legacy_kid in self._revoked_kids:
            self._burn_timing(preimage)
            return ParsedToken(valid=False, reason="token_revoked")
        if kid is not None:
            if not _KID_RE.fullmatch(kid) or not (
                hmac.compare_digest(kid, computed_kid) or hmac.compare_digest(kid, legacy_kid)
            ):
                self._burn_timing(preimage)
                return ParsedToken(valid=False, reason="invalid_macaroon")

        kind = caveats.get("kind", "single")
        delegated = False
        if kind == "single":
            keys = set(caveats)
            if keys not in (_SINGLE_CAVEAT_KEYS, _SINGLE_CAVEAT_KEYS | {"kid"}):
                self._burn_timing(preimage)
                return ParsedToken(valid=False, reason="invalid_macaroon")
        elif kind == "prepaid":
            keys = set(caveats)
            delegated_markers = {"delegated", "parent_payment_id", "max_sats"}
            present_markers = keys & delegated_markers
            if present_markers and present_markers != delegated_markers:
                self._burn_timing(preimage)
                return ParsedToken(valid=False, reason="invalid_macaroon")
            if present_markers:
                if caveats.get("delegated") != "1":
                    self._burn_timing(preimage)
                    return ParsedToken(valid=False, reason="invalid_macaroon")
                if keys not in (
                    _DELEGATED_PREPAID_CAVEAT_KEYS,
                    _DELEGATED_PREPAID_CAVEAT_KEYS | {"kid"},
                ):
                    self._burn_timing(preimage)
                    return ParsedToken(valid=False, reason="invalid_macaroon")
                delegated = True
            elif keys not in (_PREPAID_CAVEAT_KEYS, _PREPAID_CAVEAT_KEYS | {"kid"}):
                self._burn_timing(preimage)
                return ParsedToken(valid=False, reason="invalid_macaroon")
        else:
            self._burn_timing(preimage)
            return ParsedToken(valid=False, reason="invalid_macaroon")

        identifier = macaroon.identifier
        if isinstance(identifier, bytes):
            identifier = identifier.decode("utf-8", errors="replace")
        payment_id = caveats["payment_id"]
        if identifier != f"l402:{payment_id}":
            self._burn_timing(preimage)
            return ParsedToken(valid=False, reason="invalid_macaroon")

        try:
            amount_sats = int(caveats["amount_sats"])
            expires_at = int(caveats["expires_at"])
            invoice_expires_at = int(caveats["invoice_expires_at"]) if kind == "prepaid" else expires_at
        except ValueError:
            self._burn_timing(preimage)
            return ParsedToken(valid=False, reason="invalid_macaroon")

        parent_payment_id: str | None = None
        max_sats: int | None = None
        if kind == "prepaid" and delegated:
            parent_payment_id = str(caveats.get("parent_payment_id") or "")
            if not re.fullmatch(r"^[0-9a-f]{32}$", parent_payment_id):
                self._burn_timing(preimage)
                return ParsedToken(valid=False, reason="invalid_macaroon")
            try:
                max_sats = int(caveats["max_sats"])
            except ValueError:
                self._burn_timing(preimage)
                return ParsedToken(valid=False, reason="invalid_macaroon")
            if max_sats < 10 or max_sats > 5000 or amount_sats != max_sats:
                self._burn_timing(preimage)
                return ParsedToken(valid=False, reason="invalid_macaroon")
            if caveats["resource"] != PREPAID_RESOURCE:
                self._burn_timing(preimage)
                return ParsedToken(valid=False, reason="invalid_macaroon")
        elif kind == "prepaid":
            if caveats["resource"] != PREPAID_RESOURCE or amount_sats not in TOPUP_AMOUNTS:
                self._burn_timing(preimage)
                return ParsedToken(valid=False, reason="invalid_macaroon")

        now = int(self._now())
        if kind == "prepaid":
            if delegated:
                # Delegated sub-tokens are strictly bounded by their TTL.
                if now > expires_at:
                    self._burn_timing(preimage)
                    return ParsedToken(valid=False, reason="token_expired")
            elif for_activation and now > invoice_expires_at:
                # Prepaid tokens expire after 365 days sliding expiry after last successful activity. The database
                # stores and extends that sliding expiry; the caveat is the initial bound
                # and only gates top-up invoice activation here.
                self._burn_timing(preimage)
                return ParsedToken(valid=False, reason="token_expired")
        elif now > expires_at:
            self._burn_timing(preimage)
            return ParsedToken(valid=False, reason="token_expired")

        payment_hash = caveats["payment_hash"]
        if not _HEX64_RE.fullmatch(payment_hash):
            self._burn_timing(preimage)
            return ParsedToken(valid=False, reason="invalid_macaroon")
        try:
            calculated_hash = hashlib.sha256(bytes.fromhex(preimage)).hexdigest()
        except ValueError:
            self._burn_timing()
            return ParsedToken(valid=False, reason="invalid_preimage")
        if not hmac.compare_digest(calculated_hash, payment_hash):
            self._burn_timing(preimage)
            return ParsedToken(valid=False, reason="invalid_preimage")

        return ParsedToken(
            valid=True,
            kind=kind,
            payment_id=payment_id,
            payment_hash=payment_hash,
            amount_sats=amount_sats,
            resource=caveats["resource"],
            expires_at=expires_at,
            invoice_expires_at=invoice_expires_at,
            delegated=delegated,
            parent_payment_id=parent_payment_id,
            max_sats=max_sats,
            preimage=preimage,
        )

    async def check_settlement(self, token: ParsedToken) -> BackendCheck:
        """Ask the Lightning backend whether the token's invoice is settled.

        Raises LightningError when the backend is unavailable or returns malformed data.
        """
        if not token.valid or not token.payment_hash or not token.preimage:
            return BackendCheck(ok=False, reason="invalid_macaroon")
        status = await self._backend.get_payment_status(token.payment_hash)
        if not status.paid:
            return BackendCheck(ok=False, reason="payment_not_settled")
        if status.preimage:
            try:
                backend_preimage = _normalize_preimage(status.preimage)
            except ValueError as exc:
                raise LightningError("Lightning backend returned an invalid preimage.") from exc
            if not hmac.compare_digest(backend_preimage, token.preimage):
                return BackendCheck(ok=False, reason="invalid_preimage")
        return BackendCheck(ok=True)

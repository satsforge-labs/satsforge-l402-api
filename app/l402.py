"""L402 (LSAT) challenge creation and verification using real macaroons.

Token format: `Authorization: L402 <macaroon>:<preimage>`

A macaroon is signed with L402_SECRET_KEY and carries first-party caveats for the
payment id, payment hash, price, resource path and expiry. Tokens are single-use:
one settled Lightning payment unlocks exactly one request.
"""

from __future__ import annotations

import hashlib
import re
import time
import uuid
from dataclasses import dataclass, field
from typing import Callable

from pymacaroons import Macaroon, Verifier

from .catalog import EndpointSpec
from .config import Settings
from .errors import LightningError, RevenueStoreError
from .lightning import LightningBackend
from .revenue import RevenueTracker

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_ALLOWED_CAVEAT_KEYS = frozenset({"payment_id", "payment_hash", "amount_sats", "resource", "expires_at"})


@dataclass(frozen=True)
class PaymentChallenge:
    macaroon: str
    invoice: str
    payment_hash: str
    price_sats: int
    resource: str
    expires_at: int
    expires_in_seconds: int


@dataclass(frozen=True)
class PaymentVerification:
    valid: bool
    reason: str | None = None
    payment_id: str | None = None
    total_sats: int | None = None
    milestone_reached_now: bool = False
    payment_hash: str | None = None
    preimage: str | None = field(default=None, repr=False)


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
    def __init__(
        self,
        settings: Settings,
        backend: LightningBackend,
        revenue: RevenueTracker,
        now_fn: Callable[[], float] | None = None,
    ) -> None:
        self._settings = settings
        self._backend = backend
        self._revenue = revenue
        self._now = now_fn or time.time
        self._secret = settings.l402_secret_key.get_secret_value()

    @property
    def settings(self) -> Settings:
        return self._settings

    @property
    def backend(self) -> LightningBackend:
        return self._backend

    @property
    def revenue(self) -> RevenueTracker:
        return self._revenue

    async def create_challenge(self, spec: EndpointSpec) -> PaymentChallenge:
        now = int(self._now())
        requested_expiry = now + int(self._settings.invoice_expiry_seconds)
        memo = f"{self._settings.app_name}: {spec.name} ({spec.price_sats} sats)"
        invoice = await self._backend.create_invoice(
            amount_sats=spec.price_sats,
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

        payment_id = uuid.uuid4().hex
        macaroon = Macaroon(
            location=self._settings.public_base_url,
            identifier=f"l402:{payment_id}",
            key=self._secret,
        )
        caveats = {
            "payment_id": payment_id,
            "payment_hash": payment_hash,
            "amount_sats": str(spec.price_sats),
            "resource": spec.path,
            "expires_at": str(expires_at),
        }
        for key, value in caveats.items():
            macaroon.add_first_party_caveat(f"{key}={value}")

        return PaymentChallenge(
            macaroon=macaroon.serialize(),
            invoice=invoice.invoice.strip(),
            payment_hash=payment_hash,
            price_sats=spec.price_sats,
            resource=spec.path,
            expires_at=expires_at,
            expires_in_seconds=max(1, expires_at - now),
        )

    @staticmethod
    def _invalid(reason: str) -> PaymentVerification:
        return PaymentVerification(valid=False, reason=reason)

    async def verify_authorization(
        self,
        authorization: str | None,
        spec: EndpointSpec,
        *,
        redeem: bool = True,
    ) -> PaymentVerification:
        """Validate an L402 Authorization header for one endpoint.

        With redeem=False only the macaroon, caveats, preimage hash, expiry and local
        replay state are checked; the payment is not settled against the backend and
        not recorded. The caller can then validate the request input and call
        redeem_authorization() to consume the token and book the revenue.

        Raises LightningError when the backend is unavailable or returns malformed data,
        and RevenueStoreError when a verified payment cannot be persisted.
        """
        if not authorization or not authorization.strip():
            return self._invalid("missing_authorization")
        scheme, separator, credentials = authorization.strip().partition(" ")
        if not separator or scheme.upper() not in ("L402", "LSAT"):
            return self._invalid("malformed_authorization")
        credentials = credentials.strip()
        if ":" not in credentials:
            return self._invalid("malformed_authorization")
        macaroon_token, preimage_raw = credentials.rsplit(":", 1)
        if not macaroon_token or not preimage_raw:
            return self._invalid("malformed_authorization")

        try:
            preimage = _normalize_preimage(preimage_raw)
        except ValueError:
            return self._invalid("invalid_preimage")

        try:
            macaroon = Macaroon.deserialize(macaroon_token)
        except Exception:
            return self._invalid("invalid_macaroon")

        def allow_known_caveat(predicate: str) -> bool:
            if "=" not in predicate:
                return False
            key = predicate.split("=", 1)[0]
            return key in _ALLOWED_CAVEAT_KEYS

        try:
            verifier = Verifier()
            verifier.satisfy_general(allow_known_caveat)
            if not verifier.verify(macaroon, self._secret):
                return self._invalid("invalid_macaroon")
        except Exception:
            return self._invalid("invalid_macaroon")

        caveats: dict[str, str] = {}
        for caveat in macaroon.caveats:
            caveat_id = getattr(caveat, "caveat_id", None)
            if not isinstance(caveat_id, str) or "=" not in caveat_id:
                return self._invalid("invalid_macaroon")
            # Third-party caveats carry a location or verification id and are never issued by this API.
            if getattr(caveat, "location", None) is not None or getattr(caveat, "vid", None) is not None:
                return self._invalid("invalid_macaroon")
            key, value = caveat_id.split("=", 1)
            if key not in _ALLOWED_CAVEAT_KEYS or key in caveats:
                return self._invalid("invalid_macaroon")
            caveats[key] = value
        if set(caveats) != _ALLOWED_CAVEAT_KEYS:
            return self._invalid("invalid_macaroon")

        identifier = macaroon.identifier
        if isinstance(identifier, bytes):
            identifier = identifier.decode("utf-8", errors="replace")
        payment_id = caveats["payment_id"]
        if identifier != f"l402:{payment_id}":
            return self._invalid("invalid_macaroon")

        if caveats["resource"] != spec.path:
            return self._invalid("token_wrong_resource")
        try:
            token_amount = int(caveats["amount_sats"])
            expires_at = int(caveats["expires_at"])
        except ValueError:
            return self._invalid("invalid_macaroon")
        if token_amount != spec.price_sats:
            return self._invalid("token_wrong_price")
        if int(self._now()) > expires_at:
            return self._invalid("token_expired")

        payment_hash = caveats["payment_hash"]
        if not _HEX64_RE.fullmatch(payment_hash):
            return self._invalid("invalid_macaroon")
        try:
            calculated_hash = hashlib.sha256(bytes.fromhex(preimage)).hexdigest()
        except ValueError:
            return self._invalid("invalid_preimage")
        if calculated_hash != payment_hash:
            return self._invalid("invalid_preimage")

        # Fast replay check before contacting the Lightning backend.
        if self._revenue.is_consumed(payment_id):
            return self._invalid("token_already_used")

        pending = PaymentVerification(
            valid=True,
            payment_id=payment_id,
            payment_hash=payment_hash,
            preimage=preimage,
        )
        if not redeem:
            return pending
        return await self.redeem_authorization(pending, spec)

    async def redeem_authorization(self, verification: PaymentVerification, spec: EndpointSpec) -> PaymentVerification:
        """Settle a pre-validated payment with the backend and consume the token once.

        Raises LightningError when the backend is unavailable or returns malformed data,
        and RevenueStoreError when a verified payment cannot be persisted.
        """
        payment_id = verification.payment_id
        payment_hash = verification.payment_hash
        preimage = verification.preimage
        if not verification.valid or not payment_id or not payment_hash or not preimage:
            return self._invalid("invalid_macaroon")
        if self._revenue.is_consumed(payment_id):
            return self._invalid("token_already_used")

        status = await self._backend.get_payment_status(payment_hash)
        if not status.paid:
            return self._invalid("payment_not_settled")
        if status.preimage:
            try:
                backend_preimage = _normalize_preimage(status.preimage)
            except ValueError as exc:
                raise LightningError("Lightning backend returned an invalid preimage.") from exc
            if backend_preimage != preimage:
                return self._invalid("invalid_preimage")

        # Atomic replay protection and durable revenue logging.
        result = await self._revenue.record_payment(
            payment_id=payment_id,
            payment_hash=payment_hash,
            endpoint=spec.path,
            amount_sats=spec.price_sats,
            provider=self._backend.provider_name,
        )
        if not result.recorded:
            return self._invalid("token_already_used")

        return PaymentVerification(
            valid=True,
            payment_id=payment_id,
            payment_hash=payment_hash,
            total_sats=result.total_sats,
            milestone_reached_now=result.milestone_reached_now,
        )

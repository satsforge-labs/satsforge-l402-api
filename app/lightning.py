"""Lightning backends for L402 invoice creation and settlement checks.

Supported modes:
- demo: fixed test preimage, no real sats (DEMO_MODE=true)
- lnbits: LNbits REST API with an invoice/read-only API key
- alby_nwc: Nostr Wallet Connect (NIP-47) via the official nostr-sdk bindings
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import importlib
import logging
import re
import time
import uuid
from dataclasses import dataclass
from typing import Any, Callable, Protocol, runtime_checkable

import httpx

from .bounded_json import BoundedJSONError, loads_bounded
from .config import Settings
from .errors import LightningCircuitOpenError, LightningError, LightningTimeoutError

logger = logging.getLogger(__name__)

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
FALLBACK_INVOICE_BUDGET_SECONDS = 20.0


@dataclass(frozen=True)
class Invoice:
    payment_hash: str
    invoice: str
    expires_at: int | None = None
    provider: str = ""


@dataclass(frozen=True)
class PaymentStatus:
    paid: bool
    preimage: str | None = None


@runtime_checkable
class LightningBackend(Protocol):
    provider_name: str

    async def create_invoice(self, *, amount_sats: int, memo: str, expiry_seconds: int) -> Invoice:
        ...

    async def get_payment_status(self, payment_hash: str) -> PaymentStatus:
        ...

    async def close(self) -> None:
        ...


def _require_hash(value: Any, source: str) -> str:
    if not isinstance(value, str) or not _HEX64_RE.fullmatch(value.strip().lower()):
        raise LightningError(f"{source} did not return a valid 64-character hex payment hash.")
    return value.strip().lower()


def _optional_preimage(value: Any, source: str) -> str | None:
    if value is None or value == "":
        return None
    if not isinstance(value, str) or not _HEX64_RE.fullmatch(value.strip().lower()):
        raise LightningError(f"{source} returned an invalid payment preimage.")
    return value.strip().lower()


class DemoBackend:
    """Deterministic demo backend. Every challenge can be paid with the fixed demo preimage."""

    provider_name = "demo"

    def __init__(self, preimage_hex: str) -> None:
        preimage = preimage_hex.strip().lower()
        if not _HEX64_RE.fullmatch(preimage):
            raise ValueError("DEMO_PREIMAGE must be 64 hex characters.")
        self._preimage = preimage
        self._payment_hash = hashlib.sha256(bytes.fromhex(preimage)).hexdigest()

    async def create_invoice(self, *, amount_sats: int, memo: str, expiry_seconds: int) -> Invoice:
        # The invoice is intentionally not a payable BOLT-11 string: demo sats have no value.
        return Invoice(
            payment_hash=self._payment_hash,
            invoice=f"demo-invoice-{amount_sats}sats-{uuid.uuid4().hex[:16]}",
            expires_at=None,
            provider=self.provider_name,
        )

    async def get_payment_status(self, payment_hash: str) -> PaymentStatus:
        candidate = payment_hash.strip().lower() if isinstance(payment_hash, str) else ""
        if hmac.compare_digest(candidate.encode("utf-8"), self._payment_hash.encode("ascii")):
            return PaymentStatus(paid=True, preimage=self._preimage)
        return PaymentStatus(paid=False, preimage=None)

    async def close(self) -> None:
        return None


class LnbitsBackend:
    """LNbits REST API backend (invoice key only; never needs an admin key)."""

    provider_name = "lnbits"

    def __init__(
        self,
        base_url: str,
        invoice_key: str,
        *,
        client: httpx.AsyncClient | None = None,
        timeout_seconds: float = 15.0,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._invoice_key = invoice_key
        self._owns_client = client is None
        self._client = client or httpx.AsyncClient(
            timeout=httpx.Timeout(timeout_seconds, connect=5.0),
            follow_redirects=False,
            trust_env=False,
        )

    def _headers(self) -> dict[str, str]:
        return {
            "X-Api-Key": self._invoice_key,
            "Accept": "application/json",
            "Content-Type": "application/json",
        }

    async def create_invoice(self, *, amount_sats: int, memo: str, expiry_seconds: int) -> Invoice:
        url = f"{self._base_url}/api/v1/payments"
        payload = {"out": False, "amount": int(amount_sats), "memo": memo, "expiry": int(expiry_seconds)}
        try:
            response = await self._client.post(url, json=payload, headers=self._headers())
        except httpx.HTTPError as exc:
            raise LightningError(
                "LNbits invoice request failed: network error.", status_code=503
            ) from exc
        if response.status_code not in (200, 201):
            retry_after = 5
            try:
                parsed_retry = int(float(response.headers.get("retry-after", "5")))
                retry_after = min(300, max(1, parsed_retry))
            except (TypeError, ValueError):
                pass
            if response.status_code == 429:
                raise LightningError(
                    "LNbits invoice creation was rate-limited (HTTP 429).",
                    reason="lightning_rate_limited",
                    retry_after_seconds=retry_after,
                    status_code=429,
                )
            if response.status_code >= 500 or response.status_code == 503:
                raise LightningError(
                    f"LNbits invoice creation is unavailable (HTTP {response.status_code}).",
                    reason="lightning_unavailable",
                    retry_after_seconds=retry_after,
                    status_code=response.status_code,
                )
            raise LightningError(
                f"LNbits invoice creation failed with HTTP {response.status_code}.",
                status_code=response.status_code,
            )
        try:
            data = loads_bounded(response.content, max_bytes=262_144, max_depth=32)
        except (BoundedJSONError, ValueError) as exc:
            raise LightningError("LNbits returned a non-JSON invoice response.") from exc
        if not isinstance(data, dict):
            raise LightningError("LNbits returned an unexpected invoice response.")
        payment_hash = _require_hash(data.get("payment_hash") or data.get("checking_id"), "LNbits")
        invoice = data.get("payment_request") or data.get("bolt11")
        if not isinstance(invoice, str) or not invoice.strip():
            raise LightningError("LNbits did not return a BOLT-11 payment request.")
        expires_at: int | None = None
        raw_expiry = data.get("expires_at")
        if isinstance(raw_expiry, (int, float)) and not isinstance(raw_expiry, bool) and raw_expiry > 0:
            expires_at = int(raw_expiry)
        return Invoice(
            payment_hash=payment_hash,
            invoice=invoice.strip(),
            expires_at=expires_at,
            provider=self.provider_name,
        )

    async def get_payment_status(self, payment_hash: str) -> PaymentStatus:
        normalized = _require_hash(payment_hash, "LNbits")
        url = f"{self._base_url}/api/v1/payments/{normalized}"
        try:
            response = await self._client.get(url, headers=self._headers())
        except httpx.HTTPError as exc:
            raise LightningError("LNbits payment lookup failed: network error.") from exc
        if response.status_code != 200:
            raise LightningError(f"LNbits payment lookup failed with HTTP {response.status_code}.")
        try:
            data = loads_bounded(response.content, max_bytes=262_144, max_depth=32)
        except (BoundedJSONError, ValueError) as exc:
            raise LightningError("LNbits returned a non-JSON payment response.") from exc
        if not isinstance(data, dict):
            raise LightningError("LNbits returned an unexpected payment response.")
        paid = data.get("paid") is True
        raw_preimage = data.get("preimage")
        if not raw_preimage and isinstance(data.get("details"), dict):
            raw_preimage = data["details"].get("preimage")
        preimage = _optional_preimage(raw_preimage, "LNbits") if raw_preimage else None
        return PaymentStatus(paid=paid, preimage=preimage)

    async def close(self) -> None:
        if self._owns_client:
            await self._client.aclose()


class AlbyNwcBackend:
    """Nostr Wallet Connect (NIP-47) backend compatible with Alby Hub, Alby and other NWC wallets."""

    provider_name = "alby_nwc"

    def __init__(
        self,
        nwc_url: str,
        *,
        sdk: Any | None = None,
        timeout_seconds: float = 10.0,
        max_concurrent_invoices: int = 2,
        circuit_failure_threshold: int = 3,
        circuit_cooldown_seconds: float = 60.0,
        clock: Callable[[], float] | None = None,
        alert_callback: Callable[[str, str, dict[str, Any]], Any] | None = None,
    ) -> None:
        if sdk is None:
            try:
                sdk = importlib.import_module("nostr_sdk")
            except ImportError as exc:  # pragma: no cover - dependency is pinned in requirements.txt
                raise LightningError("The nostr-sdk package is required for LIGHTNING_PROVIDER=alby_nwc.") from exc
        timeout = float(timeout_seconds)
        if timeout <= 0:
            raise ValueError("NWC timeout must be a positive number of seconds.")
        self._timeout_seconds = timeout
        self._sdk = sdk
        self._invoice_semaphore = asyncio.Semaphore(max(1, int(max_concurrent_invoices)))
        # In-flight NWC calls share one WebSocket client. A timed-out call only
        # shuts the client down when no other call is still using it.
        self._active_operations = 0
        self._circuit_threshold = max(1, int(circuit_failure_threshold))
        self._circuit_cooldown = float(circuit_cooldown_seconds)
        self._clock = clock or time.monotonic
        self._consecutive_create_failures = 0
        self._circuit_open_until = 0.0
        self._alert_callback = alert_callback
        try:
            uri = sdk.NostrWalletConnectUri.parse(nwc_url)
            self._nwc = sdk.NostrWalletConnectBuilder(uri).build()
        except Exception as exc:
            raise ValueError("ALBY_NWC_URL is not a valid Nostr Wallet Connect connection string.") from exc

    async def _shutdown_client(self) -> None:
        """Close open Nostr WebSocket connections without blocking the caller."""
        try:
            client = self._nwc.client()
            await asyncio.wait_for(client.shutdown(), timeout=2.0)
        except Exception:  # pragma: no cover - best-effort shutdown of relay connections
            logger.debug("NWC client shutdown raised an exception.", exc_info=True)

    def _begin_nwc_operation(self) -> None:
        self._active_operations += 1

    def _end_nwc_operation(self) -> None:
        self._active_operations = max(0, self._active_operations - 1)

    async def _shutdown_client_if_idle(self) -> None:
        if self._active_operations == 0:
            await self._shutdown_client()
        else:
            logger.info(
                "NWC timeout ignored for client shutdown: %d operation(s) still active.",
                self._active_operations,
            )

    def set_alert_callback(self, callback: Callable[[str, str, dict[str, Any]], Any] | None) -> None:
        self._alert_callback = callback

    def _record_create_failure(self) -> None:
        self._consecutive_create_failures += 1
        if self._consecutive_create_failures >= self._circuit_threshold:
            was_open = self._circuit_open_until > self._clock()
            self._circuit_open_until = self._clock() + self._circuit_cooldown
            logger.warning(
                "NWC circuit breaker opened for %.0f seconds after %d consecutive make_invoice failures.",
                self._circuit_cooldown,
                self._consecutive_create_failures,
            )
            if not was_open and self._alert_callback is not None:
                try:
                    self._alert_callback(
                        "nwc_circuit_open",
                        "The NWC circuit breaker opened after consecutive make_invoice failures.",
                        {
                            "provider": "alby_nwc",
                            "failures": self._consecutive_create_failures,
                            "cooldown_seconds": int(self._circuit_cooldown),
                        },
                    )
                except Exception:
                    logger.debug("NWC circuit alert callback failed.", exc_info=True)

    def _record_create_success(self) -> None:
        self._consecutive_create_failures = 0
        self._circuit_open_until = 0.0

    async def create_invoice(self, *, amount_sats: int, memo: str, expiry_seconds: int) -> Invoice:
        if self._clock() < self._circuit_open_until:
            raise LightningCircuitOpenError()
        request = self._sdk.MakeInvoiceRequest(
            amount=int(amount_sats) * 1000,  # NIP-47 uses millisatoshis
            description=memo,
            description_hash=None,
            expiry=int(expiry_seconds),
        )
        try:
            await asyncio.wait_for(
                self._invoice_semaphore.acquire(), timeout=self._timeout_seconds
            )
            try:
                self._begin_nwc_operation()
                try:
                    result = await asyncio.wait_for(
                        self._nwc.make_invoice(request), timeout=self._timeout_seconds
                    )
                finally:
                    self._end_nwc_operation()
            finally:
                self._invoice_semaphore.release()
            payment_hash = _require_hash(getattr(result, "payment_hash", None), "NWC wallet")
            invoice = getattr(result, "invoice", None)
            if not isinstance(invoice, str) or not invoice.strip():
                raise LightningError("NWC wallet did not return a BOLT-11 invoice.")
            expires_at: int | None = None
            raw_expiry = getattr(result, "expires_at", None)
            if raw_expiry is not None:
                try:
                    expires_at = int(raw_expiry.as_secs()) if hasattr(raw_expiry, "as_secs") else int(raw_expiry)
                except (TypeError, ValueError):
                    expires_at = None
            invoice_obj = Invoice(
                payment_hash=payment_hash,
                invoice=invoice.strip(),
                expires_at=expires_at,
                provider=self.provider_name,
            )
        except LightningError:
            self._record_create_failure()
            raise
        except asyncio.TimeoutError as exc:
            self._record_create_failure()
            await self._shutdown_client_if_idle()
            logger.warning("NWC make_invoice timed out after %.1f seconds.", self._timeout_seconds)
            raise LightningTimeoutError("The Lightning wallet did not answer in time.") from exc
        except Exception as exc:
            self._record_create_failure()
            raise LightningError(f"NWC make_invoice failed: {type(exc).__name__}.") from exc
        self._record_create_success()
        return invoice_obj

    async def get_payment_status(self, payment_hash: str) -> PaymentStatus:
        normalized = _require_hash(payment_hash, "NWC wallet")
        request = self._sdk.LookupInvoiceRequest(payment_hash=normalized, invoice=None)
        timeout_exc: asyncio.TimeoutError | None = None
        failure_exc: Exception | None = None
        result: Any = None
        self._begin_nwc_operation()
        try:
            result = await asyncio.wait_for(self._nwc.lookup_invoice(request), timeout=self._timeout_seconds)
        except asyncio.TimeoutError as exc:
            timeout_exc = exc
        except Exception as exc:
            failure_exc = exc
        finally:
            self._end_nwc_operation()
        if timeout_exc is not None:
            await self._shutdown_client_if_idle()
            logger.warning("NWC lookup_invoice timed out after %.1f seconds.", self._timeout_seconds)
            raise LightningTimeoutError("The Lightning wallet did not answer in time.") from timeout_exc
        if failure_exc is not None:
            raise LightningError(f"NWC lookup_invoice failed: {type(failure_exc).__name__}.") from failure_exc
        state = getattr(result, "state", None)
        state_name = getattr(state, "name", None) or str(state)
        paid = str(state_name).split(".")[-1].upper() == "SETTLED"
        preimage = _optional_preimage(getattr(result, "preimage", None), "NWC wallet") if getattr(result, "preimage", None) else None
        return PaymentStatus(paid=paid, preimage=preimage)

    async def close(self) -> None:
        await self._shutdown_client()


class FallbackLightningBackend:
    """Use an optional LNbits provider as backup for an Alby NWC primary backend."""

    def __init__(self, primary: LightningBackend, backup: LightningBackend) -> None:
        self._primary = primary
        self._backup = backup
        self.provider_name = primary.provider_name

    @staticmethod
    def _label_invoice(invoice: Invoice, fallback_label: str) -> Invoice:
        label = invoice.provider or fallback_label
        if invoice.provider == label:
            return invoice
        return Invoice(
            payment_hash=invoice.payment_hash,
            invoice=invoice.invoice,
            expires_at=invoice.expires_at,
            provider=label,
        )

    async def create_invoice(self, *, amount_sats: int, memo: str, expiry_seconds: int) -> Invoice:
        try:
            async with asyncio.timeout(FALLBACK_INVOICE_BUDGET_SECONDS):
                try:
                    primary_invoice = await self._primary.create_invoice(
                        amount_sats=amount_sats, memo=memo, expiry_seconds=expiry_seconds
                    )
                    return self._label_invoice(
                        primary_invoice, getattr(self._primary, "provider_name", "alby_nwc")
                    )
                except LightningError as primary_error:
                    try:
                        backup_invoice = await self._backup.create_invoice(
                            amount_sats=amount_sats, memo=memo, expiry_seconds=expiry_seconds
                        )
                    except LightningError:
                        raise primary_error
                    logger.warning("Primary Lightning backend failed; invoice created by LNbits backup.")
                    return self._label_invoice(
                        backup_invoice, getattr(self._backup, "provider_name", "lnbits")
                    )
        except TimeoutError as exc:
            raise LightningTimeoutError(
                "Lightning invoice creation exceeded its total time budget."
            ) from exc

    async def get_payment_status(self, payment_hash: str) -> PaymentStatus:
        try:
            primary_status = await self._primary.get_payment_status(payment_hash)
        except LightningError:
            return await self._backup.get_payment_status(payment_hash)
        if primary_status.paid:
            return primary_status
        # An invoice created by the backup must still settle after a process restart,
        # so check the backup whenever the primary reports an unknown/unpaid hash.
        try:
            backup_status = await self._backup.get_payment_status(payment_hash)
        except LightningError:
            logger.warning("Backup Lightning status check failed; returning primary status.")
            return primary_status
        if backup_status.paid:
            return backup_status
        return primary_status

    async def close(self) -> None:
        for backend in (self._primary, self._backup):
            try:
                await backend.close()
            except Exception:
                logger.debug("Lightning backend close failed.", exc_info=True)


def create_lightning_backend(
    settings: Settings,
    *,
    alert_callback: Callable[[str, str, dict[str, Any]], Any] | None = None,
) -> LightningBackend:
    """Create the backend selected by the settings."""
    if settings.demo_mode:
        return DemoBackend(settings.demo_preimage.get_secret_value())
    if settings.lightning_provider == "lnbits":
        return LnbitsBackend(
            settings.lnbits_url,
            settings.resolved_lnbits_key,
        )
    if settings.lightning_provider == "alby_nwc":
        primary = AlbyNwcBackend(
            settings.alby_nwc_url.get_secret_value().strip(),
            timeout_seconds=settings.nwc_timeout_seconds,
            max_concurrent_invoices=settings.invoice_concurrency,
            alert_callback=alert_callback,
        )
        if settings.lnbits_url.strip() and settings.resolved_lnbits_key:
            backup = LnbitsBackend(settings.lnbits_url, settings.resolved_lnbits_key)
            return FallbackLightningBackend(primary, backup)
        return primary
    raise ValueError(f"Unsupported LIGHTNING_PROVIDER: {settings.lightning_provider!r}")

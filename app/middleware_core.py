"""L402 middleware core: request routing, paid guards, challenges and receipts."""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import secrets
from pymacaroons import Macaroon
from starlette.datastructures import Headers
from .a2a import A2A_PATHS
from .catalog import (
    ATTESTATION_DIFF_PATH,
    ENDPOINTS_BY_PATH,
    FACT_VERIFY_PATH,
    PRICE_WATCH_PATH,
    TABLE_EXTRACT_PATH,
    TOPUP_PATH,
    TOPUP_SPEC,
)
from .errors import LightningError, StateStoreError
from .eur import DEFAULT_FALLBACK_BTC_USD_RATE
from .http_guards import _send_json, get_client_ip
from .l402 import PaymentChallenge, build_www_authenticate
from .lightning import FallbackLightningBackend
from .marketplace import (
    MARKETPLACE_REGISTER_PATH,
    MARKETPLACE_REGISTER_SPEC,
    MARKETPLACE_SLUG_RE,
    marketplace_call_spec,
    marketplace_slug_from_path,
)
from .middleware_helpers import (
    _registrable_domain,
    _service_unavailable,
    _target_domain,
    build_payment_required_body,
    logger,
)
from .receipts import ReceiptService, build_receipt
from .semantic_diff import canonicalize_diff_markdown
from .x402 import X402QuoteService, build_x402_accepts, x402_enabled


_IDEMPOTENCY_KEY_RE = re.compile(r"[A-Za-z0-9._:-]{1,128}")


class CoreMixin:
    """HTTP 402 / L402 paywall with a free tier, single-use tokens and prepaid credit.

    Billing rules:
    - Free tier: the first ``FREE_CALLS_PER_WINDOW`` accepted calls per client network (IPv4 /24, IPv6 /48) in the
      rolling window are free. Invalid input is rejected before reservation; once accepted, the slot is committed
      before the upstream fetch so failed or hostile upstream responses still consume quota.
    - Single-use token: reserved while the request runs and marked spent only when the
      response is HTTP 2xx. A failed upstream fetch leaves the token unused.
    - Prepaid macaroon: the endpoint price is held during the request and deducted only
      when the response is HTTP 2xx. A failed upstream fetch leaves the balance untouched.
    """

    def __init__(
        self,
        app: Any,
        *,
        service: L402Service,
        store: StateStore,
        converter: SatsEurConverter,
        receipts: ReceiptService | None = None,
        usd_converter: Any | None = None,
        fetcher: Any | None = None,
    ) -> None:
        self.app = app
        self._service = service
        self._store = store
        self._converter = converter
        self._usd_converter = usd_converter
        self._fetcher = fetcher
        self._receipts = receipts or ReceiptService(self._service.settings)
        self._x402_quotes = X402QuoteService(self._service.settings, now_fn=self._service.now)
        # All invoice coalescing, token reservations and prepaid holds live in SQLite,
        # so multiple API workers and replicas coordinate without in-process state.

    # ------------------------------------------------------------------
    # Small helpers
    # ------------------------------------------------------------------

    async def _send_unavailable(
        self,
        scope: dict[str, Any],
        receive: Any,
        send: Any,
        error: str,
        message: str,
        *,
        reason: str | None = None,
        retry_after: int = 5,
    ) -> None:
        retry = max(1, int(retry_after))
        payload = _service_unavailable(error, message)
        payload["retry_after_seconds"] = retry
        if reason:
            payload["reason"] = reason
        await _send_json(
            scope,
            receive,
            send,
            503,
            payload,
            headers={"Retry-After": str(retry), "Cache-Control": "no-store"},
        )

    async def _send_unauthorized(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        """One uniform 401 body for every L402 authentication failure."""
        scope["l402_auth"] = "invalid"
        scope["l402_context"] = "invalid_credentials"
        await _send_json(
            scope,
            receive,
            send,
            401,
            {"error": "unauthorized", "message": "Invalid or expired L402 credentials."},
            headers={"WWW-Authenticate": "L402", "Cache-Control": "no-store"},
        )

    @staticmethod
    def _lightning_failure_reason(exc: LightningError) -> str | None:
        reason = getattr(exc, "reason", None)
        return reason if reason in (
            "lightning_backend_timeout",
            "lightning_circuit_open",
            "lightning_rate_limited",
        ) else None

    @staticmethod
    def _x402_fail_open_eligible(exc: LightningError) -> bool:
        status_code = getattr(exc, "status_code", None)
        if status_code in (429, 503):
            return True
        reason = str(getattr(exc, "reason", "") or "")
        return reason in (
            "lightning_unavailable",
            "lightning_rate_limited",
            "lightning_backend_timeout",
            "lightning_circuit_open",
        )

    async def _send_x402_checkout_fallback(
        self,
        scope: dict[str, Any],
        receive: Any,
        send: Any,
        *,
        spec: EndpointSpec,
        amount_sats: int,
        error: LightningError,
    ) -> bool:
        """Offer the x402 USDC rail when Lightning invoice creation is down."""
        settings = self._service.settings
        if not x402_enabled(settings) or not self._x402_fail_open_eligible(error):
            return False
        is_prepaid = spec.kind == "prepaid"
        price_sats = int(amount_sats or 0) if is_prepaid else int(spec.price_sats)
        resource = TOPUP_PATH if is_prepaid else spec.path
        accepts = build_x402_accepts(
            settings,
            resource=resource,
            price_sats=price_sats,
            btc_usd_rate=await self._usd_rate(),
            description=f"{spec.name} via USDC on Base",
            quote_service=self._x402_quotes,
        )
        if not accepts:
            return False
        quote = str(accepts[0].get("extra", {}).get("quote") or "")
        headers = {
            "Cache-Control": "no-store",
            "X-L402-Price-Sats": str(price_sats),
            "X-L402-Pricing-Sats": str(price_sats),
            "X-L402-Topup-Url": f"{settings.public_base_url}{TOPUP_PATH}",
            "X-L402-App-Url": f"{settings.public_base_url}/app",
        }
        if quote:
            headers["X-X402-Quote"] = quote
        upstream_reason = str(getattr(error, "reason", "") or "lightning_unavailable")
        payload: dict[str, Any] = {
            "error": "payment_required",
            "reason": "lightning_unavailable",
            "message": (
                "Lightning invoice creation is temporarily unavailable. "
                "Pay with USDC on Base via x402 instead."
            ),
            "endpoint": spec.path,
            "method": spec.method,
            "price_sats": price_sats,
            "currency": "sat",
            "payment_rail": "x402_base_usdc",
            "lightning_status": "unavailable",
            "lightning_failure_reason": upstream_reason,
            "accepts": accepts,
            "x402": {
                "x402Version": 1,
                "accepts": accepts,
                "x402_quote": quote,
            },
            "x402_quote": quote,
            "quote": quote,
        }
        await self._record_metric_safely("challenge_402", spec.path)
        await _send_json(scope, receive, send, 402, payload, headers=headers)
        return True

    async def _send_paid_guard_rejection(
        self,
        scope: dict[str, Any],
        receive: Any,
        send: Any,
        error: str,
        retry_after: int,
    ) -> None:
        retry = max(1, int(retry_after))
        if error == "paid_web_search_cap_reached":
            payload = {
                "error": "paid_web_search_cap_reached",
                "message": "The daily paid web-search cap is reached. Retry after the window resets.",
                "retry_after_seconds": retry,
            }
        else:
            payload = {
                "error": "paid_domain_rate_limited",
                "message": "This target domain reached its hourly paid-call limit. Retry later.",
                "retry_after_seconds": retry,
            }
        await _send_json(
            scope,
            receive,
            send,
            429,
            payload,
            headers={"Retry-After": str(retry), "Cache-Control": "no-store"},
        )

    async def _reserve_paid_cost_guards(
        self,
        scope: dict[str, Any],
        receive: Any,
        send: Any,
        spec: EndpointSpec,
        body: bytes,
        *,
        token_id: str | None,
    ) -> tuple[bool, str | None]:
        """Atomically reserve paid quota before a paid call or invoice precheck."""
        settings = self._service.settings
        domain = _registrable_domain(_target_domain(spec, body))
        is_search = spec.path == "/v1/web-search"
        reservation_id = secrets.token_hex(16)
        try:
            result = await asyncio.to_thread(
                self._store.reserve_paid_quota,
                reservation_id=reservation_id,
                token_id=token_id,
                target_domain=domain,
                domain_limit=settings.paid_per_domain_hourly_limit,
                domain_global_limit=settings.paid_domain_global_hourly_limit,
                search_cap=settings.paid_web_search_daily_cap,
                is_search=is_search,
            )
        except StateStoreError as exc:
            logger.error("State store error on %s: %s", spec.path, exc)
            await self._send_unavailable(
                scope,
                receive,
                send,
                "state_store_unavailable",
                "The rate-limit state could not be updated. Try again shortly.",
            )
            return False, None
        if not result.allowed:
            await self._send_paid_guard_rejection(
                scope,
                receive,
                send,
                str(result.error or "paid_domain_rate_limited"),
                result.retry_after,
            )
            return False, None
        return True, result.reservation_id or reservation_id

    async def _enforce_paid_cost_guards(
        self,
        scope: dict[str, Any],
        receive: Any,
        send: Any,
        spec: EndpointSpec,
        body: bytes,
        *,
        token_id: str | None = None,
    ) -> bool:
        """Atomic pending-reservation precheck for paths that issue a new challenge."""
        allowed, reservation_id = await self._reserve_paid_cost_guards(
            scope, receive, send, spec, body, token_id=token_id
        )
        if allowed and reservation_id:
            await self._release_paid_quota_safely(reservation_id)
        return allowed

    async def _release_paid_quota_safely(self, reservation_id: str | None) -> None:
        if not reservation_id:
            return
        try:
            await asyncio.to_thread(self._store.release_paid_quota, reservation_id)
        except StateStoreError as exc:
            logger.warning("Could not release the paid quota reservation: %s", exc)

    async def _rollback_paid_quota_safely(self, reservation_id: str | None) -> None:
        if not reservation_id:
            return
        try:
            await asyncio.to_thread(self._store.rollback_paid_quota, reservation_id)
        except StateStoreError as exc:
            logger.error("Could not roll back the paid quota reservation: %s", exc)

    async def _reject_demo_token_in_live(
        self, scope: dict[str, Any], receive: Any, send: Any, payment_id: str
    ) -> bool:
        """Return True when a demo-provider token must be rejected in live mode."""
        if self._service.settings.demo_mode or not payment_id:
            return False
        try:
            is_demo = await asyncio.to_thread(
                self._store.token_uses_demo_provider, payment_id
            )
        except StateStoreError as exc:
            logger.error("State store error while checking the token provider: %s", exc)
            await self._send_unavailable(
                scope,
                receive,
                send,
                "state_store_unavailable",
                "The payment state could not be read. Try again shortly.",
            )
            return True
        if is_demo:
            await self._send_unauthorized(scope, receive, send)
            return True
        return False

    async def _release_token_safely(self, payment_id: str) -> None:
        try:
            await asyncio.to_thread(self._store.release_token, payment_id)
        except StateStoreError as exc:
            logger.warning("Could not release the token reservation: %s", exc)

    async def _release_free_safely(self, reservation_id: int) -> None:
        try:
            await asyncio.to_thread(self._store.release_free_call, reservation_id)
        except StateStoreError as exc:
            logger.warning("Could not release the free-call reservation: %s", exc)

    async def _release_prepaid_lock_safely(self, payment_id: str) -> None:
        try:
            await asyncio.to_thread(self._store.release_prepaid_lock, payment_id)
        except StateStoreError as exc:
            logger.warning("Could not release the prepaid activation lock: %s", exc)

    async def _release_prepaid_hold_safely(self, hold_id: str) -> None:
        try:
            await asyncio.to_thread(self._store.release_prepaid_hold, hold_id)
        except StateStoreError as exc:
            logger.warning("Could not release the prepaid hold: %s", exc)

    async def _delete_challenge_safely(self, payment_id: str | None) -> None:
        if not payment_id:
            return
        try:
            await asyncio.to_thread(self._store.delete_challenge, payment_id)
        except StateStoreError as exc:
            logger.warning("Could not delete the pending invoice slot: %s", exc)

    async def _send_invoice_limited(
        self, scope: dict[str, Any], receive: Any, send: Any, retry_after: int
    ) -> None:
        retry = max(1, int(retry_after))
        await _send_json(
            scope,
            receive,
            send,
            429,
            {
                "error": "invoice_rate_limited",
                "message": "Too many open or new Lightning invoices from this client network. Retry later.",
                "retry_after_seconds": retry,
            },
            headers={"Retry-After": str(retry), "Cache-Control": "no-store"},
        )

    def _build_receipt(
        self,
        *,
        endpoint: str,
        target_text: str,
        response_body: bytes,
        sats_charged: int,
        agent_npub: str = "",
        payer: str = "",
        canonical_sha256: str | None = None,
        chain_parent_id: str | None = None,
    ) -> tuple[dict[str, Any], str]:
        response_payload: Any = None
        try:
            parsed_body = json.loads(response_body.decode("utf-8"))
            if isinstance(parsed_body, dict):
                response_payload = parsed_body
        except (UnicodeError, ValueError, TypeError):
            response_payload = None
        if chain_parent_id is None and endpoint in (ATTESTATION_DIFF_PATH, PRICE_WATCH_PATH) and isinstance(response_payload, dict):
            att = response_payload.get("observation_attestation")
            if isinstance(att, dict):
                candidate = att.get("chain_parent_id")
                if isinstance(candidate, str) and re.fullmatch(r"[0-9a-f]{16}", candidate):
                    chain_parent_id = candidate
        if canonical_sha256 is None and isinstance(response_payload, dict):
            candidate_canonical = response_payload.get("canonical_sha256")
            if endpoint == ATTESTATION_DIFF_PATH:
                att = response_payload.get("observation_attestation")
                if isinstance(att, dict) and isinstance(att.get("canonical_sha256"), str):
                    candidate_canonical = att["canonical_sha256"]
            if isinstance(candidate_canonical, str) and re.fullmatch(r"[0-9a-f]{64}", candidate_canonical):
                canonical_sha256 = candidate_canonical
            elif endpoint == TABLE_EXTRACT_PATH and isinstance(response_payload.get("content_sha256"), str):
                canonical_sha256 = response_payload["content_sha256"]
            elif isinstance(response_payload.get("markdown"), str):
                canonical_sha256 = hashlib.sha256(
                    canonicalize_diff_markdown(
                        response_payload["markdown"], ignore_noise=True
                    ).encode("utf-8")
                ).hexdigest()
        observation_attestation = None
        if endpoint in (ATTESTATION_DIFF_PATH, FACT_VERIFY_PATH, PRICE_WATCH_PATH, TABLE_EXTRACT_PATH) and isinstance(response_payload, dict):
            candidate_content = (
                response_payload.get("current_sha256")
                if endpoint in (ATTESTATION_DIFF_PATH, PRICE_WATCH_PATH)
                else response_payload.get("content_sha256")
            )
            if endpoint == TABLE_EXTRACT_PATH:
                candidate_content = response_payload.get("content_sha256")
            candidate_fetched = response_payload.get("fetched_at_utc")
            if (
                isinstance(candidate_content, str)
                and re.fullmatch(r"[0-9a-f]{64}", candidate_content)
                and isinstance(candidate_fetched, str)
                and re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", candidate_fetched)
                and isinstance(canonical_sha256, str)
                and re.fullmatch(r"[0-9a-f]{64}", canonical_sha256)
            ):
                observation_attestation = self._receipts.sign_observation_attestation(
                    endpoint=endpoint,
                    target_text=target_text,
                    content_sha256=candidate_content,
                    canonical_sha256=canonical_sha256,
                    fetched_at_utc=candidate_fetched,
                    chain_parent_id=chain_parent_id,
                    subject_text=str(agent_npub or payer or ""),
                )
        return build_receipt(
            self._receipts,
            endpoint=endpoint,
            target_text=target_text,
            response_body=response_body,
            sats_charged=sats_charged,
            ts=self._service.now(),
            agent_npub=agent_npub,
            payer=payer,
            canonical_sha256=canonical_sha256,
            chain_parent_id=chain_parent_id,
            observation_attestation=observation_attestation,
        )

    @staticmethod
    def _payment_id_from_macaroon(macaroon: str) -> str:
        try:
            identifier = Macaroon.deserialize(macaroon).identifier
            if isinstance(identifier, bytes):
                identifier = identifier.decode("utf-8", errors="replace")
            return str(identifier).split(":", 1)[1]
        except Exception:
            return ""

    @staticmethod
    def _challenge_from_record(record: dict[str, Any], now_epoch: int) -> PaymentChallenge:
        kind = str(record.get("kind") or "single")
        expires_at = int(record["expires_at"])
        invoice_expires_at = int(record["invoice_expires_at"])
        return PaymentChallenge(
            macaroon=str(record["macaroon"]),
            invoice=str(record["invoice"]),
            payment_hash=str(record["payment_hash"]),
            price_sats=int(record["amount_sats"]),
            resource=str(record["endpoint"]),
            expires_at=expires_at,
            expires_in_seconds=max(1, expires_at - now_epoch),
            kind=kind,
            invoice_expires_at=invoice_expires_at,
            invoice_expires_in_seconds=max(1, invoice_expires_at - now_epoch),
            provider=str(record.get("provider") or ""),
        )

    async def _usd_rate(self) -> float:
        """Return the cached BTC/USD rate for x402 pricing and dry-run output."""
        converter = getattr(self, "_usd_converter", None)
        if converter is not None:
            try:
                rate = float(await converter.get_rate())
                if rate > 0:
                    return rate
            except Exception:  # pragma: no cover - defensive fallback
                pass
        return float(DEFAULT_FALLBACK_BTC_USD_RATE)

    async def _record_metric_safely(self, metric: str, endpoint: str) -> None:
        try:
            await asyncio.to_thread(self._store.record_metric, metric, endpoint)
        except StateStoreError as exc:
            logger.warning("Could not record the %s metric: %s", metric, exc)

    async def _issue_challenge(
        self,
        scope: dict[str, Any],
        receive: Any,
        send: Any,
        *,
        spec: EndpointSpec,
        reason: str,
        amount_sats: int | None = None,
        extra_headers: dict[str, str] | None = None,
        extra_body: dict[str, Any] | None = None,
        verified_token_id: str | None = None,
        reuse_challenge: PaymentChallenge | None = None,
    ) -> None:
        settings = self._service.settings
        raw_idem = Headers(scope=scope).get("idempotency-key")
        idempotency_key = (raw_idem or "").strip()
        if raw_idem is not None and (not idempotency_key or not _IDEMPOTENCY_KEY_RE.fullmatch(idempotency_key)):
            await _send_json(
                scope,
                receive,
                send,
                400,
                {
                    "error": "invalid_idempotency_key",
                    "message": "Idempotency-Key must be 1-128 letters, digits, '.', '_', ':' or '-'.",
                },
                headers={"Cache-Control": "no-store"},
            )
            return
        # Invoice reuse uses the exact client IP (IPv4 /32, IPv6 /64); the store keeps
        # the /24 and /48 network buckets for quota accounting.
        client_ip = get_client_ip(
            scope,
            settings.trust_proxy_headers,
            trusted_proxy_header=settings.trusted_proxy_header,
            trusted_proxy_hops=settings.trusted_proxy_hops,
            trusted_proxy_ips=settings.trusted_proxy_ips,
            trust_tailscale_proxy_hops=settings.trust_tailscale_proxy_hops,
            ipv6_prefix=64,
        )
        # Only a cryptographically verified token may claim paying network/token
        # reserve. Raw Authorization headers never feed the invoice quota bucket.
        token_id = (verified_token_id or "").strip() or None
        is_prepaid = spec.kind == "prepaid"
        amount = int(amount_sats or 0) if is_prepaid else spec.price_sats
        kind = "prepaid" if is_prepaid else "single"
        reused = reuse_challenge is not None
        challenge: PaymentChallenge | None = reuse_challenge
        pending_id: str | None = None
        quota_limits = {
            "max_open": settings.max_open_invoices_per_ip,
            "max_open_network": settings.max_open_invoices_per_network,
            "max_per_ip_hour": settings.max_invoices_per_ip_per_hour,
            "unpaid_max_open_network": settings.unpaid_max_open_invoices_per_network,
            "unpaid_max_per_hour": settings.unpaid_max_invoices_per_network_per_hour,
            "max_global_hour": settings.max_invoices_global_per_hour,
            "global_burst": settings.max_invoices_global_burst,
            "global_refill_per_hour": settings.max_invoices_global_per_hour,
            "max_open_prefix": settings.max_open_invoices_per_prefix,
            "max_prefix_per_hour": settings.max_invoices_per_prefix_per_hour,
            "paying_reserve_fraction": settings.invoice_paying_reserve_percent / 100.0,
            "token_id": token_id,
            "idempotency_key": idempotency_key,
            "checkout": is_prepaid,
        }
        loop = asyncio.get_running_loop()
        wait_deadline = loop.time() + 25.0
        try:
            while challenge is None and pending_id is None:
                slot = await asyncio.to_thread(
                    self._store.reserve_invoice_slot,
                    client_ip=client_ip,
                    endpoint=spec.path,
                    amount_sats=amount,
                    kind=kind,
                    exclude_demo=not settings.demo_mode,
                    **quota_limits,
                )
                if not slot.allowed:
                    await self._send_invoice_limited(scope, receive, send, slot.retry_after)
                    return
                if slot.challenge is not None:
                    challenge = self._challenge_from_record(slot.challenge, self._service.now())
                    reused = True
                    break
                if slot.pending_id is not None:
                    pending_id = slot.pending_id
                    break
                if slot.wait_pending:
                    # Another worker (in this or another process) owns the pending slot.
                    if loop.time() >= wait_deadline:
                        await self._send_unavailable(
                            scope,
                            receive,
                            send,
                            "invoice_in_progress",
                            "Another request is still creating this invoice. Try again shortly.",
                            retry_after=5,
                        )
                        return
                    await asyncio.sleep(0.1)
                    continue
                await self._send_unavailable(
                    scope,
                    receive,
                    send,
                    "invoice_slot_unavailable",
                    "The invoice slot could not be reserved. Try again shortly.",
                )
                return
        except StateStoreError as exc:
            logger.error("State store error on %s: %s", spec.path, exc)
            await self._send_unavailable(
                scope,
                receive,
                send,
                "state_store_unavailable",
                "The payment state could not be read. Try again shortly.",
            )
            return

        if challenge is None and pending_id is not None:
            lightning_error: LightningError | None = None
            try:
                if is_prepaid:
                    challenge = await self._service.create_topup_challenge(amount)
                else:
                    challenge = await self._service.create_challenge(spec)
                if not settings.demo_mode and str(challenge.provider or "").strip().lower() == "demo":
                    raise LightningError("Demo Lightning provider is disabled when DEMO_MODE=false.")
                payment_id = self._payment_id_from_macaroon(challenge.macaroon)
                try:
                    saved = await asyncio.to_thread(
                        self._store.save_challenge,
                        {
                            "payment_id": payment_id or f"unknown-{challenge.payment_hash}",
                            "client_ip": client_ip,
                            "endpoint": spec.path,
                            "amount_sats": amount,
                            "kind": kind,
                            "macaroon": challenge.macaroon,
                            "invoice": challenge.invoice,
                            "payment_hash": challenge.payment_hash,
                            "expires_at": challenge.expires_at,
                            "invoice_expires_at": challenge.invoice_expires_at or challenge.expires_at,
                            "provider": challenge.provider,
                            "idempotency_key": idempotency_key,
                        },
                        pending_id=pending_id,
                        **quota_limits,
                    )
                except StateStoreError as exc:
                    logger.warning("Could not persist the invoice challenge: %s", exc)
                    await self._delete_challenge_safely(pending_id)
                    await self._send_unavailable(
                        scope,
                        receive,
                        send,
                        "state_store_unavailable",
                        "The invoice challenge could not be recorded. Try again shortly.",
                    )
                    return
                if not saved:
                    # Never return HTTP 402 with an invoice that is not stored.
                    logger.warning("Invoice challenge was not stored for %s; quota full.", spec.path)
                    await self._delete_challenge_safely(pending_id)
                    await self._send_invoice_limited(scope, receive, send, 30)
                    return
                provider_label = (
                    str(challenge.provider or "").strip()
                    or str(getattr(self._service.backend, "provider_name", "") or "").strip()
                )
                if provider_label:
                    await self._record_metric_safely("provider_invoice", provider_label)
                    backend = self._service.backend
                    if isinstance(backend, FallbackLightningBackend) and provider_label != str(
                        getattr(backend, "provider_name", "") or ""
                    ):
                        await self._record_metric_safely("provider_fallback", provider_label)
                if is_prepaid:
                    await self._record_metric_safely("topup_invoice", TOPUP_PATH)
            except LightningError as exc:
                lightning_error = exc
            except BaseException:
                await self._delete_challenge_safely(pending_id)
                raise
            if lightning_error is not None:
                await self._delete_challenge_safely(pending_id)
                logger.error("Lightning invoice creation failed on %s: %s", spec.path, lightning_error)
                if await self._send_x402_checkout_fallback(
                    scope,
                    receive,
                    send,
                    spec=spec,
                    amount_sats=amount,
                    error=lightning_error,
                ):
                    return
                await self._send_unavailable(
                    scope,
                    receive,
                    send,
                    "lightning_unavailable",
                    "Could not create a Lightning invoice. Try again shortly.",
                    reason=self._lightning_failure_reason(lightning_error),
                    retry_after=getattr(lightning_error, "retry_after_seconds", None) or 5,
                )
                return
        if challenge is None:  # pragma: no cover - defensive
            await self._send_unavailable(
                scope,
                receive,
                send,
                "invoice_unavailable",
                "Could not prepare a Lightning invoice. Try again shortly.",
            )
            return
        await self._record_metric_safely("challenge_402", spec.path)

        scope["l402_auth"] = "none"
        scope["l402_context"] = f"challenge:{reason}"
        body = build_payment_required_body(challenge, spec, settings, reason, extra=extra_body)
        accepts = build_x402_accepts(
            settings,
            resource=TOPUP_PATH if is_prepaid else spec.path,
            price_sats=int(amount_sats or 0) if is_prepaid else spec.price_sats,
            btc_usd_rate=await self._usd_rate(),
            description=f"{spec.name} via USDC on Base",
            quote_service=self._x402_quotes,
        )
        if accepts:
            body["accepts"] = accepts
            body["x402"] = {"x402Version": 1, "accepts": accepts}
        if idempotency_key:
            headers_idempotent = {"Idempotency-Key": idempotency_key}
        else:
            headers_idempotent = {}
        logger.info(
            "HTTP 402 issued: endpoint=%s price_sats=%d reason=%s reused=%s",
            spec.path,
            challenge.price_sats,
            reason,
            reused,
        )
        headers = {
            "WWW-Authenticate": build_www_authenticate(challenge),
            "Cache-Control": "no-store",
            "X-L402-Price-Sats": str(challenge.price_sats),
            "X-L402-Pricing-Sats": str(challenge.price_sats),
            "X-L402-Topup-Url": f"{settings.public_base_url}{TOPUP_PATH}",
            "X-L402-App-Url": f"{settings.public_base_url}/app",
        }
        headers.update(headers_idempotent)
        if extra_headers:
            headers.update(extra_headers)
        await _send_json(scope, receive, send, 402, body, headers=headers)

    # ------------------------------------------------------------------
    # Entry point
    # ------------------------------------------------------------------

    async def _call_downstream_app(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        bridge = scope.get("a2a_endpoint_bridge")
        if bridge is not None:
            await bridge(scope, receive, send)
            return
        await self.app(scope, receive, send)

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        method = str(scope.get("method", "GET")).upper()
        path = str(scope.get("path", ""))
        if method == "POST" and path in A2A_PATHS:
            await self._handle_a2a(scope, receive, send, path)
            return
        if method == TOPUP_SPEC.method and path == TOPUP_SPEC.path:
            await self._handle_topup(scope, receive, send)
            return
        if method == "POST" and path == MARKETPLACE_REGISTER_PATH:
            await self._handle_paid(scope, receive, send, MARKETPLACE_REGISTER_SPEC)
            return
        marketplace_slug = marketplace_slug_from_path(path)
        if method == "POST" and marketplace_slug is not None and MARKETPLACE_SLUG_RE.fullmatch(marketplace_slug):
            try:
                tool = await asyncio.to_thread(self._store.marketplace_get_tool, marketplace_slug)
            except StateStoreError:
                await self._send_unavailable(
                    scope,
                    receive,
                    send,
                    "state_store_unavailable",
                    "The marketplace state could not be read. Try again shortly.",
                )
                return
            if tool is not None:
                await self._handle_paid(scope, receive, send, marketplace_call_spec(tool))
                return
        spec = ENDPOINTS_BY_PATH.get(path)
        if spec is None or method != spec.method:
            await self.app(scope, receive, send)
            return
        await self._handle_paid(scope, receive, send, spec)

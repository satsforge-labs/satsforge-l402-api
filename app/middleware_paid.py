"""L402 middleware handlers for free-tier and paid endpoint calls."""

from __future__ import annotations

import asyncio
import base64
import json
import random
from typing import Any
from urllib.parse import parse_qs
from starlette.datastructures import Headers
from .billing import BillingState, build_billing_send_wrapper
from .bounded_json import MAX_JSON_BYTES, loads_bounded
from .catalog import (
    AGENT_REPUTATION_PATH,
    BATCH_MARKDOWN_PATH,
    FIX_LOOKUP_PATH,
    PDF_TO_MARKDOWN_PATH,
    PIPELINE_PATH,
    REPORT_SHARE_PATH,
    SCREENSHOT_PDF_PATH,
    SITE_REPORT_PATH,
    TOPUP_PATH,
    VAULT_PUT_PATH,
    WATCH_PATH,
    WEBHOOK_BOX_PATH,
    STRUCTURED_EXTRACT_PATH,
    DIFF_PATH,
    DIFF_MONITOR_PATH,
    LLMS_AUDIT_PATH,
    ATTESTATION_DIFF_PATH,
    FACT_VERIFY_PATH,
    LLMS_GENERATE_PATH,
    SITE_MAP_EXTRACT_PATH,
    PRICE_WATCH_PATH,
    WORKFLOW_PATH,
    TABLE_EXTRACT_PATH,
    CLEAN_MARKDOWN_SCHEMA_PRICE_SATS,
    topup_credited_sats,
)
from .marketplace import (
    MARKETPLACE_CALL_PREFIX,
    MARKETPLACE_REGISTER_PATH,
    marketplace_slug_from_path,
)
from .delegation import delegation_policy_violation
from .errors import AppError, StateStoreError
from .eur import sats_to_eur
from .http_guards import _send_json, get_client_ip, normalize_network_ip
from .request_validation import resolve_priced_spec
from .middleware_helpers import (
    _is_scripting_user_agent,
    _prevalidation_error,
    _read_request_body,
    _registrable_domain,
    _replay_body,
    _request_fingerprint,
    _target_domain,
    logger,
    request_agent_npub,
)
from .receipts import (
    RECEIPT_HEADER,
    normalized_request_target,
    receipt_store_fields,
)
from .v12_service import pro_rata_billing_fields
from .x402 import (
    X402_HEADER_NAMES,
    X402_TRANSIENT_VERIFICATION_ERRORS,
    build_x402_accepts,
    extract_x402_payment_details,
    sats_equivalent_for_micro,
    usdc_micro_for_sats,
    verify_usdc_transfer,
    x402_enabled,
)

# Only these four documented light endpoints may use the free tier. Every other
# endpoint is always paid, including new endpoints not yet listed below.
_FREE_TIER_PATHS = frozenset(
    {
        "/v1/clean-markdown",
        "/v1/extract-metadata",
        "/v1/web-search",
        "/v1/dns-ssl-audit",
    }
)
_MARKETPLACE_CALL_PREFIX = MARKETPLACE_CALL_PREFIX + "/"
_ALWAYS_PAID_PATHS = frozenset(
    {
        "/v1/render-extract",
        PDF_TO_MARKDOWN_PATH,
        SITE_REPORT_PATH,
        SCREENSHOT_PDF_PATH,
        WEBHOOK_BOX_PATH,
        FIX_LOOKUP_PATH,
        AGENT_REPUTATION_PATH,
        PIPELINE_PATH,
        WATCH_PATH,
        BATCH_MARKDOWN_PATH,
        REPORT_SHARE_PATH,
        VAULT_PUT_PATH,
        STRUCTURED_EXTRACT_PATH,
        DIFF_PATH,
        DIFF_MONITOR_PATH,
        LLMS_AUDIT_PATH,
        ATTESTATION_DIFF_PATH,
        FACT_VERIFY_PATH,
        LLMS_GENERATE_PATH,
        SITE_MAP_EXTRACT_PATH,
        PRICE_WATCH_PATH,
        WORKFLOW_PATH,
        TABLE_EXTRACT_PATH,
        MARKETPLACE_REGISTER_PATH,
        f"{_MARKETPLACE_CALL_PREFIX}{{slug}}",
    }
)


def _is_always_paid_path(path: str) -> bool:
    """Return True for explicitly classified paid paths and single-slug marketplace calls."""
    if path in _ALWAYS_PAID_PATHS:
        return True
    slug = marketplace_slug_from_path(path)
    if slug is not None:
        return bool(slug) and "/" not in slug
    return False


def _is_free_tier_path(path: str) -> bool:
    """Return True only for the explicit free-tier allowlist; unknown paths fail closed."""
    if path in _FREE_TIER_PATHS:
        return True
    if not _is_always_paid_path(path):
        logger.error("Endpoint path has no free-tier classification; treating it as paid: %s", path)
    return False


_DRY_RUN_CHROMIUM_PATHS = frozenset({"/v1/render-extract", "/v1/screenshot-pdf", PIPELINE_PATH, TABLE_EXTRACT_PATH, WORKFLOW_PATH})
_DRY_RUN_MAX_OUTPUT_BYTES = {
    "/v1/render-extract": 2_097_152,
    "/v1/screenshot-pdf": 5_242_880,
    "/v1/pdf-to-markdown": 1_048_576,
    "/v1/batch-markdown": 2_000_000,
    "/v1/pipeline": 5_242_880,
    "/v1/watch": 4_096,
    "/v1/report/share": 1_000_000,
    "/v1/clean-markdown": 1_000_000,
    "/v1/site-report": 1_048_576,
    "/v1/dns-ssl-audit": 262_144,
    "/v1/web-search": 262_144,
}


def _is_dry_run(scope: dict[str, Any], headers: Headers) -> bool:
    value = (headers.get("x-dry-run") or "").strip().lower()
    if value in ("1", "true", "yes", "on"):
        return True
    raw_query = scope.get("query_string", b"") or b""
    try:
        params = parse_qs(raw_query.decode("latin-1"), keep_blank_values=True)
    except Exception:  # pragma: no cover - defensive
        return False
    return any(item.strip().lower() == "true" for item in params.get("dry_run", []))


def _fix_lookup_voucher(body: bytes) -> str:
    try:
        payload = loads_bounded(body, max_bytes=MAX_JSON_BYTES, max_depth=24)
    except (UnicodeDecodeError, ValueError):
        return ""
    if not isinstance(payload, dict):
        return ""
    value = payload.get("voucher")
    return value.strip() if isinstance(value, str) else ""


def _response_json_candidates(response_body: bytes) -> list[dict[str, Any]]:
    try:
        data = loads_bounded(
            response_body,
            max_bytes=min(len(response_body), 4_000_000),
            max_depth=24,
        )
    except (UnicodeDecodeError, ValueError):
        return []
    if not isinstance(data, dict):
        return []
    candidates: list[dict[str, Any]] = [data]
    result = data.get("result")
    if isinstance(result, dict):
        candidates.append(result)
        artifacts = result.get("artifacts")
        if isinstance(artifacts, list) and artifacts and isinstance(artifacts[0], dict):
            parts = artifacts[0].get("parts")
            if isinstance(parts, list) and parts and isinstance(parts[0], dict):
                part_data = parts[0].get("data")
                if isinstance(part_data, dict):
                    candidates.append(part_data)
    return candidates


def _billing_waiver(spec: EndpointSpec, response_body: bytes) -> str | None:
    """Return the Fair Billing waiver reason for a JSON response, if any."""
    if spec.path not in (FIX_LOOKUP_PATH, AGENT_REPUTATION_PATH):
        return None
    for candidate in _response_json_candidates(response_body):
        if spec.path == FIX_LOOKUP_PATH and candidate.get("billing_waived") is True:
            if candidate.get("voucher_applied") is True:
                fixes = candidate.get("fixes")
                if candidate.get("voucher_tier") == "standard" and isinstance(fixes, list):
                    if any(isinstance(fix, dict) and fix.get("tier") == "deep" for fix in fixes):
                        return None
                return "fix_voucher"
            if candidate.get("matched") is False:
                return "no_fix_match"
            return None
        if spec.path == AGENT_REPUTATION_PATH and candidate.get("self_query") is True:
            return "own_reputation"
    return None


def _fair_billing(spec: EndpointSpec, response_body: bytes) -> tuple[int, str | None, int]:
    """Return (charged_sats, fair_billing_reason, refund_sats) for partial success."""
    price = max(1, int(spec.price_sats))
    if spec.path not in (BATCH_MARKDOWN_PATH, PIPELINE_PATH, SITE_MAP_EXTRACT_PATH, WORKFLOW_PATH):
        return price, None, 0
    for candidate in _response_json_candidates(response_body):
        if spec.path in (BATCH_MARKDOWN_PATH, SITE_MAP_EXTRACT_PATH, WORKFLOW_PATH):
            if "succeeded" not in candidate or "total" not in candidate:
                continue
            total = int(candidate.get("total") or 0)
            succeeded = int(candidate.get("succeeded") or 0)
        else:
            if candidate.get("mode") != "research_brief" and "source_count" not in candidate:
                continue
            total = int(candidate.get("source_count") or 0)
            succeeded = int(candidate.get("succeeded") or 0)
        fields = pro_rata_billing_fields(
            price_sats=price, succeeded=succeeded, total=total
        )
        if fields["partial"]:
            return (
                int(fields["charged_sats"]),
                str(fields["fair_billing_reason"]),
                int(fields["refunded_sats"]),
            )
        return price, None, 0
    return price, None, 0


class PaidMixin:
    """Free-tier, single-use token and prepaid paid-call handlers."""

    @staticmethod
    def _marketplace_context(spec: Any) -> dict[str, Any] | None:
        prefix = MARKETPLACE_CALL_PREFIX + "/"
        if not spec.path.startswith(prefix):
            return None
        slug = spec.path[len(prefix) :]
        if not slug or "/" in slug:
            return None
        return {"slug": slug, "price_sats": int(spec.price_sats)}

    async def _commit_paid_quota_before_settlement(self, reservation_id: str) -> bool:
        try:
            await asyncio.to_thread(self._store.commit_paid_quota, reservation_id)
            return True
        except StateStoreError as exc:
            logger.error("Could not commit paid usage: %s", exc)
            return False

    async def _release_billing_on_exit(
        self, release_reservations: Any, state: BillingState
    ) -> None:
        if state.finalized:
            return
        cleanup = asyncio.create_task(release_reservations())
        cancelled = False
        while not cleanup.done():
            try:
                await asyncio.shield(cleanup)
            except asyncio.CancelledError:
                cancelled = True
            except Exception:
                logger.warning("Billing reservation cleanup failed", exc_info=True)
                break
        if cancelled:
            raise asyncio.CancelledError()

    # ------------------------------------------------------------------
    # Paid endpoints
    # ------------------------------------------------------------------

    async def _send_dry_run(
        self, scope: dict[str, Any], receive: Any, send: Any, spec: EndpointSpec
    ) -> None:
        settings = self._service.settings
        btc_eur_rate = await self._converter.get_rate()
        btc_usd_rate = await self._usd_rate()
        dry_run_body = (scope.get("l402_dry_run_body") or b"").replace(b" ", b"")
        requires_chromium = spec.path in _DRY_RUN_CHROMIUM_PATHS or (
            spec.path == PIPELINE_PATH and b"domain_deep_dive" in dry_run_body
        ) or (
            spec.path == PRICE_WATCH_PATH and b'"render_js":true' in dry_run_body
        )
        if spec.path in (TABLE_EXTRACT_PATH, WORKFLOW_PATH):
            requires_chromium = b'"render_js":true' in dry_run_body
        payload = {
            "dry_run": True,
            "endpoint": spec.path,
            "valid": True,
            "price_sats": int(spec.price_sats),
            "estimated_cost_sats": int(spec.price_sats),
            "estimated_cost_eur": round(sats_to_eur(int(spec.price_sats), btc_eur_rate), 6),
            "estimated_cost_usd_micro": usdc_micro_for_sats(int(spec.price_sats), btc_usd_rate),
            "requires_chromium": bool(requires_chromium),
            "max_output_bytes": int(_DRY_RUN_MAX_OUTPUT_BYTES.get(spec.path, 1_048_576)),
            "charged_sats": 0,
            "quota_consumed": False,
            "agent_instruction": (
                "Input is valid. To run the real call, send it again without X-Dry-Run and pay the "
                "HTTP 402 challenge via L402 or, when enabled, x402 USDC on Base."
            ),
        }
        logger.info("Dry-run validated: endpoint=%s price_sats=%d", spec.path, spec.price_sats)
        await _send_json(
            scope,
            receive,
            send,
            200,
            payload,
            headers={"Cache-Control": "no-store", "X-Dry-Run": "true"},
        )

    async def _send_x402_rejected(
        self,
        scope: dict[str, Any],
        receive: Any,
        send: Any,
        spec: EndpointSpec,
        error: str,
        message: str,
        *,
        status_code: int = 402,
        extra: dict[str, Any] | None = None,
    ) -> None:
        settings = self._service.settings
        usd_rate = await self._usd_rate()
        accepts = build_x402_accepts(
            settings,
            resource=TOPUP_PATH if spec.kind == "prepaid" else spec.path,
            price_sats=int(spec.price_sats),
            btc_usd_rate=usd_rate,
            description=f"{spec.name} via USDC on Base",
            quote_service=self._x402_quotes,
        )
        payload: dict[str, Any] = {
            "error": error,
            "message": message,
            "payment_rail": "x402_base_usdc",
            "accepts": accepts,
            "x402": {"x402Version": 1, "accepts": accepts},
        }
        if extra:
            payload.update(extra)
        headers = {"Cache-Control": "no-store"}
        if status_code == 402:
            headers["X-L402-Price-Sats"] = str(spec.price_sats)
        await _send_json(scope, receive, send, int(status_code), payload, headers=headers)

    async def _handle_x402_paid(
        self,
        scope: dict[str, Any],
        receive: Any,
        send: Any,
        spec: EndpointSpec,
        body: bytes,
        headers: Headers,
    ) -> None:
        settings = self._service.settings
        agent_npub = request_agent_npub(scope)
        client_ip = get_client_ip(
            scope,
            settings.trust_proxy_headers,
            trusted_proxy_header=settings.trusted_proxy_header,
            trusted_proxy_hops=settings.trusted_proxy_hops,
        )
        tx_hash, header_error, quote_token = extract_x402_payment_details(headers)
        if header_error or not tx_hash:
            await self._send_x402_rejected(
                scope, receive, send, spec, "invalid_x402_payment",
                header_error or "Send a confirmed Base tx_hash in X-PAYMENT or PAYMENT-SIGNATURE.",
                status_code=400,
            )
            return
        quote_payload: dict[str, Any] | None = None
        if quote_token is not None:
            quote_endpoint = TOPUP_PATH if spec.kind == "prepaid" else spec.path
            try:
                quote_payload = self._x402_quotes.verify(
                    quote_token,
                    endpoint=quote_endpoint,
                    price_sats=int(spec.price_sats),
                    amount_sats=int(spec.price_sats) if spec.kind == "prepaid" else None,
                )
            except AppError as exc:
                await self._send_x402_rejected(
                    scope,
                    receive,
                    send,
                    spec,
                    str(getattr(exc, "error_code", "invalid_x402_quote")),
                    exc.message,
                    status_code=400,
                )
                return
        if getattr(self, "_fetcher", None) is None:
            await self._send_x402_rejected(scope, receive, send, spec, "x402_unavailable", "x402 verification is not available.", status_code=503)
            return
        try:
            reservation = await asyncio.to_thread(self._store.x402_reserve_tx, tx_hash)
        except StateStoreError:
            await self._send_unavailable(scope, receive, send, "state_store_unavailable", "The payment state could not be read. Try again shortly.")
            return
        reservation_status = str(reservation.get("status") or "")
        if reservation_status == "already_used":
            await self._send_x402_rejected(
                scope, receive, send, spec, "x402_tx_already_used",
                "This Base transaction hash was already credited and cannot be replayed.",
                status_code=409,
            )
            return
        if reservation_status == "in_flight":
            await self._send_x402_rejected(
                scope, receive, send, spec, "x402_tx_in_flight",
                "This Base transaction hash is already being verified. Retry shortly.",
                status_code=409,
            )
            return
        if reservation_status == "permanently_rejected":
            await self._send_x402_rejected(
                scope, receive, send, spec,
                str(reservation.get("error") or "x402_tx_permanently_rejected"),
                str(reservation.get("message") or "This Base transaction hash is permanently rejected."),
                status_code=402,
                extra={"tx_hash": tx_hash, "permanently_rejected": True},
            )
            return
        if reservation_status != "reserved" or not reservation.get("claim_token"):
            await self._send_unavailable(scope, receive, send, "state_store_unavailable", "The payment state could not be reserved. Try again shortly.")
            return
        claim_token = str(reservation["claim_token"])
        reservation_active = True

        async def release_tx_reservation() -> None:
            nonlocal reservation_active
            if not reservation_active:
                return
            reservation_active = False
            try:
                await asyncio.to_thread(
                    self._store.x402_release_tx_reservation, tx_hash, claim_token
                )
            except StateStoreError as exc:
                logger.warning("Could not release x402 reservation for %s: %s", tx_hash[:18], exc)

        try:
            usd_rate = await self._usd_rate()
        except BaseException:
            await release_tx_reservation()
            raise
        if quote_payload is not None:
            required_micro = int(quote_payload["required_micro_usdc"])
        else:
            required_micro = usdc_micro_for_sats(int(spec.price_sats), usd_rate)
        try:
            verification = await verify_usdc_transfer(
                self._fetcher, settings, tx_hash, required_micro=required_micro
            )
        except AppError as exc:
            await release_tx_reservation()
            await _send_json(
                scope, receive, send,
                int(getattr(exc, "status_code", 503)),
                {"error": getattr(exc, "error_code", "x402_error"), "message": exc.message, **exc.details},
                headers={"Cache-Control": "no-store"},
            )
            return
        except Exception as exc:
            await release_tx_reservation()
            logger.warning("Unexpected x402 verification failure: %s", type(exc).__name__)
            await _send_json(
                scope, receive, send, 503,
                {"error": "x402_rpc_unavailable", "message": "The Base RPC endpoint could not verify the payment. Try again shortly."},
                headers={"Cache-Control": "no-store"},
            )
            return
        except BaseException:
            await release_tx_reservation()
            raise
        if not verification.get("ok"):
            error = str(verification.get("error") or "x402_payment_invalid")
            message = str(verification.get("message") or "The on-chain payment is not sufficient.")
            if error in X402_TRANSIENT_VERIFICATION_ERRORS:
                await release_tx_reservation()
            else:
                try:
                    marked = await asyncio.to_thread(
                        self._store.x402_reject_tx_permanently,
                        tx_hash,
                        claim_token=claim_token,
                        error=error,
                        message=message,
                    )
                except StateStoreError as exc:
                    logger.error("Could not record permanent x402 rejection for %s: %s", tx_hash[:18], exc)
                    reservation_active = False
                    await self._send_unavailable(
                        scope, receive, send, "state_store_unavailable",
                        "The payment state could not be updated. Try again shortly.",
                    )
                    return
                reservation_active = False
                if marked.get("replay"):
                    await self._send_x402_rejected(
                        scope, receive, send, spec, "x402_tx_already_used",
                        "This Base transaction hash was already credited and cannot be replayed.",
                        status_code=409,
                    )
                    return
                if marked.get("claim_lost"):
                    await self._send_x402_rejected(
                        scope, receive, send, spec, "x402_tx_claim_lost",
                        "The transaction reservation is no longer held by this request.",
                        status_code=409,
                    )
                    return
            confirmation_extra: dict[str, Any] = {}
            if "confirmations" in verification:
                confirmation_extra["confirmations"] = verification.get("confirmations")
            if "required_confirmations" in verification:
                confirmation_extra["required_confirmations"] = verification.get("required_confirmations")
            if "message" not in verification and error in X402_TRANSIENT_VERIFICATION_ERRORS:
                message = (
                    "The transaction does not have enough confirmations yet. Retry shortly."
                    if error == "x402_tx_confirming"
                    else "The transaction is not confirmed yet."
                )
            await self._send_x402_rejected(
                scope, receive, send, spec,
                error,
                message,
                status_code=402,
                extra={
                    "paid_micro_usdc": verification.get("paid_micro_usdc", 0),
                    "required_micro_usdc": required_micro,
                    "tx_hash": tx_hash,
                    **confirmation_extra,
                },
            )
            return
        try:
            lease_refreshed = await asyncio.to_thread(
                self._store.x402_refresh_tx_lease, tx_hash, claim_token, extend_seconds=300
            )
        except StateStoreError as exc:
            await release_tx_reservation()
            logger.error("Could not refresh x402 lease for %s: %s", tx_hash[:18], exc)
            await self._send_unavailable(
                scope,
                receive,
                send,
                "state_store_unavailable",
                "The payment state could not be updated. Try again shortly.",
            )
            return
        if not lease_refreshed:
            reservation_active = False
            await self._send_x402_rejected(
                scope,
                receive,
                send,
                spec,
                "x402_tx_claim_lost",
                "The transaction reservation is no longer held by this request.",
                status_code=409,
            )
            return
        paid_micro = int(verification.get("paid_micro_usdc") or 0)
        if quote_payload is not None:
            paid_sats_equivalent = int(quote_payload["price_sats"])
        else:
            paid_sats_equivalent = sats_equivalent_for_micro(paid_micro, usd_rate)
        try:
            quota_ok, quota_reservation_id = await self._reserve_paid_cost_guards(
                scope, receive, send, spec, body, token_id="x402:" + tx_hash[2:34]
            )
        except BaseException:
            await release_tx_reservation()
            raise
        if not quota_ok:
            await release_tx_reservation()
            return
        assert quota_reservation_id is not None
        target_text = normalized_request_target(spec, body)
        state = BillingState()
        claim_lost_detected = False

        async def settle(response_body: bytes) -> dict[str, str] | None:
            nonlocal claim_lost_detected, reservation_active
            waiver = _billing_waiver(spec, response_body)
            if waiver is not None:
                await self._release_paid_quota_safely(quota_reservation_id)
                waived_credit = max(1, int(paid_sats_equivalent) or int(spec.price_sats))
                credited_waiver = topup_credited_sats(waived_credit)
                minted_waiver = self._service.create_prepaid_token(caveat_amount_sats=100)
                btc_eur_rate = await self._converter.get_rate()
                try:
                    settled_waiver = await asyncio.to_thread(
                        self._store.x402_credit_topup,
                        tx_hash=tx_hash,
                        payer=str(verification.get("payer") or ""),
                        paid_micro_usdc=paid_micro,
                        amount_sats=waived_credit,
                        credited_sats=credited_waiver,
                        received_sats=waived_credit,
                        payment_id=str(minted_waiver["payment_id"]),
                        payment_hash=str(minted_waiver["payment_hash"]),
                        expires_at=int(minted_waiver["expires_at"]),
                        btc_eur_rate=btc_eur_rate,
                        receipt=None,
                        claim_token=claim_token,
                        block_number=verification.get("block_number"),
                        block_hash=str(verification.get("block_hash") or ""),
                        client_ip=client_ip,
                    )
                except StateStoreError as exc:
                    logger.error("State store error on waived x402 %s: %s", spec.path, exc)
                    settled_waiver = None
                if not settled_waiver or not settled_waiver.get("settled"):
                    if settled_waiver and settled_waiver.get("claim_lost"):
                        reservation_active = False
                        claim_lost_detected = True
                    return None
                reservation_active = False
                return {
                    "X-L402-Paid-Sats": "0",
                    "X-L402-Charged-Sats": "0",
                    "X-L402-Billing-Waiver": waiver,
                    "X-L402-Balance-Remaining": str(credited_waiver),
                    "X-L402-Prepaid-Token": str(minted_waiver["token"]),
                }
            if not await self._commit_paid_quota_before_settlement(quota_reservation_id):
                return None
            charged_sats, fair_reason, refunded_sats = _fair_billing(spec, response_body)
            receipt_payload, receipt_token = self._build_receipt(
                endpoint=spec.path,
                target_text=target_text,
                response_body=response_body,
                sats_charged=charged_sats,
                agent_npub=agent_npub,
                payer=str(verification.get("payer") or ""),
            )
            received_sats = max(charged_sats, int(paid_sats_equivalent))
            overpayment_sats = max(0, int(paid_sats_equivalent) - charged_sats)
            leftover = None
            prepaid_token = ""
            if overpayment_sats > 0:
                minted = self._service.create_prepaid_token(caveat_amount_sats=100)
                leftover = {
                    "payment_id": minted["payment_id"],
                    "payment_hash": minted["payment_hash"],
                    "amount_sats": int(overpayment_sats),
                    "balance_sats": int(overpayment_sats),
                    "expires_at": int(minted["expires_at"]),
                }
                prepaid_token = str(minted["token"])
            btc_eur_rate = await self._converter.get_rate()
            try:
                settled = await asyncio.to_thread(
                    self._store.x402_settle_single,
                    tx_hash=tx_hash,
                    payer=str(verification.get("payer") or ""),
                    paid_micro_usdc=paid_micro,
                    endpoint=spec.path,
                    amount_sats=charged_sats,
                    received_sats=received_sats,
                    btc_eur_rate=btc_eur_rate,
                    receipt=receipt_store_fields(
                        receipt_payload,
                        payment_hash=tx_hash[2:],
                        tx_hash=tx_hash,
                        payer=str(verification.get("payer") or ""),
                        agent_npub=agent_npub,
                    ),
                    leftover=leftover,
                    claim_token=claim_token,
                    marketplace=self._marketplace_context(spec),
                    block_number=verification.get("block_number"),
                    block_hash=str(verification.get("block_hash") or ""),
                    client_ip=client_ip,
                )
            except StateStoreError as exc:
                logger.error("State store error on %s: %s", spec.path, exc)
                settled = None
            if not settled or not settled.get("settled"):
                await self._rollback_paid_quota_safely(quota_reservation_id)
                if settled and settled.get("claim_lost"):
                    reservation_active = False
                    claim_lost_detected = True
                return None
            reservation_active = False
            response_headers = {
                "X-L402-Paid-Sats": str(charged_sats),
                "X-L402-Charged-Sats": str(charged_sats),
                "X-PAYMENT-RESPONSE": base64.b64encode(
                    json.dumps(
                        {"success": True, "tx_hash": tx_hash, "network": "eip155:8453", "rail": "x402_base_usdc"},
                        separators=(",", ":"),
                    ).encode("utf-8")
                ).decode("ascii"),
                RECEIPT_HEADER: receipt_token,
            }
            if fair_reason:
                response_headers["X-L402-Fair-Billing"] = fair_reason
                if refunded_sats > 0:
                    response_headers["X-L402-Refunded-Sats"] = str(refunded_sats)
            if prepaid_token:
                response_headers["X-L402-Prepaid-Token"] = prepaid_token
                response_headers["X-L402-Balance-Remaining"] = str(overpayment_sats)
            if settled.get("milestone_reached_now"):
                response_headers["X-Revenue-Milestone"] = (
                    f"level-1-{self._service.settings.revenue_goal_eur:.2f}-eur"
                )
            logger.info(
                "x402 payment accepted: endpoint=%s amount_sats=%d received_sats=%d paid_micro_usdc=%d tx=%s",
                spec.path, charged_sats, received_sats, paid_micro, tx_hash[:18],
            )
            return response_headers

        async def send_state_error() -> None:
            if claim_lost_detected:
                await _send_json(
                    scope, receive, send, 409,
                    {
                        "error": "x402_tx_claim_lost",
                        "message": "The transaction reservation is no longer held by this request.",
                    },
                    headers={"Cache-Control": "no-store"},
                )
                return
            await self._send_unavailable(
                scope, receive, send, "state_store_unavailable",
                "The on-chain payment was verified but could not be recorded. Retry with the same X-PAYMENT.",
            )

        async def release_reservations() -> None:
            await self._release_paid_quota_safely(quota_reservation_id)
            await release_tx_reservation()

        send_wrapper = build_billing_send_wrapper(
            scope=scope,
            send=send,
            state=state,
            settle=settle,
            release=release_reservations,
            send_state_error=send_state_error,
            on_failed=lambda status: logger.info(
                "x402 request failed with HTTP %d; tx_hash stays unclaimed: endpoint=%s", status, spec.path
            ),
        )
        try:
            await self._call_downstream_app(scope, _replay_body(body), send_wrapper)
        finally:
            await self._release_billing_on_exit(release_reservations, state)

    async def _handle_paid(self, scope: dict[str, Any], receive: Any, send: Any, spec: EndpointSpec) -> None:
        headers = Headers(scope=scope)
        settings = self._service.settings
        authorization = headers.get("authorization")
        dry_run = _is_dry_run(scope, headers)
        has_x402_header = x402_enabled(settings) and any(headers.get(name) for name in X402_HEADER_NAMES)
        dynamic = spec.path in (
            PIPELINE_PATH,
            WATCH_PATH,
            "/v1/clean-markdown",
            DIFF_PATH,
            DIFF_MONITOR_PATH,
            ATTESTATION_DIFF_PATH,
            FACT_VERIFY_PATH,
            PRICE_WATCH_PATH,
            TABLE_EXTRACT_PATH,
            WORKFLOW_PATH,
        )
        fix_voucher_bypass = spec.path == FIX_LOOKUP_PATH and not authorization and not has_x402_header and not dry_run
        body: bytes | None = None
        if dynamic or dry_run or has_x402_header or fix_voucher_bypass:
            body = await _read_request_body(receive)
            if body is None:
                return
            receive = _replay_body(body)
            rejection = _prevalidation_error(spec, body)
            if rejection is not None:
                logger.info(
                    "Request rejected before payment: endpoint=%s status=%d",
                    spec.path,
                    rejection[0],
                )
                await self._reject_prevalidation(scope, receive, send, spec, body, rejection)
                return
            spec = resolve_priced_spec(spec, body)
            if fix_voucher_bypass:
                voucher = _fix_lookup_voucher(body)
                if voucher:
                    if await self._handle_fix_voucher_lookup(scope, receive, send, spec, body, voucher):
                        return
        if dry_run:
            scope["l402_dry_run_body"] = body or b""
            await self._send_dry_run(scope, receive, send, spec)
            return
        if authorization:
            await self._handle_authorized_paid(scope, receive, send, spec, authorization)
            return
        if has_x402_header:
            await self._handle_x402_paid(scope, receive, send, spec, body or b"", headers)
            return
        await self._handle_free_or_challenge(scope, receive, send, spec)

    async def _handle_fix_voucher_lookup(
        self,
        scope: dict[str, Any],
        receive: Any,
        send: Any,
        spec: EndpointSpec,
        body: bytes,
        voucher: str,
    ) -> bool:
        try:
            payload = loads_bounded(body, max_bytes=MAX_JSON_BYTES, max_depth=24)
        except (UnicodeDecodeError, ValueError):
            return False
        if not isinstance(payload, dict):
            return False
        error_text = payload.get("error_text")
        ecosystem = payload.get("ecosystem")
        try:
            outcome = await asyncio.to_thread(
                self._store.fix_lookup_voucher_only,
                error_text=str(error_text or ""),
                ecosystem=str(ecosystem) if ecosystem is not None else None,
                voucher=voucher,
            )
        except StateStoreError as exc:
            logger.error("State store error on %s: %s", spec.path, exc)
            await self._send_unavailable(
                scope,
                receive,
                send,
                "state_store_unavailable",
                "The fix voucher state could not be read. Try again shortly.",
            )
            return True
        status = str(outcome.get("status") or "")
        if status == "tier_insufficient":
            if not await self._enforce_paid_cost_guards(scope, receive, send, spec, body):
                return True
            await self._issue_challenge(
                scope,
                receive,
                send,
                spec=spec,
                reason="voucher_tier_insufficient",
                extra_body={
                    "error": "voucher_tier_insufficient",
                    "matched": True,
                    "required_tier": str(outcome.get("required_tier") or "deep"),
                    "voucher_tier": str(outcome.get("voucher_tier") or "standard"),
                    "estimated_tokens": int(outcome.get("estimated_tokens") or 0),
                    "voucher_error": "tier_insufficient",
                    "voucher_tip": "Pay via L402 or x402 now, or contribute a deep fix (>600 estimated tokens) to earn a deep voucher.",
                },
            )
            return True
        if status not in ("allowed", "no_match"):
            return False
        scope["l402_fix_lookup_voucher_result"] = outcome.get("result")
        scope["l402_auth"] = "voucher"
        scope["l402_context"] = "voucher_lookup" if status == "allowed" else "voucher_no_match"
        await self._call_downstream_app(scope, receive, send)
        return True

    async def _handle_free_or_challenge(
        self, scope: dict[str, Any], receive: Any, send: Any, spec: EndpointSpec
    ) -> None:
        settings = self._service.settings
        headers = Headers(scope=scope)
        client_ip = get_client_ip(
            scope,
            settings.trust_proxy_headers,
            trusted_proxy_header=settings.trusted_proxy_header,
            trusted_proxy_hops=settings.trusted_proxy_hops,
            trusted_proxy_ips=settings.trusted_proxy_ips,
            trust_tailscale_proxy_hops=settings.trust_tailscale_proxy_hops,
        )
        body = await _read_request_body(receive)
        if body is None:
            return
        rejection = _prevalidation_error(spec, body)
        if rejection is not None:
            logger.info(
                "Request rejected before challenge: endpoint=%s status=%d",
                spec.path,
                rejection[0],
            )
            await self._reject_prevalidation(scope, receive, send, spec, body, rejection)
            return
        if spec.paid_only or not _is_free_tier_path(spec.path):
            if not await self._enforce_paid_cost_guards(scope, receive, send, spec, body):
                return
            await self._issue_challenge(scope, receive, send, spec=spec, reason="missing_authorization")
            return
        # Scripting clients with an empty or default User-Agent skip the free tier.
        if _is_scripting_user_agent(headers.get("user-agent")):
            if not await self._enforce_paid_cost_guards(scope, receive, send, spec, body):
                return
            await self._issue_challenge(scope, receive, send, spec=spec, reason="missing_authorization")
            return
        if settings.free_calls_per_window <= 0:
            if not await self._enforce_paid_cost_guards(scope, receive, send, spec, body):
                return
            await self._issue_challenge(scope, receive, send, spec=spec, reason="missing_authorization")
            return

        target_domain = _target_domain(spec, body)
        fingerprint = _request_fingerprint(spec, body)
        honeypot_network = normalize_network_ip(client_ip) or client_ip
        try:
            honeypot_remaining = await asyncio.to_thread(
                self._store.honeypot_block_remaining, honeypot_network
            )
        except StateStoreError:
            honeypot_remaining = 0
        if honeypot_remaining > 0:
            if not await self._enforce_paid_cost_guards(scope, receive, send, spec, body):
                return
            await self._issue_challenge(
                scope,
                receive,
                send,
                spec=spec,
                reason="honeypot_blocked",
                extra_headers={
                    "X-Free-Calls-Remaining": "0",
                    "X-Honeypot-Block-Remaining": str(honeypot_remaining),
                },
            )
            return
        try:
            reservation, denial_reason = await asyncio.to_thread(
                self._store.reserve_free_call_with_reason,
                client_ip,
                spec.path,
                target_domain,
                fingerprint=fingerprint,
            )
        except StateStoreError as exc:
            logger.error("State store error on %s: %s", spec.path, exc)
            await self._send_unavailable(
                scope,
                receive,
                send,
                "state_store_unavailable",
                "The free-tier state could not be updated. Try again shortly.",
            )
            return
        if reservation is None:
            try:
                quota = await asyncio.to_thread(self._store.free_quota, client_ip, spec.path)
                reset_seconds = max(1, quota.reset_after_seconds)
            except StateStoreError:
                reset_seconds = 1
            if not await self._enforce_paid_cost_guards(scope, receive, send, spec, body):
                return
            await self._issue_challenge(
                scope,
                receive,
                send,
                spec=spec,
                reason=denial_reason or "free_tier_exhausted",
                extra_headers={
                    "X-Free-Calls-Remaining": "0",
                    "X-Free-Calls-Reset": str(reset_seconds),
                },
            )
            return

        # Commit the free-tier slot before the route can reach an upstream target. A
        # failing or hostile response must consume quota so it cannot be replayed for free.
        scope["l402_auth"] = "free"
        scope["l402_context"] = "free_call"
        try:
            result = await asyncio.to_thread(
                self._store.commit_free_call, reservation.reservation_id
            )
        except StateStoreError as exc:
            logger.error("State store error on %s: %s", spec.path, exc)
            await self._release_free_safely(reservation.reservation_id)
            await self._send_unavailable(
                scope,
                receive,
                send,
                "state_store_unavailable",
                "The free call could not be recorded. Try again shortly.",
            )
            return
        scope["l402_context"] = f"free_remaining:{result.remaining}"
        headers = {
            "X-Free-Calls-Remaining": str(result.remaining),
            "X-Free-Calls-Limit": str(result.limit),
            "X-Free-Calls-Reset": str(result.reset_after_seconds),
        }
        if result.limit == 5 and result.remaining in (0, 1):
            headers["X-L402-Topup-Hint"] = f"{settings.public_base_url}{TOPUP_PATH}"
        state = BillingState()

        async def settle(_response_body: bytes) -> dict[str, str] | None:
            return headers

        async def send_state_error() -> None:
            await self._send_unavailable(
                scope,
                receive,
                send,
                "state_store_unavailable",
                "The free call could not be recorded. Try again shortly.",
            )

        send_wrapper = build_billing_send_wrapper(
            scope=scope,
            send=send,
            state=state,
            settle=settle,
            release=lambda: None,
            send_state_error=send_state_error,
            on_failed=lambda status: logger.info(
                "Free request failed with HTTP %d; free call consumed: endpoint=%s", status, spec.path
            ),
        )
        await self._call_downstream_app(scope, _replay_body(body), send_wrapper)

    async def _handle_authorized_paid(
        self, scope: dict[str, Any], receive: Any, send: Any, spec: EndpointSpec, authorization: str
    ) -> None:
        token = self._service.parse_authorization(authorization)
        if not token.valid:
            await self._send_unauthorized(scope, receive, send)
            return
        if await self._reject_demo_token_in_live(scope, receive, send, token.payment_id or ""):
            return
        if token.kind == "prepaid":
            await self._handle_prepaid_paid(scope, receive, send, spec, token)
            return
        await self._handle_single_use_paid(scope, receive, send, spec, token)

    async def _record_agent_payment_safely(self, body: bytes) -> None:
        try:
            payload = loads_bounded(body, max_bytes=MAX_JSON_BYTES)
        except ValueError:
            return
        if not isinstance(payload, dict):
            return
        pubkey = payload.get("pubkey")
        if not isinstance(pubkey, str) or len(pubkey) != 64:
            return
        try:
            await asyncio.to_thread(self._store.record_agent_payment, pubkey)
        except StateStoreError as exc:
            logger.warning("Could not record the agent payment: %s", exc)

    async def _handle_single_use_paid(
        self, scope: dict[str, Any], receive: Any, send: Any, spec: EndpointSpec, token: ParsedToken
    ) -> None:
        settings = self._service.settings
        agent_npub = request_agent_npub(scope)
        scope["l402_auth"] = "single"
        scope["l402_context"] = "paid_call"
        if token.resource != spec.path:
            await self._send_unauthorized(scope, receive, send)
            return
        if token.amount_sats != spec.price_sats:
            await self._send_unauthorized(scope, receive, send)
            return

        payment_id = token.payment_id or ""
        try:
            if await asyncio.to_thread(self._store.is_consumed, payment_id):
                await self._send_unauthorized(scope, receive, send)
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

        body = await _read_request_body(receive)
        if body is None:
            return
        rejection = _prevalidation_error(spec, body)
        if rejection is not None:
            logger.info(
                "Paid request rejected before redemption: endpoint=%s status=%d",
                spec.path,
                rejection[0],
            )
            await self._reject_prevalidation(scope, receive, send, spec, body, rejection)
            return

        try:
            reservation = await asyncio.to_thread(
                self._store.reserve_token,
                payment_id=payment_id,
                payment_hash=token.payment_hash or "",
                endpoint=spec.path,
                amount_sats=spec.price_sats,
                provider=self._service.backend.provider_name,
            )
        except StateStoreError as exc:
            logger.error("State store error on %s: %s", spec.path, exc)
            await self._send_unavailable(
                scope,
                receive,
                send,
                "state_store_unavailable",
                "The payment state could not be updated. Try again shortly.",
            )
            return
        if reservation == "already_used":
            await self._send_unauthorized(scope, receive, send)
            return
        if reservation == "in_flight":
            await self._send_unauthorized(scope, receive, send)
            return
        # Guard after a successful token reservation so replayed credentials cannot burn
        # a domain's hourly quota; a 429 releases the reservation without charging.
        try:
            quota_ok, quota_reservation_id = await self._reserve_paid_cost_guards(
                scope, receive, send, spec, body, token_id=payment_id
            )
        except BaseException:
            await self._release_token_safely(payment_id)
            raise
        if not quota_ok:
            await self._release_token_safely(payment_id)
            return
        assert quota_reservation_id is not None

        # Primary verification is fully local and cryptographic: parse_authorization()
        # already checked SHA256(preimage) == payment_hash. No backend lookup is needed here.
        target_text = normalized_request_target(spec, body)
        state = BillingState()

        async def settle(response_body: bytes) -> dict[str, str] | None:
            waiver = _billing_waiver(spec, response_body)
            if waiver is not None:
                # Fair Billing: leave the single-use token unredeemed for this free result.
                await self._release_paid_quota_safely(quota_reservation_id)
                await asyncio.to_thread(self._store.release_token, payment_id)
                return {
                    "X-L402-Paid-Sats": "0",
                    "X-L402-Charged-Sats": "0",
                    "X-L402-Billing-Waiver": waiver,
                }
            if not await self._commit_paid_quota_before_settlement(quota_reservation_id):
                return None
            charged_sats, fair_reason, refunded_sats = _fair_billing(spec, response_body)
            receipt_payload, receipt_token = self._build_receipt(
                endpoint=spec.path,
                target_text=target_text,
                response_body=response_body,
                sats_charged=charged_sats,
                agent_npub=agent_npub,
            )
            refund: dict[str, Any] | None = None
            prepaid_token = ""
            if refunded_sats > 0:
                minted = self._service.create_prepaid_token(caveat_amount_sats=100)
                refund = {
                    "payment_id": minted["payment_id"],
                    "payment_hash": minted["payment_hash"],
                    "amount_sats": int(refunded_sats),
                    "balance_sats": int(refunded_sats),
                    "expires_at": int(minted["expires_at"]),
                }
                prepaid_token = str(minted["token"])
            btc_eur_rate = await self._converter.get_rate()
            try:
                settled = await asyncio.to_thread(
                    self._store.settle_token,
                    payment_id,
                    btc_eur_rate=btc_eur_rate,
                    receipt=receipt_store_fields(
                        receipt_payload,
                        payment_hash=token.payment_hash or "",
                        agent_npub=agent_npub,
                    ),
                    charged_sats=charged_sats,
                    marketplace=self._marketplace_context(spec),
                    refund=refund,
                )
            except StateStoreError as exc:
                logger.error("State store error on %s: %s", spec.path, exc)
                settled = None
            if settled is None:
                await self._rollback_paid_quota_safely(quota_reservation_id)
                return None
            if spec.path == AGENT_REPUTATION_PATH:
                await self._record_agent_payment_safely(body)
            headers = {
                "X-L402-Paid-Sats": str(charged_sats),
                "X-L402-Charged-Sats": str(charged_sats),
                "X-L402-Topup-Hint": f"{settings.public_base_url}{TOPUP_PATH}",
                RECEIPT_HEADER: receipt_token,
            }
            if fair_reason:
                headers["X-L402-Fair-Billing"] = fair_reason
                if refunded_sats > 0:
                    headers["X-L402-Refunded-Sats"] = str(refunded_sats)
            if prepaid_token:
                headers["X-L402-Prepaid-Token"] = prepaid_token
                headers["X-L402-Balance-Remaining"] = str(refunded_sats)
            if settled.milestone_reached_now:
                headers["X-Revenue-Milestone"] = f"level-1-{settings.revenue_goal_eur:.2f}-eur"
            logger.info(
                "L402 payment accepted: endpoint=%s amount_sats=%d provider=%s total_sats=%d",
                spec.path,
                charged_sats,
                self._service.backend.provider_name,
                settled.total_sats,
            )
            return headers

        async def send_state_error() -> None:
            await self._send_unavailable(
                scope,
                receive,
                send,
                "state_store_unavailable",
                "The payment was verified but could not be recorded. Try again shortly.",
            )

        async def release_reservations() -> None:
            await self._release_paid_quota_safely(quota_reservation_id)
            await self._release_token_safely(payment_id)

        send_wrapper = build_billing_send_wrapper(
            scope=scope,
            send=send,
            state=state,
            settle=settle,
            release=release_reservations,
            send_state_error=send_state_error,
            on_failed=lambda status: logger.info(
                "Paid request failed with HTTP %d; token left unused: endpoint=%s", status, spec.path
            ),
        )
        try:
            await self._call_downstream_app(scope, _replay_body(body), send_wrapper)
        finally:
            await self._release_billing_on_exit(release_reservations, state)

    async def _handle_prepaid_paid(
        self, scope: dict[str, Any], receive: Any, send: Any, spec: EndpointSpec, token: ParsedToken
    ) -> None:
        scope["l402_auth"] = "prepaid"
        scope["l402_context"] = "paid_call"
        agent_npub = request_agent_npub(scope)
        payment_id = token.payment_id or ""
        try:
            status = await asyncio.to_thread(self._store.prepaid_status, payment_id)
        except StateStoreError as exc:
            logger.error("State store error on %s: %s", spec.path, exc)
            await self._send_unavailable(
                scope,
                receive,
                send,
                "state_store_unavailable",
                "The prepaid state could not be read. Try again shortly.",
            )
            return
        if status == "expired":
            await self._send_unauthorized(scope, receive, send)
            return
        if status != "active":
            body = await _read_request_body(receive)
            if body is None:
                return
            rejection = _prevalidation_error(spec, body)
            if rejection is not None:
                await self._reject_prevalidation(scope, receive, send, spec, body, rejection)
                return
            if not await self._enforce_paid_cost_guards(
                scope, receive, send, spec, body, token_id=payment_id or None
            ):
                return
            await self._issue_challenge(
                scope,
                receive,
                send,
                spec=spec,
                reason="prepaid_not_activated",
                verified_token_id=payment_id or None,
            )
            return

        delegation_info: dict[str, Any] | None = None
        if getattr(token, "delegated", False):
            try:
                delegation_info = await asyncio.to_thread(
                    self._store.prepaid_delegation_for, payment_id
                )
            except StateStoreError as exc:
                logger.error("State store error on %s: %s", spec.path, exc)
                await self._send_unavailable(
                    scope,
                    receive,
                    send,
                    "state_store_unavailable",
                    "The delegated token state could not be read. Try again shortly.",
                )
                return
            if delegation_info is None:
                await _send_json(
                    scope,
                    receive,
                    send,
                    403,
                    {
                        "error": "delegated_token_invalid",
                        "message": "The delegated token has no active delegation record.",
                    },
                    headers={"Cache-Control": "no-store"},
                )
                return
            violation = delegation_policy_violation(delegation_info, endpoint=spec.path)
            if violation is not None:
                error_code, message = violation
                await _send_json(
                    scope,
                    receive,
                    send,
                    403,
                    {"error": error_code, "message": message},
                    headers={"Cache-Control": "no-store"},
                )
                return

        body = await _read_request_body(receive)
        if body is None:
            return
        rejection = _prevalidation_error(spec, body)
        if rejection is not None:
            await self._reject_prevalidation(scope, receive, send, spec, body, rejection)
            return
        if getattr(token, "delegated", False) and delegation_info:
            violation = delegation_policy_violation(
                delegation_info,
                endpoint=spec.path,
                target_domain=_target_domain(spec, body),
            )
            if violation is not None:
                error_code, message = violation
                await _send_json(
                    scope,
                    receive,
                    send,
                    403,
                    {"error": error_code, "message": message},
                    headers={"Cache-Control": "no-store"},
                )
                return

        loop = asyncio.get_running_loop()
        wait_deadline = loop.time() + 60.0
        while True:
            try:
                reservation = await asyncio.to_thread(
                    self._store.reserve_prepaid_hold,
                    payment_id=payment_id,
                    endpoint=spec.path,
                    amount_sats=spec.price_sats,
                )
            except StateStoreError as exc:
                logger.error("State store error on %s: %s", spec.path, exc)
                await self._send_unavailable(
                    scope,
                    receive,
                    send,
                    "state_store_unavailable",
                    "The prepaid balance could not be reserved. Try again shortly.",
                )
                return
            if reservation.wait and loop.time() < wait_deadline:
                await asyncio.sleep(random.uniform(0.08, 0.22))
                continue
            break
        if reservation.wait:
            await self._send_unavailable(
                scope,
                receive,
                send,
                "prepaid_concurrency_limited",
                "This prepaid token already has two calls in progress. Try again shortly.",
                retry_after=1,
            )
            return
        if not reservation.allowed:
            if not await self._enforce_paid_cost_guards(
                scope, receive, send, spec, body, token_id=payment_id or None
            ):
                return
            await self._issue_challenge(
                scope,
                receive,
                send,
                spec=spec,
                reason="prepaid_insufficient_balance",
                extra_headers={"X-L402-Balance-Remaining": str(reservation.balance_sats)},
                extra_body={"prepaid_balance_sats": reservation.balance_sats},
                verified_token_id=payment_id or None,
            )
            return

        hold_id = reservation.hold_id or ""
        try:
            quota_ok, quota_reservation_id = await self._reserve_paid_cost_guards(
                scope, receive, send, spec, body, token_id=payment_id
            )
        except BaseException:
            await self._release_prepaid_hold_safely(hold_id)
            raise
        if not quota_ok:
            await self._release_prepaid_hold_safely(hold_id)
            return
        assert quota_reservation_id is not None
        target_text = normalized_request_target(spec, body)
        state = BillingState()

        async def settle(response_body: bytes) -> dict[str, str] | None:
            waiver = _billing_waiver(spec, response_body)
            if waiver is not None:
                # Fair Billing: release the hold without deducting prepaid credit.
                await self._release_paid_quota_safely(quota_reservation_id)
                await asyncio.to_thread(self._store.release_prepaid_hold, hold_id)
                balance = await asyncio.to_thread(self._store.prepaid_balance, payment_id) or 0
                return {
                    "X-L402-Paid-Sats": "0",
                    "X-L402-Charged-Sats": "0",
                    "X-L402-Balance-Remaining": str(balance),
                    "X-L402-Billing-Waiver": waiver,
                }
            if not await self._commit_paid_quota_before_settlement(quota_reservation_id):
                return None
            charged_sats, fair_reason, refunded_sats = _fair_billing(spec, response_body)
            receipt_payload, receipt_token = self._build_receipt(
                endpoint=spec.path,
                target_text=target_text,
                response_body=response_body,
                sats_charged=charged_sats,
                agent_npub=agent_npub,
                payer=payment_id,
            )
            btc_eur_rate = await self._converter.get_rate()
            try:
                charge = await asyncio.to_thread(
                    self._store.settle_prepaid_hold,
                    hold_id,
                    btc_eur_rate=btc_eur_rate,
                    receipt=receipt_store_fields(
                        receipt_payload,
                        payment_hash=token.payment_hash or "",
                        agent_npub=agent_npub,
                    ),
                    charged_sats=charged_sats,
                    marketplace=self._marketplace_context(spec),
                )
            except StateStoreError as exc:
                logger.error("State store error on %s: %s", spec.path, exc)
                charge = None
            if charge is None:
                await self._rollback_paid_quota_safely(quota_reservation_id)
                return None
            if spec.path == AGENT_REPUTATION_PATH:
                await self._record_agent_payment_safely(body)
            logger.info(
                "Prepaid L402 charge accepted: endpoint=%s amount_sats=%d balance_sats=%d",
                spec.path,
                charged_sats,
                charge.balance_sats,
            )
            headers = {
                "X-L402-Paid-Sats": str(charged_sats),
                "X-L402-Charged-Sats": str(charged_sats),
                "X-L402-Balance-Remaining": str(charge.balance_sats),
                RECEIPT_HEADER: receipt_token,
            }
            if fair_reason:
                headers["X-L402-Fair-Billing"] = fair_reason
                if refunded_sats > 0:
                    headers["X-L402-Refunded-Sats"] = str(refunded_sats)
            if charge.milestone_reached_now:
                headers["X-Revenue-Milestone"] = (
                    f"level-1-{self._service.settings.revenue_goal_eur:.2f}-eur"
                )
            return headers

        async def send_state_error() -> None:
            await self._send_unavailable(
                scope,
                receive,
                send,
                "state_store_unavailable",
                "The prepaid charge could not be recorded. Try again shortly.",
            )

        async def release_reservations() -> None:
            await self._release_paid_quota_safely(quota_reservation_id)
            await self._release_prepaid_hold_safely(hold_id)

        send_wrapper = build_billing_send_wrapper(
            scope=scope,
            send=send,
            state=state,
            settle=settle,
            release=release_reservations,
            send_state_error=send_state_error,
            on_failed=lambda status: logger.info(
                "Prepaid request failed with HTTP %d; balance left untouched: endpoint=%s", status, spec.path
            ),
        )
        try:
            await self._call_downstream_app(scope, _replay_body(body), send_wrapper)
        finally:
            await self._release_billing_on_exit(release_reservations, state)

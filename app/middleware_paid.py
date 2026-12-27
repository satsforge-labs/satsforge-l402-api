"""L402 middleware handlers for free-tier and paid endpoint calls."""

from __future__ import annotations

import asyncio
import json
import random
from typing import Any
from starlette.datastructures import Headers
from .billing import BillingState, build_billing_send_wrapper
from .bounded_json import MAX_JSON_BYTES, loads_bounded
from .catalog import AGENT_REPUTATION_PATH, FIX_LOOKUP_PATH, TOPUP_PATH
from .marketplace import MARKETPLACE_CALL_PREFIX, MARKETPLACE_REGISTER_PATH
from .errors import StateStoreError
from .http_guards import get_client_ip, normalize_network_ip
from .middleware_helpers import (
    _is_scripting_user_agent,
    _prevalidation_error,
    _read_request_body,
    _replay_body,
    _request_fingerprint,
    _target_domain,
    logger,
)
from .receipts import (
    RECEIPT_HEADER,
    normalized_request_target,
    receipt_store_fields,
)


def _billing_waiver(spec: EndpointSpec, response_body: bytes) -> str | None:
    """Return the Fair Billing waiver reason for a JSON response, if any."""
    if spec.path not in (FIX_LOOKUP_PATH, AGENT_REPUTATION_PATH):
        return None
    try:
        data = loads_bounded(response_body, max_bytes=min(len(response_body), 262_144), max_depth=24)
    except (UnicodeDecodeError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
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
    for candidate in candidates:
        if spec.path == FIX_LOOKUP_PATH and candidate.get("billing_waived") is True:
            return "fix_voucher" if candidate.get("voucher_applied") is True else "no_fix_match"
        if spec.path == AGENT_REPUTATION_PATH and candidate.get("self_query") is True:
            return "own_reputation"
    return None


class PaidMixin:
    """Free-tier, single-use token and prepaid paid-call handlers."""

    async def _record_marketplace_settlement_safely(self, spec: Any) -> None:
        """Credit the maker only after the L402 or prepaid payment settled."""
        prefix = MARKETPLACE_CALL_PREFIX + "/"
        if not spec.path.startswith(prefix):
            return
        slug = spec.path[len(prefix):]
        try:
            recorded = await asyncio.to_thread(
                self._store.marketplace_record_call, slug, int(spec.price_sats)
            )
        except Exception:
            logger.exception(
                "Failed to record a settled marketplace call: endpoint=%s", spec.path
            )
            return
        if not isinstance(recorded, dict) or not recorded.get("ok"):
            logger.error(
                "Settled marketplace call could not be credited to the maker: slug=%s", slug
            )

    # ------------------------------------------------------------------
    # Paid endpoints
    # ------------------------------------------------------------------

    async def _handle_paid(self, scope: dict[str, Any], receive: Any, send: Any, spec: EndpointSpec) -> None:
        headers = Headers(scope=scope)
        authorization = headers.get("authorization")
        if authorization:
            await self._handle_authorized_paid(scope, receive, send, spec, authorization)
            return
        await self._handle_free_or_challenge(scope, receive, send, spec)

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
        # Marketplace registrations and calls are always paid: no free-tier bypass.
        if spec.path == MARKETPLACE_REGISTER_PATH or spec.path.startswith(MARKETPLACE_CALL_PREFIX + "/"):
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
        if settings.free_calls_per_window <= 0 or spec.path == "/v1/render-extract":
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
        quota_ok, quota_reservation_id = await self._reserve_paid_cost_guards(
            scope, receive, send, spec, body, token_id=payment_id
        )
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
            try:
                await asyncio.to_thread(self._store.commit_paid_quota, quota_reservation_id)
            except StateStoreError as exc:
                logger.error("Could not commit paid usage on %s: %s", spec.path, exc)
                return None
            receipt_payload, receipt_token = self._build_receipt(
                endpoint=spec.path,
                target_text=target_text,
                response_body=response_body,
                sats_charged=spec.price_sats,
            )
            btc_eur_rate = await self._converter.get_rate()
            try:
                settled = await asyncio.to_thread(
                    self._store.settle_token,
                    payment_id,
                    btc_eur_rate=btc_eur_rate,
                    receipt=receipt_store_fields(receipt_payload),
                )
            except StateStoreError as exc:
                logger.error("State store error on %s: %s", spec.path, exc)
                settled = None
            if settled is None:
                await self._rollback_paid_quota_safely(quota_reservation_id)
                return None
            await self._record_marketplace_settlement_safely(spec)
            if spec.path == AGENT_REPUTATION_PATH:
                await self._record_agent_payment_safely(body)
            headers = {
                "X-L402-Paid-Sats": str(spec.price_sats),
                "X-L402-Charged-Sats": str(spec.price_sats),
                "X-L402-Topup-Hint": f"{settings.public_base_url}{TOPUP_PATH}",
                RECEIPT_HEADER: receipt_token,
            }
            if settled.milestone_reached_now:
                headers["X-Revenue-Milestone"] = f"level-1-{settings.revenue_goal_eur:.2f}-eur"
            logger.info(
                "L402 payment accepted: endpoint=%s amount_sats=%d provider=%s total_sats=%d",
                spec.path,
                spec.price_sats,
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
            if not state.finalized:
                await release_reservations()

    async def _handle_prepaid_paid(
        self, scope: dict[str, Any], receive: Any, send: Any, spec: EndpointSpec, token: ParsedToken
    ) -> None:
        scope["l402_auth"] = "prepaid"
        scope["l402_context"] = "paid_call"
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

        body = await _read_request_body(receive)
        if body is None:
            return
        rejection = _prevalidation_error(spec, body)
        if rejection is not None:
            await self._reject_prevalidation(scope, receive, send, spec, body, rejection)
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
        quota_ok, quota_reservation_id = await self._reserve_paid_cost_guards(
            scope, receive, send, spec, body, token_id=payment_id
        )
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
            try:
                await asyncio.to_thread(self._store.commit_paid_quota, quota_reservation_id)
            except StateStoreError as exc:
                logger.error("Could not commit paid usage on %s: %s", spec.path, exc)
                return None
            receipt_payload, receipt_token = self._build_receipt(
                endpoint=spec.path,
                target_text=target_text,
                response_body=response_body,
                sats_charged=spec.price_sats,
            )
            btc_eur_rate = await self._converter.get_rate()
            try:
                charge = await asyncio.to_thread(
                    self._store.settle_prepaid_hold,
                    hold_id,
                    btc_eur_rate=btc_eur_rate,
                    receipt=receipt_store_fields(receipt_payload),
                )
            except StateStoreError as exc:
                logger.error("State store error on %s: %s", spec.path, exc)
                charge = None
            if charge is None:
                await self._rollback_paid_quota_safely(quota_reservation_id)
                return None
            await self._record_marketplace_settlement_safely(spec)
            if spec.path == AGENT_REPUTATION_PATH:
                await self._record_agent_payment_safely(body)
            logger.info(
                "Prepaid L402 charge accepted: endpoint=%s amount_sats=%d balance_sats=%d",
                spec.path,
                spec.price_sats,
                charge.balance_sats,
            )
            headers = {
                "X-L402-Paid-Sats": str(spec.price_sats),
                "X-L402-Charged-Sats": str(spec.price_sats),
                "X-L402-Balance-Remaining": str(charge.balance_sats),
                RECEIPT_HEADER: receipt_token,
            }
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
            if not state.finalized:
                await release_reservations()

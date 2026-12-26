"""L402 middleware handlers for the A2A bridge and prepaid top-up calls."""

from __future__ import annotations

import asyncio
import hashlib
from pydantic import ValidationError
from starlette.datastructures import Headers
from .a2a import (
    A2AEndpointBridge,
    A2ARequestError,
    A2AResponseBridge,
    FREE_TOOL_SPECS,
    TOOL_SPECS,
    parse_a2a_request,
    send_jsonrpc_response,
)
from .catalog import PREPAID_BALANCE_PATH, PREPAID_BALANCE_SPEC, TOPUP_PATH, TOPUP_SPEC
from .config import APP_VERSION
from .errors import LightningError, StateStoreError
from .http_guards import _send_json, encode_json_response
from .middleware_helpers import (
    _iso_epoch,
    _prevalidation_error,
    _read_request_body,
    _replay_body,
    logger,
)
from .models import TopupRequest
from .receipts import RECEIPT_HEADER, receipt_store_fields


class TopupMixin:
    """A2A JSON-RPC bridge and prepaid top-up handlers."""

    # ------------------------------------------------------------------
    # A2A JSON-RPC 2.0 bridge: POST /a2a and POST /v1/message:send
    # ------------------------------------------------------------------

    async def _handle_a2a(
        self, scope: dict[str, Any], receive: Any, send: Any, path: str
    ) -> None:
        body = await _read_request_body(receive)
        if body is None:
            return
        try:
            a2a_request = parse_a2a_request(body, endpoint_path=path)
        except A2ARequestError as exc:
            scope["l402_auth"] = "a2a"
            scope["l402_context"] = f"a2a_error:{exc.code}"
            await send_jsonrpc_response(
                scope, receive, send, exc.status_code, exc.payload(), headers={"Cache-Control": "no-store"}
            )
            return
        settings = self._service.settings
        if a2a_request.handshake is not None or a2a_request.spec is None:
            scope["l402_auth"] = "a2a_handshake"
            scope["l402_context"] = f"a2a_handshake:{a2a_request.handshake}"
            result = self._a2a_handshake_result(str(a2a_request.handshake), settings)
            await send_jsonrpc_response(
                scope,
                receive,
                send,
                200,
                {"jsonrpc": "2.0", "id": a2a_request.request_id, "result": result},
                headers={"Cache-Control": "no-store"},
            )
            return
        spec = a2a_request.spec
        bridge = A2AResponseBridge(send, request=a2a_request, settings=settings)
        endpoint_bridge = A2AEndpointBridge(self.app, request=a2a_request, settings=settings)
        # Route the canonical tool body through the same paid endpoint, free tier,
        # Fair Billing wrapper, validators and service function as POST /v1/*.
        # The inner scope keeps the outer request path intact for logs and errors.
        inner_scope = dict(scope)
        inner_scope["a2a_original_path"] = path
        if spec.kind == "free":
            # Free tools (balance, fix contribution, vault access, escrow) skip the
            # paid wrapper entirely and return their JSON through the A2A bridge.
            inner_path = PREPAID_BALANCE_PATH if spec.mcp_tool == PREPAID_BALANCE_SPEC.mcp_tool else spec.path
            inner_scope["path"] = inner_path
            inner_scope["raw_path"] = inner_path.encode("ascii")
            chosen = a2a_request.authorization
            if chosen:
                headers = [
                    (name, value)
                    for name, value in inner_scope.get("headers", [])
                    if name.lower() != b"authorization"
                ]
                headers.append((b"authorization", chosen.encode("latin-1")))
                inner_scope["headers"] = headers
            replay = b"{}" if spec.mcp_tool == PREPAID_BALANCE_SPEC.mcp_tool else a2a_request.arguments_body
            try:
                await self.app(inner_scope, _replay_body(replay), bridge)
            finally:
                for key in ("l402_auth", "l402_context"):
                    if key in inner_scope:
                        scope[key] = inner_scope[key]
            return
        inner_scope["path"] = spec.path
        inner_scope["raw_path"] = spec.path.encode("ascii")
        inner_scope["a2a_endpoint_bridge"] = endpoint_bridge
        try:
            await self._handle_paid(
                inner_scope, _replay_body(a2a_request.arguments_body), bridge, spec
            )
        finally:
            for key in ("l402_auth", "l402_context"):
                if key in inner_scope:
                    scope[key] = inner_scope[key]

    @staticmethod
    def _a2a_handshake_result(method: str, settings: Any) -> dict[str, Any]:
        if method in ("agent/getCard", "agent/getExtendedCard"):
            from .discovery import build_agent_card

            return build_agent_card(settings)
        if method == "initialize":
            return {
                "protocolVersion": "0.3.0",
                "serverInfo": {"name": "satsforge-l402-api", "version": APP_VERSION},
                "capabilities": {"tools": {"listChanged": False}},
            }
        tools: list[dict[str, Any]] = []
        paid_specs = [*TOOL_SPECS.values()]
        free_specs = [
            spec for name, spec in FREE_TOOL_SPECS.items() if name != PREPAID_BALANCE_SPEC.mcp_tool
        ]
        for spec in (*paid_specs, PREPAID_BALANCE_SPEC, *free_specs):
            tools.append(
                {
                    "name": spec.mcp_tool,
                    "title": spec.name,
                    "description": spec.summary,
                    "price_sats": spec.price_sats,
                    "endpoint": spec.path,
                    "method": spec.method,
                    "inputSchema": spec.input_schema,
                    "free": spec.kind == "free" or spec.price_sats == 0,
                }
            )
        return {"tools": tools}

    # ------------------------------------------------------------------
    # Prepaid top-up: POST /v1/topup
    # ------------------------------------------------------------------

    async def _activate_topup(
        self,
        scope: dict[str, Any],
        receive: Any,
        send: Any,
        *,
        token: ParsedToken,
        amount_sats: int,
        settlement_checked: bool = False,
    ) -> None:
        payment_id = token.payment_id or ""
        try:
            lock_state = await asyncio.to_thread(self._store.lock_prepaid_activation, payment_id)
        except StateStoreError as exc:
            logger.error("State store error on %s: %s", TOPUP_SPEC.path, exc)
            await self._send_unavailable(
                scope,
                receive,
                send,
                "state_store_unavailable",
                "The payment state could not be updated. Try again shortly.",
            )
            return
        if lock_state == "already_active":
            try:
                balance = await asyncio.to_thread(self._store.prepaid_balance, payment_id) or 0
            except StateStoreError as exc:
                logger.error("State store error on %s: %s", TOPUP_SPEC.path, exc)
                await self._send_unavailable(
                    scope,
                    receive,
                    send,
                    "state_store_unavailable",
                    "The payment state could not be read. Try again shortly.",
                )
                return
            await self._send_topup_active(
                scope, receive, send, token=token, balance_sats=balance, activated_now=False
            )
            return
        if lock_state == "in_flight":
            # Reuse the token's stored challenge so concurrent activations do not mint
            # fresh invoices or trip the per-IP open-invoice quota.
            try:
                record = await asyncio.to_thread(self._store.challenge_for_payment, payment_id)
            except StateStoreError:
                record = None
            reuse = (
                self._challenge_from_record(record, self._service.now())
                if record is not None
                else None
            )
            await self._issue_challenge(
                scope,
                receive,
                send,
                spec=TOPUP_SPEC,
                reason="token_in_use",
                amount_sats=amount_sats,
                verified_token_id=payment_id or None,
                reuse_challenge=reuse,
            )
            return
        if not settlement_checked:
            try:
                check = await self._service.check_settlement(token)
            except LightningError as exc:
                logger.error("Lightning verification error on %s: %s", TOPUP_SPEC.path, exc)
                await self._release_prepaid_lock_safely(payment_id)
                await self._send_unavailable(
                    scope,
                    receive,
                    send,
                    "lightning_unavailable",
                    "Payment verification is temporarily unavailable. Try again shortly.",
                    reason=self._lightning_failure_reason(exc),
                    retry_after=getattr(exc, "retry_after_seconds", None) or 5,
                )
                return
            if not check.ok:
                await self._release_prepaid_lock_safely(payment_id)
                await self._issue_challenge(
                    scope,
                    receive,
                    send,
                    spec=TOPUP_SPEC,
                    reason=check.reason or "payment_not_settled",
                    amount_sats=amount_sats,
                    verified_token_id=payment_id or None,
                )
                return
        btc_eur_rate = await self._converter.get_rate()
        # The activation response body is fully determined before the database write,
        # so the receipt can commit to its exact SHA-256 inside the same transaction.
        response_payload = self._topup_payload(token, amount_sats)
        receipt_payload, receipt_token = self._build_receipt(
            endpoint=TOPUP_PATH,
            target_text=f"amount_sats={amount_sats}",
            response_body=encode_json_response(response_payload),
            sats_charged=amount_sats,
        )
        try:
            activation = await asyncio.to_thread(
                self._store.activate_prepaid,
                payment_id=payment_id,
                payment_hash=token.payment_hash or "",
                amount_sats=amount_sats,
                expires_at=token.expires_at,
                provider=self._service.backend.provider_name,
                btc_eur_rate=btc_eur_rate,
                extend_from_now=True,
                receipt=receipt_store_fields(receipt_payload),
            )
        except StateStoreError as exc:
            logger.error("State store error on %s: %s", TOPUP_SPEC.path, exc)
            await self._release_prepaid_lock_safely(payment_id)
            await self._send_unavailable(
                scope,
                receive,
                send,
                "state_store_unavailable",
                "The payment was verified but could not be recorded. Try again shortly.",
            )
            return
        anchored_receipt = (
            receipt_token
            if activation.activated_now and activation.balance_sats == amount_sats
            else None
        )
        await self._send_topup_active(
            scope,
            receive,
            send,
            token=token,
            balance_sats=activation.balance_sats,
            activated_now=activation.activated_now,
            milestone=activation.milestone_reached_now,
            receipt_token=anchored_receipt,
        )

    async def _reject_prevalidation(
        self,
        scope: dict[str, Any],
        receive: Any,
        send: Any,
        spec: EndpointSpec,
        body: bytes,
        rejection: tuple[int, dict[str, Any], dict[str, str]],
    ) -> None:
        """Reject invalid input and apply a global cooldown to repeated fuzzed payloads."""
        status_code, payload, extra_headers = rejection
        fingerprint = "invalid:" + hashlib.sha256(
            spec.path.encode("utf-8") + b"\x00" + body
        ).hexdigest()
        retry = 0
        recorder = getattr(self._store, "record_invalid_payload", None)
        if callable(recorder):
            try:
                retry = await asyncio.to_thread(recorder, fingerprint)
            except StateStoreError:
                retry = 0
        if retry > 0:
            await _send_json(
                scope,
                receive,
                send,
                429,
                {
                    "error": "rate_limit_exceeded",
                    "message": "Too many invalid requests. Slow down and retry later.",
                    "retry_after_seconds": int(retry),
                },
                headers={"Retry-After": str(int(retry)), "Cache-Control": "no-store"},
            )
            return
        await _send_json(
            scope,
            receive,
            send,
            status_code,
            payload,
            headers={**extra_headers, "Cache-Control": "no-store"},
        )

    async def _handle_topup(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        headers = Headers(scope=scope)
        authorization = headers.get("authorization")
        body = await _read_request_body(receive)
        if body is None:
            return
        rejection = _prevalidation_error(TOPUP_SPEC, body)
        if rejection is not None:
            await self._reject_prevalidation(scope, receive, send, TOPUP_SPEC, body, rejection)
            return
        try:
            request_model = TopupRequest.model_validate_json(body)
        except ValidationError:  # pragma: no cover - already handled by _prevalidation_error
            return
        amount_sats = int(request_model.amount_sats)

        if not authorization:
            await self._issue_challenge(
                scope, receive, send, spec=TOPUP_SPEC, reason="missing_authorization", amount_sats=amount_sats
            )
            return

        token = self._service.parse_authorization(authorization, for_activation=True)
        if not token.valid and token.reason == "token_expired":
            # A prepaid macaroon that was already activated stays valid for paid endpoints.
            # Retrying POST /v1/topup with it after the invoice expiry returns the active
            # balance. If no prepaid row exists yet, check settlement once more: an invoice
            # paid before expiry is still credited through the normal activation path.
            existing = self._service.parse_authorization(authorization)
            if existing.valid and existing.kind == "prepaid" and existing.amount_sats == amount_sats:
                payment_id = existing.payment_id or ""
                if await self._reject_demo_token_in_live(scope, receive, send, payment_id):
                    return
                try:
                    status = await asyncio.to_thread(self._store.prepaid_status, payment_id)
                    balance: int | None = None
                    if status == "active":
                        balance = await asyncio.to_thread(self._store.prepaid_balance, payment_id) or 0
                except StateStoreError as exc:
                    logger.error("State store error on %s: %s", TOPUP_SPEC.path, exc)
                    await self._send_unavailable(
                        scope,
                        receive,
                        send,
                        "state_store_unavailable",
                        "The payment state could not be read. Try again shortly.",
                    )
                    return
                if balance is not None:
                    await self._send_topup_active(
                        scope, receive, send, token=existing, balance_sats=balance, activated_now=False
                    )
                    return
                if status is None:
                    try:
                        settled_check = await self._service.check_settlement(existing)
                    except LightningError as exc:
                        logger.error("Lightning verification error on %s: %s", TOPUP_SPEC.path, exc)
                        await self._send_unavailable(
                            scope,
                            receive,
                            send,
                            "lightning_unavailable",
                            "Payment verification is temporarily unavailable. Try again shortly.",
                            reason=self._lightning_failure_reason(exc),
                            retry_after=getattr(exc, "retry_after_seconds", None) or 5,
                        )
                        return
                    if settled_check.ok:
                        await self._activate_topup(
                            scope,
                            receive,
                            send,
                            token=existing,
                            amount_sats=amount_sats,
                            settlement_checked=True,
                        )
                        return
        if not token.valid:
            await self._send_unauthorized(scope, receive, send)
            return
        if token.kind != "prepaid":
            await self._send_unauthorized(scope, receive, send)
            return
        if token.amount_sats != amount_sats:
            await self._send_unauthorized(scope, receive, send)
            return
        if await self._reject_demo_token_in_live(scope, receive, send, token.payment_id or ""):
            return
        await self._activate_topup(
            scope, receive, send, token=token, amount_sats=amount_sats
        )

    @staticmethod
    def _topup_payload(token: ParsedToken, balance_sats: int) -> dict[str, Any]:
        return {
            "status": "active",
            "amount_sats": token.amount_sats,
            "balance_sats": balance_sats,
            "payment_id": token.payment_id,
            "expires_at": _iso_epoch(token.expires_at or 0),
            "message": (
                "Prepaid balance is active. Send this macaroon and preimage as "
                "'Authorization: L402 <macaroon>:<preimage>' to any paid endpoint. "
                "Each successful call deducts that endpoint's price."
            ),
        }

    async def _send_topup_active(
        self,
        scope: dict[str, Any],
        receive: Any,
        send: Any,
        *,
        token: ParsedToken,
        balance_sats: int,
        activated_now: bool,
        milestone: bool = False,
        receipt_token: str | None = None,
    ) -> None:
        settings = self._service.settings
        payload = self._topup_payload(token, balance_sats)
        response_headers = {
            "X-L402-Balance-Remaining": str(balance_sats),
            "Cache-Control": "no-store",
        }
        if activated_now:
            response_headers["X-L402-Paid-Sats"] = str(token.amount_sats)
        if milestone:
            response_headers["X-Revenue-Milestone"] = f"level-1-{settings.revenue_goal_eur:.2f}-eur"
        if receipt_token:
            response_headers[RECEIPT_HEADER] = receipt_token
        await _send_json(scope, receive, send, 200, payload, headers=response_headers)

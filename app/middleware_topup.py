"""L402 middleware handlers for the A2A bridge and prepaid top-up calls."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
from pydantic import ValidationError
from starlette.datastructures import Headers
from .a2a import (
    A2AEndpointBridge,
    A2ARequestError,
    A2AResponseBridge,
    FREE_TOOL_SPECS,
    TOOL_SPECS,
    build_input_required_result,
    parse_a2a_request,
    send_jsonrpc_response,
)
from .catalog import (
    PREPAID_BALANCE_PATH,
    PREPAID_BALANCE_SPEC,
    TOPUP_PATH,
    TOPUP_SPEC,
    WEBHOOK_BOX_PATH,
    topup_bonus_sats,
    topup_credited_sats,
)
from .config import APP_VERSION
from .errors import AppError, LightningError, StateStoreError
from .http_guards import _send_json, encode_json_response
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
from .middleware_helpers import (
    _iso_epoch,
    _prevalidation_error,
    _read_request_body,
    _replay_body,
    logger,
    request_agent_npub,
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
        if a2a_request.input_required:
            await send_jsonrpc_response(
                scope,
                receive,
                send,
                200,
                build_input_required_result(a2a_request),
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
            inner_body = b"{}" if spec.mcp_tool == PREPAID_BALANCE_SPEC.mcp_tool else a2a_request.arguments_body
            extra_headers: list[tuple[bytes, bytes]] = []
            if spec.mcp_tool == "webhook_inspect":
                from urllib.parse import quote as _quote

                try:
                    _webhook_args = json.loads(a2a_request.arguments_body.decode("ascii"))
                except (UnicodeDecodeError, ValueError):
                    _webhook_args = {}
                if not isinstance(_webhook_args, dict):
                    _webhook_args = {}
                _box_id = str(_webhook_args.get("box_id") or "")
                _read_token = str(_webhook_args.get("read_token") or "")
                inner_path = WEBHOOK_BOX_PATH + "/" + _quote(_box_id, safe="")
                inner_scope["method"] = "GET"
                inner_body = b""
                if _read_token:
                    extra_headers.append((b"x-read-token", _read_token.encode("latin-1", errors="ignore")))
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
            if extra_headers:
                headers = [
                    (name, value)
                    for name, value in inner_scope.get("headers", [])
                    if name.lower() not in {header_name for header_name, _ in extra_headers}
                ]
                headers.extend(extra_headers)
                inner_scope["headers"] = headers
            try:
                await self.app(inner_scope, _replay_body(inner_body), bridge)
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
        agent_npub = request_agent_npub(scope)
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
        credited_expected = topup_credited_sats(amount_sats)
        response_payload = self._topup_payload(token, credited_expected)
        receipt_payload, receipt_token = self._build_receipt(
            endpoint=TOPUP_PATH,
            target_text=f"amount_sats={amount_sats}",
            response_body=encode_json_response(response_payload),
            sats_charged=amount_sats,
            agent_npub=agent_npub,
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
                receipt=receipt_store_fields(
                    receipt_payload,
                    payment_hash=token.payment_hash or "",
                    agent_npub=agent_npub,
                ),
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
            if activation.activated_now and activation.balance_sats == credited_expected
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
        rail = str(getattr(request_model, "rail", "lightning") or "lightning")
        has_x402_header = any(headers.get(name) for name in X402_HEADER_NAMES)
        if rail == "x402" or has_x402_header:
            await self._handle_topup_x402(scope, receive, send, amount_sats, headers)
            return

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

    async def _handle_topup_x402(
        self,
        scope: dict[str, Any],
        receive: Any,
        send: Any,
        amount_sats: int,
        headers: Headers,
    ) -> None:
        settings = self._service.settings
        agent_npub = request_agent_npub(scope)
        if not x402_enabled(settings):
            await _send_json(
                scope, receive, send, 400,
                {
                    "error": "x402_disabled",
                    "message": "The x402 rail is not enabled on this server. Use the Lightning top-up rail.",
                    "payment_rail": "x402_base_usdc",
                },
                headers={"Cache-Control": "no-store"},
            )
            return
        tx_hash, header_error, quote_token = extract_x402_payment_details(headers)
        if header_error or not tx_hash:
            await self._issue_challenge(
                scope, receive, send, spec=TOPUP_SPEC, reason="x402_payment_required", amount_sats=amount_sats
            )
            return
        quote_payload: dict[str, Any] | None = None
        if quote_token is not None:
            try:
                quote_payload = self._x402_quotes.verify(
                    quote_token,
                    endpoint=TOPUP_PATH,
                    amount_sats=amount_sats,
                    price_sats=amount_sats,
                )
            except AppError as exc:
                await _send_json(
                    scope,
                    receive,
                    send,
                    400,
                    {
                        "error": str(getattr(exc, "error_code", "invalid_x402_quote")),
                        "message": exc.message,
                        "payment_rail": "x402_base_usdc",
                    },
                    headers={"Cache-Control": "no-store"},
                )
                return
        if getattr(self, "_fetcher", None) is None:
            await _send_json(
                scope, receive, send, 503,
                {"error": "x402_unavailable", "message": "x402 verification is not available."},
                headers={"Cache-Control": "no-store"},
            )
            return
        try:
            reservation = await asyncio.to_thread(self._store.x402_reserve_tx, tx_hash)
        except StateStoreError:
            await self._send_unavailable(scope, receive, send, "state_store_unavailable", "The payment state could not be read. Try again shortly.")
            return
        reservation_status = str(reservation.get("status") or "")
        if reservation_status in ("already_used", "in_flight"):
            error = "x402_tx_already_used" if reservation_status == "already_used" else "x402_tx_in_flight"
            message = (
                "This Base transaction hash was already credited and cannot be replayed."
                if reservation_status == "already_used"
                else "This Base transaction hash is already being verified. Retry shortly."
            )
            await _send_json(
                scope, receive, send, 409,
                {"error": error, "message": message, "payment_rail": "x402_base_usdc"},
                headers={"Cache-Control": "no-store"},
            )
            return
        if reservation_status == "permanently_rejected":
            await _send_json(
                scope, receive, send, 402,
                {
                    "error": str(reservation.get("error") or "x402_tx_permanently_rejected"),
                    "message": str(reservation.get("message") or "This Base transaction hash is permanently rejected."),
                    "payment_rail": "x402_base_usdc",
                    "tx_hash": tx_hash,
                    "permanently_rejected": True,
                },
                headers={"Cache-Control": "no-store"},
            )
            return
        if reservation_status != "reserved" or not reservation.get("claim_token"):
            await self._send_unavailable(scope, receive, send, "state_store_unavailable", "The payment state could not be reserved. Try again shortly.")
            return
        claim_token = str(reservation["claim_token"])
        reservation_active = True

        async def release_reservation() -> None:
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
        except Exception:
            await release_reservation()
            raise
        if quote_payload is not None:
            required_micro = int(quote_payload["required_micro_usdc"])
        else:
            required_micro = usdc_micro_for_sats(amount_sats, usd_rate)
        try:
            verification = await verify_usdc_transfer(
                self._fetcher, settings, tx_hash, required_micro=required_micro
            )
        except AppError as exc:
            await release_reservation()
            await _send_json(
                scope, receive, send, int(getattr(exc, "status_code", 503)),
                {"error": getattr(exc, "error_code", "x402_error"), "message": exc.message, **exc.details},
                headers={"Cache-Control": "no-store"},
            )
            return
        except Exception as exc:
            await release_reservation()
            logger.warning("Unexpected x402 verification failure: %s", type(exc).__name__)
            await _send_json(
                scope, receive, send, 503,
                {"error": "x402_rpc_unavailable", "message": "The Base RPC endpoint could not verify the payment. Try again shortly."},
                headers={"Cache-Control": "no-store"},
            )
            return
        if not verification.get("ok"):
            error = str(verification.get("error") or "x402_payment_invalid")
            message = str(verification.get("message") or "The on-chain payment is not sufficient.")
            if error in X402_TRANSIENT_VERIFICATION_ERRORS:
                await release_reservation()
                if "message" not in verification:
                    message = (
                        "The transaction does not have enough confirmations yet. Retry shortly."
                        if error == "x402_tx_confirming"
                        else "The transaction is not confirmed yet."
                    )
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
                    await _send_json(
                        scope, receive, send, 409,
                        {"error": "x402_tx_already_used", "message": "This Base transaction hash was already credited and cannot be replayed."},
                        headers={"Cache-Control": "no-store"},
                    )
                    return
                if marked.get("claim_lost"):
                    await _send_json(
                        scope, receive, send, 409,
                        {"error": "x402_tx_claim_lost", "message": "The transaction reservation is no longer held by this request."},
                        headers={"Cache-Control": "no-store"},
                    )
                    return
            accepts = build_x402_accepts(
                settings, resource=TOPUP_PATH, price_sats=amount_sats,
                btc_usd_rate=usd_rate, description="Prepaid top-up via USDC on Base",
                quote_service=self._x402_quotes,
            )
            body_out: dict[str, Any] = {
                "error": error,
                "message": message,
                "payment_rail": "x402_base_usdc",
                "accepts": accepts,
                "x402": {"x402Version": 1, "accepts": accepts},
                "paid_micro_usdc": verification.get("paid_micro_usdc", 0),
                "required_micro_usdc": required_micro,
                "tx_hash": tx_hash,
            }
            if "confirmations" in verification:
                body_out["confirmations"] = verification.get("confirmations")
            if "required_confirmations" in verification:
                body_out["required_confirmations"] = verification.get("required_confirmations")
            await _send_json(
                scope, receive, send, 402, body_out, headers={"Cache-Control": "no-store"}
            )
            return
        paid_micro = int(verification.get("paid_micro_usdc") or 0)
        if quote_payload is not None:
            paid_sats_equivalent = int(quote_payload["price_sats"])
        else:
            paid_sats_equivalent = sats_equivalent_for_micro(paid_micro, usd_rate)
        received_sats = max(int(amount_sats), int(paid_sats_equivalent))
        overpayment_sats = max(0, paid_sats_equivalent - amount_sats)
        bonus = topup_credited_sats(amount_sats) - amount_sats
        credited = amount_sats + bonus + overpayment_sats
        minted = self._service.create_prepaid_token(caveat_amount_sats=amount_sats)
        payment_id = str(minted["payment_id"])
        payment_hash = str(minted["payment_hash"])
        expires_at = int(minted["expires_at"])
        expires_iso = _iso_epoch(expires_at)
        payload: dict[str, Any] = {
            "status": "active",
            "rail": "x402_base_usdc",
            "amount_sats": amount_sats,
            "received_sats": received_sats,
            "paid_sats_equivalent": received_sats,
            "bonus_sats": bonus,
            "overpayment_sats": overpayment_sats,
            "credited_sats": credited,
            "balance_sats": credited,
            "payment_id": payment_id,
            "expires_at": expires_iso,
            "macaroon": str(minted["macaroon"]),
            "l402_prepaid_token": str(minted["token"]),
            "message": (
                "Prepaid balance is active. Send the returned prepaid L402 token as "
                "'Authorization: L402 <macaroon>:<preimage>' to any paid endpoint. "
                "Each successful call deducts that endpoint's price."
            ),
        }
        receipt_payload, receipt_token = self._build_receipt(
            endpoint=TOPUP_PATH,
            target_text=f"amount_sats={amount_sats};rail=x402",
            response_body=encode_json_response(payload),
            sats_charged=received_sats,
            agent_npub=agent_npub,
            payer=str(verification.get("payer") or ""),
        )
        try:
            btc_eur_rate = await self._converter.get_rate()
        except Exception:
            await release_reservation()
            raise
        try:
            result = await asyncio.to_thread(
                self._store.x402_credit_topup,
                tx_hash=tx_hash,
                payer=str(verification.get("payer") or ""),
                paid_micro_usdc=paid_micro,
                amount_sats=amount_sats,
                credited_sats=credited,
                received_sats=received_sats,
                payment_id=payment_id,
                payment_hash=payment_hash,
                expires_at=expires_at,
                btc_eur_rate=btc_eur_rate,
                receipt=receipt_store_fields(
                    receipt_payload,
                    payment_hash=payment_hash,
                    tx_hash=tx_hash,
                    payer=str(verification.get("payer") or ""),
                    agent_npub=agent_npub,
                ),
                claim_token=claim_token,
                block_number=verification.get("block_number"),
                block_hash=str(verification.get("block_hash") or ""),
            )
        except StateStoreError as exc:
            await release_reservation()
            logger.error("State store error on %s: %s", TOPUP_PATH, exc)
            await self._send_unavailable(scope, receive, send, "state_store_unavailable", "The payment was verified but could not be recorded. Retry with the same X-PAYMENT.")
            return
        if not result or not result.get("settled"):
            if result and result.get("claim_lost"):
                reservation_active = False
                await _send_json(
                    scope, receive, send, 409,
                    {"error": "x402_tx_claim_lost", "message": "The transaction reservation is no longer held by this request."},
                    headers={"Cache-Control": "no-store"},
                )
                return
            await release_reservation()
            await _send_json(
                scope, receive, send, 409,
                {"error": "x402_tx_already_used", "message": "This Base transaction hash was already credited and cannot be replayed."},
                headers={"Cache-Control": "no-store"},
            )
            return
        reservation_active = False
        headers_out = {
            "X-L402-Balance-Remaining": str(credited),
            "X-L402-Paid-Sats": str(amount_sats),
            "X-L402-Bonus-Sats": str(bonus),
            "X-L402-Prepaid-Token": str(minted["token"]),
            "X-PAYMENT-RESPONSE": base64.b64encode(
                json.dumps(
                    {"success": True, "tx_hash": tx_hash, "network": "eip155:8453", "rail": "x402_base_usdc"},
                    separators=(",", ":"),
                ).encode("utf-8")
            ).decode("ascii"),
            RECEIPT_HEADER: receipt_token,
            "Cache-Control": "no-store",
        }
        logger.info(
            "x402 top-up credited: amount_sats=%d received_sats=%d credited_sats=%d tx=%s",
            amount_sats, received_sats, credited, tx_hash[:18],
        )
        await _send_json(scope, receive, send, 200, payload, headers=headers_out)

    @staticmethod
    def _topup_payload(token: ParsedToken, balance_sats: int) -> dict[str, Any]:
        amount = int(token.amount_sats or 0)
        bonus = max(0, int(balance_sats) - amount) if balance_sats >= amount else topup_bonus_sats(amount)
        return {
            "status": "active",
            "rail": "lightning_l402",
            "amount_sats": token.amount_sats,
            "bonus_sats": bonus,
            "credited_sats": int(balance_sats),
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

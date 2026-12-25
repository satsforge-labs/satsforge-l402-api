"""Billing finalizer shared by the free tier, single-use tokens and prepaid credit.

Paid modes reserve their unit (single-use token or prepaid hold) before the request
runs. For HTTP 2xx responses the finalizer buffers the response body, settles the
reservation with that exact body (so a receipt can commit to its SHA-256), adds the
billing and receipt headers and then releases the buffered response:

- HTTP 2xx: settle the reservation and add the mode's billing headers.
- Any other status: release the reservation and pass the response through untouched.
- State-store failure while settling: suppress the original response and send a 503
  ``state_store_unavailable`` so a client is never charged without a recorded payment.

Free-tier slots are committed before the downstream call; the finalizer only attaches
their quota headers to a successful response. If a paid request ends without any
response (client disconnect, exception), the caller's ``finally`` block releases the
reservation.
"""

from __future__ import annotations

import inspect
from dataclasses import dataclass
from typing import Any, Awaitable, Callable

from starlette.datastructures import MutableHeaders

from .errors import StateStoreError


@dataclass
class BillingState:
    finalized: bool = False
    suppress: bool = False


def build_billing_send_wrapper(
    *,
    scope: dict[str, Any],
    send: Callable[..., Awaitable[None]],
    state: BillingState,
    settle: Callable[[bytes], Awaitable[dict[str, str] | None]],
    release: Callable[[], Any],
    send_state_error: Callable[[], Awaitable[None]],
    on_failed: Callable[[int], None] | None = None,
) -> Callable[[dict[str, Any]], Awaitable[None]]:
    """Build a ``send`` wrapper that settles on HTTP 2xx and releases on any other status.

    ``settle`` receives the exact response body bytes and returns the billing headers to
    add, or ``None`` when the reservation could not be settled (a StateStoreError is
    treated the same way).
    """

    async def _release() -> None:
        result = release()
        if inspect.isawaitable(result):
            await result

    pending_start: dict[str, Any] | None = None
    body_chunks: list[bytes] = []

    async def send_wrapper(message: dict[str, Any]) -> None:
        nonlocal pending_start, body_chunks
        if state.suppress:
            return
        message_type = message.get("type")
        if message_type == "http.response.start":
            status_code = int(message.get("status", 500))
            if 200 <= status_code < 300:
                pending_start = dict(message)
                pending_start["headers"] = list(message.get("headers", []))
                body_chunks = []
                return
            await _release()
            state.finalized = True
            if on_failed is not None:
                on_failed(status_code)
            await send(message)
            return
        if message_type == "http.response.body" and pending_start is not None:
            body_chunks.append(bytes(message.get("body", b"") or b""))
            if message.get("more_body", False):
                return
            response_body = b"".join(body_chunks)
            start = pending_start
            pending_start = None
            body_chunks = []
            try:
                extra_headers = await settle(response_body)
            except StateStoreError:
                extra_headers = None
            if extra_headers is None:
                await _release()
                state.finalized = True
                state.suppress = True
                await send_state_error()
                return
            state.finalized = True
            response_headers = MutableHeaders(scope=start)
            for name, value in extra_headers.items():
                response_headers[name] = value
            response_headers["Cache-Control"] = "no-store"
            await send(start)
            await send(
                {"type": "http.response.body", "body": response_body, "more_body": False}
            )
            return
        await send(message)

    return send_wrapper

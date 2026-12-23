"""Billing finalizer shared by the free tier, single-use tokens and prepaid credit.

Each paid mode reserves its unit (free-call slot, single-use token or prepaid hold)
before the request runs. The finalizer watches the ASGI response start message:

- HTTP 200: settle the reservation and add the mode's billing headers.
- Any other status: release the reservation and leave the balance or token untouched.
- State-store failure while settling: suppress the original response and send a 503
  ``state_store_unavailable`` so a client is never charged without a recorded payment.

If the request ends without any response (client disconnect, exception), the caller's
``finally`` block releases the reservation.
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
    settle: Callable[[], Awaitable[dict[str, str] | None]],
    release: Callable[[], Any],
    send_state_error: Callable[[], Awaitable[None]],
    on_failed: Callable[[int], None] | None = None,
) -> Callable[[dict[str, Any]], Awaitable[None]]:
    """Build a ``send`` wrapper that settles on HTTP 200 and releases on any other status.

    ``settle`` returns the billing headers to add, or ``None`` when the reservation could
    not be settled (a StateStoreError is treated the same way).
    """

    async def _release() -> None:
        result = release()
        if inspect.isawaitable(result):
            await result

    async def send_wrapper(message: dict[str, Any]) -> None:
        if state.suppress:
            return
        if message["type"] == "http.response.start":
            status_code = int(message.get("status", 500))
            if status_code == 200:
                try:
                    extra_headers = await settle()
                except StateStoreError:
                    extra_headers = None
                if extra_headers is None:
                    await _release()
                    state.finalized = True
                    state.suppress = True
                    await send_state_error()
                    return
                state.finalized = True
                response_headers = MutableHeaders(scope=message)
                for name, value in extra_headers.items():
                    response_headers[name] = value
                response_headers["Cache-Control"] = "no-store"
            else:
                await _release()
                state.finalized = True
                if on_failed is not None:
                    on_failed(status_code)
            await send(message)
            return
        await send(message)

    return send_wrapper

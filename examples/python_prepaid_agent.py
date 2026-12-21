#!/usr/bin/env python3
"""Autonomous L402 prepaid-credit agent example for the L402 Web Tools API.

Standard-library Python only (optional real Lightning payments use nostr-sdk
from requirements.txt).

1. POST /v1/web-search and /v1/render-extract without Authorization first.
   Every client IP gets 5 free calls per rolling 24 hours.
2. On HTTP 402, buy prepaid credit with POST /v1/topup (100, 500 or 5000 sats),
   activate it with the Lightning preimage, and retry with
   "Authorization: L402 <macaroon>:<preimage>".
3. Reuse the macaroon on later paid calls. Successful calls deduct the endpoint
   price and return X-L402-Balance-Remaining.

In DEMO_MODE=true the 402 body includes demo_preimage, so no wallet is needed.
For real sats, set L402_NWC_URL to a Nostr Wallet Connect connection string.

Environment:
    L402_API_BASE_URL      default https://satsforge.tail55ceab.ts.net
    L402_TOPUP_SATS        100, 500 or 5000 (default 100)
    L402_NWC_URL           optional Nostr Wallet Connect connection string
    L402_SKIP_FREE_TIER=1  buy prepaid credit before the first call

Security: the macaroon and preimage are payment credentials. Keep them private.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import sys
import urllib.error
import urllib.request
from typing import Any

TOPUP_AMOUNTS = (100, 500, 5000)
PREIMAGE_RE = re.compile(r"^[0-9a-f]{64}$")


class AgentError(RuntimeError):
    """The API refused a request or a payment could not be completed."""


def _as_int(value: Any) -> int | None:
    if value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _valid_preimage(value: Any, source: str) -> str:
    if not isinstance(value, str) or not PREIMAGE_RE.fullmatch(value.strip().lower()):
        raise AgentError(f"{source} did not provide a valid 64-hex payment preimage.")
    return value.strip().lower()


async def _pay_invoice_nwc(nwc_url: str, invoice: str) -> str:
    """Pay a BOLT-11 invoice with a Nostr Wallet Connect wallet (optional dependency)."""
    try:
        import nostr_sdk
    except ImportError as exc:
        raise AgentError(
            "L402_NWC_URL is set, but nostr-sdk is not installed. "
            "Run: pip install -r requirements.txt"
        ) from exc
    try:
        nwc = nostr_sdk.NostrWalletConnectBuilder(nostr_sdk.NostrWalletConnectUri.parse(nwc_url)).build()
        try:
            result = await nwc.pay_invoice(nostr_sdk.PayInvoiceRequest(id=None, invoice=invoice, amount=None))
        finally:
            try:
                await nwc.client().shutdown()
            except Exception:
                pass
    except Exception as exc:
        raise AgentError(f"NWC payment failed ({type(exc).__name__}).") from exc
    return _valid_preimage(getattr(result, "preimage", None), "The NWC wallet")


class L402Agent:
    """Calls paid endpoints: free tier first, then prepaid credit after HTTP 402."""

    def __init__(self, base_url: str, topup_sats: int = 100, nwc_url: str | None = None) -> None:
        self.base_url = base_url.rstrip("/")
        if not self.base_url.startswith(("http://", "https://")):
            raise ValueError("L402_API_BASE_URL must start with http:// or https://")
        if topup_sats not in TOPUP_AMOUNTS:
            raise ValueError(f"L402_TOPUP_SATS must be one of {TOPUP_AMOUNTS}")
        self.topup_sats = topup_sats
        self.nwc_url = nwc_url
        self.macaroon: str | None = None
        self.preimage: str | None = None
        self.balance_sats: int | None = None
        self.free_tier_exhausted = False

    def _post(
        self, path: str, payload: dict[str, Any], authorization: str | None = None
    ) -> tuple[int, dict[str, str], dict[str, Any]]:
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if authorization:
            headers["Authorization"] = authorization
        request = urllib.request.Request(
            f"{self.base_url}{path}", data=json.dumps(payload).encode(), headers=headers, method="POST"
        )
        try:
            with urllib.request.urlopen(request, timeout=90) as response:
                status, response_headers, raw = response.status, response.headers, response.read()
        except urllib.error.HTTPError as exc:
            status, response_headers, raw = exc.code, exc.headers, exc.read()
        except urllib.error.URLError as exc:
            raise AgentError(f"Could not reach the API at {self.base_url} ({exc.reason}).") from exc
        try:
            body = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise AgentError(f"HTTP {status}: the API returned a non-JSON body.") from exc
        if not isinstance(body, dict):
            raise AgentError(f"HTTP {status}: the API returned an unexpected JSON value.")
        return status, {key.lower(): value for key, value in response_headers.items()}, body

    def _obtain_preimage(self, challenge: dict[str, Any]) -> str:
        if challenge.get("demo_mode") is True and challenge.get("demo_preimage"):
            return _valid_preimage(challenge["demo_preimage"], "The demo configuration")
        invoice = challenge.get("invoice")
        if not isinstance(invoice, str) or not invoice:
            raise AgentError("The API returned HTTP 402 without a Lightning invoice.")
        if self.nwc_url:
            return asyncio.run(_pay_invoice_nwc(self.nwc_url, invoice))
        raise AgentError(
            "Payment is required, but no wallet is configured. Set L402_NWC_URL to a "
            "Nostr Wallet Connect string, or run the API with DEMO_MODE=true. "
            f"Invoice: {invoice}"
        )

    def _choose_topup_amount(self, challenge: dict[str, Any]) -> int:
        topup = challenge.get("topup")
        allowed = topup.get("amounts_sats") if isinstance(topup, dict) else None
        if isinstance(allowed, list) and allowed and all(isinstance(item, int) for item in allowed):
            if self.topup_sats in allowed:
                return self.topup_sats
            higher = [amount for amount in sorted(allowed) if amount >= self.topup_sats]
            return higher[0] if higher else max(allowed)
        return self.topup_sats

    def buy_credit(self, amount_sats: int | None = None) -> None:
        """Buy prepaid credit with POST /v1/topup and activate the macaroon."""
        amount = self.topup_sats if amount_sats is None else amount_sats
        payload = {"amount_sats": amount}
        status, _headers, challenge = self._post("/v1/topup", payload)
        if status != 402:
            detail = challenge.get("message") or challenge.get("error") or f"HTTP {status}"
            raise AgentError(f"POST /v1/topup failed: {detail}")
        macaroon = challenge.get("macaroon")
        if not isinstance(macaroon, str) or not macaroon:
            raise AgentError("The top-up challenge did not include a macaroon.")
        preimage = self._obtain_preimage(challenge)
        status, headers, activated = self._post(
            "/v1/topup", payload, authorization=f"L402 {macaroon}:{preimage}"
        )
        if status != 200 or activated.get("status") != "active":
            detail = activated.get("message") or activated.get("error") or f"HTTP {status}"
            raise AgentError(f"Top-up activation failed: {detail}")
        balance = _as_int(activated.get("balance_sats"))
        if balance is None:
            balance = _as_int(headers.get("x-l402-balance-remaining")) or amount
        self.macaroon, self.preimage, self.balance_sats = macaroon, preimage, balance
        self.free_tier_exhausted = True
        print(f"[topup] activated {amount} sats of prepaid credit (balance: {balance} sats)")

    def call(self, path: str, payload: dict[str, Any]) -> tuple[dict[str, Any], str]:
        """Call a paid endpoint and return (response JSON, billing summary)."""
        topups = 0
        for _ in range(4):
            use_credit = self.macaroon is not None and self.free_tier_exhausted
            authorization = f"L402 {self.macaroon}:{self.preimage}" if use_credit else None
            status, headers, body = self._post(path, payload, authorization)
            if status == 200:
                if use_credit:
                    balance = _as_int(headers.get("x-l402-balance-remaining"))
                    if balance is not None:
                        self.balance_sats = balance
                    paid = _as_int(headers.get("x-l402-paid-sats")) or 0
                    return body, f"prepaid credit ({paid} sats, balance {self.balance_sats} sats)"
                remaining = headers.get("x-free-calls-remaining", "?")
                return body, f"free tier ({remaining} free calls left)"
            if status != 402:
                detail = body.get("message") or body.get("error") or f"HTTP {status}"
                raise AgentError(f"POST {path} failed: {detail}")
            reason = body.get("reason")
            if use_credit:
                if reason != "prepaid_insufficient_balance":
                    raise AgentError(f"POST {path} was challenged again (reason: {reason}).")
            elif self.macaroon is not None:
                self.free_tier_exhausted = True
                continue
            if topups >= 2:
                raise AgentError(f"POST {path} still requires payment after 2 top-ups.")
            self.free_tier_exhausted = True
            self.buy_credit(self._choose_topup_amount(body))
            topups += 1
        raise AgentError(f"POST {path} still requires payment after 2 top-ups.")


def main() -> int:
    try:
        raw_topup = os.getenv("L402_TOPUP_SATS", "100")
        try:
            topup_sats = int(raw_topup)
        except ValueError as exc:
            raise AgentError(f"L402_TOPUP_SATS must be one of {TOPUP_AMOUNTS}.") from exc
        agent = L402Agent(
            os.getenv("L402_API_BASE_URL", "https://satsforge.tail55ceab.ts.net"),
            topup_sats=topup_sats,
            nwc_url=os.getenv("L402_NWC_URL") or None,
        )
        if os.getenv("L402_SKIP_FREE_TIER", "").lower() in {"1", "true", "yes"}:
            agent.buy_credit()

        search, billing = agent.call(
            "/v1/web-search", {"query": "bitcoin lightning l402 api", "max_results": 3}
        )
        print(f"Search results for {search.get('query')!r}:")
        for item in search.get("results", []):
            print(f"  {item.get('rank')}. {item.get('title')} - {item.get('url')}")
        print(f"[web-search] {billing}")

        render, billing = agent.call(
            "/v1/render-extract",
            {"url": "https://example.com/", "selectors": {"heading": "h1", "links": ["a"]}},
        )
        print(f"Rendered page: {render.get('title')} ({render.get('word_count')} words)")
        print(f"Structured data: {json.dumps(render.get('structured'), ensure_ascii=False)}")
        print(f"[render-extract] {billing}")
    except (AgentError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if agent.macaroon is not None:
        print(f"Prepaid balance remaining: {agent.balance_sats} sats")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Autonomous L402 prepaid-credit agent example for the L402 Web Tools API.

Uses the standalone shared BOLT-11 parser, session spend tracker and CLIENT_VERSION
from l402_client.py (no app package import, so examples stay runnable on their own).
HTTP calls use httpx with follow_redirects=False and HTTPS-only base URLs, so
Authorization headers are never forwarded on a redirect.

1. Calls POST /v1/web-search and /v1/render-extract without Authorization first.
   Every client network (IPv4 /24, IPv6 /48) gets 5 free calls per 24h across the four
   light endpoints; /v1/render-extract is always paid. Scripting User-Agents (curl/,
   python-requests/, go-http-client/, wget/) and an empty User-Agent skip the free tier.
2. On HTTP 402, buys prepaid credit with POST /v1/topup (5000, 500 or 100 sats;
   5000 is recommended) and activates it with the preimage from the wallet.
3. Verifies the BOLT-11 Bech32 checksum and exact amount before any wallet call,
   enforces L402_MAX_SESSION_SATS, then reuses the macaroon on paid calls.

In DEMO_MODE=true the 402 body includes demo_preimage, so no wallet is needed.
For real sats, set L402_NWC_URL to a Nostr Wallet Connect connection string.

Environment:
    L402_API_BASE_URL        default https://satsforge.tail55ceab.ts.net (https only)
    L402_TOPUP_SATS          5000, 500 or 100 (default 5000)
    L402_NWC_URL             optional Nostr Wallet Connect connection string
    L402_MAX_SESSION_SATS    cumulative payment cap in sats (default 5000)
    L402_SKIP_FREE_TIER=1    buy prepaid credit before the first call

Security: the macaroon and preimage are payment credentials. Keep them private.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx

try:
    from l402_client import CLIENT_VERSION, SessionSpendTracker, decode_bolt11_amount_sats
except ImportError:  # loaded directly by path from another working directory
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from l402_client import CLIENT_VERSION, SessionSpendTracker, decode_bolt11_amount_sats

TOPUP_AMOUNTS = (5000, 500, 100)
PREIMAGE_RE = re.compile(r"^[0-9a-f]{64}$")


class AgentError(RuntimeError):
    """The API refused a request or a payment could not be completed."""


def _as_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _valid_preimage(value: Any, source: str) -> str:
    if not isinstance(value, str) or not PREIMAGE_RE.fullmatch(value.strip().lower()):
        raise AgentError(f"{source} did not provide a valid 64-hex payment preimage.")
    return value.strip().lower()


def _validate_base_url(base_url: str) -> str:
    normalized = base_url.strip().rstrip("/")
    try:
        parts = urlsplit(normalized)
    except ValueError as exc:
        raise ValueError("L402_API_BASE_URL must be a valid https:// URL.") from exc
    if parts.scheme.lower() != "https" or not parts.hostname:
        raise ValueError("L402_API_BASE_URL must start with https:// (HTTPS-only).")
    if parts.username is not None or parts.password is not None:
        raise ValueError("L402_API_BASE_URL must not contain credentials.")
    return normalized


async def _pay_invoice_nwc(nwc_url: str, invoice: str) -> str:
    """Pay a validated BOLT-11 invoice with a Nostr Wallet Connect wallet."""
    try:
        import nostr_sdk
    except ImportError as exc:
        raise AgentError(
            "L402_NWC_URL is set, but nostr-sdk is not installed. "
            "Run: pip install -r requirements.txt"
        ) from exc
    try:
        nwc = nostr_sdk.NostrWalletConnectUri.parse(nwc_url)
        builder = nostr_sdk.NostrWalletConnectBuilder(nwc).build()
        try:
            result = await builder.pay_invoice(
                nostr_sdk.PayInvoiceRequest(id=None, invoice=invoice, amount=None)
            )
        finally:
            try:
                await builder.client().shutdown()
            except Exception:
                pass
    except Exception as exc:
        raise AgentError(f"NWC payment failed ({type(exc).__name__}).") from exc
    return _valid_preimage(getattr(result, "preimage", None), "The NWC wallet")


class L402Agent:
    """Calls paid endpoints: free tier first, then prepaid credit after HTTP 402."""

    def __init__(
        self,
        base_url: str,
        topup_sats: int = 5000,
        nwc_url: str | None = None,
        *,
        max_session_sats: int = 5000,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.base_url = _validate_base_url(base_url)
        if topup_sats not in TOPUP_AMOUNTS:
            raise ValueError(f"L402_TOPUP_SATS must be one of {TOPUP_AMOUNTS}")
        if max_session_sats < 0:
            raise ValueError("L402_MAX_SESSION_SATS must be >= 0.")
        self.topup_sats = topup_sats
        self.nwc_url = nwc_url
        self.max_session_sats = max_session_sats
        self.spend_tracker = SessionSpendTracker()
        self.macaroon: str | None = None
        self.preimage: str | None = None
        self.balance_sats: int | None = None
        self.free_tier_exhausted = False
        self._client = httpx.AsyncClient(
            base_url=self.base_url,
            follow_redirects=False,
            trust_env=False,
            timeout=httpx.Timeout(90.0, connect=10.0),
            headers={
                "Accept": "application/json",
                "User-Agent": f"l402-prepaid-agent/{CLIENT_VERSION}",
            },
            transport=transport,
        )

    async def aclose(self) -> None:
        await self._client.aclose()

    async def __aenter__(self) -> "L402Agent":
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.aclose()

    async def _post(
        self, path: str, payload: dict[str, Any], authorization: str | None = None
    ) -> tuple[int, dict[str, str], dict[str, Any]]:
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if authorization:
            headers["Authorization"] = authorization
        try:
            response = await self._client.post(path, json=payload, headers=headers)
        except httpx.HTTPError as exc:
            raise AgentError(
                f"Could not reach the API at {self.base_url} ({type(exc).__name__})."
            ) from exc
        if 300 <= response.status_code < 400:
            raise AgentError(
                f"POST {path} returned HTTP {response.status_code} redirect; redirects are refused."
            )
        status = response.status_code
        try:
            body = response.json()
        except ValueError as exc:
            raise AgentError(f"HTTP {status}: the API returned a non-JSON body.") from exc
        if not isinstance(body, dict):
            raise AgentError(f"HTTP {status}: the API returned an unexpected JSON value.")
        return status, {key.lower(): value for key, value in response.headers.items()}, body

    def _validated_invoice_amount(self, invoice: Any, expected_sats: int) -> int:
        if not isinstance(invoice, str) or not invoice:
            raise AgentError("The API returned HTTP 402 without a Lightning invoice.")
        try:
            amount = decode_bolt11_amount_sats(invoice)
        except ValueError as exc:
            raise AgentError("The API returned an invalid BOLT-11 invoice (Bech32 check failed).") from exc
        if amount <= 0:
            raise AgentError("The BOLT-11 invoice has no amount.")
        if amount != expected_sats:
            raise AgentError(
                f"The BOLT-11 invoice amount ({amount} sats) does not match the expected {expected_sats} sats."
            )
        return amount

    async def _obtain_preimage(self, challenge: dict[str, Any], expected_sats: int) -> str:
        if challenge.get("demo_mode") is True and challenge.get("demo_preimage"):
            return _valid_preimage(challenge["demo_preimage"], "The demo configuration")
        invoice = challenge.get("invoice")
        amount = self._validated_invoice_amount(invoice, expected_sats)
        if not self.nwc_url:
            raise AgentError(
                "Payment is required, but no wallet is configured. Set L402_NWC_URL to a "
                "Nostr Wallet Connect string, or run the API with DEMO_MODE=true. "
                f"Invoice: {invoice}"
            )
        if not self.spend_tracker.reserve(amount, self.max_session_sats):
            raise AgentError(
                f"Session spend cap of {self.max_session_sats} sats would be exceeded by a {amount} sat payment."
            )
        try:
            preimage = await _pay_invoice_nwc(self.nwc_url, invoice)
        except BaseException:
            self.spend_tracker.release(amount)
            raise
        self.spend_tracker.commit(amount)
        return preimage

    def _choose_topup_amount(self, challenge: dict[str, Any]) -> int:
        topup = challenge.get("topup")
        allowed = topup.get("amounts_sats") if isinstance(topup, dict) else None
        if isinstance(allowed, list) and allowed and all(isinstance(item, int) for item in allowed):
            if self.topup_sats in allowed:
                return self.topup_sats
            higher = [amount for amount in sorted(allowed) if amount >= self.topup_sats]
            return higher[0] if higher else max(allowed)
        return self.topup_sats

    async def buy_credit(self, amount_sats: int | None = None) -> None:
        """Buy prepaid credit with POST /v1/topup and activate the macaroon."""
        amount = self.topup_sats if amount_sats is None else amount_sats
        payload = {"amount_sats": amount}
        status, _headers, challenge = await self._post("/v1/topup", payload)
        if status != 402:
            detail = challenge.get("message") or challenge.get("error") or f"HTTP {status}"
            raise AgentError(f"POST /v1/topup failed: {detail}")
        macaroon = challenge.get("macaroon")
        if not isinstance(macaroon, str) or not macaroon:
            raise AgentError("The top-up challenge did not include a macaroon.")
        preimage = await self._obtain_preimage(challenge, amount)
        status, headers, activated = await self._post(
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

    async def call(self, path: str, payload: dict[str, Any]) -> tuple[dict[str, Any], str]:
        """Call a paid endpoint and return (response JSON, billing summary)."""
        topups = 0
        for _ in range(4):
            use_credit = self.macaroon is not None and self.free_tier_exhausted
            authorization = f"L402 {self.macaroon}:{self.preimage}" if use_credit else None
            status, headers, body = await self._post(path, payload, authorization)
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
            await self.buy_credit(self._choose_topup_amount(body))
            topups += 1
        raise AgentError(f"POST {path} still requires payment after 2 top-ups.")


async def _run_agent(agent: L402Agent, skip_free_tier: bool) -> None:
    if skip_free_tier:
        await agent.buy_credit()
    search, billing = await agent.call(
        "/v1/web-search", {"query": "bitcoin lightning l402 api", "max_results": 3}
    )
    print(f"Search results for {search.get('query')!r}:")
    for item in search.get("results", []):
        print(f"  {item.get('rank')}. {item.get('title')} - {item.get('url')}")
    print(f"[web-search] {billing}")

    render, billing = await agent.call(
        "/v1/render-extract",
        {"url": "https://example.com/", "selectors": {"heading": "h1", "links": ["a"]}},
    )
    print(f"Rendered page: {render.get('title')} ({render.get('word_count')} words)")
    print(f"Structured data: {json.dumps(render.get('structured'), ensure_ascii=False)}")
    print(f"[render-extract] {billing}")


async def _main_async() -> int:
    try:
        raw_topup = os.getenv("L402_TOPUP_SATS", "5000")
        try:
            topup_sats = int(raw_topup)
        except ValueError as exc:
            raise AgentError(f"L402_TOPUP_SATS must be one of {TOPUP_AMOUNTS}.") from exc
        raw_cap = os.getenv("L402_MAX_SESSION_SATS", "5000")
        try:
            max_session_sats = int(raw_cap)
        except ValueError as exc:
            raise AgentError("L402_MAX_SESSION_SATS must be an integer >= 0.") from exc
        base_url = os.getenv("L402_API_BASE_URL", "https://satsforge.tail55ceab.ts.net")
        skip_free_tier = os.getenv("L402_SKIP_FREE_TIER", "").lower() in {"1", "true", "yes"}
        async with L402Agent(
            base_url,
            topup_sats=topup_sats,
            nwc_url=os.getenv("L402_NWC_URL") or None,
            max_session_sats=max_session_sats,
        ) as agent:
            await _run_agent(agent, skip_free_tier)
            if agent.macaroon is not None:
                print(f"Prepaid balance remaining: {agent.balance_sats} sats")
            if agent.spend_tracker.spent_sats:
                print(f"Session Lightning spend: {agent.spend_tracker.spent_sats} sats")
    except (AgentError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


def main() -> int:
    return asyncio.run(_main_async())


if __name__ == "__main__":
    raise SystemExit(main())

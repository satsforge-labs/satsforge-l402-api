"""Small HTTPS-only L402 client shared by the reference agents.

It never follows redirects (httpx follow_redirects=False), validates the base URL
as https://, decodes BOLT-11 invoices with the local Bech32 parser, and enforces a
session spend cap before any wallet payment is attempted.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Any, Awaitable, Callable

import httpx

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.bolt11 import SessionSpendTracker, decode_bolt11_amount_sats  # noqa: E402

PREIMAGE_RE = re.compile(r"^[0-9a-f]{64}$")
TOPUP_AMOUNTS = (5000, 500, 100)


class AgentError(RuntimeError):
    """The API refused a request or payment could not be completed."""


def validate_https_base(base_url: str) -> str:
    normalized = base_url.strip().rstrip("/")
    if not normalized.lower().startswith("https://") or not normalized:
        raise ValueError("L402_API_BASE_URL must be an https:// URL (HTTPS-only).")
    parts = httpx.URL(normalized)
    if parts.scheme != "https" or not parts.host:
        raise ValueError("L402_API_BASE_URL must be an https:// URL (HTTPS-only).")
    if parts.userinfo:
        raise ValueError("L402_API_BASE_URL must not contain credentials.")
    return normalized


def _valid_preimage(value: Any, source: str) -> str:
    if not isinstance(value, str) or not PREIMAGE_RE.fullmatch(value.strip().lower()):
        raise AgentError(f"{source} did not provide a valid 64-hex preimage.")
    return value.strip().lower()


async def pay_with_nwc(nwc_url: str, invoice: str) -> str:
    try:
        import nostr_sdk
    except ImportError as exc:
        raise AgentError("Install nostr-sdk or run the API in DEMO_MODE=true.") from exc
    try:
        uri = nostr_sdk.NostrWalletConnectUri.parse(nwc_url)
        nwc = nostr_sdk.NostrWalletConnectBuilder(uri).build()
        try:
            result = await nwc.pay_invoice(
                nostr_sdk.PayInvoiceRequest(id=None, invoice=invoice, amount=None)
            )
        finally:
            try:
                await nwc.client().shutdown()
            except Exception:
                pass
    except Exception as exc:
        raise AgentError(f"NWC payment failed ({type(exc).__name__}).") from exc
    return _valid_preimage(getattr(result, "preimage", None), "The wallet")


class PrepaidL402Client:
    """HTTPS-only, redirect-safe client that pays L402 challenges within a spend cap."""

    def __init__(
        self,
        base_url: str,
        *,
        nwc_url: str | None = None,
        max_session_sats: int = 5000,
        topup_sats: int = 5000,
        pay_invoice: Callable[[str, str], Awaitable[str]] | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.base_url = validate_https_base(base_url)
        if max_session_sats < 0:
            raise ValueError("L402_MAX_SESSION_SATS must be >= 0.")
        self.nwc_url = nwc_url
        self.max_session_sats = int(max_session_sats)
        self.topup_sats = topup_sats if topup_sats in TOPUP_AMOUNTS else 5000
        self.spend = SessionSpendTracker()
        self._pay_invoice = pay_invoice
        self.macaroon: str | None = None
        self.preimage: str | None = None
        self._client = httpx.AsyncClient(
            base_url=self.base_url,
            follow_redirects=False,
            trust_env=False,
            timeout=httpx.Timeout(90.0, connect=10.0),
            headers={"Accept": "application/json", "User-Agent": "l402-reference-agent/1.1.4"},
            transport=transport,
        )

    async def __aenter__(self) -> "PrepaidL402Client":
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self._client.aclose()

    async def _post(
        self, path: str, payload: dict[str, Any], auth: str | None = None
    ) -> tuple[int, dict[str, str], dict[str, Any]]:
        headers = {"Content-Type": "application/json"}
        if auth:
            headers["Authorization"] = auth
        response = await self._client.post(path, json=payload, headers=headers)
        if 300 <= response.status_code < 400:
            raise AgentError(f"POST {path} returned HTTP {response.status_code}; redirects are refused.")
        try:
            body = response.json()
        except ValueError as exc:
            raise AgentError(f"POST {path} returned non-JSON (HTTP {response.status_code}).") from exc
        if not isinstance(body, dict):
            raise AgentError(f"POST {path} returned an unexpected JSON value.")
        return response.status_code, {k.lower(): v for k, v in response.headers.items()}, body

    def _validated_amount(self, invoice: Any, expected_sats: int) -> int:
        if not isinstance(invoice, str) or not invoice:
            raise AgentError("HTTP 402 response did not include an invoice.")
        try:
            amount = decode_bolt11_amount_sats(invoice)
        except ValueError as exc:
            raise AgentError("The invoice failed the BOLT-11 Bech32 checksum or format check.") from exc
        if amount <= 0 or amount != expected_sats:
            raise AgentError(f"Invoice amount {amount} sats does not match expected {expected_sats} sats.")
        return amount

    async def _obtain_preimage(self, challenge: dict[str, Any], expected_sats: int) -> str:
        if challenge.get("demo_mode") is True and challenge.get("demo_preimage"):
            return _valid_preimage(challenge["demo_preimage"], "The demo response")
        invoice = challenge.get("invoice")
        amount = self._validated_amount(invoice, expected_sats)
        if not self.spend.reserve(amount, self.max_session_sats):
            raise AgentError(f"Session spend cap of {self.max_session_sats} sats would be exceeded.")
        try:
            if self._pay_invoice is not None:
                preimage = await self._pay_invoice(invoice, self.nwc_url or "")
            elif self.nwc_url:
                preimage = await pay_with_nwc(self.nwc_url, invoice)
            else:
                raise AgentError(
                    "Payment required but no wallet configured. Set L402_NWC_URL or use DEMO_MODE=true."
                )
            preimage = _valid_preimage(preimage, "The wallet")
        except BaseException:
            self.spend.release(amount)
            raise
        self.spend.commit(amount)
        return preimage

    async def _activate_prepaid(self) -> None:
        status, _headers, challenge = await self._post("/v1/topup", {"amount_sats": self.topup_sats})
        if status != 402:
            raise AgentError(f"POST /v1/topup failed with HTTP {status}: {challenge.get('message')}")
        macaroon = challenge.get("macaroon")
        if not isinstance(macaroon, str) or not macaroon:
            raise AgentError("The top-up challenge did not include a macaroon.")
        preimage = await self._obtain_preimage(challenge, self.topup_sats)
        status, _headers, active = await self._post(
            "/v1/topup",
            {"amount_sats": self.topup_sats},
            auth=f"L402 {macaroon}:{preimage}",
        )
        if status != 200:
            raise AgentError(f"Top-up activation failed with HTTP {status}: {active.get('message')}")
        self.macaroon = macaroon
        self.preimage = preimage

    async def post_paid(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        """Call a paid endpoint; pay one challenge or buy 5,000-sat prepaid credit."""
        auth = f"L402 {self.macaroon}:{self.preimage}" if self.macaroon and self.preimage else None
        status, _headers, body = await self._post(path, payload, auth=auth)
        if status == 200:
            return body
        if status != 402:
            raise AgentError(f"POST {path} failed with HTTP {status}: {body.get('message') or body.get('error')}")
        challenge = body
        price = challenge.get("price_sats")
        if not isinstance(price, int) or price <= 0:
            raise AgentError("HTTP 402 response did not include a valid price_sats value.")
        if auth is None and self._should_topup(path):
            await self._activate_prepaid()
            return await self.post_paid(path, payload)
        macaroon = challenge.get("macaroon")
        if not isinstance(macaroon, str) or not macaroon:
            raise AgentError("HTTP 402 response did not include a macaroon.")
        preimage = await self._obtain_preimage(challenge, price)
        status, _headers, result = await self._post(path, payload, auth=f"L402 {macaroon}:{preimage}")
        if status != 200:
            raise AgentError(f"Paid request failed with HTTP {status}: {result.get('message')}")
        return result

    @staticmethod
    def _should_topup(path: str) -> bool:
        # Prepaid credit is 25x more efficient than paying one-off 402s.
        return path == "/v1/render-extract"

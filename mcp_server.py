#!/usr/bin/env python3
"""MCP stdio server and L402 client for the L402 Web Tools API.

Tools exposed to MCP clients:
- web_search(query, max_results=5)
- render_extract(url, selectors=None)
- clean_markdown(url)
- extract_metadata(url)
- dns_ssl_audit(domain)

The API gives every client IP 5 free calls per rolling 24 hours. After that the
client handles HTTP 402 automatically:
- In demo mode it uses the demo_preimage returned in the 402 JSON body.
- For real payments, set L402_MCP_NWC_URL to a Nostr Wallet Connect connection string.
  L402_MCP_MAX_PRICE_SATS (default 100) caps what the client will pay per call and
  L402_MCP_MAX_SESSION_SATS (default 500) caps the cumulative spend for the MCP session.
  Before any payment, the invoice itself is decoded as BOLT-11 and must be positive and
  match the endpoint price and both spend caps.

Agents that make many calls can buy prepaid credit at POST /v1/topup (100, 500 or
5,000 sats) and reuse one multi-use macaroon on any paid endpoint.

Environment:
    L402_API_BASE_URL       Base URL of the API (default: https://satsforge.tail55ceab.ts.net)
    L402_MCP_NWC_URL        Optional NWC connection string for real Lightning payments
    L402_MCP_MAX_PRICE_SATS Maximum price per call in sats (default: 100)
    L402_MCP_MAX_SESSION_SATS Cumulative Lightning spend cap for the MCP session in sats
                            (default: 500, integer >= 0)
    L402_MCP_DEMO_PREIMAGE  Optional demo preimage override (normally taken from the 402 body)
"""

from __future__ import annotations

import os
import posixpath
import re
import threading
from typing import Any, Awaitable, Callable
from urllib.parse import urlsplit

import httpx
from dotenv import load_dotenv
from pydantic import ValidationError

from app.catalog import ENDPOINTS_BY_PATH
from app.errors import AppError
from app.request_validation import prevalidate_paid_payload

try:
    from mcp.server.mcpserver import MCPServer
    from mcp.server.mcpserver.exceptions import ToolError
except ImportError as exc:  # pragma: no cover - dependency is pinned in requirements.txt
    raise SystemExit("The 'mcp' package (v2) is required. Install it with: pip install -r requirements.txt") from exc

load_dotenv(override=False)

DEFAULT_API_BASE_URL = "https://satsforge.tail55ceab.ts.net"
DEFAULT_MAX_PRICE_SATS = 100
DEFAULT_MAX_SESSION_SATS = 500
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_MACAROON_RE = re.compile(r'macaroon="((?:[^"\\]|\\.)*)"')
_INVOICE_RE = re.compile(r'invoice="((?:[^"\\]|\\.)*)"')
_BOLT11_PREFIXES = ("lnbcrt", "lnbc", "lntb")
_BOLT11_SAT_MULTIPLIERS = {"m": (100_000, 1), "u": (100, 1), "n": (1, 10), "p": (1, 10_000)}


def decode_bolt11_amount_sats(invoice: str) -> int:
    """Decode the human-readable BOLT-11 amount into exact satoshis.

    Pure Python from scratch. Supports lnbc, lntb and lnbcrt with the BOLT-11
    m (milli), u (micro), n (nano) and p (pico) BTC multipliers before the '1'
    separator. Zero-amount invoices return 0. Malformed invoices, mixed-case
    invoices and fractional sub-satoshi amounts raise ValueError.
    """
    if not isinstance(invoice, str) or not invoice:
        raise ValueError("invoice must be a non-empty string.")
    if len(invoice) > 8192:
        raise ValueError("invoice is too long.")
    if any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in invoice):
        raise ValueError("invoice contains whitespace, control or non-ASCII characters.")
    has_lower = any("a" <= ch <= "z" for ch in invoice)
    has_upper = any("A" <= ch <= "Z" for ch in invoice)
    if has_lower and has_upper:
        raise ValueError("invoice mixes upper-case and lower-case letters.")
    normalized = invoice.lower()
    separator = normalized.rfind("1")
    if separator <= 0:
        raise ValueError("invoice is missing the '1' separator.")
    hrp = normalized[:separator]
    data = normalized[separator + 1 :]
    if not data:
        raise ValueError("invoice has no data part after the '1' separator.")

    prefix = next((candidate for candidate in _BOLT11_PREFIXES if hrp.startswith(candidate)), None)
    if prefix is None:
        raise ValueError("invoice must start with lnbc, lntb or lnbcrt.")
    amount_part = hrp[len(prefix) :]
    if not amount_part:
        return 0
    # BOLT-11 data parts are alphanumeric; reject punctuation/obvious garbage before
    # any wallet call. (The amount is still verified against the 402 and catalog.)
    if not data.isalnum():
        raise ValueError("invoice data part contains non-alphanumeric characters.")

    multiplier = ""
    digits_part = amount_part
    if amount_part[-1].isalpha():
        multiplier = amount_part[-1]
        digits_part = amount_part[:-1]
        if multiplier not in _BOLT11_SAT_MULTIPLIERS:
            raise ValueError("invoice has an unsupported amount multiplier.")
    if not digits_part or not digits_part.isascii() or not digits_part.isdigit():
        raise ValueError("invoice has an invalid amount.")
    if len(digits_part) > 20:
        raise ValueError("invoice amount is too large.")
    if digits_part.startswith("0"):
        # A zero-amount invoice has an empty amount part before the '1' separator;
        # an explicit "0" (with or without a multiplier) is malformed leading zeros.
        raise ValueError("invoice amount has leading zeros.")

    value = int(digits_part)
    if not multiplier:
        return value * 100_000_000
    factor, divisor = _BOLT11_SAT_MULTIPLIERS[multiplier]
    sats, remainder = divmod(value * factor, divisor)
    if remainder:
        raise ValueError("invoice amount is fractional and below one satoshi.")
    return sats


# Convenience alias for callers that prefer the parser name.
parse_bolt11_amount_sats = decode_bolt11_amount_sats


def _non_negative_int(value: Any, default: int) -> int:
    """Parse an integer >= 0; invalid values fall back to the default, negatives clamp to 0."""
    if isinstance(value, bool):
        return default
    try:
        parsed = int(str(value).strip())
    except (TypeError, ValueError):
        return default
    return max(0, parsed)


class SessionSpendTracker:
    """Thread-safe cumulative sats tracker with reservations for concurrent calls."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._spent_sats = 0
        self._reserved_sats = 0

    @property
    def spent_sats(self) -> int:
        with self._lock:
            return self._spent_sats

    @property
    def reserved_sats(self) -> int:
        with self._lock:
            return self._reserved_sats

    def reserve(self, amount_sats: int, max_session_sats: int) -> bool:
        """Atomically reserve sats if spent + reserved + amount stays within the cap."""
        if amount_sats <= 0:
            return False
        with self._lock:
            if self._spent_sats + self._reserved_sats + amount_sats > max_session_sats:
                return False
            self._reserved_sats += amount_sats
            return True

    def release(self, amount_sats: int) -> None:
        with self._lock:
            self._reserved_sats = max(0, self._reserved_sats - amount_sats)

    def commit(self, amount_sats: int) -> None:
        with self._lock:
            self._reserved_sats = max(0, self._reserved_sats - amount_sats)
            self._spent_sats += amount_sats

    def reset(self) -> None:
        with self._lock:
            self._spent_sats = 0
            self._reserved_sats = 0


# One tracker shared by all MCP tool calls for the lifetime of this stdio server process.
_SESSION_TRACKER = SessionSpendTracker()


def reset_mcp_session_spend() -> None:
    """Reset the cumulative MCP server session spend counter."""
    _SESSION_TRACKER.reset()


class PaymentRequiredError(RuntimeError):
    """Raised when the API requires payment and the client cannot complete it."""


class ApiError(RuntimeError):
    """Raised for network failures or non-L402 error responses from the API."""


class InvalidInputError(ValueError):
    """Raised when tool input is invalid; the client stops before requesting an invoice."""


def _unquote_header_value(value: str) -> str:
    return value.replace('\\"', '"').replace("\\\\", "\\")


def _normalize_preimage(value: Any, source: str = "wallet") -> str:
    if not isinstance(value, str):
        raise PaymentRequiredError(f"The {source} did not provide a payment preimage.")
    preimage = value.strip().lower()
    if not _HEX64_RE.fullmatch(preimage):
        raise PaymentRequiredError(f"The {source} returned an invalid payment preimage.")
    return preimage


def _safe_json_object(response: httpx.Response) -> dict[str, Any] | None:
    try:
        data = response.json()
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def _describe_error(response: httpx.Response) -> str:
    data = _safe_json_object(response)
    if data is not None:
        code = data.get("error")
        message = data.get("message")
        if code and message:
            return f"HTTP {response.status_code}: {code}: {message}"
        if code:
            return f"HTTP {response.status_code}: {code}"
        if message:
            return f"HTTP {response.status_code}: {message}"
        if data.get("detail"):
            detail = str(data["detail"])
            return f"HTTP {response.status_code}: {detail[:300]}"
    text = response.text.strip()
    if text:
        return f"HTTP {response.status_code}: {text[:300]}"
    return f"HTTP {response.status_code}"


def _catalog_spec_for_path(path: str | None) -> Any:
    """Return the catalog endpoint for a path, canonicalizing queries and dot segments."""
    if not path:
        return None
    raw_path = urlsplit(path).path or "/"
    canonical_path = "/" + posixpath.normpath(raw_path).lstrip("/")
    return ENDPOINTS_BY_PATH.get(canonical_path)


def _extract_challenge(response: httpx.Response) -> dict[str, Any]:
    data = _safe_json_object(response) or {}
    headers = response.headers.get("www-authenticate", "")
    macaroon = data.get("macaroon")
    invoice = data.get("invoice")
    if not isinstance(macaroon, str) or not macaroon:
        match = _MACAROON_RE.search(headers)
        if match:
            macaroon = _unquote_header_value(match.group(1))
    if not isinstance(invoice, str) or not invoice:
        match = _INVOICE_RE.search(headers)
        if match:
            invoice = _unquote_header_value(match.group(1))
    if not isinstance(macaroon, str) or not macaroon or not isinstance(invoice, str) or not invoice:
        raise ApiError("The API returned HTTP 402 without a parsable L402 macaroon and invoice.")

    raw_price = data.get("price_sats")
    price_sats = raw_price if isinstance(raw_price, int) and not isinstance(raw_price, bool) else None
    demo_preimage = data.get("demo_preimage")
    # Only an explicit boolean true marks demo mode. A string demo_preimage attached to
    # a real-mode 402 (demo_mode false or absent) must never skip BOLT-11 verification.
    demo_mode = data.get("demo_mode") is True
    reason = data.get("reason")
    return {
        "macaroon": macaroon,
        "invoice": invoice,
        "price_sats": price_sats,
        "demo_mode": demo_mode,
        "demo_preimage": demo_preimage if isinstance(demo_preimage, str) else None,
        "reason": reason if isinstance(reason, str) else None,
    }


async def pay_invoice_nwc(nwc_url: str, invoice: str) -> str:
    """Pay a BOLT-11 invoice with a Nostr Wallet Connect wallet and return the preimage."""
    try:
        import nostr_sdk
    except ImportError as exc:  # pragma: no cover
        raise PaymentRequiredError("The nostr-sdk package is required for automatic Lightning payments.") from exc

    uri = nostr_sdk.NostrWalletConnectUri.parse(nwc_url)
    nwc = nostr_sdk.NostrWalletConnectBuilder(uri).build()
    try:
        result = await nwc.pay_invoice(nostr_sdk.PayInvoiceRequest(id=None, invoice=invoice, amount=None))
    finally:
        try:
            await nwc.client().shutdown()
        except Exception:
            pass
    return _normalize_preimage(getattr(result, "preimage", None), "NWC wallet")


class L402Client:
    """Minimal L402 client: POST JSON, handle HTTP 402, pay/use preimage, retry once."""

    def __init__(
        self,
        base_url: str | None = None,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        demo_preimage: str | None = None,
        nwc_url: str | None = None,
        max_price_sats: int | None = None,
        max_session_sats: int | None = None,
        session_tracker: SessionSpendTracker | None = None,
        invoice_payer: Callable[[str], Awaitable[str]] | None = None,
        timeout: float = 60.0,
    ) -> None:
        resolved_base = base_url if base_url is not None else os.getenv("L402_API_BASE_URL", DEFAULT_API_BASE_URL)
        self.base_url = resolved_base.strip().rstrip("/")
        if not self.base_url.startswith(("http://", "https://")):
            raise ValueError("L402_API_BASE_URL must start with http:// or https://.")

        env_preimage = os.getenv("L402_MCP_DEMO_PREIMAGE") or None
        chosen_preimage = demo_preimage if demo_preimage is not None else env_preimage
        self.demo_preimage = _normalize_preimage(chosen_preimage, "environment") if chosen_preimage else None

        env_nwc = os.getenv("L402_MCP_NWC_URL") or None
        self.nwc_url = nwc_url if nwc_url is not None else env_nwc

        if max_price_sats is None:
            raw_cap = os.getenv("L402_MCP_MAX_PRICE_SATS", str(DEFAULT_MAX_PRICE_SATS))
            try:
                max_price_sats = int(raw_cap)
            except ValueError:
                max_price_sats = DEFAULT_MAX_PRICE_SATS
        self.max_price_sats = max(0, int(max_price_sats))

        if max_session_sats is None:
            raw_session_cap = os.getenv("L402_MCP_MAX_SESSION_SATS", str(DEFAULT_MAX_SESSION_SATS))
            self.max_session_sats = _non_negative_int(raw_session_cap, DEFAULT_MAX_SESSION_SATS)
        else:
            self.max_session_sats = _non_negative_int(max_session_sats, DEFAULT_MAX_SESSION_SATS)
        self.session_tracker = session_tracker if session_tracker is not None else SessionSpendTracker()

        self.invoice_payer = invoice_payer
        self.timeout = float(timeout)
        self._transport = transport

    @property
    def session_spent_sats(self) -> int:
        """Total confirmed sats paid during this MCP client/server session."""
        return self.session_tracker.spent_sats

    def reset_session_spend(self) -> None:
        self.session_tracker.reset()

    def _http_client(self) -> httpx.AsyncClient:
        kwargs: dict[str, Any] = {
            "timeout": httpx.Timeout(self.timeout, connect=10.0),
            "follow_redirects": False,
        }
        if self._transport is not None:
            kwargs["transport"] = self._transport
        return httpx.AsyncClient(**kwargs)

    async def _obtain_preimage(self, challenge: dict[str, Any], *, path: str | None = None) -> str:
        if challenge["demo_mode"]:
            candidate = self.demo_preimage or challenge.get("demo_preimage")
            if not candidate:
                raise PaymentRequiredError(
                    "Demo payment required, but the 402 response did not include demo_preimage and "
                    "L402_MCP_DEMO_PREIMAGE is not set."
                )
            return _normalize_preimage(candidate, "demo configuration")

        price_sats = challenge.get("price_sats")
        if not isinstance(price_sats, int) or isinstance(price_sats, bool):
            raise PaymentRequiredError(
                "The API did not state price_sats in its 402 response; refusing to pay automatically."
            )
        if price_sats <= 0:
            raise PaymentRequiredError(
                f"Payment refused: advertised price_sats must be positive (got {price_sats})."
            )

        invoice = challenge.get("invoice")
        try:
            invoice_sats = decode_bolt11_amount_sats(invoice)
        except ValueError as exc:
            raise PaymentRequiredError(f"Payment refused: invalid BOLT-11 invoice amount ({exc})") from exc
        if invoice_sats <= 0:
            raise PaymentRequiredError(
                "Payment refused: the BOLT-11 invoice specifies a zero amount; refusing to pay."
            )
        if invoice_sats != price_sats:
            raise PaymentRequiredError(
                f"Payment refused: BOLT-11 invoice amount ({invoice_sats} sats) does not match "
                f"advertised price_sats ({price_sats} sats); refusing possible bait-and-switch."
            )
        spec = _catalog_spec_for_path(path)
        if spec is not None and invoice_sats != spec.price_sats:
            raise PaymentRequiredError(
                f"Payment refused: BOLT-11 invoice amount ({invoice_sats} sats) does not match "
                f"the endpoint price for {spec.path} ({spec.price_sats} sats); refusing possible bait-and-switch."
            )
        if invoice_sats > self.max_price_sats:
            raise PaymentRequiredError(
                f"The invoice costs {invoice_sats} sats, above L402_MCP_MAX_PRICE_SATS={self.max_price_sats}. "
                "Raise the cap if you trust this API and want to pay automatically."
            )

        if not self.session_tracker.reserve(invoice_sats, self.max_session_sats):
            raise PaymentRequiredError(
                f"Payment refused: session_spend_cap_exceeded (spent_sats={self.session_spent_sats}, "
                f"invoice_sats={invoice_sats}, max_session_sats={self.max_session_sats}, "
                f"env=L402_MCP_MAX_SESSION_SATS={self.max_session_sats}). Raise L402_MCP_MAX_SESSION_SATS to allow more payments."
            )

        try:
            if self.invoice_payer is None and not self.nwc_url:
                raise PaymentRequiredError(
                    f"Payment of {invoice_sats} sats is required, but this MCP client has no wallet configured. "
                    "Set L402_MCP_NWC_URL to a Nostr Wallet Connect connection string, or pay the BOLT-11 invoice "
                    "manually and call the API with 'Authorization: L402 <macaroon>:<preimage>'. "
                    f"Invoice: {invoice}"
                )
            if self.invoice_payer is not None:
                try:
                    preimage = await self.invoice_payer(invoice)
                except Exception as exc:
                    raise PaymentRequiredError(
                        f"Paying the Lightning invoice failed ({type(exc).__name__})."
                    ) from exc
                preimage = _normalize_preimage(preimage, "invoice payer")
            else:
                assert self.nwc_url is not None
                try:
                    preimage = await pay_invoice_nwc(self.nwc_url, invoice)
                except PaymentRequiredError:
                    raise
                except Exception as exc:
                    raise PaymentRequiredError(
                        f"Paying the Lightning invoice via NWC failed ({type(exc).__name__})."
                    ) from exc
                preimage = _normalize_preimage(preimage, "NWC wallet")
        except BaseException:
            self.session_tracker.release(invoice_sats)
            raise
        self.session_tracker.commit(invoice_sats)
        return preimage

    def _prevalidate_input(self, path: str, payload: Any) -> None:
        """Reject bad input locally so the client never pays for a request the API would reject."""
        spec = _catalog_spec_for_path(path)
        if spec is None:
            return
        try:
            prevalidate_paid_payload(spec, payload)
        except ValidationError as exc:
            errors = exc.errors()
            first = errors[0] if errors else {}
            location = ".".join(str(part) for part in first.get("loc", ())) or "input"
            raise InvalidInputError(
                f"Input rejected before any payment was attempted ({location}: {first.get('type', 'invalid')})."
            ) from exc
        except AppError as exc:
            raise InvalidInputError(
                f"Input rejected before any payment was attempted ({exc.error_code}: {exc.message})."
            ) from exc

    async def post_paid(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        """Call a paid POST endpoint and automatically handle one HTTP 402 challenge."""
        if not path.startswith("/"):
            raise ValueError("path must start with '/'")
        self._prevalidate_input(path, payload)
        url = f"{self.base_url}{path}"
        async with self._http_client() as client:
            try:
                response = await client.post(url, json=payload, headers={"Accept": "application/json"})
            except httpx.HTTPError as exc:
                raise ApiError(f"Could not reach the API at {self.base_url} ({type(exc).__name__}).") from exc

            if response.status_code == 200:
                data = _safe_json_object(response)
                if data is None:
                    raise ApiError("The API returned HTTP 200 with a non-JSON body.")
                return data
            if response.status_code != 402:
                raise ApiError(f"API request failed with {_describe_error(response)}.")

            challenge = _extract_challenge(response)
            preimage = await self._obtain_preimage(challenge, path=path)

            try:
                retry = await client.post(
                    url,
                    json=payload,
                    headers={
                        "Accept": "application/json",
                        "Authorization": f"L402 {challenge['macaroon']}:{preimage}",
                    },
                )
            except httpx.HTTPError as exc:
                raise ApiError(f"Could not reach the API at {self.base_url} ({type(exc).__name__}).") from exc

            if retry.status_code == 200:
                data = _safe_json_object(retry)
                if data is None:
                    raise ApiError("The API returned HTTP 200 with a non-JSON body.")
                return data
            if retry.status_code == 402:
                detail = _safe_json_object(retry) or {}
                reason = detail.get("reason") if isinstance(detail.get("reason"), str) else "payment_required"
                hint = ""
                if reason == "token_already_used":
                    hint = " The token was already redeemed; call the tool again to request a new challenge."
                raise PaymentRequiredError(
                    f"The API did not accept the L402 payment (reason: {reason}).{hint}"
                )
            raise ApiError(f"Paid request failed with {_describe_error(retry)}.")


mcp = MCPServer(
    name="l402-web-tools",
    instructions=(
        "Pay-per-call web tools for AI agents. web_search returns ranked live web search results with title, "
        "URL and snippet (20 sats). render_extract renders a JavaScript page (React, Next.js, SPA) in sandboxed "
        "headless Chromium and returns clean Markdown, rendered metadata and optional structured JSON from a "
        "'selectors' map (35 sats). clean_markdown returns clean LLM-ready Markdown, a title and word count for "
        "a public URL (10 sats). extract_metadata returns OpenGraph tags, JSON-LD, canonical URL, language and "
        "external links (5 sats). dns_ssl_audit returns DNS records (A, AAAA, MX, TXT, SPF, DMARC), TLS "
        "certificate details and security findings for a domain (15 sats). Every client IP gets 5 free calls "
        "per rolling 24 hours; after that, calls are paid with Bitcoin Lightning via L402 (HTTP 402). This MCP "
        "server handles 402 automatically: demo mode uses demo_preimage; real payments use L402_MCP_NWC_URL "
        "(Nostr Wallet Connect) with a price cap in L402_MCP_MAX_PRICE_SATS. Failed upstream calls are not charged. "
        "Agents can also buy prepaid credit at POST /v1/topup (100, 500 or 5,000 sats) and reuse one macaroon."
    ),
)


async def _call_paid(path: str, payload: dict[str, Any]) -> dict[str, Any]:
    """Call a paid endpoint and convert expected failures into tool errors the agent can read."""
    try:
        return await L402Client(session_tracker=_SESSION_TRACKER).post_paid(path, payload)
    except (InvalidInputError, PaymentRequiredError, ApiError) as exc:
        raise ToolError(str(exc)) from exc


@mcp.tool()
async def clean_markdown(url: str) -> dict[str, Any]:
    """Fetch a public web page and return clean, LLM-ready Markdown, its title and word count (10 sats via L402; the first 5 calls per IP every 24 hours are free).

    Args:
        url: Public http:// or https:// URL on the standard port (80 or 443).
    """
    return await _call_paid("/v1/clean-markdown", {"url": url})


@mcp.tool()
async def extract_metadata(url: str) -> dict[str, Any]:
    """Fetch a public web page and extract OpenGraph tags, JSON-LD, canonical URL, language and external links (5 sats via L402; the first 5 calls per IP every 24 hours are free).

    Args:
        url: Public http:// or https:// URL on the standard port (80 or 443).
    """
    return await _call_paid("/v1/extract-metadata", {"url": url})


@mcp.tool()
async def web_search(query: str, max_results: int = 5) -> dict[str, Any]:
    """Search the live web and return ranked results with title, URL, snippet and rank (20 sats via L402; the first 5 calls per IP every 24 hours are free).

    Args:
        query: Search query, 1-200 printable characters.
        max_results: Number of results to return (1-10, default 5).
    """
    return await _call_paid("/v1/web-search", {"query": query, "max_results": max_results})


@mcp.tool()
async def render_extract(url: str, selectors: dict[str, str | list[str]] | None = None) -> dict[str, Any]:
    """Render a JavaScript page in sandboxed headless Chromium and return clean Markdown, rendered metadata and optional structured data from CSS selectors (35 sats via L402; the first 5 calls per IP every 24 hours are free).

    Args:
        url: Public http:// or https:// URL on the standard port (80 or 443).
        selectors: Optional map of output keys to CSS selectors. A string selector returns the first match; a list of selectors returns every match in order.
    """
    payload: dict[str, Any] = {"url": url}
    if selectors is not None:
        payload["selectors"] = selectors
    return await _call_paid("/v1/render-extract", payload)


@mcp.tool()
async def dns_ssl_audit(domain: str) -> dict[str, Any]:
    """Audit a public domain's DNS records, SPF, DMARC and TLS certificate, returning a JSON security report (15 sats via L402; the first 5 calls per IP every 24 hours are free).

    Args:
        domain: Bare public domain name without scheme, path or port, for example example.com.
    """
    return await _call_paid("/v1/dns-ssl-audit", {"domain": domain})


def main() -> None:
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()

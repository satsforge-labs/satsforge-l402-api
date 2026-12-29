"""Opt-in dual-rail x402 support: USDC on Base mainnet verified on-chain.

The x402 rail is disabled unless ``X402_RECEIVING_ADDRESS`` is configured. A client
pays USD Coin (USDC, 6 decimals) on Base (``eip155:8453``) and receives either the
paid API result or a reusable prepaid L402 macaroon. Every transaction hash is
claimed once in SQLite under ``BEGIN IMMEDIATE`` so a payment can never be replayed.
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import json
import math
import re
from typing import Any
from urllib.parse import urlsplit

from .bounded_json import BoundedJSONError, loads_bounded
from .catalog import FIX_VOUCHER_TIER_NOTE, FIX_VOUCHER_TIERS
from .config import Settings
from .errors import AppError
from .input_policy import BLOCKED_HOSTNAMES, BLOCKED_SUFFIXES, is_blocked_ip


class X402RpcUnavailable(AppError):
    status_code = 503
    error_code = "x402_rpc_unavailable"

X402_NETWORK = "eip155:8453"
X402_USDC_CONTRACT = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
X402_USDC_DECIMALS = 6
X402_TRANSFER_TOPIC0 = (
    "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
)
X402_TX_HASH_RE = re.compile(r"^0x[0-9a-f]{64}$")
X402_HEADER_NAMES = ("x-payment", "payment-signature")
X402_TRANSIENT_VERIFICATION_ERRORS = frozenset({"x402_tx_pending", "x402_tx_confirming"})


def x402_enabled(settings: Settings) -> bool:
    """Return True when a receiving address is configured."""
    return bool(str(getattr(settings, "x402_receiving_address", "") or "").strip())


def usdc_micro_for_sats(price_sats: int, btc_usd_rate: float) -> int:
    """Return the exact USDC micro-unit amount (6 decimals) for a sat price."""
    sats = max(0, int(price_sats))
    rate = float(btc_usd_rate)
    if sats <= 0 or not math.isfinite(rate) or rate <= 0:
        return 1
    usd = (sats / 100_000_000.0) * rate
    return max(1, int(math.ceil(usd * (10**X402_USDC_DECIMALS))))


def usdc_base_amount(price_sats: int, btc_usd_rate: float) -> str:
    """Return a display-ready USDC amount on Base for a sat price."""
    if int(price_sats) <= 0:
        return "0.000000"
    micro = usdc_micro_for_sats(price_sats, btc_usd_rate)
    return f"{micro / float(10**X402_USDC_DECIMALS):.6f}"


def sats_equivalent_for_micro(micro_usdc: int, btc_usd_rate: float) -> int:
    """Convert a paid USDC micro amount back to whole sats at the display rate."""
    micro = max(0, int(micro_usdc))
    rate = float(btc_usd_rate)
    if micro <= 0 or not math.isfinite(rate) or rate <= 0:
        return 0
    usd = micro / float(10**X402_USDC_DECIMALS)
    return int(math.floor((usd / rate) * 100_000_000.0))


def build_x402_accepts(
    settings: Settings,
    *,
    resource: str,
    price_sats: int,
    btc_usd_rate: float,
    description: str = "",
) -> list[dict[str, Any]]:
    """Build the x402 ``accepts`` array for a 402 response or /.well-known/x402."""
    if not x402_enabled(settings):
        return []
    amount = usdc_micro_for_sats(price_sats, btc_usd_rate)
    base = str(settings.public_base_url).rstrip("/")
    entry = {
        "scheme": "exact",
        "network": X402_NETWORK,
        "amount": str(amount),
        "maxAmountRequired": str(amount),
        "asset": X402_USDC_CONTRACT,
        "payTo": str(settings.x402_receiving_address).strip(),
        "resource": resource if resource.startswith("http") else f"{base}{resource}",
        "description": description or f"SatFetch API call ({int(price_sats)} sats equivalent in USDC on Base)",
        "mimeType": "application/json",
        "maxTimeoutSeconds": 300,
        "extra": {"name": "USD Coin", "symbol": "USDC", "version": "2", "decimals": X402_USDC_DECIMALS},
    }
    return [entry]


def x402_discovery_document(settings: Settings, btc_usd_rate: float, endpoints: list[dict[str, Any]]) -> dict[str, Any]:
    """Return the opt-in x402 discovery section for /.well-known/x402."""
    enabled = x402_enabled(settings)
    base = str(settings.public_base_url).rstrip("/")
    accepts: list[dict[str, Any]] = []
    if enabled:
        for entry in endpoints:
            accepts.extend(
                build_x402_accepts(
                    settings,
                    resource=str(entry.get("path") or ""),
                    price_sats=int(entry.get("price_sats") or 0),
                    btc_usd_rate=btc_usd_rate,
                    description=str(entry.get("summary") or ""),
                )
            )
    prices: list[dict[str, Any]] = []
    for entry in endpoints:
        path = str(entry.get("path") or "")
        price_sats = int(entry.get("price_sats") or 0)
        micro = 0 if price_sats <= 0 else usdc_micro_for_sats(price_sats, btc_usd_rate)
        prices.append(
            {
                "method": "POST",
                "path": path,
                "endpoint": f"{base}{path}" if path.startswith("/") else path,
                "price_sats": price_sats,
                "price_usdc_base": usdc_base_amount(price_sats, btc_usd_rate),
                "amount_micro_usdc": micro,
            }
        )
    remote_mcp = {
        "url": f"{base}/mcp",
        "endpoint": "POST /mcp",
        "path": "/mcp",
        "method": "POST",
        "transport": "streamable-http",
        "protocol": "JSON-RPC 2.0",
        "headers": {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        },
        "authorization": "Authorization: L402 <macaroon>:<preimage>",
        "example": (
            f"curl -sS -X POST {base}/mcp -H 'Content-Type: application/json' -H 'Accept: application/json' "
            "-d '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{}}'"
        ),
    }
    examples = {
        "l402_curl": (
            f"curl -sS -X POST {base}/v1/extract-metadata -H 'Content-Type: application/json' "
            "-d '{\"url\":\"https://example.com\"}'"
        ),
        "x402_header": "X-PAYMENT: 0x<64-hex Base mainnet USDC transfer tx_hash>",
        "remote_mcp_tools_call": (
            f"curl -sS -X POST {base}/mcp -H 'Content-Type: application/json' -H 'Accept: application/json' "
            "-H 'Authorization: L402 <macaroon>:<preimage>' "
            "-d '{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"extract_metadata\",\"arguments\":{\"url\":\"https://example.com\"}}}'"
        ),
    }
    return {
        "enabled": enabled,
        "version": 1,
        "x402Version": 1,
        "network": X402_NETWORK,
        "asset": X402_USDC_CONTRACT,
        "decimals": X402_USDC_DECIMALS,
        "currency": "USDC",
        "payTo": str(settings.x402_receiving_address).strip() if enabled else "",
        "receiving_address_configured": enabled,
        "accepts": accepts,
        "prices": prices,
        "free_light_endpoints": [
            "/v1/clean-markdown",
            "/v1/extract-metadata",
            "/v1/web-search",
            "/v1/dns-ssl-audit",
        ],
        "fix_voucher_tiers": FIX_VOUCHER_TIERS,
        "fix_voucher_note": FIX_VOUCHER_TIER_NOTE,
        "remote_mcp": remote_mcp,
        "examples": examples,
        "rails": ["l402_lightning", *(["x402_base_usdc"] if enabled else [])],
        "headers": {
            "payment": "X-PAYMENT or PAYMENT-SIGNATURE (Base mainnet tx_hash or base64 JSON payload with tx_hash)",
            "response": "X-PAYMENT-RESPONSE",
            "prepaid_token": "X-L402-Prepaid-Token",
        },
        "endpoints": {
            "topup": f"{base}/v1/topup",
            "topup_rail_value": "x402",
            "discovery": f"{base}/.well-known/x402",
        },
        "note": (
            "x402 is disabled until X402_RECEIVING_ADDRESS is set. When enabled, confirmed USDC "
            "transfers on Base are credited through the same ledger (payment_rail=x402_base_usdc)."
            if not enabled
            else "Send X-PAYMENT with a confirmed Base USDC tx_hash. Each tx_hash is accepted once."
        ),
    }


def _decode_payment_header(raw: str) -> dict[str, Any] | None:
    """Decode an x402 payment header: raw tx hash or base64 JSON envelope."""
    text = (raw or "").strip()
    if not text:
        return None
    candidate = text
    if text.lower().startswith("0x") and len(text) == 66:
        return {"tx_hash": text.lower()}
    # x402 also allows a base64-encoded JSON envelope (with optional data: prefix).
    if text.startswith("data:"):
        text = text.split(",", 1)[-1]
    padded = text + "=" * (-len(text) % 4)
    try:
        decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
    except (binascii.Error, ValueError, UnicodeEncodeError):
        try:
            decoded = base64.b64decode(padded.encode("ascii"))
        except (binascii.Error, ValueError, UnicodeEncodeError):
            return None
    try:
        payload = loads_bounded(decoded, max_bytes=16_384, max_depth=12)
    except (BoundedJSONError, ValueError):
        return None
    if not isinstance(payload, dict):
        return None
    for key in ("tx_hash", "transactionHash", "transaction_hash", "hash"):
        value = payload.get(key)
        if isinstance(value, str) and X402_TX_HASH_RE.fullmatch(value.strip().lower()):
            return {"tx_hash": value.strip().lower(), "raw": payload}
    nested = payload.get("payload")
    if isinstance(nested, dict):
        for key in ("tx_hash", "transactionHash", "transaction_hash", "hash"):
            value = nested.get(key)
            if isinstance(value, str) and X402_TX_HASH_RE.fullmatch(value.strip().lower()):
                return {"tx_hash": value.strip().lower(), "raw": payload}
    # Some clients send the tx hash as the base64 payload string itself.
    if candidate.lower().startswith("0x") and X402_TX_HASH_RE.fullmatch(candidate.lower()):
        return {"tx_hash": candidate.lower()}
    return None


def extract_x402_payment(headers: Any) -> tuple[str | None, str | None]:
    """Return ``(tx_hash, error)`` from X-PAYMENT or PAYMENT-SIGNATURE headers."""
    for name in X402_HEADER_NAMES:
        raw = headers.get(name) if hasattr(headers, "get") else None
        if not raw:
            continue
        decoded = _decode_payment_header(str(raw))
        if decoded is not None:
            return str(decoded["tx_hash"]), None
        return None, f"The {name} header is not a valid Base mainnet tx_hash or x402 payment payload."
    return None, None


def _topic_address(topic: Any) -> str:
    if not isinstance(topic, str):
        return ""
    text = topic.strip().lower()
    if text.startswith("0x"):
        text = text[2:]
    if len(text) != 64:
        return ""
    return "0x" + text[-40:]


def _validated_rpc_url(settings: Settings, fetcher: Any) -> str:
    """Validate the Base RPC URL and reject loopback/private targets unless testing."""
    raw = str(getattr(settings, "x402_base_rpc_url", "") or "").strip()
    if not raw or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise X402RpcUnavailable(
            "The Base RPC endpoint URL is invalid.", details={"error": "x402_rpc_invalid"}
        )
    try:
        parts = urlsplit(raw)
        parts.port
    except ValueError as exc:
        raise X402RpcUnavailable(
            "The Base RPC endpoint URL is invalid.", details={"error": "x402_rpc_invalid"}
        ) from exc
    from .security import SafeFetcher

    allow_test_target = bool(getattr(settings, "x402_allow_private_rpc", False)) or not isinstance(
        fetcher, SafeFetcher
    )
    scheme = parts.scheme.lower()
    if scheme not in (("http", "https") if allow_test_target else ("https",)):
        raise X402RpcUnavailable(
            "The Base RPC endpoint URL is invalid.", details={"error": "x402_rpc_invalid"}
        )
    if parts.username is not None or parts.password is not None:
        raise X402RpcUnavailable(
            "The Base RPC endpoint URL must not contain credentials.",
            details={"error": "x402_rpc_invalid"},
        )
    host = (parts.hostname or "").strip().rstrip(".").lower()
    if not host:
        raise X402RpcUnavailable(
            "The Base RPC endpoint URL is invalid.", details={"error": "x402_rpc_invalid"}
        )
    blocked_host = host in BLOCKED_HOSTNAMES or host.endswith(BLOCKED_SUFFIXES)
    if not blocked_host:
        try:
            blocked_host = is_blocked_ip(ipaddress.ip_address(host))
        except ValueError:
            blocked_host = False
    if blocked_host and not allow_test_target:
        raise X402RpcUnavailable(
            "The Base RPC endpoint URL must be a public host.", details={"error": "x402_rpc_invalid"}
        )
    return raw.rstrip("/")


def _parse_block_number(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, str):
        text = value.strip().lower()
        if text.startswith("0x") and len(text) > 2:
            try:
                number = int(text, 16)
            except ValueError:
                return None
            return number if number >= 0 else None
    if isinstance(value, dict):
        return _parse_block_number(value.get("blockNumber"))
    return None


_MISSING_RPC_RESULT = object()


def _rpc_result(body: Any, request_id: int) -> Any:
    if isinstance(body, list):
        for item in body:
            if not isinstance(item, dict) or str(item.get("id")) != str(request_id):
                continue
            if item.get("error") is not None:
                raise X402RpcUnavailable(
                    "The Base RPC endpoint returned an invalid response.",
                    details={"error": "x402_rpc_invalid"},
                )
            return item.get("result")
        return _MISSING_RPC_RESULT
    if isinstance(body, dict):
        if body.get("error") is not None:
            raise X402RpcUnavailable(
                "The Base RPC endpoint returned an invalid response.",
                details={"error": "x402_rpc_invalid"},
            )
        if "result" in body:
            return body.get("result")
    return _MISSING_RPC_RESULT


async def _rpc_json(fetcher: Any, settings: Settings, rpc_url: str, payload: Any) -> Any:
    try:
        response = await fetcher.request_json(
            "POST",
            rpc_url,
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "User-Agent": settings.resolved_user_agent,
            },
            payload=payload,
        )
    except X402RpcUnavailable:
        raise
    except Exception as exc:
        raise X402RpcUnavailable(
            "The Base RPC endpoint could not verify the payment. Try again shortly.",
            details={"error": "x402_rpc_unavailable"},
        ) from exc
    try:
        status_code = int(getattr(response, "status_code", getattr(response, "status", 200)))
    except (TypeError, ValueError, AttributeError):
        raise X402RpcUnavailable(
            "The Base RPC endpoint returned an invalid response.",
            details={"error": "x402_rpc_invalid"},
        ) from None
    if status_code != 200:
        raise X402RpcUnavailable(
            "The Base RPC endpoint could not verify the payment. Try again shortly.",
            details={"error": "x402_rpc_unavailable"},
        )
    try:
        raw_body = response.body
    except AttributeError as exc:
        raise X402RpcUnavailable(
            "The Base RPC endpoint returned an invalid response.",
            details={"error": "x402_rpc_invalid"},
        ) from exc
    try:
        return loads_bounded(raw_body, max_bytes=262_144, max_depth=16)
    except (BoundedJSONError, ValueError, TypeError, AttributeError) as exc:
        raise X402RpcUnavailable(
            "The Base RPC endpoint returned an invalid response.",
            details={"error": "x402_rpc_invalid"},
        ) from exc


async def verify_usdc_transfer(
    fetcher: Any,
    settings: Settings,
    tx_hash: str,
    *,
    required_micro: int,
) -> dict[str, Any]:
    """Verify one confirmed Base USDC Transfer receipt through bounded JSON-RPC."""
    tx = str(tx_hash or "").strip().lower()
    if not X402_TX_HASH_RE.fullmatch(tx):
        raise AppError("Invalid Base transaction hash.", details={"error": "invalid_x402_tx_hash"})
    receiving = str(settings.x402_receiving_address).strip().lower()
    if not receiving:
        raise AppError("x402 is not enabled on this server.", details={"error": "x402_disabled"})
    rpc_url = _validated_rpc_url(settings, fetcher)
    receipt_request = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "eth_getTransactionReceipt",
        "params": [tx],
    }
    block_request = {"jsonrpc": "2.0", "id": 2, "method": "eth_blockNumber", "params": []}
    body = await _rpc_json(fetcher, settings, rpc_url, [receipt_request, block_request])
    receipt: Any
    current_block: int | None = None
    if isinstance(body, list):
        receipt = _rpc_result(body, 1)
        if receipt is _MISSING_RPC_RESULT:
            raise X402RpcUnavailable(
                "The Base RPC endpoint returned an invalid response.",
                details={"error": "x402_rpc_invalid"},
            )
        if receipt is not None:
            block_value = _rpc_result(body, 2)
            if block_value is not _MISSING_RPC_RESULT:
                current_block = _parse_block_number(block_value)
    else:
        # Legacy single-response mocks do not understand batch arrays; repeat the
        # receipt and block requests individually without relaxing any check.
        receipt_body = await _rpc_json(fetcher, settings, rpc_url, receipt_request)
        receipt = _rpc_result(receipt_body, 1)
        if receipt is _MISSING_RPC_RESULT:
            raise X402RpcUnavailable(
                "The Base RPC endpoint returned an invalid response.",
                details={"error": "x402_rpc_invalid"},
            )
        if receipt is not None:
            block_body = await _rpc_json(fetcher, settings, rpc_url, block_request)
            block_value = _rpc_result(block_body, 2)
            if block_value is not _MISSING_RPC_RESULT:
                current_block = _parse_block_number(block_value)
    if receipt is None:
        return {"ok": False, "error": "x402_tx_pending", "message": "The transaction is not confirmed yet."}
    if not isinstance(receipt, dict):
        raise X402RpcUnavailable(
            "The Base RPC endpoint returned an invalid receipt.",
            details={"error": "x402_rpc_invalid"},
        )
    receipt_tx_seen = False
    for field in ("transactionHash", "transaction_hash"):
        if field in receipt:
            receipt_tx_seen = True
            receipt_tx = receipt[field]
            if not isinstance(receipt_tx, str) or receipt_tx.lower() != tx:
                raise X402RpcUnavailable(
                    "The Base RPC receipt does not match the requested transaction.",
                    details={"error": "x402_rpc_invalid"},
                )
    if not receipt_tx_seen:
        raise X402RpcUnavailable(
            "The Base RPC receipt does not include the transaction hash.",
            details={"error": "x402_rpc_invalid"},
        )
    tx_block = _parse_block_number(receipt.get("blockNumber"))
    if tx_block is None:
        raise X402RpcUnavailable(
            "The Base RPC receipt does not include a valid block number.",
            details={"error": "x402_rpc_invalid"},
        )
    if current_block is None:
        block_body = await _rpc_json(fetcher, settings, rpc_url, block_request)
        block_value = _rpc_result(block_body, 2)
        current_block = _parse_block_number(block_value) if block_value is not _MISSING_RPC_RESULT else None
    if current_block is None:
        raise X402RpcUnavailable(
            "The Base RPC endpoint returned an invalid block number.",
            details={"error": "x402_rpc_invalid"},
        )
    required_confirmations = int(getattr(settings, "x402_min_confirmations", 2))
    confirmations = max(0, current_block - tx_block + 1) if current_block >= tx_block else 0
    if confirmations < required_confirmations:
        return {
            "ok": False,
            "error": "x402_tx_confirming",
            "confirmations": confirmations,
            "required_confirmations": required_confirmations,
        }
    status = str(receipt.get("status") or "").lower()
    if status != "0x1":
        return {"ok": False, "error": "x402_tx_failed", "message": "The transaction did not succeed on-chain."}
    logs = receipt.get("logs")
    if not isinstance(logs, list):
        logs = []
    matching_transfers: list[tuple[int, str]] = []
    for log in logs:
        if not isinstance(log, dict):
            continue
        address = str(log.get("address") or "").strip().lower()
        if address != X402_USDC_CONTRACT.lower():
            continue
        topics = log.get("topics")
        if not isinstance(topics, list) or len(topics) < 3:
            continue
        if str(topics[0] or "").strip().lower() != X402_TRANSFER_TOPIC0:
            continue
        if _topic_address(topics[2]) != receiving:
            continue
        data = str(log.get("data") or "").strip().lower()
        if not data.startswith("0x") or len(data) < 3:
            continue
        try:
            value = int(data[2:66], 16)
        except ValueError:
            continue
        if value <= 0:
            continue
        matching_transfers.append((value, _topic_address(topics[1])))
    if not matching_transfers:
        return {
            "ok": False,
            "error": "x402_no_transfer",
            "message": "No USDC transfer to the receiving address was found in this transaction.",
        }
    if len(matching_transfers) > 1:
        return {
            "ok": False,
            "error": "x402_ambiguous_multi_transfer",
            "message": "Transaction contains multiple USDC transfers to the receiving address; submit one unambiguous transfer per payment.",
        }
    paid_micro, payer = matching_transfers[0]
    if paid_micro < int(required_micro):
        return {
            "ok": False,
            "error": "x402_underpaid",
            "message": f"Paid {paid_micro} USDC micro-units; {int(required_micro)} required.",
            "paid_micro_usdc": paid_micro,
            "required_micro_usdc": int(required_micro),
        }
    return {
        "ok": True,
        "tx_hash": tx,
        "payer": payer,
        "paid_micro_usdc": paid_micro,
        "required_micro_usdc": int(required_micro),
        "block_number": str(receipt.get("blockNumber") or ""),
    }

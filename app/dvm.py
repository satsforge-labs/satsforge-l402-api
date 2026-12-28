"""Opt-in Nostr Data Vending Machine (NIP-90) worker.

The worker is disabled unless ``NOSTR_DVM_NSEC`` is configured. Without the secret
the module only builds and validates dry-run previews; it never connects to a relay,
never creates invoices and never publishes events.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import time
from typing import Any, Awaitable, Callable

from .bounded_json import BoundedJSONError, loads_bounded
from .catalog import ENDPOINTS_BY_PATH
from .config import Settings
from .errors import AppError
from .input_policy import prevalidate_paid_payload
from .reputation import verify_challenge_signature, verify_schnorr_digest

logger = logging.getLogger("app.dvm")

ALLOWED_DVM_TOOLS: dict[str, str] = {
    "clean_markdown": "/v1/clean-markdown",
    "extract_metadata": "/v1/extract-metadata",
    "dns_ssl_audit": "/v1/dns-ssl-audit",
    "pdf_to_markdown": "/v1/pdf-to-markdown",
    "site_report": "/v1/site-report",
}
_ALLOWED_BY_PATH = {path: tool for tool, path in ALLOWED_DVM_TOOLS.items()}
_MAX_JOB_CONTENT_BYTES = 16_384
_PAYMENT_WAIT_SECONDS = 120.0
_PAYMENT_POLL_SECONDS = 2.0


def dvm_enabled(settings: Settings) -> bool:
    secret = settings.nostr_dvm_nsec.get_secret_value().strip()
    return bool(secret) and not bool(getattr(settings, "demo_mode", False))


def dvm_status(settings: Settings) -> dict[str, Any]:
    enabled = dvm_enabled(settings)
    return {
        "enabled": enabled,
        "mode": "live" if enabled else "dry_run",
        "relays_configured": len([r for r in settings.nostr_dvm_relays.split(",") if r.strip()]),
        "allowed_tools": sorted(ALLOWED_DVM_TOOLS),
    }


def _is_hex(value: Any, length: int) -> bool:
    return isinstance(value, str) and len(value) == length and all(ch in "0123456789abcdef" for ch in value)


def _verify_event_signature(pubkey: str, job_id: str, signature: str) -> bool:
    """Verify NIP-01 signatures over the event id digest, with hashed-id compatibility."""
    if verify_schnorr_digest(pubkey, bytes.fromhex(job_id), signature):
        return True
    return verify_challenge_signature(pubkey, job_id, signature)


def _verify_signed_event(
    event: dict[str, Any], *, job_id: str, pubkey: str, kind: int, content: str
) -> None:
    """Require a NIP-01 event id and a valid Schnorr signature from the customer pubkey."""
    signature = event.get("sig")
    if not _is_hex(signature, 128):
        raise AppError("DVM job needs a valid 128-hex Schnorr signature.", details={"error": "invalid_job_signature"})
    created_at = event.get("created_at")
    if isinstance(created_at, bool) or not isinstance(created_at, int) or created_at < 0:
        raise AppError("DVM job needs an integer created_at timestamp.", details={"error": "invalid_job_event"})
    tags = event.get("tags")
    if not isinstance(tags, list) or any(
        not isinstance(tag, list) or any(not isinstance(item, str) for item in tag)
        for tag in tags
    ):
        raise AppError("DVM job tags must be a list of string lists.", details={"error": "invalid_job_event"})
    try:
        canonical = json.dumps(
            [0, pubkey, created_at, kind, tags, content],
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
    except UnicodeEncodeError:
        raise AppError("DVM job event must contain valid UTF-8 text.", details={"error": "invalid_job_event"}) from None
    expected_id = hashlib.sha256(canonical).hexdigest()
    if not hmac.compare_digest(expected_id, job_id):
        raise AppError("DVM event id does not match the NIP-01 event hash.", details={"error": "invalid_job_id"})
    if not _verify_event_signature(pubkey, job_id, signature):
        raise AppError(
            "Invalid Nostr Schnorr signature for this DVM job event.",
            details={"error": "invalid_job_signature"},
        )


def parse_job_request(event: Any) -> dict[str, Any]:
    """Validate a NIP-90 job request (kind 5000-5999) and resolve an allowed tool."""
    if not isinstance(event, dict):
        raise AppError("DVM job request must be a JSON object.", details={"error": "invalid_job"})
    kind = event.get("kind")
    if isinstance(kind, bool) or not isinstance(kind, int) or not 5000 <= kind <= 5999:
        raise AppError("DVM job kind must be between 5000 and 5999.", details={"error": "invalid_job_kind"})
    job_id = event.get("id")
    customer = event.get("pubkey")
    if not _is_hex(job_id, 64) or not _is_hex(customer, 64):
        raise AppError("DVM job needs a 64-hex id and pubkey.", details={"error": "invalid_job"})
    content = event.get("content")
    if not isinstance(content, str):
        raise AppError("DVM job content must be JSON text of at most 16 KB.", details={"error": "invalid_job_content"})
    try:
        content_bytes = len(content.encode("utf-8"))
    except UnicodeEncodeError:
        raise AppError("DVM job content must be valid UTF-8 JSON text.", details={"error": "invalid_job_content"}) from None
    if content_bytes > _MAX_JOB_CONTENT_BYTES:
        raise AppError("DVM job content must be JSON text of at most 16 KB.", details={"error": "invalid_job_content"})
    try:
        payload = loads_bounded(
            content,
            max_bytes=_MAX_JOB_CONTENT_BYTES,
            max_depth=16,
            reject_duplicate_keys=True,
        )
    except (BoundedJSONError, ValueError) as exc:
        raise AppError("DVM job content is not valid JSON.", details={"error": "invalid_job_content"}) from exc
    if not isinstance(payload, dict):
        raise AppError("DVM job content must be a JSON object.", details={"error": "invalid_job_content"})
    _verify_signed_event(event, job_id=job_id, pubkey=customer, kind=kind, content=content)
    tool = payload.get("tool")
    endpoint = payload.get("endpoint")
    if endpoint is not None:
        if not isinstance(endpoint, str) or endpoint not in _ALLOWED_BY_PATH:
            raise AppError("DVM endpoint is not allowed.", details={"error": "dvm_tool_not_allowed"})
        resolved_tool = _ALLOWED_BY_PATH[endpoint]
    else:
        cleaned_tool = str(tool or "").strip().replace("-", "_")
        if cleaned_tool not in ALLOWED_DVM_TOOLS:
            raise AppError("DVM tool is not allowed.", details={"error": "dvm_tool_not_allowed"})
        resolved_tool = cleaned_tool
    arguments = payload.get("arguments", payload.get("input", payload.get("payload", {})))
    if not isinstance(arguments, dict):
        raise AppError("DVM tool arguments must be a JSON object.", details={"error": "invalid_job_arguments"})
    spec = ENDPOINTS_BY_PATH[ALLOWED_DVM_TOOLS[resolved_tool]]
    try:
        prevalidate_paid_payload(spec, arguments)
    except AppError as exc:
        raise AppError(exc.message, details={"error": "invalid_job_arguments", **exc.details}) from exc
    return {
        "job_id": job_id,
        "kind": kind,
        "customer_pubkey": customer,
        "tool": resolved_tool,
        "endpoint": spec.path,
        "arguments": arguments,
        "price_sats": int(spec.price_sats),
    }


def build_feedback_event(
    *,
    job_id: str,
    customer_pubkey: str,
    status: str,
    amount_sats: int | None = None,
    invoice: str | None = None,
    message: str | None = None,
) -> dict[str, Any]:
    """Build an unsigned NIP-90 kind 7000 feedback event."""
    tags: list[list[str]] = [["e", job_id], ["p", customer_pubkey], ["status", status]]
    if amount_sats is not None:
        tags.append(["amount", str(int(amount_sats) * 1000)])
    if invoice:
        tags.append(["bolt11", invoice])
    content = json.dumps(
        {"status": status, "amount_sats": amount_sats, "message": message or ""},
        ensure_ascii=True,
        separators=(",", ":"),
    )
    return {
        "kind": 7000,
        "created_at": int(time.time()),
        "tags": tags,
        "content": content,
    }


def build_result_event(*, job: dict[str, Any], result: dict[str, Any]) -> dict[str, Any]:
    """Build an unsigned NIP-90 kind 6xxx result event for a job."""
    result_kind = 6000 + (int(job["kind"]) - 5000)
    content = json.dumps(result, ensure_ascii=True, separators=(",", ":"), default=str)
    return {
        "kind": result_kind,
        "created_at": int(time.time()),
        "tags": [
            ["e", str(job["job_id"])],
            ["p", str(job["customer_pubkey"])],
            ["amount", str(int(job["price_sats"]) * 1000)],
        ],
        "content": content,
    }


def dry_run_preview(event: Any) -> dict[str, Any]:
    """Validate a job request and return previews without network or invoice side effects."""
    try:
        job = parse_job_request(event)
    except AppError as exc:
        return {
            "accepted": False,
            "dry_run": True,
            "error": exc.details.get("error", exc.error_code),
            "message": exc.message,
        }
    return {
        "accepted": True,
        "dry_run": True,
        "job": job,
        "feedback_preview": build_feedback_event(
            job_id=job["job_id"],
            customer_pubkey=job["customer_pubkey"],
            status="payment-required",
            amount_sats=job["price_sats"],
            invoice="lnbc-dry-run-not-a-real-invoice",
        ),
    }


async def execute_internal_job(
    tool: str,
    arguments: dict[str, Any],
    *,
    fetcher: Any,
    auditor: Any,
    search: Any,
    renderer: Any,
    store: Any,
) -> dict[str, Any]:
    """Execute an allowlisted tool through the same internal functions as the API."""
    from .extraction import run_clean_markdown, run_extract_metadata
    from .pdf_service import convert_pdf_to_markdown
    from .site_report import build_site_report

    if tool == "clean_markdown":
        page = await fetcher.fetch(arguments["url"], require_html=True)
        return await run_clean_markdown(page.text, page.url)
    if tool == "extract_metadata":
        page = await fetcher.fetch(arguments["url"], require_html=True)
        return await run_extract_metadata(page.text, page.url)
    if tool == "dns_ssl_audit":
        return await auditor.audit(arguments["domain"])
    if tool == "pdf_to_markdown":
        return await convert_pdf_to_markdown(fetcher, arguments["url"])
    if tool == "site_report":
        return await build_site_report(fetcher, auditor, arguments["url"])
    raise AppError("DVM tool is not allowed.", details={"error": "dvm_tool_not_allowed"})


async def _maybe_await(value: Any) -> Any:
    if hasattr(value, "__await__"):
        return await value
    return value


class NostrRelayTransport:
    """Minimal nostr-sdk relay transport: poll kind 5000-5999 jobs and publish signed events."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._keys: Any = None
        self._client: Any = None

    async def _ensure(self) -> None:
        if self._client is not None:
            return
        from nostr_sdk import ClientBuilder, Keys, RelayUrl

        keys = Keys.parse(self._settings.nostr_dvm_nsec.get_secret_value().strip())
        client = ClientBuilder().build()
        for raw in self._settings.nostr_dvm_relays.split(","):
            relay = raw.strip()
            if not relay:
                continue
            try:
                await _maybe_await(client.add_relay(RelayUrl.parse(relay)))
            except Exception as exc:
                logger.warning("DVM relay add failed for %s: %s", relay, type(exc).__name__)
        await _maybe_await(client.connect())
        self._keys = keys
        self._client = client

    async def poll_jobs(self, *, limit: int = 20) -> list[dict[str, Any]]:
        await self._ensure()
        from nostr_sdk import Filter, ReqTarget

        flt = Filter.from_json(json.dumps({"kinds": list(range(5000, 6000)), "limit": int(limit)}))
        events = await _maybe_await(self._client.fetch_events(ReqTarget.auto([flt])))
        results: list[dict[str, Any]] = []
        for event in events or []:
            try:
                parsed_event = loads_bounded(
                    event.as_json(),
                    max_bytes=1024 * 1024,
                    max_depth=32,
                    reject_duplicate_keys=True,
                )
            except Exception:
                continue
            if isinstance(parsed_event, dict):
                results.append(parsed_event)
        return results

    async def publish(self, event: dict[str, Any]) -> None:
        await self._ensure()
        from nostr_sdk import UnsignedEvent

        unsigned_payload = dict(event)
        unsigned_payload["pubkey"] = self._keys.public_key().to_hex()
        unsigned = UnsignedEvent.from_json(json.dumps(unsigned_payload, ensure_ascii=True))
        signed = await _maybe_await(unsigned.sign(self._keys))
        await _maybe_await(self._client.send_event(signed))

    async def close(self) -> None:
        client, self._client = self._client, None
        if client is not None:
            try:
                await _maybe_await(client.shutdown())
            except Exception:
                pass


class NostrDvmWorker:
    """Background NIP-90 worker: invoice feedback (7000), payment check, result (6xxx)."""

    def __init__(
        self,
        settings: Settings,
        *,
        invoice_creator: Callable[[int, str], Awaitable[Any]],
        payment_checker: Callable[[str], Awaitable[bool]],
        executor: Callable[[str, dict[str, Any]], Awaitable[dict[str, Any]]],
        transport: Any | None = None,
        payment_wait_seconds: float = _PAYMENT_WAIT_SECONDS,
        payment_poll_seconds: float = _PAYMENT_POLL_SECONDS,
    ) -> None:
        self._settings = settings
        self._invoice_creator = invoice_creator
        self._payment_checker = payment_checker
        self._executor = executor
        self._transport = transport if transport is not None else NostrRelayTransport(settings)
        self._payment_wait_seconds = float(payment_wait_seconds)
        self._payment_poll_seconds = float(payment_poll_seconds)
        self._task: asyncio.Task[Any] | None = None
        self._seen_jobs: set[str] = set()
        self._stats = {"jobs_seen": 0, "invoices_sent": 0, "paid": 0, "results_published": 0}

    @property
    def stats(self) -> dict[str, int]:
        return dict(self._stats)

    async def start(self) -> None:
        if not dvm_enabled(self._settings) or self._task is not None:
            return
        self._task = asyncio.create_task(self._run(), name="nostr-dvm-worker")

    async def stop(self) -> None:
        task, self._task = self._task, None
        if task is not None:
            task.cancel()
            try:
                await task
            except (asyncio.CancelledError, Exception):
                pass
        close = getattr(self._transport, "close", None)
        if callable(close):
            try:
                await _maybe_await(close())
            except Exception:
                pass

    async def _run(self) -> None:
        while True:
            try:
                events = await self._transport.poll_jobs()
                for event in events or []:
                    if isinstance(event, dict):
                        await self.handle_event(event)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning("DVM relay poll failed: %s", type(exc).__name__)
                await asyncio.sleep(30.0)
            await asyncio.sleep(5.0)

    async def handle_event(self, event: dict[str, Any]) -> dict[str, Any] | None:
        try:
            job = parse_job_request(event)
        except AppError:
            return None
        job_id = job["job_id"]
        if job_id in self._seen_jobs:
            return None
        if len(self._seen_jobs) > 4096:
            self._seen_jobs.clear()
        self._seen_jobs.add(job_id)
        self._stats["jobs_seen"] += 1
        try:
            invoice = await self._invoice_creator(job["price_sats"], f"SatFetch DVM {job['tool']}")
        except Exception as exc:
            logger.warning("DVM invoice creation failed: %s", type(exc).__name__)
            return None
        await self._transport.publish(
            build_feedback_event(
                job_id=job_id,
                customer_pubkey=job["customer_pubkey"],
                status="payment-required",
                amount_sats=job["price_sats"],
                invoice=str(getattr(invoice, "invoice", "")),
            )
        )
        self._stats["invoices_sent"] += 1
        payment_hash = str(getattr(invoice, "payment_hash", ""))
        deadline = time.monotonic() + self._payment_wait_seconds
        paid = False
        while time.monotonic() < deadline:
            try:
                if await self._payment_checker(payment_hash):
                    paid = True
                    break
            except Exception:
                pass
            await asyncio.sleep(self._payment_poll_seconds)
        if not paid:
            await self._transport.publish(
                build_feedback_event(
                    job_id=job_id,
                    customer_pubkey=job["customer_pubkey"],
                    status="payment-failed",
                    message="The invoice was not paid in time.",
                )
            )
            return None
        self._stats["paid"] += 1
        try:
            result = await self._executor(job["tool"], job["arguments"])
        except AppError as exc:
            await self._transport.publish(
                build_feedback_event(
                    job_id=job_id,
                    customer_pubkey=job["customer_pubkey"],
                    status="error",
                    message=exc.message,
                )
            )
            return None
        except Exception as exc:
            logger.warning("DVM job execution failed: %s", type(exc).__name__)
            await self._transport.publish(
                build_feedback_event(
                    job_id=job_id,
                    customer_pubkey=job["customer_pubkey"],
                    status="error",
                    message="The job could not be executed.",
                )
            )
            return None
        await self._transport.publish(build_result_event(job=job, result=result))
        self._stats["results_published"] += 1
        return result

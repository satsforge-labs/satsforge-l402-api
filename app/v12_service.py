"""SatFetch workflow services: pipelines, batch markdown, URL safety and watch checks."""

from __future__ import annotations

import asyncio
import inspect
import logging
import time
from contextlib import asynccontextmanager
from typing import Any
from urllib.parse import urlsplit
from weakref import WeakKeyDictionary

from .catalog import (
    BATCH_MARKDOWN_MAX_URLS,
    WATCH_CHECK_BYTES_CAP,
    WATCH_TLS_EXPIRY_WARN_DAYS,
)
from .compaction import compact_markdown
from .errors import AppError, FetchError, UpstreamTooLargeError
from .extraction import run_clean_markdown
from .markdown_service import count_words
from .prompt_guard import analyze_untrusted_content, has_prompt_injection_signal
from .provenance import sha256_bytes, sha256_text, utc_now_iso
from .security import parse_and_validate_url
from .site_report import build_site_report

_SHORTENERS = frozenset(
    {
        "bit.ly", "t.co", "tinyurl.com", "goo.gl", "is.gd", "ow.ly", "buff.ly",
        "cutt.ly", "rebrand.ly", "rb.gy", "shorturl.at", "tiny.cc", "lnkd.in",
    }
)
_SUSPICIOUS_EXTENSIONS = (
    ".exe", ".scr", ".bat", ".cmd", ".msi", ".jar", ".vbs", ".ps1", ".zip", ".rar", ".7z", ".apk",
)
_SUSPICIOUS_KEYWORDS = (
    "login", "signin", "verify", "account", "wallet", "seed", "password", "passwd",
    "recover", "unlock", "kyc", "free-gift", "airdrop",
)
GLOBAL_SUBFETCH_LIMIT = 8
_GLOBAL_SUBFETCH_SEMAPHORES: WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Semaphore] = (
    WeakKeyDictionary()
)
logger = logging.getLogger("satfetch.v12")


def pro_rata_billing_fields(
    *,
    price_sats: int,
    succeeded: int,
    total: int,
    all_failed_reason: str = "all_parts_failed",
) -> dict[str, Any]:
    """Return explicit settlement fields for batch and pipeline responses."""
    price = max(1, int(price_sats))
    ok = max(0, int(succeeded))
    count = max(0, int(total))
    if count > 0 and 0 < ok < count:
        charged = max(1, (price * ok) // count)
        return {
            "partial": True,
            "charged_sats": charged,
            "refunded_sats": price - charged,
            "fair_billing_reason": "partial_pro_rata",
        }
    if ok == 0 and count > 0:
        return {
            "partial": False,
            "charged_sats": 0,
            "refunded_sats": 0,
            "fair_billing_reason": all_failed_reason,
        }
    return {
        "partial": False,
        "charged_sats": price,
        "refunded_sats": 0,
        "fair_billing_reason": None,
    }


@asynccontextmanager
async def _global_subfetch_slot():
    """Bound shared sub-fetches, audits, searches and renders across all pipelines."""
    loop = asyncio.get_running_loop()
    semaphore = _GLOBAL_SUBFETCH_SEMAPHORES.get(loop)
    if semaphore is None:
        semaphore = asyncio.Semaphore(GLOBAL_SUBFETCH_LIMIT)
        _GLOBAL_SUBFETCH_SEMAPHORES[loop] = semaphore
    async with semaphore:
        yield


def _normalize_domain_from_url(url: str) -> str:
    return (urlsplit(url).hostname or "").strip().lower()


async def run_domain_deep_dive(
    *,
    auditor: Any,
    fetcher: Any,
    renderer: Any,
    domain: str | None = None,
    url: str | None = None,
) -> dict[str, Any]:
    """Run dns-ssl-audit + site-report + full-page PDF proof hash in one call."""
    if url:
        target_url = url.strip()
        host = _normalize_domain_from_url(target_url)
    else:
        host = str(domain or "").strip().lower()
        target_url = f"https://{host}/"
    async def _audit() -> dict[str, Any]:
        async with _global_subfetch_slot():
            return await auditor.audit(host)

    audit_task = _audit()

    async def _report() -> dict[str, Any]:
        async with _global_subfetch_slot():
            return await build_site_report(fetcher, auditor, target_url)

    report_task = _report()

    async def _proof() -> dict[str, Any]:
        async with _global_subfetch_slot():
            shot = await renderer.screenshot(target_url, "pdf", True)
        content = bytes(getattr(shot, "content", b"") or b"")
        digest = sha256_bytes(content)
        return {
            "format": "pdf",
            "size_bytes": len(content),
            "content_sha256": digest,
            "sha256": digest,
            "full_page": True,
            "final_url": str(getattr(shot, "url", target_url)),
            "height_px": int(getattr(shot, "height_px", 0) or 0),
            "fetched_at_utc": utc_now_iso(),
        }

    gathered = await asyncio.gather(audit_task, report_task, _proof(), return_exceptions=True)
    for result in gathered:
        if isinstance(result, asyncio.CancelledError):
            raise result
        if isinstance(result, BaseException) or not isinstance(result, dict):
            raise FetchError("Domain deep dive requires all three parts to succeed.") from (
                result if isinstance(result, BaseException) else None
            )
    audit_result, report_result, proof_result = gathered
    return {
        "mode": "domain_deep_dive",
        "price_sats": 75,
        "domain": host,
        "target_url": target_url,
        "generated_at_utc": utc_now_iso(),
        "dns_ssl_audit": audit_result,
        "site_report": report_result,
        "screenshot_proof": proof_result,
        "results": {
            "dns_ssl_audit": audit_result,
            "site_report": report_result,
            "screenshot_proof": proof_result,
        },
    }


async def run_research_brief(
    *,
    search_service: Any,
    fetcher: Any,
    query: str,
    max_concurrency: int = 4,
) -> dict[str, Any]:
    """Search the top 3 results and return clean Markdown with source hashes."""
    async with _global_subfetch_slot():
        hits, backend = await search_service.search_with_backend(
            query, 3, allow_paid_providers=True
        )
    if not hits:
        raise FetchError("The web search returned no results for this query.")
    semaphore = asyncio.Semaphore(max(1, int(max_concurrency)))

    async def _source(hit: Any) -> dict[str, Any]:
        item: dict[str, Any] = {
            "rank": int(getattr(hit, "rank", 0) or 0),
            "title": str(getattr(hit, "title", "") or ""),
            "url": str(getattr(hit, "url", "") or ""),
            "snippet": str(getattr(hit, "snippet", "") or ""),
            "content_trust": "untrusted",
        }
        try:
            async with semaphore:
                async with _global_subfetch_slot():
                    page = await fetcher.fetch(item["url"], require_html=True)
                    extracted = await run_clean_markdown(page.text, page.url)
            markdown = str(extracted.get("markdown") or "")
            findings = extracted.get("prompt_injection_findings")
            item.update(
                {
                    "final_url": page.url,
                    "title": str(extracted.get("title") or item["title"]),
                    "markdown": markdown,
                    "word_count": int(extracted.get("word_count") or 0),
                    "content_sha256": sha256_text(page.text),
                    "fetched_at_utc": utc_now_iso(),
                    "prompt_injection_findings": findings if isinstance(findings, list) else [],
                    "ok": True,
                }
            )
        except AppError as exc:
            item.update({"ok": False, "error": exc.error_code, "message": exc.message})
        except Exception as exc:  # pragma: no cover - defensive
            item.update({"ok": False, "error": "fetch_failed", "message": type(exc).__name__})
        return item

    sources = await asyncio.gather(*(_source(hit) for hit in hits[:3]))
    succeeded = sum(1 for source in sources if source.get("ok"))
    if succeeded == 0:
        raise FetchError("None of the top search results could be fetched and extracted.")
    result: dict[str, Any] = {
        "mode": "research_brief",
        "price_sats": 110,
        "query": query,
        "backend": backend,
        "generated_at_utc": utc_now_iso(),
        "source_count": len(sources),
        "succeeded": succeeded,
        "content_trust": "untrusted",
        "prompt_injection_findings": [
            {**finding, "url": source.get("final_url") or source.get("url"), "rank": source.get("rank")}
            for source in sources
            for finding in (source.get("prompt_injection_findings") or [])
        ],
        "results": {
            "query": query,
            "backend": backend,
            "generated_at_utc": utc_now_iso(),
            "content_trust": "untrusted",
            "sources": sources,
        },
    }
    result.update(
        pro_rata_billing_fields(price_sats=110, succeeded=succeeded, total=len(sources))
    )
    return result


async def run_pipeline(
    *,
    mode: str,
    auditor: Any = None,
    fetcher: Any = None,
    renderer: Any = None,
    search_service: Any = None,
    domain: str | None = None,
    url: str | None = None,
    query: str | None = None,
    max_concurrency: int = 4,
) -> dict[str, Any]:
    if mode == "domain_deep_dive":
        return await run_domain_deep_dive(
            auditor=auditor, fetcher=fetcher, renderer=renderer, domain=domain, url=url
        )
    if mode == "research_brief":
        return await run_research_brief(
            search_service=search_service, fetcher=fetcher, query=str(query or ""),
            max_concurrency=max_concurrency,
        )
    raise AppError("Unsupported pipeline mode.")


async def run_batch_markdown(
    *,
    fetcher: Any,
    urls: list[str],
    max_concurrency: int = 4,
    max_urls: int = BATCH_MARKDOWN_MAX_URLS,
    max_tokens: int | None = None,
    focus_query: str | None = None,
) -> dict[str, Any]:
    """Fetch up to 5 URLs concurrently and return clean Markdown with content hashes."""
    targets = [str(item).strip() for item in urls][: int(max_urls)]
    semaphore = asyncio.Semaphore(max(1, int(max_concurrency)))

    async def _one(index: int, target: str) -> dict[str, Any]:
        entry: dict[str, Any] = {"index": index, "requested_url": target, "content_trust": "untrusted"}
        try:
            async with semaphore:
                async with _global_subfetch_slot():
                    page = await fetcher.fetch(target, require_html=True)
                    extracted = await run_clean_markdown(page.text, page.url)
            full_markdown = str(extracted.get("markdown") or "")
            compacted = compact_markdown(
                full_markdown, max_tokens=max_tokens, focus_query=focus_query
            )
            markdown = str(compacted["markdown"])
            findings = extracted.get("prompt_injection_findings")
            entry.update(
                {
                    "ok": True,
                    "url": page.url,
                    "title": extracted.get("title") if isinstance(extracted.get("title"), str) else None,
                    "markdown": markdown,
                    "word_count": count_words(markdown),
                    "content_sha256": sha256_text(page.text),
                    "full_content_sha256": str(compacted["full_content_sha256"]),
                    "returned_tokens": int(compacted["returned_tokens"]),
                    "truncated": bool(compacted["truncated"]),
                    "fetched_at_utc": utc_now_iso(),
                    "prompt_injection_findings": findings if isinstance(findings, list) else [],
                }
            )
        except AppError as exc:
            entry.update({"ok": False, "error": exc.error_code, "message": exc.message})
        except Exception as exc:  # pragma: no cover - defensive
            entry.update({"ok": False, "error": "fetch_failed", "message": type(exc).__name__})
        return entry

    results = await asyncio.gather(*(_one(i, target) for i, target in enumerate(targets)))
    succeeded = sum(1 for item in results if item.get("ok"))
    failed = len(results) - succeeded
    result = {
        "results": results,
        "total": len(results),
        "succeeded": succeeded,
        "failed": failed,
        "all_failed": succeeded == 0,
        "max_concurrency": max(1, int(max_concurrency)),
        "prompt_injection_findings": [
            {**finding, "url": item.get("url"), "index": item.get("index")}
            for item in results
            for finding in (item.get("prompt_injection_findings") or [])
        ],
    }
    result.update(
        pro_rata_billing_fields(
            price_sats=40,
            succeeded=succeeded,
            total=len(results),
            all_failed_reason="all_urls_failed",
        )
    )
    return result


def _local_url_findings(url: str) -> tuple[Any | None, list[dict[str, str]]]:
    findings: list[dict[str, str]] = []
    try:
        target = parse_and_validate_url(url)
    except AppError as exc:
        findings.append(
            {
                "severity": "high",
                "code": "blocked_target",
                "message": f"The URL is blocked by the SSRF policy ({exc.error_code}).",
            }
        )
        return None, findings
    parts = urlsplit(target.normalized)
    host = (target.host or "").lower()
    if parts.username or parts.password:
        findings.append({"severity": "high", "code": "userinfo_in_url", "message": "The URL contains embedded credentials (user@host)."})
    if host.startswith("xn--") or ".xn--" in host:
        findings.append({"severity": "medium", "code": "punycode_host", "message": "The host uses punycode and may be a homograph domain."})
    if target.is_ip_literal if hasattr(target, "is_ip_literal") else (host.replace(".", "").isdigit() or ":" in host):
        findings.append({"severity": "low", "code": "ip_literal_host", "message": "The host is a raw IP address instead of a domain name."})
    if host in _SHORTENERS or any(host.endswith("." + item) for item in _SHORTENERS):
        findings.append({"severity": "medium", "code": "url_shortener", "message": "The host is a link shortener that hides the final destination."})
    if parts.port not in (None, 80, 443):
        findings.append({"severity": "low", "code": "nonstandard_port", "message": "The URL uses a non-standard port."})
    raw_lower = str(url or "").lower()
    for encoded in ("%2e", "%2f", "%5c", "%00"):
        if encoded in raw_lower:
            findings.append({"severity": "medium", "code": "encoded_path_characters", "message": f"The URL contains encoded path characters ({encoded})."})
            break
    path_lower = (parts.path or "").lower()
    if path_lower.endswith(_SUSPICIOUS_EXTENSIONS):
        findings.append({"severity": "medium", "code": "executable_or_archive_download", "message": "The URL points directly to an executable or archive file."})
    combined = f"{host}{path_lower}"
    matched_keywords = [word for word in _SUSPICIOUS_KEYWORDS if word in combined]
    if matched_keywords:
        findings.append(
            {
                "severity": "low",
                "code": "credential_keywords",
                "message": "The URL contains credential or wallet related keywords: " + ", ".join(matched_keywords[:4]),
            }
        )
    if target.scheme != "https":
        findings.append({"severity": "low", "code": "no_https", "message": "The URL uses plain http:// instead of https://."})
    return target, findings


async def run_url_safety(fetcher: Any, url: str) -> dict[str, Any]:
    """Local redirect, pattern and hidden-prompt-injection check before visiting a URL."""
    target, findings = _local_url_findings(url)
    details: dict[str, Any] = {
        "redirect_chain": [],
        "final_url": None,
        "http_status": None,
        "hidden_css": [],
        "injection_patterns": [],
        "homoglyphs": [],
        "invisible_characters": 0,
        "fetch_error": None,
    }
    if target is not None and fetcher is not None:
        try:
            page = await fetcher.fetch(target.normalized, require_html=False)
            details["http_status"] = int(getattr(page, "status_code", 200) or 200)
            details["final_url"] = page.url
            details["redirect_chain"] = [target.normalized] + ([page.url] if page.url != target.normalized else [])
            if (urlsplit(page.url).hostname or "").lower() != (target.host or "").lower():
                findings.append({"severity": "medium", "code": "cross_host_redirect", "message": "The URL redirects to a different host."})
            if target.scheme == "https" and not str(page.url).lower().startswith("https://"):
                findings.append({"severity": "high", "code": "https_downgrade", "message": "The redirect downgrades HTTPS to HTTP."})
            text = str(getattr(page, "text", "") or "")
            lowered = text[:250_000].lower()
            if "<html" in lowered or "<style" in lowered or "<script" in lowered:
                analysis = analyze_untrusted_content(html_text=text)
                details["hidden_css"] = analysis["hidden_css"]
                details["injection_patterns"] = analysis["injection_patterns"]
                details["homoglyphs"] = analysis["homoglyphs"][:20]
                details["invisible_characters"] = analysis["invisible_characters"]
                if analysis["hidden_css"]:
                    codes = ", ".join(sorted({item["code"] for item in analysis["hidden_css"]}))
                    findings.append({"severity": "high", "code": "hidden_text_css", "message": f"Hidden text CSS detected: {codes}."})
                if analysis["injection_patterns"]:
                    codes = ", ".join(sorted({item["code"] for item in analysis["injection_patterns"]}))
                    findings.append({"severity": "high", "code": "prompt_injection_patterns", "message": f"Prompt-injection patterns detected: {codes}."})
                if analysis["invisible_characters"] or analysis["homoglyphs"]:
                    findings.append({"severity": "medium", "code": "unicode_obfuscation", "message": "Invisible Unicode or mixed-script homoglyphs were detected in the page text."})
        except AppError as exc:
            details["fetch_error"] = exc.error_code
            if exc.error_code in ("too_many_redirects",):
                findings.append({"severity": "medium", "code": "redirect_chain_too_long", "message": "The URL redirect chain exceeds the safe limit."})
            elif exc.error_code == "ssrf_blocked":
                findings.append({"severity": "high", "code": "redirect_to_blocked_target", "message": "The URL redirects to a private or blocked network target."})
            elif isinstance(exc, FetchError):
                findings.append({"severity": "low", "code": "fetch_failed", "message": "The URL could not be fetched: " + exc.error_code})
    max_severity = "none"
    if any(item["severity"] == "high" for item in findings):
        max_severity = "high"
    elif any(item["severity"] == "medium" for item in findings):
        max_severity = "medium"
    elif findings:
        max_severity = "low"
    verdict = (
        "blocked"
        if any(item["code"] in ("blocked_target", "redirect_to_blocked_target") for item in findings)
        else ("dangerous" if max_severity == "high" else ("suspicious" if max_severity == "medium" else "safe"))
    )
    return {
        "url": str(url),
        "normalized_url": target.normalized if target is not None else None,
        "safe": verdict in ("safe", "suspicious") and max_severity != "high",
        "verdict": verdict,
        "risk": max_severity,
        "checked_at_utc": utc_now_iso(),
        "findings": findings,
        "details": details,
        "content_trust": "untrusted",
        "prompt_injection_signal": has_prompt_injection_signal(
            {
                "hidden_css": details["hidden_css"],
                "injection_patterns": details["injection_patterns"],
                "homoglyphs": details["homoglyphs"],
                "invisible_characters": details["invisible_characters"],
            }
        ),
    }


async def perform_watch_check(
    watch: dict[str, Any],
    *,
    fetcher: Any,
    auditor: Any = None,
    now: float | None = None,
) -> dict[str, Any]:
    """Run one bounded HTTP + content-hash + TLS-expiry check for a watch."""
    import time as _time

    checked_at = _time.time() if now is None else float(now)
    url = str(watch.get("url") or "")
    domain = str(watch.get("domain") or "")
    http_status: int | None = None
    content_sha256: str | None = None
    tls_days_remaining: int | None = None
    bytes_used = 0
    error = ""
    try:
        target = parse_and_validate_url(url)
        fetch_kwargs: dict[str, Any] = {"require_html": False}
        try:
            parameters = inspect.signature(fetcher.fetch).parameters
            if "max_bytes" in parameters or any(
                parameter.kind is inspect.Parameter.VAR_KEYWORD
                for parameter in parameters.values()
            ):
                fetch_kwargs["max_bytes"] = int(WATCH_CHECK_BYTES_CAP)
        except (TypeError, ValueError):
            pass
        page = await fetcher.fetch(target.normalized, **fetch_kwargs)
        http_status = int(getattr(page, "status_code", 200) or 200)
        text = str(getattr(page, "text", "") or "")
        size_value = getattr(page, "size_bytes", None)
        raw_bytes = int(size_value) if isinstance(size_value, (int, float)) else len(text.encode("utf-8", errors="ignore"))
        if raw_bytes > int(WATCH_CHECK_BYTES_CAP):
            bytes_used = int(WATCH_CHECK_BYTES_CAP)
            error = "response_too_large"
        else:
            bytes_used = max(0, raw_bytes)
            content_sha256 = sha256_text(text)
    except UpstreamTooLargeError as exc:
        bytes_used = int(WATCH_CHECK_BYTES_CAP)
        error = exc.error_code
    except AppError as exc:
        details = exc.details if isinstance(exc.details, dict) else {}
        upstream_status = details.get("upstream_status")
        if isinstance(upstream_status, int):
            http_status = upstream_status
        error = exc.error_code
    except Exception as exc:  # pragma: no cover - defensive
        error = type(exc).__name__
    if auditor is not None and domain:
        try:
            audit = await auditor.audit(domain)
            tls = audit.get("tls") if isinstance(audit, dict) else None
            if isinstance(tls, dict) and isinstance(tls.get("days_remaining"), (int, float)):
                tls_days_remaining = int(tls["days_remaining"])
        except Exception:
            pass
    baseline_hash = watch.get("last_content_sha256") or None
    baseline_status = watch.get("last_status")
    baseline_tls = watch.get("last_tls_days")
    changed = False
    reasons: list[str] = []
    if baseline_hash is None and baseline_status is None:
        changed = False
    else:
        if content_sha256 is not None and baseline_hash is not None and content_sha256 != baseline_hash:
            changed = True
            reasons.append("content_changed")
        if http_status is not None and baseline_status is not None and http_status != baseline_status:
            changed = True
            reasons.append("http_status_changed")
        if baseline_hash is None and content_sha256 is not None and (baseline_status is not None or watch.get("check_count", 0) > 0):
            changed = True
            reasons.append("content_now_available")
    if tls_days_remaining is not None and tls_days_remaining < WATCH_TLS_EXPIRY_WARN_DAYS:
        previously_warned = isinstance(baseline_tls, (int, float)) and baseline_tls < WATCH_TLS_EXPIRY_WARN_DAYS
        if not previously_warned or (baseline_tls is not None and tls_days_remaining != baseline_tls):
            changed = True
            reasons.append("tls_expiring_soon")
    return {
        "checked_at": checked_at,
        "http_status": http_status,
        "content_sha256": content_sha256,
        "tls_days_remaining": tls_days_remaining,
        "changed": changed,
        "reasons": reasons,
        "error": error,
        "bytes_used": bytes_used,
    }


async def deliver_watch_webhook(
    watch: dict[str, Any],
    result: dict[str, Any],
    *,
    fetcher: Any,
    store: Any,
    now: float | None = None,
) -> dict[str, Any]:
    """POST one watch change through the SSRF-safe fetcher with anti-flood limits."""
    watch_id = str(watch.get("watch_id") or "")
    hook_url = str(watch.get("webhook_url") or "").strip()
    if not watch_id or not hook_url:
        return {"delivered": False, "reason": "missing_webhook"}
    try:
        hook_target = parse_and_validate_url(hook_url)
        if hook_target.scheme != "https":
            return {"delivered": False, "reason": "invalid_url"}
    except AppError as exc:
        return {"delivered": False, "reason": exc.error_code}
    checked_at = float(now if now is not None else (result.get("checked_at") or time.time()))
    try:
        claim = await asyncio.to_thread(store.claim_watch_webhook, watch_id, now=checked_at)
    except Exception as exc:
        logger.warning("Watch webhook claim failed for %s: %s", watch_id, type(exc).__name__)
        return {"delivered": False, "reason": "state_unavailable"}
    if not claim.get("allowed"):
        return {"delivered": False, "reason": str(claim.get("reason") or "blocked")}
    claim_id = str(claim.get("claim_id") or "")
    payload = {
        "event": "satfetch_watch_changed",
        "watch_id": watch.get("watch_id"),
        "url": watch.get("url"),
        "reasons": result.get("reasons") or [],
        "http_status": result.get("http_status"),
        "content_sha256": result.get("content_sha256"),
        "tls_days_remaining": result.get("tls_days_remaining"),
        "checked_at": result.get("checked_at"),
    }
    delivered = False
    try:
        response = await fetcher.request_json(
            "POST",
            hook_target.normalized,
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            payload=payload,
        )
        status = int(getattr(response, "status", getattr(response, "status_code", 0)) or 0)
        if 200 <= status < 300:
            delivered = bool(
                await asyncio.to_thread(
                    store.complete_watch_webhook, watch_id, claim_id, sent_at=checked_at
                )
            )
        else:
            logger.warning(
                "Watch webhook delivery rejected with HTTP %d for %s", status, watch_id
            )
    except Exception as exc:
        logger.warning("Watch webhook delivery failed for %s: %s", watch_id, type(exc).__name__)
    finally:
        if not delivered:
            try:
                await asyncio.to_thread(store.release_watch_webhook_claim, watch_id, claim_id)
            except Exception as exc:
                logger.warning(
                    "Watch webhook claim release failed for %s: %s", watch_id, type(exc).__name__
                )
    return {"delivered": delivered, "reason": "ok" if delivered else "delivery_failed"}

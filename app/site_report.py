"""All-in-1 site report: DNS/TLS audit, metadata, Markdown, security headers and links."""

from __future__ import annotations

import asyncio
from typing import Any
from urllib.parse import urljoin, urlsplit

from bs4 import BeautifulSoup

from .errors import AppError, FetchError
from .extraction import run_clean_markdown, run_collect_links, run_extract_metadata
from .provenance import provenance_fields, sha256_text

SECURITY_HEADERS: tuple[tuple[str, str], ...] = (
    ("content-security-policy", "Add a Content-Security-Policy header that restricts scripts and frames."),
    ("strict-transport-security", "Add Strict-Transport-Security with a max-age of at least one year."),
    ("x-frame-options", "Add X-Frame-Options: DENY or SAMEORIGIN (or frame-ancestors in CSP)."),
    ("x-content-type-options", "Add X-Content-Type-Options: nosniff."),
    ("referrer-policy", "Add a Referrer-Policy such as strict-origin-when-cross-origin."),
)
MAX_LINKS = 200
MAX_CHECKED_EXTERNAL_LINKS = 6
LINK_CHECK_TIMEOUT_SECONDS = 4.0


def audit_security_headers(headers: dict[str, str]) -> dict[str, Any]:
    normalized = {str(name).lower(): str(value).strip() for name, value in (headers or {}).items()}
    results: dict[str, Any] = {}
    passed = 0
    for name, advice in SECURITY_HEADERS:
        raw_value = normalized.get(name, "")
        present = bool(raw_value)
        ok = present
        if name == "x-frame-options" and present:
            ok = raw_value.upper() in ("DENY", "SAMEORIGIN") or "frame-ancestors" in normalized.get(
                "content-security-policy", ""
            )
        if name == "x-content-type-options" and present:
            ok = raw_value.lower() == "nosniff"
        if name == "strict-transport-security" and present:
            ok = "max-age=" in raw_value.lower()
        if ok:
            passed += 1
        results[name] = {
            "present": present,
            "ok": ok,
            "value": raw_value[:500] or None,
            "advice": advice,
        }
    results["score"] = int(round(100 * passed / len(SECURITY_HEADERS)))
    results["passed"] = passed
    results["total"] = len(SECURITY_HEADERS)
    return results


def collect_links(html: str, base_url: str) -> dict[str, Any]:
    base_host = (urlsplit(base_url).hostname or "").lower()
    try:
        soup = BeautifulSoup(html, "html.parser")
    except Exception:
        return {"internal": [], "external": [], "truncated": False}
    internal: list[str] = []
    external: list[str] = []
    seen_internal: set[str] = set()
    seen_external: set[str] = set()
    total = 0
    for anchor in soup.find_all("a", href=True):
        href = str(anchor.get("href", "")).strip()
        if not href or href.startswith(("#", "mailto:", "tel:", "javascript:", "data:")):
            continue
        absolute = urljoin(base_url, href)
        parts = urlsplit(absolute)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            continue
        cleaned = absolute.split("#", 1)[0]
        if len(cleaned) > 2048:
            continue
        if (parts.hostname or "").lower() == base_host:
            if cleaned not in seen_internal:
                seen_internal.add(cleaned)
                internal.append(cleaned)
                total += 1
        else:
            if cleaned not in seen_external:
                seen_external.add(cleaned)
                external.append(cleaned)
                total += 1
        if total >= MAX_LINKS:
            return {
                "internal": internal,
                "external": external,
                "truncated": True,
            }
    return {"internal": internal, "external": external, "truncated": False}


async def _check_external_links(fetcher: Any, links: list[str]) -> list[dict[str, str]]:
    async def check(url: str) -> dict[str, str] | None:
        try:
            await asyncio.wait_for(fetcher.fetch(url, require_html=False), timeout=LINK_CHECK_TIMEOUT_SECONDS)
        except asyncio.TimeoutError:
            return {"url": url, "reason": "timeout"}
        except FetchError as exc:
            details = exc.details if isinstance(exc.details, dict) else {}
            status = details.get("upstream_status")
            return {"url": url, "reason": f"http_{status}" if isinstance(status, int) else exc.error_code}
        except AppError as exc:
            return {"url": url, "reason": exc.error_code}
        except Exception:
            return {"url": url, "reason": "fetch_failed"}
        return None

    targets = links[:MAX_CHECKED_EXTERNAL_LINKS]
    if not targets:
        return []
    outcomes = await asyncio.gather(*(check(url) for url in targets))
    return [outcome for outcome in outcomes if outcome is not None]


async def build_site_report(fetcher: Any, auditor: Any, url: str) -> dict[str, Any]:
    page = await fetcher.fetch(url, require_html=True)
    digest = sha256_text(page.text)
    markdown_result, metadata_result = await asyncio.gather(
        run_clean_markdown(page.text, page.url),
        run_extract_metadata(page.text, page.url),
    )
    hostname = (urlsplit(page.url).hostname or "").lower()
    dns_ssl: dict[str, Any]
    if not hostname or hostname.replace(".", "").isdigit() or ":" in hostname:
        dns_ssl = {"available": False, "error": "domain_audit_unavailable_for_ip_host"}
    else:
        try:
            audited = await auditor.audit(hostname)
            dns_ssl = dict(audited) if isinstance(audited, dict) else {"available": False, "error": "audit_failed"}
        except AppError as exc:
            dns_ssl = {"available": False, "error": exc.error_code}
    security_headers = audit_security_headers(page.headers)
    collected = await run_collect_links(page.text, page.url)
    broken = await _check_external_links(fetcher, collected["external"])
    dns_score = int(dns_ssl.get("score", 0)) if isinstance(dns_ssl.get("score"), (int, float)) else 0
    dns_score = max(0, min(100, dns_score))
    headers_score = int(security_headers["score"])
    overall = int(round(dns_score * 0.5 + headers_score * 0.5))
    out_of_ten = round(overall / 10.0, 1)
    metadata = {
        "title": metadata_result["title"],
        "language": metadata_result["language"],
        "canonical_url": metadata_result["canonical_url"],
        "open_graph": metadata_result["open_graph"],
        "json_ld": metadata_result["json_ld"],
        "external_links": metadata_result["external_links"],
    }
    markdown = str(markdown_result["markdown"])
    summary = (
        f"Site report for {hostname or page.url}: overall {out_of_ten}/10 "
        f"(DNS/TLS {round(dns_score / 10.0, 1)}/10, security headers {round(headers_score / 10.0, 1)}/10). "
        f"{security_headers['passed']}/{security_headers['total']} security headers present; "
        f"{len(broken)} broken external link(s) among {min(len(collected['external']), MAX_CHECKED_EXTERNAL_LINKS)} checked."
    )
    result = provenance_fields(source_url=url.strip(), final_url=page.url, digest=digest)
    result.update(
        {
            "title": markdown_result["title"] if isinstance(markdown_result["title"], str) else None,
            "markdown": markdown,
            "word_count": int(markdown_result["word_count"]),
            "dns_ssl": dns_ssl,
            "metadata": metadata,
            "security_headers": security_headers,
            "links": {
                "internal_count": len(collected["internal"]),
                "external_count": len(collected["external"]),
                "internal_sample": collected["internal"][:20],
                "external_sample": collected["external"][:20],
                "broken": broken,
                "checked_external": min(len(collected["external"]), MAX_CHECKED_EXTERNAL_LINKS),
                "truncated": bool(collected["truncated"]),
            },
            "score": overall,
            "score_out_of_10": out_of_ten,
            "summary": summary,
        }
    )
    return result

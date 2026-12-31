"""Zero-configuration same-origin documentation mapper."""

from __future__ import annotations

import asyncio
import hashlib
import json
from typing import Any
from urllib.parse import urljoin

from .compaction import compact_markdown
from .errors import AppError, UpstreamTimeoutError
from .extraction import run_clean_markdown
from .markdown_service import count_words
from .provenance import sha256_text, utc_now_iso
from .security import parse_and_validate_url
from .site_crawl import (
    SITEMAP_MAX_BYTES,
    discover_internal_links,
    fetch_same_origin_page,
    is_document_url,
    origin_base,
    parse_sitemap_xml,
    sanitize_page_url,
)
from .v12_service import pro_rata_billing_fields

SITE_MAP_EXTRACT_PRICE_SATS = 60
SITE_MAP_DEFAULT_MAX_PAGES = 6
SITE_MAP_FOCUS_DEFAULT_TOKENS = 1500


def _failure(url: str, error: str, message: str = "") -> dict[str, str]:
    entry = {"url": url, "error": error}
    if message:
        entry["message"] = message[:300]
    return entry


async def extract_site_map(
    fetcher: Any,
    url: str,
    *,
    max_pages: int = SITE_MAP_DEFAULT_MAX_PAGES,
    max_tokens_per_page: int | None = None,
    focus_query: str | None = None,
    timeout_seconds: float = 12.0,
    concurrency: int = 3,
    price_sats: int = SITE_MAP_EXTRACT_PRICE_SATS,
) -> dict[str, Any]:
    """Discover same-origin pages via sitemap.xml or root anchors and extract Markdown."""
    validated = parse_and_validate_url(url)
    origin = origin_base(validated.normalized)
    if not origin:
        raise AppError("The target URL has no usable origin.")
    limit = max(1, min(int(max_pages), 10))
    semaphore = asyncio.Semaphore(max(1, min(int(concurrency), 4)))
    loop = asyncio.get_running_loop()
    deadline = loop.time() + max(0.05, float(timeout_seconds))
    prefetched: dict[str, Any] = {}
    discovery_method = "anchors"
    sitemap_url = urljoin(origin + "/", "sitemap.xml")
    candidates: list[str] = []
    seen: set[str] = set()

    def _remember(candidate: str) -> None:
        key = candidate.rstrip("/") or candidate
        if key in seen:
            return
        seen.add(key)
        candidates.append(candidate)

    # 1. Prefer a bounded, XXE-safe /sitemap.xml discovery pass.
    try:
        async with asyncio.timeout_at(deadline):
            async with semaphore:
                sitemap_page = await fetch_same_origin_page(
                    fetcher, sitemap_url, origin=origin, require_html=False
                )
        if int(getattr(sitemap_page, "status_code", 0) or 0) == 200:
            sitemap_text = str(getattr(sitemap_page, "text", "") or "")
            if len(sitemap_text.encode("utf-8", errors="ignore")) <= SITEMAP_MAX_BYTES:
                sitemap_urls, sitemap_error = parse_sitemap_xml(sitemap_text)
                if sitemap_error is None:
                    for location in sitemap_urls:
                        cleaned = sanitize_page_url(location, origin=origin, base_url=sitemap_url)
                        if cleaned is not None and is_document_url(cleaned):
                            _remember(cleaned)
                            if len(candidates) >= limit:
                                break
                    if candidates:
                        discovery_method = "sitemap"
    except (AppError, TimeoutError):
        pass
    except Exception:
        pass

    # 2. Fall back to internal anchors discovered on the root page.
    if not candidates:
        root_url = validated.normalized
        try:
            async with asyncio.timeout_at(deadline):
                async with semaphore:
                    root_page = await fetch_same_origin_page(
                        fetcher, root_url, origin=origin, require_html=True
                    )
            prefetched[root_url.rstrip("/") or root_url] = root_page
            prefetched[root_url] = root_page
            final_root = str(getattr(root_page, "url", "") or root_url)
            prefetched[final_root.rstrip("/") or final_root] = root_page
            _remember(root_url)
            anchors = discover_internal_links(
                str(getattr(root_page, "text", "") or ""),
                final_root,
                origin,
                limit=max(1, limit * 3),
                documents_only=True,
            )
            for anchor in anchors:
                _remember(anchor)
                if len(candidates) >= limit:
                    break
        except (AppError, TimeoutError):
            pass
        except Exception:
            pass
        candidates = candidates[:limit]

    if not candidates:
        candidates = [validated.normalized]

    async def _extract_one(index: int, target_url: str) -> dict[str, Any]:
        page = prefetched.get(target_url.rstrip("/") or target_url) or prefetched.get(target_url)
        try:
            if page is None:
                async with semaphore:
                    async with asyncio.timeout_at(deadline):
                        page = await fetch_same_origin_page(
                            fetcher, target_url, origin=origin, require_html=True
                        )
            status_code = int(getattr(page, "status_code", 0) or 0)
            if status_code != 200:
                return {
                    "ok": False,
                    "failure": _failure(
                        target_url,
                        f"upstream_http_{status_code}",
                        "The page did not return HTTP 200.",
                    ),
                }
            final_url = str(getattr(page, "url", "") or target_url)
            page_html = str(getattr(page, "text", "") or "")
            async with asyncio.timeout_at(deadline):
                extracted = await run_clean_markdown(page_html, final_url)
            full_markdown = str(extracted.get("markdown") or "")
            if max_tokens_per_page is not None or focus_query:
                budget = (
                    int(max_tokens_per_page)
                    if max_tokens_per_page is not None
                    else SITE_MAP_FOCUS_DEFAULT_TOKENS
                )
                compacted = compact_markdown(
                    full_markdown, max_tokens=budget, focus_query=focus_query
                )
            else:
                compacted = compact_markdown(full_markdown, max_tokens=None)
            markdown = str(compacted["markdown"])
            title_value = extracted.get("title")
            title = title_value if isinstance(title_value, str) else None
            findings = extracted.get("prompt_injection_findings")
            return {
                "ok": True,
                "index": index,
                "page": {
                    "url": final_url,
                    "title": title,
                    "markdown": markdown,
                    "word_count": count_words(markdown),
                    "content_sha256": sha256_text(page_html),
                    "returned_tokens": int(compacted["returned_tokens"]),
                    "truncated": bool(compacted["truncated"]),
                },
                "prompt_injection_findings": findings if isinstance(findings, list) else [],
            }
        except TimeoutError:
            return {
                "ok": False,
                "failure": _failure(
                    target_url,
                    "upstream_timeout",
                    "The page did not finish inside the total crawl deadline.",
                ),
            }
        except AppError as exc:
            return {
                "ok": False,
                "failure": _failure(target_url, exc.error_code, exc.message),
            }
        except Exception:
            return {"ok": False, "failure": _failure(target_url, "fetch_failed", "")}

    results = await asyncio.gather(
        *(_extract_one(index, target) for index, target in enumerate(candidates))
    )
    pages = [item["page"] for item in results if item.get("ok")]
    failures = [item["failure"] for item in results if not item.get("ok")]
    prompt_findings = [
        {**finding, "url": item["page"]["url"], "index": item.get("index")}
        for item in results
        if item.get("ok")
        for finding in (item.get("prompt_injection_findings") or [])
    ]
    succeeded = len(pages)
    total = len(candidates)
    bundle_material = json.dumps(
        [
            {"url": page["url"], "content_sha256": page["content_sha256"]}
            for page in pages
        ],
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    bundle_sha256 = hashlib.sha256(bundle_material.encode("utf-8")).hexdigest() if pages else None
    fields = pro_rata_billing_fields(
        price_sats=price_sats,
        succeeded=succeeded,
        total=max(1, total),
        all_failed_reason="all_pages_failed",
    )
    return {
        "requested_url": validated.normalized,
        "url": validated.normalized,
        "discovery_method": discovery_method,
        "sitemap_url": sitemap_url if discovery_method == "sitemap" else None,
        "pages": pages,
        "total": total,
        "succeeded": succeeded,
        "failed": len(failures),
        "failures": failures,
        "bundle_sha256": bundle_sha256,
        "max_pages": limit,
        "max_tokens_per_page": max_tokens_per_page,
        "focus_query": focus_query,
        "fetched_at_utc": utc_now_iso(),
        "prompt_injection_findings": prompt_findings,
        **fields,
    }

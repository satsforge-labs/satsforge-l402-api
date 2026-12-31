"""Deterministic llms.txt and A2A agent.json site bundle generator."""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
from typing import Any
from urllib.parse import urlsplit

from .errors import AppError, FetchError, UpstreamTimeoutError
from .extraction import run_clean_markdown
from .html_utils import normalize_whitespace
from .new_weapons import build_llms_audit_result
from .provenance import sha256_text
from .security import parse_and_validate_url
from .site_crawl import (
    discover_internal_links,
    extract_page_meta,
    fetch_same_origin_page,
    origin_base,
    same_origin_url,
)

LLMS_GENERATE_MAX_PAGES = 6
LLMS_GENERATE_MAX_CHILD_PAGES = 5


def _one_line(value: Any, limit: int = 300) -> str:
    if not isinstance(value, str):
        return ""
    cleaned = normalize_whitespace(value.replace("\x00", " "))
    return cleaned[:limit].strip()


def _slug(value: str, fallback: str = "page") -> str:
    lowered = value.lower()
    pieces: list[str] = []
    current: list[str] = []
    for ch in lowered:
        if ch.isalnum():
            current.append(ch)
        elif current:
            pieces.append("".join(current))
            current = []
    if current:
        pieces.append("".join(current))
    slug = "-".join(pieces)[:48].strip("-")
    return slug or fallback


def _escape_link_text(value: str) -> str:
    return value.replace("\\", "\\\\").replace("[", "\\[").replace("]", "\\]")


def _page_title_fallback(url: str) -> str:
    parts = urlsplit(url)
    path = (parts.path or "/").rstrip("/")
    if not path or path == "/":
        return (parts.hostname or url).lower()
    tail = path.rsplit("/", 1)[-1].replace("-", " ").replace("_", " ").strip()
    return tail.title() if tail else (parts.hostname or url).lower()


def build_llms_txt(
    *,
    origin: str,
    pages: list[dict[str, Any]],
) -> tuple[str, str]:
    """Build deterministic llms.txt Markdown and its site title."""
    root = pages[0] if pages else {}
    host = urlsplit(origin).hostname or origin
    raw_title = _one_line(root.get("title"), 120) or host
    summary = (
        _one_line(root.get("description"), 280)
        or _one_line(root.get("summary"), 280)
        or f"Public website index for {raw_title} generated from {len(pages)} same-origin page(s)."
    )
    lines = [
        f"# {raw_title}",
        "",
        f"> {summary}",
        "",
        f"- Site: {origin}",
        f"- Pages indexed: {len(pages)}",
        "",
        "## Key Pages",
        "",
    ]
    for page in pages:
        url = str(page.get("url") or origin)
        title = _one_line(page.get("title"), 160) or _page_title_fallback(url)
        description = (
            _one_line(page.get("description"), 240)
            or _one_line(page.get("summary"), 240)
            or f"Same-origin page at {url}."
        )
        lines.append(f"- [{_escape_link_text(title)}]({url}): {description}")
    lines.extend(
        [
            "",
            "## Agent Resources",
            "",
            f"- [Agent card]({origin}/.well-known/agent.json): A2A agent card skeleton generated from the same crawled pages.",
            f"- [LLMs index]({origin}/llms.txt): this Markdown site index.",
            "",
        ]
    )
    return "\n".join(lines), raw_title


def build_agent_card(
    *,
    origin: str,
    title: str,
    summary: str,
    pages: list[dict[str, Any]],
) -> dict[str, Any]:
    """Build a valid A2A agent card skeleton from crawled same-origin pages."""
    skills: list[dict[str, Any]] = []
    used_ids: set[str] = set()
    for page in pages:
        url = str(page.get("url") or origin)
        page_title = _one_line(page.get("title"), 160) or _page_title_fallback(url)
        description = (
            _one_line(page.get("description"), 280)
            or _one_line(page.get("summary"), 280)
            or f"Read {page_title} at {url}."
        )
        base_id = _slug(f"{page_title} {urlsplit(url).path}", fallback="page")
        skill_id = base_id
        counter = 2
        while skill_id in used_ids:
            suffix = f"-{counter}"
            skill_id = base_id[: 64 - len(suffix)] + suffix
            counter += 1
        used_ids.add(skill_id)
        skills.append(
            {
                "id": skill_id,
                "name": page_title,
                "description": description,
                "tags": ["website", "documentation"],
                "examples": [f"Read {page_title}"],
                "inputModes": ["text/plain"],
                "outputModes": ["text/plain", "application/json"],
                "endpoint": url,
            }
        )
    if not skills:
        skills.append(
            {
                "id": "website",
                "name": title,
                "description": summary,
                "tags": ["website"],
                "examples": [f"Read {title}"],
                "inputModes": ["text/plain"],
                "outputModes": ["text/plain", "application/json"],
                "endpoint": f"{origin}/",
            }
        )
    return {
        "name": title,
        "description": summary,
        "url": f"{origin}/",
        "version": "1.0.0",
        "protocolVersion": "0.3.0",
        "provider": {"organization": title, "url": f"{origin}/"},
        "documentationUrl": f"{origin}/llms.txt",
        "capabilities": {
            "streaming": False,
            "pushNotifications": False,
            "stateTransitionHistory": False,
        },
        "defaultInputModes": ["text/plain", "application/json"],
        "defaultOutputModes": ["text/plain", "application/json"],
        "skills": skills,
    }


async def generate_llms_bundle(
    fetcher: Any,
    url: str,
    *,
    timeout_seconds: float = 10.0,
    concurrency: int = 3,
    max_pages: int = LLMS_GENERATE_MAX_PAGES,
) -> dict[str, Any]:
    """Fetch a root page and up to five same-origin key pages, then generate outputs."""
    validated = parse_and_validate_url(url)
    origin = origin_base(validated.normalized)
    if not origin:
        raise AppError("The target URL has no usable origin.")
    limit = max(1, min(int(max_pages), LLMS_GENERATE_MAX_PAGES))
    semaphore = asyncio.Semaphore(max(1, min(int(concurrency), 4)))
    loop = asyncio.get_running_loop()
    deadline = loop.time() + max(0.05, float(timeout_seconds))

    try:
        async with asyncio.timeout_at(deadline):
            async with semaphore:
                root_page = await fetch_same_origin_page(
                    fetcher, validated.normalized, origin=origin, require_html=True
                )
    except TimeoutError as exc:
        raise UpstreamTimeoutError("The llms.txt generation fetch budget expired.") from exc

    if int(getattr(root_page, "status_code", 200) or 0) != 200:
        raise FetchError(
            "The root page did not return HTTP 200.",
            details={"status_code": int(getattr(root_page, "status_code", 0) or 0)},
        )
    root_final_url = str(getattr(root_page, "url", "") or validated.normalized)
    if not same_origin_url(root_final_url, origin):
        root_final_url = validated.normalized
    root_html = str(getattr(root_page, "text", "") or "")

    candidates = discover_internal_links(
        root_html,
        root_final_url,
        origin,
        limit=60,
        documents_only=True,
    )
    selected: list[str] = []
    seen_urls = {root_final_url.rstrip("/") or root_final_url}
    for candidate in candidates:
        normalized_key = candidate.rstrip("/") or candidate
        if normalized_key in seen_urls:
            continue
        if not same_origin_url(candidate, origin):
            continue
        seen_urls.add(normalized_key)
        selected.append(candidate)
        if len(selected) >= max(0, limit - 1):
            break

    async def _fetch_child(child_url: str) -> Any | None:
        try:
            async with semaphore:
                async with asyncio.timeout_at(deadline):
                    return await fetch_same_origin_page(
                        fetcher, child_url, origin=origin, require_html=True
                    )
        except Exception:
            return None

    child_pages: list[Any | None] = []
    if selected:
        tasks = [asyncio.create_task(_fetch_child(child_url)) for child_url in selected]
        try:
            async with asyncio.timeout_at(deadline):
                child_pages = await asyncio.gather(*tasks)
        except TimeoutError:
            for task in tasks:
                if not task.done():
                    task.cancel()
            gathered = await asyncio.gather(*tasks, return_exceptions=True)
            child_pages = [item if not isinstance(item, BaseException) else None for item in gathered]

    root_extracted = await run_clean_markdown(root_html, root_final_url)
    root_markdown = str(root_extracted.get("markdown") or "")
    root_word_count = int(root_extracted.get("word_count") or 0)
    root_title_value = root_extracted.get("title")
    root_title = root_title_value if isinstance(root_title_value, str) and root_title_value.strip() else None
    root_meta = extract_page_meta(root_html, root_final_url)
    if not root_title:
        root_title = root_meta["title"]

    pages: list[dict[str, Any]] = [
        {
            "url": root_final_url,
            "title": _one_line(root_title, 200) or _page_title_fallback(root_final_url),
            "description": root_meta["description"] or root_meta["summary"],
            "role": "root",
        }
    ]
    for page in child_pages:
        if page is None:
            continue
        if int(getattr(page, "status_code", 200) or 0) != 200:
            continue
        final_url = str(getattr(page, "url", "") or "")
        if not final_url or not same_origin_url(final_url, origin):
            continue
        if any(item["url"].rstrip("/") == final_url.rstrip("/") for item in pages):
            continue
        page_html = str(getattr(page, "text", "") or "")
        meta = extract_page_meta(page_html, final_url)
        pages.append(
            {
                "url": final_url,
                "title": meta["title"] or _page_title_fallback(final_url),
                "description": meta["description"] or meta["summary"],
                "role": "internal",
            }
        )
        if len(pages) >= limit:
            break
    pages = pages[:limit]

    llms_txt, site_title = build_llms_txt(origin=origin, pages=pages)
    root_summary = (
        _one_line(pages[0].get("description"), 280)
        or _one_line(root_markdown[:280], 280)
        or f"Public website {site_title}."
    )
    agent_card = build_agent_card(
        origin=origin, title=site_title, summary=root_summary, pages=pages
    )
    agent_card_text = json.dumps(agent_card, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    ai_audit = build_llms_audit_result(
        page_url=root_final_url,
        final_url=root_final_url,
        status_code=int(getattr(root_page, "status_code", 200) or 0),
        page_headers={
            str(key): str(value) for key, value in dict(getattr(root_page, "headers", {}) or {}).items()
        },
        html=root_html,
        markdown=root_markdown,
        word_count=root_word_count,
        title=root_title,
        resources={
            "/llms.txt": {"ok": True, "text": llms_txt},
            "/.well-known/agent.json": {"ok": True, "text": agent_card_text},
        },
    )
    discovered_pages = [
        {
            "url": item["url"],
            "title": item["title"],
            "description": item.get("description") or "",
            "role": item.get("role") or "internal",
        }
        for item in pages
    ]
    prompt_findings = root_extracted.get("prompt_injection_findings")
    return {
        "requested_url": validated.normalized,
        "url": root_final_url,
        "title": site_title,
        "llms_txt": llms_txt,
        "agent_card": agent_card,
        "discovered_pages": discovered_pages,
        "discovered_urls": [item["url"] for item in discovered_pages],
        "page_count": len(discovered_pages),
        "ai_readiness_score": max(0, min(100, int(ai_audit.get("ai_readiness_score") or 0))),
        "ai_readiness_checks": ai_audit.get("checks") if isinstance(ai_audit.get("checks"), dict) else {},
        "recommendations": [str(item) for item in (ai_audit.get("recommendations") or [])],
        "content_sha256": sha256_text(root_html),
        "llms_txt_sha256": hashlib.sha256(llms_txt.encode("utf-8")).hexdigest(),
        "agent_card_sha256": hashlib.sha256(agent_card_text.encode("utf-8")).hexdigest(),
        "prompt_injection_findings": prompt_findings if isinstance(prompt_findings, list) else [],
    }

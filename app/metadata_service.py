"""Structured metadata extraction from HTML."""

from __future__ import annotations

import json
import logging
import re
from typing import Any
from urllib.parse import urljoin, urlsplit

from bs4 import Tag

from .bounded_json import BoundedJSONError, loads_bounded
from .extractor import remove_hidden_dom_nodes, sanitize_extracted_text, sanitize_value
from .html_utils import extract_title, make_soup, normalize_whitespace

logger = logging.getLogger(__name__)

_OG_NAMESPACES = ("og:", "article:", "book:", "profile:", "music:", "video:")
_SKIP_LINK_PREFIXES = ("mailto:", "tel:", "javascript:", "data:", "blob:", "sms:", "callto:", "about:")
_LD_JSON_TYPE_RE = re.compile(r"^application/ld\+json(?:\s*;.*)?$", re.IGNORECASE)
_HTML_COMMENT_START_RE = re.compile(r"^\s*<!--")
_HTML_COMMENT_END_RE = re.compile(r"-->\s*$")
MAX_JSON_LD_BLOCK_CHARS = 256_000
MAX_JSON_LD_DEPTH = 32
MAX_JSON_LD_BLOCKS = 64
MAX_JSON_LD_OUTPUT_BYTES = 128_000
MAX_JSON_LD_TOTAL_NODES = 1_500
MAX_EXTERNAL_LINKS = 100
MAX_EXTERNAL_LINK_URL_BYTES = 2_048
MAX_EXTERNAL_LINK_TEXT_BYTES = 512
MAX_EXTERNAL_LINK_REL_BYTES = 128


def _within_depth_limit(value: Any, max_depth: int = MAX_JSON_LD_DEPTH) -> bool:
    """Iteratively reject JSON values nested deeper than max_depth levels."""
    stack: list[tuple[Any, int]] = [(value, 0)]
    while stack:
        current, depth = stack.pop()
        if depth > max_depth:
            return False
        if isinstance(current, dict):
            for item in current.values():
                stack.append((item, depth + 1))
        elif isinstance(current, list):
            for item in current:
                stack.append((item, depth + 1))
    return True


def _truncate_utf8(value: str, max_bytes: int) -> str:
    encoded = value.encode("utf-8", errors="ignore")
    if len(encoded) <= max_bytes:
        return value
    return encoded[:max_bytes].decode("utf-8", errors="ignore")


def _json_ld_size(value: Any) -> tuple[int, int]:
    """Count JSON nodes/fields and serialized UTF-8 bytes for one JSON-LD block."""
    nodes = 0
    stack = [value]
    while stack:
        current = stack.pop()
        nodes += 1
        if isinstance(current, dict):
            nodes += len(current)
            stack.extend(current.values())
        elif isinstance(current, list):
            nodes += len(current)
            stack.extend(current)
    encoded = json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return nodes, len(encoded)


def _bound_json_ld(value: Any) -> list[Any] | None:
    if value is None:
        return None
    if not isinstance(value, list):
        return []
    bounded: list[Any] = []
    total_nodes = 0
    total_bytes = 0
    for block in value:
        nodes, size = _json_ld_size(block)
        if nodes > MAX_JSON_LD_TOTAL_NODES or size > MAX_JSON_LD_OUTPUT_BYTES:
            continue
        if total_nodes + nodes > MAX_JSON_LD_TOTAL_NODES:
            break
        if total_bytes + size > MAX_JSON_LD_OUTPUT_BYTES:
            break
        bounded.append(block)
        total_nodes += nodes
        total_bytes += size
    return bounded


def _bound_external_links(value: Any) -> list[dict[str, str]]:
    if not isinstance(value, list):
        return []
    bounded: list[dict[str, str]] = []
    for item in value[:MAX_EXTERNAL_LINKS]:
        if not isinstance(item, dict):
            continue
        bounded.append(
            {
                "url": _truncate_utf8(str(item.get("url", "")), MAX_EXTERNAL_LINK_URL_BYTES),
                "text": _truncate_utf8(str(item.get("text", "")), MAX_EXTERNAL_LINK_TEXT_BYTES),
                "rel": _truncate_utf8(str(item.get("rel", "")), MAX_EXTERNAL_LINK_REL_BYTES),
            }
        )
    return bounded


def _host_key(hostname: str | None) -> str:
    if not hostname:
        return ""
    host = hostname.strip().lower().rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    try:
        if not host.isascii():
            host = host.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return host
    return host


def _extract_open_graph(soup: Any) -> dict[str, str | list[str]]:
    open_graph: dict[str, str | list[str]] = {}
    for meta in soup.find_all("meta"):
        raw_key = meta.get("property") or meta.get("name") or ""
        key = normalize_whitespace(str(raw_key)).lower()
        if not key.startswith(_OG_NAMESPACES):
            continue
        if meta.get("content") is None:
            continue
        value = sanitize_extracted_text(normalize_whitespace(str(meta.get("content"))))
        if not value:
            continue
        if key in open_graph:
            existing = open_graph[key]
            if isinstance(existing, list):
                existing.append(value)
            else:
                open_graph[key] = [existing, value]
        else:
            open_graph[key] = value
    return open_graph


def _extract_json_ld(soup: Any) -> list[Any] | None:
    schemas: list[Any] = []
    for script in soup.find_all("script"):
        if len(schemas) >= MAX_JSON_LD_BLOCKS:
            break
        script_type = normalize_whitespace(str(script.get("type", "")))
        if not _LD_JSON_TYPE_RE.match(script_type):
            continue
        raw = script.string if script.string is not None else script.get_text()
        raw = (raw or "").strip().lstrip("\ufeff").strip()
        raw = _HTML_COMMENT_START_RE.sub("", raw)
        raw = _HTML_COMMENT_END_RE.sub("", raw).strip()
        if not raw:
            continue
        if len(raw) > MAX_JSON_LD_BLOCK_CHARS:
            logger.debug("Skipping an oversized JSON-LD block on the page.")
            continue
        try:
            data = loads_bounded(
                raw,
                max_bytes=max(1, len(raw.encode("utf-8"))),
                max_depth=MAX_JSON_LD_DEPTH,
                reject_constants=True,
            )
        except BoundedJSONError as exc:
            if exc.reason == "too_deep":
                logger.debug("Rejecting JSON-LD nested deeper than %d levels.", MAX_JSON_LD_DEPTH)
                return None
            logger.debug("Skipping a malformed JSON-LD block on the page.")
            continue
        except (RecursionError, TypeError, ValueError):
            logger.debug("Skipping a malformed JSON-LD block on the page.")
            continue
        if not _within_depth_limit(data):
            logger.debug("Rejecting JSON-LD nested deeper than %d levels.", MAX_JSON_LD_DEPTH)
            return None
        if isinstance(data, list):
            schemas.extend(item for item in data if isinstance(item, (dict, list)))
        elif isinstance(data, dict):
            schemas.append(data)
    return schemas


def _extract_canonical(soup: Any, base_url: str) -> str | None:
    for link in soup.find_all("link", href=True):
        rel = link.get("rel")
        if isinstance(rel, list):
            rel_tokens = [str(token).lower() for token in rel]
        else:
            rel_tokens = str(rel or "").lower().split()
        if "canonical" not in rel_tokens:
            continue
        href = str(link.get("href", "")).strip()
        if not href:
            continue
        try:
            absolute = urljoin(base_url, href)
            parts = urlsplit(absolute)
        except ValueError:
            return None
        if parts.scheme.lower() in ("http", "https") and parts.netloc:
            return absolute
        return None
    return None


def _extract_language(soup: Any, open_graph: dict[str, str | list[str]]) -> str | None:
    html_tag = soup.find("html")
    if isinstance(html_tag, Tag) and html_tag.get("lang"):
        language = normalize_whitespace(str(html_tag.get("lang")))
        if language:
            return language
    for attribute in ("http-equiv", "name"):
        for meta in soup.find_all("meta"):
            if str(meta.get(attribute, "")).strip().lower() == "content-language":
                language = normalize_whitespace(str(meta.get("content", "")))
                if language:
                    return language
    locale = open_graph.get("og:locale")
    if isinstance(locale, list):
        locale = locale[0] if locale else None
    if isinstance(locale, str) and locale:
        return locale
    return None


def _extract_external_links(soup: Any, base_url: str) -> list[dict[str, str]]:
    try:
        base_host = _host_key(urlsplit(base_url).hostname)
    except ValueError:
        base_host = ""
    links: list[dict[str, str]] = []
    for anchor in soup.find_all("a", href=True):
        if len(links) >= MAX_EXTERNAL_LINKS:
            break
        href = str(anchor.get("href", "")).strip()
        if not href or href.startswith("#"):
            continue
        if href.lower().startswith(_SKIP_LINK_PREFIXES):
            continue
        try:
            absolute = urljoin(base_url, href)
            parts = urlsplit(absolute)
        except ValueError:
            continue
        if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
            continue
        if not parts.netloc:
            continue
        if _host_key(parts.hostname) == base_host:
            continue
        rel = anchor.get("rel")
        if isinstance(rel, list):
            rel_value = " ".join(str(token) for token in rel)
        else:
            rel_value = str(rel or "")
        if len(absolute.encode("utf-8", errors="ignore")) > MAX_EXTERNAL_LINK_URL_BYTES:
            continue
        text = sanitize_extracted_text(normalize_whitespace(anchor.get_text(" ", strip=True)))
        links.append(
            {
                "url": _truncate_utf8(absolute, MAX_EXTERNAL_LINK_URL_BYTES),
                "text": _truncate_utf8(text, MAX_EXTERNAL_LINK_TEXT_BYTES),
                "rel": _truncate_utf8(normalize_whitespace(rel_value), MAX_EXTERNAL_LINK_REL_BYTES),
            }
        )
    return links


def extract_metadata(html: str, url: str) -> dict[str, Any]:
    """Extract OpenGraph, JSON-LD, canonical URL, language and external links from HTML."""
    try:
        soup = make_soup(html)
        remove_hidden_dom_nodes(soup)
        open_graph = _extract_open_graph(soup)
        json_ld = _extract_json_ld(soup)
        title = extract_title(soup)
        canonical = _extract_canonical(soup, url)
        return {
            "title": sanitize_extracted_text(title) if title else None,
            "language": sanitize_extracted_text(_extract_language(soup, open_graph)),
            "canonical_url": sanitize_extracted_text(canonical) if canonical else None,
            "open_graph": sanitize_value(open_graph),
            "json_ld": _bound_json_ld(sanitize_value(json_ld)),
            "external_links": _bound_external_links(
                sanitize_value(_extract_external_links(soup, url))
            ),
        }
    except RecursionError:
        return {
            "title": None,
            "language": None,
            "canonical_url": None,
            "open_graph": {},
            "json_ld": None,
            "external_links": [],
        }

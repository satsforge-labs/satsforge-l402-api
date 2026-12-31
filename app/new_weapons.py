"""Pure, deterministic logic for the v1.2.2 AI-agent endpoints.

This module is executed both inside the API process and inside the bounded
extraction worker pool. It only depends on standard-library modules and the
local HTML/extraction helpers, and it never performs network or disk I/O.
"""

from __future__ import annotations

import difflib
import json
import math
import re
import time
import unicodedata
from typing import Any
from urllib.parse import urljoin, urlsplit

from .bounded_json import loads_bounded
from .extractor import remove_hidden_dom_nodes, sanitize_extracted_text
from .html_utils import extract_title, make_soup, normalize_whitespace

STRUCTURED_FIELD_TYPES = ("string", "number", "boolean", "array", "url")
MAX_STRUCTURED_FIELDS = 25
MAX_SELECTOR_LENGTH_STRUCTURED = 256
MAX_STRUCTURED_DOM_NODES = 15_000
SELECTOR_EVALUATION_BUDGET_SECONDS = 0.25
MAX_PREVIOUS_MARKDOWN_CHARS = 100_000
MAX_DIFF_LINES = 200
MAX_DIFF_INPUT_LINES = 500
MAX_FIELD_STRING_LENGTH = 2_000
MAX_ARRAY_ITEMS = 25

LLMS_CHECK_WEIGHTS: dict[str, int] = {
    "llms_txt": 25,
    "robots_ai_crawlers": 15,
    "schema_json_ld": 15,
    "clean_markdown_extractable": 20,
    "agent_or_mcp_discovery": 15,
    "https_and_security_headers": 10,
}

_AI_CRAWLER_TOKENS = (
    "gptbot",
    "chatgpt-user",
    "oai-searchbot",
    "claudebot",
    "claude-web",
    "anthropic-ai",
    "perplexitybot",
    "google-extended",
    "ccbot",
    "bytespider",
    "amazonbot",
    "applebot-extended",
    "meta-externalagent",
    "cohere-ai",
    "diffbot",
    "youbot",
)

_DISALLOW_ALL = ("/", "/*")
_SECURITY_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
)

_NUMBER_PATTERN = re.compile(r"[+-]?\d+(?:\.\d+)?")
_MAX_JSONLD_SCRIPTS = 50
_MAX_JSONLD_CHARS = 200_000
_MAX_SCALAR_ENTRIES = 4_000


def _norm_key(value: str) -> str:
    return "".join(ch for ch in str(value).lower() if ch.isalnum())


def _safe_text(value: Any, limit: int = MAX_FIELD_STRING_LENGTH) -> str | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        if isinstance(value, float) and not math.isfinite(value):
            return None
        value = str(value)
    if not isinstance(value, str):
        return None
    cleaned = sanitize_extracted_text(value)
    if not cleaned:
        return None
    cleaned = cleaned.strip()
    if len(cleaned) > limit:
        cleaned = cleaned[:limit].rstrip()
    return cleaned or None


def _flatten_scalars(node: Any, out: list[tuple[str, Any]], depth: int = 0) -> None:
    if len(out) >= _MAX_SCALAR_ENTRIES or depth > 24:
        return
    if isinstance(node, dict):
        for key, value in node.items():
            if len(out) >= _MAX_SCALAR_ENTRIES:
                return
            if not isinstance(key, str) or value is None:
                continue
            if isinstance(value, list):
                scalar_items = [
                    item
                    for item in value[:100]
                    if item is not None and not isinstance(item, (dict, list))
                ]
                if scalar_items:
                    out.append((key, scalar_items))
                for item in value[:100]:
                    if isinstance(item, (dict, list)):
                        _flatten_scalars(item, out, depth + 1)
            elif isinstance(value, dict):
                _flatten_scalars(value, out, depth + 1)
            else:
                out.append((key, value))
    elif isinstance(node, list):
        for item in node[:100]:
            if len(out) >= _MAX_SCALAR_ENTRIES:
                return
            if isinstance(item, (dict, list)):
                _flatten_scalars(item, out, depth + 1)


def _extract_json_ld_values(soup: Any) -> dict[str, list[Any]]:
    values: dict[str, list[Any]] = {}
    scripts = soup.find_all("script", limit=_MAX_JSONLD_SCRIPTS * 2)
    count = 0
    for script in scripts:
        if count >= _MAX_JSONLD_SCRIPTS:
            break
        script_type = str(script.get("type") or "").split(";", 1)[0].strip().lower()
        if script_type != "application/ld+json":
            continue
        raw = script.string if script.string is not None else script.get_text()
        if not raw or len(raw) > _MAX_JSONLD_CHARS:
            continue
        count += 1
        try:
            parsed = loads_bounded(raw, max_bytes=_MAX_JSONLD_CHARS, max_depth=32)
        except Exception:
            continue
        scalars: list[tuple[str, Any]] = []
        _flatten_scalars(parsed, scalars)
        for key, value in scalars:
            norm = _norm_key(key)
            if not norm:
                continue
            bucket = values.setdefault(norm, [])
            if len(bucket) < 25:
                bucket.append(value)
    return values


def _extract_meta_values(soup: Any) -> dict[str, list[str]]:
    values: dict[str, list[str]] = {}
    metas = soup.find_all("meta", limit=1_000)
    for meta in metas:
        content = _safe_text(meta.get("content"), limit=5_000)
        if not content:
            continue
        for attr in ("property", "name", "itemprop"):
            key = meta.get(attr)
            if not isinstance(key, str) or not key.strip():
                continue
            lowered = key.strip().lower()
            candidates = [lowered]
            if ":" in lowered:
                candidates.append(lowered.rsplit(":", 1)[-1])
            for candidate in candidates:
                norm = _norm_key(candidate)
                if not norm:
                    continue
                bucket = values.setdefault(norm, [])
                if len(bucket) < 25:
                    bucket.append(content)
    return values


def _cap_soup_nodes(soup: Any, limit: int = MAX_STRUCTURED_DOM_NODES) -> Any:
    """Keep at most ``limit`` parsed DOM element nodes by dropping trailing nodes."""
    nodes = soup.find_all(True)
    if len(nodes) <= limit:
        return soup
    for node in reversed(nodes[limit:]):
        if getattr(node, "parent", None) is None:
            continue
        try:
            node.decompose()
        except Exception:
            try:
                node.extract()
            except Exception:
                pass
    return soup


def _extract_selector_values(
    soup: Any,
    selector: str,
    field_type: str = "string",
    *,
    cache: dict[str, list[Any]] | None = None,
    deadline: float | None = None,
) -> list[str]:
    if deadline is not None and time.monotonic() >= deadline:
        return []
    if cache is not None and selector in cache:
        matches = cache[selector]
    else:
        try:
            matches = soup.select(selector, limit=5)
        except Exception:
            matches = []
        if cache is not None:
            cache[selector] = matches
    results: list[str] = []
    for match in matches[:5]:
        raw: Any = None
        name = getattr(match, "name", None)
        if field_type == "url":
            if name == "meta":
                raw = match.get("content")
            else:
                raw = match.get("href") or match.get("src") or match.get("content")
        elif name == "meta":
            raw = match.get("content")
        value = _safe_text(raw) if raw is not None else _safe_text(match.get_text(" ", strip=True))
        if value and value not in results:
            results.append(value)
        if len(results) >= 5:
            break
    return results


def _extract_table_values(soup: Any) -> dict[str, list[str]]:
    values: dict[str, list[str]] = {}
    rows_seen = 0
    for table in soup.find_all("table", limit=100):
        rows = table.find_all("tr", limit=500)
        header_cells: list[str] = []
        for row in rows:
            if rows_seen >= 1_000:
                break
            rows_seen += 1
            cells = row.find_all(["th", "td"], limit=30)
            if len(cells) < 2:
                continue
            texts = [_safe_text(cell.get_text(" ", strip=True)) or "" for cell in cells]
            cell_names = [getattr(cell, "name", "") for cell in cells]
            all_headers = all(name == "th" for name in cell_names)
            if all_headers and len(cells) >= 2 and not header_cells:
                header_cells = texts
                continue
            if header_cells and len(header_cells) == len(texts):
                pairs = list(zip(header_cells, texts))
            elif len(cells) == 2 and texts[0] and texts[1]:
                pairs = [(texts[0], texts[1])]
            else:
                continue
            for label, value in pairs:
                if not label or not value:
                    continue
                norm = _norm_key(label.rstrip(":"))
                if norm:
                    bucket = values.setdefault(norm, [])
                    if len(bucket) < 25:
                        bucket.append(value)
    return values


def _split_label_value(text: str) -> tuple[str, str] | None:
    cleaned = text.strip().lstrip("-*• ").strip()
    if not cleaned or len(cleaned) > 500:
        return None
    for sep in (":", "="):
        if sep in cleaned:
            label, value = cleaned.split(sep, 1)
            label = label.strip().strip("*_ ").strip()
            value = value.strip().strip("*_ ").strip()
            if label and value and len(label) <= 120:
                return label, value
            return None
    return None


def _extract_list_values(soup: Any) -> dict[str, list[str]]:
    values: dict[str, list[str]] = {}
    items_seen = 0
    for li in soup.find_all("li", limit=500):
        items_seen += 1
        if items_seen > 500:
            break
        pair = _split_label_value(li.get_text(" ", strip=True))
        if pair is None:
            continue
        label, value = pair
        norm = _norm_key(label)
        cleaned = _safe_text(value)
        if norm and cleaned:
            bucket = values.setdefault(norm, [])
            if len(bucket) < 25:
                bucket.append(cleaned)
    return values


def _extract_list_block_values(soup: Any) -> dict[str, list[str]]:
    """Extract semantic ul/ol blocks keyed by container metadata or heading."""
    values: dict[str, list[str]] = {}
    for container in soup.find_all(["ul", "ol"], limit=100):
        if container.find_parent(["nav", "footer", "header"]) is not None:
            continue
        items: list[str] = []
        for li in container.find_all("li", recursive=False, limit=25):
            text = _safe_text(li.get_text(" ", strip=True), limit=500)
            if text and text not in items:
                items.append(text)
        if not items:
            continue
        labels: list[str] = []
        for attr in ("data-field", "data-schema", "data-label", "aria-label", "id", "class"):
            raw = container.get(attr)
            if isinstance(raw, str):
                labels.append(raw)
            elif isinstance(raw, (list, tuple)):
                labels.extend(str(item) for item in raw)
        heading = container.find_previous(["h1", "h2", "h3", "h4", "h5", "h6"])
        if heading is not None:
            heading_text = _safe_text(heading.get_text(" ", strip=True), limit=120)
            if heading_text:
                labels.append(heading_text)
        joined = "; ".join(items)
        for label in labels:
            norm = _norm_key(label)
            if not norm or len(norm) > 64:
                continue
            bucket = values.setdefault(norm, [])
            if joined not in bucket and len(bucket) < 25:
                bucket.append(joined)
    return values


def _extract_markdown_values(markdown: str) -> dict[str, list[str]]:
    values: dict[str, list[str]] = {}
    if not markdown:
        return values
    for line in markdown[:60_000].splitlines()[:1_000]:
        pair = _split_label_value(line)
        if pair is None:
            continue
        label, value = pair
        norm = _norm_key(label)
        cleaned = _safe_text(value)
        if norm and cleaned:
            bucket = values.setdefault(norm, [])
            if len(bucket) < 25:
                bucket.append(cleaned)
    return values


def _coerce_candidate(value: Any, field_type: str, base_url: str, *, depth: int = 0) -> Any | None:
    if field_type == "string":
        return _safe_text(value)
    if field_type == "number":
        if isinstance(value, bool) or depth > 4:
            return None
        if isinstance(value, (int, float)):
            if isinstance(value, float) and not math.isfinite(value):
                return None
            return value
        if isinstance(value, str):
            candidate = value.strip().replace("\u00a0", " ").replace(",", "")
            if len(candidate) > 120:
                return None
            match = _NUMBER_PATTERN.search(candidate)
            if not match:
                return None
            try:
                number = float(match.group(0))
            except ValueError:
                return None
            if not math.isfinite(number):
                return None
            return number
        if isinstance(value, list) and value:
            return _coerce_candidate(value[0], field_type, base_url, depth=depth + 1)
        if isinstance(value, dict) and depth == 0:
            for key in ("value", "amount", "price", "lowPrice", "highPrice"):
                if key in value:
                    coerced = _coerce_candidate(value[key], field_type, base_url, depth=depth + 1)
                    if coerced is not None:
                        return coerced
        return None
    if field_type == "boolean":
        if isinstance(value, bool):
            return value
        if depth > 4:
            return None
        if isinstance(value, (int, float)) and value in (0, 1):
            return bool(value)
        if isinstance(value, str):
            lowered = value.strip().lower()
            if lowered in {"true", "yes", "1", "on", "in stock", "instock", "available"}:
                return True
            if lowered in {"false", "no", "0", "off", "out of stock", "outofstock", "sold out", "unavailable"}:
                return False
            if "outofstock" in lowered or "out of stock" in lowered or "soldout" in lowered:
                return False
            if lowered.startswith("https://schema.org/") and lowered.endswith("instock"):
                return True
            return None
        if isinstance(value, list) and value:
            return _coerce_candidate(value[0], field_type, base_url, depth=depth + 1)
        return None
    if field_type == "url":
        text = _safe_text(value, limit=2_048)
        if not text:
            return None
        absolute = urljoin(base_url, text)
        try:
            parts = urlsplit(absolute)
        except ValueError:
            return None
        if parts.scheme.lower() not in {"http", "https"} or not parts.netloc:
            return None
        if len(absolute) > 2_048:
            return None
        return absolute
    if field_type == "array":
        if depth > 4:
            return None
        if isinstance(value, str):
            text = _safe_text(value)
            if not text:
                return None
            # Split only on explicit list separators; never run nested regexes.
            if "\n" in text:
                parts = [part.strip(" -*•\t") for part in text.splitlines()]
            elif ";" in text:
                parts = [part.strip() for part in text.split(";")]
            elif "," in text:
                parts = [part.strip() for part in text.split(",")]
            else:
                parts = [text]
        elif isinstance(value, list):
            parts = []
            for item in value[: MAX_ARRAY_ITEMS * 2]:
                if isinstance(item, list):
                    nested = _coerce_candidate(item, "array", base_url, depth=depth + 1)
                    if nested:
                        parts.extend(nested)
                    continue
                if isinstance(item, dict):
                    continue
                if isinstance(item, str) and any(sep in item for sep in ("\n", ";", ",")):
                    nested = _coerce_candidate(item, "array", base_url, depth=depth + 1)
                    if nested:
                        parts.extend(nested)
                    continue
                cleaned = _coerce_candidate(item, "string", base_url, depth=depth + 1)
                if cleaned:
                    parts.append(cleaned)
        else:
            return None
        result: list[str] = []
        for part in parts:
            cleaned = _safe_text(part, limit=500)
            if cleaned and cleaned not in result:
                result.append(cleaned)
            if len(result) >= MAX_ARRAY_ITEMS:
                break
        return result or None
    return None


def _field_aliases(field: str) -> list[str]:
    norm = _norm_key(field)
    aliases = [norm]
    lowered = norm
    if lowered in {"title", "headline", "name", "pagetitle"}:
        aliases.extend(["title", "headline", "name", "ogtitle", "twittertitle"])
    elif lowered in {"description", "summary", "abstract", "excerpt"}:
        aliases.extend(["description", "summary", "abstract", "ogdescription", "twitterdescription", "metadescription"])
    elif lowered in {"price", "cost", "amount", "priceamount"}:
        aliases.extend(["price", "priceamount", "amount", "lowprice", "highprice", "productpriceamount", "ogpriceamount"])
    elif lowered in {"url", "link", "canonical", "canonicalurl", "pageurl"}:
        aliases.extend(["url", "canonical", "canonicalurl", "ogurl", "mainentityofpage"])
    elif lowered in {"image", "imageurl", "photo", "thumbnail"}:
        aliases.extend(["image", "imageurl", "ogimage", "twitterimage", "thumbnailurl"])
    elif lowered in {"author", "creator", "byline"}:
        aliases.extend(["author", "creator", "authorname", "articleauthor"])
    elif lowered in {"date", "published", "publisheddate", "datepublished"}:
        aliases.extend(["datepublished", "date", "published", "publisheddate"])
    elif lowered in {"email", "contactemail"}:
        aliases.extend(["email", "contactemail"])
    elif lowered in {"phone", "telephone"}:
        aliases.extend(["telephone", "phone"])
    elif lowered in {"instock", "stock", "availability", "available", "inventory"}:
        aliases.extend(["instock", "stock", "availability", "available", "inventory", "productavailability"])
    elif lowered in {"tags", "tag", "keywords", "categories", "topics"}:
        aliases.extend(["tags", "tag", "keywords", "keywordslist", "categories", "topics"])
    elif lowered in {"currency", "pricecurrency"}:
        aliases.extend(["currency", "pricecurrency", "productpricecurrency", "ogpricecurrency"])
    elif lowered in {"sku", "productid", "id"}:
        aliases.extend(["sku", "productid", "mpn", "gtin", "gtin13", "identifier"])
    # De-duplicate while preserving deterministic order.
    result: list[str] = []
    for alias in aliases:
        if alias and alias not in result:
            result.append(alias)
    return result


def _lookup_values(
    field: str,
    sources: list[tuple[str, dict[str, list[Any]]]],
    *,
    as_list: bool = False,
) -> list[tuple[Any, str]]:
    aliases = _field_aliases(field)
    found: list[tuple[Any, str]] = []
    for source_name, mapping in sources:
        for alias in aliases:
            bucket = mapping.get(alias, [])
            if not bucket:
                continue
            if as_list:
                found.append((list(bucket[:MAX_ARRAY_ITEMS]), source_name))
                if len(found) >= 40:
                    return found
                continue
            for value in bucket:
                found.append((value, source_name))
                if len(found) >= 40:
                    return found
    return found


def extract_schema_fields(
    html: str,
    url: str,
    schema: dict[str, str],
    selectors: dict[str, str],
    markdown: str,
) -> dict[str, Any]:
    """Extract schema fields deterministically from HTML without regex backtracking."""
    soup = _cap_soup_nodes(make_soup(html))
    title = _safe_text(extract_title(soup), limit=300)
    remove_hidden_dom_nodes(soup)

    jsonld_values = _extract_json_ld_values(soup)
    meta_values = _extract_meta_values(soup)
    table_values = _extract_table_values(soup)
    list_values = _extract_list_values(soup)
    for list_key, list_items in _extract_list_block_values(soup).items():
        bucket = list_values.setdefault(list_key, [])
        for item in list_items:
            if item not in bucket and len(bucket) < 25:
                bucket.append(item)
    markdown_values = _extract_markdown_values(markdown)

    # Selector candidates are evaluated per requested field only (bounded work).
    selector_cache: dict[str, list[Any]] = {}
    selector_deadline = time.monotonic() + SELECTOR_EVALUATION_BUDGET_SECONDS
    fields: dict[str, Any] = {}
    sources: dict[str, str] = {}
    missing: list[str] = []
    for field_name, field_type in schema.items():
        candidates: list[tuple[Any, str]] = []
        selector = selectors.get(field_name)
        if selector:
            selector_values = _extract_selector_values(
                soup, selector, field_type, cache=selector_cache, deadline=selector_deadline
            )
            if field_type == "array" and len(selector_values) > 1:
                candidates.append((selector_values, "selector"))
            else:
                for value in selector_values:
                    candidates.append((value, "selector"))
        candidates.extend(
            _lookup_values(
                field_name,
                [
                    ("json_ld", jsonld_values),
                    ("opengraph_meta", meta_values),
                    ("semantic_table", table_values),
                    ("semantic_list", list_values),
                    ("clean_text", markdown_values),
                ],
                as_list=(field_type == "array"),
            )
        )
        coerced: Any | None = None
        chosen_source: str | None = None
        for raw_value, source_name in candidates:
            coerced = _coerce_candidate(raw_value, field_type, url)
            if coerced is not None and coerced != "" and coerced != []:
                chosen_source = source_name
                break
        if chosen_source is None:
            missing.append(field_name)
        else:
            fields[field_name] = coerced
            sources[field_name] = chosen_source
    return {
        "title": title,
        "fields": fields,
        "missing_fields": missing,
        "sources": sources,
    }


def compute_markdown_diff(
    current_markdown: str,
    previous_markdown: str | None,
) -> dict[str, Any]:
    """Bounded line diff between two markdown documents.

    Only the first MAX_DIFF_INPUT_LINES lines per side feed difflib.SequenceMatcher,
    which keeps repetitive 100,000-character snapshots bounded enough for the
    worker deadline while preserving deterministic output.
    """
    current_lines = current_markdown.splitlines()
    previous_lines = previous_markdown.splitlines() if previous_markdown else []
    input_truncated = (
        len(current_lines) > MAX_DIFF_INPUT_LINES or len(previous_lines) > MAX_DIFF_INPUT_LINES
    )
    current_cmp = current_lines[:MAX_DIFF_INPUT_LINES]
    previous_cmp = previous_lines[:MAX_DIFF_INPUT_LINES]
    added_lines: list[str] = []
    removed_lines: list[str] = []
    total = 0
    truncated = False
    if previous_markdown is None:
        ratio = 1.0 if not current_lines else 0.0
        for line in current_lines:
            if total >= MAX_DIFF_LINES:
                truncated = True
                break
            added_lines.append(line)
            total += 1
        removed_count = 0
        added_count = len(added_lines)
    elif current_lines == previous_lines:
        ratio = 1.0
        added_count = 0
        removed_count = 0
    else:
        truncated = input_truncated
        matcher = difflib.SequenceMatcher(None, previous_cmp, current_cmp, autojunk=False)
        if not previous_cmp and not current_cmp:
            ratio = 1.0
        elif not previous_cmp or not current_cmp:
            ratio = 0.0
        else:
            ratio = round(float(matcher.ratio()), 6)
        stopped = False
        for tag, i1, i2, j1, j2 in matcher.get_opcodes():
            if tag in ("delete", "replace"):
                for line in previous_cmp[i1:i2]:
                    if total >= MAX_DIFF_LINES:
                        truncated = True
                        stopped = True
                        break
                    removed_lines.append(line)
                    total += 1
                if stopped:
                    break
            if tag in ("insert", "replace"):
                for line in current_cmp[j1:j2]:
                    if total >= MAX_DIFF_LINES:
                        truncated = True
                        stopped = True
                        break
                    added_lines.append(line)
                    total += 1
                if stopped:
                    break
        added_count = len(added_lines)
        removed_count = len(removed_lines)
        # If the diff was truncated, counts still reflect emitted lines only.
    return {
        "added_lines": added_lines,
        "removed_lines": removed_lines,
        "added_count": added_count,
        "removed_count": removed_count,
        "change_ratio": ratio,
        "diff_truncated": truncated,
        "lines_compared": max(len(current_lines), len(previous_lines)),
    }


def _dedupe_entries(entries: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for entry in entries:
        if entry not in seen:
            seen.add(entry)
            result.append(entry)
    return result


def _parse_robots_groups(robots_text: str) -> list[tuple[list[str], list[str]]]:
    groups: list[tuple[list[str], list[str]]] = []
    current_agents: list[str] = []
    current_rules: list[str] = []
    for raw_line in robots_text.splitlines()[:2_000]:
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip().lower()
        value = value.strip().lower()
        if key == "user-agent":
            if current_rules:
                groups.append((current_agents, current_rules))
                current_agents = []
                current_rules = []
            if value:
                current_agents.append(value)
        elif key in {"disallow", "allow"} and current_agents:
            current_rules.append(f"{key}:{value}")
    if current_agents:
        groups.append((current_agents, current_rules))
    return groups


def _robots_allows_ai_crawler(robots_text: str) -> tuple[bool, bool, list[str]]:
    """Return (explicit_ai_rules, ai_allowed, mentioned_agents)."""
    if not robots_text or not robots_text.strip():
        return False, True, []
    groups = _parse_robots_groups(robots_text)
    mentioned: list[str] = []
    for agents, _rules in groups:
        for agent in agents:
            if any(token in agent for token in _AI_CRAWLER_TOKENS):
                mentioned.append(agent)
    mentioned = _dedupe_entries(mentioned)
    if not mentioned:
        return False, True, []
    blocked_any = False
    for agents, rules in groups:
        if not any(any(token in agent for token in _AI_CRAWLER_TOKENS) for agent in agents):
            continue
        disallow_all = False
        allow_specific = False
        for rule in rules:
            kind, _, path = rule.partition(":")
            if kind == "disallow" and path in _DISALLOW_ALL:
                disallow_all = True
            if kind == "allow" and path and path not in _DISALLOW_ALL:
                allow_specific = True
        if disallow_all and not allow_specific:
            blocked_any = True
    return True, not blocked_any, mentioned


def _count_json_ld_objects(html: str) -> tuple[int, int, list[str]]:
    soup = make_soup(html)
    objects = 0
    valid_blocks = 0
    types: list[str] = []
    scripts = soup.find_all("script", limit=_MAX_JSONLD_SCRIPTS * 2)
    for script in scripts[:_MAX_JSONLD_SCRIPTS]:
        script_type = str(script.get("type") or "").split(";", 1)[0].strip().lower()
        if script_type != "application/ld+json":
            continue
        raw = script.string if script.string is not None else script.get_text()
        if not raw or len(raw) > _MAX_JSONLD_CHARS:
            continue
        try:
            parsed = loads_bounded(raw, max_bytes=_MAX_JSONLD_CHARS, max_depth=32)
        except Exception:
            continue
        valid_blocks += 1

        def walk(node: Any, depth: int = 0) -> None:
            nonlocal objects
            if objects >= 100 or depth > 20:
                return
            if isinstance(node, dict):
                objects += 1
                node_type = node.get("@type")
                if isinstance(node_type, str) and node_type not in types:
                    types.append(node_type)
                elif isinstance(node_type, list):
                    for item in node_type:
                        if isinstance(item, str) and item not in types:
                            types.append(item)
                for value in node.values():
                    if isinstance(value, (dict, list)):
                        walk(value, depth + 1)
            elif isinstance(node, list):
                for item in node[:50]:
                    if isinstance(item, (dict, list)):
                        walk(item, depth + 1)

        walk(parsed)
    return valid_blocks, objects, types[:20]


def build_llms_audit_result(
    *,
    page_url: str,
    final_url: str,
    status_code: int,
    page_headers: dict[str, str],
    html: str,
    markdown: str,
    word_count: int,
    title: str | None,
    resources: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Compute deterministic AI-readiness score and recommendations."""
    checks: dict[str, dict[str, Any]] = {}
    recommendations: list[str] = []

    llms_resource = resources.get("/llms.txt", {})
    llms_text = str(llms_resource.get("text") or "") if llms_resource.get("ok") else ""
    llms_lower = llms_text.strip().lower()
    llms_has_marker = any(
        line.lstrip().startswith(("#", "-", "*", ">"))
        for line in llms_lower.splitlines()[:20]
        if line.strip()
    )
    llms_ok = (
        bool(llms_resource.get("ok"))
        and len(llms_lower) >= 20
        and not llms_lower.startswith("<!doctype html")
        and "<html" not in llms_lower[:500]
        and (llms_has_marker or "llm" in llms_lower)
    )
    checks["llms_txt"] = {
        "passed": llms_ok,
        "weight": LLMS_CHECK_WEIGHTS["llms_txt"],
        "score": LLMS_CHECK_WEIGHTS["llms_txt"] if llms_ok else 0,
        "detail": (
            f"/llms.txt is available ({len(llms_text)} chars)."
            if llms_ok
            else "No usable /llms.txt index for LLM and agent readers was found."
        ),
    }
    if not llms_ok:
        recommendations.append(
            "Publish /llms.txt with a short markdown index of your key pages and API endpoints (2-5 KB)."
        )

    robots_resource = resources.get("/robots.txt", {})
    robots_text = str(robots_resource.get("text") or "") if robots_resource.get("ok") else ""
    explicit_ai, ai_allowed, mentioned_agents = _robots_allows_ai_crawler(robots_text)
    robots_ok = bool(robots_resource.get("ok")) and explicit_ai and ai_allowed
    if robots_ok:
        robots_detail = (
            "robots.txt explicitly references AI crawlers and does not block them site-wide ("
            + ", ".join(mentioned_agents[:6])
            + ")."
        )
    elif explicit_ai and not ai_allowed:
        robots_detail = "robots.txt blocks one or more AI crawlers with a site-wide Disallow: /."
        recommendations.append(
            "Allow at least one AI crawler (for example GPTBot, ClaudeBot or PerplexityBot) and add explicit User-agent groups in /robots.txt."
        )
    else:
        robots_detail = (
            "robots.txt does not explicitly address AI crawlers (GPTBot, ClaudeBot, PerplexityBot, Google-Extended)."
            if robots_resource.get("ok")
            else "No robots.txt was reachable (HTTP 404 or fetch failure)."
        )
        recommendations.append(
            "Add explicit AI crawler groups to /robots.txt so LLM search engines can crawl your site predictably."
        )
    checks["robots_ai_crawlers"] = {
        "passed": robots_ok,
        "weight": LLMS_CHECK_WEIGHTS["robots_ai_crawlers"],
        "score": LLMS_CHECK_WEIGHTS["robots_ai_crawlers"] if robots_ok else 0,
        "detail": robots_detail,
        "mentioned_agents": mentioned_agents[:10],
    }

    jsonld_blocks, jsonld_objects, jsonld_types = _count_json_ld_objects(html)
    schema_ok = jsonld_blocks > 0 and jsonld_objects > 0
    checks["schema_json_ld"] = {
        "passed": schema_ok,
        "weight": LLMS_CHECK_WEIGHTS["schema_json_ld"],
        "score": LLMS_CHECK_WEIGHTS["schema_json_ld"] if schema_ok else 0,
        "detail": (
            f"Found {jsonld_blocks} valid JSON-LD block(s) with {jsonld_objects} object(s)"
            + (f": {', '.join(jsonld_types[:6])}." if jsonld_types else ".")
            if schema_ok
            else "No valid JSON-LD structured data was found in the page."
        ),
        "types": jsonld_types,
    }
    if not schema_ok:
        recommendations.append(
            "Add JSON-LD structured data (schema.org Organization, WebSite, Product or Article) to the primary page."
        )

    clean_status_ok = status_code == 200
    clean_ok = clean_status_ok and len(markdown.strip()) >= 200 and word_count >= 40
    checks["clean_markdown_extractable"] = {
        "passed": clean_ok,
        "weight": LLMS_CHECK_WEIGHTS["clean_markdown_extractable"],
        "score": LLMS_CHECK_WEIGHTS["clean_markdown_extractable"] if clean_ok else 0,
        "detail": (
            f"Main content extracts to {word_count} words of clean markdown ({len(markdown)} chars)."
            if clean_ok
            else (
                "The page did not return HTTP 200."
                if not clean_status_ok
                else f"Only {word_count} words of clean markdown could be extracted; AI answers need substantial readable content."
            )
        ),
        "word_count": word_count,
    }
    if not clean_ok:
        recommendations.append(
            "Render key content server-side in semantic HTML (headings, paragraphs, lists) so it extracts to at least 40 words of clean markdown."
        )

    discovery_entries: list[str] = []
    for path in ("/.well-known/agent.json", "/.well-known/mcp.json"):
        resource = resources.get(path, {})
        if not resource.get("ok"):
            continue
        text = str(resource.get("text") or "")[:50_000]
        parsed: Any = None
        try:
            parsed = json.loads(text)
        except Exception:
            parsed = None
        if isinstance(parsed, dict):
            if path == "/.well-known/agent.json":
                looks_like_discovery = any(
                    key in parsed
                    for key in ("skills", "capabilities", "defaultInputModes", "defaultOutputModes", "endpoints")
                ) or (isinstance(parsed.get("name"), str) and isinstance(parsed.get("url"), str))
            else:
                looks_like_discovery = any(
                    key in parsed for key in ("tools", "mcpServers", "endpoints")
                ) or (isinstance(parsed.get("name"), str) and isinstance(parsed.get("url"), str))
            if looks_like_discovery:
                discovery_entries.append(path)
    discovery_ok = bool(discovery_entries)
    checks["agent_or_mcp_discovery"] = {
        "passed": discovery_ok,
        "weight": LLMS_CHECK_WEIGHTS["agent_or_mcp_discovery"],
        "score": LLMS_CHECK_WEIGHTS["agent_or_mcp_discovery"] if discovery_ok else 0,
        "detail": (
            "Agent/MCP discovery metadata is published at " + ", ".join(discovery_entries) + "."
            if discovery_ok
            else "No machine-readable agent.json or mcp.json discovery document was found under /.well-known/."
        ),
        "found": discovery_entries,
    }
    if not discovery_ok:
        recommendations.append(
            "Publish /.well-known/agent.json (A2A agent card) or /.well-known/mcp.json describing your tools and endpoints."
        )

    final_scheme = urlsplit(final_url).scheme.lower()
    is_https = final_scheme == "https" and status_code == 200
    header_names = {str(key).lower(): str(value) for key, value in page_headers.items()}
    present_headers: list[str] = []
    if is_https:
        for header in _SECURITY_HEADERS:
            if header in header_names and header_names[header].strip():
                present_headers.append(header)
    security_ok = is_https and len(present_headers) >= 2
    if security_ok:
        security_detail = "HTTPS is active and security headers are present: " + ", ".join(present_headers[:5]) + "."
    elif not is_https:
        security_detail = "The audited page was not served over HTTPS with HTTP 200."
        recommendations.append("Serve the site over HTTPS with a valid certificate and redirect HTTP to HTTPS.")
    else:
        security_detail = "Missing common security headers (HSTS, CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy)."
    if is_https and not security_ok:
        recommendations.append(
            "Add at least two security headers such as Strict-Transport-Security and X-Content-Type-Options: nosniff."
        )
    checks["https_and_security_headers"] = {
        "passed": security_ok,
        "weight": LLMS_CHECK_WEIGHTS["https_and_security_headers"],
        "score": LLMS_CHECK_WEIGHTS["https_and_security_headers"] if security_ok else 0,
        "detail": security_detail,
        "headers_present": present_headers,
    }

    score = sum(int(check["score"]) for check in checks.values())
    score = max(0, min(100, int(score)))
    passed = [name for name, check in checks.items() if check["passed"]]
    failed = [name for name, check in checks.items() if not check["passed"]]
    summary = (
        f"AI readiness score {score}/100. Passed: {', '.join(passed) if passed else 'none'}. "
        f"Missing: {', '.join(failed) if failed else 'none'}."
    )
    return {
        "ai_readiness_score": score,
        "checks": checks,
        "recommendations": _dedupe_entries(recommendations)[:12],
        "summary": summary,
        "passed_checks": passed,
        "failed_checks": failed,
    }


def audit_findings(audit: dict[str, Any]) -> list[dict[str, Any]]:
    """Convert audit checks into shared-report finding dictionaries."""
    findings: list[dict[str, Any]] = []
    for name, check in audit.get("checks", {}).items():
        passed = bool(check.get("passed"))
        detail = str(check.get("detail", ""))
        findings.append(
            {
                "severity": "info" if passed else "medium",
                "code": name,
                "message": ("PASS: " if passed else "FAIL: ") + detail,
                "check": name,
                "passed": passed,
                "weight": int(check.get("weight", 0)),
                "detail": detail,
            }
        )
    return findings


# ---------------------------------------------------------------------------
# Batch 5: deterministic fact-claim verification and citation oracle
# ---------------------------------------------------------------------------

FACT_VERIFY_BUDGET_SECONDS = 0.25
FACT_VERIFY_MAX_CLAIM_CHARS = 300
FACT_VERIFY_MAX_QUOTE_CHARS = 300

_CLAIM_STOPWORDS = frozenset(
    {
        "the",
        "a",
        "an",
        "and",
        "or",
        "of",
        "to",
        "in",
        "on",
        "for",
        "with",
        "is",
        "are",
        "was",
        "were",
        "be",
        "been",
        "being",
        "at",
        "by",
        "from",
        "as",
        "that",
        "this",
        "it",
        "its",
        "their",
        "our",
        "your",
        "per",
        "into",
        "has",
        "have",
        "had",
        "does",
        "do",
        "did",
        "can",
        "could",
        "will",
        "would",
        "should",
        "than",
        "then",
        "there",
        "here",
    }
)
_CURRENCY_CODES = frozenset({"usd", "eur", "gbp", "usdc", "btc", "sat", "sats"})
_MONEY_SIGN_CHARS = frozenset({"$", "€", "£", "¥"})
_ASCII_PUNCT_TO_SPACE = str.maketrans(
    {chr(index): " " for index in range(128) if not chr(index).isalnum()}
)


def _fact_tokens(text: str, *, limit: int = 512) -> list[str]:
    raw = unicodedata.normalize("NFKC", str(text or "")).lower()
    terms: list[str] = []
    for part in raw.translate(_ASCII_PUNCT_TO_SPACE).split():
        token = "".join(ch for ch in part if ch.isalnum())
        if not token or len(token) > 48:
            continue
        terms.append(token)
        if len(terms) >= limit:
            break
    return terms


def _claim_context_terms(text: str) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for token in _fact_tokens(text, limit=96):
        if token in _CLAIM_STOPWORDS or any(ch.isdigit() for ch in token):
            continue
        if token in seen:
            continue
        seen.add(token)
        result.append(token)
    return result


def _normalize_for_substring(text: str) -> str:
    raw = unicodedata.normalize("NFKC", str(text or "")).lower()
    compact = "".join(ch if ch.isalnum() else " " for ch in raw)
    return " ".join(compact.split())


def _strip_leading_article(normalized: str) -> str:
    for prefix in ("the ", "a ", "an "):
        if normalized.startswith(prefix):
            return normalized[len(prefix) :]
    return normalized


def _scan_number(text: str, index: int) -> tuple[str, int] | None:
    length = len(text)
    position = index
    digits_seen = 0
    while position < length and (text[position].isdigit() or text[position] in ",."):
        if text[position].isdigit():
            digits_seen += 1
        position += 1
    if digits_seen == 0:
        return None
    raw = text[index:position]
    while raw and raw[-1] in ",.":
        raw = raw[:-1]
        position -= 1
    if not raw or not any(ch.isdigit() for ch in raw):
        return None
    if "," in raw and "." in raw:
        normalized = raw.replace(",", "")
    elif "," in raw:
        parts = raw.split(",")
        if len(parts) > 1 and all(len(part) == 3 for part in parts[1:]):
            normalized = "".join(parts)
        else:
            normalized = raw.replace(",", ".")
    else:
        normalized = raw
    try:
        value = float(normalized)
    except ValueError:
        return None
    if not math.isfinite(value):
        return None
    canonical = f"{value:.6f}".rstrip("0").rstrip(".") or "0"
    return canonical, position


def _extract_numeric_tokens(text: str) -> list[tuple[str, str]]:
    """Extract currency, numeric and ISO-date tokens with exact canonical keys."""
    raw_text = str(text or "")
    tokens: list[tuple[str, str]] = []
    index = 0
    length = len(raw_text)
    while index < length:
        char = raw_text[index]
        # ISO date token YYYY-MM-DD with digit boundaries.
        if (
            char.isdigit()
            and index + 10 <= length
            and raw_text[index : index + 4].isdigit()
            and raw_text[index + 4] == "-"
            and raw_text[index + 5 : index + 7].isdigit()
            and raw_text[index + 7] == "-"
            and raw_text[index + 8 : index + 10].isdigit()
        ):
            before = raw_text[index - 1] if index > 0 else ""
            after = raw_text[index + 10] if index + 10 < length else ""
            if not (before.isalnum() or before == "-") and not (after.isalnum() or after == "-"):
                token = raw_text[index : index + 10]
                tokens.append(("date", token))
                index += 10
                continue
        symbol = ""
        position = index
        if char in _MONEY_SIGN_CHARS:
            symbol = char
            position = index + 1
            while position < length and raw_text[position] in " \t":
                position += 1
            if position >= length or not raw_text[position].isdigit():
                index += 1
                continue
        if raw_text[position].isdigit():
            before_index = index - 1 if symbol == "" else position - 1
            before = raw_text[before_index] if before_index >= 0 else ""
            if symbol == "" and (before.isalnum() or before in "._"):
                index += 1
                continue
            scanned = _scan_number(raw_text, position)
            if scanned is None:
                index += 1
                continue
            canonical, end = scanned
            unit = ""
            look = end
            while look < length and raw_text[look] in " \t":
                look += 1
            if look < length and raw_text[look] == "%":
                unit = "%"
                end = look + 1
            elif look < length and raw_text[look].isalpha():
                letter_end = look
                while letter_end < length and raw_text[letter_end].isalpha() and letter_end - look < 5:
                    letter_end += 1
                candidate_unit = raw_text[look:letter_end].lower()
                if candidate_unit in _CURRENCY_CODES:
                    unit = candidate_unit
                    end = letter_end
            if symbol:
                key = f"money:{symbol}:{canonical}:{unit}"
            elif unit in _CURRENCY_CODES or unit == "%":
                key = f"money::{canonical}:{unit}"
            else:
                key = f"number::{canonical}:"
            tokens.append(("money" if symbol or unit in _CURRENCY_CODES or unit == "%" else "number", key))
            index = end
            continue
        index += 1
    return tokens


def _split_sentence_spans(text: str) -> list[tuple[int, int]]:
    """Return exact (start, end) spans for sentences/lines without regex."""
    spans: list[tuple[int, int]] = []
    start = 0
    index = 0
    length = len(text)
    while index < length:
        char = text[index]
        boundary = False
        if char == "\n":
            boundary = True
        elif char in ".!?":
            next_char = text[index + 1] if index + 1 < length else ""
            prev_char = text[index - 1] if index > 0 else ""
            if char == "." and prev_char.isdigit() and next_char.isdigit():
                boundary = False
            elif next_char and next_char not in " \t\n\r)\"'”’":
                boundary = False
            else:
                boundary = True
        if boundary:
            spans.append((start, index + 1))
            start = index + 1
        index += 1
    if start < length:
        spans.append((start, length))
    trimmed: list[tuple[int, int]] = []
    for span_start, span_end in spans:
        chunk = text[span_start:span_end]
        left = len(chunk) - len(chunk.lstrip())
        right_trim = len(chunk) - len(chunk.rstrip())
        trimmed_start = span_start + left
        trimmed_end = span_end - right_trim
        if trimmed_start < trimmed_end:
            trimmed.append((trimmed_start, trimmed_end))
    return trimmed


def _crop_quote(text: str, max_chars: int, focus_terms: list[str]) -> str:
    cleaned = text.strip()
    if len(cleaned) <= max_chars:
        return cleaned
    lowered = cleaned.lower()
    focus_index = -1
    for term in focus_terms:
        if not term:
            continue
        found = lowered.find(term.lower())
        if found >= 0:
            focus_index = found
            break
    if focus_index < 0:
        focus_index = 0
    start = max(0, focus_index - max_chars // 3)
    end = min(len(cleaned), start + max_chars)
    if end - start < max_chars:
        start = max(0, end - max_chars)
    return cleaned[start:end].strip()


def verify_claims(
    markdown: str,
    claims: list[str],
    *,
    timeout_seconds: float = FACT_VERIFY_BUDGET_SECONDS,
) -> list[dict[str, Any]]:
    """Deterministically verify claims against clean Markdown passages.

    Uses exact numeric/currency/date tokens, normalized substring checks and
    BM25 passage scoring. No model calls and no backtracking regexes are used;
    processing stops inside the strict 250ms wall-clock budget and remaining
    claims are returned as not_found with null quotes.
    """
    from .compaction import parse_markdown_blocks

    started = time.monotonic()
    budget = max(0.02, min(float(timeout_seconds or FACT_VERIFY_BUDGET_SECONDS), FACT_VERIFY_BUDGET_SECONDS))
    deadline = started + budget - 0.015
    normalized_markdown = str(markdown or "").replace("\r\n", "\n").replace("\r", "\n")
    blocks = parse_markdown_blocks(normalized_markdown, deadline=deadline)
    passages: list[dict[str, Any]] = []
    for block in blocks:
        if time.monotonic() >= deadline:
            break
        heading = str(block.get("heading") or "").strip().strip("#").strip() or "Introduction"
        body = str(block.get("text") or "")[:50_000]
        spans = _split_sentence_spans(body)
        if not spans and body.strip():
            spans = [(0, len(body))]
        for start, end in spans:
            if time.monotonic() >= deadline:
                break
            text = body[start:end].strip()
            if not text:
                continue
            tokens = _fact_tokens(text)
            passages.append(
                {
                    "heading": heading,
                    "text": text,
                    "norm": _normalize_for_substring(text),
                    "tokens": tokens,
                    "token_set": set(tokens),
                    "numeric": _extract_numeric_tokens(text),
                }
            )
            if len(passages) >= 2500:
                break
    for passage in passages:
        passage["numeric_keys"] = {key for _, key in passage["numeric"]}
    results: list[dict[str, Any]] = []
    for claim_index, raw_claim in enumerate(claims):
        claim = str(raw_claim)
        fallback = {
            "claim": claim,
            "verdict": "not_found",
            "confidence": 0.0,
            "quote": None,
            "section_heading": None,
        }
        if time.monotonic() >= deadline:
            results.extend(
                {
                    "claim": str(item),
                    "verdict": "not_found",
                    "confidence": 0.0,
                    "quote": None,
                    "section_heading": None,
                }
                for item in claims[claim_index:]
            )
            break
        claim_norm = _normalize_for_substring(claim)
        claim_norm_short = _strip_leading_article(claim_norm)
        claim_tokens = _fact_tokens(claim, limit=96)
        claim_terms = [
            token for token in dict.fromkeys(claim_tokens) if token not in _CLAIM_STOPWORDS
        ][:64]
        claim_context = _claim_context_terms(claim)
        claim_numeric = _extract_numeric_tokens(claim)
        claim_numeric_keys = {key for _, key in claim_numeric}
        if not claim_terms and not claim_numeric_keys:
            results.append(fallback)
            continue
        # BM25 over claim terms across passages.
        doc_freq: dict[str, int] = {term: 0 for term in claim_terms}
        for passage in passages:
            present = passage["token_set"]
            for term in claim_terms:
                if term in present:
                    doc_freq[term] += 1
        total_docs = max(1, len(passages))
        avg_length = (
            sum(len(passage["tokens"]) for passage in passages) / total_docs
            if passages
            else 1.0
        ) or 1.0
        idf = {
            term: math.log(1.0 + (total_docs - doc_freq[term] + 0.5) / (doc_freq[term] + 0.5))
            for term in claim_terms
        }
        best_supported: dict[str, Any] | None = None
        best_contradicted: dict[str, Any] | None = None
        for passage_index, passage in enumerate(passages):
            if time.monotonic() >= deadline:
                break
            if passage_index % 32 == 0 and time.monotonic() >= deadline:
                break
            tokens = passage["tokens"]
            counts: dict[str, int] = {}
            for token in tokens:
                if token in idf:
                    counts[token] = counts.get(token, 0) + 1
            bm25 = 0.0
            length = len(tokens) or 1
            for term in claim_terms:
                freq = counts.get(term, 0)
                if not freq:
                    continue
                denom = freq + 1.2 * (0.75 + 0.25 * length / avg_length)
                bm25 += idf[term] * (freq * 2.2 / denom)
            overlap = set(claim_terms) & passage["token_set"]
            coverage = len(overlap) / len(claim_terms) if claim_terms else 0.0
            context_set = set(claim_context)
            context_overlap = context_set & passage["token_set"]
            context_coverage = (
                len(context_overlap) / len(context_set) if context_set else 0.0
            )
            passage_norm = passage["norm"]
            substring_match = False
            if len(claim_norm) >= 6:
                if claim_norm in passage_norm or claim_norm_short in passage_norm:
                    substring_match = True
                elif len(passage_norm) >= 12 and passage_norm in claim_norm:
                    substring_match = False
            numeric_match = (not claim_numeric_keys) or claim_numeric_keys <= passage["numeric_keys"]
            numeric_conflict = bool(claim_numeric_keys) and bool(passage["numeric_keys"]) and not numeric_match
            quote_focus = claim_terms[:6] + [raw for raw, _ in claim_numeric[:3]]
            quote = _crop_quote(passage["text"], FACT_VERIFY_MAX_QUOTE_CHARS, quote_focus)
            base_evidence = (
                substring_match
                or (coverage >= 0.72 and numeric_match)
                or (
                    coverage >= 0.55
                    and numeric_match
                    and bm25 >= 0.45
                    and (not claim_numeric_keys or context_coverage >= 0.5)
                )
            )
            if base_evidence and (numeric_match or substring_match):
                score = (
                    (3.0 if substring_match else 0.0)
                    + coverage * 2.0
                    + context_coverage
                    + min(1.5, bm25 / max(1.0, len(claim_terms)))
                )
                confidence = min(
                    0.99,
                    0.35
                    + 0.45 * coverage
                    + 0.12 * context_coverage
                    + (0.08 if substring_match else 0.0)
                    + (0.08 if claim_numeric_keys and numeric_match else 0.0),
                )
                candidate = {
                    "score": score,
                    "confidence": round(max(0.0, min(1.0, confidence)), 4),
                    "quote": quote,
                    "heading": passage["heading"],
                }
                if best_supported is None or candidate["score"] > best_supported["score"]:
                    best_supported = candidate
            if numeric_conflict and (
                context_coverage >= 0.8
                or (len(context_set) <= 2 and context_coverage >= 0.5)
            ):
                score = context_coverage * 2.0 + coverage + min(1.5, bm25 / max(1.0, len(claim_terms)))
                confidence = min(0.95, 0.5 + 0.4 * context_coverage + 0.05)
                conflicting_focus = [raw for raw, _ in claim_numeric[:3]] + claim_context[:4]
                quote = _crop_quote(
                    passage["text"], FACT_VERIFY_MAX_QUOTE_CHARS, conflicting_focus
                )
                candidate = {
                    "score": score,
                    "confidence": round(max(0.0, min(1.0, confidence)), 4),
                    "quote": quote,
                    "heading": passage["heading"],
                }
                if best_contradicted is None or candidate["score"] > best_contradicted["score"]:
                    best_contradicted = candidate
        if best_supported is not None and (
            best_contradicted is None
            or best_supported["confidence"] >= 0.65
            or best_supported["score"] >= best_contradicted["score"]
        ):
            results.append(
                {
                    "claim": claim,
                    "verdict": "supported",
                    "confidence": best_supported["confidence"],
                    "quote": best_supported["quote"],
                    "section_heading": best_supported["heading"],
                }
            )
        elif best_contradicted is not None:
            results.append(
                {
                    "claim": claim,
                    "verdict": "contradicted",
                    "confidence": best_contradicted["confidence"],
                    "quote": best_contradicted["quote"],
                    "section_heading": best_contradicted["heading"],
                }
            )
        else:
            results.append(fallback)
    return results

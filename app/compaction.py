"""Deterministic, LLM-free token-budgeted Markdown compaction.

The compactor never calls a model and never runs a regular expression on the
``focus_query`` input.  Query terms are split with a simple alphanumeric and
whitespace pass, capped at 32 unique terms, and scored with BM25 plus a small
structural position weight.  The whole pass has a hard wall-clock deadline so
large documents cannot pin a worker.
"""

from __future__ import annotations

import hashlib
import math
import time
import unicodedata
from typing import Any

MIN_MAX_TOKENS = 250
MAX_MAX_TOKENS = 16_000
MAX_FOCUS_QUERY_CHARS = 256
MAX_FOCUS_TERMS = 32
CHARS_PER_TOKEN = 4
MAX_COMBINING_MARKS_PER_BASE = 2
MAX_COMPACTION_INPUT_BYTES = 1_500_000
COMPACTION_DEADLINE_SECONDS = 0.25
_DEADLINE_MARGIN_SECONDS = 0.015
_MAX_BLOCKS = 1_000

_ASCII_PUNCT_TO_SPACE = str.maketrans(
    {chr(index): " " for index in range(128) if not chr(index).isalnum()}
)


def estimate_tokens(text: str) -> int:
    """Estimate tokens with the documented deterministic len(text) // 4 rule."""
    return len(text) // 4


def sanitize_combining_marks(
    text: str, *, max_marks: int = MAX_COMBINING_MARKS_PER_BASE
) -> str:
    """Cap consecutive Unicode combining marks to max_marks per base character."""
    if not isinstance(text, str) or not text or text.isascii():
        return text if isinstance(text, str) else ""
    kept: list[str] = []
    marks = 0
    changed = False
    for char in text:
        category = unicodedata.category(char)
        is_mark = unicodedata.combining(char) != 0 or category in ("Mn", "Mc", "Me")
        if is_mark:
            if marks >= max_marks:
                changed = True
                continue
            marks += 1
        else:
            marks = 0
        kept.append(char)
    return "".join(kept) if changed else text


def truncate_head_word_boundary(text: str, max_chars: int) -> str:
    """Deterministically truncate non-empty text at a word boundary within max_chars."""
    if max_chars <= 0 or not text:
        return ""
    if len(text) <= max_chars:
        return text
    if text.strip() and not text[:max_chars].strip():
        text = text.lstrip()
    head = text[:max_chars]
    cut = max(head.rfind("\n"), head.rfind(" "), head.rfind("\t"), head.rfind("\r"))
    if cut > 0:
        candidate = head[:cut].rstrip()
        if candidate:
            return candidate
    stripped = head.rstrip()
    return stripped if stripped else head


def tokenize_query(focus_query: str | None) -> list[str]:
    """Split focus_query into at most 32 unique alphanumeric terms without regex."""
    if not isinstance(focus_query, str) or not focus_query:
        return []
    cleaned = focus_query[:MAX_FOCUS_QUERY_CHARS].strip().lower()
    if not cleaned:
        return []
    terms: list[str] = []
    seen: set[str] = set()
    for raw in cleaned.translate(_ASCII_PUNCT_TO_SPACE).split():
        term = "".join(ch for ch in raw if ch.isalnum())
        if not term or term in seen:
            continue
        seen.add(term)
        terms.append(term)
        if len(terms) >= MAX_FOCUS_TERMS:
            break
    return terms


def _doc_terms(text: str) -> list[str]:
    sample = text.lower().translate(_ASCII_PUNCT_TO_SPACE)
    return sample.split()


def _is_heading(line: str) -> bool:
    stripped = line.lstrip()
    if not stripped.startswith("#"):
        return False
    count = 0
    for char in stripped:
        if char == "#":
            count += 1
        else:
            break
    if count == 0 or count > 6:
        return False
    if len(stripped) == count:
        return True
    return stripped[count] in (" ", "\t")


def parse_markdown_blocks(
    markdown: str, *, deadline: float | None = None
) -> list[dict[str, str]]:
    """Split Markdown into ordered heading/paragraph blocks.

    The parser is linear in the number of lines, caps the number of blocks and
    stops early when the optional monotonic deadline is reached so hostile
    inputs cannot create unbounded work before BM25 scoring starts.
    """
    text = (markdown or "").replace("\r\n", "\n").replace("\r", "\n")
    blocks: list[dict[str, str]] = []
    heading = ""
    paragraph: list[str] = []
    heading_only = False

    def flush() -> None:
        nonlocal paragraph, heading_only
        if len(blocks) >= _MAX_BLOCKS:
            paragraph = []
            heading_only = False
            return
        if paragraph:
            body = "\n".join(paragraph).strip()
            if body:
                blocks.append({"heading": heading, "text": body})
            paragraph = []
            heading_only = False
        elif heading_only and heading:
            blocks.append({"heading": heading, "text": heading})
            heading_only = False

    for line_index, line in enumerate(text.split("\n")):
        if deadline is not None and line_index % 64 == 0 and time.monotonic() >= deadline:
            break
        if _is_heading(line):
            flush()
            if len(blocks) >= _MAX_BLOCKS:
                break
            heading = line.strip()
            heading_only = True
            continue
        if not line.strip():
            flush()
            if len(blocks) >= _MAX_BLOCKS:
                break
            heading_only = False
            continue
        paragraph.append(line.rstrip())
        heading_only = False
    flush()
    return blocks[: _MAX_BLOCKS]


def split_markdown_sections(markdown: str) -> list[dict[str, str]]:
    """Return heading-delimited sections for the shared semantic diff engine."""
    text = (markdown or "").replace("\r\n", "\n").replace("\r", "\n")
    sections: list[dict[str, str]] = []
    current_heading = ""
    current_lines: list[str] = []

    def flush() -> None:
        nonlocal current_lines
        body = "\n".join(current_lines).strip()
        if current_heading or body:
            sections.append({"heading": current_heading or "Introduction", "text": body})
        current_lines = []

    for line in text.split("\n"):
        if _is_heading(line):
            flush()
            current_heading = line.strip()
            continue
        current_lines.append(line.rstrip())
    flush()
    return sections


def _structural_weight(index: int, total: int, heading: str, terms: list[str]) -> float:
    if total <= 1:
        base = 1.0
    else:
        base = 1.0 + 0.35 * (1.0 - (index / (total - 1)))
    if terms:
        lowered_heading = heading.lower()
        for term in terms:
            if term in lowered_heading:
                base += 0.15
                break
    return base


def compact_markdown(
    markdown: str,
    *,
    max_tokens: int | None = None,
    focus_query: str | None = None,
) -> dict[str, Any]:
    """Optionally compact Markdown to a token budget.

    Returns a dictionary with ``markdown``, ``full_content_sha256``,
    ``returned_tokens`` and ``truncated``.  The full-content hash always covers
    the complete, uncompacted input document.
    """
    raw_text = markdown if isinstance(markdown, str) else str(markdown or "")
    digest = hashlib.sha256(raw_text.encode("utf-8", errors="ignore")).hexdigest()
    full_text = sanitize_combining_marks(raw_text)
    if max_tokens is None:
        return {
            "markdown": full_text,
            "full_content_sha256": digest,
            "returned_tokens": estimate_tokens(full_text),
            "truncated": len(full_text) < len(raw_text),
        }
    budget_tokens = max(MIN_MAX_TOKENS, min(MAX_MAX_TOKENS, int(max_tokens)))
    budget_chars = budget_tokens * CHARS_PER_TOKEN
    if len(full_text) <= budget_chars:
        return {
            "markdown": full_text,
            "full_content_sha256": digest,
            "returned_tokens": estimate_tokens(full_text),
            "truncated": len(full_text) < len(raw_text),
        }

    started = time.monotonic()
    deadline = started + COMPACTION_DEADLINE_SECONDS - _DEADLINE_MARGIN_SECONDS
    terms = list(dict.fromkeys(tokenize_query(focus_query)))
    blocks = parse_markdown_blocks(full_text, deadline=deadline)
    deadline_hit = time.monotonic() >= deadline
    if not blocks:
        fallback = truncate_head_word_boundary(full_text, max(1, budget_chars))
        if not fallback and full_text:
            fallback = full_text[:budget_chars]
        return {
            "markdown": fallback,
            "full_content_sha256": digest,
            "returned_tokens": max(0, min(budget_tokens, len(fallback) // CHARS_PER_TOKEN)),
            "truncated": len(fallback) < len(raw_text),
        }

    total = len(blocks)
    doc_freq: dict[str, int] = {term: 0 for term in terms}
    tokenized: list[list[str]] = []
    for index, block in enumerate(blocks):
        if time.monotonic() >= deadline and index > 0:
            deadline_hit = True
            # Deterministically finish with lightweight structural scoring.
            tokenized.extend([] for _ in range(index, total))
            break
        terms_in_block = _doc_terms(f"{block['heading']} {block['text']}")
        tokenized.append(terms_in_block)
        if terms:
            present = set(terms_in_block)
            for term in terms:
                if term in present:
                    doc_freq[term] += 1
    if len(tokenized) < total:
        tokenized.extend([] for _ in range(total - len(tokenized)))
    total_docs = max(1, total)
    avg_length = sum(len(item) for item in tokenized) / total_docs or 1.0
    idf = {
        term: math.log(1.0 + (total_docs - doc_freq[term] + 0.5) / (doc_freq[term] + 0.5))
        for term in terms
    }
    scores: list[float] = []
    k1 = 1.2
    b = 0.75
    for index, block in enumerate(blocks):
        structural = _structural_weight(index, total, block["heading"], terms)
        if time.monotonic() >= deadline and index > 0:
            deadline_hit = True
            scores.append(structural)
            continue
        tokens = tokenized[index]
        if terms:
            length = len(tokens) or 1
            counts: dict[str, int] = {}
            for token in tokens:
                if token in idf:
                    counts[token] = counts.get(token, 0) + 1
            bm25 = 0.0
            for term in terms:
                freq = counts.get(term, 0)
                if not freq:
                    continue
                denom = freq + k1 * (1.0 - b + b * length / avg_length)
                bm25 += idf[term] * (freq * (k1 + 1.0) / denom)
            scores.append((bm25 + 0.01) * structural)
        else:
            scores.append(structural)

    order = sorted(range(total), key=lambda i: (-scores[i], i))
    budget_chars = max(1, budget_chars)
    chosen: set[int] = set()
    used = 0
    for index in order:
        if used >= budget_chars:
            break
        block = blocks[index]
        content = block["text"]
        prefix = ""
        if block["heading"] and block["heading"] not in content:
            prefix = block["heading"] + "\n\n"
        cost = len(prefix) + len(content) + (2 if chosen else 0)
        if cost > budget_chars - used:
            remaining = budget_chars - used - (2 if chosen else 0)
            if remaining <= 0:
                continue
            if not chosen or remaining >= 40:
                chosen.add(index)
                used = budget_chars
            break
        chosen.add(index)
        used += cost

    parts: list[str] = []
    emitted_headings: set[str] = set()
    for index in range(total):
        if index not in chosen:
            continue
        block = blocks[index]
        heading = block["heading"]
        body = block["text"]
        if heading and heading not in body and heading not in emitted_headings:
            parts.append(heading)
            emitted_headings.add(heading)
        parts.append(body)
    result = "\n\n".join(part for part in parts if part).strip()
    if time.monotonic() >= deadline:
        deadline_hit = True
    if len(result) > budget_chars:
        result = truncate_head_word_boundary(result, budget_chars)
    if deadline_hit or not result:
        result = truncate_head_word_boundary(full_text, budget_chars)
    if not result and full_text:
        result = full_text[:budget_chars]
    if len(result) > budget_chars:
        result = result[:budget_chars]
    return {
        "markdown": result,
        "full_content_sha256": digest,
        "returned_tokens": max(0, min(budget_tokens, len(result) // CHARS_PER_TOKEN)),
        "truncated": len(result) < len(raw_text),
    }

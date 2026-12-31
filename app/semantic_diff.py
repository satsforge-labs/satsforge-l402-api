"""Deterministic semantic diff engine shared by /v1/diff and /v1/diff-monitor.

This module is pure standard-library code so it can run inside the bounded
extraction worker pool.  It reuses the bounded line diff from Batch E and the
heading parser from the compaction module without duplicating either.
"""

from __future__ import annotations

import hashlib
import re
import unicodedata
from collections import Counter
from typing import Any

from .compaction import split_markdown_sections
from .new_weapons import compute_markdown_diff

_ISO_TIMESTAMP_RE = re.compile(
    r"\b\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?"
    r"(?:Z|[+-]\d{2}:?\d{2})?)?\b"
)
_RELATIVE_TIME_RE = re.compile(
    r"\b(?:just\s+now|yesterday|today|tomorrow|"
    r"(?:a|an|one|\d+)\s*(?:seconds?|secs?|minutes?|mins?|hours?|hrs?|days?|weeks?|months?|years?)\s+ago|"
    r"in\s+(?:a|an|one|\d+)\s*(?:seconds?|secs?|minutes?|mins?|hours?|hrs?|days?|weeks?|months?|years?))\b",
    re.IGNORECASE,
)
_UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_HEX_NONCE_RE = re.compile(r"\b(?:0x)?[0-9a-fA-F]{16,}\b")
_KEYED_NONCE_RE = re.compile(
    r"(?i)\b(nonce|csrf|request[_-]?id|session[_-]?id|trace[_-]?id)(\s*[=:]\s*)[A-Za-z0-9._~-]{6,}\b"
)
_MULTI_SPACE_RE = re.compile(r"[ \t\f\v]+")
_ZERO_WIDTH_BIDI_RE = re.compile(
    "[\u00ad\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u206f\ufeff]"
)
_BLANK_LINES_RE = re.compile(r"\n{3,}")
_NUMBER_RE = re.compile(
    r"(?<![\w.])(?:[$€£¥]\s?)?\d[\d.,]*(?:\s?(?:%|USD|EUR|GBP|USDC|sats?|sat|BTC|[$€£¥]))?",
    re.IGNORECASE,
)

_NOISE_LINE_FRAGMENTS = (
    "accept all cookies",
    "accept cookies",
    "reject all cookies",
    "we use cookies",
    "this website uses cookies",
    "this site uses cookies",
    "uses cookies to",
    "cookie policy",
    "cookie settings",
    "cookie preferences",
    "manage cookies",
    "cookie consent",
    "by continuing to use",
    "privacy policy",
    "terms of service",
    "terms and conditions",
    "all rights reserved",
    "copyright ©",
    "© ",
    "subscribe to our newsletter",
    "sign up for our newsletter",
    "follow us on",
    "share this article",
    "share on facebook",
    "share on twitter",
    "share on linkedin",
    "skip to main content",
    "skip to content",
    "back to top",
    "enable javascript",
    "javascript is disabled",
    "browser is not supported",
)
_NOISE_EXACT_LINES = {
    "cookie",
    "cookies",
    "privacy",
    "terms",
    "home",
    "menu",
    "search",
    "share",
    "subscribe",
    "login",
    "sign in",
    "sign up",
    "accept",
    "reject",
    "ok",
    "close",
}


def _is_noise_line(line: str) -> bool:
    stripped = line.strip()
    if not stripped:
        return False
    lowered = stripped.lower()
    if lowered in _NOISE_EXACT_LINES:
        return True
    if len(stripped) > 320:
        return False
    return any(fragment in lowered for fragment in _NOISE_LINE_FRAGMENTS)


def canonicalize_diff_markdown(text: str, *, ignore_noise: bool = True) -> str:
    """Return the deterministic canonical form used for hashing and diffing.

    Applies NFKC Unicode normalization, CRLF/CR to LF conversion, strips
    zero-width and bidirectional control characters, normalizes horizontal
    whitespace, trims blank edge lines and optionally removes dynamic noise.
    """
    raw = unicodedata.normalize("NFKC", str(text or ""))
    raw = raw.replace("\r\n", "\n").replace("\r", "\n")
    raw = raw.replace("\u2028", "\n").replace("\u2029", "\n")
    raw = _ZERO_WIDTH_BIDI_RE.sub("", raw)
    lines = [_MULTI_SPACE_RE.sub(" ", line).strip() for line in raw.split("\n")]
    while lines and not lines[0]:
        lines.pop(0)
    while lines and not lines[-1]:
        lines.pop()
    canonical = _BLANK_LINES_RE.sub("\n\n", "\n".join(lines))
    if ignore_noise:
        canonical = filter_dynamic_noise(canonical)
    return canonical


def filter_dynamic_noise(markdown: str) -> str:
    """Deterministically remove dynamic noise before semantic comparison.

    Removes ISO timestamps, relative times, UUIDs, long hex nonces, keyed
    nonce-like values and standard cookie/footer boilerplate lines.
    """
    text = (markdown or "").replace("\r\n", "\n").replace("\r", "\n")
    kept: list[str] = []
    for raw_line in text.split("\n"):
        if _is_noise_line(raw_line):
            continue
        line = raw_line
        line = _UUID_RE.sub("<UUID>", line)
        line = _ISO_TIMESTAMP_RE.sub("<TIMESTAMP>", line)
        line = _RELATIVE_TIME_RE.sub("<RELATIVE_TIME>", line)
        line = _HEX_NONCE_RE.sub("<HEX>", line)
        line = _KEYED_NONCE_RE.sub(lambda match: f"{match.group(1)}{match.group(2)}<NONCE>", line)
        line = _MULTI_SPACE_RE.sub(" ", line).strip()
        if line:
            kept.append(line)
    return "\n".join(kept).strip()


def _parse_number(raw: str) -> float | None:
    token = raw.strip()
    for currency in ("USDC", "USD", "EUR", "GBP", "BTC", "sats", "sat", "$", "€", "£", "¥", "%"):
        token = token.replace(currency, "")
    token = token.strip()
    if not token:
        return None
    if "," in token and "." in token:
        token = token.replace(",", "")
    elif "," in token:
        parts = token.split(",")
        if len(parts) == 2 and 1 <= len(parts[1]) <= 2:
            token = token.replace(",", ".")
        else:
            token = token.replace(",", "")
    try:
        return float(token)
    except ValueError:
        return None


def _extract_numbers(text: str) -> list[tuple[str, float | None]]:
    results: list[tuple[str, float | None]] = []
    for match in _NUMBER_RE.finditer(text):
        raw = match.group(0).strip()
        if not raw:
            continue
        results.append((raw, _parse_number(raw)))
    return results


def _section_map(markdown: str) -> dict[str, dict[str, Any]]:
    sections: dict[str, dict[str, Any]] = {}
    for item in split_markdown_sections(markdown):
        heading = item["heading"].strip()
        key = heading.lstrip("#").strip().lower() or "introduction"
        entry = sections.setdefault(key, {"heading": heading, "texts": []})
        if item["text"]:
            entry["texts"].append(item["text"])
    return sections


def _numeric_changes(
    baseline_sections: dict[str, dict[str, Any]],
    current_sections: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    changes: list[dict[str, Any]] = []
    ordered_keys: list[str] = []
    for key in list(baseline_sections.keys()) + list(current_sections.keys()):
        if key not in ordered_keys:
            ordered_keys.append(key)
    for key in ordered_keys:
        before = baseline_sections.get(key)
        after = current_sections.get(key)
        before_texts = before["texts"] if before else []
        after_texts = after["texts"] if after else []
        before_numbers = _extract_numbers("\n".join(before_texts))
        after_numbers = _extract_numbers("\n".join(after_texts))
        if [raw for raw, _ in before_numbers] == [raw for raw, _ in after_numbers]:
            continue
        if not before_numbers and not after_numbers:
            continue
        before_counter = Counter(before_numbers)
        after_counter = Counter(after_numbers)
        removed: list[tuple[str, float | None]] = []
        added: list[tuple[str, float | None]] = []
        for item in before_numbers:
            if before_counter[item] > 0 and after_counter[item] == 0:
                removed.append(item)
                before_counter[item] -= 1
        for item in after_numbers:
            if after_counter[item] > 0 and before_counter[item] == 0:
                added.append(item)
                after_counter[item] -= 1
        # Recompute cleanly with counters (duplicates handled deterministically).
        removed_counter = Counter(before_numbers) - Counter(after_numbers)
        added_counter = Counter(after_numbers) - Counter(before_numbers)
        removed = list(removed_counter.elements())
        added = list(added_counter.elements())
        section_heading = (after or before or {}).get("heading") or key
        paired = min(len(removed), len(added))
        for index in range(paired):
            before_raw, before_val = removed[index]
            after_raw, after_val = added[index]
            changes.append(
                {
                    "type": "changed",
                    "section": section_heading,
                    "before": before_raw,
                    "after": after_raw,
                    "from": before_raw,
                    "to": after_raw,
                    "before_value": before_val,
                    "after_value": after_val,
                }
            )
        for before_raw, before_val in removed[paired:]:
            changes.append(
                {
                    "type": "removed",
                    "section": section_heading,
                    "before": before_raw,
                    "after": None,
                    "from": before_raw,
                    "to": None,
                    "before_value": before_val,
                    "after_value": None,
                }
            )
        for after_raw, after_val in added[paired:]:
            changes.append(
                {
                    "type": "added",
                    "section": section_heading,
                    "before": None,
                    "after": after_raw,
                    "from": None,
                    "to": after_raw,
                    "before_value": None,
                    "after_value": after_val,
                }
            )
    return changes


def compute_semantic_diff(
    current_markdown: str,
    baseline_markdown: str | None = None,
    *,
    ignore_noise: bool = False,
    baseline_sha256: str | None = None,
) -> dict[str, Any]:
    """Compare current Markdown with an optional baseline deterministically."""
    current_raw = current_markdown or ""
    baseline_raw = baseline_markdown
    current_cmp = canonicalize_diff_markdown(current_raw, ignore_noise=ignore_noise)
    baseline_cmp = (
        canonicalize_diff_markdown(baseline_raw, ignore_noise=ignore_noise)
        if baseline_raw is not None
        else None
    )
    current_digest = hashlib.sha256(current_raw.encode("utf-8", errors="ignore")).hexdigest()
    current_canonical_digest = hashlib.sha256(current_cmp.encode("utf-8")).hexdigest()

    baseline_state = "missing"
    hash_matched: bool | None = None
    if baseline_raw is not None:
        baseline_state = "provided"
        hash_matched = current_cmp == baseline_cmp
    elif baseline_sha256:
        baseline_state = "hash_only"
        hash_matched = baseline_sha256 in (current_digest, current_canonical_digest)
    if baseline_raw is None and baseline_state == "hash_only":
        line_result = {
            "added_lines": [],
            "removed_lines": [],
            "added_count": 0,
            "removed_count": 0,
            "change_ratio": 0.0 if hash_matched else 1.0,
            "diff_truncated": False,
            "lines_compared": len(current_raw.splitlines()),
        }
    else:
        line_result = compute_markdown_diff(current_cmp, baseline_cmp)

    baseline_sections = _section_map(baseline_cmp) if baseline_cmp is not None else {}
    current_sections = _section_map(current_cmp)
    if baseline_cmp is None:
        added_sections = [entry["heading"] for entry in current_sections.values()]
        removed_sections: list[str] = []
        numeric_changes: list[dict[str, Any]] = []
    else:
        added_sections = [
            current_sections[key]["heading"]
            for key in current_sections
            if key not in baseline_sections
        ]
        removed_sections = [
            baseline_sections[key]["heading"]
            for key in baseline_sections
            if key not in current_sections
        ]
        numeric_changes = _numeric_changes(baseline_sections, current_sections)
    changed_sections = [
        current_sections[key]["heading"]
        for key in current_sections
        if key in baseline_sections
        and current_sections[key]["texts"] != baseline_sections[key]["texts"]
    ]

    if baseline_cmp is None:
        changed = bool(current_cmp.strip())
    else:
        changed = current_cmp != baseline_cmp
    if baseline_state == "hash_only":
        changed = not bool(hash_matched)

    return {
        "changed": changed,
        "baseline_state": baseline_state,
        "baseline_sha256": baseline_sha256,
        "current_sha256": current_digest,
        "canonical_sha256": current_canonical_digest,
        "baseline_canonical_sha256": (
            hashlib.sha256(baseline_cmp.encode("utf-8")).hexdigest()
            if baseline_cmp is not None
            else None
        ),
        "ignore_noise": bool(ignore_noise),
        "hash_matched": hash_matched,
        "added_sections": added_sections,
        "removed_sections": removed_sections,
        "changed_sections": changed_sections,
        "numeric_changes": numeric_changes,
        "line_diff": line_result,
    }

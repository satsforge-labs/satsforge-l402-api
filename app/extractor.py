"""Prompt-injection stripping for extracted Markdown and metadata.

Web pages are untrusted input. This module removes channels that hostile pages use
to hijack downstream LLM agents: HTML comments, invisible/zero-width characters,
Unicode bidi controls, hidden DOM nodes and fake tool/system delimiters.
"""

from __future__ import annotations

import re
import unicodedata
from typing import Any

from bs4 import BeautifulSoup, Comment, Tag

# Zero-width and bidi formatting controls used for invisible prompt injection.
_INVISIBLE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]")
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

# Known chat/template/tool-call delimiters from popular LLM formats.
_DELIMITER_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"<\|[^|>\r\n]{1,64}\|>"),
    re.compile(r"<<\s*/?\s*SYS\s*>>", re.IGNORECASE),
    re.compile(r"\[\s*/?\s*INST\s*\]", re.IGNORECASE),
    re.compile(r"\[\s*/?\s*(?:system|user|assistant)\s*\]", re.IGNORECASE),
    re.compile(
        r"</?\s*(?:system|assistant|user|developer|tool_call|tool_response|tool|function_call|"
        r"instructions?|context|prompt|observation)\s*>",
        re.IGNORECASE,
    ),
    re.compile(
        r"</?\s*(?:antml:function_calls|antml:invoke|antml:parameter|function_calls|invoke|"
        r"tool_use|thinking)\b[^>]*>",
        re.IGNORECASE,
    ),
    re.compile(r"</s>"),
    re.compile(r"<s>"),
    re.compile(r"</?start_of_turn>|</?end_of_turn>", re.IGNORECASE),
    re.compile(
        r"(?im)^[ \t]*(?:(?:#{1,6}|>+|[-*+])[ \t]*)*"
        r"(?:human|user|assistant|system|developer|tool|instructions?)[ \t]*[:：][ \t]*"
    ),
)
_DELIMITER_PLACEHOLDER = "[neutralized-delimiter]"
_HIDDEN_STYLE_TOKENS = (
    "display:none",
    "visibility:hidden",
    "font-size:0",
    "opacity:0",
    "color:transparent",
    "clip:rect(0",
    "clip-path:inset(50%",
    "left:-9999px",
    "text-indent:-9999px",
)
_OPACITY_ZERO_RE = re.compile(r"opacity:0+(?:\.0+)?(?:!important)?(?:;|$)")


def normalize_unicode(value: str) -> str:
    """Normalize to NFKC and remove invisible/bidi/control characters."""
    text = unicodedata.normalize("NFKC", value or "")
    text = _INVISIBLE_RE.sub("", text)
    return _CONTROL_RE.sub("", text)


def strip_html_comments(value: str) -> str:
    return re.sub(r"<!--.*?-->", "", value or "", flags=re.DOTALL)


def _collapse_whitespace(value: str) -> str:
    """Collapse horizontal whitespace and excess blank lines while keeping newlines."""
    text = value.replace("\r\n", "\n").replace("\r", "\n")
    text = re.sub(r"[ \t\f\v\u00a0]+", " ", text)
    return re.sub(r"\n{3,}", "\n\n", text)


def _strip_markdown_prefixes(line: str) -> str:
    """Remove leading heading, quote and list markers before delimiter matching."""
    candidate = line
    while True:
        updated = re.sub(r"^[ \t]*(?:#{1,6}[ \t]*|>+[ \t]*|[-*+][ \t]+)", "", candidate)
        if updated == candidate:
            return candidate
        candidate = updated


def neutralize_delimiters(value: str) -> str:
    """Replace fake system/tool-call delimiters so scraped text cannot pose as instructions."""
    text = value or ""
    for pattern in _DELIMITER_PATTERNS:
        text = pattern.sub(_DELIMITER_PLACEHOLDER, text)
    return text


def _neutralize_with_markdown_stripping(value: str) -> str:
    """Check Markdown-prefixed lines as plain text while leaving normal Markdown intact."""
    output: list[str] = []
    for line in value.split("\n"):
        candidate = _strip_markdown_prefixes(line)
        neutralized = neutralize_delimiters(candidate)
        output.append(neutralized if neutralized != candidate else line)
    return "\n".join(output)


def sanitize_extracted_text(value: str | None) -> str:
    """Full text sanitizer used on all scraped Markdown and metadata strings."""
    if not value:
        return ""
    text = strip_html_comments(value)
    text = normalize_unicode(text)
    text = _collapse_whitespace(text)
    text = _neutralize_with_markdown_stripping(text)
    return text.strip()


def sanitize_value(value: Any) -> Any:
    """Recursively sanitize strings inside JSON-LD, OpenGraph maps and link lists."""
    if isinstance(value, str):
        return sanitize_extracted_text(value)
    if isinstance(value, list):
        return [sanitize_value(item) for item in value]
    if isinstance(value, dict):
        return {
            (sanitize_extracted_text(key) if isinstance(key, str) else key): sanitize_value(item)
            for key, item in value.items()
        }
    return value


def is_hidden_style(style: str) -> bool:
    compact = re.sub(r"\s+", "", (style or "").lower())
    for token in _HIDDEN_STYLE_TOKENS:
        if token == "opacity:0":
            # Match zero opacity only; opacity:0.5 stays visible.
            if _OPACITY_ZERO_RE.search(compact):
                return True
        elif token in compact:
            return True
    return False


def is_hidden_element(tag: Any) -> bool:
    """Return True when an element is hidden via attribute or inline style."""
    if not isinstance(tag, Tag) or getattr(tag, "attrs", None) is None:
        return False
    if tag.has_attr("hidden"):
        return True
    if str(tag.get("aria-hidden", "")).strip().lower() == "true":
        return True
    return is_hidden_style(str(tag.get("style", "")))


def remove_hidden_dom_nodes(soup: BeautifulSoup) -> None:
    """Remove comments and hidden DOM nodes in place before extracting content."""
    for comment in soup.find_all(string=lambda text: isinstance(text, Comment)):
        comment.extract()
    # Hidden <body>/<html> roots must not leak their entire subtree either.
    html_tag = soup.find("html")
    body_tag = soup.find("body")
    if isinstance(html_tag, Tag) and is_hidden_element(html_tag):
        html_tag.clear()
        return
    if isinstance(body_tag, Tag) and is_hidden_element(body_tag):
        body_tag.clear()
    for tag in list(soup.find_all(True)):
        if not isinstance(tag, Tag) or getattr(tag, "decomposed", False):
            continue
        if tag.name in ("html", "body", "head"):
            continue
        if is_hidden_element(tag):
            tag.decompose()
            continue

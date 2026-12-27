"""HTML to clean, LLM-ready Markdown conversion."""

from __future__ import annotations

import logging
import re

import markdownify
import trafilatura
from bs4 import BeautifulSoup, Comment, Tag

from .errors import ContentExtractionError, UpstreamTooLargeError
from .extractor import is_hidden_element, sanitize_extracted_text
from .prompt_guard import detect_prompt_injection
from .html_utils import extract_title, make_soup

MAX_PARSE_HTML_BYTES = 1_500_000
MAX_MARKDOWN_OUTPUT_BYTES = 500_000


def _truncate_markdown(value: str, max_bytes: int = MAX_MARKDOWN_OUTPUT_BYTES) -> str:
    encoded = value.encode("utf-8", errors="ignore")
    if len(encoded) <= max_bytes:
        return value
    return encoded[:max_bytes].decode("utf-8", errors="ignore")

logger = logging.getLogger(__name__)

_REMOVE_TAGS = (
    "script",
    "style",
    "noscript",
    "svg",
    "canvas",
    "template",
    "iframe",
    "form",
    "button",
    "input",
    "select",
    "textarea",
    "dialog",
    "object",
    "embed",
    "video",
    "audio",
    "map",
    "area",
    "source",
    "track",
    "img",
    "picture",
)
_REMOVE_ROLES = frozenset(
    {
        "navigation",
        "banner",
        "contentinfo",
        "complementary",
        "search",
        "dialog",
        "alertdialog",
        "menu",
        "menubar",
        "toolbar",
        "tablist",
    }
)
_BOILERPLATE_EXACT = frozenset(
    {
        "ad",
        "ads",
        "advert",
        "advertisement",
        "advertising",
        "adsbygoogle",
        "sponsor",
        "sponsored",
        "promo",
        "promotion",
        "cookie",
        "cookies",
        "consent",
        "gdpr",
        "menu",
        "menus",
        "navbar",
        "nav",
        "navigation",
        "breadcrumb",
        "breadcrumbs",
        "sidebar",
        "footer",
        "header",
        "masthead",
        "site-header",
        "site-footer",
        "popup",
        "modal",
        "overlay",
        "subscribe",
        "subscription",
        "newsletter",
        "signup",
        "social",
        "share",
        "sharing",
        "related",
        "recommended",
        "comments",
        "comment",
        "widget",
        "widgets",
        "skip-link",
        "sr-only",
        "screen-reader-text",
        "hidden",
    }
)
_BOILERPLATE_PREFIXES = (
    "ad-",
    "ads-",
    "advert",
    "sponsor",
    "promo",
    "cookie",
    "consent",
    "gdpr",
    "newsletter",
    "social-",
    "share-",
    "sharing-",
    "related-",
    "recommended-",
    "sidebar-",
    "footer-",
    "site-footer",
    "site-header",
    "global-header",
    "global-footer",
    "page-footer",
    "masthead",
    "breadcrumb",
    "subscribe",
    "popup",
    "modal",
    "comments-",
    "comment-form",
    "skip-link",
    "sr-only",
    "menu-",
    "nav-",
    "main-menu",
    "primary-menu",
    "widget-",
    "hidden-",
)
_LINK_URL_RE = re.compile(r"!?\[([^\]]*)\]\([^)]*\)")
_BARE_URL_RE = re.compile(r"https?://\S+")
_WORD_RE = re.compile(r"\b[\w'-]+\b", re.UNICODE)


def count_words(markdown_text: str) -> int:
    """Count words in Markdown, ignoring link targets and bare URLs."""
    text = _LINK_URL_RE.sub(r"\1", markdown_text)
    text = _BARE_URL_RE.sub(" ", text)
    return len(_WORD_RE.findall(text))


def normalize_markdown(markdown_text: str) -> str:
    """Normalize line endings, trailing spaces and excessive blank lines."""
    text = markdown_text.replace("\r\n", "\n").replace("\r", "\n").replace("\xa0", " ")
    lines = [line.rstrip() for line in text.split("\n")]
    text = "\n".join(lines)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


def _class_id_tokens(tag: Tag) -> list[str]:
    tokens: list[str] = []
    classes = tag.get("class")
    if isinstance(classes, str):
        tokens.extend(part.lower() for part in classes.split())
    elif isinstance(classes, list):
        tokens.extend(str(part).lower() for part in classes if str(part).strip())
    element_id = tag.get("id")
    if isinstance(element_id, str) and element_id.strip():
        tokens.append(element_id.strip().lower())
    return tokens


def _is_boilerplate_token(token: str) -> bool:
    return token in _BOILERPLATE_EXACT or token.startswith(_BOILERPLATE_PREFIXES)


def _clean_document(soup: BeautifulSoup) -> None:
    """Remove scripts, navigation, ads, cookie banners and other boilerplate in place."""
    for comment in soup.find_all(string=lambda text: isinstance(text, Comment)):
        comment.extract()

    # Hidden page-level roots must not leak their subtree into extracted Markdown.
    html_tag = soup.find("html")
    body_tag = soup.find("body")
    if isinstance(html_tag, Tag) and is_hidden_element(html_tag):
        html_tag.clear()
        return
    if isinstance(body_tag, Tag) and is_hidden_element(body_tag):
        body_tag.clear()

    for tag in list(soup.find_all(_REMOVE_TAGS)):
        tag.decompose()

    for tag in list(soup.find_all(["nav", "aside"])):
        tag.decompose()

    # Remove site-level headers and footers, but keep <header> inside an article (it often holds the H1).
    for tag in list(soup.find_all(["header", "footer"])):
        if getattr(tag, "decomposed", False):
            continue
        if tag.find_parent(["article", "main"]) is None:
            tag.decompose()

    for tag in list(soup.find_all(True)):
        if tag.decomposed or tag.name in ("html", "body", "head"):
            continue
        if getattr(tag, "attrs", None) is None:
            continue
        role = str(tag.get("role", "")).lower().strip()
        if role in _REMOVE_ROLES or is_hidden_element(tag):
            tag.decompose()
            continue
        if any(_is_boilerplate_token(token) for token in _class_id_tokens(tag)):
            tag.decompose()
            continue
        # Strip scripts and tracking attributes; neutralize unsafe link targets.
        for attribute in [name for name in tag.attrs if str(name).lower().startswith("on")]:
            del tag.attrs[attribute]
        if tag.name == "a" and tag.has_attr("href"):
            href = str(tag.get("href", "")).strip().lower()
            if href.startswith(("javascript:", "data:", "vbscript:")):
                del tag["href"]

    # Remove odd inline styles left on text elements.
    for tag in list(soup.find_all(style=True)):
        del tag["style"]


def _trafilatura_markdown(html: str, url: str) -> str | None:
    try:
        output = trafilatura.extract(
            html,
            url=url,
            output_format="markdown",
            include_comments=False,
            include_tables=True,
            include_images=False,
            include_links=True,
            include_formatting=True,
            deduplicate=False,
            favor_recall=False,
            favor_precision=False,
        )
    except Exception:
        logger.warning("trafilatura extraction failed; using BeautifulSoup + markdownify fallback.", exc_info=True)
        return None
    if not isinstance(output, str):
        return None
    normalized = normalize_markdown(output)
    return normalized or None


def _fallback_markdown(soup: BeautifulSoup) -> str | None:
    candidates: list[Tag] = []
    for finder in (
        lambda: soup.find("article"),
        lambda: soup.find("main"),
        lambda: soup.find(attrs={"role": "main"}),
        lambda: soup.body,
    ):
        candidate = finder()
        if isinstance(candidate, Tag) and candidate not in candidates:
            candidates.append(candidate)
    for candidate in candidates:
        try:
            converted = markdownify.markdownify(str(candidate), heading_style="ATX", bullets="-")
        except Exception:
            logger.warning("markdownify fallback failed on a candidate.", exc_info=True)
            continue
        normalized = normalize_markdown(converted)
        if normalized:
            return normalized
    return None


def extract_clean_markdown(html: str, url: str) -> dict[str, object]:
    """Return title, clean Markdown and word count for an HTML document."""
    if not html or not html.strip():
        raise ContentExtractionError("The page contains no content that can be extracted.")
    if len(html.encode("utf-8", errors="ignore")) > MAX_PARSE_HTML_BYTES:
        raise UpstreamTooLargeError(
            f"The page exceeds the {MAX_PARSE_HTML_BYTES} byte parsing limit."
        )

    soup = make_soup(html)
    title = extract_title(soup)
    _clean_document(soup)

    markdown = _trafilatura_markdown(str(soup), url)
    if not markdown:
        markdown = _fallback_markdown(soup)
    if not markdown:
        raise ContentExtractionError("No readable content could be extracted from the page.")
    findings = detect_prompt_injection(f"{title or ''}\n{markdown}")
    markdown = sanitize_extracted_text(markdown)
    markdown = _truncate_markdown(markdown)
    if not markdown.strip():
        raise ContentExtractionError("No readable content could be extracted from the page.")
    clean_title = sanitize_extracted_text(title) if title else None

    return {
        "title": clean_title,
        "markdown": markdown,
        "word_count": count_words(markdown),
        "prompt_injection_findings": findings,
    }

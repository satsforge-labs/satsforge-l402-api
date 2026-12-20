"""Small HTML helpers shared by the extraction services."""

from __future__ import annotations

import re

from bs4 import BeautifulSoup, Tag

_WHITESPACE_RE = re.compile(r"\s+")


def normalize_whitespace(value: str | None) -> str:
    """Collapse all whitespace runs to single spaces and strip the ends."""
    if not value:
        return ""
    return _WHITESPACE_RE.sub(" ", value).strip()


def make_soup(html: str) -> BeautifulSoup:
    """Parse HTML with lxml, falling back to the standard library parser."""
    try:
        return BeautifulSoup(html, "lxml")
    except Exception:  # pragma: no cover - lxml is installed with trafilatura
        return BeautifulSoup(html, "html.parser")


def _meta_content(soup: BeautifulSoup, key: str) -> str:
    pattern = re.compile(rf"^{re.escape(key)}$", re.IGNORECASE)
    for attribute in ("property", "name"):
        tag = soup.find("meta", attrs={attribute: pattern})
        if isinstance(tag, Tag):
            content = normalize_whitespace(str(tag.get("content", "")))
            if content:
                return content
    return ""


def extract_title(soup: BeautifulSoup) -> str | None:
    """Return the page title from <title>, og:title or the first <h1>."""
    title_tag = soup.find("title")
    if isinstance(title_tag, Tag):
        title = normalize_whitespace(title_tag.get_text(" ", strip=True))
        if title:
            return title

    og_title = _meta_content(soup, "og:title")
    if og_title:
        return og_title

    heading = soup.find("h1")
    if isinstance(heading, Tag):
        title = normalize_whitespace(heading.get_text(" ", strip=True))
        if title:
            return title
    return None

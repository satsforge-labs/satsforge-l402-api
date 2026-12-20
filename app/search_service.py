"""SSRF-safe live web search for POST /v1/web-search.

The service queries a DuckDuckGo HTML endpoint through the existing SafeFetcher
(pinned DNS, redirect-by-redirect validation, size and time limits) and parses
the result page with BeautifulSoup. Every result URL is validated with the same
URL policy; private, loopback or non-http(s) links are dropped.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

from .errors import AppError, SearchError
from .html_utils import make_soup, normalize_whitespace
from .security import parse_and_validate_url

SEARCH_BACKENDS: dict[str, str] = {
    "duckduckgo_html": "https://html.duckduckgo.com/html/",
    "duckduckgo_lite": "https://lite.duckduckgo.com/lite/",
}
MAX_TITLE_LENGTH = 300
MAX_SNIPPET_LENGTH = 500


@dataclass(frozen=True)
class SearchHit:
    title: str
    url: str
    snippet: str
    rank: int


def resolve_result_url(href: str) -> str | None:
    """Decode a DuckDuckGo redirect link and validate the target URL."""
    raw = (href or "").strip()
    if not raw:
        return None
    if raw.startswith("//"):
        raw = "https:" + raw
    try:
        parts = urlsplit(raw)
    except ValueError:
        return None
    host = (parts.hostname or "").lower()
    if host == "duckduckgo.com" or host.endswith(".duckduckgo.com"):
        target = parse_qs(parts.query).get("uddg")
        if not target:
            return None
        raw = target[0]
    try:
        normalized = parse_and_validate_url(raw)
    except AppError:
        return None
    return normalized.normalized


def _clean_text(value: str, limit: int) -> str:
    text = normalize_whitespace(value)
    return text[:limit]


def _append_hit(
    hits: list[SearchHit],
    seen: set[str],
    title: str,
    href: str,
    snippet: str,
    max_results: int,
) -> None:
    if len(hits) >= max_results:
        return
    url = resolve_result_url(href)
    if not url or not normalize_whitespace(title):
        return
    if url in seen:
        return
    seen.add(url)
    hits.append(
        SearchHit(
            title=_clean_text(title, MAX_TITLE_LENGTH),
            url=url,
            snippet=_clean_text(snippet, MAX_SNIPPET_LENGTH),
            rank=len(hits) + 1,
        )
    )


def parse_html_results(html: str, max_results: int) -> tuple[list[SearchHit], bool]:
    """Parse the DuckDuckGo HTML result page. Returns (hits, page_recognized)."""
    soup = make_soup(html)
    hits: list[SearchHit] = []
    seen: set[str] = set()
    blocks = soup.select("div.result")
    recognized = bool(blocks)
    for block in blocks:
        if len(hits) >= max_results:
            break
        classes = block.get("class") or []
        if any("result--ad" in str(token) for token in classes):
            continue
        anchor = block.select_one("a.result__a")
        if anchor is None:
            continue
        snippet_el = block.select_one(".result__snippet")
        snippet = snippet_el.get_text(" ", strip=True) if snippet_el is not None else ""
        _append_hit(
            hits,
            seen,
            anchor.get_text(" ", strip=True),
            str(anchor.get("href", "")),
            snippet,
            max_results,
        )
    if not recognized:
        text = soup.get_text(" ", strip=True).lower()
        if "no results" in text:
            recognized = True
    return hits, recognized


def parse_lite_results(html: str, max_results: int) -> tuple[list[SearchHit], bool]:
    """Parse the DuckDuckGo Lite result page. Returns (hits, page_recognized)."""
    soup = make_soup(html)
    hits: list[SearchHit] = []
    seen: set[str] = set()
    anchors = soup.select("a.result-link")
    recognized = bool(anchors)
    for anchor in anchors:
        if len(hits) >= max_results:
            break
        snippet = ""
        row = anchor.find_parent("tr")
        if row is not None:
            next_row = row.find_next_sibling("tr")
            if next_row is not None:
                cell = next_row.select_one("td.result-snippet") or next_row.find("td")
                if cell is not None:
                    snippet = cell.get_text(" ", strip=True)
        _append_hit(
            hits,
            seen,
            anchor.get_text(" ", strip=True),
            str(anchor.get("href", "")),
            snippet,
            max_results,
        )
    if not recognized:
        text = soup.get_text(" ", strip=True).lower()
        if "no results" in text:
            recognized = True
    return hits, recognized


class WebSearchService:
    """Query DuckDuckGo through the SSRF-safe fetcher and return ranked hits.

    The configured backend is tried first. If its result page is not recognized (for
    example a bot challenge or an HTML change), the other DuckDuckGo endpoint is tried
    before the call fails. Network errors and timeouts are never retried here.
    """

    def __init__(self, fetcher: Any, *, backend: str = "duckduckgo_lite") -> None:
        if backend not in SEARCH_BACKENDS:
            raise ValueError(f"Unsupported search backend: {backend!r}")
        self._fetcher = fetcher
        self._backend = backend

    @property
    def backend(self) -> str:
        return self._backend

    def _backend_order(self) -> tuple[str, ...]:
        return (self._backend, *(name for name in SEARCH_BACKENDS if name != self._backend))

    async def search_with_backend(self, query: str, max_results: int = 5) -> tuple[list[SearchHit], str]:
        """Return (hits, backend_used). Raises SearchError if no backend page is recognized."""
        for backend in self._backend_order():
            search_url = f"{SEARCH_BACKENDS[backend]}?{urlencode({'q': query})}"
            page = await self._fetcher.fetch(search_url, require_html=True)
            html = page.text if isinstance(page.text, str) else ""
            if backend == "duckduckgo_lite":
                hits, recognized = parse_lite_results(html, max_results)
            else:
                hits, recognized = parse_html_results(html, max_results)
            if recognized:
                return hits, backend
        raise SearchError("The search backend returned an unexpected response.")

    async def search(self, query: str, max_results: int = 5) -> list[SearchHit]:
        hits, _backend = await self.search_with_backend(query, max_results)
        return hits

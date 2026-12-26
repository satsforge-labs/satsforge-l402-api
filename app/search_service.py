"""SSRF-safe multi-provider live web search for POST /v1/web-search.

Provider order in ``auto`` mode:
1. Tavily Search API (``TAVILY_API_KEY``), through the DNS-pinned SafeFetcher.
2. Brave Search API (``BRAVE_SEARCH_API_KEY`` or ``BRAVE_API_KEY``), through the DNS-pinned SafeFetcher.
3. DuckDuckGo Lite, then DuckDuckGo HTML, through the same SafeFetcher.

Free-tier calls pass ``allow_paid_providers=False``: ``auto`` mode then skips Tavily
and Brave and queries only DuckDuckGo Lite and DuckDuckGo HTML. Paid calls keep the
full provider order.

The explicit backends ``duckduckgo_lite`` and ``duckduckgo_html`` keep their old
behaviour: the configured endpoint is tried first and the other DuckDuckGo endpoint
is tried when the page is not recognized (for example a bot challenge). Result titles
and snippets are sanitized for prompt-injection delimiters and hidden Unicode before
they are truncated.

Every result URL from every provider is validated with the shared URL policy;
private, loopback, link-local or non-http(s) links are dropped. API keys are only
sent in outbound request headers/bodies and never logged or returned.
"""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

from .bounded_json import BoundedJSONError, loads_bounded
from .errors import AppError, SearchError
from .extractor import sanitize_extracted_text
from .html_utils import make_soup, normalize_whitespace
from .offload import make_executor, run_bounded
from .security import parse_and_validate_url

SEARCH_BACKENDS: dict[str, str] = {
    "duckduckgo_lite": "https://lite.duckduckgo.com/lite/",
    "duckduckgo_html": "https://html.duckduckgo.com/html/",
}
# DuckDuckGo answers plain GET requests for non-browser clients with a 202 anomaly
# page. Browser-style form POSTs with matching headers return normal result HTML.
SEARCH_BROWSER_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
SEARCH_BROWSER_ACCEPT = (
    "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"
)
SEARCH_BROWSER_ACCEPT_LANGUAGE = "en-US,en;q=0.9"
SEARCH_BROWSER_FORM = {"kl": "us-en", "b": ""}
BRAVE_SEARCH_URL = "https://api.search.brave.com/res/v1/web/search"
TAVILY_SEARCH_URL = "https://api.tavily.com/search"
DUCKDUCKGO_ORDER = ("duckduckgo_lite", "duckduckgo_html")
MAX_TITLE_LENGTH = 300
MAX_SNIPPET_LENGTH = 500
SEARCH_HTML_PARSE_TIMEOUT_SECONDS = 2.0
_SEARCH_HTML_PARSE_EXECUTOR = make_executor(2, "l402-search-parse")

# Markers found on DuckDuckGo CAPTCHA / bot-challenge interstitials and block pages.
_BOT_CHALLENGE_MARKERS: tuple[str, ...] = (
    "unfortunately, bots use duckduckgo too",
    "bots use duckduckgo",
    "complete the following challenge",
    "anomaly modal",
    "captcha",
    "unusual traffic",
    "verify you are human",
    "are you a robot",
    "challenge-form",
    "too many requests",
    "access denied",
)


@dataclass(frozen=True)
class SearchHit:
    title: str
    url: str
    snippet: str
    rank: int


class _ProviderError(Exception):
    """Internal provider failure. Messages never contain API keys or response bodies."""

    def __init__(self, message: str, *, challenge: bool = False) -> None:
        super().__init__(message)
        self.challenge = challenge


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


def _is_bot_challenge_html(html: str) -> bool:
    text = (html or "").lower()
    return any(marker in text for marker in _BOT_CHALLENGE_MARKERS)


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
    safe_title = sanitize_extracted_text(title)
    if not url or not normalize_whitespace(safe_title):
        return
    if url in seen:
        return
    seen.add(url)
    hits.append(
        SearchHit(
            title=_clean_text(safe_title, MAX_TITLE_LENGTH),
            url=url,
            snippet=_clean_text(sanitize_extracted_text(snippet), MAX_SNIPPET_LENGTH),
            rank=len(hits) + 1,
        )
    )


def parse_html_results(html: str, max_results: int) -> tuple[list[SearchHit], bool]:
    """Parse the DuckDuckGo HTML result page. Returns (hits, page_recognized)."""
    soup = make_soup(html)
    hits: list[SearchHit] = []
    seen: set[str] = set()
    blocks = soup.select("div.result, div.web-result, article.result")
    recognized = bool(blocks) or soup.select_one(".no-results") is not None
    for block in blocks:
        if len(hits) >= max_results:
            break
        classes = block.get("class") or []
        if any("result--ad" in str(token) for token in classes):
            continue
        anchor = block.select_one("a.result__a, h2.result__title a, a.result__url")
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
        if _is_bot_challenge_html(html):
            return [], False
        text = soup.get_text(" ", strip=True).lower()
        if "no results" in text:
            recognized = True
    return hits, recognized


def parse_lite_results(html: str, max_results: int) -> tuple[list[SearchHit], bool]:
    """Parse the DuckDuckGo Lite result page. Returns (hits, page_recognized)."""
    soup = make_soup(html)
    hits: list[SearchHit] = []
    seen: set[str] = set()
    anchors = soup.select("a.result-link, td.result-link a")
    recognized = bool(anchors) or soup.select_one(".no-results") is not None
    for anchor in anchors:
        if len(hits) >= max_results:
            break
        snippet = ""
        row = anchor.find_parent("tr")
        if row is not None:
            sibling = row.find_next_sibling("tr")
            while sibling is not None and snippet == "":
                cell = sibling.select_one("td.result-snippet") or sibling.find("td")
                if cell is not None:
                    text = cell.get_text(" ", strip=True)
                    if sibling.select_one("td.result-snippet") is not None:
                        snippet = text
                        break
                    if text and sibling.select_one("a.result-link") is None:
                        snippet = text
                        break
                sibling = sibling.find_next_sibling("tr")
        _append_hit(
            hits,
            seen,
            anchor.get_text(" ", strip=True),
            str(anchor.get("href", "")),
            snippet,
            max_results,
        )
    if not recognized:
        if _is_bot_challenge_html(html):
            return [], False
        text = soup.get_text(" ", strip=True).lower()
        if "no results" in text:
            recognized = True
    return hits, recognized


def _parse_duckduckgo_page(
    backend: str, html: str, max_results: int
) -> tuple[list[SearchHit], bool, bool]:
    if backend == "duckduckgo_lite":
        hits, recognized = parse_lite_results(html, max_results)
    else:
        hits, recognized = parse_html_results(html, max_results)
    challenge = not recognized and _is_bot_challenge_html(html)
    return hits, recognized, challenge


def parse_brave_results(payload: Any, max_results: int) -> tuple[list[SearchHit], bool]:
    """Parse a Brave Web Search API JSON response. Returns (hits, recognized)."""
    if not isinstance(payload, dict):
        return [], False
    web = payload.get("web")
    if not isinstance(web, dict):
        return [], False
    results = web.get("results")
    if not isinstance(results, list):
        return [], False
    hits: list[SearchHit] = []
    seen: set[str] = set()
    for item in results:
        if len(hits) >= max_results:
            break
        if not isinstance(item, dict):
            continue
        title = item.get("title")
        url = item.get("url")
        description = item.get("description", item.get("snippet", ""))
        if not isinstance(title, str) or not isinstance(url, str):
            continue
        snippet = description if isinstance(description, str) else ""
        _append_hit(hits, seen, title, url, snippet, max_results)
    return hits, True


def parse_tavily_results(payload: Any, max_results: int) -> tuple[list[SearchHit], bool]:
    """Parse a Tavily Search API JSON response. Returns (hits, recognized)."""
    if not isinstance(payload, dict):
        return [], False
    results = payload.get("results")
    if not isinstance(results, list):
        return [], False
    hits: list[SearchHit] = []
    seen: set[str] = set()
    for item in results:
        if len(hits) >= max_results:
            break
        if not isinstance(item, dict):
            continue
        title = item.get("title")
        url = item.get("url")
        content = item.get("content", item.get("snippet", ""))
        if not isinstance(title, str) or not isinstance(url, str):
            continue
        snippet = content if isinstance(content, str) else ""
        _append_hit(hits, seen, title, url, snippet, max_results)
    return hits, True


class WebSearchService:
    """Run a live web search with automatic provider fallback.

    In ``auto`` mode Tavily is used when its key is configured, then Brave when its
    key is configured, then DuckDuckGo Lite and DuckDuckGo HTML. An upstream HTTP
    429/5xx, a network error/timeout or an unusable response from one provider falls
    through to the next provider. Explicit DuckDuckGo backends keep the old
    configured-endpoint-first behaviour.
    """

    def __init__(
        self,
        fetcher: Any,
        *,
        backend: str = "auto",
        brave_api_key: str = "",
        tavily_api_key: str = "",
    ) -> None:
        if backend not in ("auto", *SEARCH_BACKENDS):
            raise ValueError(f"Unsupported search backend: {backend!r}")
        self._fetcher = fetcher
        self._backend = backend
        self._brave_api_key = (brave_api_key or "").strip()
        self._tavily_api_key = (tavily_api_key or "").strip()

    @property
    def backend(self) -> str:
        return self._backend

    def _duckduckgo_order(self) -> tuple[str, ...]:
        if self._backend != "auto":
            return (self._backend, *(name for name in DUCKDUCKGO_ORDER if name != self._backend))
        return DUCKDUCKGO_ORDER

    def _auto_providers(self, allow_paid_providers: bool = True) -> tuple[str, ...]:
        providers: list[str] = []
        if allow_paid_providers:
            if self._tavily_api_key:
                providers.append("tavily")
            if self._brave_api_key:
                providers.append("brave")
        providers.extend(DUCKDUCKGO_ORDER)
        return tuple(providers)

    async def _request_provider_json(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        payload: dict[str, Any] | None = None,
    ) -> Any:
        request_json = getattr(self._fetcher, "request_json", None)
        if not callable(request_json):
            raise _ProviderError("The search provider client is not available.")
        try:
            raw = await request_json(method, url, headers=headers, payload=payload)
        except (AppError, asyncio.TimeoutError) as exc:
            raise _ProviderError("The search provider request failed.") from exc
        status = int(getattr(raw, "status", 0))
        if status != 200:
            raise _ProviderError(f"The search provider returned HTTP {status}.")
        body = getattr(raw, "body", b"")
        if isinstance(body, bytes):
            text = body.decode("utf-8", errors="replace")
        elif isinstance(body, str):
            text = body
        else:
            text = ""
        if isinstance(body, (bytes, bytearray)) and len(body) > 1_500_000:
            raise _ProviderError("The search provider response is too large.")
        try:
            return loads_bounded(text, max_bytes=1_500_000, max_depth=32)
        except (BoundedJSONError, ValueError) as exc:
            raise _ProviderError("The search provider returned invalid JSON.") from exc

    async def _search_brave(self, query: str, max_results: int) -> tuple[list[SearchHit], str]:
        params = urlencode({"q": query, "count": str(max(1, min(int(max_results), 20)))})
        payload = await self._request_provider_json(
            "GET",
            f"{BRAVE_SEARCH_URL}?{params}",
            headers={
                "Accept": "application/json",
                "X-Subscription-Token": self._brave_api_key,
            },
        )
        hits, recognized = parse_brave_results(payload, max_results)
        if not recognized:
            raise _ProviderError("The Brave search provider returned an unexpected response.")
        return hits, "brave"

    async def _search_tavily(self, query: str, max_results: int) -> tuple[list[SearchHit], str]:
        payload = await self._request_provider_json(
            "POST",
            TAVILY_SEARCH_URL,
            headers={
                "Accept": "application/json",
                "Authorization": f"Bearer {self._tavily_api_key}",
            },
            payload={
                "api_key": self._tavily_api_key,
                "query": query,
                "max_results": int(max_results),
                "search_depth": "basic",
            },
        )
        hits, recognized = parse_tavily_results(payload, max_results)
        if not recognized:
            raise _ProviderError("The Tavily search provider returned an unexpected response.")
        return hits, "tavily"

    def _browser_headers(self, backend: str) -> dict[str, str]:
        host = urlsplit(SEARCH_BACKENDS[backend]).netloc
        return {
            "User-Agent": SEARCH_BROWSER_USER_AGENT,
            "Accept": SEARCH_BROWSER_ACCEPT,
            "Accept-Language": SEARCH_BROWSER_ACCEPT_LANGUAGE,
            "Origin": f"https://{host}",
            "Referer": f"https://{host}/",
            "Sec-Fetch-Dest": "document",
            "Sec-Fetch-Mode": "navigate",
            "Sec-Fetch-Site": "same-origin",
            "Sec-Fetch-User": "?1",
            "Upgrade-Insecure-Requests": "1",
        }

    async def _search_duckduckgo_once(
        self, backend: str, query: str, max_results: int
    ) -> tuple[list[SearchHit], str]:
        search_url = SEARCH_BACKENDS[backend]
        fetch_form = getattr(self._fetcher, "fetch_form", None)
        if callable(fetch_form):
            page = await fetch_form(
                search_url,
                {"q": query, **SEARCH_BROWSER_FORM},
                headers=self._browser_headers(backend),
                require_html=True,
            )
        else:
            legacy_url = f"{search_url}?{urlencode({'q': query})}"
            page = await self._fetcher.fetch(legacy_url, require_html=True)
        html = page.text if isinstance(page.text, str) else ""
        status_code = int(getattr(page, "status_code", 200))
        if status_code == 202:
            raise _ProviderError("The search provider returned a bot challenge.", challenge=True)
        if status_code != 200:
            raise _ProviderError("The search provider blocked the request.")
        try:
            hits, recognized, challenge = await run_bounded(
                _SEARCH_HTML_PARSE_EXECUTOR,
                SEARCH_HTML_PARSE_TIMEOUT_SECONDS,
                _parse_duckduckgo_page,
                backend,
                html,
                max_results,
            )
        except TimeoutError as exc:
            raise _ProviderError("The search provider response took too long to parse.") from exc
        if not recognized:
            if challenge:
                raise _ProviderError("The search provider returned a bot challenge.", challenge=True)
            raise _ProviderError("The search provider returned an unexpected response.")
        return hits, backend

    async def _search_auto(
        self, query: str, max_results: int, allow_paid_providers: bool = True
    ) -> tuple[list[SearchHit], str]:
        saw_challenge = False
        for provider in self._auto_providers(allow_paid_providers=allow_paid_providers):
            try:
                if provider == "brave":
                    return await self._search_brave(query, max_results)
                if provider == "tavily":
                    return await self._search_tavily(query, max_results)
                return await self._search_duckduckgo_once(provider, query, max_results)
            except _ProviderError as exc:
                saw_challenge = saw_challenge or exc.challenge
                continue
            except AppError:
                continue
        if saw_challenge:
            raise SearchError("The search provider blocked the request or returned a bot challenge.")
        raise SearchError("The search providers are unavailable or returned an unexpected response.")

    async def search_with_backend(
        self, query: str, max_results: int = 5, *, allow_paid_providers: bool = True
    ) -> tuple[list[SearchHit], str]:
        """Return (hits, backend_used). Raises SearchError if no provider produced results.

        Free-tier calls pass allow_paid_providers=False so auto mode queries only
        DuckDuckGo Lite and DuckDuckGo HTML and keeps paid Tavily/Brave credits for
        paid calls.
        """
        if self._backend == "auto":
            return await self._search_auto(
                query, max_results, allow_paid_providers=allow_paid_providers
            )

        saw_challenge = False
        for backend in self._duckduckgo_order():
            # Network errors and timeouts from the SSRF-safe fetcher propagate unchanged for
            # an explicitly configured DuckDuckGo backend (existing behaviour).
            try:
                return await self._search_duckduckgo_once(backend, query, max_results)
            except _ProviderError as exc:
                saw_challenge = saw_challenge or exc.challenge
                continue
        if saw_challenge:
            raise SearchError("The search provider blocked the request or returned a bot challenge.")
        raise SearchError("The search backend returned an unexpected response.")

    async def search(self, query: str, max_results: int = 5) -> list[SearchHit]:
        hits, _backend = await self.search_with_backend(query, max_results)
        return hits

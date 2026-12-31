"""Same-origin crawl helpers and bounded, XXE-safe XML parsing.

Pure standard-library helpers shared by the v1.2.3 site generation and
documentation mapping endpoints. No network or file access happens here.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urljoin, urlsplit
from xml.parsers import expat

from bs4 import BeautifulSoup

from .errors import FetchError
from .html_utils import extract_title, normalize_whitespace
from .extractor import sanitize_extracted_text
from .markdown_service import MAX_PARSE_HTML_BYTES
from .security import parse_and_validate_url

SITEMAP_MAX_BYTES = 256 * 1024
SITEMAP_MAX_URLS = 500
SITEMAP_MAX_URL_LENGTH = 2048
SITEMAP_MAX_XML_DEPTH = 64
SITEMAP_MAX_XML_NODES = 20_000
MAX_DISCOVERED_LINKS = 80

_ASSET_EXTENSIONS = (
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".bmp", ".avif",
    ".css", ".js", ".mjs", ".map", ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".mp4", ".webm", ".mp3", ".wav", ".ogg", ".mov", ".avi",
    ".zip", ".gz", ".tgz", ".tar", ".rar", ".7z", ".exe", ".msi", ".dmg",
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
)
_SKIP_SCHEMES = ("mailto:", "tel:", "javascript:", "data:", "blob:", "file:", "ftp:")


def origin_tuple(value: str) -> tuple[str, str, int]:
    """Return the normalized (scheme, hostname, port) tuple for a URL."""
    parts = urlsplit(value)
    scheme = str(parts.scheme or "").lower()
    host = str(parts.hostname or "").lower().rstrip(".")
    port = parts.port
    if port is None:
        port = 443 if scheme == "https" else 80
    return scheme, host, int(port)


def origin_base(value: str) -> str:
    """Return scheme://netloc without credentials, path or trailing slash."""
    parts = urlsplit(value)
    scheme = str(parts.scheme or "").lower()
    host = str(parts.hostname or "").lower().rstrip(".")
    port = parts.port
    if not scheme or not host:
        return ""
    default_port = 443 if scheme == "https" else 80
    netloc = f"[{host}]" if ":" in host else host
    if port is not None and port != default_port:
        netloc = f"{netloc}:{port}"
    return f"{scheme}://{netloc}"


def same_origin_url(value: str, origin: str) -> bool:
    """Return True when value parses to the exact same origin (scheme/host/port)."""
    try:
        return origin_tuple(value) == origin_tuple(origin)
    except ValueError:
        return False


def sanitize_page_url(value: str, *, origin: str, base_url: str) -> str | None:
    """Resolve an href, drop fragments and require same origin, keeping queries."""
    raw = str(value or "").strip()
    if not raw or raw.startswith("#") or raw.lower().startswith(_SKIP_SCHEMES):
        return None
    try:
        absolute = urljoin(base_url, raw)
    except ValueError:
        return None
    if len(absolute) > 2048:
        return None
    parts = urlsplit(absolute)
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        return None
    if parts.username is not None or parts.password is not None:
        return None
    cleaned = absolute.split("#", 1)[0]
    cleaned_parts = urlsplit(cleaned)
    if cleaned_parts.scheme.lower() not in ("http", "https") or not cleaned_parts.hostname:
        return None
    if not same_origin_url(cleaned, origin):
        return None
    if any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        return None
    try:
        validated = parse_and_validate_url(cleaned)
    except Exception:
        return None
    normalized = validated.normalized
    if not same_origin_url(normalized, origin):
        return None
    return normalized


def is_document_url(url: str) -> bool:
    """Return False for obvious binary, asset, script and stylesheet URLs."""
    path = (urlsplit(url).path or "").lower()
    return not path.endswith(_ASSET_EXTENSIONS)


def discover_internal_links(
    html: str,
    base_url: str,
    origin: str,
    *,
    limit: int = MAX_DISCOVERED_LINKS,
    documents_only: bool = True,
) -> list[str]:
    """Collect deterministic, deduplicated same-origin links from HTML.

    Links inside navigation/header landmarks are placed first, followed by
    remaining anchors in document order. The result is pure data; no fetch is
    attempted for any URL until the caller validates it again.
    """
    if not isinstance(html, str) or not html:
        return []
    if len(html.encode("utf-8", errors="ignore")) > MAX_PARSE_HTML_BYTES:
        return []
    try:
        soup = BeautifulSoup(html, "html.parser")
    except Exception:
        return []
    priority: list[str] = []
    regular: list[str] = []
    seen: set[str] = set()
    anchors = soup.find_all("a", href=True)
    for anchor in anchors[:2_000]:
        href = anchor.get("href")
        if not isinstance(href, str):
            continue
        cleaned = sanitize_page_url(href, origin=origin, base_url=base_url)
        if not cleaned or cleaned in seen:
            continue
        if documents_only and not is_document_url(cleaned):
            continue
        seen.add(cleaned)
        in_navigation = False
        try:
            in_navigation = anchor.find_parent(["nav", "header"]) is not None
        except Exception:
            in_navigation = False
        if in_navigation:
            priority.append(cleaned)
        else:
            regular.append(cleaned)
        if len(priority) + len(regular) >= max(1, int(limit)):
            break
    combined = priority + regular
    return combined[: max(1, int(limit))]


def fetch_error(details: dict[str, Any] | None = None) -> FetchError:
    """Build a FetchError with the same-origin reason shape used by SafeFetcher."""
    info = {"reason": "cross_origin_redirect"}
    if details:
        info.update(details)
    return FetchError("The upstream fetch violated the same-origin policy.", details=info)


async def fetch_same_origin_page(
    fetcher: Any,
    url: str,
    *,
    origin: str,
    require_html: bool = True,
) -> Any:
    """Fetch one URL with same-origin enforcement before egress and after redirects.

    Production SafeFetcher exposes ``fetch_same_origin``. Lightweight test
    fetchers without that method are still fenced by an explicit final-URL
    origin check, so a cross-origin redirect can never be accepted.
    """
    validated = parse_and_validate_url(url)
    if not same_origin_url(validated.normalized, origin):
        raise fetch_error()
    same_origin = getattr(fetcher, "fetch_same_origin", None)
    if callable(same_origin):
        page = await same_origin(url, origin=origin, require_html=require_html)
    else:
        page = await fetcher.fetch(url, require_html=require_html)
    final_url = str(getattr(page, "url", "") or url)
    if not same_origin_url(final_url, origin):
        raise fetch_error()
    return page


def extract_page_meta(html: str, base_url: str) -> dict[str, str]:
    """Extract a bounded, sanitized title/description/summary from HTML."""
    title = ""
    description = ""
    summary = ""
    if not isinstance(html, str) or not html:
        return {"title": base_url, "description": "", "summary": ""}
    try:
        title = extract_title(html) or ""
    except Exception:
        title = ""
    if not isinstance(title, str):
        title = ""
    try:
        soup = BeautifulSoup(html, "html.parser")
    except Exception:
        soup = None
    if soup is not None:
        for meta in soup.find_all("meta", limit=80):
            key = str(meta.get("property") or meta.get("name") or "").strip().lower()
            content = meta.get("content")
            if not isinstance(content, str):
                continue
            if key in ("description", "og:description", "twitter:description") and not description:
                cleaned = sanitize_extracted_text(content)
                if cleaned:
                    description = normalize_whitespace(cleaned)[:300]
            if key in ("og:title", "twitter:title") and not title:
                cleaned = sanitize_extracted_text(content)
                if cleaned:
                    title = normalize_whitespace(cleaned)[:200]
        if not summary:
            for paragraph in soup.find_all("p", limit=20):
                text_value = paragraph.get_text(" ", strip=True)
                cleaned = sanitize_extracted_text(text_value)
                if cleaned and len(cleaned) >= 20:
                    summary = normalize_whitespace(cleaned)[:220]
                    break
    cleaned_title = sanitize_extracted_text(title) or ""
    cleaned_title = normalize_whitespace(cleaned_title)[:200] or (urlsplit(base_url).hostname or base_url)
    cleaned_description = normalize_whitespace(sanitize_extracted_text(description) or "")[:300]
    cleaned_summary = normalize_whitespace(sanitize_extracted_text(summary) or "")[:220]
    if not cleaned_description:
        cleaned_description = cleaned_summary
    return {
        "title": cleaned_title,
        "description": cleaned_description,
        "summary": cleaned_summary,
    }


def parse_sitemap_xml(data: bytes | str) -> tuple[list[str], str | None]:
    """Parse a bounded sitemap XML document without DTDs or external entities.

    Returns ``(urls, error)``. Any doctype, entity declaration, external entity
    reference, oversized document, excessive nesting/node count or malformed
    XML is rejected as a whole; the caller can then fall back to anchor links.
    """
    if isinstance(data, bytes):
        if len(data) > SITEMAP_MAX_BYTES:
            return [], "sitemap_too_large"
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            text = data.decode("utf-8", errors="ignore")
    else:
        text = data if isinstance(data, str) else ""
        if len(text.encode("utf-8", errors="ignore")) > SITEMAP_MAX_BYTES:
            return [], "sitemap_too_large"
    if not text.strip():
        return [], "sitemap_empty"
    lowered = text.lower()
    if "<!doctype" in lowered or "<!entity" in lowered:
        return [], "sitemap_dtd_forbidden"
    if "\x00" in text:
        return [], "sitemap_invalid_xml"

    parser = expat.ParserCreate(namespace_separator="}")
    try:
        parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    except Exception:
        pass
    urls: list[str] = []
    current: list[str] | None = None
    depth = 0
    nodes = 0
    rejected: list[str] = []

    def _reject(reason: str) -> None:
        rejected.append(reason)
        raise ValueError(reason)

    def _on_doctype(*_args: Any) -> None:
        _reject("sitemap_dtd_forbidden")

    def _on_entity(*_args: Any) -> None:
        _reject("sitemap_entity_forbidden")

    def _on_external(*_args: Any) -> int:
        _reject("sitemap_external_entity_forbidden")
        return 0

    def _start(name: str, _attrs: dict[str, str]) -> None:
        nonlocal depth, nodes, current
        depth += 1
        nodes += 1
        if depth > SITEMAP_MAX_XML_DEPTH or nodes > SITEMAP_MAX_XML_NODES:
            _reject("sitemap_xml_too_complex")
        local = name.rsplit("}", 1)[-1].lower()
        if local == "loc":
            current = []

    def _end(name: str) -> None:
        nonlocal depth, current
        local = name.rsplit("}", 1)[-1].lower()
        if local == "loc" and current is not None:
            value = "".join(current).strip()
            if value and len(value) <= SITEMAP_MAX_URL_LENGTH and len(urls) < SITEMAP_MAX_URLS:
                urls.append(value)
            current = None
        depth = max(0, depth - 1)

    def _chars(data_chunk: str) -> None:
        if current is not None:
            current.append(data_chunk)
            if sum(len(part) for part in current) > SITEMAP_MAX_URL_LENGTH + 16:
                _reject("sitemap_url_too_long")

    parser.StartDoctypeDeclHandler = _on_doctype
    parser.EntityDeclHandler = _on_entity
    parser.UnparsedEntityDeclHandler = _on_entity
    parser.ExternalEntityRefHandler = _on_external
    parser.StartElementHandler = _start
    parser.EndElementHandler = _end
    parser.CharacterDataHandler = _chars
    try:
        parser.Parse(text, True)
    except Exception:
        return [], rejected[0] if rejected else "sitemap_invalid_xml"
    if rejected:
        return [], rejected[0]
    return urls[:SITEMAP_MAX_URLS], None

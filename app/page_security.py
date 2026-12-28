"""Shared strict CSP helpers for self-contained HTML pages.

Every inline ``<style>`` and ``<script>`` block (including JSON-LD) is hashed
with SHA-256 in document order.  No directive allows ``'unsafe-inline'`` or
loads styles/scripts from other origins.
"""

from __future__ import annotations

import base64
import hashlib
import re

_INLINE_SCRIPT_RE = re.compile(r"<script>(.*?)</script>", re.DOTALL)
_JSON_LD_SCRIPT_RE = re.compile(r'<script type="application/ld\+json">(.*?)</script>', re.DOTALL)
_SCRIPT_BLOCK_RE = re.compile(r"<script[^>]*>(.*?)</script>", re.DOTALL | re.IGNORECASE)
_STYLE_BLOCK_RE = re.compile(r"<style[^>]*>(.*?)</style>", re.DOTALL | re.IGNORECASE)


def _sha256_source(content: str) -> str:
    digest = base64.b64encode(hashlib.sha256(content.encode("utf-8")).digest()).decode("ascii")
    return f"sha256-{digest}"


def script_sha256(page: str) -> str:
    """Return the CSP SHA-256 hash source for the single plain inline script on a page."""
    match = _INLINE_SCRIPT_RE.search(page)
    return _sha256_source(match.group(1) if match else "")


def all_script_sources(page: str) -> list[str]:
    """Return the CSP SHA-256 source for every script block, in document order."""
    return [_sha256_source(block) for block in _SCRIPT_BLOCK_RE.findall(page)]


def all_style_sources(page: str) -> list[str]:
    """Return the CSP SHA-256 source for every style block, in document order."""
    return [_sha256_source(block) for block in _STYLE_BLOCK_RE.findall(page)]


def _looks_like_page(value: str) -> bool:
    stripped = (value or "").strip()
    return bool(stripped) and "<" in stripped and not stripped.startswith("sha256-")


def _script_src_for(value: str) -> str:
    """Accept a page HTML string or a legacy bare script hash source."""
    stripped = (value or "").strip()
    if _looks_like_page(value):
        hashes = all_script_sources(value)
    else:
        hashes = [stripped] if stripped else []
    return " ".join(f"'{source}'" for source in hashes) if hashes else "'none'"


def _style_src_for(page: str | None = None) -> str:
    """Return SHA-256 hashes for every style block, or ``'none'`` without a page."""
    if page and _looks_like_page(page):
        hashes = all_style_sources(page)
        if hashes:
            return " ".join(f"'{source}'" for source in hashes)
    return "'none'"


def _strict_csp(
    *,
    style_src: str,
    script_src: str,
    form_action: str = "self",
    connect: bool = False,
    images: str = "'self' data:",
    extra: str = "",
) -> str:
    parts = [
        "default-src 'none'",
        "base-uri 'none'",
        f"form-action '{form_action}'",
        "frame-ancestors 'none'",
    ]
    if connect:
        parts.append("connect-src 'self'")
    parts.extend([f"img-src {images}", f"style-src {style_src}", f"script-src {script_src}"])
    if extra:
        parts.append(extra)
    return "; ".join(parts)


def landing_page_csp(page: str) -> str:
    """Strict GET / CSP: every JSON-LD and inline script + style block is hashed."""
    return _strict_csp(style_src=_style_src_for(page), script_src=_script_src_for(page))


def app_page_csp(page: str) -> str:
    """Strict multi-script CSP for the 1-click /app page (JSON-LD plus app JS)."""
    return _strict_csp(
        style_src=_style_src_for(page),
        script_src=_script_src_for(page),
        connect=True,
        images="'self' data: blob:",
        extra="frame-src blob:; object-src blob:",
    )


def strict_page_csp(page: str, *, form_action: str = "none") -> str:
    """Strict CSP shared by /playground (all scripts and styles hashed)."""
    return _strict_csp(
        style_src=_style_src_for(page),
        script_src=_script_src_for(page),
        form_action=form_action,
        connect=True,
    )


def topup_page_csp(page: str) -> str:
    """Strict CSP for /topup: JSON-LD and topup script blocks hashed."""
    return _strict_csp(
        style_src=_style_src_for(page),
        script_src=_script_src_for(page),
        connect=True,
    )


def document_page_csp(page: str | None = None) -> str:
    """Strict CSP for info, legal, pricing, status and tool HTML pages."""
    script_src = _script_src_for(page) if page is not None else "'none'"
    return _strict_csp(style_src=_style_src_for(page), script_src=script_src)


def report_page_csp(page: str | None = None) -> str:
    """Strict CSP for the self-contained /report/{id} page (no scripts allowed)."""
    return document_page_csp(page)

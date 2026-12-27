"""Shared strict CSP helpers for self-contained HTML pages."""

from __future__ import annotations

import base64
import hashlib
import re

_INLINE_SCRIPT_RE = re.compile(r"<script>(.*?)</script>", re.DOTALL)
_JSON_LD_SCRIPT_RE = re.compile(r'<script type="application/ld\+json">(.*?)</script>', re.DOTALL)
_SCRIPT_BLOCK_RE = re.compile(r"<script[^>]*>(.*?)</script>", re.DOTALL)


def _sha256_source(content: str) -> str:
    digest = base64.b64encode(hashlib.sha256(content.encode("utf-8")).digest()).decode("ascii")
    return f"sha256-{digest}"


def script_sha256(page: str) -> str:
    """Return the CSP SHA-256 hash source for the single inline script on a page."""
    match = _INLINE_SCRIPT_RE.search(page)
    return _sha256_source(match.group(1) if match else "")


def all_script_sources(page: str) -> list[str]:
    """Return the CSP SHA-256 source for every script block, in document order."""
    return [_sha256_source(block) for block in _SCRIPT_BLOCK_RE.findall(page)]


def _script_src_for(value: str) -> str:
    """Accept either a page HTML string or a legacy bare script hash source.

    A page without scripts must yield ``'none'`` instead of being mistaken for a
    bare hash source (which would leak the whole document into the CSP header).
    """
    stripped = (value or "").strip()
    looks_like_page = bool(stripped) and "<" in stripped and not stripped.startswith("sha256-")
    if looks_like_page:
        hashes = all_script_sources(value)
    else:
        hashes = [stripped] if stripped else []
    return " ".join(f"'{source}'" for source in hashes) if hashes else "'none'"


def landing_page_csp(page: str) -> str:
    """Build the strict GET / CSP with one SHA-256 hash per script block, in page order."""
    script_src = _script_src_for(page)
    return (
        "default-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; "
        "img-src 'self' data:; style-src 'unsafe-inline'; "
        f"script-src {script_src}"
    )


def app_page_csp(page: str) -> str:
    """Build the strict multi-script CSP for the 1-click /app page (JSON-LD plus app JS)."""
    script_src = _script_src_for(page)
    return (
        "default-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; "
        f"script-src {script_src}; connect-src 'self'; img-src 'self' data: blob:; "
        "style-src 'unsafe-inline'; frame-src blob:; object-src blob:"
    )


def strict_page_csp(script_hash: str, *, form_action: str = "none") -> str:
    """Build the strict CSP shared by /topup and /playground.

    Accepts either a page HTML string (hashes every script block) or one legacy hash source.
    """
    script_src = _script_src_for(script_hash)
    return (
        "default-src 'none'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
        f"script-src {script_src}; connect-src 'self'; frame-ancestors 'none'; "
        f"base-uri 'none'; form-action '{form_action}'"
    )


def topup_page_csp(script_hash: str) -> str:
    """Build the exact strict checkpoint CSP for /topup (all inline script blocks hashed)."""
    script_src = _script_src_for(script_hash)
    return (
        "default-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; "
        "connect-src 'self'; img-src 'self' data:; style-src 'unsafe-inline'; "
        f"script-src {script_src}"
    )


def document_page_csp(page: str | None = None) -> str:
    """Build the strict CSP for info, legal, pricing and tool HTML pages.

    With page HTML every script block (JSON-LD and the CSP-safe page animation) is
    hashed; without a page the legacy ``script-src 'none'`` policy is returned.
    """
    script_src = _script_src_for(page) if page is not None else "'none'"
    return (
        "default-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; "
        f"img-src 'self' data:; style-src 'unsafe-inline'; script-src {script_src}"
    )

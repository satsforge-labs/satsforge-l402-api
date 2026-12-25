"""Shared strict CSP helpers for self-contained HTML pages."""

from __future__ import annotations

import base64
import hashlib
import re

_INLINE_SCRIPT_RE = re.compile(r"<script>(.*?)</script>", re.DOTALL)
_JSON_LD_SCRIPT_RE = re.compile(r'<script type="application/ld\+json">(.*?)</script>', re.DOTALL)


def _sha256_source(content: str) -> str:
    digest = base64.b64encode(hashlib.sha256(content.encode("utf-8")).digest()).decode("ascii")
    return f"sha256-{digest}"


def script_sha256(page: str) -> str:
    """Return the CSP SHA-256 hash source for the single inline script on a page."""
    match = _INLINE_SCRIPT_RE.search(page)
    return _sha256_source(match.group(1) if match else "")


def landing_page_csp(page: str) -> str:
    """Build the strict GET / CSP with one SHA-256 hash per JSON-LD block."""
    hashes = [_sha256_source(block) for block in _JSON_LD_SCRIPT_RE.findall(page)]
    script_src = " ".join(f"'{source}'" for source in hashes) if hashes else "'none'"
    return (
        "default-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; "
        "img-src 'self' data:; style-src 'unsafe-inline'; "
        f"script-src {script_src}"
    )


def strict_page_csp(script_hash: str, *, form_action: str = "none") -> str:
    """Build the strict CSP shared by /topup and /playground."""
    return (
        "default-src 'none'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
        f"script-src '{script_hash}'; connect-src 'self'; frame-ancestors 'none'; "
        f"base-uri 'none'; form-action '{form_action}'"
    )


def topup_page_csp(script_hash: str) -> str:
    """Build the exact strict checkpoint CSP for the single-script /topup page."""
    return (
        "default-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; "
        "connect-src 'self'; img-src 'self' data:; style-src 'unsafe-inline'; "
        f"script-src '{script_hash}'"
    )


def document_page_csp() -> str:
    """Build the strict script-free CSP shared by info, legal and pricing HTML pages."""
    return (
        "default-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; "
        "img-src 'self' data:; style-src 'unsafe-inline'; script-src 'none'"
    )

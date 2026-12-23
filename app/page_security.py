"""Shared strict CSP helpers for self-contained inline-script HTML pages."""

from __future__ import annotations

import base64
import hashlib
import re

_INLINE_SCRIPT_RE = re.compile(r"<script>(.*?)</script>", re.DOTALL)


def script_sha256(page: str) -> str:
    """Return the CSP SHA-256 hash source for the single inline script on a page."""
    match = _INLINE_SCRIPT_RE.search(page)
    script = match.group(1) if match else ""
    digest = base64.b64encode(hashlib.sha256(script.encode("utf-8")).digest()).decode("ascii")
    return f"sha256-{digest}"


def strict_page_csp(script_hash: str, *, form_action: str = "none") -> str:
    """Build the strict CSP shared by /topup and /playground."""
    return (
        "default-src 'none'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
        f"script-src '{script_hash}'; connect-src 'self'; frame-ancestors 'none'; "
        f"base-uri 'none'; form-action '{form_action}'"
    )

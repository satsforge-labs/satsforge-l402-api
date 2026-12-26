"""Shared source provenance helpers for fetched web data."""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))


def provenance_fields(*, source_url: str, final_url: str, digest: str) -> dict[str, Any]:
    return {
        "source_url": source_url,
        "final_url": final_url,
        "fetched_at_utc": utc_now_iso(),
        "content_sha256": digest,
    }

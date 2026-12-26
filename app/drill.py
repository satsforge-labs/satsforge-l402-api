"""Pure-stdlib restore drill, backup manifests and observability helpers."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import shutil
import sqlite3
import tempfile
import time
from pathlib import Path
from typing import Any, Callable

from .ledger import (
    REVISION_META_KEY,
    derive_ledger_key,
    parse_revision_row,
    resolve_ledger_material,
    verify_database_snapshot,
)

logger = logging.getLogger(__name__)

BACKUP_GLOB = "*.sqlite3"
MANIFEST_SUFFIX = ".sha256"
_BACKUP_STAMP_RE = re.compile(r"(\d{8}T\d{6}_\d{6}Z)")
DRILL_TABLES = ("ledger_events", "payments", "prepaid_charges", "challenges", "tokens", "prepaid_macaroons")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def manifest_path(backup_path: Path) -> Path:
    return backup_path.with_name(backup_path.name + MANIFEST_SUFFIX)


def write_backup_manifest(backup_path: Path) -> Path:
    path = manifest_path(backup_path)
    digest = sha256_file(backup_path)
    temp_path = path.with_name(path.name + ".tmp")
    temp_path.write_text(f"{digest}  {backup_path.name}\n", encoding="utf-8")
    os.replace(temp_path, path)
    return path


def verify_backup_manifest(backup_path: Path) -> tuple[bool, str | None]:
    path = manifest_path(backup_path)
    if not path.is_file():
        return False, "backup manifest missing"
    try:
        line = path.read_text(encoding="utf-8").strip().splitlines()[0]
        expected, name = line.split(None, 1)
    except (OSError, IndexError, ValueError):
        return False, "backup manifest invalid"
    if name.strip() != backup_path.name:
        return False, "backup manifest names another file"
    actual = sha256_file(backup_path)
    if actual != expected:
        return False, "backup sha256 mismatch"
    return True, None


def backup_sort_key(path: Path) -> tuple[str, str]:
    """Order backups by the UTC timestamp in the filename, never by mutable mtime."""
    match = _BACKUP_STAMP_RE.search(path.name)
    return (match.group(1) if match else "", path.name)


def latest_backup(backups_dir: Path) -> Path | None:
    if not backups_dir.is_dir():
        return None
    candidates = [path for path in backups_dir.glob(BACKUP_GLOB) if path.is_file()]
    if not candidates:
        return None
    return max(candidates, key=backup_sort_key)


def _table_counts(conn: sqlite3.Connection) -> dict[str, int]:
    counts: dict[str, int] = {}
    for table in DRILL_TABLES:
        try:
            row = conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()
            counts[table] = int(row[0]) if row is not None else 0
        except sqlite3.Error:
            counts[table] = -1
    return counts


def run_recovery_drill(
    db_path: Path,
    *,
    backups_dir: Path | None = None,
    ledger_secret: str | None = None,
    ledger_previous_secrets: tuple[str, ...] | list[str] = (),
    now_fn: Callable[[], float] | None = None,
) -> dict[str, Any]:
    """Restore the newest backup into a temp directory and verify it end to end.

    Uses only the Python standard library: sqlite3, hashlib/hmac, shutil and json.
    No production database file is opened for writing and no external service is used.
    """
    started = time.perf_counter()
    now = now_fn or time.time
    backup_found = False
    manifest_ok = False
    quick_ok = False
    audit_ok = False
    errors: list[str] = []
    counts: dict[str, int] = {}
    backup_path: Path | None = None
    digest: str | None = None
    drill_error: str | None = None

    root = Path(db_path)
    directory = Path(backups_dir) if backups_dir is not None else root.parent / "backups"
    candidate = latest_backup(directory)
    if candidate is None:
        errors.append("no backup found")
    else:
        backup_path = candidate
        backup_found = True
        digest = sha256_file(candidate)
        manifest_ok, manifest_reason = verify_backup_manifest(candidate)
        if not manifest_ok and manifest_reason:
            errors.append(manifest_reason)
        try:
            with tempfile.TemporaryDirectory(prefix="l402-drill-") as temp_dir:
                restored = Path(temp_dir) / "restored.sqlite3"
                shutil.copy2(candidate, restored)
                conn = sqlite3.connect(str(restored))
                conn.row_factory = sqlite3.Row
                try:
                    quick_row = conn.execute("PRAGMA quick_check").fetchone()
                    quick_ok = quick_row is not None and str(quick_row[0]).lower() == "ok"
                    if not quick_ok:
                        errors.append(f"quick_check failed: {quick_row[0] if quick_row else 'no result'}")
                    counts = _table_counts(conn)
                    if quick_ok:
                        primary_key = derive_ledger_key(ledger_secret)
                        previous_keys = tuple(
                            derive_ledger_key(secret) for secret in ledger_previous_secrets if secret
                        )
                        revision_raw = conn.execute(
                            "SELECT value FROM meta WHERE key = ?", (REVISION_META_KEY,)
                        ).fetchone()
                        revision = (
                            parse_revision_row(revision_raw[0]) if revision_raw is not None else None
                        )
                        ledger_key = resolve_ledger_material(revision, primary_key, previous_keys)
                        result, _revision = verify_database_snapshot(conn, ledger_key)
                        audit_ok = result.ok
                        if not result.ok:
                            detail = result.reason or "audit chain invalid"
                            if result.row_id is not None:
                                detail = f"{detail} (row={result.row_id})"
                            errors.append(detail)
                    else:
                        audit_ok = False
                finally:
                    conn.close()
        except (OSError, sqlite3.Error) as exc:
            drill_error = f"{type(exc).__name__}: {exc}"
            errors.append(drill_error)

    duration_ms = round((time.perf_counter() - started) * 1000.0, 3)
    if duration_ms > 1000.0:
        logger.warning("Recovery drill took %.1f ms", duration_ms)
    else:
        logger.info("Recovery drill completed in %.1f ms", duration_ms)
    report: dict[str, Any] = {
        "ok": bool(backup_found and manifest_ok and quick_ok and audit_ok and not errors),
        "checked_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now())),
        "backup": str(candidate) if candidate else None,
        "manifest": str(manifest_path(candidate)) if candidate else None,
        "sha256": digest,
        "manifest_ok": manifest_ok,
        "quick_check": quick_ok,
        "audit_chain": audit_ok,
        "row_counts": counts,
        "errors": errors,
        "duration_ms": duration_ms,
    }
    return report


def drill_summary(report: dict[str, Any]) -> dict[str, Any]:
    """Compact, webhook-safe summary of one recovery drill report."""
    return {
        "ok": bool(report.get("ok")),
        "checked_at": report.get("checked_at"),
        "manifest_ok": bool(report.get("manifest_ok")),
        "quick_check": bool(report.get("quick_check")),
        "audit_chain": bool(report.get("audit_chain")),
        "sha256": report.get("sha256"),
        "duration_ms": report.get("duration_ms"),
        "row_counts": dict(report.get("row_counts") or {}),
        "errors": list(report.get("errors") or [])[:10],
    }


def format_drill_report(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2, sort_keys=True)

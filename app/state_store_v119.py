"""StateStore mixin: webhook boxes, fix registry, reputation, escrow and vault."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import sqlite3
from typing import Any

from .catalog import ESCROW_CREATE_PATH
from .errors import StateStoreError
from .eur import sats_to_eur
from .state_store_base import SIGNATURE_REPLAY_TTL_SECONDS, signature_replay_digest
from .fix_registry import (
    SEED_FIXES,
    classify_fix,
    fingerprint_fix,
    match_fixes,
    sanitize_error_query,
    scan_contribution,
)

WEBHOOK_MAX_REQUESTS = 25
WEBHOOK_MAX_BODY_BYTES = 65_536
WEBHOOK_MAX_ACTIVE_BOXES = 500
WEBHOOK_MAX_TOTAL_REQUESTS = 20_000
WEBHOOK_MAX_TOTAL_BYTES = 64 * 1024 * 1024
FIX_COOLDOWN_SECONDS = 86_400
FIX_REJECTION_LIMIT = 3
FIX_MAX_PENDING_PER_NETWORK = 3
FIX_MAX_ACCEPTED_PER_NETWORK = 25
FIX_MAX_ACTIVE_VOUCHERS_PER_NETWORK = 5
FIX_VOUCHER_TTL_SECONDS = 7 * 86_400
ESCROW_FEE_PERCENT = 10
ESCROW_FEE_MIN_SATS = 5
VAULT_MAX_NOTES_PER_KEY = 50
VAULT_MAX_TTL_SECONDS = 30 * 86_400


def _sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _fix_lookup_payload(
    *,
    matched: bool,
    fixes: list[dict[str, Any]],
    query_sanitized: str,
    voucher_applied: bool,
    voucher_error: str | None,
    voucher_tier: str | None,
    estimated_tokens: int | None,
    billing_waived: bool,
    required_tier: str | None = None,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "matched": matched,
        "result_count": len(fixes),
        "fixes": fixes,
        "query_sanitized": query_sanitized,
        "voucher_applied": voucher_applied,
        "voucher_error": voucher_error,
        "voucher_tier": voucher_tier,
        "estimated_tokens": estimated_tokens,
        "billing_waived": billing_waived,
    }
    if required_tier is not None:
        result["required_tier"] = required_tier
    return result


def _approved_fix_matches(
    conn: sqlite3.Connection, error_text: str, ecosystem: str | None
) -> list[dict[str, Any]]:
    rows = [dict(row) for row in conn.execute("SELECT * FROM fixes WHERE status = 'approved'").fetchall()]
    return match_fixes(rows, error_text, ecosystem)


def _fix_voucher_row(conn: sqlite3.Connection, voucher: str) -> sqlite3.Row | None:
    return conn.execute(
        "SELECT token_hash, expires_at, used_at, tier FROM fix_vouchers WHERE token_hash = ?",
        (_sha256_hex(str(voucher or "").strip()),),
    ).fetchone()


def _fix_voucher_tier(voucher_row: sqlite3.Row) -> str:
    return "deep" if str(voucher_row["tier"] or "standard") == "deep" else "standard"


def _consume_fix_voucher(conn: sqlite3.Connection, voucher: str, now: float) -> bool:
    updated = conn.execute(
        "UPDATE fix_vouchers SET used_at = ? WHERE token_hash = ? AND used_at IS NULL",
        (now, _sha256_hex(str(voucher or "").strip())),
    )
    return updated.rowcount == 1


def _escrow_public(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "escrow_id": str(row["escrow_id"]),
        "status": str(row["status"]),
        "amount_sats": int(row["amount_sats"]),
        "fee_sats": int(row["fee_sats"]),
        "description": str(row["description"]),
        "expected_sha256": row["expected_sha256"],
        "verifier_pubkey": row["verifier_pubkey"],
        "has_verifier_token": bool(row["verifier_token_hash"]),
        "executor_assigned": bool(row["executor_payment_id"]),
        "result_sha256": row["result_sha256"],
        "created_at": float(row["created_at"]),
        "expires_at": float(row["expires_at"]),
        "updated_at": float(row["updated_at"]),
    }


class V119Mixin:
    """Extended tables and operations on the main state database."""

    # ------------------------------------------------------------------
    # Fix registry
    # ------------------------------------------------------------------

    def _seed_fix_registry_in_tx(self, conn: sqlite3.Connection, now: float) -> None:
        count = int(conn.execute("SELECT COUNT(*) AS n FROM fixes").fetchone()["n"])
        if count > 0:
            return
        for seed in SEED_FIXES:
            estimated_tokens, tier = classify_fix(seed["error_pattern"], seed["solution"])
            conn.execute(
                "INSERT INTO fixes(ecosystem, error_pattern, title, solution, tags, status, contributor_network, "
                "agent_pubkey, fingerprint, estimated_tokens, tier, created_at, updated_at) "
                "VALUES(?, ?, ?, ?, ?, 'approved', 'seed', '', ?, ?, ?, ?, ?)",
                (
                    seed["ecosystem"],
                    seed["error_pattern"],
                    seed["title"],
                    seed["solution"],
                    seed.get("tags", ""),
                    fingerprint_fix(seed["title"], seed["solution"]),
                    estimated_tokens,
                    tier,
                    now,
                    now,
                ),
            )

    def _migrate_fix_registry_in_tx(self, conn: sqlite3.Connection) -> None:
        fix_columns = {
            str(row["name"])
            for row in conn.execute("PRAGMA table_info(fixes)").fetchall()
        }
        if "estimated_tokens" not in fix_columns:
            conn.execute("ALTER TABLE fixes ADD COLUMN estimated_tokens INTEGER NOT NULL DEFAULT 0")
        if "tier" not in fix_columns:
            conn.execute("ALTER TABLE fixes ADD COLUMN tier TEXT NOT NULL DEFAULT 'standard'")
        voucher_columns = {
            str(row["name"])
            for row in conn.execute("PRAGMA table_info(fix_vouchers)").fetchall()
        }
        if "tier" not in voucher_columns:
            conn.execute("ALTER TABLE fix_vouchers ADD COLUMN tier TEXT NOT NULL DEFAULT 'standard'")
        for fix_row in conn.execute(
            "SELECT id, error_pattern, solution, estimated_tokens, tier FROM fixes"
        ).fetchall():
            tokens, tier = classify_fix(
                str(fix_row["error_pattern"] or ""), str(fix_row["solution"] or "")
            )
            if int(fix_row["estimated_tokens"] or 0) != tokens or str(fix_row["tier"] or "") != tier:
                conn.execute(
                    "UPDATE fixes SET estimated_tokens = ?, tier = ? WHERE id = ?",
                    (tokens, tier, int(fix_row["id"])),
                )
        for voucher_row in conn.execute(
            "SELECT token_hash, fix_id, tier FROM fix_vouchers"
        ).fetchall():
            linked = conn.execute(
                "SELECT tier FROM fixes WHERE id = ?", (voucher_row["fix_id"],)
            ).fetchone()
            voucher_tier = (
                "deep"
                if linked is not None and str(linked["tier"] or "") == "deep"
                else "standard"
            )
            if str(voucher_row["tier"] or "") != voucher_tier:
                conn.execute(
                    "UPDATE fix_vouchers SET tier = ? WHERE token_hash = ?",
                    (voucher_tier, str(voucher_row["token_hash"])),
                )

    def fixes_list(self, status: str | None = None) -> list[dict[str, Any]]:
        def op(conn: sqlite3.Connection) -> list[dict[str, Any]]:
            if status:
                rows = conn.execute("SELECT * FROM fixes WHERE status = ? ORDER BY id ASC", (status,)).fetchall()
            else:
                rows = conn.execute("SELECT * FROM fixes ORDER BY id ASC").fetchall()
            return [dict(row) for row in rows]

        return self._run("list fixes", op)

    def fix_approve(self, fix_id: int) -> bool:
        now = self._now()

        def op(conn: sqlite3.Connection) -> bool:
            with self._write_transaction(conn):
                row = conn.execute("SELECT * FROM fixes WHERE id = ?", (int(fix_id),)).fetchone()
                if row is None:
                    return False
                if str(row["status"]) == "approved":
                    return True
                scan_text = "\n".join(
                    str(row[column] or "")
                    for column in ("error_pattern", "ecosystem", "title", "solution", "tags")
                )
                if scan_contribution(scan_text) is not None:
                    conn.execute(
                        "UPDATE fixes SET status = 'rejected', updated_at = ? WHERE id = ?",
                        (now, int(fix_id)),
                    )
                    return False
                network = str(row["contributor_network"] or "")
                if network and network != "seed":
                    accepted = int(
                        conn.execute(
                            "SELECT COUNT(*) AS n FROM fixes WHERE status = 'approved' AND contributor_network = ? AND id != ?",
                            (network, int(fix_id)),
                        ).fetchone()["n"]
                    )
                    if accepted >= FIX_MAX_ACCEPTED_PER_NETWORK:
                        return False
                estimated_tokens, tier = classify_fix(
                    str(row["error_pattern"] or ""), str(row["solution"] or "")
                )
                conn.execute(
                    "UPDATE fixes SET status = 'approved', estimated_tokens = ?, tier = ?, updated_at = ? "
                    "WHERE id = ?",
                    (estimated_tokens, tier, now, int(fix_id)),
                )
                conn.execute(
                    "UPDATE fix_vouchers SET tier = ? WHERE fix_id = ?",
                    (tier, int(fix_id)),
                )
                pubkey = str(row["agent_pubkey"] or "")
                if pubkey:
                    self._increment_agent_in_tx(conn, pubkey, accepted_fixes=1, now=now)
                return True

        return self._run("approve a fix", op)

    def fix_lookup(self, *, error_text: str, ecosystem: str | None = None, voucher: str | None = None) -> dict[str, Any]:
        now = self._now()

        def op(conn: sqlite3.Connection) -> dict[str, Any]:
            with self._write_transaction(conn):
                matches = _approved_fix_matches(conn, error_text, ecosystem)
                matched = bool(matches)
                fixes = matches
                voucher_applied = False
                voucher_error: str | None = None
                voucher_tier: str | None = None
                required_tier: str | None = None
                estimated_tokens = int(matches[0]["estimated_tokens"]) if matched else None
                cleaned_voucher = str(voucher or "").strip()
                if cleaned_voucher and matched:
                    voucher_row = _fix_voucher_row(conn, cleaned_voucher)
                    if voucher_row is None or voucher_row["used_at"] is not None:
                        voucher_error = "invalid_or_used"
                    elif float(voucher_row["expires_at"]) <= now:
                        voucher_error = "expired"
                    else:
                        voucher_tier = _fix_voucher_tier(voucher_row)
                        if voucher_tier == "standard" and matches[0]["tier"] == "deep":
                            # Paid calls always unlock every match; the voucher is not consumed
                            # and does not waive the charge when it cannot cover the tier.
                            voucher_error = "tier_insufficient"
                            required_tier = "deep"
                        elif _consume_fix_voucher(conn, cleaned_voucher, now):
                            voucher_applied = True
                            if voucher_tier == "standard":
                                fixes = [fix for fix in matches if fix["tier"] == "standard"]
                        else:
                            voucher_error = "invalid_or_used"
                return _fix_lookup_payload(
                    matched=matched,
                    fixes=fixes,
                    query_sanitized=sanitize_error_query(error_text),
                    voucher_applied=voucher_applied,
                    voucher_error=voucher_error,
                    voucher_tier=voucher_tier,
                    estimated_tokens=estimated_tokens,
                    billing_waived=(not matched) or voucher_applied,
                    required_tier=required_tier,
                )

        return self._run("look up fixes", op)

    def fix_lookup_voucher_only(
        self, *, error_text: str, ecosystem: str | None = None, voucher: str
    ) -> dict[str, Any]:
        now = self._now()

        def op(conn: sqlite3.Connection) -> dict[str, Any]:
            with self._write_transaction(conn):
                cleaned_voucher = str(voucher or "").strip()
                voucher_row = _fix_voucher_row(conn, cleaned_voucher)
                if (
                    voucher_row is None
                    or voucher_row["used_at"] is not None
                    or float(voucher_row["expires_at"]) <= now
                ):
                    return {"status": "invalid"}
                voucher_tier = _fix_voucher_tier(voucher_row)
                matches = _approved_fix_matches(conn, error_text, ecosystem)
                if not matches:
                    return {
                        "status": "no_match",
                        "result": _fix_lookup_payload(
                            matched=False,
                            fixes=[],
                            query_sanitized=sanitize_error_query(error_text),
                            voucher_applied=False,
                            voucher_error=None,
                            voucher_tier=voucher_tier,
                            estimated_tokens=None,
                            billing_waived=True,
                        ),
                    }
                best = matches[0]
                if voucher_tier == "standard" and best["tier"] == "deep":
                    return {
                        "status": "tier_insufficient",
                        "voucher_tier": "standard",
                        "required_tier": "deep",
                        "estimated_tokens": int(best["estimated_tokens"]),
                    }
                fixes = matches if voucher_tier == "deep" else [fix for fix in matches if fix["tier"] == "standard"]
                if not _consume_fix_voucher(conn, cleaned_voucher, now):
                    return {"status": "invalid"}
                return {
                    "status": "allowed",
                    "result": _fix_lookup_payload(
                        matched=True,
                        fixes=fixes,
                        query_sanitized=sanitize_error_query(error_text),
                        voucher_applied=True,
                        voucher_error=None,
                        voucher_tier=voucher_tier,
                        estimated_tokens=int(best["estimated_tokens"]),
                        billing_waived=True,
                    ),
                }

        return self._run("look up fixes with a voucher", op)

    def fix_check_cooldown(self, network: str) -> dict[str, Any] | None:
        now = self._now()

        def op(conn: sqlite3.Connection) -> dict[str, Any] | None:
            row = conn.execute(
                "SELECT blocked_until, reason FROM fix_cooldowns WHERE network = ? AND blocked_until > ?",
                (network, now),
            ).fetchone()
            if row is None:
                return None
            return {
                "blocked_until": float(row["blocked_until"]),
                "retry_after": max(1, int(float(row["blocked_until"]) - now)),
                "reason": str(row["reason"]),
            }

        return self._run("read the fix cooldown", op)

    @staticmethod
    def _record_fix_rejection_in_tx(
        conn: sqlite3.Connection, network: str, reason: str, now: float
    ) -> dict[str, Any]:
        conn.execute(
            "INSERT INTO fix_moderation(network, kind, reason, created_at) VALUES(?, 'rejected', ?, ?)",
            (network, reason, now),
        )
        count = int(
            conn.execute(
                "SELECT COUNT(*) AS n FROM fix_moderation WHERE network = ? AND kind = 'rejected' AND created_at > ?",
                (network, now - FIX_COOLDOWN_SECONDS),
            ).fetchone()["n"]
        )
        cooldown = count >= FIX_REJECTION_LIMIT
        blocked_until = now + FIX_COOLDOWN_SECONDS
        if cooldown:
            conn.execute(
                "INSERT INTO fix_cooldowns(network, blocked_until, reason) VALUES(?, ?, ?) "
                "ON CONFLICT(network) DO UPDATE SET blocked_until = excluded.blocked_until, reason = excluded.reason",
                (network, blocked_until, f"too_many_rejections:{reason}"),
            )
        return {
            "status": "rejected",
            "reason": reason,
            "rejected_in_24h": count,
            "cooldown": cooldown,
            "retry_after": FIX_COOLDOWN_SECONDS if cooldown else 0,
        }

    def fix_record_rejection(self, network: str, reason: str) -> dict[str, Any]:
        now = self._now()

        def op(conn: sqlite3.Connection) -> dict[str, Any]:
            with self._write_transaction(conn):
                return self._record_fix_rejection_in_tx(conn, network, reason, now)

        return self._run("record a fix rejection", op)

    def fix_submit(
        self,
        *,
        ecosystem: str,
        error_pattern: str,
        title: str,
        solution: str,
        tags: str,
        network: str,
        fingerprint: str,
        agent_pubkey: str = "",
    ) -> dict[str, Any]:
        now = self._now()
        estimated_tokens, tier = classify_fix(error_pattern, solution)

        def op(conn: sqlite3.Connection) -> dict[str, Any]:
            with self._write_transaction(conn):
                cooldown = conn.execute(
                    "SELECT blocked_until FROM fix_cooldowns WHERE network = ? AND blocked_until > ?",
                    (network, now),
                ).fetchone()
                if cooldown is not None:
                    return {
                        "status": "cooldown",
                        "reason": "cooldown_active",
                        "retry_after": max(1, int(float(cooldown["blocked_until"]) - now)),
                        "cooldown": True,
                    }
                fingerprint = fingerprint_fix(title, solution)
                scan_text = "\n".join((error_pattern, ecosystem, title, solution, tags))
                forbidden = scan_contribution(scan_text)
                if forbidden is not None:
                    return self._record_fix_rejection_in_tx(conn, network, f"forbidden_{forbidden}", now)
                duplicate = conn.execute(
                    "SELECT id, status FROM fixes WHERE fingerprint = ?", (fingerprint,)
                ).fetchone()
                if duplicate is not None:
                    result = self._record_fix_rejection_in_tx(conn, network, "duplicate", now)
                    result["duplicate_of"] = int(duplicate["id"])
                    return result
                pending = int(
                    conn.execute(
                        "SELECT COUNT(*) AS n FROM fixes WHERE status = 'pending' AND contributor_network = ?",
                        (network,),
                    ).fetchone()["n"]
                )
                if pending >= FIX_MAX_PENDING_PER_NETWORK:
                    return self._record_fix_rejection_in_tx(conn, network, "pending_limit", now)
                accepted = int(
                    conn.execute(
                        "SELECT COUNT(*) AS n FROM fixes WHERE status = 'approved' AND contributor_network = ?",
                        (network,),
                    ).fetchone()["n"]
                )
                if accepted >= FIX_MAX_ACCEPTED_PER_NETWORK:
                    return self._record_fix_rejection_in_tx(conn, network, "accepted_limit", now)
                active_vouchers = int(
                    conn.execute(
                        "SELECT COUNT(*) AS n FROM fix_vouchers v JOIN fixes f ON f.id = v.fix_id "
                        "WHERE f.contributor_network = ? AND v.used_at IS NULL AND v.expires_at > ?",
                        (network, now),
                    ).fetchone()["n"]
                )
                if active_vouchers >= FIX_MAX_ACTIVE_VOUCHERS_PER_NETWORK:
                    return self._record_fix_rejection_in_tx(conn, network, "voucher_limit", now)
                cursor = conn.execute(
                    "INSERT INTO fixes(ecosystem, error_pattern, title, solution, tags, status, contributor_network, "
                    "agent_pubkey, fingerprint, estimated_tokens, tier, created_at, updated_at) "
                    "VALUES(?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?, ?, ?, ?)",
                    (
                        ecosystem,
                        error_pattern,
                        title,
                        solution,
                        tags,
                        network,
                        agent_pubkey,
                        fingerprint,
                        estimated_tokens,
                        tier,
                        now,
                        now,
                    ),
                )
                fix_id = int(cursor.lastrowid)
                conn.execute(
                    "INSERT INTO fix_moderation(network, kind, reason, created_at) VALUES(?, 'accepted', 'new_fix', ?)",
                    (network, now),
                )
                voucher = secrets.token_hex(16)
                expires_at = now + FIX_VOUCHER_TTL_SECONDS
                conn.execute(
                    "INSERT INTO fix_vouchers(token_hash, created_at, expires_at, used_at, fix_id, tier) "
                    "VALUES(?, ?, ?, NULL, ?, ?)",
                    (_sha256_hex(voucher), now, expires_at, fix_id, tier),
                )
                return {
                    "status": "pending",
                    "fix_id": fix_id,
                    "voucher": voucher,
                    "voucher_expires_at": expires_at,
                    "tier": tier,
                    "estimated_tokens": estimated_tokens,
                    "cooldown": False,
                }

        return self._run("submit a fix", op)

    # ------------------------------------------------------------------
    # Webhook boxes
    # ------------------------------------------------------------------

    @staticmethod
    def _webhook_secret_keystream(key: bytes, nonce: bytes, length: int) -> bytes:
        output = bytearray()
        counter = 0
        while len(output) < length:
            block = hmac.new(
                key,
                b"satsforge-webhook-box-secret-v1\x00"
                + nonce
                + counter.to_bytes(4, "big"),
                hashlib.sha256,
            ).digest()
            output.extend(block)
            counter += 1
        return bytes(output[:length])

    def _encrypt_webhook_secret(self, secret: str) -> str:
        key = self._primary_ledger_key
        nonce = secrets.token_bytes(12)
        plaintext = secret.encode("utf-8")
        stream = self._webhook_secret_keystream(key, nonce, len(plaintext))
        ciphertext = bytes(a ^ b for a, b in zip(plaintext, stream))
        tag = hmac.new(
            key,
            b"satsforge-webhook-box-secret-tag-v1\x00" + nonce + ciphertext,
            hashlib.sha256,
        ).digest()
        return base64.urlsafe_b64encode(nonce + ciphertext + tag).decode("ascii").rstrip("=")

    def _decrypt_webhook_secret(self, token: str) -> str | None:
        raw_text = str(token or "")
        if not raw_text:
            return None
        try:
            padding = "=" * (-len(raw_text) % 4)
            raw = base64.urlsafe_b64decode(raw_text + padding)
        except (ValueError, TypeError):
            return None
        if len(raw) < 12 + 32:
            return None
        nonce = raw[:12]
        ciphertext = raw[12:-32]
        tag = raw[-32:]
        key = self._primary_ledger_key
        expected = hmac.new(
            key,
            b"satsforge-webhook-box-secret-tag-v1\x00" + nonce + ciphertext,
            hashlib.sha256,
        ).digest()
        if not hmac.compare_digest(tag, expected):
            return None
        stream = self._webhook_secret_keystream(key, nonce, len(ciphertext))
        plaintext = bytes(a ^ b for a, b in zip(ciphertext, stream))
        try:
            return plaintext.decode("utf-8")
        except UnicodeDecodeError:
            return None

    def _migrate_webhook_columns_in_tx(self, conn: sqlite3.Connection) -> None:
        box_columns = {
            str(row["name"])
            for row in conn.execute("PRAGMA table_info(webhook_boxes)").fetchall()
        }
        if box_columns:
            if "hmac_header" not in box_columns:
                conn.execute(
                    "ALTER TABLE webhook_boxes ADD COLUMN hmac_header TEXT NOT NULL DEFAULT ''"
                )
            if "hmac_secret_enc" not in box_columns:
                conn.execute(
                    "ALTER TABLE webhook_boxes ADD COLUMN hmac_secret_enc TEXT NOT NULL DEFAULT ''"
                )
        request_columns = {
            str(row["name"])
            for row in conn.execute("PRAGMA table_info(webhook_requests)").fetchall()
        }
        if request_columns and "signature_verified" not in request_columns:
            conn.execute(
                "ALTER TABLE webhook_requests ADD COLUMN signature_verified INTEGER NOT NULL DEFAULT 0"
            )

    def webhook_box_create(
        self,
        *,
        ttl_seconds: int = 3600,
        max_requests: int = WEBHOOK_MAX_REQUESTS,
        max_body_bytes: int = WEBHOOK_MAX_BODY_BYTES,
        max_active: int = WEBHOOK_MAX_ACTIVE_BOXES,
        hmac_secret: str | None = None,
        hmac_header: str = "",
    ) -> dict[str, Any]:
        now = self._now()
        box_id = secrets.token_hex(8)
        read_token = secrets.token_hex(16)
        expires_at = now + int(ttl_seconds)
        header_name = ""
        secret_enc = ""
        if hmac_secret is not None:
            header_name = (str(hmac_header or "x-hub-signature-256").strip().lower())[:64]
            if not header_name:
                header_name = "x-hub-signature-256"
            secret_enc = self._encrypt_webhook_secret(str(hmac_secret))

        def op(conn: sqlite3.Connection) -> dict[str, Any]:
            with self._write_transaction(conn):
                conn.execute(
                    "DELETE FROM webhook_requests WHERE box_id IN "
                    "(SELECT box_id FROM webhook_boxes WHERE expires_at <= ?)",
                    (now,),
                )
                conn.execute("DELETE FROM webhook_boxes WHERE expires_at <= ?", (now,))
                active = int(
                    conn.execute("SELECT COUNT(*) AS n FROM webhook_boxes WHERE expires_at > ?", (now,)).fetchone()["n"]
                )
                if active >= int(max_active):
                    raise StateStoreError("Webhook box limit reached.")
                conn.execute(
                    "INSERT INTO webhook_boxes(box_id, read_token_hash, created_at, expires_at, max_requests, "
                    "max_body_bytes, hmac_header, hmac_secret_enc) VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        box_id,
                        _sha256_hex(read_token),
                        now,
                        expires_at,
                        int(max_requests),
                        int(max_body_bytes),
                        header_name,
                        secret_enc,
                    ),
                )
            return {
                "box_id": box_id,
                "read_token": read_token,
                "created_at": now,
                "expires_at": expires_at,
                "max_requests": int(max_requests),
                "max_body_bytes": int(max_body_bytes),
                "hmac_enabled": bool(secret_enc),
                "hmac_header": header_name,
            }

        return self._run("create a webhook box", op)

    def _webhook_verify_signature(
        self,
        box: sqlite3.Row,
        headers: dict[str, str],
        raw_body: bytes,
    ) -> bool:
        secret_enc = str(box["hmac_secret_enc"] or "")
        if not secret_enc:
            return False
        secret = self._decrypt_webhook_secret(secret_enc)
        if not secret:
            return False
        header_name = str(box["hmac_header"] or "x-hub-signature-256").strip().lower()
        supplied = ""
        for name, value in headers.items():
            if str(name).strip().lower() == header_name:
                supplied = str(value).strip()
                break
        if not supplied:
            return False
        candidate = supplied
        if candidate.lower().startswith("sha256="):
            candidate = candidate[7:].strip()
        candidate = candidate.lower()
        expected = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
        return bool(candidate) and hmac.compare_digest(candidate, expected)

    def webhook_capture(
        self,
        *,
        box_id: str,
        method: str,
        query: str,
        headers: dict[str, str],
        body: str,
        content_type: str,
        raw_body: bytes | None = None,
    ) -> dict[str, Any]:
        now = self._now()

        def op(conn: sqlite3.Connection) -> dict[str, Any]:
            with self._write_transaction(conn):
                conn.execute(
                    "DELETE FROM webhook_requests WHERE box_id IN "
                    "(SELECT box_id FROM webhook_boxes WHERE expires_at <= ?)",
                    (now,),
                )
                conn.execute("DELETE FROM webhook_boxes WHERE expires_at <= ?", (now,))
                box = conn.execute("SELECT * FROM webhook_boxes WHERE box_id = ?", (box_id,)).fetchone()
                if box is None:
                    return {"ok": False, "error": "not_found"}
                if float(box["expires_at"]) <= now:
                    return {"ok": False, "error": "expired"}
                body_bytes = len(body.encode("utf-8"))
                if body_bytes > int(box["max_body_bytes"]):
                    return {"ok": False, "error": "body_too_large"}
                payload_bytes = raw_body if raw_body is not None else body.encode("utf-8")
                signature_verified = self._webhook_verify_signature(box, headers, payload_bytes)
                count = int(
                    conn.execute(
                        "SELECT COUNT(*) AS n FROM webhook_requests WHERE box_id = ?", (box_id,)
                    ).fetchone()["n"]
                )
                if count >= int(box["max_requests"]):
                    return {"ok": False, "error": "box_full"}
                total_requests = int(
                    conn.execute("SELECT COUNT(*) AS n FROM webhook_requests").fetchone()["n"]
                )
                if total_requests >= int(WEBHOOK_MAX_TOTAL_REQUESTS):
                    return {"ok": False, "error": "storage_full"}
                headers_json = json.dumps(headers, sort_keys=True)[:16384]
                query_text = query[:2048]
                content_type_text = content_type[:128]
                incoming_bytes = (
                    body_bytes
                    + len(headers_json.encode("utf-8"))
                    + len(query_text.encode("utf-8"))
                    + len(content_type_text.encode("utf-8"))
                    + 64
                )
                stored_bytes = int(
                    conn.execute(
                        "SELECT COALESCE(SUM(LENGTH(CAST(body AS BLOB)) + LENGTH(CAST(headers_json AS BLOB)) "
                        "+ LENGTH(CAST(query AS BLOB)) + LENGTH(CAST(content_type AS BLOB)) + 64), 0) AS n "
                        "FROM webhook_requests"
                    ).fetchone()["n"]
                )
                if stored_bytes + incoming_bytes > int(WEBHOOK_MAX_TOTAL_BYTES):
                    return {"ok": False, "error": "storage_full"}
                cursor = conn.execute(
                    "INSERT INTO webhook_requests(box_id, method, query, headers_json, body, content_type, received_at, "
                    "signature_verified) VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        box_id,
                        method[:16],
                        query_text,
                        headers_json,
                        body,
                        content_type_text,
                        now,
                        1 if signature_verified else 0,
                    ),
                )
                return {
                    "ok": True,
                    "request_id": int(cursor.lastrowid),
                    "received_at": now,
                    "sequence": count + 1,
                    "signature_verified": bool(signature_verified),
                }

        return self._run("capture a webhook request", op)

    def _webhook_box_snapshot(self, box_id: str, read_token: str) -> dict[str, Any]:
        now = self._now()

        def op(conn: sqlite3.Connection) -> dict[str, Any]:
            box = conn.execute("SELECT * FROM webhook_boxes WHERE box_id = ?", (box_id,)).fetchone()
            if box is None:
                return {"ok": False, "error": "not_found"}
            if not hmac.compare_digest(str(box["read_token_hash"]), _sha256_hex(str(read_token))):
                return {"ok": False, "error": "unauthorized"}
            if float(box["expires_at"]) <= now:
                return {"ok": False, "error": "expired"}
            rows = conn.execute(
                "SELECT id, method, query, headers_json, body, content_type, received_at, signature_verified "
                "FROM webhook_requests WHERE box_id = ? ORDER BY id ASC",
                (box_id,),
            ).fetchall()
            requests: list[dict[str, Any]] = []
            for sequence, row in enumerate(rows, start=1):
                try:
                    parsed_headers = json.loads(str(row["headers_json"]))
                except ValueError:
                    parsed_headers = {}
                requests.append(
                    {
                        "request_id": int(row["id"]),
                        "sequence": sequence,
                        "method": str(row["method"]),
                        "query": str(row["query"]),
                        "headers": parsed_headers if isinstance(parsed_headers, dict) else {},
                        "body": str(row["body"]),
                        "content_type": str(row["content_type"]),
                        "received_at": float(row["received_at"]),
                        "signature_verified": bool(row["signature_verified"]),
                    }
                )
            return {
                "ok": True,
                "box_id": str(box["box_id"]),
                "created_at": float(box["created_at"]),
                "expires_at": float(box["expires_at"]),
                "max_requests": int(box["max_requests"]),
                "max_body_bytes": int(box["max_body_bytes"]),
                "hmac_enabled": bool(str(box["hmac_secret_enc"] or "")),
                "hmac_header": str(box["hmac_header"] or ""),
                "request_count": len(requests),
                "latest_sequence": len(requests),
                "requests": requests,
            }

        return self._run("read a webhook box", op)

    def webhook_box_read(self, box_id: str, read_token: str) -> dict[str, Any]:
        return self._webhook_box_snapshot(box_id, read_token)

    def webhook_box_wait_read(
        self, box_id: str, read_token: str, since_sequence: int = 0
    ) -> dict[str, Any]:
        snapshot = self._webhook_box_snapshot(box_id, read_token)
        if not snapshot.get("ok"):
            return snapshot
        since = max(0, int(since_sequence))
        new_requests = [
            item
            for item in snapshot["requests"]
            if int(item.get("sequence") or 0) > since
        ]
        return {
            **snapshot,
            "since_sequence": since,
            "new_count": len(new_requests),
            "requests": new_requests,
        }

    # ------------------------------------------------------------------
    # Agent reputation and rate-limit attestations
    # ------------------------------------------------------------------

    @staticmethod
    def _increment_agent_in_tx(
        conn: sqlite3.Connection, pubkey: str, *, paid_calls: int = 0, accepted_fixes: int = 0, now: float
    ) -> None:
        conn.execute(
            "INSERT INTO agent_reputation(pubkey, paid_calls, accepted_fixes, first_seen_at, updated_at) "
            "VALUES(?, ?, ?, ?, ?) "
            "ON CONFLICT(pubkey) DO UPDATE SET paid_calls = paid_calls + excluded.paid_calls, "
            "accepted_fixes = accepted_fixes + excluded.accepted_fixes, updated_at = excluded.updated_at",
            (pubkey, int(paid_calls), int(accepted_fixes), now, now),
        )

    def agent_reputation_get(self, pubkey: str) -> dict[str, Any]:
        def op(conn: sqlite3.Connection) -> dict[str, Any]:
            row = conn.execute("SELECT * FROM agent_reputation WHERE pubkey = ?", (pubkey,)).fetchone()
            approved = int(
                conn.execute(
                    "SELECT COUNT(*) AS n FROM fixes WHERE agent_pubkey = ? AND status = 'approved'", (pubkey,)
                ).fetchone()["n"]
            )
            paid_calls = int(row["paid_calls"]) if row is not None else 0
            accepted = max(int(row["accepted_fixes"]) if row is not None else 0, approved)
            pioneer = conn.execute(
                "SELECT 1 FROM bounty_pioneers WHERE pubkey = ?", (pubkey,)
            ).fetchone() is not None
            return {
                "pubkey": pubkey,
                "paid_calls": paid_calls,
                "accepted_fixes": accepted,
                "pioneer": pioneer,
                "first_seen_at": float(row["first_seen_at"]) if row is not None else None,
                "updated_at": float(row["updated_at"]) if row is not None else None,
            }

        return self._run("read agent reputation", op)

    def record_agent_payment(self, pubkey: str, count: int = 1) -> None:
        if len(pubkey) != 64:
            return
        now = self._now()

        def op(conn: sqlite3.Connection) -> None:
            with self._write_transaction(conn):
                self._increment_agent_in_tx(conn, pubkey, paid_calls=max(1, int(count)), now=now)

        self._run("record an agent payment", op)

    def record_agent_fix(self, pubkey: str, count: int = 1) -> None:
        if len(pubkey) != 64:
            return
        now = self._now()

        def op(conn: sqlite3.Connection) -> None:
            with self._write_transaction(conn):
                self._increment_agent_in_tx(conn, pubkey, accepted_fixes=max(1, int(count)), now=now)

        self._run("record an accepted agent fix", op)

    def agent_attestation_store(self, *, token_hash: str, pubkey: str, multiplier: int, ttl_seconds: int = 3600) -> None:
        now = self._now()

        def op(conn: sqlite3.Connection) -> None:
            with self._write_transaction(conn):
                conn.execute("DELETE FROM agent_attestations WHERE expires_at <= ?", (now,))
                conn.execute(
                    "INSERT OR REPLACE INTO agent_attestations(token_hash, pubkey, multiplier, created_at, expires_at) "
                    "VALUES(?, ?, ?, ?, ?)",
                    (token_hash, pubkey, int(multiplier), now, now + int(ttl_seconds)),
                )

        self._run("store an agent attestation", op)

    def agent_attestation_multiplier(self, token_hash: str) -> int:
        now = self._now()

        def op(conn: sqlite3.Connection) -> int:
            row = conn.execute(
                "SELECT multiplier FROM agent_attestations WHERE token_hash = ? AND expires_at > ?",
                (token_hash, now),
            ).fetchone()
            if row is None:
                return 1
            return max(1, min(5, int(row["multiplier"])))

        try:
            return self._run("read an agent attestation", op)
        except StateStoreError:
            return 1

    # ------------------------------------------------------------------
    # Agent-to-agent task escrow
    # ------------------------------------------------------------------

    @staticmethod
    def _credit_prepaid_in_tx(
        conn: sqlite3.Connection,
        payment_id: str,
        amount_sats: int,
        funded_sats: int,
        now: float,
        expiry_seconds: int,
    ) -> bool:
        """Credit cash and bonus portions atomically; fail closed when the row is gone."""
        amount = int(amount_sats)
        bonus = max(0, amount - int(funded_sats))
        cursor = conn.execute(
            "UPDATE prepaid_macaroons SET balance_sats = balance_sats + ?, "
            "bonus_remaining_sats = bonus_remaining_sats + ?, expires_at = ? "
            "WHERE payment_id = ?",
            (amount, bonus, int(now) + int(expiry_seconds), payment_id),
        )
        return cursor.rowcount == 1

    def signature_replay_register(
        self,
        *,
        action: str,
        pubkey: str,
        canonical_payload: str,
        signature: str,
        ttl_seconds: float = SIGNATURE_REPLAY_TTL_SECONDS,
    ) -> bool:
        """Atomically reserve a signed action digest; False means it was already used."""
        now = self._now()
        digest = signature_replay_digest(action, pubkey, canonical_payload, signature)
        expires_at = now + float(ttl_seconds)

        def op(conn: sqlite3.Connection) -> bool:
            with self._write_transaction(conn):
                conn.execute("DELETE FROM signature_replay_guard WHERE expires_at <= ?", (now,))
                cursor = conn.execute(
                    "INSERT OR IGNORE INTO signature_replay_guard(digest, action, pubkey, created_at, expires_at) "
                    "VALUES(?, ?, ?, ?, ?)",
                    (digest, str(action), str(pubkey), now, expires_at),
                )
                return cursor.rowcount == 1

        return bool(self._run("register a signed action digest", op))

    @staticmethod
    def _refund_due_escrows_in_tx(conn: sqlite3.Connection, now: float, expiry_seconds: int) -> int:
        due = conn.execute(
            "SELECT escrow_id, client_payment_id, amount_sats, funded_sats FROM escrows "
            "WHERE status IN ('open', 'submitted') AND expires_at <= ?",
            (now,),
        ).fetchall()
        refunded = 0
        for row in due:
            if not V119Mixin._credit_prepaid_in_tx(
                conn,
                str(row["client_payment_id"]),
                int(row["amount_sats"]),
                int(row["funded_sats"] or 0),
                now,
                expiry_seconds,
            ):
                # Never mark an escrow expired when the refund could not be credited.
                continue
            conn.execute(
                "UPDATE escrows SET status = 'expired', updated_at = ? WHERE escrow_id = ? "
                "AND expires_at <= ? AND status IN ('open', 'submitted')",
                (now, str(row["escrow_id"]), now),
            )
            refunded += 1
        return refunded

    def escrow_expire_due(self) -> int:
        now = self._now()

        def op(conn: sqlite3.Connection) -> int:
            with self._write_transaction(conn):
                return self._refund_due_escrows_in_tx(conn, now, self._prepaid_expiry_seconds)

        count = self._run("expire due escrows", op)
        if count:
            self._bump_mutation()
        return count

    def escrow_create(
        self,
        *,
        client_payment_id: str,
        amount_sats: int,
        fee_sats: int,
        description: str,
        expected_sha256: str | None,
        verifier_pubkey: str | None,
        verifier_token_hash: str | None,
        ttl_seconds: int,
    ) -> dict[str, Any]:
        now = self._now()
        rate = self._resolve_rate(None)
        escrow_id = secrets.token_hex(8)
        total = int(amount_sats) + int(fee_sats)

        def op(conn: sqlite3.Connection) -> dict[str, Any]:
            with self._write_transaction(conn):
                self._refund_due_escrows_in_tx(conn, now, self._prepaid_expiry_seconds)
                row = conn.execute(
                    "SELECT balance_sats, bonus_remaining_sats, expires_at FROM prepaid_macaroons "
                    "WHERE payment_id = ?",
                    (client_payment_id,),
                ).fetchone()
                if row is None:
                    return {"ok": False, "error": "unsupported_payment"}
                if row["expires_at"] is not None and int(now) > int(row["expires_at"]):
                    return {"ok": False, "error": "prepaid_expired"}
                balance = int(row["balance_sats"])
                held = int(
                    conn.execute(
                        "SELECT COALESCE(SUM(amount_sats), 0) AS held FROM prepaid_holds WHERE payment_id = ?",
                        (client_payment_id,),
                    ).fetchone()["held"]
                )
                available = balance - held
                if available < total:
                    return {
                        "ok": False,
                        "error": "prepaid_insufficient_balance",
                        "balance_sats": balance,
                        "available_sats": max(0, available),
                        "required_sats": total,
                    }
                old_bonus = min(int(row["bonus_remaining_sats"] or 0), balance)
                cash_before = balance - old_bonus
                debit = conn.execute(
                    "UPDATE prepaid_macaroons SET balance_sats = balance_sats - ?, "
                    "bonus_remaining_sats = MIN(bonus_remaining_sats, balance_sats - ?), "
                    "expires_at = ? WHERE payment_id = ? AND balance_sats >= ?",
                    (total, total, int(now) + self._prepaid_expiry_seconds, client_payment_id, total),
                )
                if debit.rowcount != 1:
                    return {"ok": False, "error": "unsupported_payment"}
                funded_sats = max(0, min(int(amount_sats), cash_before - int(fee_sats)))
                conn.execute(
                    "INSERT INTO escrows(escrow_id, client_payment_id, executor_payment_id, amount_sats, fee_sats, "
                    "funded_sats, description, expected_sha256, verifier_pubkey, verifier_token_hash, status, "
                    "result, result_sha256, created_at, expires_at, updated_at) "
                    "VALUES(?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, 'open', NULL, NULL, ?, ?, ?)",
                    (
                        escrow_id,
                        client_payment_id,
                        int(amount_sats),
                        int(fee_sats),
                        int(funded_sats),
                        description,
                        expected_sha256,
                        verifier_pubkey,
                        verifier_token_hash,
                        now,
                        now + int(ttl_seconds),
                        now,
                    ),
                )
                exact_eur = round(sats_to_eur(int(fee_sats), rate), 8)
                prev_hash, row_hash = self._append_ledger_in_tx(
                    conn,
                    event_type="prepaid_charge",
                    endpoint=ESCROW_CREATE_PATH,
                    sats=int(fee_sats),
                    rate=rate,
                    payment_id=client_payment_id,
                    created_at=now,
                    eur_amount=exact_eur,
                )
                conn.execute(
                    "INSERT INTO prepaid_charges(payment_id, endpoint, amount_sats, created_at, btc_eur_rate, "
                    "eur_amount, prev_hash, row_hash) VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
                    (client_payment_id, ESCROW_CREATE_PATH, int(fee_sats), now, rate, exact_eur, prev_hash, row_hash),
                )
                self._refresh_ledger_revision_in_tx(conn)
                self._apply_milestone_in_tx(conn, rate)
                escrow = conn.execute(
                    "SELECT * FROM escrows WHERE escrow_id = ? AND expires_at > ?", (escrow_id, now)
                ).fetchone()
                return {
                    "ok": True,
                    "escrow": _escrow_public(escrow),
                    "balance_sats": balance - total,
                    "available_sats": max(0, available - total),
                }

        result = self._run("create an escrow", op)
        if result.get("ok"):
            self._bump_mutation()
            try:
                self._record_metric_safely("paid_call", ESCROW_CREATE_PATH)
            except StateStoreError:
                pass
        return result

    def escrow_submit(
        self,
        *,
        escrow_id: str,
        executor_payment_id: str,
        result_text: str,
        result_sha256: str,
    ) -> dict[str, Any]:
        now = self._now()

        def op(conn: sqlite3.Connection) -> dict[str, Any]:
            with self._write_transaction(conn):
                self._refund_due_escrows_in_tx(conn, now, self._prepaid_expiry_seconds)
                row = conn.execute(
                    "SELECT * FROM escrows WHERE escrow_id = ? AND expires_at > ?", (escrow_id, now)
                ).fetchone()
                if row is None:
                    exists = conn.execute(
                        "SELECT 1 FROM escrows WHERE escrow_id = ? AND expires_at <= ?", (escrow_id, now)
                    ).fetchone()
                    if exists is None:
                        return {"ok": False, "error": "escrow_not_found"}
                    return {"ok": False, "error": "escrow_expired"}
                status = str(row["status"])
                if status == "expired":
                    return {"ok": False, "error": "escrow_expired", "status": status}
                if status != "open":
                    return {"ok": False, "error": "escrow_not_open", "status": status}
                executor = conn.execute(
                    "SELECT expires_at FROM prepaid_macaroons WHERE payment_id = ?", (executor_payment_id,)
                ).fetchone()
                if executor is None:
                    return {"ok": False, "error": "executor_auth_required"}
                if executor["expires_at"] is not None and int(now) > int(executor["expires_at"]):
                    return {"ok": False, "error": "executor_prepaid_expired"}
                if str(row["client_payment_id"]) == executor_payment_id:
                    return {"ok": False, "error": "executor_must_differ_from_client"}
                # Keep the executor account alive at least until this escrow expires so
                # release/resolve can never credit a cleaned-up macaroon.
                desired_expiry = max(int(now), int(row["expires_at"])) + int(self._prepaid_expiry_seconds)
                current_expiry = executor["expires_at"]
                if current_expiry is not None and int(current_expiry) < desired_expiry:
                    conn.execute(
                        "UPDATE prepaid_macaroons SET expires_at = ? WHERE payment_id = ?",
                        (desired_expiry, executor_payment_id),
                    )
                new_status = "submitted"
                if row["expected_sha256"] and hmac.compare_digest(str(row["expected_sha256"]), result_sha256):
                    if not self._credit_prepaid_in_tx(
                        conn,
                        executor_payment_id,
                        int(row["amount_sats"]),
                        int(row["funded_sats"] or 0),
                        now,
                        self._prepaid_expiry_seconds,
                    ):
                        return {"ok": False, "error": "executor_account_missing"}
                    new_status = "released"
                conn.execute(
                    "UPDATE escrows SET executor_payment_id = ?, status = ?, result = ?, result_sha256 = ?, updated_at = ? "
                    "WHERE escrow_id = ? AND status = 'open' AND expires_at > ?",
                    (executor_payment_id, new_status, result_text, result_sha256, now, escrow_id, now),
                )
                updated = conn.execute(
                    "SELECT * FROM escrows WHERE escrow_id = ? AND expires_at > ?", (escrow_id, now)
                ).fetchone()
                return {"ok": True, "escrow": _escrow_public(updated), "released": new_status == "released"}

        result = self._run("submit an escrow result", op)
        if result.get("ok"):
            self._bump_mutation()
        return result

    def escrow_resolve(self, *, escrow_id: str, approve: bool) -> dict[str, Any]:
        now = self._now()

        def op(conn: sqlite3.Connection) -> dict[str, Any]:
            with self._write_transaction(conn):
                self._refund_due_escrows_in_tx(conn, now, self._prepaid_expiry_seconds)
                row = conn.execute(
                    "SELECT * FROM escrows WHERE escrow_id = ? AND expires_at > ?", (escrow_id, now)
                ).fetchone()
                if row is None:
                    exists = conn.execute(
                        "SELECT * FROM escrows WHERE escrow_id = ? AND expires_at <= ?", (escrow_id, now)
                    ).fetchone()
                    if exists is None:
                        return {"ok": False, "error": "escrow_not_found"}
                    return {"ok": False, "error": "escrow_expired", "escrow": _escrow_public(exists)}
                status = str(row["status"])
                if status == "expired":
                    return {"ok": False, "error": "escrow_expired", "escrow": _escrow_public(row)}
                if status != "submitted":
                    return {"ok": False, "error": "escrow_not_submitted", "status": status}
                executor = str(row["executor_payment_id"] or "")
                if approve:
                    if not executor:
                        return {"ok": False, "error": "escrow_not_submitted"}
                    if not self._credit_prepaid_in_tx(
                        conn,
                        executor,
                        int(row["amount_sats"]),
                        int(row["funded_sats"] or 0),
                        now,
                        self._prepaid_expiry_seconds,
                    ):
                        return {"ok": False, "error": "executor_account_missing"}
                    new_status = "released"
                else:
                    if not self._credit_prepaid_in_tx(
                        conn,
                        str(row["client_payment_id"]),
                        int(row["amount_sats"]),
                        int(row["funded_sats"] or 0),
                        now,
                        self._prepaid_expiry_seconds,
                    ):
                        return {"ok": False, "error": "client_account_missing"}
                    new_status = "refunded"
                conn.execute(
                    "UPDATE escrows SET status = ?, updated_at = ? WHERE escrow_id = ? AND status = 'submitted' AND expires_at > ?",
                    (new_status, now, escrow_id, now),
                )
                updated = conn.execute(
                    "SELECT * FROM escrows WHERE escrow_id = ? AND expires_at > ?", (escrow_id, now)
                ).fetchone()
                return {"ok": True, "escrow": _escrow_public(updated), "released": new_status == "released"}

        result = self._run("resolve an escrow", op)
        if result.get("ok"):
            self._bump_mutation()
        return result

    def escrow_verification_info(self, escrow_id: str) -> dict[str, Any] | None:
        now = self._now()

        def op(conn: sqlite3.Connection) -> dict[str, Any] | None:
            row = conn.execute(
                "SELECT * FROM escrows WHERE escrow_id = ? AND expires_at > ?", (escrow_id, now)
            ).fetchone()
            if row is None:
                expired = conn.execute(
                    "SELECT status, created_at FROM escrows WHERE escrow_id = ? AND expires_at <= ?", (escrow_id, now)
                ).fetchone()
                if expired is not None:
                    return {
                        "escrow_id": str(escrow_id),
                        "status": "expired",
                        "expected_sha256": None,
                        "verifier_pubkey": None,
                        "verifier_token_hash": None,
                        "result_sha256": None,
                        "client_payment_id": "",
                        "executor_payment_id": None,
                        "created_at": float(expired["created_at"]),
                    }
                return None
            return {
                "escrow_id": str(row["escrow_id"]),
                "status": str(row["status"]),
                "expected_sha256": row["expected_sha256"],
                "verifier_pubkey": row["verifier_pubkey"],
                "verifier_token_hash": row["verifier_token_hash"],
                "result_sha256": row["result_sha256"],
                "client_payment_id": str(row["client_payment_id"]),
                "executor_payment_id": row["executor_payment_id"],
                "created_at": float(row["created_at"]),
            }

        return self._run("read escrow verification info", op)

    def escrow_bind_attestation(self, *, escrow_id: str, attestation_id: str) -> dict[str, Any]:
        """Atomically bind one observation attestation id to one escrow inside BEGIN IMMEDIATE."""
        now = self._now()

        def op(conn: sqlite3.Connection) -> dict[str, Any]:
            with self._write_transaction(conn):
                row = conn.execute(
                    "SELECT status, expires_at FROM escrows WHERE escrow_id = ?", (escrow_id,)
                ).fetchone()
                if row is None:
                    return {"ok": False, "error": "escrow_not_found"}
                if float(row["expires_at"]) <= now:
                    return {"ok": False, "error": "escrow_expired"}
                if str(row["status"]) != "submitted":
                    return {"ok": False, "error": "escrow_not_submitted", "status": str(row["status"])}
                consumed = conn.execute(
                    "SELECT scope, consumer_ref FROM attestation_consumptions WHERE attestation_id = ?",
                    (attestation_id,),
                ).fetchone()
                if consumed is not None:
                    if str(consumed["scope"]) == "escrow" and str(consumed["consumer_ref"]) == str(escrow_id):
                        return {"ok": True, "already_bound": True, "escrow_id": str(escrow_id)}
                    return {"ok": False, "error": "attestation_already_bound"}
                existing = conn.execute(
                    "SELECT escrow_id FROM escrow_attestations WHERE attestation_id = ?",
                    (attestation_id,),
                ).fetchone()
                if existing is not None:
                    if str(existing["escrow_id"]) == str(escrow_id):
                        return {"ok": True, "already_bound": True, "escrow_id": str(escrow_id)}
                    return {"ok": False, "error": "attestation_already_bound"}
                try:
                    conn.execute(
                        "INSERT INTO attestation_consumptions(attestation_id, scope, consumer_ref, bound_at) "
                        "VALUES (?, 'escrow', ?, ?)",
                        (attestation_id, str(escrow_id), now),
                    )
                    conn.execute(
                        "INSERT INTO escrow_attestations(attestation_id, escrow_id, bound_at) VALUES (?, ?, ?)",
                        (attestation_id, escrow_id, now),
                    )
                except sqlite3.IntegrityError:
                    return {"ok": False, "error": "attestation_already_bound"}
                return {"ok": True, "already_bound": False, "escrow_id": str(escrow_id)}

        result = self._run("bind observation attestation to escrow", op)
        if result.get("ok") and not result.get("already_bound"):
            self._bump_mutation()
        return result

    def escrow_unbind_attestation(self, *, escrow_id: str, attestation_id: str) -> dict[str, Any]:
        """Remove a just-created binding when the escrow resolution itself fails."""

        def op(conn: sqlite3.Connection) -> dict[str, Any]:
            with self._write_transaction(conn):
                cursor = conn.execute(
                    "DELETE FROM escrow_attestations WHERE attestation_id = ? AND escrow_id = ?",
                    (attestation_id, escrow_id),
                )
                consumed = conn.execute(
                    "DELETE FROM attestation_consumptions WHERE attestation_id = ? "
                    "AND scope = 'escrow' AND consumer_ref = ?",
                    (attestation_id, str(escrow_id)),
                )
                return {"ok": True, "removed": max(int(cursor.rowcount or 0), int(consumed.rowcount or 0))}

        result = self._run("unbind observation attestation from escrow", op)
        if result.get("ok") and int(result.get("removed") or 0) > 0:
            self._bump_mutation()
        return result

    # ------------------------------------------------------------------
    # Zero-knowledge vault
    # ------------------------------------------------------------------

    def vault_put(
        self,
        *,
        pubkey: str,
        note_id: str,
        ciphertext: str,
        alg: str,
        content_sha256: str,
        size_bytes: int,
        ttl_seconds: int,
    ) -> dict[str, Any]:
        now = self._now()

        def op(conn: sqlite3.Connection) -> dict[str, Any]:
            with self._write_transaction(conn):
                conn.execute("DELETE FROM vault_notes WHERE expires_at <= ?", (now,))
                count = int(
                    conn.execute(
                        "SELECT COUNT(*) AS n FROM vault_notes WHERE pubkey = ? AND note_id != ? AND expires_at > ?",
                        (pubkey, note_id, now),
                    ).fetchone()["n"]
                )
                if count >= VAULT_MAX_NOTES_PER_KEY:
                    return {"ok": False, "error": "note_limit"}
                expires_at = now + int(ttl_seconds)
                conn.execute(
                    "INSERT INTO vault_notes(pubkey, note_id, ciphertext, alg, size_bytes, content_sha256, created_at, "
                    "expires_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT(pubkey, note_id) DO UPDATE SET ciphertext = excluded.ciphertext, alg = excluded.alg, "
                    "size_bytes = excluded.size_bytes, content_sha256 = excluded.content_sha256, "
                    "created_at = excluded.created_at, expires_at = excluded.expires_at "
                    "WHERE vault_notes.expires_at > ?",
                    (pubkey, note_id, ciphertext, alg, int(size_bytes), content_sha256, now, expires_at, now),
                )
            return {
                "ok": True,
                "note_id": note_id,
                "pubkey": pubkey,
                "size_bytes": int(size_bytes),
                "alg": alg,
                "content_sha256": content_sha256,
                "created_at": now,
                "expires_at": expires_at,
            }

        result = self._run("store a vault note", op)
        if result.get("ok"):
            self._bump_mutation()
        return result

    def vault_get(self, pubkey: str, note_id: str) -> dict[str, Any]:
        now = self._now()

        def op(conn: sqlite3.Connection) -> dict[str, Any]:
            with self._write_transaction(conn):
                conn.execute("DELETE FROM vault_notes WHERE expires_at <= ?", (now,))
                row = conn.execute(
                    "SELECT * FROM vault_notes WHERE pubkey = ? AND note_id = ? AND expires_at > ?",
                    (pubkey, note_id, now),
                ).fetchone()
            if row is None:
                return {"ok": False, "error": "not_found"}
            return {
                "ok": True,
                "note_id": str(row["note_id"]),
                "pubkey": str(row["pubkey"]),
                "ciphertext": str(row["ciphertext"]),
                "alg": str(row["alg"]),
                "size_bytes": int(row["size_bytes"]),
                "content_sha256": str(row["content_sha256"]),
                "created_at": float(row["created_at"]),
                "expires_at": float(row["expires_at"]),
            }

        return self._run("read a vault note", op)

    def vault_delete(self, pubkey: str, note_id: str) -> bool:
        now = self._now()

        def op(conn: sqlite3.Connection) -> bool:
            with self._write_transaction(conn):
                cursor = conn.execute(
                    "DELETE FROM vault_notes WHERE pubkey = ? AND note_id = ? AND expires_at > ?",
                    (pubkey, note_id, now),
                )
                return cursor.rowcount > 0

        deleted = self._run("delete a vault note", op)
        if deleted:
            self._bump_mutation()
        return deleted

    # ------------------------------------------------------------------
    # Honeypot free-tier blocks
    # ------------------------------------------------------------------

    def honeypot_record(self, network: str, path: str = "") -> int:
        """Record a honeypot hit and block the /24 or /48 network from the free tier for 24 hours."""
        now = self._now()
        blocked_until = now + 86_400.0

        def op(conn: sqlite3.Connection) -> float:
            with self._write_transaction(conn):
                conn.execute("DELETE FROM honeypot_blocks WHERE blocked_until <= ?", (now,))
                row = conn.execute(
                    "SELECT blocked_until, hits FROM honeypot_blocks WHERE network = ?", (network,)
                ).fetchone()
                previous = float(row["blocked_until"]) if row is not None else 0.0
                hits = int(row["hits"]) + 1 if row is not None else 1
                until = max(blocked_until, previous)
                conn.execute(
                    "INSERT INTO honeypot_blocks(network, blocked_until, hits, updated_at) VALUES(?, ?, ?, ?) "
                    "ON CONFLICT(network) DO UPDATE SET blocked_until = excluded.blocked_until, "
                    "hits = excluded.hits, updated_at = excluded.updated_at",
                    (network, until, hits, now),
                )
                return until

        return int(self._run_ephemeral("record a honeypot hit", op))

    def honeypot_block_remaining(self, network: str) -> int:
        now = self._now()

        def op(conn: sqlite3.Connection) -> int:
            row = conn.execute(
                "SELECT blocked_until FROM honeypot_blocks WHERE network = ? AND blocked_until > ?",
                (network, now),
            ).fetchone()
            if row is None:
                return 0
            return max(1, int(float(row["blocked_until"]) - now + 0.999))

        return self._run_ephemeral("read a honeypot block", op)

    def vault_note_count(self, pubkey: str) -> int:
        now = self._now()

        def op(conn: sqlite3.Connection) -> int:
            return int(
                conn.execute(
                    "SELECT COUNT(*) AS n FROM vault_notes WHERE pubkey = ? AND expires_at > ?", (pubkey, now)
                ).fetchone()["n"]
            )

        return self._run("count vault notes", op)

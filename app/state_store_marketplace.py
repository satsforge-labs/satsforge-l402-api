"""StateStore mixin for the Community Marketplace."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import sqlite3
from typing import Any

from .errors import StateStoreError
from .marketplace import (
    MARKETPLACE_FEE_MIN_SATS,
    MARKETPLACE_MAX_ACTIVE_TOOLS,
    MARKETPLACE_MAX_PRICE_SATS,
    MARKETPLACE_MIN_PRICE_SATS,
    MARKETPLACE_PAYOUT_MIN_SATS,
    marketplace_fee,
)


def _token_hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


class MarketplaceMixin:
    """Marketplace tools, calls, maker earnings and payout requests in SQLite."""

    def marketplace_get_tool(self, slug: str, *, active_only: bool = True) -> dict[str, Any] | None:
        slug = str(slug)

        def op(conn: sqlite3.Connection) -> dict[str, Any] | None:
            if active_only:
                row = conn.execute(
                    "SELECT * FROM marketplace_tools WHERE slug = ? AND status = 'active'", (slug,)
                ).fetchone()
            else:
                row = conn.execute("SELECT * FROM marketplace_tools WHERE slug = ?", (slug,)).fetchone()
            return dict(row) if row is not None else None

        return self._run("read a marketplace tool", op)

    def marketplace_list_tools(self) -> list[dict[str, Any]]:
        def op(conn: sqlite3.Connection) -> list[dict[str, Any]]:
            rows = conn.execute(
                "SELECT slug, name, description, price_sats, status, created_at, updated_at "
                "FROM marketplace_tools WHERE status = 'active' ORDER BY created_at ASC, slug ASC"
            ).fetchall()
            return [dict(row) for row in rows]

        return self._run("list marketplace tools", op)

    def marketplace_register(
        self,
        *,
        slug: str,
        name: str,
        description: str,
        target_url: str,
        target_pinned_ips: tuple[str, ...] | list[str] | str = (),
        price_sats: int,
        payout_macaroon_hash: str = "",
        payout_lightning_address: str = "",
        payout_pubkey: str = "",
        maker_token_hash: str,
    ) -> dict[str, Any]:
        now = self._now()
        price = int(price_sats)
        if price < MARKETPLACE_MIN_PRICE_SATS or price > MARKETPLACE_MAX_PRICE_SATS:
            return {"ok": False, "error": "invalid_price"}
        if isinstance(target_pinned_ips, str):
            pinned_text = ",".join(
                part.strip() for part in target_pinned_ips.split(",") if part.strip()
            )
        else:
            pinned_text = ",".join(
                str(ip).strip() for ip in target_pinned_ips if str(ip).strip()
            )

        def op(conn: sqlite3.Connection) -> dict[str, Any]:
            with self._write_transaction(conn):
                exists = conn.execute(
                    "SELECT 1 FROM marketplace_tools WHERE slug = ?", (slug,)
                ).fetchone()
                if exists is not None:
                    return {"ok": False, "error": "slug_taken"}
                active = int(
                    conn.execute(
                        "SELECT COUNT(*) AS n FROM marketplace_tools WHERE status = 'active'"
                    ).fetchone()["n"]
                )
                if active >= MARKETPLACE_MAX_ACTIVE_TOOLS:
                    return {"ok": False, "error": "limit_reached"}
                conn.execute(
                    "INSERT INTO marketplace_tools(slug, name, description, target_url, "
                    "target_pinned_ips, price_sats, payout_macaroon_hash, payout_lightning_address, "
                    "payout_pubkey, maker_token_hash, status, created_at, updated_at) "
                    "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?)",
                    (
                        slug,
                        name,
                        description,
                        target_url,
                        pinned_text,
                        int(price_sats),
                        payout_macaroon_hash,
                        payout_lightning_address,
                        payout_pubkey,
                        maker_token_hash,
                        now,
                        now,
                    ),
                )
                conn.execute(
                    "INSERT INTO marketplace_earnings(slug, total_earned_sats, total_calls, available_sats, "
                    "paid_out_sats, updated_at) VALUES(?, 0, 0, 0, 0, ?)",
                    (slug, now),
                )
            return {"ok": True, "slug": slug, "created_at": now}

        result = self._run("register a marketplace tool", op)
        if result.get("ok"):
            self._bump_mutation()
        return result

    def _credit_marketplace_call_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        slug: str,
        price_sats: int,
        payment_id: str,
        tx_hash: str,
        now: float,
    ) -> dict[str, Any]:
        """Insert a paid call and credit the maker inside the caller's transaction."""
        price = int(price_sats)
        if price < MARKETPLACE_MIN_PRICE_SATS:
            return {"ok": False, "error": "invalid_price"}
        fee, maker = marketplace_fee(price)
        if fee + maker != price:
            return {"ok": False, "error": "fee_invariant_violation"}
        row = conn.execute(
            "SELECT price_sats, status FROM marketplace_tools WHERE slug = ?", (str(slug),)
        ).fetchone()
        if row is None or str(row["status"]) != "active":
            return {"ok": False, "error": "not_found"}
        if int(row["price_sats"]) != price:
            return {"ok": False, "error": "price_changed"}
        payment_ref = str(payment_id or "")
        tx_ref = str(tx_hash or "").lower()
        existing = None
        for column, value, error in (
            ("payment_id", payment_ref, "payment_id_already_used"),
            ("tx_hash", tx_ref, "tx_hash_already_used"),
        ):
            if not value:
                continue
            existing = conn.execute(
                "SELECT slug, price_sats, fee_sats, maker_sats FROM marketplace_calls "
                f"WHERE {column} = ?",
                (value,),
            ).fetchone()
            if existing is None:
                continue
            if str(existing["slug"]) == str(slug) and int(existing["price_sats"]) == price:
                return {
                    "ok": True,
                    "replay": True,
                    "fee_sats": int(existing["fee_sats"]),
                    "maker_sats": int(existing["maker_sats"]),
                    "payment_id": payment_ref,
                    "tx_hash": tx_ref,
                }
            return {"ok": False, "error": error}
        conn.execute(
            "INSERT INTO marketplace_calls(slug, price_sats, fee_sats, maker_sats, payment_id, "
            "tx_hash, created_at) VALUES(?, ?, ?, ?, ?, ?, ?)",
            (str(slug), price, fee, maker, payment_ref, tx_ref, now),
        )
        cursor = conn.execute(
            "UPDATE marketplace_earnings SET total_earned_sats = total_earned_sats + ?, "
            "available_sats = available_sats + ?, total_calls = total_calls + 1, updated_at = ? "
            "WHERE slug = ?",
            (maker, maker, now, str(slug)),
        )
        if int(cursor.rowcount or 0) != 1:
            raise StateStoreError("Marketplace earnings row is missing.")
        return {
            "ok": True,
            "fee_sats": fee,
            "maker_sats": maker,
            "payment_id": str(payment_id or ""),
            "tx_hash": str(tx_hash or "").lower(),
        }

    def marketplace_record_call(
        self,
        slug: str,
        price_sats: int,
        *,
        payment_id: str = "",
        tx_hash: str = "",
    ) -> dict[str, Any]:
        now = self._now()

        def op(conn: sqlite3.Connection) -> dict[str, Any]:
            with self._write_transaction(conn):
                return self._credit_marketplace_call_in_tx(
                    conn,
                    slug=slug,
                    price_sats=price_sats,
                    payment_id=payment_id,
                    tx_hash=tx_hash,
                    now=now,
                )

        result = self._run("record a marketplace call", op)
        if result.get("ok"):
            self._bump_mutation()
        return result

    @staticmethod
    def _debit_maker_balance_in_tx(
        conn: sqlite3.Connection, slug: str, amount_sats: int, now: float
    ) -> bool:
        """Debit a maker balance with one conditional UPDATE guarded against overdraw."""
        amount = int(amount_sats)
        if amount <= 0:
            return False
        cursor = conn.execute(
            "UPDATE marketplace_earnings SET available_sats = available_sats - ?, updated_at = ? "
            "WHERE slug = ? AND available_sats >= ?",
            (amount, now, str(slug), amount),
        )
        return int(cursor.rowcount or 0) == 1

    def marketplace_verify_maker(
        self,
        slug: str,
        *,
        maker_token: str | None = None,
        payout_macaroon_key: str | None = None,
    ) -> dict[str, Any] | None:
        tool = self.marketplace_get_tool(slug)
        if tool is None:
            return None
        supplied_token = str(maker_token or "")
        supplied_key = str(payout_macaroon_key or "")
        token_ok = bool(supplied_token) and hmac.compare_digest(
            _token_hash(supplied_token), str(tool["maker_token_hash"])
        )
        key_ok = bool(supplied_key) and bool(tool["payout_macaroon_hash"]) and hmac.compare_digest(
            _token_hash(supplied_key), str(tool["payout_macaroon_hash"])
        )
        if not (token_ok or key_ok):
            return None
        return tool

    def marketplace_earnings(self, slug: str) -> dict[str, Any] | None:
        def op(conn: sqlite3.Connection) -> dict[str, Any] | None:
            row = conn.execute(
                "SELECT t.slug, t.name, t.price_sats, t.payout_lightning_address, t.payout_pubkey, "
                "t.payout_macaroon_hash, t.status, e.total_earned_sats, e.total_calls, "
                "e.available_sats, e.paid_out_sats, e.updated_at "
                "FROM marketplace_tools t JOIN marketplace_earnings e ON e.slug = t.slug "
                "WHERE t.slug = ?",
                (slug,),
            ).fetchone()
            if row is None:
                return None
            pending_rows = conn.execute(
                "SELECT payout_id, amount_sats, status, created_at FROM marketplace_payouts "
                "WHERE slug = ? ORDER BY id DESC LIMIT 10",
                (slug,),
            ).fetchall()
            pending = [dict(item) for item in pending_rows]
            reserved = sum(
                int(item["amount_sats"]) for item in pending if str(item["status"]) == "pending"
            )
            fee_total = int(
                conn.execute(
                    "SELECT COALESCE(SUM(fee_sats), 0) AS n FROM marketplace_calls WHERE slug = ?",
                    (slug,),
                ).fetchone()["n"]
            )
            return {
                "slug": str(row["slug"]),
                "name": str(row["name"]),
                "status": str(row["status"]),
                "price_sats": int(row["price_sats"]),
                "total_calls": int(row["total_calls"]),
                "total_earned_sats": int(row["total_earned_sats"]),
                "available_sats": int(row["available_sats"]),
                "pending_payout_sats": reserved,
                "paid_out_sats": int(row["paid_out_sats"]),
                "platform_fee_sats_paid": fee_total,
                "payout_lightning_address": str(row["payout_lightning_address"]),
                "payout_pubkey": str(row["payout_pubkey"]),
                "has_payout_macaroon_key": bool(row["payout_macaroon_hash"]),
                "payout_methods": [
                    "prepaid_l402_credit",
                    *(["lightning_address"] if row["payout_lightning_address"] else []),
                    *(["nostr_pubkey"] if row["payout_pubkey"] else []),
                ],
                "min_payout_sats": MARKETPLACE_PAYOUT_MIN_SATS,
                "payouts": pending,
                "updated_at": float(row["updated_at"]),
            }

        return self._run("read marketplace earnings", op)

    def marketplace_request_payout(self, slug: str) -> dict[str, Any]:
        now = self._now()
        payout_id = secrets.token_hex(8)

        def op(conn: sqlite3.Connection) -> dict[str, Any]:
            with self._write_transaction(conn):
                row = conn.execute(
                    "SELECT t.slug, t.payout_lightning_address, t.payout_pubkey, t.payout_macaroon_hash, "
                    "e.available_sats FROM marketplace_tools t JOIN marketplace_earnings e ON e.slug = t.slug "
                    "WHERE t.slug = ? AND t.status = 'active'",
                    (slug,),
                ).fetchone()
                if row is None:
                    return {"ok": False, "error": "not_found"}
                available = int(row["available_sats"])
                if available < MARKETPLACE_PAYOUT_MIN_SATS:
                    return {
                        "ok": False,
                        "error": "below_minimum",
                        "available_sats": available,
                        "min_payout_sats": MARKETPLACE_PAYOUT_MIN_SATS,
                    }
                if row["payout_lightning_address"]:
                    target_type = "lightning_address"
                    target = str(row["payout_lightning_address"])
                elif row["payout_pubkey"]:
                    target_type = "nostr_pubkey"
                    target = str(row["payout_pubkey"])
                else:
                    target_type = "prepaid_macaroon_key"
                    target = "on-file"
                if not self._debit_maker_balance_in_tx(conn, slug, available, now):
                    return {
                        "ok": False,
                        "error": "insufficient_balance",
                        "available_sats": 0,
                        "min_payout_sats": MARKETPLACE_PAYOUT_MIN_SATS,
                    }
                conn.execute(
                    "INSERT INTO marketplace_payouts(payout_id, slug, amount_sats, target_type, target, "
                    "status, created_at) VALUES(?, ?, ?, ?, ?, 'pending', ?)",
                    (payout_id, slug, available, target_type, target, now),
                )
            return {
                "ok": True,
                "payout_id": payout_id,
                "slug": slug,
                "amount_sats": available,
                "target_type": target_type,
                "target": target,
                "status": "pending",
                "requested_at": now,
            }

        result = self._run("request a marketplace payout", op)
        if result.get("ok"):
            self._bump_mutation()
        return result

    def marketplace_stats(self) -> dict[str, Any]:
        def op(conn: sqlite3.Connection) -> dict[str, Any]:
            tools = int(
                conn.execute(
                    "SELECT COUNT(*) AS n FROM marketplace_tools WHERE status = 'active'"
                ).fetchone()["n"]
            )
            calls = conn.execute(
                "SELECT COUNT(*) AS n, COALESCE(SUM(price_sats), 0) AS gross, "
                "COALESCE(SUM(fee_sats), 0) AS fees, COALESCE(SUM(maker_sats), 0) AS maker "
                "FROM marketplace_calls"
            ).fetchone()
            pending = int(
                conn.execute(
                    "SELECT COALESCE(SUM(amount_sats), 0) AS n FROM marketplace_payouts WHERE status = 'pending'"
                ).fetchone()["n"]
            )
            available = int(
                conn.execute(
                    "SELECT COALESCE(SUM(available_sats), 0) AS n FROM marketplace_earnings"
                ).fetchone()["n"]
            )
            return {
                "active_tools": tools,
                "total_calls": int(calls["n"]),
                "gross_volume_sats": int(calls["gross"]),
                "platform_fee_revenue_sats": int(calls["fees"]),
                "maker_earnings_total_sats": int(calls["maker"]),
                "maker_available_sats": available,
                "maker_pending_payout_sats": pending,
                "fee_min_sats": MARKETPLACE_FEE_MIN_SATS,
            }

        return self._run("read marketplace totals", op)

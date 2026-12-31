"""StateStore mixin: Invoice challenge reuse and anti-flooding quotas.

Kept separate from the public StateStore facade so each area can be tested and
reviewed on its own without changing the database contract.
"""

from __future__ import annotations

import logging
import math
import sqlite3
import uuid
from .catalog import TOPUP_PATH
from .http_guards import (
    normalize_network_ip,
    normalize_prefix_ip,
    normalize_reuse_ip,
)
from .state_store_base import (
    ARCHIVE_RETENTION_SECONDS,
    INVOICE_BUCKET_ALERT_EVENT,
    INVOICE_BUCKET_LOW_ALERT_INTERVAL_SECONDS,
    INVOICE_BUCKET_LOW_ALERT_THRESHOLD,
    IN_FLIGHT_TTL_SECONDS,
    InvoiceSlotReservation,
    METRIC_RETENTION_SECONDS,
    PENDING_INVOICE_TTL_SECONDS,
    RATE_LIMIT_RETENTION_SECONDS,
    UNPAID_NETWORK_MAX_OPEN,
    UNPAID_NETWORK_MAX_PER_HOUR,
)


logger = logging.getLogger(__name__)


class BillingMixin:
    """Invoice challenge reuse and anti-flooding quotas."""

    # ------------------------------------------------------------------
    # Invoice challenge reuse and anti-flooding quotas
    # ------------------------------------------------------------------

    @staticmethod
    def _reusable_challenge_in_tx(
        conn: sqlite3.Connection,
        reuse_key: str,
        endpoint: str,
        amount_sats: int,
        kind: str,
        now_epoch: int,
        *,
        exclude_demo: bool = False,
        idempotency_key: str = "",
    ) -> dict[str, Any] | None:
        key = str(idempotency_key or "").strip()
        if not key:
            return None
        sql = (
            "SELECT * FROM challenges WHERE client_ip = ? AND endpoint = ? AND amount_sats = ? "
            "AND kind = ? AND idempotency_key = ? AND status = 'open' AND invoice_expires_at > ? "
        )
        params: list[Any] = [reuse_key, endpoint, int(amount_sats), kind, key, now_epoch]
        if exclude_demo:
            sql += "AND lower(provider) != 'demo' "
        sql += "ORDER BY created_at DESC LIMIT 1"
        row = conn.execute(sql, tuple(params)).fetchone()
        return dict(row) if row is not None else None

    def _is_paying_in_tx(
        self,
        conn: sqlite3.Connection,
        network: str,
        token_id: str | None,
        *,
        now: float | None = None,
    ) -> bool:
        """Return True when this network or token has a recent settled payment."""
        cleaned_token = (token_id or "").strip()
        if cleaned_token:
            for query in (
                "SELECT 1 FROM payments WHERE payment_id = ? "
                "AND lower(COALESCE(provider, '')) != 'demo' LIMIT 1",
                "SELECT 1 FROM tokens WHERE payment_id = ? AND status = 'spent' "
                "AND lower(COALESCE(provider, '')) != 'demo' LIMIT 1",
                "SELECT 1 FROM prepaid_macaroons WHERE payment_id = ? "
                "AND lower(COALESCE(provider, '')) != 'demo' LIMIT 1",
            ):
                if conn.execute(query, (cleaned_token,)).fetchone() is not None:
                    return True
        if network:
            moment = self._now() if now is None else float(now)
            cutoff = moment - float(self._paid_network_retention_seconds)
            if conn.execute(
                "SELECT 1 FROM paid_networks WHERE network = ? AND last_paid_at > ? LIMIT 1",
                (network, cutoff),
            ).fetchone() is not None:
                return True
            if conn.execute(
                "SELECT 1 FROM payments p JOIN challenges c ON c.payment_id = p.payment_id "
                "WHERE c.network = ? AND lower(COALESCE(p.provider, '')) != 'demo' "
                "AND lower(COALESCE(c.provider, '')) != 'demo' AND p.created_at > ? LIMIT 1",
                (network, cutoff),
            ).fetchone() is not None:
                return True
        return False

    def _resolve_invoice_bucket(
        self,
        max_global_hour: int | None,
        global_burst: int | None,
        global_refill_per_hour: float | None,
    ) -> tuple[int, float]:
        burst = int(global_burst) if global_burst is not None else int(self._invoice_global_burst)
        if global_refill_per_hour is not None:
            refill = float(global_refill_per_hour)
        elif max_global_hour is not None:
            refill = float(max_global_hour)
        else:
            refill = float(self._invoice_refill_per_hour)
        return max(1, burst), max(0.01, refill)

    def _update_invoice_bucket_alert(
        self, conn: sqlite3.Connection, burst: int, tokens_after: float, now: float
    ) -> None:
        threshold = float(burst) * INVOICE_BUCKET_LOW_ALERT_THRESHOLD
        if tokens_after >= threshold - 1e-9:
            return
        row = conn.execute(
            "SELECT value FROM meta WHERE key = 'invoice_bucket_low_last_alert_at'"
        ).fetchone()
        last_alert_at: float | None = None
        if row is not None:
            try:
                last_alert_at = float(row["value"])
            except (TypeError, ValueError):
                last_alert_at = None
        if (
            last_alert_at is not None
            and float(now) - last_alert_at < INVOICE_BUCKET_LOW_ALERT_INTERVAL_SECONDS
        ):
            return
        conn.execute(
            "INSERT INTO meta(key, value) VALUES('invoice_bucket_low_last_alert_at', ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (str(float(now)),),
        )
        details = {
            "tokens_remaining": round(tokens_after, 3),
            "burst": int(burst),
            "usage_pct": round((1.0 - tokens_after / float(burst)) * 100.0, 1),
            "capacity_pct": round((tokens_after / float(burst)) * 100.0, 1),
            "alert_interval_seconds": int(INVOICE_BUCKET_LOW_ALERT_INTERVAL_SECONDS),
        }
        with self._invoice_alert_lock:
            self._pending_invoice_alerts.append(details)

    def _drain_invoice_alerts(self) -> None:
        with self._invoice_alert_lock:
            if not self._pending_invoice_alerts:
                return
            alerts, self._pending_invoice_alerts = self._pending_invoice_alerts, []
        for details in alerts:
            self._emit_alert(
                INVOICE_BUCKET_ALERT_EVENT,
                "Global invoice quota token bucket dropped below 15% capacity.",
                details,
            )

    def _invoice_quota_in_tx(
        self,
        conn: sqlite3.Connection,
        bucket: str,
        now: float,
        *,
        max_open: int,
        max_per_ip_hour: int,
        client_key: str | None = None,
        max_open_network: int | None = None,
        max_global_hour: int | None = None,
        global_burst: int | None = None,
        global_refill_per_hour: float | None = None,
        max_open_prefix: int = 12,
        max_prefix_per_hour: int = 30,
        paying_reserve_fraction: float | None = None,
        token_id: str | None = None,
        pending_open: int = 0,
        pending_ip_hour: int = 0,
        pending_global_hour: int = 0,
        consume: bool = True,
        checkout: bool = False,
        unpaid_max_open_network: int | None = None,
        unpaid_max_per_hour: int | None = None,
    ) -> tuple[bool, int]:
        now_epoch = int(now)
        hour_ago = now - 3600.0
        prefix = normalize_prefix_ip(bucket) or ""
        exact_key = (client_key or "").strip() or bucket
        paying = self._is_paying_in_tx(conn, bucket, token_id, now=now)
        network_cap = max(1, int(max_open_network if max_open_network is not None else max_open))
        unpaid_network_cap = max(
            1,
            int(
                unpaid_max_open_network
                if unpaid_max_open_network is not None
                else UNPAID_NETWORK_MAX_OPEN
            ),
        )
        if not paying:
            network_cap = min(network_cap, unpaid_network_cap)
        exact_open = conn.execute(
            "SELECT COUNT(*) AS n, MIN(invoice_expires_at) AS soonest FROM challenges "
            "WHERE client_ip = ? AND ((status = 'open' AND invoice_expires_at > ?) "
            "OR status = 'pending')",
            (exact_key, now_epoch),
        ).fetchone()
        if int(exact_open["n"]) + pending_open >= max(1, int(max_open)):
            soonest = exact_open["soonest"]
            retry = max(1, int(soonest) - now_epoch) if soonest is not None else 300
            return False, min(retry, 300)
        network_open = conn.execute(
            "SELECT COUNT(*) AS n, MIN(invoice_expires_at) AS soonest FROM challenges "
            "WHERE network = ? AND ((status = 'open' AND invoice_expires_at > ?) "
            "OR status = 'pending')",
            (bucket, now_epoch),
        ).fetchone()
        if int(network_open["n"]) + pending_open >= network_cap:
            soonest = network_open["soonest"]
            retry = max(1, int(soonest) - now_epoch) if soonest is not None else 300
            return False, min(retry, 300)
        ip_row = conn.execute(
            "SELECT COUNT(*) AS n, MIN(created_at) AS oldest FROM challenges "
            "WHERE network = ? AND created_at > ?",
            (bucket, hour_ago),
        ).fetchone()
        hourly_cap = max(1, int(max_per_ip_hour))
        if not paying:
            unpaid_hourly_cap = max(
                1,
                int(
                    unpaid_max_per_hour
                    if unpaid_max_per_hour is not None
                    else UNPAID_NETWORK_MAX_PER_HOUR
                ),
            )
            hourly_cap = min(hourly_cap, unpaid_hourly_cap)
        if int(ip_row["n"]) + pending_ip_hour >= hourly_cap:
            retry = 60
            if ip_row["oldest"] is not None:
                retry = max(1, math.ceil(float(ip_row["oldest"]) + 3600.0 - now))
            return False, retry
        if prefix and not paying:
            prefix_open = conn.execute(
                "SELECT COUNT(*) AS n, MIN(invoice_expires_at) AS soonest FROM challenges "
                "WHERE network_prefix = ? AND ((status = 'open' AND invoice_expires_at > ?) "
                "OR status = 'pending')",
                (prefix, now_epoch),
            ).fetchone()
            if int(prefix_open["n"]) + pending_open >= max(1, int(max_open_prefix)):
                soonest = prefix_open["soonest"]
                retry = max(1, int(soonest) - now_epoch) if soonest is not None else 300
                return False, min(retry, 300)
            prefix_hour = conn.execute(
                "SELECT COUNT(*) AS n, MIN(created_at) AS oldest FROM challenges "
                "WHERE network_prefix = ? AND created_at > ?",
                (prefix, hour_ago),
            ).fetchone()
            if int(prefix_hour["n"]) + pending_ip_hour >= max(1, int(max_prefix_per_hour)):
                retry = 60
                if prefix_hour["oldest"] is not None:
                    retry = max(1, math.ceil(float(prefix_hour["oldest"]) + 3600.0 - now))
                return False, retry

        burst, refill = self._resolve_invoice_bucket(
            max_global_hour, global_burst, global_refill_per_hour
        )
        row = conn.execute(
            "SELECT tokens, updated_at FROM invoice_bucket WHERE id = 1"
        ).fetchone()
        if row is None:
            tokens = float(burst)
        else:
            elapsed = max(0.0, float(now) - float(row["updated_at"]))
            tokens = min(float(burst), float(row["tokens"]) + elapsed * (refill / 3600.0))
        fraction = (
            self._invoice_paying_reserve_fraction
            if paying_reserve_fraction is None
            else min(0.9, max(0.0, float(paying_reserve_fraction)))
        )
        # Strict separation: the protected slice is a hard checkout floor.
        # Only checkout (POST /v1/topup and prepaid activation, the entry path
        # for first-time payers) may consume it. Anonymous scans, failed
        # challenge retries and repeat paying networks must leave it intact.
        reserved_floor = 0.0
        if not checkout and fraction > 0.0 and burst > 1:
            reserved_floor = float(max(1, int(burst * fraction)))
        # Every non-checkout caller must leave one extra token on top.
        required = 1.0 + reserved_floor
        available = tokens - float(pending_global_hour)
        if available < required:
            if consume:
                conn.execute(
                    "INSERT INTO invoice_bucket(id, tokens, updated_at) VALUES(1, ?, ?) "
                    "ON CONFLICT(id) DO UPDATE SET tokens = excluded.tokens, updated_at = excluded.updated_at",
                    (tokens, float(now)),
                )
            rate_per_second = refill / 3600.0
            retry = max(1, math.ceil((required - max(0.0, available)) / rate_per_second))
            return False, min(3600, retry)
        if not consume:
            return True, 0
        tokens_after = tokens - 1.0
        conn.execute(
            "INSERT INTO invoice_bucket(id, tokens, updated_at) VALUES(1, ?, ?) "
            "ON CONFLICT(id) DO UPDATE SET tokens = excluded.tokens, updated_at = excluded.updated_at",
            (tokens_after, float(now)),
        )
        self._update_invoice_bucket_alert(conn, burst, tokens_after, now)
        return True, 0

    def reusable_challenge(
        self,
        *,
        client_ip: str,
        endpoint: str,
        amount_sats: int,
        kind: str,
        exclude_demo: bool = False,
        idempotency_key: str = "",
    ) -> dict[str, Any] | None:
        """Return an open challenge only when the same Idempotency-Key is repeated."""
        reuse_key = normalize_reuse_ip(client_ip) or str(client_ip)
        now_epoch = int(self._now())

        def op(conn: sqlite3.Connection) -> dict[str, Any] | None:
            return self._reusable_challenge_in_tx(
                conn,
                reuse_key,
                endpoint,
                amount_sats,
                kind,
                now_epoch,
                exclude_demo=exclude_demo,
                idempotency_key=idempotency_key,
            )

        return self._run("read a reusable invoice challenge", op)

    def invoice_quota(
        self,
        client_ip: str,
        *,
        max_open: int = 3,
        max_per_ip_hour: int = 6,
        max_open_network: int | None = None,
        max_global_hour: int | None = None,
        global_burst: int | None = None,
        global_refill_per_hour: float | None = None,
        max_open_prefix: int = 12,
        max_prefix_per_hour: int = 15,
        paying_reserve_fraction: float | None = None,
        token_id: str | None = None,
        pending_open: int = 0,
        pending_ip_hour: int = 0,
        pending_global_hour: int = 0,
        endpoint: str = "",
        kind: str = "",
        checkout: bool | None = None,
        unpaid_max_open_network: int | None = None,
        unpaid_max_per_hour: int | None = None,
    ) -> tuple[bool, int]:
        """Return (allowed, retry_after_seconds) for creating a new invoice."""
        bucket = normalize_network_ip(client_ip) or str(client_ip)
        exact_key = normalize_reuse_ip(client_ip) or str(client_ip)
        is_checkout = bool(
            checkout
            if checkout is not None
            else (str(kind) == "prepaid" or str(endpoint).strip() == TOPUP_PATH)
        )

        def op(conn: sqlite3.Connection) -> tuple[bool, int]:
            return self._invoice_quota_in_tx(
                conn,
                bucket,
                self._now(),
                client_key=exact_key,
                max_open=max_open,
                max_open_network=max_open_network,
                max_per_ip_hour=max_per_ip_hour,
                max_global_hour=max_global_hour,
                global_burst=global_burst,
                global_refill_per_hour=global_refill_per_hour,
                max_open_prefix=max_open_prefix,
                max_prefix_per_hour=max_prefix_per_hour,
                paying_reserve_fraction=paying_reserve_fraction,
                token_id=token_id,
                pending_open=pending_open,
                pending_ip_hour=pending_ip_hour,
                pending_global_hour=pending_global_hour,
                consume=False,
                checkout=is_checkout,
                unpaid_max_open_network=unpaid_max_open_network,
                unpaid_max_per_hour=unpaid_max_per_hour,
            )

        return self._run("read the invoice quota", op)

    def _archive_transient_rows(
        self, metric_rows: list[sqlite3.Row], rate_rows: list[sqlite3.Row]
    ) -> None:
        if not metric_rows and not rate_rows:
            return
        self._archive_path.parent.mkdir(parents=True, exist_ok=True)
        archived_at = self._now()
        archive = sqlite3.connect(str(self._archive_path), timeout=5.0)
        try:
            archive.execute(
                "CREATE TABLE IF NOT EXISTS archived_metric_events ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, created_at REAL NOT NULL, metric TEXT NOT NULL, "
                "endpoint TEXT NOT NULL, archived_at REAL NOT NULL)"
            )
            archive.execute(
                "CREATE TABLE IF NOT EXISTS archived_rate_limits ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT NOT NULL, hit_at REAL NOT NULL, "
                "archived_at REAL NOT NULL)"
            )
            if metric_rows:
                archive.executemany(
                    "INSERT INTO archived_metric_events(created_at, metric, endpoint, archived_at) "
                    "VALUES(?, ?, ?, ?)",
                    [(float(row["created_at"]), str(row["metric"]), str(row["endpoint"]), archived_at) for row in metric_rows],
                )
            if rate_rows:
                archive.executemany(
                    "INSERT INTO archived_rate_limits(key, hit_at, archived_at) VALUES(?, ?, ?)",
                    [(str(row["key"]), float(row["hit_at"]), archived_at) for row in rate_rows],
                )
            archive.commit()
        finally:
            archive.close()

    def _purge_archive(self, now: float) -> None:
        """Delete archived records older than 30 days and shrink the archive file."""
        if not self._archive_path.exists():
            return
        cutoff = float(now) - ARCHIVE_RETENTION_SECONDS
        archive = sqlite3.connect(str(self._archive_path), timeout=5.0)
        try:
            tables = {
                str(row[0])
                for row in archive.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table'"
                ).fetchall()
            }
            deleted = 0
            if "archived_metric_events" in tables:
                deleted += archive.execute(
                    "DELETE FROM archived_metric_events WHERE created_at <= ? OR archived_at <= ?",
                    (cutoff, cutoff),
                ).rowcount
            if "archived_rate_limits" in tables:
                deleted += archive.execute(
                    "DELETE FROM archived_rate_limits WHERE hit_at <= ? OR archived_at <= ?",
                    (cutoff, cutoff),
                ).rowcount
            archive.commit()
            if deleted:
                archive.execute("VACUUM")
        finally:
            archive.close()

    def cleanup_transient_data(self) -> None:
        """Archive and delete expired metric/rate-limit rows and old transient rows."""
        self.initialize()
        now = self._now()
        metric_cutoff = now - METRIC_RETENTION_SECONDS
        rate_cutoff = now - RATE_LIMIT_RETENTION_SECONDS

        def ephemeral_op(conn: sqlite3.Connection) -> None:
            with self._write_transaction(conn):
                metric_rows = conn.execute(
                    "SELECT created_at, metric, endpoint FROM metric_events WHERE created_at <= ?",
                    (metric_cutoff,),
                ).fetchall()
                rate_rows = conn.execute(
                    "SELECT key, hit_at FROM rate_limits WHERE hit_at <= ?", (rate_cutoff,)
                ).fetchall()
                self._archive_transient_rows(metric_rows, rate_rows)
                conn.execute(
                    "DELETE FROM free_calls WHERE (status = 'used' AND used_at <= ?) "
                    "OR (status = 'reserved' AND created_at <= ?)",
                    (now - float(self._free_window_seconds), now - IN_FLIGHT_TTL_SECONDS),
                )
                conn.execute("DELETE FROM rate_limits WHERE hit_at <= ?", (rate_cutoff,))
                conn.execute("DELETE FROM invalid_requests WHERE created_at <= ?", (now - 3600.0,))
                conn.execute("DELETE FROM upstream_failures WHERE created_at <= ?", (now - 3600.0,))
                conn.execute("DELETE FROM metric_events WHERE created_at <= ?", (metric_cutoff,))
                conn.execute("DELETE FROM fingerprint_cooldowns WHERE blocked_until <= ?", (now,))
                conn.execute("DELETE FROM topup_status_cache WHERE expires_at <= ?", (now,))
                conn.execute("DELETE FROM topup_locks WHERE expires_at <= ?", (now,))
                conn.execute("DELETE FROM paid_quota_reservations WHERE expires_at <= ?", (now,))

        self._run_ephemeral("clean up expired ephemeral rows", ephemeral_op)

        def state_op(conn: sqlite3.Connection) -> None:
            with self._write_transaction(conn):
                self._refund_due_escrows_in_tx(conn, now, self._prepaid_expiry_seconds)
                self._scrub_expired_challenge_client_ips_in_tx(conn, now)
                conn.execute(
                    "DELETE FROM challenges WHERE status = 'pending' AND created_at <= ?",
                    (now - PENDING_INVOICE_TTL_SECONDS,),
                )
                conn.execute(
                    "DELETE FROM challenges WHERE status != 'pending' AND expires_at <= ?",
                    (int(now),),
                )
                conn.execute(
                    "DELETE FROM paid_networks WHERE last_paid_at <= ?",
                    (now - float(self._paid_network_retention_seconds),),
                )
                conn.execute("DELETE FROM vault_notes WHERE expires_at <= ?", (now,))
                conn.execute("DELETE FROM public_reports WHERE expires_at <= ?", (now,))
                watch_cutoff = now - 30 * 86_400.0
                conn.execute(
                    "DELETE FROM watch_checks WHERE watch_id IN "
                    "(SELECT watch_id FROM watches WHERE expires_at <= ?)",
                    (watch_cutoff,),
                )
                conn.execute("DELETE FROM watches WHERE expires_at <= ?", (watch_cutoff,))
                conn.execute(
                    "DELETE FROM signature_replay_guard WHERE expires_at <= ?", (now,)
                )
                conn.execute(
                    "DELETE FROM prepaid_holds WHERE created_at <= ?",
                    (now - IN_FLIGHT_TTL_SECONDS,),
                )
                conn.execute(
                    "DELETE FROM prepaid_locks WHERE locked_at <= ?",
                    (now - IN_FLIGHT_TTL_SECONDS,),
                )
                conn.execute(
                    "DELETE FROM tokens WHERE status = 'pending' AND created_at <= ?",
                    (now - IN_FLIGHT_TTL_SECONDS,),
                )
                # Pending escrow parties must outlive cleanup even if their original
                # prepaid expiry passed, otherwise release/refund would lose sats.
                # Prepaid charges are the accounting ledger and reference the
                # macaroon by FK, so never delete a row that ledger history needs.
                protected_payment_ids = (
                    "SELECT client_payment_id FROM escrows WHERE status IN ('open', 'submitted') "
                    "UNION SELECT executor_payment_id FROM escrows "
                    "WHERE status IN ('open', 'submitted') AND executor_payment_id IS NOT NULL "
                    "UNION SELECT payment_id FROM prepaid_charges"
                )
                expired = (
                    "SELECT payment_id FROM prepaid_macaroons WHERE expires_at IS NOT NULL "
                    f"AND expires_at <= ? AND payment_id NOT IN ({protected_payment_ids})"
                )
                conn.execute(
                    f"DELETE FROM prepaid_holds WHERE payment_id IN ({expired})", (int(now),)
                )
                conn.execute(
                    "DELETE FROM prepaid_macaroons WHERE expires_at IS NOT NULL AND expires_at <= ? "
                    f"AND payment_id NOT IN ({protected_payment_ids})",
                    (int(now),),
                )
                conn.execute(
                    "DELETE FROM webhook_requests WHERE box_id IN "
                    "(SELECT box_id FROM webhook_boxes WHERE expires_at <= ?)",
                    (now,),
                )
                conn.execute("DELETE FROM webhook_boxes WHERE expires_at <= ?", (now,))

        self._run("clean up expired state rows", state_op)
        try:
            self._purge_archive(now)
        except sqlite3.Error as exc:
            logger.warning("Could not purge old archive records: %s", exc)

    @staticmethod
    def _scrub_expired_challenge_client_ips_in_tx(
        conn: sqlite3.Connection, now: float
    ) -> int:
        """Clear exact client IPs from open invoices immediately after expiry."""
        return conn.execute(
            "UPDATE challenges SET client_ip = '' WHERE status = 'open' "
            "AND client_ip != '' AND invoice_expires_at <= ?",
            (int(now),),
        ).rowcount

    def scrub_expired_challenge_client_ips(self, now: float | None = None) -> int:
        """Public helper to clear expired open-invoice client IPs on demand."""
        moment = self._now() if now is None else float(now)

        def op(conn: sqlite3.Connection) -> int:
            with self._write_transaction(conn):
                return self._scrub_expired_challenge_client_ips_in_tx(conn, moment)

        return int(self._run("scrub expired challenge client IPs", op))

    def reserve_invoice_slot(
        self,
        client_ip: str,
        endpoint: str,
        amount_sats: int,
        kind: str,
        *,
        max_open: int = 3,
        max_per_ip_hour: int = 6,
        idempotency_key: str = "",
        max_open_network: int | None = None,
        max_global_hour: int | None = None,
        global_burst: int | None = None,
        global_refill_per_hour: float | None = None,
        max_open_prefix: int = 12,
        max_prefix_per_hour: int = 15,
        paying_reserve_fraction: float | None = None,
        token_id: str | None = None,
        exclude_demo: bool = False,
        checkout: bool | None = None,
        unpaid_max_open_network: int | None = None,
        unpaid_max_per_hour: int | None = None,
    ) -> InvoiceSlotReservation:
        """Atomically reuse an idempotent challenge or reserve an invoice slot.

        Only an open challenge with the same explicit Idempotency-Key is reused.
        Every genuinely new invoice consumes one token. Per-IP, per-network and
        per-prefix limits stay strict; paying networks and verified token holders
        skip the prefix caps. The reserved share is a hard checkout floor for
        /v1/topup and prepaid activation, so anonymous scans and repeat paying
        calls never spend it. All workers share the SQLite WAL bucket state.
        """
        bucket = normalize_network_ip(client_ip) or str(client_ip)
        prefix = normalize_prefix_ip(bucket) or ""
        reuse_key = normalize_reuse_ip(client_ip) or str(client_ip)
        idem_key = str(idempotency_key or "").strip()
        max_open = max(1, int(max_open))
        max_per_ip_hour = max(1, int(max_per_ip_hour))
        is_checkout = bool(
            checkout
            if checkout is not None
            else (str(kind) == "prepaid" or str(endpoint).strip() == TOPUP_PATH)
        )

        def op(conn: sqlite3.Connection) -> InvoiceSlotReservation:
            now = self._now()
            now_epoch = int(now)
            with self._write_transaction(conn):
                self._scrub_expired_challenge_client_ips_in_tx(conn, now)
                conn.execute(
                    "DELETE FROM challenges WHERE status = 'pending' AND created_at <= ?",
                    (now - PENDING_INVOICE_TTL_SECONDS,),
                )
                reusable = self._reusable_challenge_in_tx(
                    conn,
                    reuse_key,
                    endpoint,
                    amount_sats,
                    kind,
                    now_epoch,
                    exclude_demo=exclude_demo,
                    idempotency_key=idem_key,
                )
                if reusable is not None:
                    return InvoiceSlotReservation(allowed=True, challenge=reusable)
                if idem_key:
                    pending_row = conn.execute(
                        "SELECT payment_id FROM challenges WHERE status = 'pending' AND client_ip = ? "
                        "AND idempotency_key = ? AND endpoint = ? AND amount_sats = ? AND kind = ? "
                        "ORDER BY created_at ASC LIMIT 1",
                        (reuse_key, idem_key, str(endpoint), int(amount_sats), str(kind)),
                    ).fetchone()
                    if pending_row is not None:
                        # Another worker is creating this idempotent invoice. Wait for it
                        # to become reusable instead of creating a duplicate invoice.
                        return InvoiceSlotReservation(allowed=True, wait_pending=True)
                allowed, retry_after = self._invoice_quota_in_tx(
                    conn,
                    bucket,
                    now,
                    client_key=reuse_key,
                    max_open=max_open,
                    max_open_network=max_open_network,
                    max_per_ip_hour=max_per_ip_hour,
                    max_global_hour=max_global_hour,
                    global_burst=global_burst,
                    global_refill_per_hour=global_refill_per_hour,
                    max_open_prefix=max_open_prefix,
                    max_prefix_per_hour=max_prefix_per_hour,
                    paying_reserve_fraction=paying_reserve_fraction,
                    token_id=token_id,
                    consume=True,
                    checkout=is_checkout,
                    unpaid_max_open_network=unpaid_max_open_network,
                    unpaid_max_per_hour=unpaid_max_per_hour,
                )
                if not allowed:
                    return InvoiceSlotReservation(allowed=False, retry_after=retry_after)
                pending_id = f"pending-{uuid.uuid4().hex}"
                placeholder_expiry = now_epoch + 300
                conn.execute(
                    "INSERT INTO challenges(payment_id, client_ip, network, network_prefix, endpoint, "
                    "amount_sats, kind, macaroon, invoice, payment_hash, expires_at, invoice_expires_at, "
                    "provider, idempotency_key, created_at, status) "
                    "VALUES(?, ?, ?, ?, ?, ?, ?, '', '', '', ?, ?, '', ?, ?, 'pending')",
                    (
                        pending_id,
                        reuse_key,
                        bucket,
                        prefix,
                        endpoint,
                        int(amount_sats),
                        kind,
                        placeholder_expiry,
                        placeholder_expiry,
                        idem_key,
                        now,
                    ),
                )
                return InvoiceSlotReservation(allowed=True, pending_id=pending_id)

        result = self._run("reserve an invoice slot", op)
        self._drain_invoice_alerts()
        return result

    def save_challenge(
        self,
        record: dict[str, Any],
        *,
        pending_id: str | None = None,
        max_open: int = 3,
        max_per_ip_hour: int = 6,
        idempotency_key: str = "",
        max_open_network: int | None = None,
        max_global_hour: int | None = None,
        global_burst: int | None = None,
        global_refill_per_hour: float | None = None,
        max_open_prefix: int = 12,
        max_prefix_per_hour: int = 15,
        paying_reserve_fraction: float | None = None,
        token_id: str | None = None,
        checkout: bool | None = None,
        unpaid_max_open_network: int | None = None,
        unpaid_max_per_hour: int | None = None,
    ) -> bool:
        """Persist a freshly created invoice challenge and return True when stored.

        A pending slot that expired during a slow Lightning call is checked against
        the invoice quota and inserted in this same transaction. When the quota is
        full the method returns False so the caller can answer 429/503 instead of
        returning a 402 with an untracked invoice.
        """
        raw_client_ip = str(record.get("client_ip") or "")
        bucket = normalize_network_ip(raw_client_ip) or raw_client_ip
        prefix = normalize_prefix_ip(bucket) or ""
        reuse_key = normalize_reuse_ip(raw_client_ip) or raw_client_ip
        provider = str(record.get("provider") or "").strip()
        idem_key = str(idempotency_key or record.get("idempotency_key") or "").strip()
        is_checkout = bool(
            checkout
            if checkout is not None
            else (
                str(record.get("kind") or "") == "prepaid"
                or str(record.get("endpoint") or "").strip() == TOPUP_PATH
            )
        )

        def op(conn: sqlite3.Connection) -> bool:
            now = self._now()
            now_epoch = float(record.get("now_epoch", self._now()))
            with self._write_transaction(conn):
                self._scrub_expired_challenge_client_ips_in_tx(conn, now)
                conn.execute(
                    "DELETE FROM challenges WHERE status != 'pending' AND expires_at <= ?",
                    (int(now),),
                )
                conn.execute(
                    "DELETE FROM challenges WHERE status = 'pending' AND created_at <= ?",
                    (now - PENDING_INVOICE_TTL_SECONDS,),
                )
                target_id = pending_id
                if target_id is None and idem_key:
                    row = conn.execute(
                        "SELECT payment_id FROM challenges WHERE status = 'pending' AND client_ip = ? "
                        "AND idempotency_key = ? AND endpoint = ? AND amount_sats = ? AND kind = ? "
                        "ORDER BY created_at ASC LIMIT 1",
                        (
                            reuse_key,
                            idem_key,
                            str(record["endpoint"]),
                            int(record["amount_sats"]),
                            str(record["kind"]),
                        ),
                    ).fetchone()
                    if row is not None:
                        target_id = str(row["payment_id"])
                if target_id is not None:
                    updated = conn.execute(
                        "UPDATE challenges SET payment_id = ?, client_ip = ?, network = ?, "
                        "network_prefix = ?, endpoint = ?, amount_sats = ?, "
                        "kind = ?, macaroon = ?, invoice = ?, payment_hash = ?, expires_at = ?, "
                        "invoice_expires_at = ?, provider = ?, idempotency_key = ?, created_at = ?, "
                        "status = 'open' WHERE payment_id = ? AND status = 'pending'",
                        (
                            str(record["payment_id"]),
                            reuse_key,
                            bucket,
                            prefix,
                            str(record["endpoint"]),
                            int(record["amount_sats"]),
                            str(record["kind"]),
                            str(record["macaroon"]),
                            str(record["invoice"]),
                            str(record["payment_hash"]),
                            int(record["expires_at"]),
                            int(record["invoice_expires_at"]),
                            provider,
                            idem_key,
                            now,
                            target_id,
                        ),
                    ).rowcount
                    if updated:
                        return True
                    if pending_id is not None:
                        allowed, _retry_after = self._invoice_quota_in_tx(
                            conn,
                            bucket,
                            now,
                            client_key=reuse_key,
                            max_open=max_open,
                            max_open_network=max_open_network,
                            max_per_ip_hour=max_per_ip_hour,
                            max_global_hour=max_global_hour,
                            global_burst=global_burst,
                            global_refill_per_hour=global_refill_per_hour,
                            max_open_prefix=max_open_prefix,
                            max_prefix_per_hour=max_prefix_per_hour,
                            paying_reserve_fraction=paying_reserve_fraction,
                            token_id=token_id,
                            consume=True,
                            checkout=is_checkout,
                            unpaid_max_open_network=unpaid_max_open_network,
                            unpaid_max_per_hour=unpaid_max_per_hour,
                        )
                        if not allowed:
                            return False
                conn.execute(
                    "INSERT OR REPLACE INTO challenges(payment_id, client_ip, network, network_prefix, "
                    "endpoint, amount_sats, kind, macaroon, invoice, payment_hash, expires_at, "
                    "invoice_expires_at, provider, idempotency_key, created_at, status) "
                    "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open')",
                    (
                        str(record["payment_id"]),
                        reuse_key,
                        bucket,
                        prefix,
                        str(record["endpoint"]),
                        int(record["amount_sats"]),
                        str(record["kind"]),
                        str(record["macaroon"]),
                        str(record["invoice"]),
                        str(record["payment_hash"]),
                        int(record["expires_at"]),
                        int(record["invoice_expires_at"]),
                        provider,
                        idem_key,
                        now,
                    ),
                )
                return True

        saved = self._run("save the invoice challenge", op)
        self._drain_invoice_alerts()
        return bool(saved)

    def challenge_for_payment(self, payment_id: str) -> dict[str, Any] | None:
        """Return the stored challenge record for a payment id, if any."""
        def op(conn: sqlite3.Connection) -> dict[str, Any] | None:
            row = conn.execute(
                "SELECT payment_id, endpoint, amount_sats, kind, macaroon, invoice, payment_hash, "
                "expires_at, invoice_expires_at, provider FROM challenges WHERE payment_id = ?",
                (payment_id,),
            ).fetchone()
            return dict(row) if row is not None else None

        return self._run("read the payment challenge", op)

    def active_invoice_exists(self, invoice: str) -> bool:
        """Return True when invoice is a stored, open, unexpired server-issued invoice."""
        value = (invoice or "").strip()
        if not value:
            return False

        def op(conn: sqlite3.Connection) -> bool:
            row = conn.execute(
                "SELECT 1 FROM challenges WHERE invoice = ? AND status = 'open' "
                "AND invoice_expires_at > ? LIMIT 1",
                (value, int(self._now())),
            ).fetchone()
            return row is not None

        return bool(self._run("look up an active invoice", op))

    def delete_challenge(self, payment_id: str) -> None:
        def op(conn: sqlite3.Connection) -> None:
            with self._write_transaction(conn):
                conn.execute("DELETE FROM challenges WHERE payment_id = ?", (payment_id,))

        self._run("delete the invoice challenge", op)

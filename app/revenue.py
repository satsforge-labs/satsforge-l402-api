"""Durable, file-backed revenue tracker for settled L402 payments."""

from __future__ import annotations

import asyncio
import json
import logging
import os
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import Settings
from .errors import RevenueStoreError

logger = logging.getLogger("app.revenue")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


@dataclass(frozen=True)
class PaymentRecord:
    payment_id: str
    payment_hash: str
    endpoint: str
    amount_sats: int
    provider: str
    timestamp: str


@dataclass(frozen=True)
class RecordResult:
    recorded: bool
    total_sats: int
    milestone_reached_now: bool


def _parse_ledger_line(line: str) -> PaymentRecord | None:
    """Parse one ledger line. The preimage is never stored in the ledger."""
    try:
        raw: Any = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(raw, dict):
        return None
    payment_id = raw.get("payment_id")
    payment_hash = raw.get("payment_hash")
    endpoint = raw.get("endpoint")
    amount_sats = raw.get("amount_sats")
    provider = raw.get("provider")
    timestamp = raw.get("timestamp")
    if not isinstance(payment_id, str) or not payment_id:
        return None
    if not isinstance(payment_hash, str) or not isinstance(endpoint, str):
        return None
    if not isinstance(amount_sats, int) or isinstance(amount_sats, bool) or amount_sats <= 0:
        return None
    if not isinstance(provider, str) or not isinstance(timestamp, str):
        return None
    return PaymentRecord(
        payment_id=payment_id,
        payment_hash=payment_hash,
        endpoint=endpoint,
        amount_sats=amount_sats,
        provider=provider,
        timestamp=timestamp,
    )


def read_ledger(ledger_path: Path) -> list[PaymentRecord]:
    """Read valid, unique payment records from a JSONL ledger."""
    path = Path(ledger_path)
    if not path.exists():
        return []
    records: list[PaymentRecord] = []
    seen: set[str] = set()
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise RevenueStoreError(f"Could not read the revenue ledger: {exc}") from exc
    for line in lines:
        line = line.strip()
        if not line:
            continue
        record = _parse_ledger_line(line)
        if record is None:
            logger.warning("Skipping a malformed line in the revenue ledger.")
            continue
        if record.payment_id in seen:
            continue
        seen.add(record.payment_id)
        records.append(record)
    return records


class RevenueTracker:
    """Tracks unique L402 redemptions and announces the configured revenue goal."""

    def __init__(self, ledger_path: Path, goal_sats: int, goal_label: str = "EUR 15 Level 1 goal") -> None:
        self._ledger_path = Path(ledger_path)
        self._goal_sats = int(goal_sats)
        self._goal_label = goal_label
        self._lock = asyncio.Lock()
        self._consumed: set[str] = set()
        self._total_sats = 0
        self._records: list[PaymentRecord] = []

        for record in read_ledger(self._ledger_path):
            self._consumed.add(record.payment_id)
            self._total_sats += record.amount_sats
            self._records.append(record)
        # If a previous run already crossed the goal, do not announce it again after a restart.
        self._milestone_announced = self._total_sats > self._goal_sats

    @property
    def total_sats(self) -> int:
        return self._total_sats

    @property
    def goal_sats(self) -> int:
        return self._goal_sats

    @property
    def payment_count(self) -> int:
        return len(self._consumed)

    @property
    def ledger_path(self) -> Path:
        return self._ledger_path

    def is_consumed(self, payment_id: str) -> bool:
        return payment_id in self._consumed

    async def record_payment(
        self,
        *,
        payment_id: str,
        payment_hash: str,
        endpoint: str,
        amount_sats: int,
        provider: str,
    ) -> RecordResult:
        """Persist a new payment exactly once. Returns recorded=False for a replay."""
        async with self._lock:
            if payment_id in self._consumed:
                return RecordResult(
                    recorded=False,
                    total_sats=self._total_sats,
                    milestone_reached_now=False,
                )

            record = PaymentRecord(
                payment_id=payment_id,
                payment_hash=payment_hash,
                endpoint=endpoint,
                amount_sats=int(amount_sats),
                provider=provider,
                timestamp=_utc_now_iso(),
            )
            line = json.dumps(asdict(record), ensure_ascii=False, separators=(",", ":")) + "\n"
            try:
                self._ledger_path.parent.mkdir(parents=True, exist_ok=True)
                with self._ledger_path.open("a", encoding="utf-8", newline="\n") as handle:
                    handle.write(line)
                    handle.flush()
                    os.fsync(handle.fileno())
            except OSError as exc:
                raise RevenueStoreError(f"Could not write to the revenue ledger: {exc}") from exc

            self._consumed.add(payment_id)
            self._total_sats += record.amount_sats
            self._records.append(record)

            milestone_now = (not self._milestone_announced) and (self._total_sats > self._goal_sats)
            if milestone_now:
                self._milestone_announced = True
                logger.warning(
                    "REVENUE MILESTONE REACHED: total %d sats exceeds the %d sats goal (%s).",
                    self._total_sats,
                    self._goal_sats,
                    self._goal_label,
                )

            return RecordResult(
                recorded=True,
                total_sats=self._total_sats,
                milestone_reached_now=milestone_now,
            )


def build_revenue_report(ledger_path: Path, goal_sats: int) -> dict[str, Any]:
    """Build a read-only revenue summary for the CLI."""
    records = read_ledger(ledger_path)
    total = sum(record.amount_sats for record in records)
    per_endpoint: dict[str, dict[str, int]] = {}
    for record in records:
        bucket = per_endpoint.setdefault(record.endpoint, {"payments": 0, "sats": 0})
        bucket["payments"] += 1
        bucket["sats"] += record.amount_sats
    return {
        "ledger": str(ledger_path),
        "payments": len(records),
        "total_sats": total,
        "goal_sats": goal_sats,
        "goal_exceeded": total > goal_sats,
        "sats_remaining_to_goal": max(0, goal_sats + 1 - total),
        "per_endpoint": per_endpoint,
    }


def _print_report() -> None:
    settings = Settings()
    report = build_revenue_report(settings.revenue_ledger_path, settings.revenue_goal_sats)
    print(f"Revenue ledger : {report['ledger']}")
    print(f"Paid requests  : {report['payments']}")
    print(f"Total revenue  : {report['total_sats']} sats")
    print(f"Goal           : {report['goal_sats']} sats (exceeded: {'yes' if report['goal_exceeded'] else 'no'})")
    if not report["goal_exceeded"]:
        print(f"Sats to goal   : {report['sats_remaining_to_goal']}")
    if report["per_endpoint"]:
        print("Per endpoint   :")
        for endpoint, bucket in sorted(report["per_endpoint"].items()):
            print(f"  {endpoint}: {bucket['payments']} payments, {bucket['sats']} sats")


if __name__ == "__main__":  # pragma: no cover - manual operator command
    _print_report()

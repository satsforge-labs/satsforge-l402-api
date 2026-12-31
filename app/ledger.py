"""Pure-stdlib hash-chain helpers shared by the state store and recovery drill.

The chain uses HMAC-SHA256 with a key derived from the service secret. Rows created
before the upgrade keep their legacy SHA-256 hashes; ``ledger_hmac_start_id`` marks
the first row that must verify as HMAC.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import sqlite3
from dataclasses import dataclass
from typing import Any

GENESIS_HASH = "0" * 64
HMAC_START_META_KEY = "ledger_hmac_start_id"
HMAC_MAC_META_KEY = "ledger_hmac_mac"
REVISION_META_KEY = "ledger_revision"
_FALLBACK_SECRET = "l402-ledger-unconfigured-key"
INTEGRITY_TRIGGER_TABLES = (
    "ledger_events",
    "payments",
    "prepaid_charges",
    "receipts",
    "observation_attestations",
)
INTEGRITY_TRIGGER_ACTIONS = ("update", "delete")


def integrity_trigger_name(table_name: str, action: str) -> str:
    return f"trg_{table_name}_{action}"


def integrity_trigger_sql(table_name: str, action: str) -> str:
    name = integrity_trigger_name(table_name, action)
    return (
        f"CREATE TRIGGER {name} AFTER {action.upper()} ON {table_name} "
        f"BEGIN INSERT INTO integrity_events(table_name, action, at) "
        f"VALUES('{table_name}', '{action}', CAST(strftime('%s','now') AS REAL)); END"
    )


def _normalize_sql(sql: str) -> str:
    return " ".join((sql or "").lower().split())


def integrity_triggers_intact(conn: sqlite3.Connection) -> bool:
    rows = conn.execute(
        "SELECT name, sql FROM sqlite_master WHERE type = 'trigger'"
    ).fetchall()
    triggers = {str(row[0]): _normalize_sql(str(row[1] or "")) for row in rows}
    for table_name in INTEGRITY_TRIGGER_TABLES:
        for action in INTEGRITY_TRIGGER_ACTIONS:
            name = integrity_trigger_name(table_name, action)
            if triggers.get(name) != _normalize_sql(integrity_trigger_sql(table_name, action)):
                return False
    return True


def drop_integrity_triggers(conn: sqlite3.Connection) -> None:
    for table_name in INTEGRITY_TRIGGER_TABLES:
        for action in INTEGRITY_TRIGGER_ACTIONS:
            conn.execute(f"DROP TRIGGER IF EXISTS {integrity_trigger_name(table_name, action)}")


def create_integrity_triggers(conn: sqlite3.Connection) -> None:
    for table_name in INTEGRITY_TRIGGER_TABLES:
        for action in INTEGRITY_TRIGGER_ACTIONS:
            conn.execute(integrity_trigger_sql(table_name, action))


def derive_ledger_key(secret: str | None) -> bytes:
    material = (secret or _FALLBACK_SECRET).encode("utf-8")
    return hashlib.sha256(b"satsforge-l402-ledger-hmac-v1\x00" + material).digest()


def ledger_revision_key_id(ledger_key: bytes) -> str:
    """Bind a cached ledger revision to the current HMAC key."""
    return hmac.new(ledger_key, b"ledger-revision-key-id", hashlib.sha256).hexdigest()[:16]


def hmac_start_mac(ledger_key: bytes, start_id: int) -> str:
    """Authenticate the legacy cutover marker so it cannot be deleted or reset."""
    message = f"ledger-hmac-start:{int(start_id)}".encode("utf-8")
    return hmac.new(ledger_key, message, hashlib.sha256).hexdigest()


def sign_ledger_revision(ledger_key: bytes, revision: dict[str, object]) -> str:
    """HMAC over the current revision fields; a forged revision is ignored."""
    fields = (
        "max_id",
        "row_hash",
        "row_count",
        "key_id",
        "payment_count",
        "charge_count",
        "dataset_mac",
    )
    payload = "|".join(str(revision.get(field, "")) for field in fields).encode("utf-8")
    return hmac.new(ledger_key, b"ledger-revision-v2\x00" + payload, hashlib.sha256).hexdigest()


def sign_ledger_revision_legacy(ledger_key: bytes, revision: dict[str, object]) -> str:
    """Verify revisions written before dataset_mac was part of the signed fields."""
    fields = (
        "max_id",
        "row_hash",
        "row_count",
        "key_id",
        "payment_count",
        "charge_count",
        "tamper_max_id",
    )
    payload = "|".join(str(revision.get(field, "")) for field in fields).encode("utf-8")
    return hmac.new(ledger_key, b"ledger-revision-v1\x00" + payload, hashlib.sha256).hexdigest()


def _format_dataset_value(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "1" if value else "0"
    if isinstance(value, float):
        return f"{value:.8f}"
    return str(value)


def compute_dataset_mac(
    ledger_key: bytes,
    ledger_rows: list[object],
    payment_rows: list[object],
    charge_rows: list[object],
) -> str:
    """HMAC over every ledger row and every linked payment/charge row.

    The digest binds the complete financial dataset to the authenticated revision, so an
    incremental check can verify that old rows were not modified while new rows append.
    """
    digest = hmac.new(ledger_key, b"ledger-dataset-v1\x00", hashlib.sha256)

    def feed(prefix: bytes, rows: list[object]) -> None:
        for row in rows:
            if isinstance(row, sqlite3.Row):
                values = [row[index] for index in range(len(row.keys()))]
            else:
                values = list(row)  # type: ignore[arg-type]
            line = "|".join(_format_dataset_value(value) for value in values)
            digest.update(prefix + line.encode("utf-8") + b"\n")

    feed(b"L|", ledger_rows)
    feed(b"P|", payment_rows)
    feed(b"C|", charge_rows)
    return digest.hexdigest()


def linked_row_matches(ledger_row: sqlite3.Row, linked: sqlite3.Row, linked_eur: object) -> bool:
    """Return True when a ledger row matches its payments or prepaid_charges row."""
    if (
        linked_eur is None
        or linked["btc_eur_rate"] is None
        or linked["created_at"] is None
        or linked["prev_hash"] is None
    ):
        return False
    return (
        str(ledger_row["payment_id"]) == str(linked["payment_id"])
        and str(ledger_row["endpoint"]) == str(linked["endpoint"])
        and str(ledger_row["prev_hash"]) == str(linked["prev_hash"])
        and int(ledger_row["sats"]) == int(linked["amount_sats"])
        and math.isclose(float(ledger_row["btc_eur_rate"]), float(linked["btc_eur_rate"]), rel_tol=0.0, abs_tol=1e-9)
        and math.isclose(float(ledger_row["eur_amount"]), round(float(linked_eur), 8), rel_tol=0.0, abs_tol=1e-8)
        and math.isclose(float(ledger_row["created_at"]), float(linked["created_at"]), rel_tol=0.0, abs_tol=1e-6)
    )


def _payload(
    prev_hash: str,
    created_at: float,
    event_type: str,
    endpoint: str,
    sats: int,
    btc_eur_rate: float,
    eur_amount: float,
    payment_id: str,
) -> bytes:
    return "|".join(
        (
            str(prev_hash),
            f"{float(created_at):.6f}",
            str(event_type),
            str(endpoint),
            str(int(sats)),
            f"{float(btc_eur_rate):.8f}",
            f"{float(eur_amount):.8f}",
            str(payment_id),
        )
    ).encode("utf-8")


def compute_row_hash(
    ledger_key: bytes,
    prev_hash: str,
    created_at: float,
    event_type: str,
    endpoint: str,
    sats: int,
    btc_eur_rate: float,
    eur_amount: float,
    payment_id: str,
) -> str:
    payload = _payload(
        prev_hash,
        created_at,
        event_type,
        endpoint,
        sats,
        btc_eur_rate,
        eur_amount,
        payment_id,
    )
    return hmac.new(ledger_key, payload, hashlib.sha256).hexdigest()


def compute_legacy_row_hash(
    prev_hash: str,
    created_at: float,
    event_type: str,
    endpoint: str,
    sats: int,
    btc_eur_rate: float,
    eur_amount: float,
    payment_id: str,
) -> str:
    payload = _payload(
        prev_hash,
        created_at,
        event_type,
        endpoint,
        sats,
        btc_eur_rate,
        eur_amount,
        payment_id,
    )
    return hashlib.sha256(payload).hexdigest()


def row_hash_matches(
    row_hash: str,
    ledger_key: bytes,
    *,
    use_hmac: bool,
    prev_hash: str,
    created_at: float,
    event_type: str,
    endpoint: str,
    sats: int,
    btc_eur_rate: float,
    eur_amount: float,
    payment_id: str,
) -> bool:
    fields = (prev_hash, created_at, event_type, endpoint, sats, btc_eur_rate, eur_amount, payment_id)
    if use_hmac:
        expected = compute_row_hash(ledger_key, *fields)
        return hmac.compare_digest(row_hash, expected)
    expected = compute_legacy_row_hash(*fields)
    return hmac.compare_digest(row_hash, expected)


@dataclass(slots=True)
class AuditResult:
    ok: bool
    reason: str | None = None
    row_id: int | None = None
    last_hash: str = GENESIS_HASH
    ledger_count: int = 0
    payment_count: int = 0
    charge_count: int = 0


def _row_get(row: object, key: str, index: int) -> object:
    if isinstance(row, sqlite3.Row):
        return row[key]
    return row[index]  # type: ignore[index]


def verify_chain_in_connection(conn: sqlite3.Connection, ledger_key: bytes) -> AuditResult:
    """Verify the full chain using pure stdlib calls on one connection.

    Rows before the authenticated ``ledger_hmac_start_id`` marker keep verifying with
    their legacy SHA-256 hash; every row from the marker onward must verify with the
    keyed HMAC. A missing marker with existing rows fails closed, so an attacker
    cannot downgrade the chain to legacy hashes by deleting the marker.
    """
    try:
        tamper_row = conn.execute("SELECT COUNT(*) FROM integrity_events").fetchone()
    except sqlite3.Error:
        return AuditResult(ok=False, reason="integrity events table missing")
    if tamper_row is not None and int(tamper_row[0]) > 0:
        return AuditResult(ok=False, reason="ledger integrity tampering recorded")
    marker_row = conn.execute(
        "SELECT value FROM meta WHERE key = ?", (HMAC_START_META_KEY,)
    ).fetchone()
    mac_row = conn.execute(
        "SELECT value FROM meta WHERE key = ?", (HMAC_MAC_META_KEY,)
    ).fetchone()
    rows = conn.execute(
        "SELECT id, created_at, event_type, endpoint, sats, btc_eur_rate, eur_amount, "
        "payment_id, prev_hash, row_hash FROM ledger_events ORDER BY id ASC"
    ).fetchall()
    if marker_row is None:
        if rows:
            return AuditResult(ok=False, reason="ledger integrity marker missing")
        start_id = 1
    else:
        raw_marker = _row_get(marker_row, "value", 0)
        try:
            start_id = max(1, int(str(raw_marker)))
        except (TypeError, ValueError):
            return AuditResult(ok=False, reason="invalid hmac start marker")
        stored_mac = "" if mac_row is None else str(_row_get(mac_row, "value", 0))
        if not stored_mac or not hmac.compare_digest(stored_mac, hmac_start_mac(ledger_key, start_id)):
            return AuditResult(ok=False, reason="invalid hmac start marker")

    previous = GENESIS_HASH
    ledger_by_hash: dict[str, object] = {}
    for row in rows:
        row_id = int(_row_get(row, "id", 0))
        if str(_row_get(row, "prev_hash", 8)) != previous:
            return AuditResult(ok=False, reason="previous hash mismatch", row_id=row_id)
        row_hash = str(_row_get(row, "row_hash", 9))
        fields = {
            "prev_hash": previous,
            "created_at": float(_row_get(row, "created_at", 1)),
            "event_type": str(_row_get(row, "event_type", 2)),
            "endpoint": str(_row_get(row, "endpoint", 3)),
            "sats": int(_row_get(row, "sats", 4)),
            "btc_eur_rate": float(_row_get(row, "btc_eur_rate", 5)),
            "eur_amount": float(_row_get(row, "eur_amount", 6)),
            "payment_id": str(_row_get(row, "payment_id", 7)),
        }
        checked = row_hash_matches(
            row_hash,
            ledger_key,
            use_hmac=row_id >= start_id,
            **fields,
        )
        if not checked:
            return AuditResult(ok=False, reason="row hash mismatch", row_id=row_id)
        if row_hash in ledger_by_hash:
            return AuditResult(ok=False, reason="duplicate row hash", row_id=row_id)
        ledger_by_hash[row_hash] = row
        previous = row_hash

    payments_by_hash: dict[str, object] = {}
    for row in conn.execute(
        "SELECT payment_id, endpoint, amount_sats, kind, created_at, btc_eur_rate, "
        "amount_eur, prev_hash, row_hash FROM payments"
    ).fetchall():
        value = _row_get(row, "row_hash", 8)
        if value is None or str(value) not in ledger_by_hash:
            return AuditResult(ok=False, reason="payments hash is not in the ledger")
        if str(value) in payments_by_hash:
            return AuditResult(ok=False, reason="duplicate payments hash")
        payments_by_hash[str(value)] = row

    charges_by_hash: dict[str, object] = {}
    for row in conn.execute(
        "SELECT payment_id, endpoint, amount_sats, created_at, btc_eur_rate, "
        "eur_amount, prev_hash, row_hash FROM prepaid_charges"
    ).fetchall():
        value = _row_get(row, "row_hash", 7)
        if value is None or str(value) not in ledger_by_hash:
            return AuditResult(ok=False, reason="prepaid_charges hash is not in the ledger")
        if str(value) in charges_by_hash:
            return AuditResult(ok=False, reason="duplicate prepaid_charges hash")
        charges_by_hash[str(value)] = row

    if len(payments_by_hash) + len(charges_by_hash) != len(ledger_by_hash):
        return AuditResult(ok=False, reason="ledger row count does not match payment rows")

    for ledger_row in rows:
        row_hash = str(_row_get(ledger_row, "row_hash", 9))
        event_type = str(_row_get(ledger_row, "event_type", 2))
        row_id = int(_row_get(ledger_row, "id", 0))
        if event_type in ("single", "prepaid_topup"):
            linked = payments_by_hash.get(row_hash)
            if linked is None:
                return AuditResult(ok=False, reason="ledger row has no matching payments row", row_id=row_id)
            if str(_row_get(linked, "kind", 3)) != event_type:
                return AuditResult(ok=False, reason="payment kind does not match the ledger", row_id=row_id)
            linked_eur = _row_get(linked, "amount_eur", 6)
        elif event_type == "prepaid_charge":
            linked = charges_by_hash.get(row_hash)
            if linked is None:
                return AuditResult(
                    ok=False, reason="ledger row has no matching prepaid_charges row", row_id=row_id
                )
            linked_eur = _row_get(linked, "eur_amount", 5)
        else:
            return AuditResult(ok=False, reason="unknown ledger event type", row_id=row_id)

        if not linked_row_matches(ledger_row, linked, linked_eur):  # type: ignore[arg-type]
            return AuditResult(ok=False, reason="ledger row does not match its payment row", row_id=row_id)

    return AuditResult(
        ok=True,
        last_hash=previous,
        ledger_count=len(rows),
        payment_count=len(payments_by_hash),
        charge_count=len(charges_by_hash),
    )


def dataset_rows(
    conn: sqlite3.Connection, max_id: int | None = None
) -> tuple[list[object], list[object], list[object]]:
    """Read the complete ledger, payment and charge dataset in a stable order."""
    ledger_columns = (
        "id, created_at, event_type, endpoint, sats, btc_eur_rate, eur_amount, "
        "payment_id, prev_hash, row_hash"
    )
    payment_columns = (
        "payment_id, payment_hash, endpoint, amount_sats, provider, kind, created_at, "
        "btc_eur_rate, amount_eur, prev_hash, row_hash"
    )
    charge_columns = (
        "id, payment_id, endpoint, amount_sats, created_at, btc_eur_rate, "
        "eur_amount, prev_hash, row_hash"
    )
    if max_id is None:
        ledger_rows = conn.execute(
            f"SELECT {ledger_columns} FROM ledger_events ORDER BY id ASC"
        ).fetchall()
        payment_rows = conn.execute(
            f"SELECT {payment_columns} FROM payments ORDER BY payment_id ASC"
        ).fetchall()
        charge_rows = conn.execute(
            f"SELECT {charge_columns} FROM prepaid_charges ORDER BY id ASC"
        ).fetchall()
        return ledger_rows, payment_rows, charge_rows
    ledger_rows = conn.execute(
        f"SELECT {ledger_columns} FROM ledger_events WHERE id <= ? ORDER BY id ASC",
        (max_id,),
    ).fetchall()
    payment_rows = conn.execute(
        f"SELECT {payment_columns} FROM payments WHERE row_hash IN "
        "(SELECT row_hash FROM ledger_events WHERE id <= ?) ORDER BY payment_id ASC",
        (max_id,),
    ).fetchall()
    charge_rows = conn.execute(
        f"SELECT {charge_columns} FROM prepaid_charges WHERE row_hash IN "
        "(SELECT row_hash FROM ledger_events WHERE id <= ?) ORDER BY id ASC",
        (max_id,),
    ).fetchall()
    return ledger_rows, payment_rows, charge_rows


def parse_revision_row(raw_value: object) -> dict[str, Any] | None:
    try:
        parsed = json.loads(str(raw_value))
    except (TypeError, ValueError):
        return None
    return parsed if isinstance(parsed, dict) else None


def resolve_ledger_material(
    revision: dict[str, Any] | None,
    primary_key: bytes,
    previous_keys: tuple[bytes, ...] | list[bytes] = (),
) -> bytes:
    """Pick the verification/signing key that matches the stored revision key id."""
    if isinstance(revision, dict):
        stored_key_id = revision.get("key_id")
        for candidate in previous_keys:
            if stored_key_id == ledger_revision_key_id(candidate):
                return candidate
    return primary_key


def revision_valid_for_key(revision: dict[str, Any] | None, ledger_key: bytes) -> dict[str, Any] | None:
    """Validate revision fields and its HMAC. Legacy revisions keep verifying without dataset_mac."""
    if not isinstance(revision, dict):
        return None
    required_ints = ("max_id", "row_count", "payment_count", "charge_count")
    if any(not isinstance(revision.get(key), int) for key in required_ints):
        return None
    if not isinstance(revision.get("row_hash"), str):
        return None
    if revision.get("key_id") != ledger_revision_key_id(ledger_key):
        return None
    stored_mac = revision.get("revision_mac")
    if not isinstance(stored_mac, str):
        return None
    candidate = dict(revision)
    dataset_mac = candidate.get("dataset_mac")
    if not (isinstance(dataset_mac, str) and len(dataset_mac) == 64):
        if hmac.compare_digest(stored_mac, sign_ledger_revision_legacy(ledger_key, candidate)):
            candidate["legacy_signature"] = True
            return candidate
        return None
    if hmac.compare_digest(stored_mac, sign_ledger_revision(ledger_key, candidate)):
        return candidate
    if hmac.compare_digest(stored_mac, sign_ledger_revision_legacy(ledger_key, candidate)):
        candidate["legacy_signature"] = True
        return candidate
    return None


def verify_database_snapshot(
    conn: sqlite3.Connection, ledger_key: bytes
) -> tuple[AuditResult, dict[str, Any] | None]:
    """Shared full verification used by --verify, --integrity, runtime checks and --drill.

    Checks integrity_events, the signed ledger revision, dataset_mac, integrity
    triggers, the HMAC chain, the legacy marker and every linked payment row.
    """
    revision_raw = conn.execute(
        "SELECT value FROM meta WHERE key = ?", (REVISION_META_KEY,)
    ).fetchone()
    revision = revision_valid_for_key(
        parse_revision_row(revision_raw[0]) if revision_raw is not None else None,
        ledger_key,
    )
    tamper_row = conn.execute("SELECT COUNT(*) FROM integrity_events").fetchone()
    tamper_count = int(tamper_row[0]) if tamper_row is not None else 0
    counts = conn.execute(
        "SELECT COUNT(*), COALESCE(MAX(id), 0) FROM ledger_events"
    ).fetchone()
    row_count = int(counts[0]) if counts is not None else 0
    max_id = int(counts[1]) if counts is not None else 0
    revision_hash = str(revision["row_hash"]) if revision is not None else GENESIS_HASH
    if tamper_count > 0:
        return (
            AuditResult(
                ok=False,
                reason="ledger integrity tampering recorded",
                row_id=max_id or None,
                last_hash=revision_hash,
                ledger_count=row_count,
            ),
            revision,
        )
    if row_count > 0 and revision is None:
        return (
            AuditResult(
                ok=False,
                reason="ledger revision missing or invalid",
                row_id=max_id or None,
                last_hash=GENESIS_HASH,
                ledger_count=row_count,
            ),
            None,
        )
    if revision is not None:
        if max_id < int(revision["max_id"]) or row_count < int(revision["row_count"]):
            return (
                AuditResult(
                    ok=False,
                    reason="ledger row deletion detected",
                    row_id=max_id or None,
                    last_hash=revision_hash,
                    ledger_count=row_count,
                ),
                revision,
            )
    if row_count > 0 and not integrity_triggers_intact(conn):
        return (
            AuditResult(
                ok=False,
                reason="ledger integrity triggers missing",
                row_id=max_id or None,
                last_hash=revision_hash,
                ledger_count=row_count,
            ),
            revision,
        )
    result = verify_chain_in_connection(conn, ledger_key)
    if not result.ok:
        return result, revision
    if revision is None or revision.get("legacy_signature"):
        return result, revision
    rev_max = int(revision["max_id"])
    rev_rows = int(revision["row_count"])
    if max_id == rev_max and row_count == rev_rows:
        current_dataset = compute_dataset_mac(ledger_key, *dataset_rows(conn))
        if not hmac.compare_digest(current_dataset, str(revision["dataset_mac"])):
            return (
                AuditResult(
                    ok=False,
                    reason="ledger dataset mismatch",
                    row_id=max_id or None,
                    last_hash=result.last_hash,
                    ledger_count=row_count,
                ),
                revision,
            )
        return result, revision
    prefix_dataset = compute_dataset_mac(ledger_key, *dataset_rows(conn, rev_max))
    if not hmac.compare_digest(prefix_dataset, str(revision["dataset_mac"])):
        return (
            AuditResult(
                ok=False,
                reason="ledger dataset mismatch",
                row_id=max_id or None,
                last_hash=result.last_hash,
                ledger_count=row_count,
            ),
            revision,
        )
    return result, revision

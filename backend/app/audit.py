"""Tamper-evident audit ledger.

Every gateway decision - and every human approval - is appended to a SHA-256
hash chain stored in SQLite:

    entry_hash = sha256(prev_hash | timestamp | request_id | doc_sha256
                        | scanner_verdict | decision | rule_triggered)

Because each entry commits to its predecessor's hash, editing or deleting any
historical row breaks every hash after it, and ``verify_chain()`` reports the
exact row where the break starts.

The store is thread-safe (one connection + re-entrant lock + WAL) so it can be
shared by concurrent async request handlers.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from app.schemas import AuditEntry, ChainVerification

GENESIS_HASH = "0" * 64
HASH_SEPARATOR = "|"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_log (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp       TEXT    NOT NULL,
    request_id      TEXT    NOT NULL,
    entry_type      TEXT    NOT NULL,
    doc_sha256      TEXT    NOT NULL,
    scanner_verdict TEXT    NOT NULL,
    decision        TEXT    NOT NULL,
    rule_triggered  TEXT    NOT NULL,
    prev_hash       TEXT    NOT NULL,
    entry_hash      TEXT    NOT NULL,
    payload         TEXT    NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_audit_request_id ON audit_log (request_id);
CREATE INDEX IF NOT EXISTS idx_audit_decision   ON audit_log (decision);
"""


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def document_digest(document_text: str) -> str:
    """SHA-256 of the raw document, normalised to LF line endings."""
    normalised = document_text.replace("\r\n", "\n").replace("\r", "\n")
    return sha256_hex(normalised)


def compute_entry_hash(
    *,
    prev_hash: str,
    timestamp: str,
    request_id: str,
    doc_sha256: str,
    scanner_verdict: str,
    decision: str,
    rule_triggered: str,
) -> str:
    """Canonical hash of one ledger entry."""
    canonical = HASH_SEPARATOR.join(
        [prev_hash, timestamp, request_id, doc_sha256, scanner_verdict, decision, rule_triggered]
    )
    return sha256_hex(canonical)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


class AuditLedger:
    """Append-only, hash-chained SQLite ledger."""

    def __init__(self, db_path: str | Path) -> None:
        path = Path(db_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        self.db_path = path
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(path), check_same_thread=False, timeout=30.0)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.execute("PRAGMA busy_timeout=30000")
            self._conn.executescript(_SCHEMA)
            self._conn.commit()

    # -- lifecycle ---------------------------------------------------------
    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> "AuditLedger":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    # -- append ------------------------------------------------------------
    def _head_hash(self) -> str:
        row = self._conn.execute("SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
        return row["entry_hash"] if row else GENESIS_HASH

    def _append(
        self,
        *,
        request_id: str,
        entry_type: str,
        doc_sha256: str,
        scanner_verdict: str,
        decision: str,
        rule_triggered: str,
        payload: Optional[dict[str, Any]] = None,
    ) -> AuditEntry:
        with self._lock:
            prev_hash = self._head_hash()
            timestamp = _utc_now()
            entry_hash = compute_entry_hash(
                prev_hash=prev_hash,
                timestamp=timestamp,
                request_id=request_id,
                doc_sha256=doc_sha256,
                scanner_verdict=scanner_verdict,
                decision=decision,
                rule_triggered=rule_triggered,
            )
            payload_json = json.dumps(payload or {}, ensure_ascii=False, sort_keys=True, default=str)
            cursor = self._conn.execute(
                """
                INSERT INTO audit_log
                    (timestamp, request_id, entry_type, doc_sha256, scanner_verdict,
                     decision, rule_triggered, prev_hash, entry_hash, payload)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    timestamp,
                    request_id,
                    entry_type,
                    doc_sha256,
                    scanner_verdict,
                    decision,
                    rule_triggered,
                    prev_hash,
                    entry_hash,
                    payload_json,
                ),
            )
            self._conn.commit()
            return AuditEntry(
                id=int(cursor.lastrowid or 0),
                timestamp=timestamp,
                request_id=request_id,
                entry_type=entry_type,  # type: ignore[arg-type]
                doc_sha256=doc_sha256,
                scanner_verdict=scanner_verdict,
                decision=decision,
                rule_triggered=rule_triggered,
                prev_hash=prev_hash,
                entry_hash=entry_hash,
                payload=payload or {},
            )

    def record_transaction(
        self,
        *,
        request_id: str,
        doc_sha256: str,
        scanner_verdict: str,
        decision: str,
        rule_triggered: str,
        payload: Optional[dict[str, Any]] = None,
    ) -> AuditEntry:
        return self._append(
            request_id=request_id,
            entry_type="transaction",
            doc_sha256=doc_sha256,
            scanner_verdict=scanner_verdict,
            decision=decision,
            rule_triggered=rule_triggered,
            payload=payload,
        )

    def record_approval(
        self,
        *,
        request_id: str,
        doc_sha256: str,
        scanner_verdict: str,
        decision: str,
        rule_triggered: str,
        payload: Optional[dict[str, Any]] = None,
    ) -> AuditEntry:
        return self._append(
            request_id=request_id,
            entry_type="approval",
            doc_sha256=doc_sha256,
            scanner_verdict=scanner_verdict,
            decision=decision,
            rule_triggered=rule_triggered,
            payload=payload,
        )

    # -- read --------------------------------------------------------------
    @staticmethod
    def _row_to_entry(row: sqlite3.Row) -> AuditEntry:
        try:
            payload = json.loads(row["payload"] or "{}")
        except json.JSONDecodeError:
            payload = {"_raw": row["payload"]}
        return AuditEntry(
            id=int(row["id"]),
            timestamp=row["timestamp"],
            request_id=row["request_id"],
            entry_type=row["entry_type"],
            doc_sha256=row["doc_sha256"],
            scanner_verdict=row["scanner_verdict"],
            decision=row["decision"],
            rule_triggered=row["rule_triggered"],
            prev_hash=row["prev_hash"],
            entry_hash=row["entry_hash"],
            payload=payload if isinstance(payload, dict) else {"value": payload},
        )

    def get_entry(self, entry_id: int) -> Optional[AuditEntry]:
        with self._lock:
            row = self._conn.execute("SELECT * FROM audit_log WHERE id = ?", (entry_id,)).fetchone()
        return self._row_to_entry(row) if row else None

    def transaction_for(self, request_id: str) -> Optional[AuditEntry]:
        """The original gateway decision for ``request_id``."""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM audit_log WHERE request_id = ? AND entry_type = 'transaction' "
                "ORDER BY id ASC LIMIT 1",
                (request_id,),
            ).fetchone()
        return self._row_to_entry(row) if row else None

    def approval_for(self, request_id: str) -> Optional[AuditEntry]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM audit_log WHERE request_id = ? AND entry_type = 'approval' "
                "ORDER BY id DESC LIMIT 1",
                (request_id,),
            ).fetchone()
        return self._row_to_entry(row) if row else None

    def list_entries(self, limit: int = 50, newest_first: bool = True) -> list[AuditEntry]:
        limit = max(1, min(int(limit), 500))
        order = "DESC" if newest_first else "ASC"
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM audit_log ORDER BY id {order} LIMIT ?", (limit,)
            ).fetchall()
        return [self._row_to_entry(row) for row in rows]

    def count(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) AS n FROM audit_log").fetchone()
        return int(row["n"]) if row else 0

    def head_hash(self) -> str:
        with self._lock:
            return self._head_hash()

    # -- integrity ---------------------------------------------------------
    def verify_chain(self) -> dict[str, Any]:
        """Recompute the whole chain from genesis and locate the first bad row."""
        with self._lock:
            rows = self._conn.execute("SELECT * FROM audit_log ORDER BY id ASC").fetchall()

        expected_prev = GENESIS_HASH
        head = GENESIS_HASH

        for row in rows:
            entry_id = int(row["id"])
            if row["prev_hash"] != expected_prev:
                return {
                    "valid": False,
                    "entries": len(rows),
                    "tampered_entry_id": entry_id,
                    "reason": (
                        f"Broken link at entry {entry_id}: prev_hash {row['prev_hash'][:12]}... "
                        f"does not match the previous entry hash {expected_prev[:12]}..."
                    ),
                    "head_hash": head,
                    "verified_at": _utc_now(),
                }

            recomputed = compute_entry_hash(
                prev_hash=row["prev_hash"],
                timestamp=row["timestamp"],
                request_id=row["request_id"],
                doc_sha256=row["doc_sha256"],
                scanner_verdict=row["scanner_verdict"],
                decision=row["decision"],
                rule_triggered=row["rule_triggered"],
            )
            if recomputed != row["entry_hash"]:
                return {
                    "valid": False,
                    "entries": len(rows),
                    "tampered_entry_id": entry_id,
                    "reason": (
                        f"Hash mismatch at entry {entry_id}: stored {row['entry_hash'][:12]}... "
                        f"but recomputed {recomputed[:12]}..."
                    ),
                    "head_hash": head,
                    "verified_at": _utc_now(),
                }

            expected_prev = row["entry_hash"]
            head = row["entry_hash"]

        return {
            "valid": True,
            "entries": len(rows),
            "tampered_entry_id": None,
            "reason": "Chain intact: every entry hash links to its predecessor."
            if rows
            else "Chain intact: ledger is empty (genesis).",
            "head_hash": head,
            "verified_at": _utc_now(),
        }

    def verify_chain_model(self) -> ChainVerification:
        return ChainVerification(**self.verify_chain())

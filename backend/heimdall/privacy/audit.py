"""Append-only, hash-chained log of every payload sent to a cloud model.

Each entry stores sha256(prev_hash || canonical entry). SQLite triggers reject UPDATE and
DELETE, and verify() recomputes the whole chain. The head hash is the privacy receipt
printed in the report. This is tamper-evident within one machine; it is not a claim of
external immutability (docs/RED_BLUE_ARCHITECTURE.md section 3).
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime
from pathlib import Path

from ..contracts import PayloadAuditEntry, utcnow

GENESIS = "0" * 64

_SCHEMA = """
CREATE TABLE IF NOT EXISTS payload_audit (
    seq INTEGER PRIMARY KEY,
    run_id TEXT NOT NULL,
    node_name TEXT NOT NULL,
    model_name TEXT NOT NULL,
    ref_id TEXT,
    redacted_payload TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS payload_audit_no_update BEFORE UPDATE ON payload_audit
BEGIN SELECT RAISE(ABORT, 'payload_audit is append-only'); END;
CREATE TRIGGER IF NOT EXISTS payload_audit_no_delete BEFORE DELETE ON payload_audit
BEGIN SELECT RAISE(ABORT, 'payload_audit is append-only'); END;
"""


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _entry_hash(prev_hash: str, fields: dict) -> str:
    canonical = json.dumps(fields, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return sha256(prev_hash + canonical)


class AuditLog:
    def __init__(self, db_path: str | Path = ":memory:"):
        self._conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self._conn.executescript(_SCHEMA)

    def append(self, *, run_id: str, node_name: str, model_name: str, payload: str,
               ref_id: str | None = None) -> PayloadAuditEntry:
        with self._conn:  # one transaction: read head + insert
            row = self._conn.execute("SELECT seq, entry_hash FROM payload_audit ORDER BY seq DESC LIMIT 1").fetchone()
            seq, prev = (row[0] + 1, row[1]) if row else (1, GENESIS)
            created = utcnow().isoformat()
            fields = {
                "seq": seq, "run_id": run_id, "node_name": node_name, "model_name": model_name,
                "ref_id": ref_id, "payload_sha256": sha256(payload), "created_at": created,
            }
            entry_hash = _entry_hash(prev, fields)
            self._conn.execute(
                "INSERT INTO payload_audit VALUES (?,?,?,?,?,?,?,?,?,?)",
                (seq, run_id, node_name, model_name, ref_id, payload, fields["payload_sha256"], prev, entry_hash,
                 created),
            )
        return PayloadAuditEntry(
            seq=seq, run_id=run_id, node_name=node_name, model_name=model_name, ref_id=ref_id,
            redacted_payload=payload, payload_sha256=fields["payload_sha256"], prev_hash=prev,
            entry_hash=entry_hash, created_at=datetime.fromisoformat(created),
        )

    def entries(self, run_id: str | None = None) -> list[PayloadAuditEntry]:
        sql = "SELECT * FROM payload_audit" + (" WHERE run_id = ?" if run_id else "") + " ORDER BY seq"
        rows = self._conn.execute(sql, (run_id,) if run_id else ()).fetchall()
        return [
            PayloadAuditEntry(
                seq=r[0], run_id=r[1], node_name=r[2], model_name=r[3], ref_id=r[4], redacted_payload=r[5],
                payload_sha256=r[6], prev_hash=r[7], entry_hash=r[8], created_at=datetime.fromisoformat(r[9]),
            )
            for r in rows
        ]

    def head(self) -> str:
        row = self._conn.execute("SELECT entry_hash FROM payload_audit ORDER BY seq DESC LIMIT 1").fetchone()
        return row[0] if row else GENESIS

    def verify(self) -> bool:
        prev = GENESIS
        for e in self.entries():
            if e.prev_hash != prev or e.payload_sha256 != sha256(e.redacted_payload):
                return False
            fields = {
                "seq": e.seq, "run_id": e.run_id, "node_name": e.node_name, "model_name": e.model_name,
                "ref_id": e.ref_id, "payload_sha256": e.payload_sha256, "created_at": e.created_at.isoformat(),
            }
            if _entry_hash(prev, fields) != e.entry_hash:
                return False
            prev = e.entry_hash
        return True

    def leaked(self, secrets: list[str]) -> list[tuple[int, str]]:
        """Return (seq, secret-prefix) for every known secret found in any sent payload."""
        hits = []
        for e in self.entries():
            for s in secrets:
                if s and s in e.redacted_payload:
                    hits.append((e.seq, s[:4] + "…"))
        return hits

    def close(self) -> None:
        self._conn.close()

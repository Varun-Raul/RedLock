"""Evidence store: large artifacts live here, outside LangGraph checkpoints (CLAUDE.md).

Graph state carries only artifact keys and digests. Artifacts are content-addressed and
append-only (SQLite triggers reject UPDATE/DELETE). Decisions have a UNIQUE idempotency key, so
recording the same decision twice leaves exactly one row.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path
from typing import Any

from ..contracts import Decision

_SCHEMA = """
CREATE TABLE IF NOT EXISTS artifacts (
    key TEXT PRIMARY KEY, run_id TEXT NOT NULL, kind TEXT NOT NULL, sha256 TEXT NOT NULL, body TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS decisions (
    idempotency_key TEXT PRIMARY KEY, run_id TEXT NOT NULL, bundle_digest TEXT NOT NULL,
    reviewer_id TEXT NOT NULL, disposition TEXT NOT NULL, reason TEXT NOT NULL, timestamp TEXT NOT NULL,
    UNIQUE (run_id, bundle_digest)
);
CREATE TABLE IF NOT EXISTS activations (
    run_id TEXT PRIMARY KEY, bundle_digest TEXT NOT NULL, environment TEXT NOT NULL CHECK (environment = 'sandbox'),
    policy_digests TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS artifacts_no_update BEFORE UPDATE ON artifacts
BEGIN SELECT RAISE(ABORT, 'artifacts are append-only'); END;
CREATE TRIGGER IF NOT EXISTS artifacts_no_delete BEFORE DELETE ON artifacts
BEGIN SELECT RAISE(ABORT, 'artifacts are append-only'); END;
CREATE TRIGGER IF NOT EXISTS decisions_no_update BEFORE UPDATE ON decisions
BEGIN SELECT RAISE(ABORT, 'decisions are append-only'); END;
"""


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)


def digest(obj: Any) -> str:
    return hashlib.sha256(canonical(obj).encode()).hexdigest()


class EvidenceStore:
    def __init__(self, path: str | Path = ":memory:"):
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(path), check_same_thread=False)
        self._conn.executescript(_SCHEMA)

    def put(self, run_id: str, kind: str, body: Any) -> str:
        """Store an artifact; returns its key ('<kind>:<sha256>'). Identical content -> same key."""
        sha = digest(body)
        key = f"{kind}:{sha}"
        with self._conn:
            self._conn.execute("INSERT OR IGNORE INTO artifacts VALUES (?,?,?,?,?)",
                               (key, run_id, kind, sha, canonical(body)))
        return key

    def get(self, key: str) -> Any:
        row = self._conn.execute("SELECT body, sha256 FROM artifacts WHERE key = ?", (key,)).fetchone()
        if row is None:
            raise KeyError(key)
        body = json.loads(row[0])
        if digest(body) != row[1]:
            raise ValueError(f"artifact {key} failed its integrity check")
        return body

    def record_decision(self, run_id: str, d: Decision) -> tuple[Decision, bool]:
        """Insert once per (run, reviewed bundle). Returns (stored decision, created). A replay, or a second
        decision with a different key for the same bundle, returns the original row unchanged."""
        with self._conn:
            cur = self._conn.execute(
                "INSERT OR IGNORE INTO decisions VALUES (?,?,?,?,?,?,?)",
                (d.idempotency_key, run_id, d.bundle_digest, d.reviewer_id, d.disposition, d.reason,
                 d.timestamp.isoformat()))
        row = self._conn.execute("SELECT reviewer_id, bundle_digest, disposition, reason, timestamp, idempotency_key "
                                 "FROM decisions WHERE idempotency_key = ? OR (run_id = ? AND bundle_digest = ?)",
                                 (d.idempotency_key, run_id, d.bundle_digest)).fetchone()
        stored = Decision(reviewer_id=row[0], bundle_digest=row[1], disposition=row[2], reason=row[3],
                          timestamp=row[4], idempotency_key=row[5])
        return stored, cur.rowcount == 1

    def decisions(self, run_id: str) -> list[dict]:
        rows = self._conn.execute("SELECT idempotency_key, reviewer_id, disposition, bundle_digest FROM decisions "
                                  "WHERE run_id = ?", (run_id,)).fetchall()
        return [dict(zip(("idempotency_key", "reviewer_id", "disposition", "bundle_digest"), r)) for r in rows]

    def activate_in_sandbox(self, run_id: str, bundle_digest: str, policy_digests: list[str]) -> None:
        """Approved policies are activated in the sandbox only; the CHECK constraint forbids anything else."""
        with self._conn:
            self._conn.execute("INSERT OR IGNORE INTO activations VALUES (?,?,?,?)",
                               (run_id, bundle_digest, "sandbox", canonical(sorted(policy_digests))))

    def activation(self, run_id: str) -> dict | None:
        row = self._conn.execute("SELECT environment, bundle_digest, policy_digests FROM activations WHERE run_id = ?",
                                 (run_id,)).fetchone()
        return None if row is None else {"environment": row[0], "bundle_digest": row[1],
                                         "policy_digests": json.loads(row[2])}

"""Append-only, hash-chained audit trail (SQLite default backend).

Auditors require an immutable, tamper-evident record of who did what and
when. This store is append-only by convention (no update/delete APIs) and
every row is sealed into a **hash chain**: ``row_hash = sha256(prev_hash |
ts | action | agent_id | actor | details)`` with the first row anchored at
64 zeros. Editing or deleting any row breaks the link from its successor, so
``verify_chain()`` detects in-place tampering and middle-row deletions even
without external WORM storage. Ship rows to WORM storage / Cloud Audit Logs
via the JSONL sink for scale; the chain remains the local integrity proof.

Legacy databases created before the chain are migrated on open: the missing
columns are added, existing rows are sealed from the oldest row forward
(their content is unchanged — only the seal is computed), and new events
chain from the resulting tail. Migration is idempotent, so reopening the
same file is a no-op.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path

GENESIS_HASH = "0" * 64

_SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    action TEXT NOT NULL,
    agent_id TEXT,
    actor TEXT NOT NULL DEFAULT 'system',
    details TEXT,
    prev_hash TEXT NOT NULL DEFAULT '0000000000000000000000000000000000000000000000000000000000000000',
    row_hash TEXT NOT NULL DEFAULT ''
);
"""


def _row_hash(
    prev_hash: str, ts: str, action: str, agent_id: str | None,
    actor: str, details: str | None,
) -> str:
    """Seal one row: sha256 over the canonical pipe-joined fields."""
    payload = "|".join([prev_hash, ts, action, agent_id or "", actor, details or ""])
    return hashlib.sha256(payload.encode()).hexdigest()


def _migrate_chain_columns(conn: sqlite3.Connection) -> None:
    """Add prev_hash/row_hash and backfill the chain for pre-chain rows.

    Idempotent. Existing rows keep their content: the seal is computed from
    what is already stored, so a migrated row is not "re-hashed into
    innocence" — its recorded content defines its hash.
    """
    existing = {
        row[1]
        for row in conn.execute("PRAGMA table_info(audit_events)").fetchall()
    }
    if "prev_hash" not in existing:
        conn.execute(
            "ALTER TABLE audit_events ADD COLUMN prev_hash TEXT NOT NULL "
            f"DEFAULT '{GENESIS_HASH}'"
        )
    if "row_hash" not in existing:
        conn.execute("ALTER TABLE audit_events ADD COLUMN row_hash TEXT NOT NULL DEFAULT ''")

    unsealed = conn.execute(
        "SELECT id FROM audit_events WHERE row_hash = '' ORDER BY id ASC LIMIT 1"
    ).fetchone()
    if unsealed is None:
        return

    rows = conn.execute(
        "SELECT id, ts, action, agent_id, actor, details FROM audit_events "
        "ORDER BY id ASC"
    ).fetchall()
    previous = GENESIS_HASH
    for row_id, ts, action, agent_id, actor, details in rows:
        digest = _row_hash(previous, ts, action, agent_id, actor, details)
        conn.execute(
            "UPDATE audit_events SET prev_hash = ?, row_hash = ? WHERE id = ?",
            (previous, digest, row_id),
        )
        previous = digest


class SqliteAuditTrail:
    def __init__(self, path: str = "archon_audit.db"):
        # check_same_thread=False + lock: the trail may be written from the
        # server's request threads while owned by the creating thread.
        self._lock = threading.Lock()
        parent = Path(path).parent
        if str(parent) not in ("", "."):
            parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(path), check_same_thread=False)
        self._conn.execute(_SCHEMA)
        _migrate_chain_columns(self._conn)
        self._conn.commit()

    def append(self, action: str, agent_id: str | None, actor: str = "system",
               details: dict | None = None) -> None:
        with self._lock:
            previous = self._conn.execute(
                "SELECT row_hash FROM audit_events ORDER BY id DESC LIMIT 1"
            ).fetchone()
            prev_hash = previous[0] if previous and previous[0] else GENESIS_HASH
            ts = datetime.now(timezone.utc).isoformat()
            details_json = json.dumps(details) if details else None
            digest = _row_hash(prev_hash, ts, action, agent_id, actor, details_json)
            self._conn.execute(
                "INSERT INTO audit_events "
                "(ts, action, agent_id, actor, details, prev_hash, row_hash) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (ts, action, agent_id, actor, details_json, prev_hash, digest),
            )
            self._conn.commit()

    def query(self, action: str | None = None, agent_id: str | None = None) -> list[dict]:
        sql = "SELECT ts, action, agent_id, actor, details FROM audit_events WHERE 1=1"
        params: list = []
        if action:
            sql += " AND action = ?"
            params.append(action)
        if agent_id:
            sql += " AND agent_id = ?"
            params.append(agent_id)
        sql += " ORDER BY id ASC"
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        return [
            {"ts": r[0], "action": r[1], "agent_id": r[2], "actor": r[3], "details": r[4]}
            for r in rows
        ]

    def verify_chain(self) -> bool:
        """Recompute the chain; False on tampering or a broken link."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT ts, action, agent_id, actor, details, prev_hash, row_hash "
                "FROM audit_events ORDER BY id ASC"
            ).fetchall()
        previous = GENESIS_HASH
        for ts, action, agent_id, actor, details, prev_hash, row_hash in rows:
            if prev_hash != previous:
                return False
            if row_hash != _row_hash(prev_hash, ts, action, agent_id, actor, details):
                return False
            previous = row_hash
        return True

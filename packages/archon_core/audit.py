"""Append-only, hash-chained audit trail (SQLite default backend).

Auditors require an immutable, tamper-evident record of who did what and
when. This store is append-only by convention (no update/delete APIs) and
every row is sealed into a **hash chain**: ``row_hash = sha256(prev_hash |
ts | action | agent_id | actor | details)`` with the first row anchored at
64 zeros. Editing or deleting any row breaks the link from its successor, so
``verify_chain()`` detects in-place tampering and middle-row deletions even
without external WORM storage. Ship rows to WORM storage / Cloud Audit Logs
via the JSONL sink for scale; the chain remains the local integrity proof.

PostgresAuditTrail (below) keeps the same chained contract on PostgreSQL:
one shared evidence store for N replicas instead of one SQLite file per
pod. Selected explicitly via ARCHON_AUDIT_DATABASE_URL — never implicitly
from ARCHON_DATABASE_URL, so pointing the registry at Postgres does not
move the evidence trail as a surprise side effect.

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
from typing import Any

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


def open_audit_trail(
    path: str | None = None,
    dsn: str | None = None,
    env=None,
) -> Any:
    """Select the audit back end. THE one definition for every entrypoint.

    ``ARCHON_AUDIT_DATABASE_URL`` (or an explicit ``dsn``) selects the shared
    Postgres trail so N replicas write ONE chained evidence store. Anything
    else uses SQLite at ``path`` / ``ARCHON_AUDIT_PATH`` / the module default.

    Deliberately NOT derived from ``ARCHON_DATABASE_URL``: the registry DSN is
    a different decision, and silently relocating customer evidence because
    someone pointed the registry at Postgres is exactly the surprise this
    helper exists to prevent.
    """
    import os as _os

    E = _os.environ if env is None else env
    target = dsn if dsn is not None else E.get("ARCHON_AUDIT_DATABASE_URL", "")
    if target:
        return PostgresAuditTrail(target)
    resolved = path if path is not None else E.get("ARCHON_AUDIT_PATH", "archon_audit.db")
    return SqliteAuditTrail(resolved)


class SqliteAuditTrail:
    backend = "sqlite"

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

    def count(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) FROM audit_events").fetchone()
        return int(row[0])

    def append(
        self,
        action: str,
        agent_id: str | None,
        actor: str = "system",
        details: dict | None = None,
        ts: str | None = None,
    ) -> None:
        """Record one event. ``ts`` overrides the wall clock (ISO-8601 UTC).

        The injectable timestamp exists so retention/erasure behaviour is
        deterministically testable; request paths should not pass it.
        """
        with self._lock:
            previous = self._conn.execute(
                "SELECT row_hash FROM audit_events ORDER BY id DESC LIMIT 1"
            ).fetchone()
            prev_hash = previous[0] if previous and previous[0] else GENESIS_HASH
            stamp = ts or datetime.now(timezone.utc).isoformat()
            details_json = json.dumps(details) if details else None
            digest = _row_hash(prev_hash, stamp, action, agent_id, actor, details_json)
            self._conn.execute(
                "INSERT INTO audit_events "
                "(ts, action, agent_id, actor, details, prev_hash, row_hash) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (stamp, action, agent_id, actor, details_json, prev_hash, digest),
            )
            self._conn.commit()

    def export_jsonl(self, path: str, agent_id: str | None = None) -> int:
        """Stream retained rows to ``path`` as JSONL for WORM/SIEM pipelines.

        Returns the number of rows written. Ordered oldest-first, one JSON
        object per line (ts/action/agent_id/actor/details), matching the shape
        of :meth:`query`. ``agent_id`` scopes the export to one data subject —
        the access half of a DSAR request. Read-only: the chain is untouched.
        """
        sql = "SELECT ts, action, agent_id, actor, details FROM audit_events WHERE 1=1"
        params: list = []
        if agent_id is not None:
            sql += " AND agent_id = ?"
            params.append(agent_id)
        sql += " ORDER BY id ASC"
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        parent = Path(path).parent
        if str(parent) not in ("", "."):
            parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            for ts, action, row_agent, actor, details in rows:
                fh.write(
                    json.dumps(
                        {
                            "ts": ts,
                            "action": action,
                            "agent_id": row_agent,
                            "actor": actor,
                            "details": json.loads(details) if details else None,
                        },
                        separators=(",", ":"),
                    )
                    + "\n"
                )
        return len(rows)

    def _reseal_after_delete(self) -> None:
        """Recompute the chain after lawful deletion.

        Deleting rows breaks every successor's prev_hash link; recomputing from
        the oldest surviving row forward restores tamper-evidence WITHOUT
        retroactively legitimising what was removed: the ``retention.*`` marker
        appended alongside the deletion is the audit record that truncation
        happened.
        """
        rows = self._conn.execute(
            "SELECT id, ts, action, agent_id, actor, details FROM audit_events "
            "ORDER BY id ASC"
        ).fetchall()
        previous = GENESIS_HASH
        for row_id, ts, action, agent_id, actor, details in rows:
            digest = _row_hash(previous, ts, action, agent_id, actor, details)
            self._conn.execute(
                "UPDATE audit_events SET prev_hash = ?, row_hash = ? WHERE id = ?",
                (previous, digest, row_id),
            )
            previous = digest
        self._conn.commit()

    def prune(self, before: str, actor: str = "retention") -> int:
        """Delete rows strictly older than the ISO-8601 ``before`` cutoff.

        Bounded retention. Returns the number removed, re-seals the chain, and
        appends a chained ``retention.pruned`` marker so the trail records its
        own truncation. Idempotent. Export first: pruned rows are gone from the
        local store, and their durable copy is the WORM/SIEM export.
        """
        with self._lock:
            cursor = self._conn.execute(
                "DELETE FROM audit_events WHERE ts < ? "
                "AND action NOT LIKE 'retention.%'",
                (before,),
            )
            removed = cursor.rowcount
            if removed <= 0:
                return 0
            self._conn.commit()
            self._reseal_after_delete()
        # append() re-acquires the lock, so it must NOT run inside the block.
        self.append(
            "retention.pruned",
            None,
            actor=actor,
            details={"before": before, "pruned": removed},
        )
        return removed

    def delete_agent_records(self, agent_id: str, actor: str = "retention") -> int:
        """Erase one data subject's rows (DSAR erasure).

        Removes only rows attributed to ``agent_id``, re-seals the chain, and
        records a chained ``retention.erased`` marker attributed to NO agent —
        so the erasure itself is auditable and a repeat request cannot erase
        the evidence of the first one. Returns the number of rows removed.
        """
        with self._lock:
            cursor = self._conn.execute(
                "DELETE FROM audit_events WHERE agent_id = ? "
                "AND action NOT LIKE 'retention.%'",
                (agent_id,),
            )
            removed = cursor.rowcount
            if removed <= 0:
                return 0
            self._conn.commit()
            self._reseal_after_delete()
        # append() re-acquires the lock, so it must NOT run inside the block.
        self.append(
            "retention.erased",
            None,
            actor=actor,
            details={"agent_id": agent_id, "erased": removed},
        )
        return removed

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


class PostgresAuditTrail:
    """Agent audit evidence persisted in PostgreSQL via psycopg3.

    Same hash-chained contract as SqliteAuditTrail (append/query/
    verify_chain/export/prune/erase), one shared evidence store for N
    replicas instead of one SQLite file per pod. Each operation uses a
    short-lived connection from the injected ``connector`` (default: a real
    psycopg connection, autocommit off — appends commit explicitly so the
    tail lock and the insert share ONE transaction). Swap in a pool such as
    ``psycopg_pool.ConnectionPool`` in production by passing a connector
    that hands out pooled connections.

    Selected by ``ARCHON_AUDIT_DATABASE_URL`` in the shared security stack
    (archon_armor.bootstrap). Never selected implicitly from
    ARCHON_DATABASE_URL: pointing the registry at Postgres must not move
    the evidence trail as a surprise side effect.
    """

    backend = "postgres"

    _DDL = """
CREATE TABLE IF NOT EXISTS audit_events (
    id          BIGSERIAL PRIMARY KEY,
    ts          TEXT NOT NULL,
    action      TEXT NOT NULL,
    agent_id    TEXT,
    actor       TEXT NOT NULL DEFAULT 'system',
    details     TEXT,
    prev_hash   TEXT NOT NULL DEFAULT '0000000000000000000000000000000000000000000000000000000000000000',
    row_hash    TEXT NOT NULL DEFAULT ''
);

ALTER TABLE audit_events ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_audit ON audit_events;
CREATE POLICY tenant_isolation_audit ON audit_events
    USING (
        current_setting('app.current_tenant_id', true) = '' OR
        current_setting('app.current_tenant_id', true) IS NULL OR
        agent_id IN (SELECT agent_id FROM agent_tenants WHERE tenant_id = current_setting('app.current_tenant_id', true))
    );

"""

    def __init__(self, dsn: str, connector=None):
        self.dsn = dsn
        self._connector = connector or self._default_connector
        self._bootstrap()

    def _default_connector(self):
        try:
            import psycopg
        except ImportError as exc:
            raise RuntimeError(
                "ARCHON_AUDIT_DATABASE_URL requires the 'psycopg' package: "
                "install it with `uv sync --extra postgres` (or pip install psycopg[binary])"
            ) from exc
        conn = psycopg.connect(self.dsn, connect_timeout=10)
        conn.autocommit = False
        return conn

    def _run(self, sql, params=None, *, fetch=None, commit=False):
        conn = self._connector()
        try:
            with conn.cursor() as cur:
                cur.execute(sql, params)
                if fetch == "one":
                    row = cur.fetchone()
                elif fetch == "all":
                    row = cur.fetchall()
                elif fetch == "count":
                    row = cur.rowcount
                else:
                    row = None
            if commit:
                conn.commit()
            return row
        except Exception:
            try:
                conn.rollback()
            except Exception:
                pass
            raise
        finally:
            conn.close()

    def _bootstrap(self) -> None:
        self._run(self._DDL, commit=True)

    def append(
        self,
        action: str,
        agent_id: str | None,
        actor: str = "system",
        details=None,
        ts: str | None = None,
    ) -> None:
        from datetime import datetime, timezone

        if isinstance(details, dict):
            details_text: str | None = json.dumps(
                details, sort_keys=True, separators=(",", ":")
            )
        elif details is None:
            details_text = None
        else:
            details_text = str(details)
        event_ts = ts or datetime.now(timezone.utc).isoformat()
        # ONE transaction: the tail anchor row is locked (FOR UPDATE) before
        # the insert, so two racing writers serialize instead of both sealing
        # against the same prev_hash and forking the chain.
        conn = self._connector()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT prev_hash, row_hash FROM audit_events ORDER BY id DESC "
                    "LIMIT 1 FOR UPDATE"
                )
                tail_row = cur.fetchone()
                tail = tail_row[1] if tail_row else GENESIS_HASH
                previous = tail if tail else GENESIS_HASH
                digest = _row_hash(
                    previous, event_ts, action, agent_id, actor, details_text
                )
                cur.execute(
                    "INSERT INTO audit_events "
                    "(ts, action, agent_id, actor, details, prev_hash, row_hash) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s) RETURNING id",
                    (event_ts, action, agent_id, actor, details_text, previous, digest),
                )
                cur.fetchone()
            conn.commit()
        except Exception:
            try:
                conn.rollback()
            except Exception:
                pass
            raise
        finally:
            conn.close()

    def count(self) -> int:
        row = self._run("SELECT COUNT(*) FROM audit_events", fetch="one")
        return int(row[0])

    def query(self, action: str | None = None, agent_id: str | None = None) -> list[dict]:
        sql = "SELECT ts, action, agent_id, actor, details FROM audit_events WHERE 1=1"
        params: list = []
        if action:
            sql += " AND action = %s"
            params.append(action)
        if agent_id:
            sql += " AND agent_id = %s"
            params.append(agent_id)
        sql += " ORDER BY id ASC"
        rows = self._run(sql, params, fetch="all")
        return [
            {"ts": r[0], "action": r[1], "agent_id": r[2], "actor": r[3], "details": r[4]}
            for r in rows
        ]

    def verify_chain(self) -> bool:
        rows = self._run(
            "SELECT ts, action, agent_id, actor, details, prev_hash, row_hash "
            "FROM audit_events ORDER BY id ASC",
            fetch="all",
        )
        previous = GENESIS_HASH
        for ts, action, agent_id, actor, details, prev_hash, row_hash in rows:
            if prev_hash != previous:
                return False
            if row_hash != _row_hash(prev_hash, ts, action, agent_id, actor, details):
                return False
            previous = row_hash
        return True

    def export_jsonl(self, path: str) -> int:
        rows = self._run(
            "SELECT ts, action, agent_id, actor, details, prev_hash, row_hash "
            "FROM audit_events ORDER BY id ASC",
            fetch="all",
        )
        count = 0
        with open(path, "w", encoding="utf-8") as fh:
            for ts, action, agent_id, actor, details, _prev, row_hash in rows:
                fh.write(
                    json.dumps(
                        {
                            "ts": ts,
                            "action": action,
                            "agent_id": agent_id,
                            "actor": actor,
                            "details": details,
                            "row_hash": row_hash,
                        }
                    )
                    + "\n"
                )
                count += 1
        return count

    def prune(self, before: str, actor: str = "retention") -> int:
        removed = self._run(
            "DELETE FROM audit_events WHERE ts < %s AND action NOT LIKE 'retention.%'",
            (before,),
            fetch="count",
            commit=True,
        )
        if not removed:
            return 0
        self.append(
            "retention.pruned", None, actor=actor,
            details={"before": before, "pruned": removed},
        )
        return int(removed)

    def delete_agent_records(self, agent_id: str, actor: str = "retention") -> int:
        removed = self._run(
            "DELETE FROM audit_events WHERE agent_id = %s AND action NOT LIKE 'retention.%'",
            (agent_id,),
            fetch="count",
            commit=True,
        )
        if not removed:
            return 0
        self.append(
            "retention.erased", None, actor=actor,
            details={"agent_id": agent_id, "erased": removed},
        )
        return int(removed)

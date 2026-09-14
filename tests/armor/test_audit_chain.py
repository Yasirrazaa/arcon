"""Phase 3 (TDD RED): tamper-evident audit trail.

RED contract (audit.py currently has no chain):
- every row records a row_hash = sha256(prev_hash | ts | action | agent_id |
  actor | details) and a prev_hash linking to the previous row;
- verify_chain() returns True for an intact trail;
- verify_chain() returns False after any column is tampered with in place;
- deletion of the middle row is detectable (hash-link break);
- the schema upgrade is backwards compatible: an existing audit.db without
  chain columns migrates cleanly and new rows chain from the existing tail.
"""
from __future__ import annotations

import json
import sqlite3

import pytest
from archon_core.audit import SqliteAuditTrail


@pytest.fixture()
def trail(tmp_path):
    return SqliteAuditTrail(str(tmp_path / "audit.db"))


def _rows(path):
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    rows = [dict(r) for r in conn.execute(
        "SELECT id, ts, action, agent_id, actor, details, prev_hash, row_hash "
        "FROM audit_events ORDER BY id ASC"
    ).fetchall()]
    conn.close()
    return rows


class TestHashChain:
    def test_rows_carry_chain_fields(self, trail, tmp_path):
        trail.append("agent.register", "a1", actor="admin", details={"x": 1})
        trail.append("policy.update", "a1", actor="admin")
        path = str(tmp_path / "audit.db")
        rows = _rows(path)
        assert rows[0]["prev_hash"] == "0" * 64
        assert rows[1]["prev_hash"] == rows[0]["row_hash"]
        assert len(rows[0]["row_hash"]) == 64

    def test_verify_chain_true_when_intact(self, trail, tmp_path):
        trail.append("a.b", "a1")
        trail.append("a.c", "a2")
        trail.append("a.d", "a3")
        assert trail.verify_chain() is True

    def test_tampering_with_action_is_detected(self, trail, tmp_path):
        trail.append("a.b", "a1")
        trail.append("a.c", "a2")
        path = str(tmp_path / "audit.db")
        conn = sqlite3.connect(path)
        conn.execute("UPDATE audit_events SET action = 'forged' WHERE id = 1")
        conn.commit()
        conn.close()
        assert trail.verify_chain() is False

    def test_tampering_with_details_is_detected(self, trail, tmp_path):
        trail.append("a.b", "a1", details={"amount": 1})
        path = str(tmp_path / "audit.db")
        conn = sqlite3.connect(path)
        conn.execute("UPDATE audit_events SET details = ?", (json.dumps({"amount": 999}),))
        conn.commit()
        conn.close()
        assert trail.verify_chain() is False

    def test_middle_row_deletion_is_detected(self, trail, tmp_path):
        trail.append("a.b", "a1")
        trail.append("a.c", "a2")
        trail.append("a.d", "a3")
        path = str(tmp_path / "audit.db")
        conn = sqlite3.connect(path)
        conn.execute("DELETE FROM audit_events WHERE id = 2")
        conn.commit()
        conn.close()
        assert trail.verify_chain() is False

    def test_existing_db_migrates_and_keeps_chaining(self, tmp_path):
        path = str(tmp_path / "legacy.db")
        conn = sqlite3.connect(path)
        # Schema from before the chain existed.
        conn.execute(
            "CREATE TABLE IF NOT EXISTS audit_events ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, "
            "action TEXT NOT NULL, agent_id TEXT, actor TEXT NOT NULL DEFAULT 'system', "
            "details TEXT)"
        )
        conn.execute(
            "INSERT INTO audit_events (ts, action, agent_id, actor) "
            "VALUES ('2026-01-01T00:00:00+00:00', 'legacy.event', 'a1', 'system')"
        )
        conn.commit()
        conn.close()

        trail = SqliteAuditTrail(path)
        trail.append("new.event", "a2")
        rows = _rows(path)
        assert rows[1]["prev_hash"] == rows[0]["row_hash"]
        assert trail.verify_chain() is True

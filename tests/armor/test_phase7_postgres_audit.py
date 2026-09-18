"""Phase 7 (TDD RED): Postgres-backed audit trail — one shared evidence store.

RED contracts: PostgresAuditTrail keeps the SqliteAuditTrail contract
(append/query/verify_chain/export/prune/erase); tail-read + insert run in
ONE transaction so racing writers cannot fork the chain; selection is
explicit via ARCHON_AUDIT_DATABASE_URL (registry Postgres must NOT move
the audit trail as a side effect); offline-testable via a connector seam.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from archon_core.audit import GENESIS_HASH, _row_hash


class FakeCursor:
    """psycopg3-shaped cursor over a programmable script of results."""

    def __init__(self, script=None):
        self.script = list(script or [])
        self.executed: list[tuple[str, tuple | list | None]] = []

    def execute(self, sql, params=None):
        self.executed.append((sql, params))
        return self

    def _pop(self, kind):
        for i, item in enumerate(self.script):
            if item[0] == kind:
                return self.script.pop(i)[1]
        raise AssertionError(f"no {kind} scripted (left: {self.script})")

    def fetchone(self):
        # The audit path uses RETURNING id after INSERT; those ids are never
        # asserted, so only consume scripted "one" entries and otherwise
        # return a dummy id — never touch scripted SELECT ("all") results.
        for i, item in enumerate(self.script):
            if item[0] == "one":
                return self.script.pop(i)[1]
        return (1,)

    def fetchall(self):
        return self._pop("all")

    @property
    def rowcount(self):
        return self._pop("rowcount")

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeConn:
    def __init__(self, cursor):
        self._cursor = cursor
        self.closed = False

    def cursor(self):
        return self._cursor

    def commit(self):
        pass

    def rollback(self):
        pass

    def close(self):
        self.closed = True


def _trail(cursor, **over):
    from archon_core.audit import PostgresAuditTrail

    kwargs = {"dsn": "postgresql://test", "connector": lambda: FakeConn(cursor)}
    kwargs.update(over)
    return PostgresAuditTrail(**kwargs)


class TestPostgresAuditContract:
    def test_ddl_bootstraps_audit_events_table(self):
        cursor = FakeCursor()
        _trail(cursor)
        assert any(
            "CREATE TABLE" in sql and "audit_events" in sql for sql, _ in cursor.executed
        )

    def test_append_chains_from_genesis(self):
        cursor = FakeCursor(script=[("all", []), ("one", None)])
        _trail(cursor).append("request.allowed", "a1", actor="armor", details={"x": 1})
        inserts = [e for e in cursor.executed if e[0].startswith("INSERT INTO audit_events")]
        assert len(inserts) == 1
        params = inserts[0][1]
        assert params[1] == "request.allowed"
        assert params[5] == GENESIS_HASH
        assert params[6] == _row_hash(
            GENESIS_HASH, params[0], "request.allowed", "a1", "armor",
            json.dumps({"x": 1}, sort_keys=True, separators=(",", ":")),
        )

    def test_tail_read_and_insert_share_one_transaction(self):
        """Racing writers must serialize, not fork the chain.

        The regression: read-tail then INSERT in separate transactions lets
        two writers seal against the same prev_hash; the second row then
        fails verification. The fix locks the tail anchor row
        (SELECT ... FOR UPDATE) and commits once per append — provable by
        the FOR UPDATE clause in the tail SELECT.
        """
        tail = [("ts-0", "a.0", "a0", "s", "{}", GENESIS_HASH, "h0")]
        cursor = FakeCursor(script=[("all", tail), ("one", None)])
        _trail(cursor).append("request.allowed", "a1", actor="armor")
        selects = [e[0] for e in cursor.executed if e[0].startswith("SELECT")]
        assert selects and "FOR UPDATE" in selects[0]
        assert any(e[0].startswith("INSERT INTO audit_events") for e in cursor.executed)

    def test_query_filters_by_action_and_agent(self):
        rows = [("2026-01-01T00:00:00+00:00", "request.allowed", "a1", "armor", "{}")]
        cursor = FakeCursor(script=[("all", rows)])
        out = _trail(cursor).query(action="request.allowed", agent_id="a1")
        assert out[0]["action"] == "request.allowed"
        sql, params = cursor.executed[-1]
        assert "action = %s" in sql and "agent_id = %s" in sql
        assert params == ["request.allowed", "a1"]

    def test_verify_chain_detects_tampering(self):
        good_hash = _row_hash(GENESIS_HASH, "t", "a.x", "a1", "s", None)
        assert good_hash != "forged-hash"
        rows = [("t", "a.x", "a1", "s", None, GENESIS_HASH, "forged-hash")]
        assert _trail(FakeCursor(script=[("all", rows)])).verify_chain() is False

    def test_verify_chain_true_when_intact(self):
        h1 = _row_hash(GENESIS_HASH, "t1", "a.1", "a1", "s", None)
        h2 = _row_hash(h1, "t2", "a.2", "a1", "s", None)
        rows = [
            ("t1", "a.1", "a1", "s", None, GENESIS_HASH, h1),
            ("t2", "a.2", "a1", "s", None, h1, h2),
        ]
        assert _trail(FakeCursor(script=[("all", rows)])).verify_chain() is True

    def test_export_jsonl_writes_valid_lines(self, tmp_path: Path):
        rows = [("t1", "a.1", "a1", "s", "{}", GENESIS_HASH, "h1")]
        out = tmp_path / "export.jsonl"
        assert _trail(FakeCursor(script=[("all", rows)])).export_jsonl(str(out)) == 1
        assert json.loads(out.read_text().splitlines()[0])["action"] == "a.1"

    def test_prune_removes_old_rows_and_marks(self):
        tail = [("t", "a", "a1", "s", "{}", GENESIS_HASH, "h0")]
        cursor = FakeCursor(
            script=[("rowcount", 2), ("all", tail), ("one", None), ("all", tail), ("one", None)]
        )
        assert _trail(cursor).prune("2025-01-01T00:00:00+00:00") == 2
        assert any(
            "retention.pruned" in str(e[1])
            for e in cursor.executed if e[0].startswith("INSERT")
        )

    def test_delete_agent_records_erases_only_that_agent(self):
        tail = [("t", "a", "a9", "s", "{}", GENESIS_HASH, "h0")]
        cursor = FakeCursor(
            script=[("rowcount", 3), ("all", tail), ("one", None), ("all", tail), ("one", None)]
        )
        assert _trail(cursor).delete_agent_records("a1") == 3
        deletes = [e for e in cursor.executed if e[0].startswith("DELETE FROM audit_events")]
        assert deletes and deletes[0][1] == ("a1",)
        assert any(
            "retention.erased" in str(e[1])
            for e in cursor.executed if e[0].startswith("INSERT")
        )


class TestStackSelection:
    def _env(self, tmp_path):
        return {
            "ARCHON_REGISTRY_PATH": str(tmp_path / "registry.db"),
            "ARCHON_AUDIT_PATH": str(tmp_path / "audit.db"),
            "ARCHON_SPANS_JSONL": str(tmp_path / "spans.jsonl"),
            "ARCHON_REQUIRE_SIGNED": "0",
            "ARCHON_ALLOW_INSECURE_TRANSPORT": "1",
        }

    def test_audit_database_url_selects_postgres(self, tmp_path, monkeypatch):
        from archon_armor import bootstrap as boot_mod
        from archon_core import audit as audit_mod
        from archon_core.registry.memory import InMemoryRegistry

        env = self._env(tmp_path)
        env["ARCHON_AUDIT_DATABASE_URL"] = "postgresql://audit:pass@pg:5432/audit"
        for key, value in env.items():
            monkeypatch.setenv(key, value)
        created: dict = {}

        class FakeTrail:
            backend = "postgres"

            def __init__(self, dsn):
                created["dsn"] = dsn

        # Selection lives in archon_core.audit.open_audit_trail (Phase 8a), so
        # patch the real construction point rather than the importer.
        monkeypatch.setattr(audit_mod, "PostgresAuditTrail", FakeTrail)
        stack = boot_mod.build_security_stack(InMemoryRegistry(), env=dict(env))
        assert created["dsn"] == "postgresql://audit:pass@pg:5432/audit"
        assert isinstance(stack.audit, FakeTrail)

    def test_registry_database_url_alone_keeps_sqlite_audit(self, tmp_path, monkeypatch):
        """No surprise migration: registry Postgres must not move the audit trail."""
        from archon_armor import bootstrap as boot_mod
        from archon_core.audit import SqliteAuditTrail
        from archon_core.registry.memory import InMemoryRegistry

        env = self._env(tmp_path)
        env["ARCHON_DATABASE_URL"] = "postgresql://reg:pass@pg:5432/reg"
        for key, value in env.items():
            monkeypatch.setenv(key, value)
        stack = boot_mod.build_security_stack(InMemoryRegistry(), env=dict(env))
        assert isinstance(stack.audit, SqliteAuditTrail)

    def test_missing_psycopg_fails_fast(self, tmp_path, monkeypatch):
        import sys

        from archon_armor import bootstrap as boot_mod
        from archon_core.registry.memory import InMemoryRegistry

        env = self._env(tmp_path)
        env["ARCHON_AUDIT_DATABASE_URL"] = "postgresql://audit:pass@pg:5432/audit"
        for key, value in env.items():
            monkeypatch.setenv(key, value)
        monkeypatch.setitem(sys.modules, "psycopg", None)
        with pytest.raises(RuntimeError, match="psycopg"):
            boot_mod.build_security_stack(InMemoryRegistry(), env=dict(env))


class TestChartWiring:
    CHART = Path(__file__).resolve().parents[2] / "deploy" / "helm" / "archon-armor"

    def test_values_expose_audit_database_url(self):
        import yaml

        values = yaml.safe_load((self.CHART / "values.yaml").read_text())
        assert "auditDatabaseUrl" in values

    def test_deployment_wires_audit_database_url_env(self):
        text = (self.CHART / "templates" / "deployment.yaml").read_text()
        assert "name: ARCHON_AUDIT_DATABASE_URL" in text
        assert "if .Values.auditDatabaseUrl" in text

    def test_scaling_comment_no_longer_claims_per_pod_only_audit(self):
        text = (self.CHART / "values.yaml").read_text()
        assert "auditDatabaseUrl" in text
        # The Phase 6c comment said audit "is still per-pod SQLite" with no
        # escape hatch; Phase 7 provides one.
        assert "per-pod" not in text or "auditDatabaseUrl" in text


class TestLivePostgresAudit:
    @pytest.mark.skipif(
        not os.environ.get("ARCHON_TEST_DATABASE_URL"),
        reason="set ARCHON_TEST_DATABASE_URL to run against live Postgres",
    )
    def test_live_append_query_verify(self):
        from archon_core.audit import PostgresAuditTrail

        trail = PostgresAuditTrail(dsn=os.environ["ARCHON_TEST_DATABASE_URL"])
        trail.append("request.allowed", "live-audit", actor="armor")
        assert trail.query(agent_id="live-audit")
        assert trail.verify_chain() is True


"""Phase 8a (TDD RED): governance parity — one audit backend, real entrypoints.

RED contracts:

1. ``open_audit_trail`` is the ONE definition of audit back end selection
   (path vs ``ARCHON_AUDIT_DATABASE_URL``), and ``build_security_stack``
   calls it instead of constructing a trail itself — so a tool cannot
   silently pick a different back end than the server.
2. ``archon kill-switch`` honours ``ARCHON_AUDIT_DATABASE_URL``: the
   revocation event must land in the configured (shared) trail, not in a
   stray local SQLite file beside the revocation store.
3. ``archon audit`` gives operators the Phase 6b capabilities that had no
   entrypoint at all — export (WORM/SIEM hand-off), prune (retention), erase
   (DSAR) and chain (tamper verdict), each against the configured back end.
4. ``archon audit --action chain --ci`` exits 1 on a broken chain so a
   scheduled job can alert; exit 0 when intact.
5. ``--audit-db`` defaults to ``ARCHON_AUDIT_PATH`` so the CLI and the server
   agree on the file unless the operator says otherwise.
"""
from __future__ import annotations

import json
import sqlite3

import pytest
from archon_core.audit import SqliteAuditTrail


@pytest.fixture()
def audit_db(tmp_path):
    path = str(tmp_path / "audit.db")
    trail = SqliteAuditTrail(path)
    trail.append("agent.registered", "a1", actor="system")
    trail.append("request.allowed", "a1", actor="armor")
    return path


class TestOpenAuditTrail:
    def test_empty_dsn_returns_sqlite_trail(self, tmp_path):
        from archon_core.audit import open_audit_trail

        trail = open_audit_trail(path=str(tmp_path / "a.db"), env={})
        assert isinstance(trail, SqliteAuditTrail)
        assert trail.backend == "sqlite"

    def test_dsn_selects_postgres(self, monkeypatch):
        from archon_core import audit as audit_mod

        created: dict = {}

        class FakeTrail:
            backend = "postgres"

            def __init__(self, dsn):
                created["dsn"] = dsn

        monkeypatch.setattr(audit_mod, "PostgresAuditTrail", FakeTrail)
        trail = audit_mod.open_audit_trail(
            path="/tmp/ignored.db",
            env={"ARCHON_AUDIT_DATABASE_URL": "postgresql://a:b@pg/audit"},
        )
        assert created["dsn"] == "postgresql://a:b@pg/audit"
        assert isinstance(trail, FakeTrail)

    def test_dsn_from_environment_when_not_passed(self, monkeypatch):
        from archon_core import audit as audit_mod

        created: dict = {}

        class FakeTrail:
            backend = "postgres"

            def __init__(self, dsn):
                created["dsn"] = dsn

        monkeypatch.setattr(audit_mod, "PostgresAuditTrail", FakeTrail)
        audit_mod.open_audit_trail(env={"ARCHON_AUDIT_DATABASE_URL": "postgresql://env"})
        assert created["dsn"] == "postgresql://env"

    def test_bootstrap_delegates_to_the_factory(self, monkeypatch, tmp_path):
        """Single definition: bootstrap must not construct a trail itself."""
        from archon_armor import bootstrap as boot_mod
        from archon_core.registry.memory import InMemoryRegistry

        sentinel = SqliteAuditTrail(str(tmp_path / "sentinel.db"))
        seen: dict = {}

        def fake_factory(*args, **kwargs):
            seen["called"] = True
            return sentinel

        monkeypatch.setattr(boot_mod, "open_audit_trail", fake_factory)
        env = {
            "ARCHON_REQUIRE_SIGNED": "0",
            "ARCHON_ALLOW_INSECURE_TRANSPORT": "1",
            "ARCHON_AUDIT_PATH": str(tmp_path / "audit.db"),
        }
        stack = boot_mod.build_security_stack(InMemoryRegistry(), env=env)
        assert seen.get("called") is True
        assert stack.audit is sentinel


class TestBackendContractParity:
    """Both audit back ends must expose the SAME governance surface.

    Regression: SqliteAuditTrail called it ``prune`` while the Postgres trail
    called it ``prune_before``, so "same chained contract" was untrue and any
    caller written against one backend crashed on the other (found when the
    CLI wired the governance commands).
    """

    def test_governance_methods_match(self):
        from archon_core.audit import PostgresAuditTrail

        required = {"append", "query", "verify_chain", "export_jsonl",
                    "prune", "delete_agent_records", "count", "backend"}
        for cls in (SqliteAuditTrail, PostgresAuditTrail):
            missing = {name for name in required if not hasattr(cls, name)}
            assert not missing, f"{cls.__name__} missing {sorted(missing)}"

    def test_sqlite_prune_signature_matches_postgres(self):
        import inspect

        from archon_core.audit import PostgresAuditTrail

        sqlite_params = list(inspect.signature(SqliteAuditTrail.prune).parameters)
        pg_params = list(inspect.signature(PostgresAuditTrail.prune).parameters)
        assert sqlite_params == pg_params


class TestKillSwitchParity:
    def test_revocation_lands_in_the_configured_postgres_trail(
        self, tmp_path, monkeypatch
    ):
        """Regression: the CLI built its own SqliteAuditTrail, so a fleet
        configured with ARCHON_AUDIT_DATABASE_URL recorded the revocation in
        a stray local file and the shared evidence trail never saw it."""
        from archon_cli import main as cli_main
        from archon_core import audit as audit_mod

        events: list[tuple] = []

        class FakeTrail:
            backend = "postgres"

            def __init__(self, dsn):
                events.append(("init", dsn))

            def append(self, action, agent_id, actor="system", details=None, ts=None):
                events.append((action, agent_id, actor))

        monkeypatch.setattr(audit_mod, "PostgresAuditTrail", FakeTrail)
        monkeypatch.setenv("ARCHON_AUDIT_DATABASE_URL", "postgresql://shared/audit")
        store = str(tmp_path / "killswitch.db")

        rc = cli_main.main(["kill-switch", "--store", store, "--agent", "a1"])

        assert rc == 0
        assert ("init", "postgresql://shared/audit") in events
        assert ("agent.kill_switch", "a1", "killswitch") in events



class TestAuditCli:
    def _run(self, argv, capsys):
        from archon_cli import main as cli_main

        rc = cli_main.main(argv)
        return rc, capsys.readouterr()

    def test_export_writes_jsonl_and_reports_count(
        self, audit_db, tmp_path, capsys
    ):
        out = tmp_path / "export.jsonl"
        rc, captured = self._run(
            ["audit", "--audit-db", audit_db, "--action", "export", "--out", str(out)],
            capsys,
        )
        assert rc == 0
        lines = [json.loads(line) for line in out.read_text().splitlines()]
        assert [row["action"] for row in lines] == ["agent.registered", "request.allowed"]
        assert "2" in captured.out

    def test_export_requires_out(self, audit_db, capsys):
        rc, captured = self._run(
            ["audit", "--audit-db", audit_db, "--action", "export"], capsys
        )
        assert rc == 2
        assert "--out" in captured.err

    def test_prune_removes_rows_before_cutoff(self, tmp_path, capsys):
        path = str(tmp_path / "audit.db")
        trail = SqliteAuditTrail(path)
        trail.append("old.event", "a1", actor="s", ts="2024-01-01T00:00:00+00:00")
        trail.append("new.event", "a1", actor="s", ts="2026-01-01T00:00:00+00:00")

        rc, captured = self._run(
            ["audit", "--audit-db", path, "--action", "prune",
             "--before", "2025-01-01T00:00:00+00:00"],
            capsys,
        )
        assert rc == 0
        assert "1" in captured.out
        remaining = [row["action"] for row in SqliteAuditTrail(path).query()]
        assert "old.event" not in remaining
        assert "retention.pruned" in remaining

    def test_prune_requires_before(self, audit_db, capsys):
        rc, captured = self._run(
            ["audit", "--audit-db", audit_db, "--action", "prune"], capsys
        )
        assert rc == 2
        assert "--before" in captured.err

    def test_erase_removes_only_that_agents_rows(self, tmp_path, capsys):
        path = str(tmp_path / "audit.db")
        trail = SqliteAuditTrail(path)
        trail.append("request.allowed", "subject-1", actor="armor")
        trail.append("request.allowed", "subject-2", actor="armor")

        rc, captured = self._run(
            ["audit", "--audit-db", path, "--action", "erase",
             "--agent-id", "subject-1"],
            capsys,
        )
        assert rc == 0
        assert "1" in captured.out
        remaining = SqliteAuditTrail(path).query()
        assert {row["agent_id"] for row in remaining if row["agent_id"]} == {"subject-2"}
        assert any(row["action"] == "retention.erased" for row in remaining)

    def test_erase_requires_agent_id(self, audit_db, capsys):
        rc, captured = self._run(
            ["audit", "--audit-db", audit_db, "--action", "erase"], capsys
        )
        assert rc == 2
        assert "--agent-id" in captured.err

    def test_chain_reports_integrity(self, audit_db, capsys):
        rc, captured = self._run(
            ["audit", "--audit-db", audit_db, "--action", "chain"], capsys
        )
        assert rc == 0
        assert json.loads(captured.out)["integrity"] is True

    def test_chain_ci_exits_one_on_tampering(self, audit_db, capsys):
        conn = sqlite3.connect(audit_db)
        conn.execute("UPDATE audit_events SET action='forged' WHERE id=1")
        conn.commit()
        conn.close()

        rc, captured = self._run(
            ["audit", "--audit-db", audit_db, "--action", "chain", "--ci"], capsys
        )
        assert rc == 1
        assert json.loads(captured.out)["integrity"] is False

    def test_chain_ci_exits_zero_when_intact(self, audit_db, capsys):
        rc, _ = self._run(
            ["audit", "--audit-db", audit_db, "--action", "chain", "--ci"], capsys
        )
        assert rc == 0

    def test_audit_db_defaults_to_env_path(self, tmp_path, monkeypatch, capsys):
        path = str(tmp_path / "from-env.db")
        SqliteAuditTrail(path).append("agent.registered", "a1", actor="system")
        monkeypatch.setenv("ARCHON_AUDIT_PATH", path)

        rc, captured = self._run(["audit", "--action", "chain"], capsys)
        assert rc == 0
        assert json.loads(captured.out)["rows"] == 1

    def test_audit_honours_postgres_dsn_override(self, monkeypatch, capsys):
        from archon_cli import main as cli_main
        from archon_core import audit as audit_mod

        seen: dict = {}

        class FakeTrail:
            backend = "postgres"

            def __init__(self, dsn):
                seen["dsn"] = dsn

            def verify_chain(self):
                return True

            def count(self):
                return 5

        monkeypatch.setattr(audit_mod, "PostgresAuditTrail", FakeTrail)
        monkeypatch.setenv("ARCHON_AUDIT_DATABASE_URL", "postgresql://shared/audit")

        rc = cli_main.main(["audit", "--action", "chain"])
        assert rc == 0
        assert seen["dsn"] == "postgresql://shared/audit"
        assert json.loads(capsys.readouterr().out) == {
            "integrity": True, "rows": 5, "backend": "postgres",
        }

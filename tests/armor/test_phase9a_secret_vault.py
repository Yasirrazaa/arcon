"""Phase 9a (TDD): agent HMAC secrets are sealed at rest (audit finding C-4).

C-4: registered agent signing secrets were stored as plaintext ``api_secret``
columns, so anyone who could read registry.db could impersonate every agent
(a "compromised database compromises the fleet" scenario).

The contract:
1. a ``SecretVault`` (PBKDF2-HMAC-SHA256, stdlib) seals secrets behind a
   self-describing ``v1:pbkdf2_sha256:...`` record — verification is keyed by
   the candidate secret, so no key material is stored;
2. every registry backend (sqlite, postgres, memory) seals on ``register`` and
   only ever persists sealed records;
3. legacy plaintext rows are upgraded on read and never returned as
   plaintext from the DB again;
4. ``update_secret`` performs auditable rotation (auth against the current
   secret, then re-seal);
5. the container wires one vault for the process;
6. ``archon rotate-secret`` gives operators a real rotation entrypoint.
"""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest
from archon_core.registry.base import AgentCard, AgentNotFoundError
from archon_core.registry.memory import InMemoryRegistry
from archon_core.registry.postgres import PostgresRegistry
from archon_core.registry.sqlite import SqliteRegistry
from archon_core.registry.vault import (
    SECRET_PREFIX,
    SecretVault,
    keyfile_mode_ok,
)


@pytest.fixture()
def vault():
    return SecretVault(key=SecretVault.generate_key())


@pytest.fixture(autouse=True)
def _clean_vault_env(monkeypatch):
    """Key-source tests must not be affected by operator environments."""
    monkeypatch.delenv("ARCHON_SECRET_VAULT_KEY", raising=False)
    monkeypatch.delenv("ARCHON_SECRET_VAULT_KEYFILE", raising=False)


def _card(agent_id="agent-x", secret="hunter2-secret"):
    return AgentCard(
        agent_id=agent_id,
        name="Agent X",
        version="1.0.0",
        capabilities=["chat"],
        api_secret=secret,
    )


class FakeCursor:
    def __init__(self, rows=None, rowcount=None):
        self.rows = list(rows or [])
        self._rowcount = rowcount if rowcount is not None else len(self.rows)
        self.executed = []

    def execute(self, sql, params=None):
        self.executed.append((sql, params))
        return self

    def fetchone(self):
        return self.rows.pop(0) if self.rows else None

    def fetchall(self):
        rows = self.rows
        self.rows = []
        return rows

    @property
    def rowcount(self):
        return self._rowcount

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeConn:
    def __init__(self, cursor=None):
        self._cursor = cursor or FakeCursor()
        self.commits = 0

    def cursor(self):
        return self._cursor

    def commit(self):
        self.commits += 1

    def close(self):
        self.closed = True


# ---------------------------------------------------------------- vault unit


class TestSecretVault:
    def test_put_secret_returns_sealed_record(self, vault):
        record = vault.seal("a1", "hunter2-secret")
        assert record.startswith((SECRET_PREFIX, "v2:envelope:"))
        assert "hunter2-secret" not in record

    def test_get_secret_round_trips(self, vault):
        record = vault.seal("a1", "hunter2-secret")
        assert vault.open_secret("a1", record) == "hunter2-secret"

    def test_foreign_key_cannot_open_record(self, vault):
        record = vault.seal("a1", "hunter2-secret")
        other = SecretVault(key=SecretVault.generate_key())
        assert other.open_secret("a1", record) is None

    def test_unique_ciphertext_per_seal(self, vault):
        a = vault.seal("a1", "s")
        b = vault.seal("a1", "s")
        assert a != b, "Fernet includes a random IV per record"

    def test_record_is_self_describing(self, vault):
        record = vault.seal("a1", "hunter2-secret")
        assert record.split(":")[:2] == ["v2", "envelope"]

    def test_tampered_record_is_rejected_not_crashing(self, vault):
        record = vault.seal("a1", "hunter2-secret")
        assert vault.open_secret("a1", record[:-4] + "AAAA") is None
        assert vault.open_secret("a1", "garbage") is None
        assert vault.open_secret("a1", None) is None

    def test_verify_matches_and_mismatches(self, vault):
        record = vault.seal("a1", "hunter2-secret")
        assert vault.verify("a1", "hunter2-secret", record) is True
        assert vault.verify("a1", "wrong", record) is False
        assert vault.verify("a1", "hunter2-secret", "garbage") is False

    def test_is_sealed_detects_records(self, vault):
        record = vault.seal("a1", "s")
        assert vault.is_sealed(record) is True
        assert vault.is_sealed("legacy-plaintext") is False
        assert vault.is_sealed(None) is False

    def test_empty_secret_rejected(self, vault):
        with pytest.raises(ValueError):
            vault.seal("a1", "")

    def test_env_key_source(self, monkeypatch):
        monkeypatch.setenv("ARCHON_SECRET_VAULT_KEY", SecretVault.generate_key().decode())
        v = SecretVault()
        record = v.seal("a1", "s")
        assert v.open_secret("a1", record) == "s"

    def test_invalid_env_key_fails_fast(self, monkeypatch):
        monkeypatch.setenv("ARCHON_SECRET_VAULT_KEY", "not-a-fernet-key")
        with pytest.raises(ValueError):
            SecretVault()

    def test_sqlite_default_creates_0600_keyfile(self, tmp_path):
        db = tmp_path / "registry.db"
        SecretVault.for_sqlite(db)
        keyfile = Path(f"{db}.vaultkey")
        assert keyfile.exists()
        assert keyfile_mode_ok(keyfile)

    def test_sqlite_default_prefers_env_key(self, tmp_path, monkeypatch):
        monkeypatch.setenv("ARCHON_SECRET_VAULT_KEY", SecretVault.generate_key().decode())
        SecretVault.for_sqlite(tmp_path / "registry.db")
        assert not Path(f"{tmp_path / 'registry.db'}.vaultkey").exists()

    def test_sqlite_memory_db_gets_ephemeral_key_no_keyfile(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        SecretVault.for_sqlite(":memory:")
        assert not Path(":memory:.vaultkey").exists()

    def test_postgres_default_fails_fast_without_key(self):
        with pytest.raises(RuntimeError):
            SecretVault.for_postgres()

    def test_postgres_default_uses_env_key(self, monkeypatch):
        monkeypatch.setenv("ARCHON_SECRET_VAULT_KEY", SecretVault.generate_key().decode())
        assert SecretVault.for_postgres() is not None


# ------------------------------------------------------- sqlite registry (C-4)


class TestSqliteSealsSecrets:
    def test_registered_secret_is_not_plaintext_on_disk(self, tmp_path, vault):
        reg = SqliteRegistry(str(tmp_path / "registry.db"), vault=vault)
        reg.register(_card())
        raw = sqlite3.connect(str(tmp_path / "registry.db")).execute(
            "SELECT api_secret FROM agents"
        ).fetchone()[0]
        assert raw.startswith((SECRET_PREFIX, "v2:envelope:"))
        assert "hunter2-secret" not in raw

    def test_get_returns_working_secret(self, tmp_path, vault):
        reg = SqliteRegistry(str(tmp_path / "registry.db"), vault=vault)
        reg.register(_card())
        assert reg.get("agent-x").api_secret == "hunter2-secret"

    def test_legacy_plaintext_row_upgraded_on_read(self, tmp_path):
        db = str(tmp_path / "legacy.db")
        reg = SqliteRegistry(db, vault=SecretVault(key=SecretVault.generate_key()))
        reg.register(_card())
        # Simulate a pre-vault database: force the column back to plaintext.
        conn = sqlite3.connect(db)
        conn.execute("UPDATE agents SET api_secret = 'hunter2-secret'")
        conn.commit()
        conn.close()
        assert reg.get("agent-x").api_secret == "hunter2-secret"
        raw = sqlite3.connect(db).execute(
            "SELECT api_secret FROM agents"
        ).fetchone()[0]
        assert raw.startswith((SECRET_PREFIX, "v2:envelope:")), "legacy plaintext must be upgraded"

    def test_update_secret_rotates_and_rejects_wrong_current(self, tmp_path, vault):
        reg = SqliteRegistry(str(tmp_path / "registry.db"), vault=vault)
        reg.register(_card())
        assert reg.update_secret("agent-x", "hunter2-secret", "brand-new-secret")
        assert reg.get("agent-x").api_secret == "brand-new-secret"
        with pytest.raises(AgentNotFoundError):
            reg.update_secret("agent-x", "not-the-current-secret", "x")
        raw = sqlite3.connect(str(tmp_path / "registry.db")).execute(
            "SELECT api_secret FROM agents"
        ).fetchone()[0]
        assert raw.startswith((SECRET_PREFIX, "v2:envelope:"))
        assert "brand-new-secret" not in raw

    def test_rotation_changes_stored_record(self, tmp_path, vault):
        reg = SqliteRegistry(str(tmp_path / "registry.db"), vault=vault)
        reg.register(_card())
        reg.update_secret("agent-x", "hunter2-secret", "s2")
        first = sqlite3.connect(str(tmp_path / "registry.db")).execute(
            "SELECT api_secret FROM agents"
        ).fetchone()[0]
        reg.update_secret("agent-x", "s2", "s3")
        second = sqlite3.connect(str(tmp_path / "registry.db")).execute(
            "SELECT api_secret FROM agents"
        ).fetchone()[0]
        assert first != second

    def test_default_vault_when_omitted(self, tmp_path):
        reg = SqliteRegistry(str(tmp_path / "registry.db"))
        assert reg._vault is not None


# ----------------------------------------------------- postgres registry (C-4)


class TestPostgresSealsSecrets:
    def _reg(self, cursor, vault):
        return PostgresRegistry(
            dsn="postgresql://test", connector=lambda: FakeConn(cursor), vault=vault
        )

    def test_register_binds_sealed_param(self, vault):
        cursor = FakeCursor()
        self._reg(cursor, vault).register(_card())
        inserts = [e for e in cursor.executed if "INSERT INTO agents" in e[0]]
        assert inserts, "register must issue the INSERT"
        assert inserts[0][1][-1].startswith((SECRET_PREFIX, "v2:envelope:"))

    def test_get_upgrades_legacy_plaintext_row(self, vault):
        row = ("agent-x", "Agent X", "1.0.0", "[]", "{}", "2026-01-01", "legacy-plain")
        cursor = FakeCursor(rows=[row])
        reg = self._reg(cursor, vault)
        assert reg.get("agent-x").api_secret == "legacy-plain"
        upgrades = [e for e in cursor.executed if "UPDATE agents SET api_secret" in e[0]]
        assert upgrades, "plaintext rows must be re-sealed in the database"
        assert upgrades[0][1][0].startswith((SECRET_PREFIX, "v2:envelope:"))

# ------------------------------------------------------ in-memory registry


class TestMemoryRegistrySeals:
    def test_memory_registry_keeps_only_sealed(self, vault):
        reg = InMemoryRegistry(vault=vault)
        reg.register(_card())
        stored = list(reg._agents.values())[0].api_secret
        assert stored.startswith((SECRET_PREFIX, "v2:envelope:"))
        assert reg.get("agent-x").api_secret == "hunter2-secret"
        assert reg.update_secret("agent-x", "hunter2-secret", "ns")
        assert reg.get("agent-x").api_secret == "ns"


# ------------------------------------------------------------ server wiring


class TestServerWiring:
    def test_container_wires_one_process_vault(self, tmp_path, monkeypatch):
        from archon_armor import server as server_mod

        monkeypatch.setenv("ARCHON_REGISTRY_PATH", str(tmp_path / "registry.db"))
        monkeypatch.setenv("ARCHON_REQUIRE_SIGNED", "0")
        monkeypatch.setenv("ARCHON_ALLOW_INSECURE_TRANSPORT", "1")
        created = {}
        real_registry = SqliteRegistry(str(tmp_path / "registry.db"))

        def fake_sqlite(path):
            created["registry"] = real_registry
            return real_registry

        monkeypatch.setattr(server_mod, "SqliteRegistry", fake_sqlite)
        app = server_mod.build_app()
        assert created["registry"]._vault is not None
        assert app.state.secret_vault is created["registry"]._vault


# ------------------------------------------------------------------ CLI (9a)


class TestRotateSecretCLI:
    def test_rotate_secret_roundtrip(self, tmp_path, capsys, monkeypatch):
        from archon_cli import main as cli_main

        monkeypatch.setenv("ARCHON_SECRET_VAULT_KEY", SecretVault.generate_key().decode())
        db = str(tmp_path / "registry.db")
        reg = SqliteRegistry(db)
        reg.register(_card())
        rc = cli_main.main(
            ["rotate-secret", "--registry", db, "--agent", "agent-x",
             "--current-secret", "hunter2-secret", "--secret", "rotated-secret"]
        )
        assert rc == 0
        out = json.loads(capsys.readouterr().out)
        assert out["agent_id"] == "agent-x"
        assert out["record"].startswith((SECRET_PREFIX, "v2:envelope:"))
        assert reg.get("agent-x").api_secret == "rotated-secret"

    def test_rotate_secret_unknown_agent_is_rc2(self, tmp_path, capsys, monkeypatch):
        from archon_cli import main as cli_main

        monkeypatch.setenv("ARCHON_SECRET_VAULT_KEY", SecretVault.generate_key().decode())
        db = str(tmp_path / "registry.db")
        SqliteRegistry(db)
        rc = cli_main.main(
            ["rotate-secret", "--registry", db, "--agent", "ghost",
             "--current-secret", "x", "--secret", "y"]
        )
        assert rc == 2
        payload = json.loads(capsys.readouterr().out)
        assert "error" in payload


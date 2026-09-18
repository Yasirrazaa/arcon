"""SQLite registry backend (stdlib-only, durable default for self-hosted runs)."""

from __future__ import annotations

import json
import sqlite3
import threading

from .base import (
    AgentCard,
    AgentNotFoundError,
    DuplicateAgentError,
    Registry,
    SecurityPolicy,
)
from .vault import SecretVault

_SCHEMA = """
CREATE TABLE IF NOT EXISTS agents (
    agent_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    capabilities TEXT NOT NULL,
    policy TEXT NOT NULL,
    created_at TEXT NOT NULL,
    api_secret TEXT
);
"""


def _connect(path: str) -> sqlite3.Connection:
    # check_same_thread=False: the registry is used from server request threads.
    # All access is serialized through SqliteRegistry._lock.
    conn = sqlite3.connect(path, check_same_thread=False)
    conn.execute(_SCHEMA)
    return conn


class SqliteRegistry(Registry):
    def __init__(
        self,
        path: str = "archon_registry.db",
        vault: SecretVault | None = None,
    ) -> None:
        self._conn = _connect(path)
        self._lock = threading.Lock()
        # Phase 9a (C-4): secrets are encrypted at rest. Default key source is
        # a 0600 keyfile next to the database, or ARCHON_SECRET_VAULT_KEY /
        # ARCHON_SECRET_VAULT_KEYFILE when the deployment provides one.
        self._vault = vault or SecretVault.for_sqlite(path)

    @property
    def vault(self) -> SecretVault:
        return self._vault

    def register(self, card: AgentCard) -> None:
        with self._lock:
            self._register(card)

    def _register(self, card: AgentCard) -> None:
        sealed = card.api_secret
        if sealed and not self._vault.is_sealed(sealed):
            sealed = self._vault.seal(card.agent_id, card.api_secret)
        try:
            self._conn.execute(
                "INSERT INTO agents VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    card.agent_id,
                    card.name,
                    card.version,
                    json.dumps(card.capabilities),
                    json.dumps(_policy_to_dict(card.policy)),
                    card.created_at,
                    sealed,
                ),
            )
            self._conn.commit()
        except sqlite3.IntegrityError as exc:
            raise DuplicateAgentError(
                f"agent already registered: {card.agent_id}"
            ) from exc

    def get(self, agent_id: str) -> AgentCard:
        with self._lock:
            return self._get(agent_id)

    def _get(self, agent_id: str) -> AgentCard:
        row = self._conn.execute(
            "SELECT agent_id, name, version, capabilities, policy, created_at, api_secret "
            "FROM agents WHERE agent_id = ?",
            (agent_id,),
        ).fetchone()
        if row is None:
            raise AgentNotFoundError(f"unknown agent: {agent_id}")
        return self._row_to_card(row)

    def _row_to_card(self, row) -> AgentCard:
        agent_id, name, version, capabilities, policy, created_at, api_secret = row
        # Phase 9a: legacy plaintext rows (pre-vault databases) are upgraded in
        # place so plaintext never persists past the first read.
        if api_secret and not self._vault.is_sealed(api_secret):
            sealed = self._vault.seal(agent_id, api_secret)
            self._conn.execute(
                "UPDATE agents SET api_secret = ? WHERE agent_id = ?",
                (sealed, agent_id),
            )
            self._conn.commit()
            api_secret = sealed
        if api_secret and self._vault.is_sealed(api_secret):
            opened = self._vault.open_secret(agent_id, api_secret)
            if opened is None:
                raise AgentNotFoundError(
                    f"agent {agent_id}: secret record unreadable "
                    "(vault key mismatch? see ARCHON_SECRET_VAULT_KEY)"
                )
            api_secret = opened
        return AgentCard(
            agent_id=agent_id,
            name=name,
            version=version,
            capabilities=json.loads(capabilities),
            policy=_policy_from_dict(json.loads(policy)),
            created_at=created_at,
            api_secret=api_secret,
        )

    def get_policy(self, agent_id: str) -> SecurityPolicy:
        return self.get(agent_id).policy

    def update_policy(self, agent_id: str, policy: SecurityPolicy) -> None:
        with self._lock:
            cur = self._conn.execute(
                "UPDATE agents SET policy = ? WHERE agent_id = ?",
                (json.dumps(_policy_to_dict(policy)), agent_id),
            )
            self._conn.commit()
            if cur.rowcount == 0:
                from .base import AgentNotFoundError
                raise AgentNotFoundError(f"unknown agent: {agent_id}")

    def update_secret(
        self, agent_id: str, current_secret: str, new_secret: str
    ) -> bool:
        """Rotate an agent's signing secret (authenticates with the current one).

        Runs inside the registry lock so a rotation cannot interleave with a
        concurrent verification of the same row.
        """
        with self._lock:
            row = self._conn.execute(
                "SELECT api_secret FROM agents WHERE agent_id = ?",
                (agent_id,),
            ).fetchone()
            if row is None:
                raise AgentNotFoundError(f"unknown agent: {agent_id}")
            if not self._vault.verify(agent_id, current_secret, row[0]):
                # Uniform error: never reveal whether the agent exists.
                raise AgentNotFoundError(f"unknown agent: {agent_id}")
            cur = self._conn.execute(
                "UPDATE agents SET api_secret = ? WHERE agent_id = ?",
                (self._vault.seal(agent_id, new_secret), agent_id),
            )
            self._conn.commit()
            return cur.rowcount > 0

    def get_secret_record(self, agent_id: str) -> str | None:
        """Raw stored value for ``agent_id`` — the sealed record, never
        plaintext once sealed. Operators use this to verify sealing at rest."""
        with self._lock:
            row = self._conn.execute(
                "SELECT api_secret FROM agents WHERE agent_id = ?", (agent_id,)
            ).fetchone()
            return row[0] if row else None

    def list_agents(self) -> list[AgentCard]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT agent_id, name, version, capabilities, policy, created_at, api_secret FROM agents"
            ).fetchall()
            return [self._row_to_card(row) for row in rows]

    def delete(self, agent_id: str) -> bool:
        with self._lock:
            return self._delete(agent_id)

    def _delete(self, agent_id: str) -> bool:
        cur = self._conn.execute("DELETE FROM agents WHERE agent_id = ?", (agent_id,))
        self._conn.commit()
        return cur.rowcount > 0


def _policy_to_dict(policy: SecurityPolicy) -> dict:
    data = policy.__dict__.copy()
    data["block_categories"] = list(policy.block_categories)
    return data


def _policy_from_dict(data: dict) -> SecurityPolicy:
    kwargs = dict(data)
    kwargs["block_categories"] = tuple(kwargs.get("block_categories", ()))
    return SecurityPolicy(**kwargs)


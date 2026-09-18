"""Postgres registry backend (psycopg3) — the enterprise durability option.

Mirrors SqliteRegistry's contract with the same JSON-column layout so agents,
policies, and secrets migrate between backends without code changes. Each
operation uses a short-lived connection from the injected ``connector``
(default: a real psycopg connection, autocommit). Swap in a pool such as
``psycopg_pool.ConnectionPool`` in production by passing a connector that
hands out pooled connections.

Set ``ARCHON_DATABASE_URL`` in archon-armor's server to use this backend.
"""

from __future__ import annotations

import json
import threading
from typing import Callable

from .base import (
    AgentCard,
    AgentNotFoundError,
    DuplicateAgentError,
    Registry,
    SecurityPolicy,
)
from .vault import ENV_KEY, SecretVault

_DDL = """
CREATE TABLE IF NOT EXISTS agents (
    agent_id      TEXT PRIMARY KEY,
    name          TEXT NOT NULL,
    version       TEXT NOT NULL,
    capabilities  TEXT NOT NULL,
    policy        TEXT NOT NULL,
    created_at    TEXT NOT NULL,
    api_secret    TEXT
);

ALTER TABLE agents ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_agents ON agents;
CREATE POLICY tenant_isolation_agents ON agents
    USING (
        current_setting('app.current_tenant_id', true) = '' OR
        current_setting('app.current_tenant_id', true) IS NULL OR
        agent_id IN (SELECT agent_id FROM agent_tenants WHERE tenant_id = current_setting('app.current_tenant_id', true))
    );

"""

_SELECT_COLS = "agent_id, name, version, capabilities, policy, created_at, api_secret"


def _policy_to_dict(policy: SecurityPolicy) -> dict:
    data = policy.__dict__.copy()
    data["block_categories"] = list(policy.block_categories)
    return data


def _policy_from_dict(data: dict) -> SecurityPolicy:
    kwargs = dict(data)
    kwargs["block_categories"] = tuple(kwargs.get("block_categories", ()))
    return SecurityPolicy(**kwargs)


def _row_to_card(row) -> AgentCard:
    agent_id, name, version, capabilities, policy, created_at, api_secret = row
    return AgentCard(
        agent_id=agent_id,
        name=name,
        version=version,
        capabilities=json.loads(capabilities),
        policy=_policy_from_dict(json.loads(policy)),
        created_at=created_at,
        api_secret=api_secret,
    )


class PostgresRegistry(Registry):
    """Agent registry persisted in PostgreSQL via psycopg3."""

    def __init__(
        self,
        dsn: str,
        connector: Callable[[], object] | None = None,
        vault: SecretVault | None = None,
    ):
        self.dsn = dsn
        self._connector = connector or self._default_connector
        self._lock = threading.Lock()
        # Phase 9a (C-4): a shared database MUST be keyed by an externally
        # managed secret (KMS / secret manager). Co-locating the key with the
        # data would defeat sealing, so the default fails fast instead.
        self._vault = vault or SecretVault.for_postgres()
        self._bootstrap()

    def _default_connector(self):
        import psycopg

        return psycopg.connect(self.dsn, autocommit=True, connect_timeout=10)

    def _bootstrap(self) -> None:
        with self._lock:
            conn = self._connector()
            try:
                with conn.cursor() as cur:
                    cur.execute(_DDL)
            finally:
                conn.close()

    def register(self, card: AgentCard) -> None:
        with self._lock:
            conn = self._connector()
            try:
                with conn.cursor() as cur:
                    sealed = card.api_secret
                    if sealed and not self._vault.is_sealed(sealed):
                        sealed = self._vault.seal(card.agent_id, card.api_secret)
                    cur.execute(
                        "INSERT INTO agents VALUES (%s, %s, %s, %s, %s, %s, %s)",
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
            except Exception as exc:
                from psycopg import errors

                if isinstance(exc, errors.UniqueViolation):
                    raise DuplicateAgentError(
                        f"agent already registered: {card.agent_id}"
                    ) from exc
                raise
            finally:
                conn.close()

    def get(self, agent_id: str) -> AgentCard:
        with self._lock:
            conn = self._connector()
            try:
                with conn.cursor() as cur:
                    cur.execute(
                        f"SELECT {_SELECT_COLS} FROM agents WHERE agent_id = %s",
                        (agent_id,),
                    )
                    row = cur.fetchone()
            finally:
                conn.close()
        if row is None:
            raise AgentNotFoundError(f"unknown agent: {agent_id}")
        return self._open_row(agent_id, row)

    def _open_row(self, agent_id: str, row) -> AgentCard:
        """Hydrate a row, unsealing (and legacy-upgrading) its api_secret."""
        card = _row_to_card(row)
        secret = card.api_secret
        if secret and not self._vault.is_sealed(secret):
            # Pre-vault row: re-seal immediately so plaintext stops persisting.
            with self._lock:
                conn = self._connector()
                try:
                    with conn.cursor() as cur:
                        cur.execute(
                            "UPDATE agents SET api_secret = %s WHERE agent_id = %s",
                            (self._vault.seal(agent_id, secret), agent_id),
                        )
                finally:
                    conn.close()
        elif secret and self._vault.is_sealed(secret):
            opened = self._vault.open_secret(agent_id, secret)
            if opened is None:
                raise AgentNotFoundError(
                    f"agent {agent_id}: secret record unreadable "
                    f"(vault key mismatch? see {ENV_KEY})"
                )
            card.api_secret = opened
        return card

    def update_secret(
        self, agent_id: str, current_secret: str, new_secret: str
    ) -> bool:
        """Rotate an agent's signing secret (authenticates with the current one)."""
        with self._lock:
            conn = self._connector()
            try:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT api_secret FROM agents WHERE agent_id = %s",
                        (agent_id,),
                    )
                    row = cur.fetchone()
                    if row is None:
                        raise AgentNotFoundError(f"unknown agent: {agent_id}")
                    if not self._vault.verify(agent_id, current_secret, row[0]):
                        # Uniform error: never reveal whether the agent exists.
                        raise AgentNotFoundError(f"unknown agent: {agent_id}")
                    cur.execute(
                        "UPDATE agents SET api_secret = %s WHERE agent_id = %s",
                        (self._vault.seal(agent_id, new_secret), agent_id),
                    )
                    return cur.rowcount > 0
            finally:
                conn.close()

    def get_secret_record(self, agent_id: str) -> str | None:
        """Raw stored value for ``agent_id`` — the sealed record, never
        plaintext once sealed. Operators use this to verify sealing at rest."""
        with self._lock:
            conn = self._connector()
            try:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT api_secret FROM agents WHERE agent_id = %s",
                        (agent_id,),
                    )
                    row = cur.fetchone()
            finally:
                conn.close()
        return row[0] if row else None

    def get_policy(self, agent_id: str) -> SecurityPolicy:
        return self.get(agent_id).policy

    def update_policy(self, agent_id: str, policy: SecurityPolicy) -> None:
        with self._lock:
            conn = self._connector()
            try:
                with conn.cursor() as cur:
                    cur.execute(
                        "UPDATE agents SET policy = %s WHERE agent_id = %s",
                        (json.dumps(_policy_to_dict(policy)), agent_id),
                    )
                    if cur.rowcount == 0:
                        raise AgentNotFoundError(f"unknown agent: {agent_id}")
            finally:
                conn.close()

    def list_agents(self) -> list[AgentCard]:
        with self._lock:
            conn = self._connector()
            try:
                with conn.cursor() as cur:
                    cur.execute(f"SELECT {_SELECT_COLS} FROM agents")
                    rows = cur.fetchall()
            finally:
                conn.close()
        return [_row_to_card(row) for row in rows]

    def delete(self, agent_id: str) -> bool:
        with self._lock:
            conn = self._connector()
            try:
                with conn.cursor() as cur:
                    cur.execute("DELETE FROM agents WHERE agent_id = %s", (agent_id,))
                    return cur.rowcount > 0
            finally:
                conn.close()

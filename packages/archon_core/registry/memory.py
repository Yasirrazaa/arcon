"""In-memory registry backend (tests, local runs, single-process deployments)."""

from __future__ import annotations

from dataclasses import replace

from .base import (
    AgentCard,
    AgentNotFoundError,
    DuplicateAgentError,
    Registry,
    SecurityPolicy,
)
from .vault import SecretVault


class InMemoryRegistry(Registry):
    def __init__(self, vault: SecretVault | None = None) -> None:
        self._vault = vault or SecretVault.ephemeral()
        self._agents: dict[str, AgentCard] = {}

    def register(self, card: AgentCard) -> None:
        if card.agent_id in self._agents:
            raise DuplicateAgentError(f"agent already registered: {card.agent_id}")
        sealed = card
        if card.api_secret and not self._vault.is_sealed(card.api_secret):
            sealed = replace(card, api_secret=self._vault.seal(card.agent_id, card.api_secret))
        self._agents[card.agent_id] = sealed

    def get(self, agent_id: str) -> AgentCard:
        try:
            card = self._agents[agent_id]
        except KeyError:
            raise AgentNotFoundError(f"unknown agent: {agent_id}") from None
        if card.api_secret and self._vault.is_sealed(card.api_secret):
            opened = self._vault.open_secret(agent_id, card.api_secret)
            if opened is None:
                raise AgentNotFoundError(
                    f"agent {agent_id}: secret record unreadable "
                    "(vault key mismatch?)"
                )
            return replace(card, api_secret=opened)
        return card

    def get_policy(self, agent_id: str) -> SecurityPolicy:
        return self.get(agent_id).policy

    def list_agents(self) -> list[AgentCard]:
        return [self.get(a) for a in self._agents]

    def delete(self, agent_id: str) -> bool:
        return self._agents.pop(agent_id, None) is not None

    def update_secret(self, agent_id: str, current_secret: str, new_secret: str) -> bool:
        """Rotate an agent's signing secret (authenticates with the current one)."""
        try:
            card = self._agents[agent_id]
        except KeyError:
            raise AgentNotFoundError(f"unknown agent: {agent_id}") from None
        if not self._vault.verify(agent_id, current_secret, card.api_secret):
            raise AgentNotFoundError(f"unknown agent: {agent_id}")
        self._agents[agent_id] = replace(
            card, api_secret=self._vault.seal(agent_id, new_secret)
        )
        return True

    def get_secret_record(self, agent_id: str) -> str | None:
        """Raw stored value for ``agent_id`` — the sealed record, never
        plaintext once sealed. Operators use this to verify sealing at rest."""
        card = self._agents.get(agent_id)
        return card.api_secret if card else None

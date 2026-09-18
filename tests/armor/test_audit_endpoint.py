"""Phase 3b (TDD RED): audit-chain verification endpoint.

RED contract:
- GET /v1/audit/chain is authenticated (401 without identity) and returns
  {"integrity": true|false, "rows": N}; 500s become 200 with integrity=false
  so an operator's monitor can alert on tampering, not crash.
"""
from __future__ import annotations

import sqlite3

from archon_armor.app import create_app
from archon_core.registry.base import AgentCard, SecurityPolicy
from archon_core.registry.memory import InMemoryRegistry
from archon_core.security.authn import AllowAllVerifier
from fastapi.testclient import TestClient


class _FakeUpstream:
    async def complete(self, payload, base_url, api_key=None):
        return {"choices": [{"message": {"content": "ok"}}]}


def _app(audit=None):
    registry = InMemoryRegistry()
    registry.register(
        AgentCard("a1", "A", "1", policy=SecurityPolicy(upstream_base_url="https://u/v1"))
    )
    return TestClient(
        create_app(registry, _FakeUpstream(), identity=AllowAllVerifier(), audit=audit)
    )


class TestAuditChainEndpoint:
    def test_intact_chain_reports_true(self):
        import os
        import tempfile

        from archon_core.audit import SqliteAuditTrail

        with tempfile.TemporaryDirectory() as tmp:
            audit = SqliteAuditTrail(os.path.join(tmp, "a.db"))
            audit.append("agent.register", "a1")
            client = _app(audit=audit)
            r = client.get("/v1/audit/chain")
            assert r.status_code == 200
            body = r.json()
            assert body["integrity"] is True
            assert body["rows"] == 1

    def test_tampered_chain_reports_false_not_500(self):
        import os
        import tempfile

        from archon_core.audit import SqliteAuditTrail

        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "a.db")
            audit = SqliteAuditTrail(path)
            audit.append("agent.register", "a1")
            audit.append("policy.update", "a1")
            conn = sqlite3.connect(path)
            conn.execute("UPDATE audit_events SET action='forged' WHERE id=1")
            conn.commit()
            conn.close()
            client = _app(audit=audit)
            r = client.get("/v1/audit/chain")
            assert r.status_code == 200
            assert r.json()["integrity"] is False

    def test_endpoint_available_without_audit_backend(self):
        client = _app(audit=None)
        r = client.get("/v1/audit/chain")
        assert r.status_code == 200
        assert r.json()["integrity"] is True

    def test_endpoint_reports_real_backend(self):
        """Phase 7: the endpoint must not hardcode "sqlite".

        The regression: with a Postgres audit trail the endpoint still
        reported ``backend: "sqlite"`` and probed SQLite internals
        (``audit._lock``/``audit._conn``), so monitors mislabeled evidence
        provenance. Backends expose a ``backend`` name plus ``count()``.
        """

        class _PgShapedAudit:
            backend = "postgres"

            def count(self):
                return 7

            def verify_chain(self):
                return True

        r = _app(audit=_PgShapedAudit()).get("/v1/audit/chain")
        assert r.status_code == 200
        assert r.json() == {"integrity": True, "rows": 7, "backend": "postgres"}

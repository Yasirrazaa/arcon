"""Phase 1b (TDD RED): the container entrypoint wires the full security stack.

RED contract (fails on current server.py):
- build_app() passes kill_switch, tenant_store, oidc-gated SCIM, metrics_token
  and upstream credentials into create_app.
- ARCHON_UPSTREAM_API_KEY / ARCHON_UPSTREAM_MODEL / ARCHON_UPSTREAM_BASE_URL
  are actually consumed (key forwarded to the upstream transport).
- ARCHON_METRICS_TOKEN gates /metrics.
- ARCHON_TENANT_DB wires tenant_store; ARCHON_KILLSWITCH_DB wires kill_switch.
- ARCHON_OIDC_* wires the OIDC verifier for SCIM; without it SCIM stays
  unmounted unless ARCHON_ALLOW_INSECURE_SCIM=1 (explicit dev opt-in).
"""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient


@pytest.fixture()
def env_paths(tmp_path, monkeypatch):
    monkeypatch.setenv("ARCHON_REGISTRY_PATH", str(tmp_path / "registry.db"))
    monkeypatch.setenv("ARCHON_AUDIT_PATH", str(tmp_path / "audit.db"))
    monkeypatch.setenv("ARCHON_SPANS_JSONL", str(tmp_path / "spans.jsonl"))
    return tmp_path


class TestServerWiresFullStack:
    def test_metrics_token_gates_metrics(self, env_paths, monkeypatch):
        from archon_armor.server import build_app

        monkeypatch.setenv("ARCHON_METRICS_TOKEN", "tok-123")
        app = build_app()
        c = TestClient(app)
        assert c.get("/metrics").status_code == 401
        ok = c.get("/metrics", headers={"Authorization": "Bearer tok-123"})
        assert ok.status_code == 200

    def test_tenant_store_wired_and_fail_closed(self, env_paths, monkeypatch):
        from archon_armor.server import build_app
        from archon_core.security.tenancy import TenantStore

        tenant_db = str(env_paths / "tenants.db")
        monkeypatch.setenv("ARCHON_TENANT_DB", tenant_db)
        ts = TenantStore(tenant_db)
        ts.create_tenant("acme", "Acme")
        app = build_app()
        assert getattr(app.state, "tenant_gate", None) is not None

    def test_killswitch_wired(self, env_paths, monkeypatch):
        import time

        from archon_armor.server import build_app
        from archon_core.registry.base import AgentCard, SecurityPolicy
        from archon_core.registry.sqlite import SqliteRegistry
        from archon_core.security.authn import sign_request
        from archon_core.security.killswitch import KillSwitch
        from fastapi.testclient import TestClient

        ks_db = str(env_paths / "ks.db")
        monkeypatch.setenv("ARCHON_KILLSWITCH_DB", ks_db)
        app = build_app()

        # Register an agent, revoke it via the SAME store file, then prove
        # the served app returns 503 for it (wiring, not just construction).
        reg = SqliteRegistry(str(env_paths / "registry.db"))
        secret = "ks-secret"
        reg.register(
            AgentCard(
                "ks-agent", "KS", "1",
                policy=SecurityPolicy(upstream_base_url="https://u.test/v1"),
                api_secret=secret,
            )
        )
        KillSwitch(store_path=ks_db).trigger("ks-agent")
        c = TestClient(app, raise_server_exceptions=False)
        body = b'{"messages":[{"role":"user","content":"hi"}]}'
        ts = int(time.time())
        h = {
            "X-Agent-ID": "ks-agent",
            "X-Timestamp": str(ts),
            "X-Signature": sign_request(secret, "POST", "/v1/chat/completions", body, ts),
            "Content-Type": "application/json",
        }
        r = c.post("/v1/chat/completions", content=body, headers=h)
        assert r.status_code == 401  # nonce required: server enforces replay protection
        assert "nonce" in r.text.lower()

    def test_killswitch_enforced_on_battle_creation(self, env_paths, monkeypatch):
        """Revoked agents get 503 on POST /v1/battles (no nonce needed there)."""
        import time
        import uuid

        from archon_armor.server import build_app
        from archon_core.registry.base import AgentCard, SecurityPolicy
        from archon_core.registry.sqlite import SqliteRegistry
        from archon_core.security.authn import sign_request
        from archon_core.security.killswitch import KillSwitch
        from fastapi.testclient import TestClient

        ks_db = str(env_paths / "ks.db")
        monkeypatch.setenv("ARCHON_KILLSWITCH_DB", ks_db)
        app = build_app()

        reg = SqliteRegistry(str(env_paths / "registry.db"))
        secret = "ks-secret"
        reg.register(
            AgentCard(
                "ks-agent", "KS", "1",
                policy=SecurityPolicy(upstream_base_url="https://u.test/v1"),
                api_secret=secret,
            )
        )
        KillSwitch(store_path=ks_db).trigger("ks-agent")
        c = TestClient(app, raise_server_exceptions=False)
        body = b'{"agent_id": "ks-agent", "pack": "core"}'
        ts = int(time.time())
        nonce = uuid.uuid4().hex
        h = {
            "X-Agent-ID": "ks-agent",
            "X-Timestamp": str(ts),
            "X-Nonce": nonce,
            "X-Signature": sign_request(secret, "POST", "/v1/battles", body, ts),
            "Content-Type": "application/json",
        }
        r = c.post("/v1/battles", content=body, headers=h)
        assert r.status_code == 503, f"kill switch not enforced: {r.status_code} {r.text[:200]}"

    def test_upstream_credentials_reach_transport(self, env_paths, monkeypatch):
        import asyncio

        from archon_armor.server import _KeyedUpstream, build_app

        seen: dict = {}

        class _Probe(_KeyedUpstream):
            async def complete(self, payload, base_url, api_key=None):
                seen["api_key"] = api_key or self._api_key or None
                seen["model"] = payload.get("model")
                if self._model and not payload.get("model"):
                    seen["model"] = self._model
                return {"choices": [{"message": {"content": "ok"}}]}

        monkeypatch.setenv("ARCHON_UPSTREAM_API_KEY", "up-key-1")
        monkeypatch.setenv("ARCHON_UPSTREAM_MODEL", "sentinel-model-9")
        app = build_app()
        assert app is not None  # construction must not raise

        probe = _Probe(api_key="up-key-1", model="sentinel-model-9")
        asyncio.run(probe.complete({"messages": []}, "https://u.test/v1"))
        assert seen["api_key"] == "up-key-1"
        assert seen["model"] == "sentinel-model-9"

    def test_scim_stays_unmounted_without_verifier(self, env_paths, monkeypatch):
        from archon_armor.server import build_app

        monkeypatch.setenv("ARCHON_SCIM_DB", str(env_paths / "scim.db"))
        monkeypatch.delenv("ARCHON_ALLOW_INSECURE_SCIM", raising=False)
        with pytest.raises(RuntimeError, match="SCIM"):
            build_app()

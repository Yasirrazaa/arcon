"""Phase 0 (TDD RED): security-containment proofs.

Each test below encodes the FAIL-CLOSED contract we want. They are expected
to FAIL on the current committed code and PASS after the fix:

1. Tenant isolation fails closed (missing/unknown tenant rejected).
2. Tenant check binds to the VERIFIED agent identity, not a spoofable header.
3. SCIM is not mounted allow-all without an explicit verifier/opt-in.
4. Battle creation binds payload agent_id to the authenticated caller.
5. Battle-result reads require authentication.
"""
from __future__ import annotations

import time

from archon_armor.app import create_app
from archon_core.registry.base import AgentCard, SecurityPolicy
from archon_core.registry.memory import InMemoryRegistry
from archon_core.security.authn import HmacVerifier, sign_request
from archon_core.security.scim import ScimUserStore
from archon_core.security.tenancy import TenantStore
from fastapi.testclient import TestClient


def _register(registry, agent_id="agent-1", secret="s3cret-1"):
    registry.register(
        AgentCard(
            agent_id, f"Agent {agent_id}", "1.0.0",
            policy=SecurityPolicy(upstream_base_url="https://u.test/v1"),
            api_secret=secret,
        )
    )
    return secret


def _signed(secret, agent_id, method, path, body):
    ts = int(time.time())
    return {
        "X-Agent-ID": agent_id,
        "X-Timestamp": str(ts),
        "X-Signature": sign_request(secret, method, path, body, ts),
        "Content-Type": "application/json",
    }


def _chat_app(registry, tenant_store=None, scim_store=None, **kw):
    return create_app(
        registry, _FakeUpstream(), identity=HmacVerifier(registry),
        tenant_store=tenant_store, scim_store=scim_store, **kw,
    )


class _FakeUpstream:
    async def complete(self, payload, base_url, api_key=None):
        return {"choices": [{"message": {"content": "upstream-ok"}}]}


CHAT_BODY = b'{"messages":[{"role":"user","content":"hi"}]}'
CHAT_PATH = "/v1/chat/completions"


class TestTenantFailClosed:
    def test_missing_tenant_header_rejected_when_store_configured(self, tmp_path):
        reg = InMemoryRegistry()
        s1 = _register(reg)
        ts = TenantStore(str(tmp_path / "t.db"))
        ts.create_tenant("acme", "Acme")
        ts.enroll_agent("agent-1", "acme")
        c = TestClient(_chat_app(reg, tenant_store=ts), raise_server_exceptions=False)
        r = c.post(CHAT_PATH, content=CHAT_BODY, headers=_signed(s1, "agent-1", "POST", CHAT_PATH, CHAT_BODY))
        assert r.status_code in (400, 403), f"fail-open: missing tenant -> {r.status_code}"

    def test_unknown_tenant_rejected(self, tmp_path):
        reg = InMemoryRegistry()
        s1 = _register(reg)
        ts = TenantStore(str(tmp_path / "t.db"))
        ts.create_tenant("acme", "Acme")
        ts.enroll_agent("agent-1", "acme")
        c = TestClient(_chat_app(reg, tenant_store=ts), raise_server_exceptions=False)
        h = _signed(s1, "agent-1", "POST", CHAT_PATH, CHAT_BODY)
        h["X-Tenant-ID"] = "ghost-tenant"
        r = c.post(CHAT_PATH, content=CHAT_BODY, headers=h)
        assert r.status_code in (400, 403), f"fail-open: unknown tenant -> {r.status_code}"

    def test_tenant_binds_to_verified_identity_not_spoofed_header(self, tmp_path):
        reg = InMemoryRegistry()
        s1 = _register(reg, "agent-1", "s3cret-1")
        _register(reg, "agent-2", "s3cret-2")
        ts = TenantStore(str(tmp_path / "t.db"))
        ts.create_tenant("acme", "Acme")
        ts.enroll_agent("agent-2", "acme")  # only agent-2 enrolled
        c = TestClient(_chat_app(reg, tenant_store=ts), raise_server_exceptions=False)
        # Caller authenticates as agent-1 but spoofs X-Agent-ID... cannot:
        # verified identity is agent-1, which is NOT enrolled -> must be 403
        # even if a raw X-Agent-ID header claimed agent-2 (verifier wins).
        h = _signed(s1, "agent-1", "POST", CHAT_PATH, CHAT_BODY)
        h["X-Tenant-ID"] = "acme"
        r = c.post(CHAT_PATH, content=CHAT_BODY, headers=h)
        assert r.status_code == 403, f"expected 403, got {r.status_code}: {r.text[:200]}"


class TestScimFailClosed:
    def test_scim_not_exposed_without_verifier(self, tmp_path):
        import pytest

        reg = InMemoryRegistry()
        _register(reg)
        store = ScimUserStore(str(tmp_path / "scim.db"))
        # Fail-fast at construction: never mount an unauthenticated provisioning
        # API by accident. Explicit local-dev opt-in is allow_insecure_scim=True.
        with pytest.raises(RuntimeError, match="refusing to mount SCIM"):
            _chat_app(reg, scim_store=store)

    def test_scim_explicit_dev_opt_in_still_mounts(self, tmp_path):
        reg = InMemoryRegistry()
        _register(reg)
        store = ScimUserStore(str(tmp_path / "scim.db"))
        app = _chat_app(reg, scim_store=store, allow_insecure_scim=True)
        c = TestClient(app, raise_server_exceptions=False)
        r = c.get("/scim/v2/Users")
        assert r.status_code == 200


class TestBattleAuthz:
    def _battle_client(self):
        reg = InMemoryRegistry()
        s1 = _register(reg, "agent-1", "s3cret-1")
        _register(reg, "agent-2", "s3cret-2")
        app = create_app(reg, _FakeUpstream(), identity=HmacVerifier(reg))
        return TestClient(app, raise_server_exceptions=False), s1

    def test_create_battle_for_other_agent_forbidden(self):
        c, s1 = self._battle_client()
        body = b'{"agent_id":"agent-2","pack":"core"}'
        h = _signed(s1, "agent-1", "POST", "/v1/battles", body)
        r = c.post("/v1/battles", content=body, headers=h)
        assert r.status_code == 403, f"cross-agent battle allowed: {r.status_code}"

    def test_read_battle_requires_authentication(self):
        c, s1 = self._battle_client()
        body = b'{"agent_id":"agent-1","pack":"core"}'
        h = _signed(s1, "agent-1", "POST", "/v1/battles", body)
        created = c.post("/v1/battles", content=body, headers=h)
        assert created.status_code == 202, created.text[:200]
        bid = created.json()["battle_id"]
        anon = c.get(f"/v1/battles/{bid}")
        assert anon.status_code == 401, f"world-readable battle: {anon.status_code}"

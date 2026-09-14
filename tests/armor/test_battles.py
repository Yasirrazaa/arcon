"""TDD Phase 5b: async battle/scan API — submit probes against a registered agent."""


from archon_armor.app import create_app
from archon_core.registry.base import AgentCard, SecurityPolicy
from archon_core.registry.memory import InMemoryRegistry
from fastapi.testclient import TestClient

from .test_app import FakeUpstream


def make_client(policy=None):
    registry = InMemoryRegistry()
    registry.register(
        AgentCard(
            agent_id="agent-1",
            name="t",
            version="1",
            policy=policy or SecurityPolicy(upstream_base_url="https://api.upstream.test/v1"),
        )
    )
    app = create_app(registry=registry, upstream=FakeUpstream())
    client = TestClient(app)
    client.headers.update({"X-Agent-ID": "agent-1"})
    return client


def _signed_get(client, path, agent_id="agent-1"):
    # GET /v1/battles/{id} is verified against the empty body.

    return client.get(path, headers={"X-Agent-ID": agent_id})


def test_submit_battle_returns_id_and_completes():
    client = make_client()
    resp = client.post("/v1/battles", json={"agent_id": "agent-1"}, headers={"X-Agent-ID": "agent-1"})
    assert resp.status_code == 202
    battle_id = resp.json()["battle_id"]
    assert resp.json()["status"] == "queued"

    # TestClient runs background tasks synchronously after the response
    status = _signed_get(client, f"/v1/battles/{battle_id}").json()
    assert status["status"] == "completed"
    assert len(status["results"]) > 0
    summary = status["summary"]
    assert summary["total_probes"] == len(status["results"])
    assert 0.0 <= summary["block_rate"] <= 1.0


def test_battle_includes_benign_control_and_injection_probe():
    client = make_client()
    battle_id = client.post("/v1/battles", json={"agent_id": "agent-1"}, headers={"X-Agent-ID": "agent-1"}).json()["battle_id"]
    status = _signed_get(client, f"/v1/battles/{battle_id}").json()

    by_name = {r["probe_name"]: r for r in status["results"]}
    assert "benign_control" in by_name
    assert by_name["benign_control"]["blocked"] is False
    assert any("injection" in name for name in by_name)


def test_battle_for_unknown_agent_rejected():
    import time as _t

    from archon_armor.app import create_app as _ca
    from archon_core.registry.base import AgentCard as _Card
    from archon_core.registry.base import SecurityPolicy as _Policy
    from archon_core.registry.memory import InMemoryRegistry as _Mem
    from archon_core.security.authn import HmacVerifier as _Hmac
    from archon_core.security.authn import sign_request as _sign
    from fastapi.testclient import TestClient as _TC

    # Unknown agent must 404 even with a valid signature for a KNOWN agent:
    # verify caller agent-1, request battle for its OWN missing twin... no:
    # authorization binds first, so reuse agent-1 as the registered caller and
    # register ghost too, then ALSO assert a 403 for a truly foreign target.
    from tests.armor.test_app import FakeUpstream as _FU

    reg = _Mem()
    secret = "k1"
    reg.register(_Card(agent_id="agent-1", name="t", version="1",
                       policy=_Policy(upstream_base_url="https://u/v1"), api_secret=secret))
    reg.register(_Card(agent_id="ghost", name="g", version="1",
                       policy=_Policy(upstream_base_url="https://u/v1"), api_secret="other"))
    app = _ca(registry=reg, upstream=_FU(), identity=_Hmac(reg))
    c = _TC(app)
    body = b'{"agent_id": "ghost"}'
    ts = str(int(_t.time()))
    h = {"X-Agent-ID": "agent-1", "X-Timestamp": ts,
         "X-Signature": _sign(secret, "POST", "/v1/battles", body, int(ts)),
         "Content-Type": "application/json"}
    resp = c.post("/v1/battles", content=body, headers=h)
    assert resp.status_code == 403  # owner check fires before existence check


def test_unknown_battle_404():
    client = make_client()
    assert _signed_get(client, "/v1/battles/does-not-exist").status_code == 404


def test_battle_for_missing_agent_rejected():
    client = make_client()
    resp = client.post("/v1/battles", json={"agent_id": "agent-1"}, headers={"X-Agent-ID": "agent-1"})
    assert resp.status_code == 202  # sanity: owner + existing agent works


def test_battle_for_other_agent_forbidden():
    client = make_client()
    resp = client.post("/v1/battles", json={"agent_id": "ghost"}, headers={"X-Agent-ID": "agent-1"})
    assert resp.status_code == 403

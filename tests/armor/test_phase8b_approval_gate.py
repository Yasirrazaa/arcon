"""Phase 8b (TDD RED): approval workflow wired to an enforcement point.

Audit finding B-02: ``issue_approval``/``verify_approval`` existed with no
caller — a library function is not a control. RED contracts:

1. One-shot semantics are real: replaying the SAME token+signature for the
   SAME action within its TTL currently succeeds. "One-shot approval" that
   can be replayed is not four-eyes, so a second presentation must fail.
2. ``ApprovalGate`` is the enforcement point: it verifies signature, expiry,
   action hash AND single-use, and never raises.
3. Armor exposes it: with a gate configured, ``POST /v1/actions`` requires
   valid approval headers (401 when absent) and accepts a valid approval
   once, recording an ``action.approved`` audit event; replay/cross-action/
   tampering are refused 403.
4. Without a gate the route is absent (404) — existing deployments unchanged.
5. ``archon approve`` mints the token+signature an operator hands to an
   agent, so the control is operable rather than hand-rolled.
"""
from __future__ import annotations

import base64
import json
from datetime import datetime, timedelta, timezone

import pytest
from archon_core.security.approval import issue_approval, verify_approval
from archon_core.security.identity import generate_keypair

ACTION = {"tool": "web.search", "params": {"query": "archon"}}
NOW = datetime(2026, 8, 26, 12, 0, 0, tzinfo=timezone.utc)


class _FakeUpstream:
    """create_app only needs an upstream-shaped object for route wiring."""

    async def complete(self, payload, base_url, api_key=None):
        return {"ok": True}


@pytest.fixture(scope="module")
def keys():
    return generate_keypair()


@pytest.fixture()
def gate(keys):
    from archon_core.security.approval import ApprovalGate

    _priv, pub = keys
    return ApprovalGate(public_key_pem=pub)


class TestOneShotReplay:
    def test_replaying_the_same_token_for_the_same_action_fails(self, keys):
        """Regression: verify_approval checked signature/expiry/action-hash but
        never consumed the nonce, so the same approval could authorize N
        identical actions for its whole TTL."""
        from archon_core.security.approval import ApprovalGate

        priv, pub = keys
        token_dict, sig_hex = issue_approval(priv, "agent-1", ACTION)
        gate = ApprovalGate(public_key_pem=pub)

        first = gate.authorize(token_dict, sig_hex, action=ACTION)
        assert first.ok is True
        second = gate.authorize(token_dict, sig_hex, action=ACTION)
        assert second.ok is False
        assert "replay" in second.reason.lower()

    def test_a_fresh_token_still_works(self, keys):
        from archon_core.security.approval import ApprovalGate

        priv, pub = keys
        gate = ApprovalGate(public_key_pem=pub)
        for _ in range(2):
            token_dict, sig_hex = issue_approval(priv, "agent-1", ACTION)
            assert gate.authorize(token_dict, sig_hex, action=ACTION).ok is True

    def test_distinct_gates_have_independent_nonce_spaces(self, keys):
        from archon_core.security.approval import ApprovalGate

        priv, pub = keys
        token_dict, sig_hex = issue_approval(priv, "agent-1", ACTION)
        a = ApprovalGate(public_key_pem=pub)
        b = ApprovalGate(public_key_pem=pub)
        assert a.authorize(token_dict, sig_hex, action=ACTION).ok is True
        assert b.authorize(token_dict, sig_hex, action=ACTION).ok is True


class TestApprovalGate:
    def test_valid_approval_authorized(self, gate, keys):
        priv, _ = keys
        token_dict, sig_hex = issue_approval(priv, "agent-1", ACTION)
        verdict = gate.authorize(token_dict, sig_hex, action=ACTION)
        assert verdict.ok is True

    def test_expired_rejected(self, keys):
        from archon_core.security.approval import ApprovalGate

        priv, pub = keys
        token_dict, sig_hex = issue_approval(
            priv, "agent-1", ACTION, ttl_seconds=10, now=NOW
        )
        gate = ApprovalGate(public_key_pem=pub, now=lambda: NOW + timedelta(seconds=11))
        verdict = gate.authorize(token_dict, sig_hex, action=ACTION)
        assert verdict.ok is False
        assert verdict.reason == "expired"

    def test_wrong_action_rejected(self, gate, keys):
        priv, _ = keys
        token_dict, sig_hex = issue_approval(priv, "agent-1", ACTION)
        verdict = gate.authorize(
            token_dict, sig_hex, action={"tool": "fs.delete", "params": {}}
        )
        assert verdict.ok is False
        assert "action" in verdict.reason

    def test_tampered_token_rejected(self, gate, keys):
        priv, _ = keys
        token_dict, sig_hex = issue_approval(priv, "agent-1", ACTION)
        forged = dict(token_dict, agent_id="agent-evil")
        assert gate.authorize(forged, sig_hex, action=ACTION).ok is False

    def test_malformed_inputs_never_raise(self, gate):
        for token, sig in ((None, "aa"), ("string", "aa"), ({}, "zz"), ({"a": 1}, "not-hex")):
            verdict = gate.authorize(token, sig, action=ACTION)
            assert verdict.ok is False

    def test_agent_binding_helper(self, gate, keys):
        priv, _ = keys
        token_dict, sig_hex = issue_approval(priv, "agent-1", ACTION)
        assert gate.authorize(
            token_dict, sig_hex, action=ACTION, expected_agent_id="agent-1"
        ).ok is True
        replay = gate.authorize(
            token_dict, sig_hex, action=ACTION, expected_agent_id="agent-2"
        )
        assert replay.ok is False
        assert "agent" in replay.reason

    def test_legacy_verify_approval_still_works(self, keys):
        """Backwards compatibility: the pure-function verifier is unchanged."""
        priv, pub = keys
        token_dict, sig_hex = issue_approval(priv, "agent-1", ACTION)
        assert verify_approval(sig_hex, token_dict, pub, action=ACTION).ok is True
def _auth_headers(priv_pem, agent_id, action):
    from archon_core.security.approval import issue_approval

    token_dict, sig_hex = issue_approval(priv_pem, agent_id, action)
    token_b64 = base64.b64encode(
        json.dumps(token_dict, separators=(",", ":")).encode()
    ).decode()
    return {
        "X-Agent-ID": agent_id,
        "X-Approval-Token": token_b64,
        "X-Approval-Signature": sig_hex,
    }


class TestArmorEnforcementPoint:
    """B-02: the gate must be enforced where requests arrive, not in a lib."""

    @pytest.fixture()
    def client_and_gate(self, keys, tmp_path):
        from archon_armor.app import create_app
        from archon_core.audit import SqliteAuditTrail
        from archon_core.registry.memory import InMemoryRegistry
        from archon_core.security.approval import ApprovalGate
        from fastapi.testclient import TestClient

        _priv, pub = keys
        audit = SqliteAuditTrail(str(tmp_path / "audit.db"))
        gate = ApprovalGate(public_key_pem=pub, audit=audit)
        app = create_app(
            registry=InMemoryRegistry(),
            upstream=_FakeUpstream(),
            approval_gate=gate,
        )
        return TestClient(app, raise_server_exceptions=False), gate

    def test_no_gate_route_absent(self):
        from archon_armor.app import create_app
        from archon_core.registry.memory import InMemoryRegistry

        app = create_app(registry=InMemoryRegistry(), upstream=_FakeUpstream())
        assert not any(getattr(r, "path", "") == "/v1/actions" for r in app.routes)


    def test_missing_approval_headers_401(self, client_and_gate):
        client, _ = client_and_gate
        r = client.post("/v1/actions", json={"agent_id": "a1", "action": ACTION})
        assert r.status_code == 401
        assert "approval" in r.json()["detail"].lower()

    def test_valid_once_then_replay_403(self, client_and_gate, keys):
        client, gate = client_and_gate
        priv, _ = keys
        headers = _auth_headers(priv, "agent-1", ACTION)
        r1 = client.post("/v1/actions", json={"agent_id": "agent-1", "action": ACTION}, headers=headers)
        assert r1.status_code == 200
        assert r1.json()["status"] == "authorized"
        r2 = client.post("/v1/actions", json={"agent_id": "agent-1", "action": ACTION}, headers=headers)
        assert r2.status_code == 403
        assert "replay" in r2.json()["detail"].lower()

    def test_wrong_action_403(self, client_and_gate, keys):
        client, _ = client_and_gate
        priv, _ = keys
        headers = _auth_headers(priv, "agent-1", ACTION)
        r = client.post(
            "/v1/actions",
            json={"agent_id": "agent-1", "action": {"tool": "fs.delete", "params": {}}},
            headers=headers,
        )
        assert r.status_code == 403

    def test_approved_action_recorded_in_audit_trail(self, client_and_gate, keys):
        client, gate = client_and_gate
        priv, _ = keys
        client.post("/v1/actions", json={"agent_id": "agent-1", "action": ACTION}, headers=_auth_headers(priv, "agent-1", ACTION))
        actions = [e["action"] for e in gate.audit.query()]
        assert "action.approved" in actions

    def test_rejected_attempt_recorded_too(self, client_and_gate):
        client, gate = client_and_gate
        client.post("/v1/actions", json={"agent_id": "a1", "action": ACTION})
        actions = [e["action"] for e in gate.audit.query()]
        assert "action.denied" in actions


class TestApproveCli:
    """B-02 operability: the control must have a real minting entrypoint."""

    def test_approve_mints_usable_token(self, keys, tmp_path, capsys):
        from archon_cli.main import build_parser
        from archon_core.security.approval import ApprovalGate

        priv, pub = keys
        key_file = tmp_path / "signing.pem"
        key_file.write_text(priv)

        parser = build_parser()
        args = parser.parse_args([
            "approve", "--key", str(key_file), "--agent-id", "agent-1",
            "--action", json.dumps(ACTION),
        ])
        import io
        from contextlib import redirect_stdout

        buf = io.StringIO()
        with redirect_stdout(buf):
            args.func(args)
        out = json.loads(buf.getvalue())
        assert set(out) == {"token", "signature"}

        gate = ApprovalGate(public_key_pem=pub)
        token_dict = json.loads(
            base64.b64decode(out["token"]).decode()
        )
        assert gate.authorize(token_dict, out["signature"], action=ACTION).ok is True

    def test_approve_rejects_invalid_action_json(self, keys, tmp_path, capsys):
        from archon_cli.main import build_parser

        priv, _ = keys
        key_file = tmp_path / "signing.pem"
        key_file.write_text(priv)
        parser = build_parser()
        args = parser.parse_args([
            "approve", "--key", str(key_file), "--agent-id", "a1",
            "--action", "{not json",
        ])
        rc = args.func(args)
        assert rc == 2

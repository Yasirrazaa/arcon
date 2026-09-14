"""Phase 2 (TDD RED): runtime hardening.

RED contracts (fail on current code):
1. Every response carries X-Request-ID; inbound IDs propagate, malformed or
   missing IDs are replaced with a generated, log-safe value.
2. Oversized JSON bodies are rejected with 413 before identity checks.
3. /readyz reports dependency state (registry/audit) with 503 on failure;
   /healthz stays shallow and dependency-free.
4. ARCHON_MAX_BODY_BYTES is validated at startup: non-integer, zero or
   negative values fail build_app() fast instead of serving.
"""
from __future__ import annotations

import json
import re
import time

import pytest
from archon_armor.app import create_app
from archon_core.registry.base import AgentCard, SecurityPolicy
from archon_core.registry.memory import InMemoryRegistry
from archon_core.security.authn import AllowAllVerifier
from fastapi.testclient import TestClient

_REQUEST_ID = re.compile(r"^[A-Za-z0-9-]{8,64}$")


class _FakeUpstream:
    def __init__(self):
        self.calls = []

    async def complete(self, payload, base_url, api_key=None):
        self.calls.append(payload)
        return {"choices": [{"message": {"content": "ok"}}]}


def _registry(agent_id="agent-1"):
    registry = InMemoryRegistry()
    registry.register(
        AgentCard(
            agent_id, "Agent", "1",
            policy=SecurityPolicy(upstream_base_url="https://u.test/v1"),
        )
    )
    return registry


def _app(**kwargs):
    kwargs.setdefault("identity", AllowAllVerifier())
    return TestClient(create_app(_registry(), _FakeUpstream(), **kwargs))


class TestRequestCorrelation:
    def test_response_carries_generated_request_id(self):
        client = _app()
        resp = client.post(
            "/v1/chat/completions",
            json={"model": "m", "messages": [{"role": "user", "content": "hi"}]},
            headers={"X-Agent-ID": "agent-1"},
        )
        assert resp.status_code == 200
        assert _REQUEST_ID.match(resp.headers.get("X-Request-ID", ""))

    def test_valid_inbound_request_id_propagates(self):
        client = _app()
        resp = client.post(
            "/v1/chat/completions",
            json={"model": "m", "messages": [{"role": "user", "content": "hi"}]},
            headers={"X-Agent-ID": "agent-1", "X-Request-ID": "req-1234abcd"},
        )
        assert resp.headers.get("X-Request-ID") == "req-1234abcd"

    def test_malformed_request_id_is_replaced(self):
        client = _app()
        resp = client.post(
            "/v1/chat/completions",
            json={"model": "m", "messages": [{"role": "user", "content": "hi"}]},
            headers={"X-Agent-ID": "agent-1", "X-Request-ID": "bad\nid\r<script>"},
        )
        assert _REQUEST_ID.match(resp.headers.get("X-Request-ID", ""))


class TestBodySizeLimit:
    def _signed(self, body: bytes, path="/v1/chat/completions"):
        return {"X-Agent-ID": "agent-1", "Content-Type": "application/json"}

    def test_oversized_body_rejected_with_413(self):
        client = _app(max_body_bytes=128)
        big = {"model": "m", "messages": [{"role": "user", "content": "x" * 4096}]}
        raw = json.dumps(big).encode()
        resp = client.post("/v1/chat/completions", content=raw, headers=self._signed(raw))
        assert resp.status_code == 413

    def test_small_body_still_passes(self):
        client = _app(max_body_bytes=8192)
        resp = client.post(
            "/v1/chat/completions",
            json={"model": "m", "messages": [{"role": "user", "content": "hi"}]},
            headers={"X-Agent-ID": "agent-1"},
        )
        assert resp.status_code == 200


class TestReadiness:
    def test_readyz_reports_ready_when_dependencies_work(self):
        client = _app()
        resp = client.get("/readyz")
        assert resp.status_code == 200
        body = resp.json()
        assert body["status"] == "ready"
        assert body["checks"]["registry"]["ok"] is True

    def test_readyz_reports_degraded_when_registry_broken(self):
        class _Broken:
            def get(self, agent_id):
                raise RuntimeError("db gone")

            def list_agents(self):
                raise RuntimeError("db gone")

        app = create_app(_Broken(), _FakeUpstream(), identity=AllowAllVerifier())
        resp = TestClient(app).get("/readyz")
        assert resp.status_code == 503
        assert resp.json()["status"] == "degraded"

    def test_healthz_stays_shallow_and_fast(self):
        client = _app()
        start = time.perf_counter()
        resp = client.get("/healthz")
        elapsed = time.perf_counter() - start
        assert resp.status_code == 200
        assert resp.json()["status"] == "ok"
        assert elapsed < 1.0


class TestStartupValidation:
    def test_invalid_max_body_bytes_fails_fast(self):
        with pytest.raises(ValueError, match="ARCHON_MAX_BODY_BYTES"):
            create_app(_registry(), _FakeUpstream(), max_body_bytes=0)

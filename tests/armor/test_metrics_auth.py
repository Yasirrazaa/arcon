"""Phase 1a (TDD RED): /metrics bearer-token gate (opt-in, fail-closed when set).

Contract:
- metrics_token=None (default) -> open, backwards compatible with existing
  tests and local/dev scraping.
- metrics_token=<secret> -> Authorization: Bearer <secret> required;
  missing/wrong token -> 401 with no metric body. Constant-time compare.
"""
from __future__ import annotations

from archon_armor.app import create_app
from archon_core.registry.base import AgentCard, SecurityPolicy
from archon_core.registry.memory import InMemoryRegistry
from fastapi.testclient import TestClient


def _app(metrics_token=None):
    registry = InMemoryRegistry()
    registry.register(
        AgentCard(
            "m1", "Metrics", "1",
            policy=SecurityPolicy(upstream_base_url="https://u.test/v1"),
        )
    )
    return TestClient(create_app(registry, _FakeUpstream(), metrics_token=metrics_token))


class _FakeUpstream:
    async def complete(self, payload, base_url, api_key=None):
        return {"choices": [{"message": {"content": "ok"}}]}


class TestMetricsTokenGate:
    def test_open_by_default(self):
        assert _app().get("/metrics").status_code == 200

    def test_token_required_when_set(self):
        c = _app(metrics_token="s3cret-token")
        assert c.get("/metrics").status_code == 401
        assert "archon_requests_total" not in c.get("/metrics").text

    def test_wrong_token_rejected(self):
        c = _app(metrics_token="s3cret-token")
        r = c.get("/metrics", headers={"Authorization": "Bearer wrong"})
        assert r.status_code == 401

    def test_correct_bearer_token_serves_metrics(self):
        c = _app(metrics_token="s3cret-token")
        r = c.get("/metrics", headers={"Authorization": "Bearer s3cret-token"})
        assert r.status_code == 200
        assert "# TYPE archon_requests_total counter" in r.text

    def test_non_bearer_scheme_rejected(self):
        c = _app(metrics_token="s3cret-token")
        r = c.get("/metrics", headers={"Authorization": "Token s3cret-token"})
        assert r.status_code == 401

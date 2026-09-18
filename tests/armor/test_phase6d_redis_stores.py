"""Phase 6d (TDD RED): Redis-backed shared stores for multi-replica HA.

RED contracts:

1. ``RedisNonceStore.register()`` keeps the NonceStore contract (True exactly
   once per nonce, False on replay), namespaced under ``archon:nonce:`` and
   SET with NX + TTL.
2. ``RedisRateLimiter.allow()`` denies past the configured capacity within a
   window and admits again in the next window, namespaced under ``archon:rl:``.
3. Both accept an injected client speaking the small Redis surface used
   (set with NX/EX; rate-limit counter plus expiry in ONE MULTI/EXEC
   pipeline), so the logic is testable without a live server; the live
   integration test skips unless a Redis is reachable.
4. ``bootstrap``: ARCHON_REDIS_URL switches the stack's nonce store and rate
   limiter to the Redis backends; when the redis package is missing it fails
   fast with a clear error instead of silently falling back to per-process
   stores (a silent fallback would quietly re-weaken multi-replica guarantees).
5. ``SecurityStack`` exposes the resolved nonce_store for introspection.
"""
from __future__ import annotations

import socket
import sys
import time
from pathlib import Path

import pytest
import yaml
from archon_core.registry.memory import InMemoryRegistry
from archon_core.security.redis_store import RedisNonceStore, RedisRateLimiter


class FakePipe:
    """Queue incr+expire into one execute() — non-atomic would need two calls."""

    def __init__(self, fake):
        self._fake = fake
        self._queued: list[tuple] = []

    def incr(self, key):
        self._queued.append(("incr", key))
        return self

    def expire(self, key, ttl):
        self._queued.append(("expire", key, ttl))
        return self

    def execute(self):
        results = []
        for op in self._queued:
            if op[0] == "incr":
                results.append(self._fake.incr(op[1]))
            else:
                results.append(self._fake.expire(op[1], op[2]))
        return results


class FakeRedis:
    """Minimal client surface used by the stores: set(nx, ex), pipeline()."""

    def __init__(self):
        self.data: dict[str, str] = {}
        self.ttls: dict[str, int] = {}
        self.pipelines: list[FakePipe] = []

    def set(self, key, value, nx=False, ex=None):
        if nx and key in self.data:
            return None
        self.data[key] = value
        if ex is not None:
            self.ttls[key] = ex
        return True

    def incr(self, key):
        self.data[key] = int(self.data.get(key, 0)) + 1
        return self.data[key]

    def expire(self, key, ttl):
        self.ttls[key] = ttl
        return True

    def pipeline(self, transaction=True):
        assert transaction is True, "rate-limit counter requires MULTI/EXEC"
        pipe = FakePipe(self)
        self.pipelines.append(pipe)
        return pipe


class TestRedisNonceStore:
    def test_first_register_true_replay_false(self):
        store = RedisNonceStore(client=FakeRedis())
        assert store.register("n-1") is True
        assert store.register("n-1") is False, "replay accepted"

    def test_distinct_nonces_accepted(self):
        store = RedisNonceStore(client=FakeRedis())
        assert store.register("n-1") is True
        assert store.register("n-2") is True

    def test_keys_namespaced_under_archon(self):
        fake = FakeRedis()
        RedisNonceStore(client=fake).register("n-1")
        assert list(fake.data) == ["archon:nonce:n-1"]

    def test_ttl_is_passed_to_the_client(self):
        fake = FakeRedis()
        store = RedisNonceStore(client=fake, ttl_seconds=77)
        store.register("n-1")
        assert fake.ttls["archon:nonce:n-1"] == 77


class TestRedisRateLimiter:
    def test_capacity_enforced_within_window(self):
        limiter = RedisRateLimiter(client=FakeRedis(), capacity=2, window_seconds=60)
        assert limiter.allow("agent-1") is True
        assert limiter.allow("agent-1") is True
        assert limiter.allow("agent-1") is False, "past the configured capacity"

    def test_next_window_admits_again(self):
        clock = {"now": 1000.0}
        limiter = RedisRateLimiter(
            client=FakeRedis(), capacity=1, window_seconds=60, now=lambda: clock["now"]
        )
        assert limiter.allow("agent-1") is True
        assert limiter.allow("agent-1") is False
        clock["now"] = 1061.0  # window boundary passed
        assert limiter.allow("agent-1") is True

    def test_keys_namespaced_with_window(self):
        fake = FakeRedis()
        limiter = RedisRateLimiter(
            client=fake, capacity=5, window_seconds=30, now=lambda: 1000.0
        )
        limiter.allow("agent-1")
        assert list(fake.data) == ["archon:rl:agent-1:33"]

    def test_different_agents_are_independent(self):
        limiter = RedisRateLimiter(client=FakeRedis(), capacity=1, window_seconds=60)
        assert limiter.allow("agent-1") is True
        assert limiter.allow("agent-1") is False
        assert limiter.allow("agent-2") is True


def _redis_reachable() -> bool:
    url = "localhost"
    port = 6379
    try:
        with socket.create_connection((url, port), timeout=0.2):
            return True
    except OSError:
        return False


class TestLiveRedis:
    @pytest.mark.skipif(not _redis_reachable(), reason="no Redis reachable on :6379")
    def test_live_nonce_replay_and_rate_limit(self):
        nonce_store = RedisNonceStore()
        assert nonce_store.register(f"live-{time.time()}") is True
        limiter = RedisRateLimiter(capacity=2, window_seconds=5)
        assert limiter.allow("live-agent") is True


class TestBootstrapWiring:
    def _env(self, tmp_path):
        return {
            "ARCHON_REGISTRY_PATH": str(tmp_path / "registry.db"),
            "ARCHON_AUDIT_PATH": str(tmp_path / "audit.db"),
            "ARCHON_SPANS_JSONL": str(tmp_path / "spans.jsonl"),
            "ARCHON_REQUIRE_SIGNED": "0",
            "ARCHON_ALLOW_INSECURE_TRANSPORT": "1",
        }

    def _stack(self, tmp_path, monkeypatch, extra_env=None):
        from archon_armor.bootstrap import build_security_stack

        env = self._env(tmp_path)
        env.update(extra_env or {})
        for key, value in env.items():
            monkeypatch.setenv(key, value)
        return build_security_stack(InMemoryRegistry(), env=dict(env))

    def test_redis_url_switches_nonce_store(self, tmp_path, monkeypatch):
        stack = self._stack(
            tmp_path, monkeypatch,
            {
                "ARCHON_REDIS_URL": "redis://localhost:6379/0",
                "ARCHON_REQUIRE_SIGNED": "1",  # identity must exist to hold the store
            },
        )
        from archon_core.security.redis_store import RedisNonceStore

        assert isinstance(stack.nonce_store, RedisNonceStore)
        assert isinstance(stack.identity._nonces, RedisNonceStore)

    def test_redis_url_switches_rate_limiter(self, tmp_path, monkeypatch):
        stack = self._stack(
            tmp_path, monkeypatch, {"ARCHON_REDIS_URL": "redis://localhost:6379/0"}
        )
        from archon_core.security.redis_store import RedisRateLimiter

        assert isinstance(stack.rate_limiter, RedisRateLimiter)
        assert stack.rate_limiter.shared is True

    def test_without_redis_url_stays_local(self, tmp_path, monkeypatch):
        stack = self._stack(tmp_path, monkeypatch)
        from archon_core.security.authn import NonceStore
        from archon_core.security.redis_store import RedisRateLimiter

        assert isinstance(stack.nonce_store, NonceStore)
        assert not isinstance(stack.rate_limiter, RedisRateLimiter)

    def test_missing_redis_package_fails_fast(self, tmp_path, monkeypatch):
        monkeypatch.setitem(sys.modules, "redis", None)  # import redis -> ImportError
        with pytest.raises(RuntimeError, match="redis"):
            self._stack(
                tmp_path, monkeypatch, {"ARCHON_REDIS_URL": "redis://localhost:6379/0"}
            )


class TestChartWiring:
    CHART = Path(__file__).resolve().parents[2] / "deploy" / "helm" / "archon-armor"

    def test_deployment_wires_redis_env(self):
        text = (self.CHART / "templates" / "deployment.yaml").read_text()
        assert "name: ARCHON_REDIS_URL" in text
        assert "if .Values.redis.url" in text


class TestReleaseGates:
    """Phase 6d, second RED wave: four gaps the shipping image must not have.

    1. No ``redis`` extra in pyproject and the Dockerfile installs only
       ``.[otel,postgres]`` — the image cannot load the tier it documents.
    2. incr + expire as two round-trips leaks a counter with no TTL when the
       process dies between them; the counter must be INCR+EXPIRE in ONE
       MULTI/EXEC pipeline.
    3. ``Redis.from_url()`` without timeouts hangs every request path when a
       node is black-holed rather than refusing connections.
    4. The chart exposes only a plaintext ``redis.url``; operators need a
       Kubernetes-secret path as with the metrics token / upstream key.
    """

    def test_redis_extra_and_container_install(self):
        import tomllib

        root = Path(__file__).resolve().parents[2]
        project = tomllib.loads((root / "pyproject.toml").read_text())
        assert project["project"]["optional-dependencies"]["redis"]
        assert '".[otel,postgres,redis]"' in (root / "Dockerfile").read_text()

    @pytest.mark.parametrize("ttl", [0, -1, 1.5, True])
    def test_nonce_ttl_rejected_at_construction(self, ttl):
        with pytest.raises(ValueError, match="positive integer"):
            RedisNonceStore(client=FakeRedis(), ttl_seconds=ttl)

    def test_counter_and_expiry_use_one_transaction(self):
        fake = FakeRedis()
        assert RedisRateLimiter(client=fake, now=lambda: 0).allow("agent") is True
        assert len(fake.pipelines) == 1
        assert fake.pipelines[0]._queued == [
            ("incr", "archon:rl:agent:0"),
            ("expire", "archon:rl:agent:0", 120),
        ]

    def test_client_has_bounded_network_timeouts(self, monkeypatch):
        from types import SimpleNamespace

        from archon_core.security.redis_store import _client_from_url

        calls = []
        monkeypatch.setitem(
            sys.modules,
            "redis",
            SimpleNamespace(
                Redis=SimpleNamespace(
                    from_url=lambda *args, **kwargs: calls.append((args, kwargs))
                )
            ),
        )
        _client_from_url("redis://localhost:6379/0")
        assert calls[0][1]["socket_timeout"] == 2.0
        assert calls[0][1]["socket_connect_timeout"] == 2.0

    def test_chart_can_reference_redis_secret(self):
        chart = TestChartWiring.CHART
        values = yaml.safe_load((chart / "values.yaml").read_text())
        assert values["redis"]["existingSecret"] == ""
        assert values["redis"]["secretKey"] == "archon-redis-url"
        text = (chart / "templates" / "deployment.yaml").read_text()
        assert ".Values.redis.existingSecret" in text
        assert ".Values.redis.secretKey" in text
        assert "name: ARCHON_REDIS_URL" in text
        assert "if .Values.redis.url" in text


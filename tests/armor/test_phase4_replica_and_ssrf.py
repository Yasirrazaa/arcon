"""Phase 4 (TDD RED): multi-replica correctness + SSRF guard.

RED contracts:

1. Nonce replay is enforced across two NonceStore instances sharing a SQLite
   file (each replica gets its own store); the in-memory store alone cannot
   protect replicas from each other.
2. Rate limiting is enforced across two TokenBucketRateLimiter instances
   sharing a SQLite file: capacity is not multiplied by replica count.
3. The upstream transport refuses loopback/link-local/private targets by
   default (SSRF), allows public hosts, and honours an explicit allowlist.
4. Blocking SQLite registry reads in the chat path do not run on the event
   loop: a slow registry cannot stall other in-flight requests.
"""
from __future__ import annotations

import asyncio
import time

import pytest
from archon_armor.app import create_app
from archon_armor.upstream import HTTPOpenAIUpstream, UpstreamError
from archon_core.registry.base import AgentCard, SecurityPolicy
from archon_core.registry.memory import InMemoryRegistry
from archon_core.security.authn import AllowAllVerifier, NonceStore
from archon_core.security.ratelimit import TokenBucketRateLimiter
from fastapi.testclient import TestClient

CHAT_BODY = b'{"messages":[{"role":"user","content":"hi"}]}'
CHAT_PATH = "/v1/chat/completions"


class _FakeUpstream:
    def __init__(self):
        self.calls = []

    async def complete(self, payload, base_url, api_key=None):
        self.calls.append({"base_url": base_url, "api_key": api_key})
        return {"choices": [{"message": {"content": "ok"}}]}


def _registry():
    registry = InMemoryRegistry()
    registry.register(
        AgentCard("agent-1", "Agent", "1",
                  policy=SecurityPolicy(upstream_base_url="https://u.test/v1"))
    )
    return registry


def _app(**kwargs):
    kwargs.setdefault("identity", AllowAllVerifier())
    return TestClient(create_app(_registry(), _FakeUpstream(), **kwargs))


class TestSharedNonceStore:
    def test_replay_rejected_across_shared_store(self, tmp_path):
        db = str(tmp_path / "nonce.db")
        s1 = NonceStore(db_path=db)
        s2 = NonceStore(db_path=db)
        assert s1.register("n-1") is True
        assert s2.register("n-1") is False, "replay accepted on second replica"

    def test_distinct_nonces_accepted_across_replicas(self, tmp_path):
        db = str(tmp_path / "nonce.db")
        s1 = NonceStore(db_path=db)
        s2 = NonceStore(db_path=db)
        assert s1.register("n-1") is True
        assert s2.register("n-2") is True

    def test_ttl_expiry_shared(self, tmp_path):
        db = str(tmp_path / "nonce.db")
        s1 = NonceStore(db_path=db, ttl_seconds=1)
        s2 = NonceStore(db_path=db, ttl_seconds=1)
        s1.register("n-1")
        time.sleep(1.05)
        assert s2.register("n-1") is True


class TestSharedRateLimiter:
    def test_capacity_shared_across_instances(self, tmp_path):
        db = str(tmp_path / "rl.db")
        a = TokenBucketRateLimiter(capacity=2, refill_per_second=0.0, db_path=db)
        b = TokenBucketRateLimiter(capacity=2, refill_per_second=0.0, db_path=db)
        assert a.allow("agent-1") is True
        assert a.allow("agent-1") is True
        # capacity must NOT be doubled across replicas
        assert b.allow("agent-1") is False, "rate limit multiplied by replica count"

    def test_refill_restores_shared_budget(self, tmp_path):
        db = str(tmp_path / "rl2.db")
        # 5 tokens/s: ~0.02s elapsed between calls refills only ~0.1 token, so
        # the immediate follow-up must still be denied; 0.35s restores >1.
        a = TokenBucketRateLimiter(capacity=1, refill_per_second=5.0, db_path=db)
        b = TokenBucketRateLimiter(capacity=1, refill_per_second=5.0, db_path=db)
        assert a.allow("agent-1") is True
        assert b.allow("agent-1") is False
        time.sleep(0.35)
        assert b.allow("agent-1") is True


class TestUpstreamSSRFGuard:
    def test_private_and_loopback_upstreams_rejected(self):
        transport = HTTPOpenAIUpstream(allow_private=False)
        with pytest.raises(UpstreamError, match="not allowed"):
            asyncio.run(transport.complete({}, "http://127.0.0.1:11434/v1"))

    def test_metadata_ip_rejected(self):
        transport = HTTPOpenAIUpstream(allow_private=False)
        with pytest.raises(UpstreamError, match="not allowed"):
            asyncio.run(transport.complete({}, "http://169.254.169.254/latest/v1"))

    def test_public_upstream_not_blocked_by_guard(self):
        transport = HTTPOpenAIUpstream(allow_private=False)
        # No SSRF rejection: httpx still fails DNS for .test, proving the
        # guard passed the URL through rather than refusing it.
        with pytest.raises(UpstreamError) as exc:
            asyncio.run(transport.complete({}, "https://u.test/v1"))
        assert "not allowed" not in str(exc.value)

    def test_allowlist_widens_when_configured(self):
        transport = HTTPOpenAIUpstream(
            allowed_hosts=("169.254.169.254",), allow_private=False
        )
        with pytest.raises(UpstreamError) as exc:
            asyncio.run(transport.complete({}, "http://169.254.169.254/latest/v1"))
        assert "not allowed" not in str(exc.value)


def _instrument_registry(registry, intervals, lock, delay=0.35):
    """Record [start, end] for every registry.get, simulating slow I/O."""
    real_get = registry.get

    def instrumented_get(agent_id):
        start = time.perf_counter()
        try:
            time.sleep(delay)
            return real_get(agent_id)
        finally:
            with lock:
                intervals.append((start, time.perf_counter()))

    registry.get = instrumented_get  # type: ignore[method-assign]


def _overlap_probe(client, intervals):
    """Fire two concurrent requests and record the blocking-call intervals."""

    def _send():
        client.post(CHAT_PATH, content=CHAT_BODY, headers={"X-Agent-ID": "agent-1"})

    async def scenario():
        loop = asyncio.get_running_loop()
        first = loop.run_in_executor(None, _send)
        await asyncio.sleep(0.05)  # let request 1 reach its blocking call
        second = loop.run_in_executor(None, _send)
        await second
        await first

    asyncio.run(scenario())
    assert len(intervals) == 2, f"expected 2 instrumented calls, got {len(intervals)}"


class TestEventLoopNotBlocked:
    def test_slow_registry_reads_overlap(self):
        """Blocking registry reads must be off the event loop.

        Instrumentation: record [start, end] of each registry.get. If the
        handler calls registry.get inline, the single-threaded event loop
        serialises them (request 2 starts only after request 1 ends). With
        ``run_in_threadpool`` the intervals overlap.
        """
        import threading

        registry = InMemoryRegistry()
        registry.register(
            AgentCard("agent-1", "Agent", "1",
                      policy=SecurityPolicy(upstream_base_url="https://u.test/v1"))
        )
        intervals: list[tuple[float, float]] = []
        lock = threading.Lock()
        _instrument_registry(registry, intervals, lock)
        app = create_app(registry, _FakeUpstream(), identity=AllowAllVerifier())

        # A SHARED portal is required: Starlette's TestClient starts a fresh
        # event loop per request unless it is used as a context manager. With
        # per-request loops a blocking call cannot serialise, so the overlap
        # assertion below would pass even for a fully inline implementation
        # (see test_methodology_detects_inline_registry_reads).
        with TestClient(app) as client:
            _overlap_probe(client, intervals)

        first_start, first_end = intervals[0]
        second_start = intervals[1][0]
        assert second_start < first_end, (
            "registry reads serialised: blocking call running on the event loop "
            f"(first={first_start:.3f}-{first_end:.3f}, second_start={second_start:.3f})"
        )

    def test_methodology_detects_inline_registry_reads(self, monkeypatch):
        """Mutation guard: with the offload neutralised reads MUST serialise.

        If this ever fails while the test above passes, the overlap assertion has
        gone vacuous (e.g. Starlette stopped sharing the portal across requests).
        """
        import threading

        import archon_armor.app as app_mod

        registry = InMemoryRegistry()
        registry.register(
            AgentCard("agent-1", "Agent", "1",
                      policy=SecurityPolicy(upstream_base_url="https://u.test/v1"))
        )
        intervals: list[tuple[float, float]] = []
        lock = threading.Lock()
        _instrument_registry(registry, intervals, lock)

        async def _inline(func, *args, **kwargs):
            return func(*args, **kwargs)

        monkeypatch.setattr(app_mod, "run_in_threadpool", _inline)
        app = create_app(registry, _FakeUpstream(), identity=AllowAllVerifier())
        with TestClient(app) as client:
            _overlap_probe(client, intervals)

        assert intervals[1][0] >= intervals[0][1], (
            "inline blocking did NOT serialise, so the overlap assertion above "
            "cannot detect a regression (stale TestClient portal semantics?)"
        )


class TestContainerPosture:
    """build_app() must wire the shared stores and the SSRF posture.

    The stores are opt-in via env; without this wiring the SQLite-backed
    implementations are dead code in the container and replicaCount > 1 still
    multiplies the nonce namespace and the rate-limit budget.
    """

    @pytest.fixture()
    def env_paths(self, tmp_path, monkeypatch):
        monkeypatch.setenv("ARCHON_REGISTRY_PATH", str(tmp_path / "registry.db"))
        monkeypatch.setenv("ARCHON_AUDIT_PATH", str(tmp_path / "audit.db"))
        monkeypatch.setenv("ARCHON_SPANS_JSONL", str(tmp_path / "spans.jsonl"))
        return tmp_path

    def _capture_create_app(self, monkeypatch):
        """Spy on create_app so the wiring kwargs are inspectable."""
        from archon_armor import app as app_mod

        captured: dict = {}
        real = app_mod.create_app

        def _spy(*args, **kwargs):
            captured.update(kwargs)
            return real(*args, **kwargs)

        monkeypatch.setattr(app_mod, "create_app", _spy)
        return captured

    def test_nonce_db_env_is_shared_across_replicas(self, env_paths, monkeypatch):
        """Two build_app() instances + one ARCHON_NONCE_DB == one nonce space."""
        import uuid

        from archon_armor.server import build_app
        from archon_core.registry.sqlite import SqliteRegistry
        from archon_core.security.authn import sign_request

        monkeypatch.setenv("ARCHON_NONCE_DB", str(env_paths / "nonce.db"))
        secret = "shared-secret"
        SqliteRegistry(str(env_paths / "registry.db")).register(
            AgentCard(
                "shared-agent", "Shared", "1",
                policy=SecurityPolicy(upstream_base_url="http://127.0.0.1:1/v1"),
                api_secret=secret,
            )
        )
        replica_a = TestClient(build_app(), raise_server_exceptions=False)
        replica_b = TestClient(build_app(), raise_server_exceptions=False)

        ts = int(time.time())
        headers = {
            "X-Agent-ID": "shared-agent",
            "X-Timestamp": str(ts),
            "X-Nonce": uuid.uuid4().hex,
            "X-Signature": sign_request(secret, "POST", CHAT_PATH, CHAT_BODY, ts),
            "Content-Type": "application/json",
        }
        # Replica A accepts (and consumes) the nonce; upstream is unreachable so
        # any non-401 status proves the request got past identity verification.
        first = replica_a.post(CHAT_PATH, content=CHAT_BODY, headers=headers)
        assert first.status_code != 401, first.text
        replay = replica_b.post(CHAT_PATH, content=CHAT_BODY, headers=headers)
        assert replay.status_code == 401, replay.text
        assert "replay" in replay.text.lower(), replay.text

    def test_private_upstreams_blocked_by_default(self, env_paths, monkeypatch):
        from archon_armor.server import build_app

        monkeypatch.delenv("ARCHON_ALLOW_PRIVATE_UPSTREAMS", raising=False)
        captured = self._capture_create_app(monkeypatch)
        build_app()
        assert captured["upstream"].allow_private is False, (
            "container must refuse loopback/link-local upstreams by default (SSRF)"
        )

    def test_private_upstreams_allowed_on_explicit_opt_in(self, env_paths, monkeypatch):
        from archon_armor.server import build_app

        monkeypatch.setenv("ARCHON_ALLOW_PRIVATE_UPSTREAMS", "1")
        captured = self._capture_create_app(monkeypatch)
        build_app()
        assert captured["upstream"].allow_private is True

    def test_allowlist_env_parsed_and_trimmed(self, env_paths, monkeypatch):
        from archon_armor.server import build_app

        monkeypatch.setenv(
            "ARCHON_ALLOWED_UPSTREAM_HOSTS", " gw.corp.example , api.corp.example ,, "
        )
        captured = self._capture_create_app(monkeypatch)
        build_app()
        assert captured["upstream"].allowed_hosts == (
            "gw.corp.example",
            "api.corp.example",
        )

    def test_rate_limit_db_env_is_shared(self, env_paths, monkeypatch):
        from archon_armor.server import build_app

        monkeypatch.setenv("ARCHON_RATE_LIMIT_DB", str(env_paths / "rl.db"))
        captured = self._capture_create_app(monkeypatch)
        build_app()
        assert captured["rate_limiter"].shared is True

    def test_stores_default_to_per_process(self, env_paths, monkeypatch):
        from archon_armor.server import build_app

        monkeypatch.delenv("ARCHON_RATE_LIMIT_DB", raising=False)
        captured = self._capture_create_app(monkeypatch)
        build_app()
        assert captured["rate_limiter"].shared is False

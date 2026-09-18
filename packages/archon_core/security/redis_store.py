"""Redis-backed shared stores (the multi-replica HA tier).

Same contracts as the SQLite-backed stores (``NonceStore.register`` /
``TokenBucketRateLimiter.allow``), backed by Redis so N replicas share ONE
nonce namespace and ONE rate-limit budget without a shared filesystem.

The Redis client is injectable (surface used: ``set(key, value, nx=, ex=)``
plus a MULTI/EXEC ``pipeline()`` for the rate-limit counter), which keeps the
logic unit-testable without a live server. ``ARCHON_REDIS_URL`` selects these
in the shared stack (archon_armor.bootstrap) and fails fast when the ``redis``
package is absent — silently falling back to per-process stores would quietly
re-weaken the multi-replica guarantees the operator asked for.

Algorithm note: the limiter is a FIXED WINDOW counter (INCR + EXPIRE in one
atomic MULTI/EXEC pipeline, so no counter can outlive its TTL by crashing
between two round-trips). It bounds the request count per window, whereas the
SQLite/in-memory TokenBucketRateLimiter smooths bursts continuously. Same
``allow()`` contract, different burst profile — documented, not hidden.
"""

from __future__ import annotations

import os
import time


def _client_from_url(url: str | None):
    target = url or os.environ.get("ARCHON_REDIS_URL", "")
    if not target:
        raise RuntimeError(
            "Redis stores need a URL (ARCHON_REDIS_URL) or an injected client"
        )
    try:
        import redis  # optional dependency (project extra: redis)
    except ImportError as exc:  # pragma: no cover - exercised via sys.modules patch
        raise RuntimeError(
            "ARCHON_REDIS_URL requires the 'redis' package: install it with "
            "`uv sync --extra redis` (or pip install redis)"
        ) from exc
    # Bounded timeouts: a black-holed node must surface as an error in 2s,
    # not hang every request path until the TCP stack gives up.
    return redis.Redis.from_url(
        target, socket_timeout=2.0, socket_connect_timeout=2.0
    )


class RedisNonceStore:
    """Single-use nonce cache: SET NX + TTL, one namespace for every replica."""

    def __init__(
        self,
        url: str | None = None,
        *,
        ttl_seconds: int = 600,
        client=None,
    ):
        if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or ttl_seconds <= 0:
            raise ValueError(
                f"ttl_seconds must be a positive integer, got {ttl_seconds!r}"
            )
        self._ttl = ttl_seconds
        self._client = client if client is not None else _client_from_url(url)

    @property
    def shared(self) -> bool:
        """True: backed by a cross-replica store, not per-process memory."""
        return True

    def register(self, nonce: str) -> bool:
        return bool(
            self._client.set(f"archon:nonce:{nonce}", "1", nx=True, ex=self._ttl)
        )


class RedisRateLimiter:
    """Fixed-window per-agent budget shared by every replica."""

    def __init__(
        self,
        url: str | None = None,
        *,
        capacity: int = 60,
        window_seconds: int = 60,
        client=None,
        now=None,
    ):
        if capacity <= 0 or window_seconds <= 0:
            raise ValueError("capacity and window_seconds must be positive")
        self._capacity = capacity
        self._window = window_seconds
        self._client = client if client is not None else _client_from_url(url)
        self._now = now or time.time

    @property
    def shared(self) -> bool:
        """True: backed by a cross-replica store, not per-process memory."""
        return True

    def allow(self, key: str) -> bool:
        window_id = int(self._now() // self._window)
        bucket = f"archon:rl:{key}:{window_id}"
        # ONE atomic transaction: count and re-arm the TTL together, so a
        # crash between them can never leave a counter with no expiry.
        count, _ = (
            self._client.pipeline(transaction=True)
            .incr(bucket)
            .expire(bucket, self._window * 2)
            .execute()
        )
        return count <= self._capacity
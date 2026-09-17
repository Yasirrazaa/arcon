"""Per-agent rate limiting: in-memory token bucket by default, SQLite-backed
when ``db_path`` is set so a multi-replica deployment enforces ONE budget
instead of multiplying it by replica count."""

from __future__ import annotations

import os
import sqlite3
import threading
import time

_SCHEMA = """
CREATE TABLE IF NOT EXISTS rate_buckets (
    key TEXT PRIMARY KEY, tokens REAL NOT NULL, last_ts REAL NOT NULL
)
"""


class TokenBucketRateLimiter:
    """Classic token bucket keyed by agent id.

    capacity: burst size; refill_per_second: sustained rate.

    ``db_path`` switches to a SQLite-backed bucket: two replicas sharing the
    file draw from the same budget, so the effective limit is not silently
    doubled (an in-process bucket under ``replicaCount: N`` admits N× the
    configured rate). Same ``allow()`` contract as the in-memory bucket, so a
    Redis-backed implementation is a drop-in later.
    """

    def __init__(
        self,
        capacity: float,
        refill_per_second: float,
        db_path: str | None = None,
    ):
        if capacity <= 0 or refill_per_second < 0:
            raise ValueError(
                "capacity must be positive and refill_per_second non-negative"
            )
        self.capacity = float(capacity)
        self.refill_per_second = float(refill_per_second)
        self._shared = db_path is not None
        self._lock = threading.Lock()
        if db_path:
            parent = os.path.dirname(db_path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            self._conn = sqlite3.connect(db_path, check_same_thread=False)
            self._conn.execute(_SCHEMA)
            self._conn.commit()
        else:
            self._conn = None
            self._buckets: dict[str, tuple[float, float]] = {}  # id -> (tokens, last_ts)

    @property
    def shared(self) -> bool:
        """True when backed by a cross-replica store, not per-process memory."""
        return self._shared

    def allow(self, key: str) -> bool:
        now = time.time() if self._shared else time.monotonic()
        with self._lock:
            if self._shared:
                return self._allow_shared(key, now)
            tokens, last_ts = self._buckets.get(key, (self.capacity, now))
            tokens = min(self.capacity, tokens + (now - last_ts) * self.refill_per_second)
            if tokens >= 1.0:
                self._buckets[key] = (tokens - 1.0, now)
                return True
            self._buckets[key] = (tokens, now)
            return False

    def _allow_shared(self, key: str, now: float) -> bool:
        row = self._conn.execute(
            "SELECT tokens, last_ts FROM rate_buckets WHERE key = ?", (key,)
        ).fetchone()
        tokens, last_ts = (self.capacity, now) if row is None else (row[0], row[1])
        tokens = min(self.capacity, tokens + (now - last_ts) * self.refill_per_second)
        if tokens >= 1.0:
            tokens -= 1.0
            allowed = True
        else:
            allowed = False
        self._conn.execute(
            "INSERT INTO rate_buckets (key, tokens, last_ts) VALUES (?, ?, ?) "
            "ON CONFLICT(key) DO UPDATE SET tokens = excluded.tokens, "
            "last_ts = excluded.last_ts",
            (key, tokens, now),
        )
        self._conn.commit()
        return allowed

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()

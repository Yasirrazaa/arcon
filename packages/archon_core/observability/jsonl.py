"""Streaming JSONL span export — OTLP-JSON-shaped records, one per line.

Output is directly ingestible by log pipelines (Fluent Bit, Vector, OTel
collector filelog) and by Cloud Logging sinks; each record carries name,
span/parent ids, duration, and scrubbed attributes.

The sink is **asynchronous**: ``end_span`` only enqueues, and a single daemon
flusher thread performs ``open``/``write``/``fsync`` off the request thread.
The pre-Phase-5 sink fsynced on the caller's thread — i.e. an fsync per span on
the asyncio event loop, which stalls every concurrent request on the replica.

Trade-off: spans are bandwidth-bounded telemetry, so a stalled disk drops
records (counted in ``dropped``) instead of blocking requests or growing memory
without limit. The hash-chained audit trail is the authoritative evidence
record and stays synchronous. Call ``flush()`` (or ``close()``) before reading
the file, e.g. in tests, analysis pipelines, and shutdown hooks.
"""

from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path

from .base import LocalTracer

DEFAULT_QUEUE_SIZE = 10_000
DEFAULT_FLUSH_INTERVAL = 1.0


class JsonlTracer(LocalTracer):
    """LocalTracer that streams completed spans to a JSONL file in the background."""

    def __init__(
        self,
        path: str | Path,
        queue_size: int = DEFAULT_QUEUE_SIZE,
        flush_interval: float = DEFAULT_FLUSH_INTERVAL,
    ):
        super().__init__()
        self._path = Path(path)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._queue_size = queue_size
        self._flush_interval = flush_interval
        self._buffer: list[str] = []
        self._writing = 0
        self._dropped = 0
        self._closed = False
        self._cond = threading.Condition()
        self._flusher = threading.Thread(
            target=self._run, name="archon-jsonl-flusher", daemon=True
        )
        self._flusher.start()

    @property
    def dropped(self) -> int:
        """Spans shed because the queue was full (slow or stalled disk)."""
        return self._dropped

    @property
    def path(self) -> Path:
        return self._path

    def end_span(self, span, attributes=None) -> None:
        """Record in memory (synchronous) and enqueue the export (no disk I/O)."""
        super().end_span(span, attributes)
        record = {
            "name": span.name,
            "span_id": span.span_id,
            "parent_span_id": span.parent_id,
            "duration_ms": span.duration_ms,
            "attributes": dict(span.attributes),
            "started_at_unix": span.started_at,
        }
        line = json.dumps(record, separators=(",", ":")) + "\n"
        with self._cond:
            # Bound covers buffered + in-flight spans, so a stalled disk cannot
            # let the queue grow past queue_size.
            if len(self._buffer) + self._writing >= self._queue_size:
                self._dropped += 1
                return
            self._buffer.append(line)
            self._cond.notify()

    def _run(self) -> None:
        while True:
            with self._cond:
                while not self._closed and not self._buffer:
                    self._cond.wait(self._flush_interval)
                lines = self._buffer
                self._buffer = []
                self._writing += len(lines)
                closing = self._closed
            if lines:
                self._write(lines)
            with self._cond:
                self._writing -= len(lines)
                self._cond.notify_all()
            if closing:
                return

    def _write(self, lines: list[str]) -> None:
        with open(self._path, "a", encoding="utf-8") as fh:
            fh.write("".join(lines))
            fh.flush()
            os.fsync(fh.fileno())

    def flush(self, timeout: float = 5.0) -> bool:
        """Block until every queued span is on disk. False if timeout expired.

        Durability is opt-in for this sink: spans are telemetry, so the hot
        path never waits for the disk.
        """
        deadline = time.monotonic() + timeout
        with self._cond:
            self._cond.notify_all()
            while self._buffer or self._writing:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self._cond.wait(remaining)
            return True

    def close(self, timeout: float = 5.0) -> None:
        """Flush pending spans, stop the flusher thread. Idempotent."""
        with self._cond:
            if self._closed:
                return
            self._closed = True
            self._cond.notify_all()
        self._flusher.join(timeout)

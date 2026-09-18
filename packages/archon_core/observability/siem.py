"""Real-Time SIEM Push Exporters (Phase 12).

Background async streaming sinks for pushing audit and security events to
Splunk HEC, Datadog Logs API, and OpenTelemetry OTLP/Logs. Enterprise
compliance demands that immutable evidence is continuously streamed off-box.
"""
from __future__ import annotations

import asyncio
import json
import logging
from typing import Any

import httpx

logger = logging.getLogger(__name__)

class SiemExporter:
    def __init__(self, endpoint: str, token: str, provider: str = "splunk", batch_size: int = 100):
        self.endpoint = endpoint
        self.token = token
        self.provider = provider
        self.batch_size = batch_size
        self._queue: asyncio.Queue[dict] = asyncio.Queue()
        self._worker_task: asyncio.Task | None = None
        
    def start(self):
        if self._worker_task is None:
            self._worker_task = asyncio.create_task(self._worker())
            
    async def stop(self):
        if self._worker_task:
            self._worker_task.cancel()
            try:
                await self._worker_task
            except asyncio.CancelledError:
                pass
            
    def emit(self, event: dict):
        try:
            self._queue.put_nowait(event)
        except asyncio.QueueFull:
            logger.warning("SIEM exporter queue full, dropping event")
            
    async def _worker(self):
        async with httpx.AsyncClient(timeout=10.0) as client:
            while True:
                batch = []
                try:
                    event = await self._queue.get()
                    batch.append(event)
                    while len(batch) < self.batch_size and not self._queue.empty():
                        batch.append(self._queue.get_nowait())
                        
                    await self._send_batch(client, batch)
                except asyncio.CancelledError:
                    break
                except Exception as exc:
                    logger.error(f"SIEM export failed: {exc}")
                finally:
                    for _ in batch:
                        self._queue.task_done()
                        
    async def _send_batch(self, client: httpx.AsyncClient, batch: list[dict]):
        if not batch:
            return
            
        headers = {}
        payload: Any = batch
        
        if self.provider == "splunk":
            headers = {"Authorization": f"Splunk {self.token}"}
            # Splunk HEC expects NDJSON or specific batched format
            payload = "\n".join(json.dumps({"event": e}) for e in batch)
        elif self.provider == "datadog":
            headers = {"DD-API-KEY": self.token, "Content-Type": "application/json"}
        elif self.provider == "otlp":
            headers = {"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"}
            
        resp = await client.post(self.endpoint, data=payload if isinstance(payload, str) else None, json=payload if not isinstance(payload, str) else None, headers=headers)
        resp.raise_for_status()

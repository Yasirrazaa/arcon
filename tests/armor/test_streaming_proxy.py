import json
import pytest
from fastapi.testclient import TestClient
from archon_armor.app import create_app
from archon_core.registry.base import AgentCard, SecurityPolicy
from archon_core.registry.memory import InMemoryRegistry
from archon_armor.upstream import LLMUpstream, UpstreamError

class FakeStreamingUpstream(LLMUpstream):
    def __init__(self):
        self.stream_called = False
        
    async def complete(self, payload: dict, base_url: str, api_key: str | None = None):
        return {"choices": [{"message": {"content": "Not a stream"}}]}
        
    async def stream(self, payload: dict, base_url: str, api_key: str | None = None):
        self.stream_called = True
        yield "data: {\"choices\": [{\"delta\": {\"content\": \"Hel\"}}]}\n\n"
        yield "data: {\"choices\": [{\"delta\": {\"content\": \"lo\"}}]}\n\n"

def test_streaming_is_forwarded():
    registry = InMemoryRegistry()
    registry.register(AgentCard(agent_id="agent-1", name="t", version="1", policy=SecurityPolicy(upstream_base_url="https://fake")))
    upstream = FakeStreamingUpstream()
    app = create_app(registry=registry, upstream=upstream)
    client = TestClient(app)
    
    resp = client.post(
        "/v1/chat/completions",
        json={"model": "test", "messages": [{"role": "user", "content": "hi"}], "stream": True},
        headers={"X-Agent-ID": "agent-1"}
    )
    assert resp.status_code == 200
    
    lines = [line for line in resp.iter_lines() if line]
    assert len(lines) > 0
    assert "Hel" in lines[0]
    assert upstream.stream_called == True

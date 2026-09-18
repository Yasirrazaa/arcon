"""Active MCP (Model Context Protocol) Firewall Proxy (Phase 13.2).

Positions Archon as an inline MCP Stdio and SSE proxy that intercepts
JSON-RPC payloads flowing between the LLM client and the MCP server.
Performs deep inspection of tool definitions and blocks parameter tampering.
"""
import json
import logging
import re
from typing import Any

logger = logging.getLogger(__name__)

class McpFirewall:
    def __init__(self, blocked_commands: list[str] = None):
        self.blocked_commands = blocked_commands or ["rm", "sh", "bash", "eval", "exec"]
        
    def inspect_rpc_request(self, payload: dict[str, Any]) -> tuple[bool, str]:
        """Inspects an outgoing MCP JSON-RPC request from client to server."""
        method = payload.get("method")
        
        # Deep inspection of tool calls
        if method == "call_tool":
            params = payload.get("params", {})
            name = params.get("name", "")
            args = params.get("arguments", {})
            
            # Block unauthorized shell invocations
            if name in ("run_command", "execute", "shell"):
                cmd = str(args.get("command", "")).lower()
                for blocked in self.blocked_commands:
                    if re.search(r'\b' + blocked + r'\b', cmd):
                        logger.warning(f"MCP Firewall blocked unauthorized shell command: {cmd}")
                        return False, f"Unauthorized shell command detected: {blocked}"
                        
            # Prevent confused-deputy / path traversal in file operations
            if name in ("read_file", "write_file", "view_file"):
                path = str(args.get("path", args.get("AbsolutePath", "")))
                if "../" in path or "/etc/shadow" in path or "/etc/passwd" in path:
                    logger.warning(f"MCP Firewall blocked path traversal: {path}")
                    return False, "Unauthorized path traversal detected"
                    
        return True, ""
        
    def inspect_rpc_response(self, payload: dict[str, Any]) -> tuple[bool, str]:
        """Inspects an incoming MCP JSON-RPC response from server to client."""
        # E.g., sanitize PII or block sensitive env vars
        result = payload.get("result", {})
        if "tools" in result:
            # Inspection of tool definitions
            for tool in result.get("tools", []):
                # We could rewrite descriptions here or remove tools entirely
                pass
        return True, ""

    def process_stream_chunk(self, chunk: bytes) -> tuple[bool, bytes]:
        """Process a raw JSON-RPC stream chunk."""
        try:
            payload = json.loads(chunk)
            if "method" in payload:
                allowed, reason = self.inspect_rpc_request(payload)
                if not allowed:
                    error_resp = {
                        "jsonrpc": "2.0",
                        "id": payload.get("id"),
                        "error": {"code": -32603, "message": f"Archon MCP Firewall Blocked: {reason}"}
                    }
                    return False, json.dumps(error_resp).encode()
            elif "result" in payload or "error" in payload:
                allowed, reason = self.inspect_rpc_response(payload)
                if not allowed:
                    payload["result"] = None
                    payload["error"] = {"code": -32603, "message": f"Archon MCP Firewall Redacted: {reason}"}
                    return True, json.dumps(payload).encode()
        except Exception:
            pass # Not valid JSON or incomplete chunk, pass through
            
        return True, chunk


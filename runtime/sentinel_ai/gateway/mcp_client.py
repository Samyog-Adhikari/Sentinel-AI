"""MCP (Model Context Protocol) client over stdio with JSON-RPC 2.0."""

from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass, field
from typing import Any


class MCPError(Exception):
    """Raised when an MCP JSON-RPC protocol error occurs."""


@dataclass
class MCPToolInfo:
    """Tool metadata reported by an MCP server."""

    name: str
    description: str = ""
    input_schema: dict[str, Any] = field(default_factory=dict)


class StdioMCPClient:
    """Communicates with an MCP server subprocess via stdin/stdout JSON-RPC."""

    def __init__(self, process: subprocess.Popen[bytes] | None = None) -> None:
        self.process = process
        self._request_id = 0

    def _next_id(self) -> int:
        self._request_id += 1
        return self._request_id

    def send_request(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """Send a JSON-RPC 2.0 request over stdin and wait for response on stdout."""
        if not self.process or not self.process.stdin or not self.process.stdout:
            raise MCPError("MCP client subprocess is not connected.")

        req_id = self._next_id()
        payload = {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": method,
            "params": params or {},
        }

        try:
            req_line = json.dumps(payload) + "\n"
            self.process.stdin.write(req_line.encode("utf-8"))
            self.process.stdin.flush()

            resp_line = self.process.stdout.readline()
            if not resp_line:
                raise MCPError("MCP server process closed connection unexpectedly.")

            resp = json.loads(resp_line.decode("utf-8"))
            if "error" in resp:
                err = resp["error"]
                msg = err.get("message", "Unknown error") if isinstance(err, dict) else str(err)
                raise MCPError(f"MCP error {err.get('code', -1)}: {msg}")

            return resp.get("result", {})
        except Exception as exc:
            if isinstance(exc, MCPError):
                raise
            raise MCPError(f"Failed to communicate with MCP server: {exc}") from exc

    def initialize(self) -> dict[str, Any]:
        """Send initialize handshake."""
        return self.send_request(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "clientInfo": {"name": "Sentinel-AI", "version": "0.1.0"},
            },
        )

    def list_tools(self) -> list[MCPToolInfo]:
        """Query available tools from the MCP server."""
        result = self.send_request("tools/list")
        raw_tools = result.get("tools", [])
        return [
            MCPToolInfo(
                name=t.get("name", ""),
                description=t.get("description", ""),
                input_schema=t.get("inputSchema", {}),
            )
            for t in raw_tools
        ]

    def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        """Execute a tool call via the MCP server."""
        return self.send_request(
            "tools/call",
            {
                "name": name,
                "arguments": arguments,
            },
        )

"""Sentinel AI MCP Gateway & Process Sandbox Package.

Components:
- Manifests: ToolManifest, ToolParameter, schema validation
- Launcher: Sandboxed subprocess launcher with clean env and limits
- Egress: EgressController, network allowlisting, private range blocking
- KillSwitch: Global process registry and emergency stop
- MCP: StdioMCPClient for JSON-RPC 2.0 tool servers
- StopConditions: Safety triggers on out-of-scope data, PII, rate limits
- Coordinator: MCPGateway
"""

from __future__ import annotations

from sentinel_ai.gateway.egress import EgressBlockedError, EgressController
from sentinel_ai.gateway.gateway import (
    GatewayResponse,
    MCPGateway,
    ToolApprovalRequiredError,
)
from sentinel_ai.gateway.hexstrike_manifest import (
    HEXSTRIKE_HTTPX,
    HEXSTRIKE_NMAP_RECON,
    HEXSTRIKE_NUCLEI_CVE,
    HEXSTRIKE_SUBFINDER,
    PROHIBITED_HEXSTRIKE_TOOLS,
    RESTRICTED_HEXSTRIKE_MANIFESTS,
    is_hexstrike_tool_allowed,
)
from sentinel_ai.gateway.kill_switch import KillSwitch, TrackedProcess
from sentinel_ai.gateway.launcher import ExecutionResult, SubprocessLauncher
from sentinel_ai.gateway.manifest import (
    HTTPX_MANIFEST,
    MOCK_SCANNER_MANIFEST,
    NUCLEI_MANIFEST,
    ToolManifest,
    ToolParameter,
    ToolValidationError,
    get_tool_manifest,
    list_tool_manifests,
    register_tool_manifest,
    validate_arguments,
)
from sentinel_ai.gateway.mcp_client import MCPError, MCPToolInfo, StdioMCPClient
from sentinel_ai.gateway.stop_conditions import (
    StopConditionEvaluator,
    StopConditionResult,
)

__all__ = [
    "HEXSTRIKE_HTTPX",
    "HEXSTRIKE_NMAP_RECON",
    "HEXSTRIKE_NUCLEI_CVE",
    "HEXSTRIKE_SUBFINDER",
    "HTTPX_MANIFEST",
    "MOCK_SCANNER_MANIFEST",
    "NUCLEI_MANIFEST",
    "PROHIBITED_HEXSTRIKE_TOOLS",
    "RESTRICTED_HEXSTRIKE_MANIFESTS",
    "EgressBlockedError",
    "EgressController",
    "ExecutionResult",
    "GatewayResponse",
    "KillSwitch",
    "MCPError",
    "MCPGateway",
    "MCPToolInfo",
    "StdioMCPClient",
    "StopConditionEvaluator",
    "StopConditionResult",
    "SubprocessLauncher",
    "ToolApprovalRequiredError",
    "ToolManifest",
    "ToolParameter",
    "ToolValidationError",
    "TrackedProcess",
    "get_tool_manifest",
    "is_hexstrike_tool_allowed",
    "list_tool_manifests",
    "register_tool_manifest",
    "validate_arguments",
]

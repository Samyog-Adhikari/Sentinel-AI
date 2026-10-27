"""MCP Gateway coordinator integrating manifests, egress proxy, and sandbox."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from sentinel_ai.gateway.egress import EgressController
from sentinel_ai.gateway.launcher import SubprocessLauncher
from sentinel_ai.gateway.manifest import (
    get_tool_manifest,
)
from sentinel_ai.gateway.stop_conditions import (
    StopConditionEvaluator,
    StopConditionResult,
)


class ToolApprovalRequiredError(Exception):
    """Raised when consequential tool execution is attempted without approval."""


@dataclass
class GatewayResponse:
    """Complete structured response from a tool execution through the gateway."""

    tool_id: str
    success: bool
    exit_code: int
    stdout: str
    stderr: str
    duration_seconds: float
    timed_out: bool = False
    truncated: bool = False
    stop_condition: StopConditionResult | None = None
    evidence_id: str = ""


class MCPGateway:
    """Central gateway for sandboxed tool execution and egress control."""

    def __init__(self, allowed_hosts: list[str] | None = None) -> None:
        self.egress = EgressController(allowed_hosts=allowed_hosts)

    def execute_tool(
        self,
        tool_id: str,
        args: dict[str, Any],
        *,
        has_approval: bool = False,
        timeout_override: float | None = None,
        custom_argv: list[str] | None = None,
    ) -> GatewayResponse:
        """Run tool through the full gateway pipeline.

        Pipeline:
        1. Manifest lookup & approval validation
        2. Egress destination validation (if destination argument is present)
        3. Argument schema validation
        4. Sandboxed subprocess execution (shell=False, clean env, temp dir)
        5. Stop condition analysis on output
        """
        manifest = get_tool_manifest(tool_id)

        # 1. Approval guard
        if manifest.requires_approval and not has_approval:
            raise ToolApprovalRequiredError(
                f"Tool '{tool_id}' requires explicit researcher approval before execution."
            )

        # 2. Egress validation (check any target / url / host parameters)
        target = args.get("target") or args.get("url") or args.get("host")
        if target and isinstance(target, str):
            self.egress.validate_destination(target)

        # 3 & 4. Launch in isolated subprocess
        exec_res = SubprocessLauncher.launch(
            manifest,
            args,
            timeout_override=timeout_override,
            custom_argv=custom_argv,
        )

        # 5. Evaluate stop conditions on output
        stop_res = StopConditionEvaluator.evaluate(exec_res.stdout, exec_res.stderr)

        return GatewayResponse(
            tool_id=tool_id,
            success=exec_res.exit_code == 0 and not stop_res.triggered,
            exit_code=exec_res.exit_code,
            stdout=exec_res.stdout,
            stderr=exec_res.stderr,
            duration_seconds=exec_res.duration_seconds,
            timed_out=exec_res.timed_out,
            truncated=exec_res.truncated,
            stop_condition=stop_res if stop_res.triggered else None,
            evidence_id=f"ev-gateway-{tool_id}-{int(exec_res.duration_seconds * 1000)}",
        )

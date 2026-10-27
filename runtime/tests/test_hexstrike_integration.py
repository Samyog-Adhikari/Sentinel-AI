"""Tests for Phase 9: HexStrike AI review and sandboxed gateway integration."""

import pytest

from sentinel_ai.gateway.egress import EgressBlockedError
from sentinel_ai.gateway.gateway import MCPGateway, ToolApprovalRequiredError
from sentinel_ai.gateway.hexstrike_manifest import (
    HEXSTRIKE_SUBFINDER,
    PROHIBITED_HEXSTRIKE_TOOLS,
    is_hexstrike_tool_allowed,
)
from sentinel_ai.gateway.manifest import (
    ToolValidationError,
    get_tool_manifest,
    validate_arguments,
)


def test_prohibited_hexstrike_tools_are_rejected():
    """Ensure offensive, brute-force, and lateral movement tools are strictly blocked."""
    prohibited = [
        "hydra",
        "medusa",
        "responder",
        "evil-winrm",
        "netexec",
        "sqlmap",
        "metasploit",
        "masscan",
    ]
    for tool in prohibited:
        assert not is_hexstrike_tool_allowed(tool)
        assert not is_hexstrike_tool_allowed(f"hexstrike_{tool}")

    assert "hydra" in PROHIBITED_HEXSTRIKE_TOOLS
    assert "responder" in PROHIBITED_HEXSTRIKE_TOOLS


def test_permitted_hexstrike_tools_are_allowed():
    """Ensure safe passive recon and verification tools are permitted."""
    allowed = [
        "hexstrike_subfinder",
        "subfinder",
        "hexstrike_httpx",
        "httpx",
        "hexstrike_dnsx",
        "hexstrike_gau",
        "hexstrike_katana",
        "hexstrike_wafw00f",
        "hexstrike_nmap_recon",
        "hexstrike_nuclei_cve",
    ]
    for tool in allowed:
        assert is_hexstrike_tool_allowed(tool)


def test_hexstrike_tools_registered_in_central_registry():
    """Verify that HexStrike manifests are available via the gateway registry."""
    subfinder = get_tool_manifest("hexstrike_subfinder")
    assert subfinder.tool_id == "hexstrike_subfinder"
    assert subfinder.executable == "subfinder"
    assert subfinder.requires_approval is False

    httpx = get_tool_manifest("hexstrike_httpx")
    assert httpx.tool_id == "hexstrike_httpx"
    assert httpx.executable == "httpx"


def test_consequential_hexstrike_tools_require_approval():
    """Active verification tools like nmap and nuclei require explicit researcher approval."""
    nmap_recon = get_tool_manifest("hexstrike_nmap_recon")
    assert nmap_recon.requires_approval is True

    nuclei_cve = get_tool_manifest("hexstrike_nuclei_cve")
    assert nuclei_cve.requires_approval is True

    gateway = MCPGateway(allowed_hosts=["target.com"])

    # Execution without approval must raise ToolApprovalRequiredError
    with pytest.raises(ToolApprovalRequiredError, match="requires explicit researcher approval"):
        gateway.execute_tool(
            "hexstrike_nmap_recon",
            {"target": "target.com"},
            has_approval=False,
        )


def test_hexstrike_argument_validation_and_shell_injection():
    """Ensure arguments passed to HexStrike tools are validated and shell characters rejected."""
    # Valid arguments
    argv = validate_arguments(HEXSTRIKE_SUBFINDER, {"target": "sub.target.com", "silent": True})
    assert "sub.target.com" in argv

    # Dangerous shell injection characters
    dangerous_targets = [
        "target.com; rm -rf /",
        "target.com | cat /etc/passwd",
        "target.com`id`",
        "target.com$(reboot)",
        "target.com\nmalicious",
    ]
    for dt in dangerous_targets:
        with pytest.raises(ToolValidationError):
            validate_arguments(HEXSTRIKE_SUBFINDER, {"target": dt})


def test_hexstrike_egress_blocking():
    """Ensure HexStrike tool runs through the gateway cannot target private IPs or unapproved domains."""
    gateway = MCPGateway(allowed_hosts=["allowed.target.com"])

    # Attempting to target AWS metadata
    with pytest.raises(EgressBlockedError, match="private/metadata range"):
        gateway.execute_tool(
            "hexstrike_httpx",
            {"target": "http://169.254.169.254/latest/meta-data/"},
            has_approval=True,
        )

    # Attempting to target an unapproved external domain
    with pytest.raises(EgressBlockedError, match="not on the active program allowlist"):
        gateway.execute_tool(
            "hexstrike_httpx",
            {"target": "https://unauthorized-evil-target.com"},
            has_approval=True,
        )


def test_hexstrike_safe_execution_simulation(monkeypatch):
    """Test simulated successful execution of an authorized HexStrike passive tool."""
    gateway = MCPGateway(allowed_hosts=["allowed.target.com"])

    # Provide a safe mock execution for subfinder
    from sentinel_ai.gateway.launcher import ExecutionResult, SubprocessLauncher

    def mock_launch(manifest, args, timeout_override=None, custom_argv=None):
        return ExecutionResult(
            tool_id="hexstrike_subfinder",
            argv=["subfinder", "-d", "allowed.target.com"],
            exit_code=0,
            stdout="api.allowed.target.com\nadmin.allowed.target.com\n",
            stderr="",
            duration_seconds=0.45,
            timed_out=False,
            truncated=False,
        )

    monkeypatch.setattr(SubprocessLauncher, "launch", staticmethod(mock_launch))

    response = gateway.execute_tool(
        "hexstrike_subfinder",
        {"target": "allowed.target.com", "silent": True},
        has_approval=True,
    )

    assert response.success is True
    assert "api.allowed.target.com" in response.stdout
    assert response.tool_id == "hexstrike_subfinder"

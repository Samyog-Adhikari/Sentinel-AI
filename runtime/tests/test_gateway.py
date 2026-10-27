"""Comprehensive unit and integration tests for Phase 8 MCP Gateway & Sandbox.

Exit criteria verified:
1. Tool manifest argument validation and command-injection resistance
2. Egress proxy: private IP ranges and cloud metadata blocked
3. Egress proxy: unauthorized hosts not on allowlist blocked
4. Subprocess launcher: environment sanitization strips secrets
5. Resource limits: timeout kills hanging processes
6. Resource limits: output exceeding cap is cleanly truncated and flagged
7. Emergency kill switch stops all running child processes
8. Stop conditions pause execution on out-of-scope targets, PII, and rate limits
9. Consequential tool execution requires explicit human approval
"""

from __future__ import annotations

import os
import sys

import pytest

from sentinel_ai.gateway.egress import EgressBlockedError, EgressController
from sentinel_ai.gateway.gateway import (
    MCPGateway,
    ToolApprovalRequiredError,
)
from sentinel_ai.gateway.kill_switch import KillSwitch
from sentinel_ai.gateway.launcher import SubprocessLauncher
from sentinel_ai.gateway.manifest import (
    ToolManifest,
    ToolValidationError,
    get_tool_manifest,
    validate_arguments,
)
from sentinel_ai.gateway.stop_conditions import StopConditionEvaluator

# ==============================================================================
# 1. Manifest & Argument Validation Tests
# ==============================================================================

def test_manifest_validation_valid_arguments():
    manifest = get_tool_manifest("mock_scanner")
    args = {"target": "api.target.com", "port": 8443, "verbose": True}
    argv = validate_arguments(manifest, args)

    assert argv[0] == "python"
    assert "--target" in argv
    assert "api.target.com" in argv
    assert "--port" in argv
    assert "8443" in argv
    assert "--verbose" in argv


def test_manifest_validation_rejects_missing_required():
    manifest = get_tool_manifest("mock_scanner")
    with pytest.raises(ToolValidationError, match="Missing required parameter 'target'"):
        validate_arguments(manifest, {})


def test_manifest_validation_rejects_unknown_argument():
    manifest = get_tool_manifest("mock_scanner")
    with pytest.raises(ToolValidationError, match="Unknown parameter 'malicious_flag'"):
        validate_arguments(manifest, {"target": "api.target.com", "malicious_flag": "evil"})


def test_manifest_validation_rejects_shell_injection_characters():
    manifest = get_tool_manifest("mock_scanner")
    dangerous_payloads = [
        "api.target.com; cat /etc/passwd",
        "api.target.com && whoami",
        "api.target.com | dir",
        "api.target.com`id`",
        "api.target.com$(calc.exe)",
        "api.target.com\nrm -rf /",
    ]
    for payload in dangerous_payloads:
        with pytest.raises(
            ToolValidationError, match=r"dangerous shell control characters|pattern"
        ):
            validate_arguments(manifest, {"target": payload})


# ==============================================================================
# 2. Egress Network Controller Tests
# ==============================================================================

def test_egress_blocks_private_subnets_and_metadata():
    egress = EgressController()
    blocked_targets = [
        "10.0.0.1",
        "192.168.1.100",
        "172.16.5.20",
        "127.0.0.1",
        "169.254.169.254",
        "http://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1:8080/admin",
    ]
    for target in blocked_targets:
        with pytest.raises(EgressBlockedError, match="private/metadata range"):
            egress.validate_destination(target)


def test_egress_enforces_allowlist_matches_and_rejections():
    egress = EgressController(allowed_hosts=["api.target.com", "*.partner-scope.org"])

    # Authorized targets succeed
    egress.validate_destination("https://api.target.com/v1/health")
    egress.validate_destination("https://sub.partner-scope.org/api")

    # Unauthorized external targets are blocked
    with pytest.raises(EgressBlockedError, match="not on the active program allowlist"):
        egress.validate_destination("https://evil-attacker.com/leak")

    with pytest.raises(EgressBlockedError, match="not on the active program allowlist"):
        egress.validate_destination("https://unauthorized.target.com")


# ==============================================================================
# 3. Subprocess Launcher & Sandbox Tests
# ==============================================================================

def test_launcher_sanitizes_environment_and_hides_secrets():
    # Set a sensitive dummy key in the parent environment
    os.environ["SECRET_API_KEY"] = "super-confidential-token-12345"
    os.environ["RUNTIME_TOKEN"] = "runtime-auth-token-998877"

    allowlist = ["PATH", "SYSTEMROOT", "TEMP", "TMP"]
    clean_env = SubprocessLauncher.sanitize_environment(allowlist)

    assert "SECRET_API_KEY" not in clean_env
    assert "RUNTIME_TOKEN" not in clean_env

    # Run a python command printing environment
    code = "import os, sys; sys.exit(0 if 'SECRET_API_KEY' not in os.environ else 1)"
    manifest = ToolManifest(
        tool_id="test_env_isolation",
        name="Env Tester",
        executable=sys.executable,
        env_allowlist=["PATH", "SYSTEMROOT"],
    )
    result = SubprocessLauncher.launch(
        manifest,
        {},
        custom_argv=[sys.executable, "-c", code],
    )
    assert result.exit_code == 0


def test_launcher_enforces_timeout_and_kills_process():
    # Run a python command that sleeps for 5 seconds with a 0.5s timeout
    code = "import time; time.sleep(5)"
    manifest = ToolManifest(
        tool_id="test_timeout",
        name="Sleep Tester",
        executable=sys.executable,
        timeout_seconds=0.5,
    )
    result = SubprocessLauncher.launch(
        manifest,
        {},
        timeout_override=0.5,
        custom_argv=[sys.executable, "-c", code],
    )
    assert result.timed_out is True
    assert result.exit_code != 0


def test_launcher_truncates_output_exceeding_cap():
    # Generate 50,000 bytes with a 1,000 byte limit
    code = "import sys; sys.stdout.write('A' * 50000)"
    manifest = ToolManifest(
        tool_id="test_truncation",
        name="Cap Tester",
        executable=sys.executable,
        max_output_bytes=1000,
    )
    result = SubprocessLauncher.launch(
        manifest,
        {},
        custom_argv=[sys.executable, "-c", code],
    )
    assert result.truncated is True
    assert len(result.stdout) == 1000


# ==============================================================================
# 4. Emergency Kill Switch Tests
# ==============================================================================

def test_kill_switch_terminates_all_active_tools():
    # Spawn two background python processes that sleep
    import subprocess
    p1 = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(10)"])
    p2 = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(10)"])

    KillSwitch.register(p1, "p1_tool")
    KillSwitch.register(p2, "p2_tool")

    assert KillSwitch.active_count() >= 2

    # Trigger emergency kill switch
    killed_count = KillSwitch.kill_all()
    assert killed_count >= 2
    assert KillSwitch.active_count() == 0

    # Ensure processes are dead
    p1.poll()
    p2.poll()
    assert p1.returncode is not None
    assert p2.returncode is not None


# ==============================================================================
# 5. Stop Conditions Evaluator Tests
# ==============================================================================

def test_stop_conditions_detects_out_of_scope_in_output():
    stdout = "Discovered metadata URL: http://169.254.169.254/latest/meta-data/"
    res = StopConditionEvaluator.evaluate(stdout, "")
    assert res.triggered is True
    assert res.category == "out_of_scope"


def test_stop_conditions_detects_pii_in_output():
    stdout = "Response data: customer SSN is 000-12-3456."
    res = StopConditionEvaluator.evaluate(stdout, "")
    assert res.triggered is True
    assert res.category == "pii"


def test_stop_conditions_detects_rate_limit_breach():
    stdout = "HTTP/1.1 429 Too Many Requests\nRetry-After: 60"
    res = StopConditionEvaluator.evaluate(stdout, "")
    assert res.triggered is True
    assert res.category == "limit_breach"


# ==============================================================================
# 6. Complete MCP Gateway Pipeline Tests
# ==============================================================================

def test_gateway_blocks_consequential_tool_without_approval():
    gateway = MCPGateway()
    # Nuclei requires explicit approval
    with pytest.raises(ToolApprovalRequiredError, match="requires explicit researcher approval"):
        gateway.execute_tool(
            "nuclei",
            {"target": "https://api.target.com"},
            has_approval=False,
        )


def test_gateway_blocks_egress_target_before_execution():
    gateway = MCPGateway(allowed_hosts=["authorized.target.com"])
    # Attempting to scan unauthorized domain
    with pytest.raises(EgressBlockedError, match="not on the active program allowlist"):
        gateway.execute_tool(
            "mock_scanner",
            {"target": "unauthorized-domain.com"},
        )


def test_gateway_successful_execution_pipeline():
    gateway = MCPGateway(allowed_hosts=["api.target.com"])
    # Mock scanner simulation
    response = gateway.execute_tool(
        "mock_scanner",
        {"target": "api.target.com", "port": 443},
        custom_argv=[sys.executable, "-c", "print('Scanning target: api.target.com (Port 443 open)')"],
    )
    assert response.success is True
    assert response.exit_code == 0
    assert "Port 443 open" in response.stdout
    assert response.evidence_id.startswith("ev-gateway-mock_scanner-")

"""Isolated subprocess launcher with process-level sandboxing."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sentinel_ai.gateway.kill_switch import KillSwitch
from sentinel_ai.gateway.manifest import ToolManifest, validate_arguments


@dataclass
class ExecutionResult:
    """Outcome of a sandboxed tool execution."""

    tool_id: str
    argv: list[str]
    exit_code: int
    stdout: str
    stderr: str
    duration_seconds: float
    timed_out: bool = False
    truncated: bool = False
    temp_dir_path: str = ""


class SubprocessLauncher:
    """Spawns and manages sandboxed tool subprocesses."""

    @staticmethod
    def sanitize_environment(allowlist: list[str]) -> dict[str, str]:
        """Produce a clean environment dict containing only allowlisted keys.

        Guarantees sensitive secrets, provider API keys, and runtime tokens
        are never leaked into child tool processes.
        """
        clean_env: dict[str, str] = {}
        for key in allowlist:
            val = os.environ.get(key)
            if val is not None:
                clean_env[key] = val
        return clean_env

    @classmethod
    def launch(
        cls,
        manifest: ToolManifest,
        args: dict[str, Any],
        *,
        timeout_override: float | None = None,
        custom_argv: list[str] | None = None,
    ) -> ExecutionResult:
        """Launch tool in an isolated subprocess with limits and sanitized env.

        Args:
            manifest: The tool manifest containing schema and limits.
            args: User/Agent provided arguments to validate.
            timeout_override: Optional wall-clock timeout in seconds.
            custom_argv: Optional pre-constructed argv for internal tools.

        Returns:
            ExecutionResult with captured stdout, stderr, and metadata.
        """
        # Validate arguments and construct safe argv (no shell)
        argv = custom_argv or validate_arguments(manifest, args)

        # Create isolated temporary working directory
        temp_dir = Path(tempfile.mkdtemp(prefix=f"sentinel_{manifest.tool_id}_"))
        clean_env = cls.sanitize_environment(manifest.env_allowlist)
        timeout = timeout_override or manifest.timeout_seconds

        start_time = time.monotonic()
        timed_out = False
        truncated = False
        stdout_text = ""
        stderr_text = ""
        exit_code = -1

        process: subprocess.Popen[bytes] | None = None
        try:
            # Strict process-level isolation: shell is ALWAYS False
            process = subprocess.Popen(
                argv,
                cwd=str(temp_dir),
                env=clean_env,
                shell=False,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )

            # Register with global emergency kill switch
            KillSwitch.register(process, manifest.tool_id, temp_dir)

            try:
                stdout_bytes, stderr_bytes = process.communicate(timeout=timeout)
                exit_code = process.returncode
            except subprocess.TimeoutExpired:
                timed_out = True
                process.terminate()
                try:
                    stdout_bytes, stderr_bytes = process.communicate(timeout=2.0)
                except subprocess.TimeoutExpired:
                    process.kill()
                    stdout_bytes, stderr_bytes = process.communicate()
                exit_code = -9

            duration = time.monotonic() - start_time

            # Enforce output size limits
            max_bytes = manifest.max_output_bytes
            if len(stdout_bytes) > max_bytes:
                stdout_bytes = stdout_bytes[:max_bytes]
                truncated = True

            if len(stderr_bytes) > max_bytes:
                stderr_bytes = stderr_bytes[:max_bytes]
                truncated = True

            stdout_text = stdout_bytes.decode("utf-8", errors="replace")
            stderr_text = stderr_bytes.decode("utf-8", errors="replace")

        except Exception as exc:
            duration = time.monotonic() - start_time
            stderr_text = f"Execution error: {exc}"
            exit_code = 127
        finally:
            if process and process.pid:
                KillSwitch.unregister(process.pid)

            # Remove temporary directory
            if temp_dir.exists():
                import contextlib

                with contextlib.suppress(OSError):
                    shutil.rmtree(temp_dir, ignore_errors=True)

        return ExecutionResult(
            tool_id=manifest.tool_id,
            argv=argv,
            exit_code=exit_code,
            stdout=stdout_text,
            stderr=stderr_text,
            duration_seconds=round(duration, 3),
            timed_out=timed_out,
            truncated=truncated,
            temp_dir_path=str(temp_dir),
        )

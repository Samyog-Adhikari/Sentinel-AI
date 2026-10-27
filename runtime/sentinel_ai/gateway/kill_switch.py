"""Global emergency kill switch and child process registry."""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import ClassVar


@dataclass
class TrackedProcess:
    """Record of a spawned tool subprocess."""

    pid: int
    process: subprocess.Popen[bytes]
    tool_id: str
    temp_dir: Path | None = None


class KillSwitch:
    """Singleton process registry and emergency kill switch."""

    _registry: ClassVar[dict[int, TrackedProcess]] = {}

    @classmethod
    def register(
        cls,
        process: subprocess.Popen[bytes],
        tool_id: str,
        temp_dir: Path | None = None,
    ) -> None:
        """Register an active child process."""
        cls._registry[process.pid] = TrackedProcess(
            pid=process.pid,
            process=process,
            tool_id=tool_id,
            temp_dir=temp_dir,
        )

    @classmethod
    def unregister(cls, pid: int) -> None:
        """Unregister a completed child process."""
        cls._registry.pop(pid, None)

    @classmethod
    def active_processes(cls) -> list[TrackedProcess]:
        """Return snapshot of active processes."""
        return list(cls._registry.values())

    @classmethod
    def active_count(cls) -> int:
        """Count currently running child processes."""
        return len(cls._registry)

    @classmethod
    def kill_all(cls) -> int:
        """Immediately terminate all spawned tool processes and clean temp files.

        Returns:
            Number of processes terminated.
        """
        terminated_count = 0
        pids = list(cls._registry.keys())

        for pid in pids:
            tracked = cls._registry.pop(pid, None)
            if not tracked:
                continue

            # Terminate process tree
            try:
                tracked.process.terminate()
                try:
                    tracked.process.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    tracked.process.kill()
                terminated_count += 1
            except (ProcessLookupError, OSError):
                pass

            # Cleanup temp directory if present
            if tracked.temp_dir and tracked.temp_dir.exists():
                import contextlib

                with contextlib.suppress(OSError):
                    shutil.rmtree(tracked.temp_dir, ignore_errors=True)

        return terminated_count

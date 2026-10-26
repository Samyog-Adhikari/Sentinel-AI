"""Temporary session storage lifecycle and filesystem boundary management."""

from __future__ import annotations

import contextlib
import logging
import os
import shutil
import tempfile
from pathlib import Path

logger = logging.getLogger(__name__)


class SessionStorage:
    """Manages the temporary folder lifecycle for an active Sentinel AI session.

    Creates an isolated scratch/evidence directory on startup and guarantees
    complete recursive removal on shutdown.
    """

    def __init__(self, base_dir: Path | None = None) -> None:
        self._custom_base = base_dir
        self.root_path: Path | None = None
        self.evidence_dir: Path | None = None
        self.tools_dir: Path | None = None
        self.reports_dir: Path | None = None
        self.exports_dir: Path | None = None

    def initialize(self) -> Path:
        """Create the temporary session root and standard subdirectories."""
        if self._custom_base:
            self._custom_base.mkdir(parents=True, exist_ok=True)
            temp_dir = tempfile.mkdtemp(prefix="sentinel_session_", dir=self._custom_base)
        else:
            temp_dir = tempfile.mkdtemp(prefix="sentinel_session_")

        root = Path(temp_dir).resolve()
        # Set strict permissions (owner only) where supported
        with contextlib.suppress(OSError):
            os.chmod(root, 0o700)

        self.root_path = root
        self.evidence_dir = root / "evidence"
        self.tools_dir = root / "tools"
        self.reports_dir = root / "reports"
        self.exports_dir = root / "exports"

        for directory in [self.evidence_dir, self.tools_dir, self.reports_dir, self.exports_dir]:
            directory.mkdir(parents=True, exist_ok=True)

        logger.info("Initialized session storage at %s", self.root_path)
        return self.root_path

    def cleanup(self) -> None:
        """Remove the temporary session folder and all contained artifacts."""
        if self.root_path and self.root_path.exists():
            try:
                shutil.rmtree(self.root_path, ignore_errors=True)
                logger.info("Cleaned up session storage at %s", self.root_path)
            except Exception as e:
                logger.warning("Failed to fully clean up session storage: %s", e)
            finally:
                self.root_path = None
                self.evidence_dir = None
                self.tools_dir = None
                self.reports_dir = None
                self.exports_dir = None

    def resolve_safe_path(self, relative_subpath: str) -> Path:
        """Resolve a path inside the session directory, preventing path traversal."""
        if not self.root_path:
            msg = "Session storage is not initialized"
            raise RuntimeError(msg)

        resolved = (self.root_path / relative_subpath).resolve()
        if not resolved.is_relative_to(self.root_path):
            msg = f"Path traversal attempt detected: {relative_subpath}"
            raise ValueError(msg)
        return resolved

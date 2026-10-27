"""SHA-256 hashing and integrity verification for evidence files.

Every evidence artifact gets hashed on import and re-verified
whenever the file is read for model analysis or export.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

# 8 KiB read buffer — keeps memory low for large files
_BUFFER_SIZE = 8192


def compute_sha256(data: bytes | None = None, *, path: Path | None = None) -> str:
    """Compute the SHA-256 hex digest.

    Accepts either raw bytes *or* a file path.  Exactly one must be given.

    Returns:
        64-character lowercase hex string.

    Raises:
        ValueError: If both or neither argument is provided.
        FileNotFoundError: If the path does not exist.
    """
    if data is not None and path is not None:
        msg = "Provide either data bytes or a file path, not both."
        raise ValueError(msg)
    if data is None and path is None:
        msg = "Provide either data bytes or a file path."
        raise ValueError(msg)

    h = hashlib.sha256()

    if data is not None:
        h.update(data)
    else:
        assert path is not None
        with path.open("rb") as fh:
            while True:
                chunk = fh.read(_BUFFER_SIZE)
                if not chunk:
                    break
                h.update(chunk)

    return h.hexdigest()


class IntegrityError(Exception):
    """Raised when an evidence file hash does not match its stored digest."""


def verify_integrity(
    path: Path,
    expected_sha256: str,
) -> bool:
    """Re-compute hash of *path* and compare to *expected_sha256*.

    Returns:
        True if hashes match.

    Raises:
        IntegrityError: If hashes do not match.
        FileNotFoundError: If path does not exist.
    """
    actual = compute_sha256(path=path)
    if actual != expected_sha256.lower():
        msg = (
            f"Integrity check failed for '{path.name}'. "
            f"Expected {expected_sha256}, got {actual}."
        )
        raise IntegrityError(msg)
    return True

"""Models and exceptions for Phase 10 Session Bundles."""

from __future__ import annotations

from typing import Any
from pydantic import BaseModel, Field


class SessionBundleError(Exception):
    """Base exception for session bundle export/import operations."""


class SessionBundleTamperedError(SessionBundleError):
    """Raised when bundle contents do not match manifest checksums."""


class AuditChainBrokenError(SessionBundleError):
    """Raised when the audit log cryptographic hash chain is broken."""


class BundleDecryptionError(SessionBundleError):
    """Raised when passphrase is incorrect or encrypted payload is corrupted."""


class BundleManifest(BaseModel):
    """Metadata and integrity manifest for a .sentinel session bundle."""

    bundle_version: str = "1.0.0"
    sentinel_version: str = "0.1.0"
    session_id: str
    project_id: str = "default_project"
    created_at: str
    exported_at: str
    counts: dict[str, int] = Field(default_factory=dict)
    encrypted: bool = False
    encryption_algorithm: str = "none"  # "none" or "AES-256-GCM"
    kdf: str = "PBKDF2-HMAC-SHA256"
    kdf_iterations: int = 100_000
    salt_hex: str = ""
    nonce_hex: str = ""
    checksums_sha256: dict[str, str] = Field(default_factory=dict)


class BundleVerificationResult(BaseModel):
    """Result of verifying a session bundle before restoring state."""

    is_valid: bool
    manifest: BundleManifest | None = None
    files_verified: int = 0
    audit_chain_intact: bool = False
    expired_approvals_count: int = 0
    errors: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    restored_counts: dict[str, int] = Field(default_factory=dict)


class BundleExportOptions(BaseModel):
    """Configuration options for exporting a session bundle."""

    passphrase: str | None = None
    include_evidence: bool = True
    metadata: dict[str, Any] = Field(default_factory=dict)

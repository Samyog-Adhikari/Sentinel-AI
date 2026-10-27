"""Sentinel AI Session Bundles Package (Phase 10).

Provides:
- Cryptographic .sentinel bundle packaging with checksums and audit ledger.
- Optional AES-256-GCM passphrase encryption.
- Stale approval expiration and audit hash chain verification on restore.
"""

from __future__ import annotations

from sentinel_ai.bundles.crypto import decrypt_payload, derive_key, encrypt_payload
from sentinel_ai.bundles.exporter import SessionBundleExporter
from sentinel_ai.bundles.importer import SessionBundleImporter
from sentinel_ai.bundles.models import (
    AuditChainBrokenError,
    BundleExportOptions,
    BundleManifest,
    BundleVerificationResult,
    SessionBundleError,
    SessionBundleTamperedError,
)

__all__ = [
    "AuditChainBrokenError",
    "BundleExportOptions",
    "BundleManifest",
    "BundleVerificationResult",
    "SessionBundleError",
    "SessionBundleExporter",
    "SessionBundleImporter",
    "SessionBundleTamperedError",
    "decrypt_payload",
    "derive_key",
    "encrypt_payload",
]

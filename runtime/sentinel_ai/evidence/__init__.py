"""Sentinel AI Evidence Pipeline.

Components:
- Importers: HAR, raw HTTP, Burp XML, curl, text, image
- Hashing: SHA-256 computation and integrity verification
- Redaction: Pattern-based secret/PII removal with report generation
- Finding state machine with guarded transitions
"""

from __future__ import annotations

from sentinel_ai.evidence.hasher import (
    compute_sha256,
    verify_integrity,
)
from sentinel_ai.evidence.importers import (
    detect_evidence_kind,
    import_evidence,
)
from sentinel_ai.evidence.redaction import (
    RedactionEngine,
    RedactionPattern,
)
from sentinel_ai.evidence.state_machine import (
    FindingStateMachine,
    TransitionDeniedError,
)

__all__ = [
    "FindingStateMachine",
    "RedactionEngine",
    "RedactionPattern",
    "TransitionDeniedError",
    "compute_sha256",
    "detect_evidence_kind",
    "import_evidence",
    "verify_integrity",
]

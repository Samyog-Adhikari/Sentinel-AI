"""Session bundle exporter packing runtime state into a signed .sentinel bundle."""

from __future__ import annotations

import hashlib
import io
import json
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any
import zipfile

from sentinel_ai.bundles.crypto import encrypt_payload
from sentinel_ai.bundles.models import BundleExportOptions, BundleManifest

if TYPE_CHECKING:
    from sentinel_ai.session import SessionStore
    from sentinel_ai.storage import SessionStorage


def _compute_sha256(data: bytes) -> str:
    """Compute hex SHA-256 digest of binary data."""
    return hashlib.sha256(data).hexdigest()


def _serialize_model(item: Any) -> dict[str, Any]:
    """Helper to serialize model or dataclass item."""
    if hasattr(item, "model_dump"):
        return item.model_dump()
    if hasattr(item, "__dict__"):
        return {k: v for k, v in item.__dict__.items() if not k.startswith("_")}
    return dict(item)


class SessionBundleExporter:
    """Exports active session state, evidence, and audit logs into a .sentinel archive."""

    def __init__(
        self,
        session_store: SessionStore,
        session_storage: SessionStorage | None = None,
        session_id: str = "sentinel-session",
        project_id: str = "default_project",
    ) -> None:
        self.store = session_store
        self.storage = session_storage
        self.session_id = session_id
        self.project_id = project_id

    async def export_bundle(self, options: BundleExportOptions | None = None) -> bytes:
        """Construct the complete session bundle.

        Returns:
            bytes: Valid .sentinel ZIP archive content.
        """
        opts = options or BundleExportOptions()
        exported_at = datetime.now(UTC).isoformat()

        # 1. Collect all collections from in-memory session store
        programs = await self.store.programs.list_all()
        projects = await self.store.projects.list_all()
        assets = await self.store.assets.list_all()
        tasks = await self.store.tasks.list_all()
        findings = await self.store.findings.list_all()
        approvals = await self.store.approvals.list_all()
        reports = await self.store.reports.list_all()
        report_versions = await self.store.report_versions.list_all()
        audit_events = await self.store.audit_events.list_all()
        evidence_records = await self.store.evidence.list_all()

        state_data = {
            "programs": [_serialize_model(p) for p in programs],
            "projects": [_serialize_model(p) for p in projects],
            "assets": [_serialize_model(a) for a in assets],
            "tasks": [_serialize_model(t) for t in tasks],
            "findings": [_serialize_model(f) for f in findings],
            "approvals": [_serialize_model(a) for a in approvals],
            "reports": [_serialize_model(r) for r in reports],
            "report_versions": [_serialize_model(rv) for rv in report_versions],
            "evidence": [_serialize_model(e) for e in evidence_records],
        }

        state_bytes = json.dumps(state_data, indent=2, default=str).encode("utf-8")

        # 2. Build audit ledger lines
        audit_lines = []
        for event in audit_events:
            audit_lines.append(json.dumps(_serialize_model(event), default=str))
        audit_bytes = "\n".join(audit_lines).encode("utf-8")

        # 3. Collect evidence payload files
        evidence_files: dict[str, bytes] = {}
        if opts.include_evidence:
            for ev in evidence_records:
                ev_dict = _serialize_model(ev)
                ev_id = ev_dict.get("id", f"ev-{len(evidence_files)}")
                ev_content = ev_dict.get("content_redacted") or ev_dict.get("content_raw") or ""
                evidence_files[f"redacted_evidence/{ev_id}.txt"] = str(ev_content).encode("utf-8")

            # Also pull from storage directory if available
            if self.storage and self.storage.evidence_dir and self.storage.evidence_dir.exists():
                for file_path in self.storage.evidence_dir.iterdir():
                    if file_path.is_file():
                        evidence_files[f"redacted_evidence/{file_path.name}"] = file_path.read_bytes()

        # 4. Compute file checksums
        checksums: dict[str, str] = {
            "state.json": _compute_sha256(state_bytes),
            "audit_ledger.jsonl": _compute_sha256(audit_bytes),
        }
        for path, data in evidence_files.items():
            checksums[path] = _compute_sha256(data)

        # 5. Build checksums.sha256 text
        checksums_lines = [f"{digest}  {path}" for path, digest in sorted(checksums.items())]
        checksums_file_bytes = "\n".join(checksums_lines).encode("utf-8")

        # 6. Create manifest
        counts = {
            "programs": len(programs),
            "projects": len(projects),
            "assets": len(assets),
            "tasks": len(tasks),
            "findings": len(findings),
            "approvals": len(approvals),
            "reports": len(reports),
            "audit_events": len(audit_events),
            "evidence": len(evidence_records),
        }

        # 7. Check if passphrase encryption is requested
        if opts.passphrase:
            # Create an inner payload zip containing state, audit, evidence, and checksums
            inner_buf = io.BytesIO()
            with zipfile.ZipFile(inner_buf, "w", zipfile.ZIP_DEFLATED) as inner_zip:
                inner_zip.writestr("state.json", state_bytes)
                inner_zip.writestr("audit_ledger.jsonl", audit_bytes)
                inner_zip.writestr("checksums.sha256", checksums_file_bytes)
                for path, data in evidence_files.items():
                    inner_zip.writestr(path, data)
            inner_bytes = inner_buf.getvalue()

            ciphertext, salt_hex, nonce_hex = encrypt_payload(inner_bytes, opts.passphrase)

            manifest = BundleManifest(
                bundle_version="1.0.0",
                sentinel_version="0.1.0",
                session_id=self.session_id,
                project_id=self.project_id,
                created_at=exported_at,
                exported_at=exported_at,
                counts=counts,
                encrypted=True,
                encryption_algorithm="AES-256-GCM",
                salt_hex=salt_hex,
                nonce_hex=nonce_hex,
                checksums_sha256=checksums,
            )
            manifest_bytes = manifest.model_dump_json(indent=2).encode("utf-8")

            # Outer ZIP contains manifest.json and encrypted_payload.bin
            outer_buf = io.BytesIO()
            with zipfile.ZipFile(outer_buf, "w", zipfile.ZIP_DEFLATED) as outer_zip:
                outer_zip.writestr("manifest.json", manifest_bytes)
                outer_zip.writestr("encrypted_payload.bin", ciphertext)

            return outer_buf.getvalue()

        # Unencrypted clean zip bundle
        manifest = BundleManifest(
            bundle_version="1.0.0",
            sentinel_version="0.1.0",
            session_id=self.session_id,
            project_id=self.project_id,
            created_at=exported_at,
            exported_at=exported_at,
            counts=counts,
            encrypted=False,
            encryption_algorithm="none",
            checksums_sha256=checksums,
        )
        manifest_bytes = manifest.model_dump_json(indent=2).encode("utf-8")

        outer_buf = io.BytesIO()
        with zipfile.ZipFile(outer_buf, "w", zipfile.ZIP_DEFLATED) as zip_out:
            zip_out.writestr("manifest.json", manifest_bytes)
            zip_out.writestr("checksums.sha256", checksums_file_bytes)
            zip_out.writestr("state.json", state_bytes)
            zip_out.writestr("audit_ledger.jsonl", audit_bytes)
            for path, data in evidence_files.items():
                zip_out.writestr(path, data)

        return outer_buf.getvalue()

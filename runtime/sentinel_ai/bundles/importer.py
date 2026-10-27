"""Session bundle importer verifying checksums, audit hash chain, and restoring state."""

from __future__ import annotations

import hashlib
import io
import json
from typing import TYPE_CHECKING
import zipfile

from sentinel_ai.bundles.crypto import decrypt_payload
from sentinel_ai.bundles.models import (
    AuditChainBrokenError,
    BundleManifest,
    BundleVerificationResult,
    SessionBundleError,
    SessionBundleTamperedError,
)

if TYPE_CHECKING:
    from sentinel_ai.session import SessionStore


def _compute_sha256(data: bytes) -> str:
    """Compute hex SHA-256 digest of binary data."""
    return hashlib.sha256(data).hexdigest()


class SessionBundleImporter:
    """Imports and validates a .sentinel session bundle archive."""

    def __init__(self, bundle_bytes: bytes, passphrase: str | None = None) -> None:
        self.bundle_bytes = bundle_bytes
        self.passphrase = passphrase

    def _extract_zip_entries(self) -> tuple[BundleManifest, dict[str, bytes]]:
        """Extract and decrypt (if needed) all payload files from the bundle."""
        try:
            with zipfile.ZipFile(io.BytesIO(self.bundle_bytes), "r") as outer_zip:
                if "manifest.json" not in outer_zip.namelist():
                    raise SessionBundleError("Invalid bundle: Missing manifest.json.")

                manifest_data = outer_zip.read("manifest.json")
                manifest = BundleManifest.model_validate_json(manifest_data)

                if manifest.encrypted:
                    if not self.passphrase:
                        raise SessionBundleError(
                            "This session bundle is encrypted with AES-256-GCM. A passphrase is required."
                        )
                    if "encrypted_payload.bin" not in outer_zip.namelist():
                        raise SessionBundleError(
                            "Corrupted encrypted bundle: Missing encrypted_payload.bin."
                        )

                    ciphertext = outer_zip.read("encrypted_payload.bin")
                    decrypted_inner_zip_bytes = decrypt_payload(
                        ciphertext,
                        self.passphrase,
                        manifest.salt_hex,
                        manifest.nonce_hex,
                        iterations=manifest.kdf_iterations,
                    )

                    inner_entries: dict[str, bytes] = {}
                    with zipfile.ZipFile(io.BytesIO(decrypted_inner_zip_bytes), "r") as inner_zip:
                        for name in inner_zip.namelist():
                            inner_entries[name] = inner_zip.read(name)
                    return manifest, inner_entries

                # Unencrypted bundle
                entries: dict[str, bytes] = {}
                for name in outer_zip.namelist():
                    if name != "manifest.json":
                        entries[name] = outer_zip.read(name)
                return manifest, entries

        except zipfile.BadZipFile as exc:
            raise SessionBundleError("File is not a valid ZIP or .sentinel archive.") from exc

    def verify_bundle(self) -> BundleVerificationResult:
        """Verify checksums and audit chain integrity without mutating any session store."""
        errors: list[str] = []
        warnings: list[str] = []
        files_verified = 0
        audit_chain_intact = True
        expired_approvals_count = 0

        try:
            manifest, entries = self._extract_zip_entries()
        except Exception as exc:
            return BundleVerificationResult(
                is_valid=False,
                errors=[str(exc)],
            )

        # 1. Verify individual file checksums against manifest
        for path, expected_digest in manifest.checksums_sha256.items():
            if path not in entries:
                errors.append(f"Missing bundle member '{path}' specified in manifest.")
                continue

            actual_digest = _compute_sha256(entries[path])
            if actual_digest != expected_digest:
                errors.append(
                    f"Integrity check failed: '{path}' has hash {actual_digest[:10]}... "
                    f"expected {expected_digest[:10]}..."
                )
            else:
                files_verified += 1

        # 2. Verify audit chain continuity
        if "audit_ledger.jsonl" in entries:
            audit_text = entries["audit_ledger.jsonl"].decode("utf-8")
            lines = [line.strip() for line in audit_text.splitlines() if line.strip()]
            prev_hash = "GENESIS"

            for i, line in enumerate(lines):
                try:
                    event = json.loads(line)
                    event_prev = event.get("previous_hash") or event.get("prev_hash", "")
                    chain_hash = event.get("hash") or event.get("chain_hash", "")

                    if event_prev != prev_hash and i > 0:
                        audit_chain_intact = False
                        errors.append(
                            f"Audit chain broken at event #{i}: "
                            f"previous_hash '{event_prev}' != expected '{prev_hash}'"
                        )
                        break

                    prev_hash = chain_hash
                except json.JSONDecodeError:
                    audit_chain_intact = False
                    errors.append(f"Malformed JSON in audit ledger at line {i + 1}.")
                    break

        # 3. Check for stale approvals in state.json
        if "state.json" in entries:
            try:
                state = json.loads(entries["state.json"].decode("utf-8"))
                approvals = state.get("approvals", [])
                for app in approvals:
                    if app.get("status") in ("granted", "pending"):
                        expired_approvals_count += 1
                if expired_approvals_count > 0:
                    warnings.append(
                        f"Invalidated {expired_approvals_count} approvals from previous session to "
                        f"prevent stale authority replay."
                    )
            except json.JSONDecodeError:
                errors.append("Malformed state.json in session bundle.")

        is_valid = len(errors) == 0 and audit_chain_intact

        return BundleVerificationResult(
            is_valid=is_valid,
            manifest=manifest,
            files_verified=files_verified,
            audit_chain_intact=audit_chain_intact,
            expired_approvals_count=expired_approvals_count,
            errors=errors,
            warnings=warnings,
            restored_counts=manifest.counts,
        )

    async def restore_into(self, store: SessionStore) -> BundleVerificationResult:
        """Verify the bundle and restore all verified records into the provided SessionStore."""
        result = self.verify_bundle()
        if not result.is_valid:
            if not result.audit_chain_intact:
                raise AuditChainBrokenError(
                    f"Session bundle import rejected: Audit hash chain is broken ({result.errors})."
                )
            raise SessionBundleTamperedError(
                f"Session bundle import rejected: Checksum verification failed ({result.errors})."
            )

        manifest, entries = self._extract_zip_entries()

        # Parse state.json
        if "state.json" in entries:
            state = json.loads(entries["state.json"].decode("utf-8"))

            for prog in state.get("programs", []):
                await store.programs.put(prog["id"], prog)

            for proj in state.get("projects", []):
                await store.projects.put(proj["id"], proj)

            for asset in state.get("assets", []):
                await store.assets.put(asset["id"], asset)

            for task in state.get("tasks", []):
                await store.tasks.put(task["id"], task)

            for finding in state.get("findings", []):
                await store.findings.put(finding["id"], finding)

            for app in state.get("approvals", []):
                # Expire past approvals for safety
                if app.get("status") in ("granted", "pending"):
                    app["status"] = "expired"
                    app["reason"] = f"{app.get('reason', '')} (Expired upon bundle reload)"
                await store.approvals.put(app["id"], app)

            for report in state.get("reports", []):
                await store.reports.put(report["id"], report)

            for ev in state.get("evidence", []):
                await store.evidence.put(ev["id"], ev)

        # Parse audit_ledger.jsonl
        if "audit_ledger.jsonl" in entries:
            audit_text = entries["audit_ledger.jsonl"].decode("utf-8")
            for line in audit_text.splitlines():
                if line.strip():
                    ev_dict = json.loads(line)
                    ev_id = ev_dict.get("id") or ev_dict.get("event_id", f"ev-{len(line)}")
                    await store.audit_events.put(ev_id, ev_dict)

        return result

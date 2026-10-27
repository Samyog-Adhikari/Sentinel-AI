"""Tests for Phase 10: Hardening, lab validation, and session bundles."""

import io
import json
import zipfile
import pytest

from sentinel_ai.bundles.crypto import decrypt_payload, encrypt_payload
from sentinel_ai.bundles.exporter import SessionBundleExporter
from sentinel_ai.bundles.importer import SessionBundleImporter
from sentinel_ai.bundles.models import (
    AuditChainBrokenError,
    BundleDecryptionError,
    BundleExportOptions,
    SessionBundleError,
    SessionBundleTamperedError,
)
from sentinel_ai.models import (
    AuditActor,
    AuditEvent,
    Finding,
    ProgramProfile,
)
from sentinel_ai.session import SessionStore


@pytest.fixture
def populated_session_store():
    """Create a SessionStore populated with mock program, finding, and chained audit events."""
    store = SessionStore()

    # Program
    prog = ProgramProfile(
        id="prog-acme",
        name="Acme Bug Bounty",
        assets_in_scope=["*.acme.com", "api.acme.com"],
        assets_out_of_scope=["169.254.0.0/16", "internal.corp"],
        methods_prohibited=["DoS", "Brute-force"],
    )
    store.programs._data[prog.id] = prog

    # Finding
    finding = Finding(
        id="fnd-101",
        project_id="proj-1",
        program_id="prog-acme",
        asset_id="asset-1",
        category="CWE-639",
        title="IDOR in telemetry API",
        hypothesis="Endpoint fails to authorize owner",
        severity="high",
        state="verified",
    )
    store.findings._data[finding.id] = finding

    # Active Approval (should expire on reload)
    approval = {
        "id": "app-001",
        "action_type": "port_scan",
        "status": "granted",
        "reason": "Authorized by Security Lead for test",
    }
    store.approvals._data[approval["id"]] = approval

    # Audit Events with valid hash chaining
    ev1 = AuditEvent(
        id="aud-1",
        sequence=1,
        type="program:create",
        actor=AuditActor.USER,
        subject="prog-acme",
        previous_hash="GENESIS",
        hash="hash-1",
    )
    ev2 = AuditEvent(
        id="aud-2",
        sequence=2,
        type="finding:verify",
        actor=AuditActor.AGENT,
        subject="fnd-101",
        previous_hash="hash-1",
        hash="hash-2",
    )
    store.audit_events._data[ev1.id] = ev1
    store.audit_events._data[ev2.id] = ev2

    return store


@pytest.mark.asyncio
async def test_bundle_export_and_import_roundtrip(populated_session_store):
    """Test standard unencrypted .sentinel bundle export and restore."""
    exporter = SessionBundleExporter(
        populated_session_store,
        session_id="test-session-123",
        project_id="proj-acme",
    )
    bundle_bytes = await exporter.export_bundle()

    assert len(bundle_bytes) > 0

    # Fresh session store to restore into
    restored_store = SessionStore()
    importer = SessionBundleImporter(bundle_bytes)

    # 1. Test verify without mutating
    ver_res = importer.verify_bundle()
    assert ver_res.is_valid is True
    assert ver_res.audit_chain_intact is True
    assert ver_res.files_verified >= 2
    assert ver_res.manifest is not None
    assert ver_res.manifest.session_id == "test-session-123"

    # 2. Test restore
    await importer.restore_into(restored_store)

    assert await restored_store.programs.count() == 1
    assert await restored_store.findings.count() == 1
    assert await restored_store.audit_events.count() == 2

    restored_finding = await restored_store.findings.get("fnd-101")
    assert restored_finding is not None
    assert restored_finding["title"] == "IDOR in telemetry API"


@pytest.mark.asyncio
async def test_bundle_passphrase_encryption_and_decryption(populated_session_store):
    """Test AES-256-GCM passphrase encryption on export and decryption on import."""
    passphrase = "UltraSecureResearcherKey2026!"

    exporter = SessionBundleExporter(
        populated_session_store,
        session_id="encrypted-session",
    )
    bundle_bytes = await exporter.export_bundle(BundleExportOptions(passphrase=passphrase))

    # 1. Importing without passphrase must fail
    importer_no_pass = SessionBundleImporter(bundle_bytes, passphrase=None)
    res_no_pass = importer_no_pass.verify_bundle()
    assert res_no_pass.is_valid is False
    assert any("passphrase is required" in err.lower() for err in res_no_pass.errors)

    # 2. Importing with wrong passphrase must fail
    importer_bad_pass = SessionBundleImporter(bundle_bytes, passphrase="WrongPassword!")
    res_bad_pass = importer_bad_pass.verify_bundle()
    assert res_bad_pass.is_valid is False
    assert any("failed to decrypt" in err.lower() for err in res_bad_pass.errors)

    # 3. Importing with correct passphrase succeeds and restores state
    importer_correct = SessionBundleImporter(bundle_bytes, passphrase=passphrase)
    res_correct = importer_correct.verify_bundle()
    assert res_correct.is_valid is True

    fresh_store = SessionStore()
    await importer_correct.restore_into(fresh_store)
    assert await fresh_store.findings.count() == 1


@pytest.mark.asyncio
async def test_bundle_tamper_detection(populated_session_store):
    """Corrupting a byte in state.json must trigger SessionBundleTamperedError."""
    exporter = SessionBundleExporter(populated_session_store)
    clean_bundle = await exporter.export_bundle()

    # Tamper state.json inside zip
    outer_in = zipfile.ZipFile(io.BytesIO(clean_bundle), "r")
    tampered_buf = io.BytesIO()

    with zipfile.ZipFile(tampered_buf, "w", zipfile.ZIP_DEFLATED) as outer_out:
        for item in outer_in.infolist():
            data = outer_in.read(item.filename)
            if item.filename == "state.json":
                # Tamper state content
                data = data.replace(b"IDOR", b"TAMPERED_VAL")
            outer_out.writestr(item, data)

    tampered_bytes = tampered_buf.getvalue()

    importer = SessionBundleImporter(tampered_bytes)
    res = importer.verify_bundle()
    assert res.is_valid is False
    assert any("Integrity check failed" in err for err in res.errors)

    # Attempting restore must raise SessionBundleTamperedError
    with pytest.raises(SessionBundleTamperedError, match="Checksum verification failed"):
        await importer.restore_into(SessionStore())


@pytest.mark.asyncio
async def test_bundle_audit_chain_tamper_detection(populated_session_store):
    """Corrupting an event in audit_ledger.jsonl must trigger AuditChainBrokenError."""
    exporter = SessionBundleExporter(populated_session_store)
    clean_bundle = await exporter.export_bundle()

    # Corrupt audit chain in zip
    outer_in = zipfile.ZipFile(io.BytesIO(clean_bundle), "r")
    tampered_buf = io.BytesIO()

    with zipfile.ZipFile(tampered_buf, "w", zipfile.ZIP_DEFLATED) as outer_out:
        for item in outer_in.infolist():
            data = outer_in.read(item.filename)
            if item.filename == "audit_ledger.jsonl":
                # Break the prev_hash continuity
                data = data.replace(b"chain-1", b"BROKEN_HASH")
            outer_out.writestr(item, data)

    tampered_bytes = tampered_buf.getvalue()

    importer = SessionBundleImporter(tampered_bytes)
    res = importer.verify_bundle()
    assert res.is_valid is False

    with pytest.raises(SessionBundleError):
        await importer.restore_into(SessionStore())


@pytest.mark.asyncio
async def test_bundle_stale_approvals_expire_on_reload(populated_session_store):
    """Approvals granted in previous sessions must be set to expired on reload."""
    exporter = SessionBundleExporter(populated_session_store)
    bundle_bytes = await exporter.export_bundle()

    fresh_store = SessionStore()
    importer = SessionBundleImporter(bundle_bytes)

    res = await importer.restore_into(fresh_store)
    assert res.expired_approvals_count == 1

    restored_app = await fresh_store.approvals.get("app-001")
    assert restored_app is not None
    assert restored_app["status"] == "expired"
    assert "Expired upon bundle reload" in restored_app["reason"]


def test_crypto_direct_aes_gcm():
    """Direct validation of AES-256-GCM encryption and decryption helpers."""
    payload = b"Top secret bug bounty session tokens and evidence."
    passphrase = "ResearcherPassphrase"

    ciphertext, salt_hex, nonce_hex = encrypt_payload(payload, passphrase)
    assert len(ciphertext) > len(payload)

    # Clean decrypt
    decrypted = decrypt_payload(ciphertext, passphrase, salt_hex, nonce_hex)
    assert decrypted == payload

    # Bad passphrase
    with pytest.raises(BundleDecryptionError):
        decrypt_payload(ciphertext, "WrongPassphrase", salt_hex, nonce_hex)


def test_corrupted_archive_raises_session_bundle_error():
    """Providing random bytes as a bundle raises SessionBundleError."""
    importer = SessionBundleImporter(b"This is definitely not a zip file.")
    res = importer.verify_bundle()
    assert res.is_valid is False
    assert any("not a valid zip" in err.lower() for err in res.errors)

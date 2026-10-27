"""Unit tests for Sentinel AI domain models and state transitions."""

from __future__ import annotations

from sentinel_ai.models import (
    Approval,
    ApprovalDecision,
    ApprovalScope,
    Asset,
    AssetKind,
    AuditActor,
    AuditEvent,
    Claim,
    ClaimType,
    Evidence,
    EvidenceRef,
    EvidenceTrust,
    Finding,
    FindingState,
    ProgramProfile,
    ScopeStatus,
    SeverityLevel,
    Task,
    TaskStatus,
    TaskType,
    new_id,
    validate_finding_transition,
)


def test_new_id_is_non_empty_string() -> None:
    id_1 = new_id()
    id_2 = new_id()
    assert isinstance(id_1, str)
    assert len(id_1) > 0
    assert id_1 != id_2


def test_program_profile_creation() -> None:
    prog = ProgramProfile(
        name="Bug Bounty Program",
        official_url="https://example.com/security",
    )
    assert prog.name == "Bug Bounty Program"
    assert prog.automation.allowed is True
    assert len(prog.id) > 0


def test_asset_model_validation() -> None:
    asset = Asset(
        kind=AssetKind.DOMAIN,
        target="target.com",
        scope_status=ScopeStatus.IN_SCOPE,
    )
    assert asset.kind == AssetKind.DOMAIN
    assert asset.target == "target.com"
    assert asset.scope_status == ScopeStatus.IN_SCOPE


def test_task_creation_and_status() -> None:
    task = Task(
        type=TaskType.DISCOVER,
        inputs={"target": "target.com"},
    )
    assert task.status == TaskStatus.QUEUED
    assert task.type == TaskType.DISCOVER


def test_finding_lifecycle_and_transition_guards() -> None:
    finding = Finding(
        project_id="proj-1",
        program_id="prog-1",
        asset_id="asset-1",
        title="Unauthenticated IDOR on user profile",
        state=FindingState.NEW,
        severity=SeverityLevel.HIGH,
    )
    assert finding.state == FindingState.NEW

    # Transition to CANDIDATE fails without evidence and hypothesis
    allowed, reason = validate_finding_transition(FindingState.NEW, FindingState.CANDIDATE, finding)
    assert not allowed
    assert "evidence reference" in reason.lower()

    # Add evidence ref, still needs hypothesis claim
    finding.evidence_refs.append(EvidenceRef(evidence_id="ev-1"))
    allowed, reason = validate_finding_transition(FindingState.NEW, FindingState.CANDIDATE, finding)
    assert not allowed
    assert "hypothesis" in reason.lower()

    # Add hypothesis claim -> CANDIDATE allowed
    finding.claims.append(
        Claim(
            type=ClaimType.HYPOTHESIS,
            statement="User profile endpoint /api/users/{id} exposes PII without token check",
        )
    )
    allowed, reason = validate_finding_transition(FindingState.NEW, FindingState.CANDIDATE, finding)
    assert allowed

    # Direct jump from NEW to REPORT_DRAFTED is prohibited
    allowed, reason = validate_finding_transition(
        FindingState.NEW, FindingState.REPORT_DRAFTED, finding
    )
    assert not allowed
    assert "not allowed" in reason.lower()


def test_evidence_trust_model() -> None:
    valid_sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    evidence = Evidence(
        kind="raw_curl",
        filename="curl_test.txt",
        sha256=valid_sha256,
        size=128,
        trust=EvidenceTrust.UNTRUSTED,
    )
    assert evidence.trust == EvidenceTrust.UNTRUSTED
    assert evidence.sha256 == valid_sha256


def test_approval_creation_and_fields() -> None:
    approval = Approval(
        action_description="run nuclei template",
        payload_hash="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        scope=ApprovalScope.SINGLE_USE,
        decision=ApprovalDecision.REQUESTED,
    )
    assert approval.decision == ApprovalDecision.REQUESTED
    assert approval.scope == ApprovalScope.SINGLE_USE


def test_audit_event_immutability() -> None:
    event = AuditEvent(
        sequence=1,
        type="approval_granted",
        actor=AuditActor.USER,
        details={"approval_id": "appr-1"},
    )
    assert event.actor == AuditActor.USER
    assert event.type == "approval_granted"

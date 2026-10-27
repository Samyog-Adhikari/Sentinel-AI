"""Comprehensive tests for Phase 6 Evidence Pipeline & Finding State Machine.

Tests:
1. SHA-256 computation and integrity verification (hasher.py)
2. Format auto-detection and parsing for 6 formats (importers.py):
   - HAR (HTTP Archive)
   - Raw HTTP
   - Burp Suite XML
   - cURL command
   - Plain text / Markdown
   - Binary image
   - Limit and error conditions
3. Secret and PII redaction engine (redaction.py):
   - Bearer / Auth tokens
   - Session cookies
   - API keys (AWS, GCP, generic)
   - Embedded credentials / Passwords
   - Emails, phone numbers, SSNs
   - Custom regex patterns
   - Redaction audit reports
4. Epistemic Finding State Machine (state_machine.py):
   - Forward lifecycle transitions
   - Candidate guard (evidence + hypothesis)
   - Verified guard (repro steps, expected/actual, impact, scope)
   - Anti-model-inflation guard (model score alone strictly rejected)
   - Report Drafted and Submitted guards
   - Side-exits and terminal state immutability
"""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from sentinel_ai.evidence.hasher import (
    IntegrityError,
    compute_sha256,
    verify_integrity,
)
from sentinel_ai.evidence.importers import (
    EvidenceImportError,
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
from sentinel_ai.models import (
    EvidenceRef,
    Finding,
    FindingState,
)

# ==============================================================================
# 1. Hasher Tests
# ==============================================================================

def test_compute_sha256_bytes():
    data = b"Sentinel AI Evidence Payload"
    digest = compute_sha256(data=data)
    assert len(digest) == 64
    assert digest == "fd4f857412c913c0d48dbe8ae8037d30907358e52fd58c82ff0a089e22e873c2"


def test_compute_sha256_file(tmp_path: Path):
    test_file = tmp_path / "evidence_artifact.bin"
    test_file.write_bytes(b"Stored evidence content")
    expected = compute_sha256(data=b"Stored evidence content")

    file_digest = compute_sha256(path=test_file)
    assert file_digest == expected


def test_compute_sha256_argument_guards(tmp_path: Path):
    test_file = tmp_path / "dummy.bin"
    test_file.write_bytes(b"dummy")

    with pytest.raises(ValueError, match="Provide either data bytes or a file path"):
        compute_sha256()

    with pytest.raises(ValueError, match="not both"):
        compute_sha256(data=b"data", path=test_file)


def test_verify_integrity_success(tmp_path: Path):
    test_file = tmp_path / "good.bin"
    content = b"Authentic network dump"
    test_file.write_bytes(content)
    digest = compute_sha256(data=content)

    assert verify_integrity(test_file, digest) is True
    assert verify_integrity(test_file, digest.upper()) is True


def test_verify_integrity_tamper_detected(tmp_path: Path):
    test_file = tmp_path / "tampered.bin"
    test_file.write_bytes(b"Tampered network dump")

    with pytest.raises(IntegrityError, match="Integrity check failed"):
        verify_integrity(test_file, "0000000000000000000000000000000000000000000000000000000000000000")


# ==============================================================================
# 2. Importers Tests
# ==============================================================================

def test_detect_evidence_kind():
    # PNG
    png_data = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
    assert detect_evidence_kind(png_data) == "image"

    # JPEG
    jpeg_data = b"\xff\xd8\xff\xe0\x00\x10JFIF"
    assert detect_evidence_kind(jpeg_data) == "image"

    # GIF
    gif_data = b"GIF89a\x01\x00\x01\x00"
    assert detect_evidence_kind(gif_data) == "image"

    # WebP
    webp_data = b"RIFF\x1a\x00\x00\x00WEBPVP8 "
    assert detect_evidence_kind(webp_data) == "image"

    # HAR
    har_json = b'{\n  "log": {\n    "version": "1.2",\n    "entries": []\n  }\n}'
    assert detect_evidence_kind(har_json) == "har"

    # Burp XML
    burp_xml = b'<?xml version="1.0"?>\n<items burpVersion="2023.1.1">\n<item></item>\n</items>'
    assert detect_evidence_kind(burp_xml) == "burp_xml"

    # cURL
    curl_str = b"curl -X POST 'https://api.target.com/v1/auth' -H 'Accept: application/json'"
    assert detect_evidence_kind(curl_str) == "curl"

    # Raw HTTP
    http_raw = b"GET /admin/users HTTP/1.1\r\nHost: target.com\r\n\r\n"
    assert detect_evidence_kind(http_raw) == "http_raw"

    # Plain Text
    text_data = b"Notes from security analysis:\nDiscovered parameter reflection."
    assert detect_evidence_kind(text_data) == "text"


def test_import_har_valid():
    har_data = {
        "log": {
            "version": "1.2",
            "creator": {"name": "TestHar", "version": "1.0"},
            "entries": [
                {
                    "request": {
                        "method": "POST",
                        "url": "https://api.target.com/v1/telemetry",
                        "headers": [{"name": "Content-Type", "value": "application/json"}],
                        "postData": {"text": '{"action": "ping"}'},
                    },
                    "response": {
                        "status": 200,
                        "headers": [{"name": "Server", "value": "nginx"}],
                        "content": {"text": '{"status": "ok"}'},
                    },
                    "comment": "Reproduced telemetry response",
                }
            ],
        }
    }
    raw = json.dumps(har_data).encode("utf-8")
    result = import_evidence(raw, "session.har")

    assert result.kind == "har"
    assert len(result.entries) == 1
    entry = result.entries[0]
    assert entry.method == "POST"
    assert entry.url == "https://api.target.com/v1/telemetry"
    assert entry.status_code == 200
    assert entry.request_headers.get("Content-Type") == "application/json"
    assert entry.response_headers.get("Server") == "nginx"
    assert '{"status": "ok"}' in entry.response_body
    assert entry.comment == "Reproduced telemetry response"


def test_import_http_raw_pair():
    raw_http = (
        b"POST /api/v2/telemetry/tenant-42 HTTP/1.1\r\n"
        b"Host: api.target.com\r\n"
        b"Content-Type: application/json\r\n"
        b"\r\n"
        b'{"data": "query"}\r\n'
        b"--- RESPONSE ---\r\n"
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: application/json\r\n"
        b"\r\n"
        b'{"tenant": "tenant-42", "pii": "secret"}\r\n'
    )
    result = import_evidence(raw_http)
    assert result.kind == "http_raw"
    assert len(result.entries) == 1
    entry = result.entries[0]
    assert entry.method == "POST"
    assert entry.url == "/api/v2/telemetry/tenant-42"
    assert entry.request_headers.get("Host") == "api.target.com"
    assert entry.status_code == 200
    assert '{"tenant": "tenant-42", "pii": "secret"}' in entry.response_body


def test_import_burp_xml():
    req_b64 = base64.b64encode(b"GET /admin HTTP/1.1\r\nHost: app.target.com\r\n\r\n").decode("ascii")
    resp_b64 = base64.b64encode(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n").decode("ascii")

    burp_xml = f"""<?xml version="1.0"?>
    <items burpVersion="2023.12">
        <item>
            <url>https://app.target.com/admin</url>
            <host ip="10.0.0.1">app.target.com</host>
            <port>443</port>
            <protocol>https</protocol>
            <method>GET</method>
            <path>/admin</path>
            <status>403</status>
            <request base64="true">{req_b64}</request>
            <response base64="true">{resp_b64}</response>
            <comment>Negative baseline test</comment>
        </item>
    </items>
    """.encode()

    result = import_evidence(burp_xml)
    assert result.kind == "burp_xml"
    assert len(result.entries) == 1
    entry = result.entries[0]
    assert entry.url == "https://app.target.com/admin"
    assert entry.status_code == 403
    assert entry.method == "GET"
    assert "GET /admin HTTP/1.1" in entry.request_body
    assert "HTTP/1.1 403 Forbidden" in entry.response_body
    assert entry.comment == "Negative baseline test"


def test_import_curl_command():
    curl_cmd = (
        b"curl -X PUT https://api.target.com/v1/profile "
        b"-H 'Authorization: Bearer secret-token' "
        b"-H 'Content-Type: application/json' "
        b"-d '{\"email\": \"attacker@test.com\"}'"
    )
    result = import_evidence(curl_cmd)
    assert result.kind == "curl"
    assert len(result.entries) == 1
    entry = result.entries[0]
    assert entry.method == "PUT"
    assert entry.url == "https://api.target.com/v1/profile"
    assert entry.request_headers.get("Authorization") == "Bearer secret-token"
    assert 'attacker@test.com' in entry.request_body


def test_import_size_guard():
    huge_data = b"A" * (51 * 1024 * 1024)
    with pytest.raises(EvidenceImportError, match=r"exceeds.*byte limit"):
        import_evidence(huge_data)


# ==============================================================================
# 3. Redaction Engine Tests
# ==============================================================================

def test_redaction_engine_auth_and_bearer_tokens():
    engine = RedactionEngine()
    sample = (
        "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.e30.t-ID\n"
        "Authorization: Basic dXNlcjpwYXNzd29yZA==\n"
    )
    result = engine.redact(sample)
    assert "eyJhbGci" not in result.redacted_text
    assert "dXNlcjpwYXNzd29yZA==" not in result.redacted_text
    assert "[REDACTED:bearer_token]" in result.redacted_text
    assert "[REDACTED:basic_auth]" in result.redacted_text
    assert result.pattern_counts["bearer_token"] >= 1
    assert result.pattern_counts["basic_auth"] >= 1


def test_redaction_engine_session_cookies():
    engine = RedactionEngine()
    cookie_sample = (
        "Cookie: sessionid=abcdef1234567890; connect.sid=s%3Axyz987654; "
        "PHPSESSID=live_sess_112233; _csrf=csrf_secret_token_val\n"
    )
    result = engine.redact(cookie_sample)
    assert "abcdef1234567890" not in result.redacted_text
    assert "live_sess_112233" not in result.redacted_text
    assert "[REDACTED:session_cookie]" in result.redacted_text
    assert result.pattern_counts["session_cookie"] >= 3


def test_redaction_engine_api_keys_and_cloud_creds():
    engine = RedactionEngine()
    sample = (
        "AWS Key: AKIAIOSFODNN7EXAMPLE\n"
        "GCP Key: AIzaSyA1234567890abcdefghijklmnopqrstuv\n"
        "api_key = sec_live_998877665544332211\n"
    )
    result = engine.redact(sample)
    assert "AKIAIOSFODNN7EXAMPLE" not in result.redacted_text
    assert "AIzaSyA1234567890abcdefghijklmnopqrstuv" not in result.redacted_text
    assert "sec_live_998877665544332211" not in result.redacted_text
    assert "[REDACTED:aws_access_key]" in result.redacted_text
    assert "[REDACTED:gcp_api_key]" in result.redacted_text
    assert "[REDACTED:api_key]" in result.redacted_text


def test_redaction_engine_passwords_urls_and_json():
    engine = RedactionEngine()
    sample = (
        'postgres://admin:SuperSecretPass123@db.target.internal:5432/prod\n'
        '{"username": "alice", "password": "MySuperHardPassword!2024"}'
    )
    result = engine.redact(sample)
    assert "SuperSecretPass123" not in result.redacted_text
    assert "MySuperHardPassword!2024" not in result.redacted_text
    assert "[REDACTED:password]" in result.redacted_text


def test_redaction_engine_pii():
    engine = RedactionEngine()
    sample = (
        "Contact researcher at security.lead@acme-corp.com or support@partner.org.\n"
        "National ID / SSN is 000-12-3456.\n"
    )
    result = engine.redact(sample)
    assert "security.lead@acme-corp.com" not in result.redacted_text
    assert "000-12-3456" not in result.redacted_text
    assert "[REDACTED:email]" in result.redacted_text
    assert "[REDACTED:ssn]" in result.redacted_text


def test_redaction_engine_custom_pattern():
    import re
    engine = RedactionEngine()
    engine.add_pattern(
        RedactionPattern(
            name="internal_guid",
            regex=re.compile(r"CORP-GUID-[0-9A-Fa-f]{8}"),
            replacement="[REDACTED:CORP_GUID]",
        )
    )
    sample = "Internal system ref: CORP-GUID-A1B2C3D4"
    result = engine.redact(sample)
    assert "CORP-GUID-A1B2C3D4" not in result.redacted_text
    assert "[REDACTED:CORP_GUID]" in result.redacted_text


# ==============================================================================
# 4. Finding State Machine Tests
# ==============================================================================

def _make_candidate_finding() -> Finding:
    return Finding(
        project_id="proj-1",
        program_id="prog-1",
        asset_id="asset-1",
        title="BOLA in User Telemetry",
        state=FindingState.NEW,
        hypothesis="Altering ID parameter discloses other tenants' telemetry data.",
        evidence_refs=[
            EvidenceRef(evidence_id="ev-1", description="Raw HTTP response 200"),
        ],
    )


def test_state_machine_transition_new_to_candidate():
    finding = _make_candidate_finding()
    FindingStateMachine.transition(finding, FindingState.CANDIDATE)
    assert finding.state == FindingState.CANDIDATE


def test_state_machine_candidate_requires_evidence_and_hypothesis():
    # Missing evidence
    f1 = Finding(
        project_id="proj-1",
        program_id="prog-1",
        asset_id="asset-1",
        title="Incomplete Finding",
        state=FindingState.NEW,
        hypothesis="Some hypothesis",
        evidence_refs=[],
    )
    with pytest.raises(TransitionDeniedError, match="At least one evidence"):
        FindingStateMachine.transition(f1, FindingState.CANDIDATE)

    # Missing hypothesis
    f2 = Finding(
        project_id="proj-1",
        program_id="prog-1",
        asset_id="asset-1",
        title="Incomplete Finding",
        state=FindingState.NEW,
        hypothesis="",
        evidence_refs=[EvidenceRef(evidence_id="ev-1")],
    )
    with pytest.raises(TransitionDeniedError, match="labeled hypothesis is required"):
        FindingStateMachine.transition(f2, FindingState.CANDIDATE)


def test_state_machine_verified_guard_rejects_model_only():
    finding = _make_candidate_finding()
    FindingStateMachine.transition(finding, FindingState.CANDIDATE)
    FindingStateMachine.transition(finding, FindingState.INVESTIGATING)

    finding.reproduction_procedure = "1. Send request. 2. Observe 200."
    finding.expected_behavior = "HTTP 403 Forbidden"
    finding.actual_behavior = "HTTP 200 OK with tenant telemetry"
    finding.demonstrated_impact = "Unauthorized cross-tenant data disclosure"

    # Moving to Verified with is_model_only=True MUST BE DENIED
    with pytest.raises(TransitionDeniedError, match="model score alone cannot"):
        FindingStateMachine.transition(finding, FindingState.VERIFIED, is_model_only=True)

    # Moving with human approval (is_model_only=False) succeeds
    FindingStateMachine.transition(finding, FindingState.VERIFIED, is_model_only=False)
    assert finding.state == FindingState.VERIFIED
    assert finding.verification_status == "verified"


def test_state_machine_verified_guard_missing_checklist_items():
    finding = _make_candidate_finding()
    FindingStateMachine.transition(finding, FindingState.CANDIDATE)
    FindingStateMachine.transition(finding, FindingState.INVESTIGATING)

    # Missing repro steps, expected/actual behavior, and impact
    with pytest.raises(TransitionDeniedError, match="Reproduction steps are required"):
        FindingStateMachine.transition(finding, FindingState.VERIFIED, is_model_only=False)


def test_state_machine_report_drafted_requires_verified():
    finding = _make_candidate_finding()
    FindingStateMachine.transition(finding, FindingState.CANDIDATE)
    FindingStateMachine.transition(finding, FindingState.INVESTIGATING)

    # Cannot jump straight from INVESTIGATING to REPORT_DRAFTED
    with pytest.raises(TransitionDeniedError):
        FindingStateMachine.transition(finding, FindingState.REPORT_DRAFTED)


def test_state_machine_submitted_requires_manual_researcher():
    finding = _make_candidate_finding()
    FindingStateMachine.transition(finding, FindingState.CANDIDATE)
    FindingStateMachine.transition(finding, FindingState.INVESTIGATING)

    finding.reproduction_procedure = "Repro steps"
    finding.expected_behavior = "Expected"
    finding.actual_behavior = "Actual"
    finding.demonstrated_impact = "Impact"

    FindingStateMachine.transition(finding, FindingState.VERIFIED)
    FindingStateMachine.transition(finding, FindingState.REPORT_DRAFTED)

    # Automated transition to SUBMITTED without manual flag is rejected
    with pytest.raises(TransitionDeniedError, match="requires explicit researcher approval"):
        FindingStateMachine.transition(finding, FindingState.SUBMITTED, is_manual=False)

    # Researcher manual action succeeds
    FindingStateMachine.transition(finding, FindingState.SUBMITTED, is_manual=True)
    assert finding.state == FindingState.SUBMITTED


def test_state_machine_side_exit_and_terminal_immutability():
    finding = _make_candidate_finding()
    # Side exit from NEW to FALSE_POSITIVE
    FindingStateMachine.transition(
        finding,
        FindingState.FALSE_POSITIVE,
        reason="Third-party vendor telemetry endpoint intentionally public",
    )
    assert finding.state == FindingState.FALSE_POSITIVE

    # Attempting to move out of terminal state raises TransitionDeniedError
    with pytest.raises(TransitionDeniedError, match="terminal state"):
        FindingStateMachine.transition(finding, FindingState.CANDIDATE)

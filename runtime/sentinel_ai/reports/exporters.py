"""Report exporters for Markdown, JSON, and PDF formats."""

from __future__ import annotations

import json

from sentinel_ai.reports.models import Report


class ReportExportBlockedError(Exception):
    """Raised when export is attempted while report has blocking checker defects."""


def export_markdown(report: Report) -> str:
    """Format report as a standard GitHub-flavored vulnerability markdown report."""
    s = report.sections
    lines: list[str] = []

    lines.append(f"# {s.title}")
    lines.append("")
    lines.append(f"**Program:** {s.program_name}  ")
    lines.append(f"**Target Asset:** `{s.asset}`  ")
    lines.append(f"**Vulnerability Class:** {s.category}  ")
    lines.append(f"**Assessed Severity:** {str(s.severity).upper()}  ")
    if s.cvss_vector:
        lines.append(f"**CVSS v3.1:** `{s.cvss_vector}` ({s.cvss_score or 'N/A'})  ")
    lines.append("")

    lines.append("## 1. Summary")
    lines.append(s.summary)
    lines.append("")

    lines.append("## 2. Target Endpoint & Preconditions")
    lines.append(f"- **Endpoint:** `{s.endpoint}`")
    lines.append(f"- **Preconditions:** {s.preconditions}")
    lines.append("")

    lines.append("## 3. Step-by-Step Reproduction Procedure")
    for idx, step in enumerate(s.numbered_reproduction_steps, 1):
        lines.append(f"{idx}. {step}")
    lines.append("")

    lines.append("## 4. Expected vs. Actual Behavior")
    lines.append(f"**Expected:** {s.expected_behavior}  ")
    lines.append(f"**Actual:** {s.actual_behavior}  ")
    lines.append("")

    lines.append("## 5. Proof of Concept & Evidence")
    lines.append(s.proof_of_concept)
    if s.redacted_artifacts:
        lines.append("")
        lines.append("### Associated Redacted Artifacts:")
        for art in s.redacted_artifacts:
            lines.append(f"- `{art}`")
    lines.append("")

    lines.append("## 6. Demonstrated Impact & Severity Rationale")
    lines.append(f"**Impact:** {s.demonstrated_impact}  ")
    lines.append(f"**Rationale:** {s.severity_rationale}  ")
    lines.append("")

    lines.append("## 7. Root Cause Analysis")
    lines.append(s.root_cause)
    lines.append("")

    lines.append("## 8. Remediation Guidance")
    lines.append(s.remediation)
    lines.append("")

    if s.program_fields:
        lines.append("## 9. Program-Specific Details")
        for k, v in s.program_fields.items():
            lines.append(f"- **{k.replace('_', ' ').title()}:** {v}")
        lines.append("")

    lines.append("---")
    lines.append(f"*{s.ai_disclosure}*")

    return "\n".join(lines)


def export_json(report: Report) -> str:
    """Export report content and metadata as formatted JSON."""
    return json.dumps(report.model_dump(mode="json"), indent=2)


def _escape_pdf_text(text: str) -> str:
    """Escape parenthesis and backslashes for PDF literal strings."""
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def export_pdf(report: Report) -> bytes:
    """Generate a clean standard PDF-1.4 document without external binary dependencies.

    Implements ADR-001: Direct lightweight PDF stream emitter providing reliable,
    zero-dependency binary PDF output across Windows, macOS, and Linux.
    """
    s = report.sections
    lines_to_render = [
        "SENTINEL AI - VULNERABILITY DISCLOSURE REPORT",
        f"Title: {s.title}",
        f"Program: {s.program_name}",
        f"Asset: {s.asset}",
        f"Severity: {str(s.severity).upper()}",
        f"Category: {s.category}",
        "",
        "SUMMARY:",
        s.summary[:200] + ("..." if len(s.summary) > 200 else ""),
        "",
        "REPRODUCTION STEPS:",
    ]
    for idx, step in enumerate(s.numbered_reproduction_steps[:8], 1):
        lines_to_render.append(f"{idx}. {step[:90]}")

    lines_to_render.extend([
        "",
        "DEMONSTRATED IMPACT:",
        s.demonstrated_impact[:180],
        "",
        "REMEDIATION:",
        s.remediation[:180],
        "",
        "---",
        s.ai_disclosure,
    ])

    # Construct minimal PDF text stream
    stream_content_lines: list[str] = [
        "BT",
        "/F1 12 Tf",
        "50 750 Td",
        "16 TL",
    ]
    for idx, line in enumerate(lines_to_render):
        if idx == 0:
            stream_content_lines.append(f"({_escape_pdf_text(line)}) Tj")
        else:
            stream_content_lines.append(f"T* ({_escape_pdf_text(line)}) Tj")
    stream_content_lines.append("ET")

    stream_data = "\n".join(stream_content_lines).encode("latin-1", errors="replace")
    stream_len = len(stream_data)

    objects = [
        # 1: Catalog
        b"<< /Type /Catalog /Pages 2 0 R >>",
        # 2: Pages
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        # 3: Page
        (
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>"
        ),
        # 4: Stream Contents
        f"<< /Length {stream_len} >>\nstream\n".encode("latin-1") + stream_data + b"\nendstream",
        # 5: Font
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]

    # Assemble PDF with cross-reference table
    output = bytearray()
    output.extend(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")

    offsets = []
    for idx, obj in enumerate(objects, 1):
        offsets.append(len(output))
        output.extend(f"{idx} 0 obj\n".encode("latin-1"))
        output.extend(obj)
        output.extend(b"\nendobj\n")

    xref_offset = len(output)
    output.extend(b"xref\n")
    output.extend(f"0 {len(objects) + 1}\n".encode("latin-1"))
    output.extend(b"0000000000 65535 f \n")
    for off in offsets:
        output.extend(f"{off:010d} 00000 n \n".encode("latin-1"))

    output.extend(b"trailer\n")
    output.extend(f"<< /Size {len(objects) + 1} /Root 1 0 R >>\n".encode("latin-1"))
    output.extend(b"startxref\n")
    output.extend(f"{xref_offset}\n".encode("latin-1"))
    output.extend(b"%%EOF\n")

    return bytes(output)


def export_report(
    report: Report,
    export_format: str = "markdown",
    *,
    allow_override: bool = False,
    override_reason: str = "",
) -> str | bytes:
    """Export report in requested format, blocking on unresolved defects unless overridden."""
    if report.checker_result and report.checker_result.has_blocking and not allow_override:
        blocking_messages = "; ".join(
            d.message for d in report.checker_result.defects if d.severity == "blocking"
        )
        raise ReportExportBlockedError(
            f"Cannot export report due to blocking defects: {blocking_messages}. "
            "Resolve defects or provide an explicit researcher override reason."
        )

    if allow_override and override_reason:
        report.override_reason = override_reason

    fmt = export_format.lower().strip()
    if fmt in ("markdown", "md"):
        return export_markdown(report)
    if fmt == "json":
        return export_json(report)
    if fmt == "pdf":
        return export_pdf(report)

    msg = f"Unsupported export format '{export_format}'. Expected markdown, json, or pdf."
    raise ValueError(msg)

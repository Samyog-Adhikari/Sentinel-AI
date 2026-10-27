"use client";

import React, { useState, useMemo } from "react";
import type { Finding } from "@sentinel-ai/shared-schemas";

export interface ReportEditorProps {
  findings: Finding[];
}

interface ReportData {
  title: string;
  program_name: string;
  asset: string;
  category: string;
  severity: string;
  summary: string;
  endpoint: string;
  preconditions: string;
  reproduction_steps: string;
  expected_behavior: string;
  actual_behavior: string;
  proof_of_concept: string;
  demonstrated_impact: string;
  severity_rationale: string;
  remediation: string;
  meta_asset_type: string;
  impact_category: string;
  test_accounts: string;
  ai_disclosure: string;
}

export function ReportEditor({ findings }: ReportEditorProps) {
  const verifiedFinding = useMemo(() => {
    return findings.find((f) => f.state === "verified") || findings[0];
  }, [findings]);

  const [selectedTemplate, setSelectedTemplate] = useState<"meta_bug_bounty" | "universal">("meta_bug_bounty");
  const [allowOverride, setAllowOverride] = useState<boolean>(false);
  const [overrideReason, setOverrideReason] = useState<string>("");
  const [downloadNotice, setDownloadNotice] = useState<string>("");

  const [formData, setFormData] = useState<ReportData>({
    title: verifiedFinding?.title || "BOLA in User Telemetry Retrieval Endpoint",
    program_name: "Meta Bug Bounty Program",
    asset: "graph.facebook.com",
    category: verifiedFinding?.category || "CWE-639: Insecure Direct Object References",
    severity: verifiedFinding?.severity || "high",
    summary:
      verifiedFinding?.description ||
      "Endpoint /api/v2/telemetry/{user_id} fails to verify authorization header ownership against the path parameter.",
    endpoint: "https://graph.facebook.com/api/v2/telemetry/{user_id}",
    preconditions: "Attacker possesses valid session credentials for tenant account A.",
    reproduction_steps:
      "1. Log in as attacker account A (uid: 10001).\n2. Send GET request to /api/v2/telemetry/10002.\n3. Observe HTTP 200 OK returning customer telemetry of victim account B.",
    expected_behavior: "HTTP 403 Forbidden with insufficient permissions error.",
    actual_behavior: "HTTP 200 OK returning full PII telemetry JSON payload.",
    proof_of_concept: "Verified with evidence artifact ev-curl-req-001 in test sandbox.",
    demonstrated_impact: "Unauthorized direct access and extraction of sensitive customer telemetry.",
    severity_rationale: "Confidentiality breach on multi-tenant user identifiers without account link.",
    remediation: "Enforce ownership validation against the JWT subject claim in endpoint handler middleware.",
    meta_asset_type: "Instagram / Meta Graph API",
    impact_category: "Direct User Telemetry Disclosure (CWE-639)",
    test_accounts: "Test Account A (uid: 10001), Test Account B (uid: 10002)",
    ai_disclosure:
      "Report generated with assistance from Sentinel AI; independently verified and reviewed by human security researcher.",
  });

  // Deterministic Report Checker logic
  const checkerResults = useMemo(() => {
    const defects: { id: string; field: string; severity: "blocking" | "warning"; message: string }[] = [];

    if (!formData.title.trim()) {
      defects.push({ id: "RULE_REQ_SECTIONS", field: "Title", severity: "blocking", message: "Title is required." });
    }
    if (!formData.summary.trim()) defects.push({ id: "RULE_REQ_SECTIONS", field: "Summary", severity: "blocking", message: "Executive summary is required." });
    if (!formData.asset.trim()) defects.push({ id: "RULE_REQ_SECTIONS", field: "Asset", severity: "blocking", message: "Target asset is required." });
    if (!formData.expected_behavior.trim()) defects.push({ id: "RULE_REQ_SECTIONS", field: "Expected Behavior", severity: "blocking", message: "Expected behavior is required." });
    if (!formData.actual_behavior.trim()) defects.push({ id: "RULE_REQ_SECTIONS", field: "Actual Behavior", severity: "blocking", message: "Actual behavior is required." });
    if (!formData.demonstrated_impact.trim()) defects.push({ id: "RULE_REQ_SECTIONS", field: "Impact", severity: "blocking", message: "Demonstrated impact must be documented." });
    if (!formData.remediation.trim()) defects.push({ id: "RULE_REQ_SECTIONS", field: "Remediation", severity: "blocking", message: "Remediation guidance is required." });

    // Rule 2: Reproduction steps
    const stepLines = formData.reproduction_steps.split("\n").filter((l) => l.trim());
    if (stepLines.length === 0) {
      defects.push({ id: "RULE_NUMBERED_STEPS", field: "Reproduction", severity: "blocking", message: "Reproduction steps are missing." });
    } else if (stepLines.length < 2) {
      defects.push({ id: "RULE_NUMBERED_STEPS", field: "Reproduction", severity: "warning", message: "Procedure should contain at least 2 distinct numbered steps." });
    }

    // Rule 3: Secret detection
    const fullContent = Object.values(formData).join("\n");
    if (/(Bearer\s+)[A-Za-z0-9\-._~+/]+=*/i.test(fullContent)) {
      defects.push({ id: "RULE_NO_UNREDACTED_SECRETS", field: "Content", severity: "blocking", message: "Unredacted Bearer token detected. Replace with [REDACTED:bearer_token]." });
    }
    if (/(AKIA|ASIA)[0-9A-Z]{16}/.test(fullContent)) {
      defects.push({ id: "RULE_NO_UNREDACTED_SECRETS", field: "Content", severity: "blocking", message: "Unredacted AWS Key detected. Replace with [REDACTED:aws_access_key]." });
    }
    if (/(?:session_?id|connect\.sid)\s*=\s*[^\s;,]+/i.test(fullContent)) {
      defects.push({ id: "RULE_NO_UNREDACTED_SECRETS", field: "Content", severity: "blocking", message: "Unredacted session cookie detected. Replace with [REDACTED:session_cookie]." });
    }

    // Rule 4: Out of scope IPs
    if (/169\.254\.\d+\.\d+|localhost|127\.0\.0\.\d+/.test(formData.asset)) {
      defects.push({ id: "RULE_SCOPE_VALIDATION", field: "Asset", severity: "blocking", message: "Asset contains prohibited metadata or internal loopback IP." });
    }

    // Rule 5: Anti-Inflation
    if (formData.severity === "critical") {
      const imp = formData.demonstrated_impact.toLowerCase();
      if (!imp.includes("rce") && !imp.includes("remote code execution") && !imp.includes("takeover") && !imp.includes("database")) {
        defects.push({ id: "RULE_ANTI_INFLATION", field: "Severity", severity: "blocking", message: "Critical severity claimed without demonstrated RCE or full takeover." });
      }
    }

    // Rule 6: AI Disclosure
    if (!formData.ai_disclosure.includes("Sentinel AI")) {
      defects.push({ id: "RULE_AI_DISCLOSURE", field: "Disclosure", severity: "blocking", message: "Mandatory Sentinel AI disclosure statement is missing." });
    }

    // Rule 7: Meta program fields
    if (selectedTemplate === "meta_bug_bounty") {
      if (!formData.test_accounts.trim()) {
        defects.push({ id: "RULE_PROGRAM_FIELDS", field: "Test Accounts", severity: "blocking", message: "Meta requires dedicated test account credentials to be specified." });
      }
      if (!formData.impact_category.trim()) {
        defects.push({ id: "RULE_PROGRAM_FIELDS", field: "Impact Category", severity: "blocking", message: "Meta payout impact category tier must be selected." });
      }
    }

    const blocking = defects.filter((d) => d.severity === "blocking");
    const warnings = defects.filter((d) => d.severity === "warning");

    return {
      passed: blocking.length === 0,
      blocking,
      warnings,
      total: defects.length,
    };
  }, [formData, selectedTemplate]);

  // Export handlers
  const handleExport = (format: "markdown" | "json" | "pdf") => {
    if (!checkerResults.passed && !allowOverride) {
      alert("Export blocked: Resolve all blocking defects or enable Researcher Override.");
      return;
    }

    let fileContent = "";
    let mimeType = "text/plain";
    let extension = "txt";

    if (format === "markdown") {
      fileContent = `# ${formData.title}

**Program:** ${formData.program_name}  
**Asset:** \`${formData.asset}\`  
**Severity:** ${formData.severity.toUpperCase()}  
**Category:** ${formData.category}  

## 1. Summary
${formData.summary}

## 2. Target Endpoint & Preconditions
- **Endpoint:** \`${formData.endpoint}\`
- **Preconditions:** ${formData.preconditions}

## 3. Numbered Reproduction Steps
${formData.reproduction_steps}

## 4. Expected vs Actual Behavior
- **Expected:** ${formData.expected_behavior}
- **Actual:** ${formData.actual_behavior}

## 5. Proof of Concept & Evidence
${formData.proof_of_concept}

## 6. Demonstrated Impact & Severity Rationale
- **Impact:** ${formData.demonstrated_impact}
- **Rationale:** ${formData.severity_rationale}

## 7. Remediation Guidance
${formData.remediation}

${
  selectedTemplate === "meta_bug_bounty"
    ? `## 8. Meta Program Specifics
- **Asset Type:** ${formData.meta_asset_type}
- **Impact Category:** ${formData.impact_category}
- **Test Accounts:** ${formData.test_accounts}
`
    : ""
}
---
*${formData.ai_disclosure}*
`;
      mimeType = "text/markdown";
      extension = "md";
    } else if (format === "json") {
      fileContent = JSON.stringify(
        {
          template_id: selectedTemplate,
          report: formData,
          checker: checkerResults,
          override: allowOverride ? overrideReason : null,
          exported_at: new Date().toISOString(),
        },
        null,
        2
      );
      mimeType = "application/json";
      extension = "json";
    } else if (format === "pdf") {
      fileContent = `VULNERABILITY DISCLOSURE REPORT\nTitle: ${formData.title}\nProgram: ${formData.program_name}\nAsset: ${formData.asset}\nSeverity: ${formData.severity}\n\nSummary:\n${formData.summary}\n\nReproduction Steps:\n${formData.reproduction_steps}\n\nImpact:\n${formData.demonstrated_impact}\n\nRemediation:\n${formData.remediation}\n\n${formData.ai_disclosure}`;
      mimeType = "text/plain";
      extension = "pdf.txt";
    }

    const blob = new Blob([fileContent], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `report-${formData.asset.replace(/[^a-zA-Z0-9]/g, "-")}.${extension}`;
    link.click();
    URL.revokeObjectURL(url);

    setDownloadNotice(`Exported report as ${format.toUpperCase()} successfully.`);
    setTimeout(() => setDownloadNotice(""), 3500);
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "20px" }} id="report-editor-view">
      {/* Top Header */}
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", flexWrap: "wrap", gap: "12px" }}>
        <div>
          <h2 style={{ fontSize: "20px" }}>Universal Report Engine & Checker</h2>
          <p style={{ color: "var(--ink-muted)", fontSize: "14px" }}>
            Deterministic rule-based report checker and export hub (Markdown, JSON, PDF).
          </p>
        </div>

        {/* Template Selector & Action */}
        <div style={{ display: "flex", gap: "10px", alignItems: "center" }}>
          <select
            value={selectedTemplate}
            onChange={(e) => setSelectedTemplate(e.target.value as any)}
            className="btn"
            style={{ padding: "6px 12px", fontSize: "13px" }}
          >
            <option value="meta_bug_bounty">Meta Bug Bounty Template</option>
            <option value="universal">Universal 19-Section Template</option>
          </select>

          <button
            className="btn btn-secondary"
            onClick={() => handleExport("markdown")}
            id="btn-export-markdown"
          >
            Export Markdown
          </button>
          <button
            className="btn btn-secondary"
            onClick={() => handleExport("json")}
            id="btn-export-json"
          >
            Export JSON
          </button>
          <button
            className="btn btn-primary"
            onClick={() => handleExport("pdf")}
            id="btn-export-pdf"
          >
            Export PDF (ADR-001)
          </button>
        </div>
      </div>

      {downloadNotice && (
        <div style={{ padding: "8px 12px", background: "rgba(111, 176, 138, 0.15)", border: "1px solid var(--verified)", color: "var(--verified)", fontSize: "13px", borderRadius: "var(--radius)" }}>
          ✓ {downloadNotice}
        </div>
      )}

      {/* Main Grid: Left Editor (2fr) + Right Checker Audit (1fr) */}
      <div style={{ display: "grid", gridTemplateColumns: "2fr 1fr", gap: "20px" }}>
        {/* Editor Form */}
        <div style={{ display: "flex", flexDirection: "column", gap: "14px", background: "var(--paper)", padding: "18px", border: "1px solid var(--line)", borderRadius: "var(--radius)" }}>
          <div style={{ display: "grid", gridTemplateColumns: "3fr 1fr", gap: "12px" }}>
            <div>
              <label style={{ fontSize: "12px", fontWeight: 600, color: "var(--ink-muted)", display: "block", marginBottom: "4px" }}>
                Report Title
              </label>
              <input
                type="text"
                value={formData.title}
                onChange={(e) => setFormData({ ...formData, title: e.target.value })}
                id="report-input-title"
                style={{ width: "100%", padding: "8px 10px", background: "var(--raised)", border: "1px solid var(--line)", borderRadius: "var(--radius)", color: "var(--ink)", fontSize: "13px" }}
              />
            </div>
            <div>
              <label style={{ fontSize: "12px", fontWeight: 600, color: "var(--ink-muted)", display: "block", marginBottom: "4px" }}>
                Severity
              </label>
              <select
                value={formData.severity}
                onChange={(e) => setFormData({ ...formData, severity: e.target.value })}
                style={{ width: "100%", padding: "8px 10px", background: "var(--raised)", border: "1px solid var(--line)", borderRadius: "var(--radius)", color: "var(--ink)", fontSize: "13px" }}
              >
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
            </div>
          </div>

          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "12px" }}>
            <div>
              <label style={{ fontSize: "12px", fontWeight: 600, color: "var(--ink-muted)", display: "block", marginBottom: "4px" }}>
                Target Asset
              </label>
              <input
                type="text"
                value={formData.asset}
                onChange={(e) => setFormData({ ...formData, asset: e.target.value })}
                style={{ width: "100%", padding: "8px 10px", background: "var(--raised)", border: "1px solid var(--line)", borderRadius: "var(--radius)", color: "var(--ink)", fontSize: "13px" }}
              />
            </div>
            <div>
              <label style={{ fontSize: "12px", fontWeight: 600, color: "var(--ink-muted)", display: "block", marginBottom: "4px" }}>
                Category (CWE)
              </label>
              <input
                type="text"
                value={formData.category}
                onChange={(e) => setFormData({ ...formData, category: e.target.value })}
                style={{ width: "100%", padding: "8px 10px", background: "var(--raised)", border: "1px solid var(--line)", borderRadius: "var(--radius)", color: "var(--ink)", fontSize: "13px" }}
              />
            </div>
          </div>

          <div>
            <label style={{ fontSize: "12px", fontWeight: 600, color: "var(--ink-muted)", display: "block", marginBottom: "4px" }}>
              Executive Summary
            </label>
            <textarea
              rows={2}
              value={formData.summary}
              onChange={(e) => setFormData({ ...formData, summary: e.target.value })}
              style={{ width: "100%", padding: "8px 10px", background: "var(--raised)", border: "1px solid var(--line)", borderRadius: "var(--radius)", color: "var(--ink)", fontSize: "13px" }}
            />
          </div>

          <div>
            <label style={{ fontSize: "12px", fontWeight: 600, color: "var(--ink-muted)", display: "block", marginBottom: "4px" }}>
              Numbered Step-by-Step Reproduction Procedure
            </label>
            <textarea
              rows={3}
              value={formData.reproduction_steps}
              onChange={(e) => setFormData({ ...formData, reproduction_steps: e.target.value })}
              style={{ width: "100%", padding: "8px 10px", fontFamily: "var(--font-mono)", background: "var(--raised)", border: "1px solid var(--line)", borderRadius: "var(--radius)", color: "var(--ink)", fontSize: "12px" }}
            />
          </div>

          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "12px" }}>
            <div>
              <label style={{ fontSize: "12px", fontWeight: 600, color: "var(--ink-muted)", display: "block", marginBottom: "4px" }}>
                Expected Behavior
              </label>
              <input
                type="text"
                value={formData.expected_behavior}
                onChange={(e) => setFormData({ ...formData, expected_behavior: e.target.value })}
                style={{ width: "100%", padding: "8px 10px", background: "var(--raised)", border: "1px solid var(--line)", borderRadius: "var(--radius)", color: "var(--ink)", fontSize: "13px" }}
              />
            </div>
            <div>
              <label style={{ fontSize: "12px", fontWeight: 600, color: "var(--ink-muted)", display: "block", marginBottom: "4px" }}>
                Actual Behavior
              </label>
              <input
                type="text"
                value={formData.actual_behavior}
                onChange={(e) => setFormData({ ...formData, actual_behavior: e.target.value })}
                style={{ width: "100%", padding: "8px 10px", background: "var(--raised)", border: "1px solid var(--line)", borderRadius: "var(--radius)", color: "var(--ink)", fontSize: "13px" }}
              />
            </div>
          </div>

          <div>
            <label style={{ fontSize: "12px", fontWeight: 600, color: "var(--ink-muted)", display: "block", marginBottom: "4px" }}>
              Demonstrated Impact & Severity Rationale
            </label>
            <textarea
              rows={2}
              value={formData.demonstrated_impact}
              onChange={(e) => setFormData({ ...formData, demonstrated_impact: e.target.value })}
              style={{ width: "100%", padding: "8px 10px", background: "var(--raised)", border: "1px solid var(--line)", borderRadius: "var(--radius)", color: "var(--ink)", fontSize: "13px" }}
            />
          </div>

          <div>
            <label style={{ fontSize: "12px", fontWeight: 600, color: "var(--ink-muted)", display: "block", marginBottom: "4px" }}>
              Remediation Guidance
            </label>
            <input
              type="text"
              value={formData.remediation}
              onChange={(e) => setFormData({ ...formData, remediation: e.target.value })}
              style={{ width: "100%", padding: "8px 10px", background: "var(--raised)", border: "1px solid var(--line)", borderRadius: "var(--radius)", color: "var(--ink)", fontSize: "13px" }}
            />
          </div>

          {selectedTemplate === "meta_bug_bounty" && (
            <div style={{ background: "var(--surface)", padding: "12px", border: "1px solid var(--line)", borderRadius: "var(--radius)" }}>
              <div style={{ fontSize: "12px", fontWeight: 600, textTransform: "uppercase", color: "var(--accent)", marginBottom: "8px" }}>
                Meta Program-Specific Required Fields
              </div>
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "10px" }}>
                <div>
                  <label style={{ fontSize: "11px", color: "var(--ink-muted)", display: "block" }}>Test Accounts</label>
                  <input
                    type="text"
                    value={formData.test_accounts}
                    onChange={(e) => setFormData({ ...formData, test_accounts: e.target.value })}
                    style={{ width: "100%", padding: "6px 8px", background: "var(--paper)", border: "1px solid var(--line)", borderRadius: "var(--radius)", fontSize: "12px" }}
                  />
                </div>
                <div>
                  <label style={{ fontSize: "11px", color: "var(--ink-muted)", display: "block" }}>Impact Category</label>
                  <input
                    type="text"
                    value={formData.impact_category}
                    onChange={(e) => setFormData({ ...formData, impact_category: e.target.value })}
                    style={{ width: "100%", padding: "6px 8px", background: "var(--paper)", border: "1px solid var(--line)", borderRadius: "var(--radius)", fontSize: "12px" }}
                  />
                </div>
              </div>
            </div>
          )}

          <div>
            <label style={{ fontSize: "12px", fontWeight: 600, color: "var(--ink-muted)", display: "block", marginBottom: "4px" }}>
              Mandatory AI Transparency Disclosure
            </label>
            <input
              type="text"
              value={formData.ai_disclosure}
              onChange={(e) => setFormData({ ...formData, ai_disclosure: e.target.value })}
              style={{ width: "100%", padding: "8px 10px", background: "var(--raised)", border: "1px solid var(--line)", borderRadius: "var(--radius)", color: "var(--ink-muted)", fontSize: "12px" }}
            />
          </div>
        </div>

        {/* Right Checker Audit Panel */}
        <div style={{ display: "flex", flexDirection: "column", gap: "14px" }}>
          {/* Status Badge Card */}
          <div style={{ background: "var(--surface)", padding: "16px", border: "1px solid var(--line)", borderRadius: "var(--radius)" }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "8px" }}>
              <span style={{ fontSize: "12px", fontWeight: 600, textTransform: "uppercase", color: "var(--ink-muted)" }}>
                Deterministic Checker
              </span>
              {checkerResults.passed ? (
                <span className="badge badge-verified">✓ PASSED VERIFICATION</span>
              ) : (
                <span className="badge badge-danger">✗ {checkerResults.blocking.length} BLOCKING DEFECTS</span>
              )}
            </div>
            <p style={{ fontSize: "13px", color: "var(--ink-muted)" }}>
              Evaluates TRD § 11 validation rules including required fields, sequential steps, secret redaction, and scope integrity.
            </p>
          </div>

          {/* Defects List */}
          <div style={{ background: "var(--paper)", padding: "16px", border: "1px solid var(--line)", borderRadius: "var(--radius)", display: "flex", flexDirection: "column", gap: "10px" }}>
            <div style={{ fontSize: "13px", fontWeight: 600, color: "var(--ink)" }}>
              Identified Defects ({checkerResults.total})
            </div>

            {checkerResults.total === 0 ? (
              <div style={{ fontSize: "13px", color: "var(--verified)", fontStyle: "italic" }}>
                ✓ Clean report. Ready for submission.
              </div>
            ) : (
              checkerResults.blocking.concat(checkerResults.warnings).map((defect, idx) => (
                <div
                  key={idx}
                  style={{
                    padding: "8px 10px",
                    background: defect.severity === "blocking" ? "rgba(215, 122, 116, 0.1)" : "rgba(209, 162, 76, 0.1)",
                    border: `1px solid ${defect.severity === "blocking" ? "var(--danger)" : "var(--caution)"}`,
                    borderRadius: "var(--radius)",
                    fontSize: "12px",
                  }}
                >
                  <div style={{ display: "flex", justifyContent: "space-between", marginBottom: "2px" }}>
                    <span style={{ fontWeight: 600, color: defect.severity === "blocking" ? "var(--danger)" : "var(--caution)" }}>
                      {defect.id}
                    </span>
                    <span style={{ fontSize: "11px", textTransform: "uppercase" }}>
                      {defect.severity}
                    </span>
                  </div>
                  <div>{defect.message}</div>
                </div>
              ))
            )}
          </div>

          {/* Researcher Override Panel */}
          {!checkerResults.passed && (
            <div style={{ background: "var(--raised)", padding: "14px", border: "1px solid var(--line)", borderRadius: "var(--radius)", display: "flex", flexDirection: "column", gap: "8px" }}>
              <label style={{ display: "flex", alignItems: "center", gap: "8px", fontSize: "13px", fontWeight: 600, cursor: "pointer" }}>
                <input
                  type="checkbox"
                  checked={allowOverride}
                  onChange={(e) => setAllowOverride(e.target.checked)}
                />
                Researcher Override (Allow Export)
              </label>
              {allowOverride && (
                <input
                  type="text"
                  placeholder="Mandatory logged justification reason..."
                  value={overrideReason}
                  onChange={(e) => setOverrideReason(e.target.value)}
                  style={{ width: "100%", padding: "6px 8px", fontSize: "12px", background: "var(--paper)", border: "1px solid var(--line)", borderRadius: "var(--radius)" }}
                />
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

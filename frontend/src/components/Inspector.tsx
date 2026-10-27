"use client";

import React, { useState } from "react";
import type { Finding, FindingState } from "@sentinel-ai/shared-schemas";

interface InspectorProps {
  finding: Finding | null;
  onClose: () => void;
  onUpdateFinding?: (updated: Finding) => void;
}

export function Inspector({ finding, onClose, onUpdateFinding }: InspectorProps) {
  const [transitionError, setTransitionError] = useState<string>("");
  const [transitionSuccess, setTransitionSuccess] = useState<string>("");

  if (!finding) {
    return (
      <aside className="inspector-pane" id="finding-inspector">
        <h3 style={{ fontSize: "16px", color: "var(--ink-muted)", marginBottom: "8px" }}>
          Inspector
        </h3>
        <p style={{ fontSize: "14px", color: "var(--ink-muted)" }}>
          Select a finding to inspect its verification checklist, claims, and cited evidence.
        </p>
      </aside>
    );
  }

  // Verification checklist status
  const hasRepro = Boolean(finding.reproduction_procedure && finding.reproduction_procedure.trim());
  const hasExpected = Boolean(finding.expected_behavior && finding.expected_behavior.trim());
  const hasActual = Boolean(finding.actual_behavior && finding.actual_behavior.trim());
  const hasImpact = Boolean(finding.demonstrated_impact && finding.demonstrated_impact.trim());
  const hasEvidence = finding.evidence_refs.length > 0;
  const isChecklistComplete = hasRepro && hasExpected && hasActual && hasImpact && hasEvidence;

  const handleTransition = (targetState: FindingState, isModelOnly = false) => {
    setTransitionError("");
    setTransitionSuccess("");

    // Guard: Candidate
    if (targetState === "candidate") {
      if (!finding.hypothesis || finding.evidence_refs.length === 0) {
        setTransitionError("Candidate requires at least 1 evidence ref and a labeled hypothesis.");
        return;
      }
    }

    // Guard: Verified
    if (targetState === "verified") {
      if (isModelOnly) {
        setTransitionError("Anti-inflation rule: Model score alone cannot move finding to Verified. Human verification required.");
        return;
      }
      if (!isChecklistComplete) {
        setTransitionError("Cannot verify: Complete all checklist requirements (repro, expected/actual, impact, evidence).");
        return;
      }
    }

    // Guard: Report Drafted
    if (targetState === "report_drafted" && finding.state !== "verified") {
      setTransitionError("Finding must be Verified before drafting report.");
      return;
    }

    const updated: Finding = {
      ...finding,
      state: targetState,
      verification_status: targetState === "verified" ? "verified" : finding.verification_status,
      updated_at: new Date().toISOString(),
    };

    if (onUpdateFinding) {
      onUpdateFinding(updated);
    }
    setTransitionSuccess(`Successfully transitioned to ${targetState.replace("_", " ").toUpperCase()}`);
    setTimeout(() => setTransitionSuccess(""), 3000);
  };

  const getClaimTypeBadge = (type: string) => {
    switch (type) {
      case "fact":
        return <span className="badge badge-verified">FACT</span>;
      case "hypothesis":
        return <span className="badge badge-caution">HYPOTHESIS</span>;
      case "inference":
        return <span className="badge badge-muted">INFERENCE</span>;
      default:
        return <span className="badge badge-muted">{type.toUpperCase()}</span>;
    }
  };

  return (
    <aside className="inspector-pane" id="finding-inspector">
      {/* Title Bar */}
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", marginBottom: "16px" }}>
        <div>
          <span className="badge badge-muted" style={{ marginBottom: "6px" }}>
            {finding.category || "Vulnerability"}
          </span>
          <h3 style={{ fontSize: "18px", marginTop: "4px" }}>{finding.title}</h3>
          <span style={{ fontSize: "12px", fontFamily: "var(--font-mono)", color: "var(--ink-muted)" }}>
            {finding.id}
          </span>
        </div>
        <button className="btn" onClick={onClose} style={{ padding: "4px 8px" }} aria-label="Close inspector">
          ✕
        </button>
      </div>

      <div style={{ display: "flex", flexDirection: "column", gap: "16px", fontSize: "14px" }}>
        {/* State Machine Guard Panel */}
        <div style={{ padding: "12px", background: "var(--surface)", border: "1px solid var(--line)", borderRadius: "var(--radius)" }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "8px" }}>
            <span style={{ fontWeight: 600, color: "var(--ink-muted)", fontSize: "12px", textTransform: "uppercase" }}>
              Current Lifecycle State
            </span>
            <span className="badge badge-verified" style={{ textTransform: "uppercase" }}>
              {finding.state.replace("_", " ")}
            </span>
          </div>

          {/* Verification Checklist */}
          <div style={{ marginTop: "10px", fontSize: "12px" }}>
            <div style={{ fontWeight: 600, color: "var(--ink-muted)", marginBottom: "6px" }}>
              Epistemic Verification Checklist:
            </div>
            <div style={{ display: "flex", flexDirection: "column", gap: "4px" }}>
              <div style={{ display: "flex", alignItems: "center", gap: "6px", color: hasRepro ? "var(--verified)" : "var(--danger)" }}>
                <span>{hasRepro ? "✓" : "✗"}</span>
                <span>Reproduction procedure defined</span>
              </div>
              <div style={{ display: "flex", alignItems: "center", gap: "6px", color: hasExpected ? "var(--verified)" : "var(--danger)" }}>
                <span>{hasExpected ? "✓" : "✗"}</span>
                <span>Expected behavior specified</span>
              </div>
              <div style={{ display: "flex", alignItems: "center", gap: "6px", color: hasActual ? "var(--verified)" : "var(--danger)" }}>
                <span>{hasActual ? "✓" : "✗"}</span>
                <span>Actual behavior specified</span>
              </div>
              <div style={{ display: "flex", alignItems: "center", gap: "6px", color: hasImpact ? "var(--verified)" : "var(--danger)" }}>
                <span>{hasImpact ? "✓" : "✗"}</span>
                <span>Demonstrated impact documented</span>
              </div>
              <div style={{ display: "flex", alignItems: "center", gap: "6px", color: hasEvidence ? "var(--verified)" : "var(--danger)" }}>
                <span>{hasEvidence ? "✓" : "✗"}</span>
                <span>Evidence artifacts linked ({finding.evidence_refs.length})</span>
              </div>
            </div>
          </div>

          {/* Feedback messages */}
          {transitionError && (
            <div style={{ marginTop: "10px", padding: "8px", background: "rgba(215, 122, 116, 0.15)", border: "1px solid var(--danger)", color: "var(--danger)", fontSize: "12px", borderRadius: "var(--radius)" }}>
              {transitionError}
            </div>
          )}
          {transitionSuccess && (
            <div style={{ marginTop: "10px", padding: "8px", background: "rgba(111, 176, 138, 0.15)", border: "1px solid var(--verified)", color: "var(--verified)", fontSize: "12px", borderRadius: "var(--radius)" }}>
              {transitionSuccess}
            </div>
          )}

          {/* Transition Action Buttons */}
          <div style={{ marginTop: "12px", display: "flex", flexDirection: "column", gap: "6px" }}>
            {finding.state === "candidate" && (
              <button
                className="btn btn-primary"
                onClick={() => handleTransition("investigating")}
                id="btn-transition-investigating"
              >
                Promote to Investigating
              </button>
            )}

            {(finding.state === "investigating" || finding.state === "needs_evidence") && (
              <div style={{ display: "flex", gap: "6px" }}>
                <button
                  className="btn btn-primary"
                  style={{ flex: 1 }}
                  onClick={() => handleTransition("verified", false)}
                  id="btn-transition-verified"
                >
                  Verify Finding
                </button>
                <button
                  className="btn btn-secondary"
                  style={{ flex: 1 }}
                  onClick={() => handleTransition("needs_evidence")}
                  id="btn-transition-needs-evidence"
                >
                  Needs Evidence
                </button>
              </div>
            )}

            {finding.state === "verified" && (
              <button
                className="btn btn-primary"
                onClick={() => handleTransition("report_drafted")}
                id="btn-transition-report-drafted"
              >
                Promote to Report Drafted
              </button>
            )}

            {finding.state === "report_drafted" && (
              <button
                className="btn btn-primary"
                onClick={() => handleTransition("submitted")}
                id="btn-transition-submitted"
              >
                Submit Finding (Researcher Action)
              </button>
            )}

            {/* Side-exit actions */}
            <div style={{ display: "flex", gap: "6px", marginTop: "4px" }}>
              <button
                className="btn"
                style={{ flex: 1, fontSize: "11px", padding: "4px" }}
                onClick={() => handleTransition("false_positive")}
              >
                False Positive
              </button>
              <button
                className="btn"
                style={{ flex: 1, fontSize: "11px", padding: "4px" }}
                onClick={() => handleTransition("duplicate")}
              >
                Duplicate
              </button>
            </div>
          </div>
        </div>

        {/* Hypothesis */}
        <div>
          <div style={{ fontWeight: 600, color: "var(--ink-muted)", marginBottom: "4px" }}>
            Hypothesis
          </div>
          <p style={{ color: "var(--ink)", fontSize: "13px" }}>
            {finding.hypothesis || "No hypothesis recorded."}
          </p>
        </div>

        {/* Claims with Epistemic Labels and Evidence Links */}
        <div>
          <div style={{ fontWeight: 600, color: "var(--ink-muted)", marginBottom: "4px" }}>
            Epistemic Claims ({finding.claims.length})
          </div>
          {finding.claims.length === 0 ? (
            <div style={{ color: "var(--ink-muted)", fontStyle: "italic", fontSize: "13px" }}>
              No claims registered.
            </div>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: "8px" }}>
              {finding.claims.map((claim) => (
                <div
                  key={claim.claim_id}
                  style={{
                    padding: "8px 10px",
                    background: "var(--paper)",
                    border: "1px solid var(--line)",
                    borderRadius: "var(--radius)",
                    fontSize: "13px",
                  }}
                >
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "4px" }}>
                    {getClaimTypeBadge(claim.type)}
                    <span style={{ fontSize: "11px", fontFamily: "var(--font-mono)", color: "var(--ink-muted)" }}>
                      {claim.claim_id}
                    </span>
                  </div>
                  <div>{claim.statement}</div>
                  {claim.evidence_refs.length > 0 && (
                    <div style={{ marginTop: "6px", display: "flex", gap: "4px", flexWrap: "wrap" }}>
                      {claim.evidence_refs.map((ref, idx) => (
                        <span
                          key={idx}
                          style={{
                            fontSize: "11px",
                            fontFamily: "var(--font-mono)",
                            padding: "2px 6px",
                            background: "var(--surface)",
                            border: "1px solid var(--line)",
                            borderRadius: "var(--radius)",
                            color: "var(--accent)",
                          }}
                        >
                          🔗 {ref.evidence_id}
                        </span>
                      ))}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Evidence References */}
        <div>
          <div style={{ fontWeight: 600, color: "var(--ink-muted)", marginBottom: "4px" }}>
            Linked Evidence Artifacts ({finding.evidence_refs.length})
          </div>
          {finding.evidence_refs.length === 0 ? (
            <div style={{ color: "var(--ink-muted)", fontStyle: "italic", fontSize: "13px" }}>
              No evidence cited yet.
            </div>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: "6px" }}>
              {finding.evidence_refs.map((ref, idx) => (
                <div
                  key={idx}
                  style={{
                    padding: "6px 8px",
                    background: "var(--paper)",
                    border: "1px solid var(--line)",
                    borderRadius: "var(--radius)",
                    fontSize: "12px",
                  }}
                >
                  <div style={{ fontFamily: "var(--font-mono)", fontWeight: 600, color: "var(--accent)" }}>
                    {ref.evidence_id}
                  </div>
                  {ref.description && (
                    <div style={{ color: "var(--ink-muted)", marginTop: "2px" }}>
                      {ref.description}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </aside>
  );
}

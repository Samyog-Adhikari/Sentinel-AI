"use client";

import React from "react";
import type { Finding } from "@sentinel-ai/shared-schemas";

interface InspectorProps {
  finding: Finding | null;
  onClose: () => void;
}

export function Inspector({ finding, onClose }: InspectorProps) {
  if (!finding) {
    return (
      <aside className="inspector-pane" id="finding-inspector">
        <h3 style={{ fontSize: "16px", color: "var(--ink-muted)", marginBottom: "8px" }}>
          Inspector
        </h3>
        <p style={{ fontSize: "14px", color: "var(--ink-muted)" }}>
          Select a finding to inspect its verification status, claims, and cited evidence.
        </p>
      </aside>
    );
  }

  return (
    <aside className="inspector-pane" id="finding-inspector">
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", marginBottom: "16px" }}>
        <div>
          <span className="badge badge-muted" style={{ marginBottom: "6px" }}>
            {finding.category || "Vulnerability"}
          </span>
          <h3 style={{ fontSize: "18px", marginTop: "4px" }}>{finding.title}</h3>
        </div>
        <button className="btn" onClick={onClose} style={{ padding: "4px 8px" }} aria-label="Close inspector">
          ✕
        </button>
      </div>

      <div style={{ display: "flex", flexDirection: "column", gap: "16px", fontSize: "14px" }}>
        <div>
          <div style={{ fontWeight: 600, color: "var(--ink-muted)", marginBottom: "4px" }}>State Transition Guard</div>
          <div style={{ padding: "8px", background: "var(--surface)", border: "1px solid var(--line)", borderRadius: "var(--radius)" }}>
            <div>Current State: <strong>{finding.state}</strong></div>
            <div style={{ fontSize: "13px", color: "var(--ink-muted)", marginTop: "4px" }}>
              Verified status requires positive proof, negative baseline, and impact demonstration.
            </div>
          </div>
        </div>

        <div>
          <div style={{ fontWeight: 600, color: "var(--ink-muted)", marginBottom: "4px" }}>Hypothesis Claim</div>
          <p style={{ color: "var(--ink)" }}>{finding.hypothesis || "No hypothesis recorded."}</p>
        </div>

        <div>
          <div style={{ fontWeight: 600, color: "var(--ink-muted)", marginBottom: "4px" }}>Epistemic Claims ({finding.claims.length})</div>
          {finding.claims.length === 0 ? (
            <div style={{ color: "var(--ink-muted)", fontStyle: "italic" }}>No claims registered.</div>
          ) : (
            <ul style={{ paddingLeft: "16px", display: "flex", flexDirection: "column", gap: "8px" }}>
              {finding.claims.map((claim) => (
                <li key={claim.claim_id}>
                  <span className="badge badge-muted" style={{ textTransform: "uppercase", marginRight: "6px" }}>
                    {claim.type}
                  </span>
                  <span>{claim.statement}</span>
                </li>
              ))}
            </ul>
          )}
        </div>

        <div>
          <div style={{ fontWeight: 600, color: "var(--ink-muted)", marginBottom: "4px" }}>Evidence References ({finding.evidence_refs.length})</div>
          {finding.evidence_refs.length === 0 ? (
            <div style={{ color: "var(--ink-muted)", fontStyle: "italic" }}>No evidence cited yet.</div>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: "6px" }}>
              {finding.evidence_refs.map((ref, idx) => (
                <div
                  key={idx}
                  style={{
                    padding: "6px 8px",
                    background: "var(--paper)",
                    border: "1px solid var(--line)",
                    fontFamily: "var(--font-mono)",
                    fontSize: "12px",
                  }}
                >
                  {ref.evidence_id}
                </div>
              ))}
            </div>
          )}
        </div>

        <div style={{ marginTop: "12px", display: "flex", gap: "8px" }}>
          <button id="btn-verify-finding" className="btn btn-primary" style={{ flex: 1 }}>
            Run Verification Step
          </button>
        </div>
      </div>
    </aside>
  );
}

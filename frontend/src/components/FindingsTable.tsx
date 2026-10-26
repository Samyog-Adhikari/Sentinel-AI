"use client";

import React from "react";
import type { Finding } from "@sentinel-ai/shared-schemas";

interface FindingsTableProps {
  findings: Finding[];
  selectedFindingId: string | null;
  onSelectFinding: (finding: Finding) => void;
}

export function FindingsTable({ findings, selectedFindingId, onSelectFinding }: FindingsTableProps) {
  const getSeverityBadge = (severity?: string | null) => {
    switch (severity) {
      case "critical":
        return <span className="badge badge-danger">CRITICAL</span>;
      case "high":
        return <span className="badge badge-danger">HIGH</span>;
      case "medium":
        return <span className="badge badge-caution">MEDIUM</span>;
      case "low":
        return <span className="badge badge-muted">LOW</span>;
      default:
        return <span className="badge badge-muted">INFO</span>;
    }
  };

  const getStateBadge = (state: string) => {
    switch (state) {
      case "verified":
        return <span className="badge badge-verified">VERIFIED</span>;
      case "candidate":
        return <span className="badge badge-caution">CANDIDATE</span>;
      case "report_drafted":
        return <span className="badge badge-verified">REPORT DRAFTED</span>;
      default:
        return <span className="badge badge-muted">{state.toUpperCase()}</span>;
    }
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "16px" }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
        <div>
          <h2 style={{ fontSize: "20px" }}>Discovered Findings</h2>
          <p style={{ color: "var(--ink-muted)", fontSize: "14px" }}>
            Candidate vulnerabilities subject to mandatory epistemic verification
          </p>
        </div>
        <button id="btn-export-reports" className="btn">Export Draft Reports</button>
      </div>

      <table className="data-table" id="findings-data-table">
        <thead>
          <tr>
            <th style={{ width: "110px" }}>Severity</th>
            <th>Title</th>
            <th style={{ width: "140px" }}>Status</th>
            <th style={{ width: "100px" }}>Evidence</th>
            <th style={{ width: "100px" }}>Claims</th>
          </tr>
        </thead>
        <tbody>
          {findings.map((f) => {
            const isSelected = selectedFindingId === f.id;
            return (
              <tr
                key={f.id}
                id={`finding-row-${f.id}`}
                onClick={() => onSelectFinding(f)}
                style={{
                  cursor: "pointer",
                  backgroundColor: isSelected ? "var(--surface)" : undefined,
                }}
              >
                <td>{getSeverityBadge(f.severity)}</td>
                <td style={{ fontWeight: 500 }}>{f.title}</td>
                <td>{getStateBadge(f.state)}</td>
                <td style={{ fontFamily: "var(--font-mono)", fontSize: "13px" }}>
                  {f.evidence_refs.length} refs
                </td>
                <td style={{ fontFamily: "var(--font-mono)", fontSize: "13px" }}>
                  {f.claims.length} claims
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

"use client";

import React, { useState, useMemo } from "react";
import type { Finding } from "@sentinel-ai/shared-schemas";

interface FindingsTableProps {
  findings: Finding[];
  selectedFindingId: string | null;
  onSelectFinding: (finding: Finding) => void;
  onAddFinding?: () => void;
}

const STATE_FILTERS = [
  { id: "all", label: "All Findings" },
  { id: "candidate", label: "Candidate" },
  { id: "investigating", label: "Investigating" },
  { id: "needs_evidence", label: "Needs Evidence" },
  { id: "verified", label: "Verified" },
  { id: "report_drafted", label: "Report Drafted" },
  { id: "submitted", label: "Submitted" },
  { id: "false_positive", label: "False Positive" },
];

export function FindingsTable({
  findings,
  selectedFindingId,
  onSelectFinding,
  onAddFinding,
}: FindingsTableProps) {
  const [searchQuery, setSearchQuery] = useState("");
  const [activeFilter, setActiveFilter] = useState("all");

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
      case "submitted":
        return <span className="badge badge-verified">SUBMITTED</span>;
      case "investigating":
        return <span className="badge badge-muted">INVESTIGATING</span>;
      case "needs_evidence":
        return <span className="badge badge-caution">NEEDS EVIDENCE</span>;
      case "false_positive":
        return <span className="badge badge-danger">FALSE POSITIVE</span>;
      default:
        return <span className="badge badge-muted">{state.replace("_", " ").toUpperCase()}</span>;
    }
  };

  const filteredFindings = useMemo(() => {
    return findings.filter((f) => {
      if (activeFilter !== "all" && f.state !== activeFilter) {
        return false;
      }
      if (searchQuery.trim()) {
        const q = searchQuery.toLowerCase();
        const matchesTitle = f.title.toLowerCase().includes(q);
        const matchesCategory = (f.category || "").toLowerCase().includes(q);
        const matchesHypothesis = (f.hypothesis || "").toLowerCase().includes(q);
        const matchesId = f.id.toLowerCase().includes(q);
        if (!matchesTitle && !matchesCategory && !matchesHypothesis && !matchesId) {
          return false;
        }
      }
      return true;
    });
  }, [findings, activeFilter, searchQuery]);

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "20px" }}>
      {/* Title & Actions Bar */}
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "12px" }}>
        <div>
          <h2 style={{ fontSize: "20px", fontWeight: 600 }}>Vulnerability Findings</h2>
          <p style={{ color: "var(--ink-muted)", fontSize: "14px", marginTop: "2px" }}>
            Discovered candidate vulnerabilities with mandatory epistemic verification
          </p>
        </div>
        <div style={{ display: "flex", gap: "8px" }}>
          {onAddFinding && (
            <button id="btn-add-finding" onClick={onAddFinding} className="primary">
              <span>+</span>
              <span>New Finding</span>
            </button>
          )}
        </div>
      </div>

      {findings.length === 0 ? (
        <div className="empty-state">
          <div className="empty-state-icon">🛡</div>
          <h3 style={{ fontSize: "16px", marginBottom: "6px" }}>No Vulnerabilities Recorded Yet</h3>
          <p style={{ color: "var(--ink-muted)", fontSize: "13px", maxWidth: "420px", marginBottom: "20px" }}>
            Execute automated reconnaissance in Tools & MCP Gateway, import evidence traces in Evidence Vault, or manually document a candidate finding.
          </p>
          {onAddFinding && (
            <button onClick={onAddFinding} className="primary">
              Record First Finding
            </button>
          )}
        </div>
      ) : (
        <>
          {/* Filter and search bar */}
          <div style={{ display: "flex", gap: "12px", alignItems: "center", flexWrap: "wrap" }}>
            <input
              type="text"
              placeholder="Filter findings by title, CWE, ID..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              id="input-findings-search"
              style={{
                flex: "1 1 240px",
                padding: "8px 12px",
                fontSize: "13px",
              }}
            />

            <div style={{ display: "flex", gap: "6px", flexWrap: "wrap" }}>
              {STATE_FILTERS.map((filter) => {
                const count =
                  filter.id === "all"
                    ? findings.length
                    : findings.filter((f) => f.state === filter.id).length;
                const isActive = activeFilter === filter.id;
                return (
                  <button
                    key={filter.id}
                    onClick={() => setActiveFilter(filter.id)}
                    style={{
                      padding: "5px 10px",
                      fontSize: "12px",
                      background: isActive ? "var(--surface)" : "transparent",
                      borderColor: isActive ? "var(--accent)" : "var(--line)",
                      fontWeight: isActive ? 600 : 400,
                      color: isActive ? "var(--ink)" : "var(--ink-muted)",
                    }}
                  >
                    {filter.label} <span style={{ color: "var(--ink-faint)", fontSize: "11px" }}>({count})</span>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Findings Data Table */}
          <table className="data-table" id="findings-data-table">
            <thead>
              <tr>
                <th style={{ width: "110px" }}>Severity</th>
                <th>Vulnerability Title</th>
                <th style={{ width: "150px" }}>Status</th>
                <th style={{ width: "120px" }}>Evidence</th>
                <th style={{ width: "120px" }}>Claims</th>
              </tr>
            </thead>
            <tbody>
              {filteredFindings.length === 0 ? (
                <tr>
                  <td colSpan={5} style={{ textAlign: "center", padding: "40px", color: "var(--ink-muted)" }}>
                    No findings match the current search or status filter.
                  </td>
                </tr>
              ) : (
                filteredFindings.map((f) => {
                  const isSelected = selectedFindingId === f.id;
                  return (
                    <tr
                      key={f.id}
                      id={`finding-row-${f.id}`}
                      onClick={() => onSelectFinding(f)}
                      style={{
                        backgroundColor: isSelected ? "var(--surface)" : undefined,
                      }}
                    >
                      <td>{getSeverityBadge(f.severity)}</td>
                      <td>
                        <div style={{ fontWeight: 500, color: "var(--ink)" }}>{f.title}</div>
                        <div style={{ fontSize: "12px", color: "var(--ink-faint)", fontFamily: "var(--font-mono)", marginTop: "2px" }}>
                          {f.id} • {f.category || "General"}
                        </div>
                      </td>
                      <td>{getStateBadge(f.state)}</td>
                      <td style={{ fontFamily: "var(--font-mono)", fontSize: "12px", color: "var(--ink-muted)" }}>
                        {f.evidence_refs.length} {f.evidence_refs.length === 1 ? "ref" : "refs"}
                      </td>
                      <td style={{ fontFamily: "var(--font-mono)", fontSize: "12px", color: "var(--ink-muted)" }}>
                        {f.claims.length} {f.claims.length === 1 ? "claim" : "claims"}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </>
      )}
    </div>
  );
}

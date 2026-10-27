"use client";

import React, { useState } from "react";
import type { Finding } from "@sentinel-ai/shared-schemas";
import { Navigation } from "@/components/Navigation";
import { Header } from "@/components/Header";
import { FindingsTable } from "@/components/FindingsTable";
import { Inspector } from "@/components/Inspector";
import { ProgramScopeView } from "@/components/ProgramScopeView";
import { EvidenceLab } from "@/components/EvidenceLab";
import { ReportEditor } from "@/components/ReportEditor";
import { IntegrationsView } from "@/components/IntegrationsView";

export default function Home() {
  const [currentTab, setCurrentTab] = useState("findings");
  // Clean real state: starts empty, no mock/seeded findings
  const [findings, setFindings] = useState<Finding[]>([]);
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null);

  // New Finding Modal State
  const [isCreatingFinding, setIsCreatingFinding] = useState(false);
  const [newTitle, setNewTitle] = useState("");
  const [newCategory, setNewCategory] = useState("CWE-639");
  const [newSeverity, setNewSeverity] = useState<"critical" | "high" | "medium" | "low">("high");
  const [newDescription, setNewDescription] = useState("");
  const [newHypothesis, setNewHypothesis] = useState("");

  const handleUpdateFinding = (updated: Finding) => {
    setFindings((prev) => prev.map((f) => (f.id === updated.id ? updated : f)));
    setSelectedFinding(updated);
  };

  const handleSaveNewFinding = (e: React.FormEvent) => {
    e.preventDefault();
    if (!newTitle.trim()) return;

    const newId = `fnd-${Date.now().toString(36)}`;
    const createdFinding: Finding = {
      id: newId,
      project_id: "proj-active",
      program_id: "prog-active",
      asset_id: "asset-primary",
      category: newCategory,
      title: newTitle.trim(),
      description: newDescription.trim() || "No detailed description provided.",
      source: "researcher:manual",
      hypothesis: newHypothesis.trim() || "Observed unexpected behavior in target endpoint.",
      evidence_refs: [],
      claims: [
        {
          claim_id: `clm-${Date.now().toString(36)}`,
          type: "hypothesis",
          statement: newHypothesis.trim() || "Vulnerability behavior observed by researcher.",
          evidence_refs: [],
        },
      ],
      reproduction_procedure: "",
      expected_behavior: "",
      actual_behavior: "",
      demonstrated_impact: "",
      severity: newSeverity,
      severity_rationale: "Assessed based on initial endpoint behavior and data sensitivity.",
      confidence: "medium",
      verification_status: "untested",
      duplicate_check_status: "unique",
      remediation: "",
      related_investigations: [],
      report_history: [],
      triage_outcome: "",
      state: "candidate",
      created_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
    };

    setFindings((prev) => [createdFinding, ...prev]);
    setSelectedFinding(createdFinding);
    setIsCreatingFinding(false);

    // Reset form
    setNewTitle("");
    setNewDescription("");
    setNewHypothesis("");
  };

  return (
    <div className="app-container">
      <Navigation currentTab={currentTab} onTabChange={setCurrentTab} />

      <main className="main-content" id="main-content-region">
        <Header
          programName="Active Research Session"
          targetCount={findings.length}
          budgetRemaining={10.0}
        />

        <div className="workspace-area">
          <div className="work-area">
            {currentTab === "findings" && (
              <FindingsTable
                findings={findings}
                selectedFindingId={selectedFinding?.id ?? null}
                onSelectFinding={setSelectedFinding}
                onAddFinding={() => setIsCreatingFinding(true)}
              />
            )}

            {currentTab === "overview" && <ProgramScopeView />}

            {currentTab === "evidence" && <EvidenceLab />}

            {currentTab === "tools" && <IntegrationsView />}

            {currentTab === "reports" && <ReportEditor findings={findings} />}

            {currentTab !== "findings" &&
              currentTab !== "overview" &&
              currentTab !== "evidence" &&
              currentTab !== "reports" &&
              currentTab !== "tools" && (
                <div className="empty-state">
                  <div className="empty-state-icon">⚡</div>
                  <h3 style={{ fontSize: "16px", marginBottom: "6px" }}>{currentTab.toUpperCase()} Module</h3>
                  <p style={{ color: "var(--ink-muted)", fontSize: "13px" }}>
                    Connected to Sentinel AI local Python runtime.
                  </p>
                </div>
              )}
          </div>

          {selectedFinding && (
            <Inspector
              finding={selectedFinding}
              onClose={() => setSelectedFinding(null)}
              onUpdateFinding={handleUpdateFinding}
            />
          )}
        </div>
      </main>

      {/* New Finding Modal */}
      {isCreatingFinding && (
        <div
          style={{
            position: "fixed",
            top: 0,
            left: 0,
            right: 0,
            bottom: 0,
            background: "rgba(0, 0, 0, 0.75)",
            backdropFilter: "blur(4px)",
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            zIndex: 1000,
            padding: "20px",
          }}
        >
          <div
            style={{
              background: "var(--raised)",
              border: "1px solid var(--line-strong)",
              borderRadius: "var(--radius-lg)",
              padding: "24px",
              width: "100%",
              maxWidth: "540px",
              boxShadow: "var(--shadow-md)",
            }}
          >
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "16px" }}>
              <h3 style={{ fontSize: "16px", fontWeight: 600 }}>Record Candidate Finding</h3>
              <button
                onClick={() => setIsCreatingFinding(false)}
                style={{ background: "transparent", border: "none", color: "var(--ink-muted)", fontSize: "18px" }}
              >
                ✕
              </button>
            </div>

            <form onSubmit={handleSaveNewFinding} style={{ display: "flex", flexDirection: "column", gap: "14px" }}>
              <div>
                <label style={{ fontSize: "12px", color: "var(--ink-muted)", display: "block", marginBottom: "4px" }}>
                  Finding Title *
                </label>
                <input
                  type="text"
                  required
                  placeholder="e.g. Broken Object Level Authorization on /api/user/{id}"
                  value={newTitle}
                  onChange={(e) => setNewTitle(e.target.value)}
                  style={{ width: "100%" }}
                />
              </div>

              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "12px" }}>
                <div>
                  <label style={{ fontSize: "12px", color: "var(--ink-muted)", display: "block", marginBottom: "4px" }}>
                    Category / CWE
                  </label>
                  <select
                    value={newCategory}
                    onChange={(e) => setNewCategory(e.target.value)}
                    style={{ width: "100%" }}
                  >
                    <option value="CWE-639">CWE-639: IDOR / BOLA</option>
                    <option value="CWE-79">CWE-79: Cross-Site Scripting</option>
                    <option value="CWE-89">CWE-89: SQL Injection</option>
                    <option value="CWE-918">CWE-918: SSRF</option>
                    <option value="CWE-287">CWE-287: Improper Authentication</option>
                    <option value="CWE-862">CWE-862: Missing Authorization</option>
                    <option value="CWE-200">CWE-200: Information Exposure</option>
                  </select>
                </div>

                <div>
                  <label style={{ fontSize: "12px", color: "var(--ink-muted)", display: "block", marginBottom: "4px" }}>
                    Initial Severity
                  </label>
                  <select
                    value={newSeverity}
                    onChange={(e) => setNewSeverity(e.target.value as any)}
                    style={{ width: "100%" }}
                  >
                    <option value="critical">Critical</option>
                    <option value="high">High</option>
                    <option value="medium">Medium</option>
                    <option value="low">Low</option>
                  </select>
                </div>
              </div>

              <div>
                <label style={{ fontSize: "12px", color: "var(--ink-muted)", display: "block", marginBottom: "4px" }}>
                  Hypothesis / Epistemic Claim
                </label>
                <input
                  type="text"
                  placeholder="What makes you suspect this is a vulnerability?"
                  value={newHypothesis}
                  onChange={(e) => setNewHypothesis(e.target.value)}
                  style={{ width: "100%" }}
                />
              </div>

              <div>
                <label style={{ fontSize: "12px", color: "var(--ink-muted)", display: "block", marginBottom: "4px" }}>
                  Description & Context
                </label>
                <textarea
                  rows={3}
                  placeholder="Observed behavior, targeted endpoint, or context..."
                  value={newDescription}
                  onChange={(e) => setNewDescription(e.target.value)}
                  style={{ width: "100%", resize: "vertical" }}
                />
              </div>

              <div style={{ display: "flex", justifyContent: "flex-end", gap: "10px", marginTop: "8px" }}>
                <button type="button" onClick={() => setIsCreatingFinding(false)}>
                  Cancel
                </button>
                <button type="submit" className="primary">
                  Save Finding
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}

"use client";

import React, { useState } from "react";
import type { Finding } from "@sentinel-ai/shared-schemas";
import { Navigation } from "@/components/Navigation";
import { Header } from "@/components/Header";
import { FindingsTable } from "@/components/FindingsTable";
import { Inspector } from "@/components/Inspector";
import { ProgramScopeView } from "@/components/ProgramScopeView";

const INITIAL_FINDINGS: Finding[] = [
  {
    id: "fnd-01a179-001",
    project_id: "proj-001",
    program_id: "prog-acme",
    asset_id: "asset-api-gateway",
    category: "CWE-639",
    title: "BOLA / IDOR in user telemetry retrieval endpoint",
    description: "Endpoint /api/v2/telemetry/{user_id} does not verify authorization header matches path param.",
    source: "tool_run:nuclei",
    hypothesis: "Changing user_id in the URL path leaks arbitrary customer telemetry.",
    evidence_refs: [
      { evidence_id: "ev-curl-req-001", description: "Raw HTTP request showing 200 OK for tenant B" },
    ],
    claims: [
      {
        claim_id: "clm-1",
        type: "fact",
        statement: "Endpoint returned 200 OK with customer telemetry JSON for tenant B",
        evidence_refs: [{ evidence_id: "ev-curl-req-001" }],
      },
      {
        claim_id: "clm-2",
        type: "hypothesis",
        statement: "The service lacks object-level authorization middleware on /api/v2/telemetry/*",
        evidence_refs: [],
      },
    ],
    reproduction_procedure: "1. Log in as user A. 2. Request GET /api/v2/telemetry/{tenant_b_id}.",
    expected_behavior: "HTTP 403 Forbidden with insufficient permissions.",
    actual_behavior: "HTTP 200 OK with full PII JSON response.",
    demonstrated_impact: "Access to private telemetry and tenant account identifiers.",
    severity: "high",
    severity_rationale: "Direct read of multi-tenant sensitive data without authentication bound to owner.",
    confidence: "high",
    verification_status: "verified",
    duplicate_check_status: "unique",
    remediation: "Enforce ownership validation against the JWT sub claim in the endpoint handler.",
    related_investigations: [],
    report_history: [],
    triage_outcome: "",
    state: "verified",
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  },
  {
    id: "fnd-01a179-002",
    project_id: "proj-001",
    program_id: "prog-acme",
    asset_id: "asset-auth-service",
    category: "CWE-79",
    title: "Reflected parameter in OAuth error state response",
    description: "The redirect_uri error page echoes the unvalidated state parameter into the script tag.",
    source: "agent:analyze",
    hypothesis: "Injecting script breakout into state parameter executes JavaScript on victim origin.",
    evidence_refs: [],
    claims: [
      {
        claim_id: "clm-3",
        type: "hypothesis",
        statement: "State parameter appears inside unquoted HTML attribute without escaping",
        evidence_refs: [],
      },
    ],
    reproduction_procedure: "",
    expected_behavior: "",
    actual_behavior: "",
    demonstrated_impact: "",
    severity: "medium",
    severity_rationale: "",
    confidence: "medium",
    verification_status: "pending_negative_test",
    duplicate_check_status: "unique",
    remediation: "",
    related_investigations: [],
    report_history: [],
    triage_outcome: "",
    state: "candidate",
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  },
];

export default function Home() {
  const [currentTab, setCurrentTab] = useState("findings");
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(INITIAL_FINDINGS[0]);

  return (
    <div className="app-container">
      <Navigation currentTab={currentTab} onTabChange={setCurrentTab} />

      <main className="main-content" id="main-content-region">
        <Header
          programName="Acme Security Research Project"
          targetCount={14}
          budgetRemaining={9.62}
        />

        <div className="workspace-area">
          <div className="work-area">
            {currentTab === "findings" && (
              <FindingsTable
                findings={INITIAL_FINDINGS}
                selectedFindingId={selectedFinding?.id ?? null}
                onSelectFinding={setSelectedFinding}
              />
            )}

            {currentTab === "overview" && <ProgramScopeView />}

            {currentTab !== "findings" && currentTab !== "overview" && (
              <div>
                <h2 style={{ marginBottom: "8px" }}>{currentTab.toUpperCase()}</h2>
                <p style={{ color: "var(--ink-muted)" }}>
                  Module connected to Sentinel AI local Python runtime.
                </p>
              </div>
            )}
          </div>

          <Inspector
            finding={selectedFinding}
            onClose={() => setSelectedFinding(null)}
          />
        </div>
      </main>
    </div>
  );
}

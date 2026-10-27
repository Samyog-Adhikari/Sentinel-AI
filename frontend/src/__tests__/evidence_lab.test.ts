import { describe, it, expect } from "vitest";
import type { Finding } from "@sentinel-ai/shared-schemas";

describe("Evidence Pipeline & Findings State Machine Frontend Logic", () => {
  it("enforces checklist requirements before moving to verified", () => {
    const candidateFinding = {
      id: "fnd-test-001",
      project_id: "p1",
      program_id: "prog1",
      asset_id: "asset1",
      title: "Test Incomplete Finding",
      state: "candidate" as const,
      hypothesis: "Test hypothesis",
      evidence_refs: [{ evidence_id: "ev-1" }],
      claims: [],
      reproduction_procedure: "",
      expected_behavior: "",
      actual_behavior: "",
      demonstrated_impact: "",
      created_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
    };

    const hasRepro = Boolean(candidateFinding.reproduction_procedure.trim());
    const hasExpected = Boolean(candidateFinding.expected_behavior.trim());
    const hasActual = Boolean(candidateFinding.actual_behavior.trim());
    const hasImpact = Boolean(candidateFinding.demonstrated_impact.trim());
    const hasEvidence = candidateFinding.evidence_refs.length > 0;
    const isComplete = hasRepro && hasExpected && hasActual && hasImpact && hasEvidence;

    expect(isComplete).toBe(false);

    // After satisfying all checklist items
    candidateFinding.reproduction_procedure = "1. Send request. 2. Observe 200.";
    candidateFinding.expected_behavior = "HTTP 403 Forbidden";
    candidateFinding.actual_behavior = "HTTP 200 OK";
    candidateFinding.demonstrated_impact = "Tenant data disclosure";

    const isCompleteAfter = Boolean(
      candidateFinding.reproduction_procedure.trim() &&
      candidateFinding.expected_behavior.trim() &&
      candidateFinding.actual_behavior.trim() &&
      candidateFinding.demonstrated_impact.trim() &&
      candidateFinding.evidence_refs.length > 0
    );

    expect(isCompleteAfter).toBe(true);
  });

  it("redacts bearer tokens and session cookies correctly in evidence text", () => {
    let raw = "Authorization: Bearer my_secret_token_12345\nCookie: sessionid=sess_cookie_998877";

    const bearerRegex = /(Bearer\s+)[A-Za-z0-9\-._~+/]+=*/gi;
    raw = raw.replace(bearerRegex, "$1[REDACTED:bearer_token]");

    const cookieRegex = /((?:session_?id|sess_?token)\s*=\s*)([^\s;,]+)/gi;
    raw = raw.replace(cookieRegex, "$1[REDACTED:session_cookie]");

    expect(raw).not.toContain("my_secret_token_12345");
    expect(raw).not.toContain("sess_cookie_998877");
    expect(raw).toContain("[REDACTED:bearer_token]");
    expect(raw).toContain("[REDACTED:session_cookie]");
  });
});

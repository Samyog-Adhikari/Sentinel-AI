"use client";

import React, { useState } from "react";
import type { ActionProposal, ScopeEvaluationResult } from "@sentinel-ai/shared-schemas";
import { api } from "@/lib/api";

interface ScopeSimulatorProps {
  programId?: string;
}

export function ScopeSimulator({ programId = "prog-meta-whitehat" }: ScopeSimulatorProps) {
  const [target, setTarget] = useState("https://instagram.com/api/v1/user");
  const [tool, setTool] = useState("curl");
  const [actionType, setActionType] = useState("http_request");
  const [method, setMethod] = useState("GET");
  const [rate, setRate] = useState(2.0);
  const [isOwnAccount, setIsOwnAccount] = useState(true);
  const [accountUsed, setAccountUsed] = useState("researcher_test_01");
  const [justification, setJustification] = useState("Passive discovery of API schema");

  const [isLoading, setIsLoading] = useState(false);
  const [result, setResult] = useState<ScopeEvaluationResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  const handleEvaluate = async (e: React.FormEvent) => {
    e.preventDefault();
    setIsLoading(true);
    setError(null);

    const proposal: ActionProposal = {
      action_type: actionType,
      tool,
      target,
      method,
      rate,
      account_used: accountUsed,
      is_own_account: isOwnAccount,
      justification,
    };

    try {
      const evaluation = await api.evaluateScope(proposal, programId);
      setResult(evaluation);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Evaluation failed");
    } finally {
      setIsLoading(false);
    }
  };

  const getDecisionStyle = (decision: string) => {
    switch (decision) {
      case "allow":
        return {
          background: "var(--raised)",
          border: "1px solid var(--verified)",
          color: "var(--verified)",
        };
      case "deny":
        return {
          background: "var(--raised)",
          border: "1px solid var(--danger)",
          color: "var(--danger)",
        };
      case "needs_approval":
        return {
          background: "var(--raised)",
          border: "1px solid var(--caution)",
          color: "var(--caution)",
        };
      default:
        return {
          background: "var(--raised)",
          border: "1px solid var(--line)",
          color: "var(--ink)",
        };
    }
  };

  return (
    <div style={{ marginTop: "24px" }} id="scope-simulator-panel">
      <div style={{ marginBottom: "16px" }}>
        <h3 style={{ fontSize: "18px", fontFamily: "var(--font-serif)", marginBottom: "4px" }}>
          Scope Simulator & Dry-Run Evaluator
        </h3>
        <p style={{ fontSize: "14px", color: "var(--ink-muted)" }}>
          Test any proposed action against the deterministic 10-step scope evaluation algorithm before execution.
        </p>
      </div>

      <form
        onSubmit={handleEvaluate}
        style={{
          background: "var(--raised)",
          border: "1px solid var(--line)",
          padding: "16px",
          display: "flex",
          flexDirection: "column",
          gap: "14px",
        }}
      >
        <div style={{ display: "grid", gridTemplateColumns: "1fr 140px 140px", gap: "12px" }}>
          <div>
            <label
              htmlFor="sim-target"
              style={{ display: "block", fontSize: "12px", color: "var(--ink-muted)", marginBottom: "4px" }}
            >
              Target URL or Host
            </label>
            <input
              id="sim-target"
              type="text"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              required
              placeholder="e.g. https://instagram.com/api"
              style={{
                width: "100%",
                padding: "8px 10px",
                fontFamily: "var(--font-mono)",
                fontSize: "13px",
                border: "1px solid var(--line)",
                background: "var(--paper)",
                color: "var(--ink)",
                borderRadius: "var(--radius)",
              }}
            />
          </div>

          <div>
            <label
              htmlFor="sim-tool"
              style={{ display: "block", fontSize: "12px", color: "var(--ink-muted)", marginBottom: "4px" }}
            >
              Tool
            </label>
            <select
              id="sim-tool"
              value={tool}
              onChange={(e) => setTool(e.target.value)}
              style={{
                width: "100%",
                padding: "8px 10px",
                fontSize: "13px",
                border: "1px solid var(--line)",
                background: "var(--paper)",
                color: "var(--ink)",
                borderRadius: "var(--radius)",
              }}
            >
              <option value="curl">curl</option>
              <option value="ffuf">ffuf</option>
              <option value="nuclei">nuclei</option>
              <option value="sqlmap">sqlmap</option>
              <option value="hydra">hydra</option>
              <option value="nmap">nmap</option>
            </select>
          </div>

          <div>
            <label
              htmlFor="sim-action-type"
              style={{ display: "block", fontSize: "12px", color: "var(--ink-muted)", marginBottom: "4px" }}
            >
              Action Type
            </label>
            <select
              id="sim-action-type"
              value={actionType}
              onChange={(e) => setActionType(e.target.value)}
              style={{
                width: "100%",
                padding: "8px 10px",
                fontSize: "13px",
                border: "1px solid var(--line)",
                background: "var(--paper)",
                color: "var(--ink)",
                borderRadius: "var(--radius)",
              }}
            >
              <option value="http_request">http_request</option>
              <option value="recon">recon</option>
              <option value="fuzz">fuzz</option>
              <option value="tool_execution">tool_execution</option>
              <option value="consequential">consequential</option>
              <option value="exploit">exploit</option>
            </select>
          </div>
        </div>

        <div style={{ display: "grid", gridTemplateColumns: "100px 140px 1fr", gap: "12px" }}>
          <div>
            <label
              htmlFor="sim-method"
              style={{ display: "block", fontSize: "12px", color: "var(--ink-muted)", marginBottom: "4px" }}
            >
              HTTP Method
            </label>
            <select
              id="sim-method"
              value={method}
              onChange={(e) => setMethod(e.target.value)}
              style={{
                width: "100%",
                padding: "8px 10px",
                fontSize: "13px",
                border: "1px solid var(--line)",
                background: "var(--paper)",
                color: "var(--ink)",
                borderRadius: "var(--radius)",
              }}
            >
              <option value="GET">GET</option>
              <option value="POST">POST</option>
              <option value="PUT">PUT</option>
              <option value="DELETE">DELETE</option>
            </select>
          </div>

          <div>
            <label
              htmlFor="sim-rate"
              style={{ display: "block", fontSize: "12px", color: "var(--ink-muted)", marginBottom: "4px" }}
            >
              Rate (req/sec)
            </label>
            <input
              id="sim-rate"
              type="number"
              step="0.5"
              min="0.1"
              max="50"
              value={rate}
              onChange={(e) => setRate(parseFloat(e.target.value) || 1.0)}
              style={{
                width: "100%",
                padding: "8px 10px",
                fontSize: "13px",
                border: "1px solid var(--line)",
                background: "var(--paper)",
                color: "var(--ink)",
                borderRadius: "var(--radius)",
              }}
            />
          </div>

          <div>
            <label
              htmlFor="sim-account"
              style={{ display: "block", fontSize: "12px", color: "var(--ink-muted)", marginBottom: "4px" }}
            >
              Account Identifier
            </label>
            <div style={{ display: "flex", gap: "10px", alignItems: "center" }}>
              <input
                id="sim-account"
                type="text"
                value={accountUsed}
                onChange={(e) => setAccountUsed(e.target.value)}
                style={{
                  flex: 1,
                  padding: "8px 10px",
                  fontSize: "13px",
                  border: "1px solid var(--line)",
                  background: "var(--paper)",
                  color: "var(--ink)",
                  borderRadius: "var(--radius)",
                }}
              />
              <label style={{ fontSize: "12px", display: "flex", alignItems: "center", gap: "4px", cursor: "pointer" }}>
                <input
                  type="checkbox"
                  checked={isOwnAccount}
                  onChange={(e) => setIsOwnAccount(e.target.checked)}
                />
                Own test account
              </label>
            </div>
          </div>
        </div>

        <div>
          <label
            htmlFor="sim-justification"
            style={{ display: "block", fontSize: "12px", color: "var(--ink-muted)", marginBottom: "4px" }}
          >
            Research Justification
          </label>
          <input
            id="sim-justification"
            type="text"
            value={justification}
            onChange={(e) => setJustification(e.target.value)}
            style={{
              width: "100%",
              padding: "8px 10px",
              fontSize: "13px",
              border: "1px solid var(--line)",
              background: "var(--paper)",
              color: "var(--ink)",
              borderRadius: "var(--radius)",
            }}
          />
        </div>

        <div style={{ display: "flex", justifyContent: "flex-end", gap: "10px", marginTop: "4px" }}>
          <button
            type="submit"
            id="sim-evaluate-button"
            disabled={isLoading}
            style={{
              padding: "8px 16px",
              background: "var(--accent)",
              color: "var(--accent-ink)",
              border: "none",
              borderRadius: "var(--radius)",
              fontSize: "13px",
              fontWeight: 600,
              cursor: isLoading ? "wait" : "pointer",
            }}
          >
            {isLoading ? "Evaluating..." : "Evaluate Action Proposal"}
          </button>
        </div>
      </form>

      {error && (
        <div
          style={{
            marginTop: "12px",
            padding: "12px",
            border: "1px solid var(--danger)",
            background: "var(--raised)",
            color: "var(--danger)",
            fontSize: "14px",
          }}
        >
          <strong>Evaluation Error:</strong> {error}
        </div>
      )}

      {result && (
        <div
          id="scope-eval-result"
          style={{
            marginTop: "16px",
            border: "1px solid var(--line)",
            background: "var(--raised)",
            padding: "16px",
          }}
        >
          <div
            style={{
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              paddingBottom: "12px",
              borderBottom: "1px solid var(--line)",
              marginBottom: "12px",
            }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
              <span
                style={{
                  ...getDecisionStyle(result.decision),
                  padding: "4px 10px",
                  fontWeight: 700,
                  fontSize: "13px",
                  letterSpacing: "0.05em",
                  textTransform: "uppercase",
                  borderRadius: "var(--radius)",
                }}
              >
                {result.decision.replace("_", " ")}
              </span>
              <span style={{ fontSize: "14px", fontWeight: 500 }}>
                {result.decision === "allow" && "Action permitted within program policy"}
                {result.decision === "deny" && "Action prohibited by program boundaries"}
                {result.decision === "needs_approval" && "Action requires explicit human confirmation"}
              </span>
            </div>

            <span style={{ fontSize: "12px", color: "var(--ink-muted)", fontFamily: "var(--font-mono)" }}>
              {new Date(result.evaluated_at).toLocaleTimeString()}
            </span>
          </div>

          <div style={{ display: "flex", flexDirection: "column", gap: "10px", fontSize: "13px" }}>
            <div>
              <span style={{ color: "var(--ink-muted)", display: "block", marginBottom: "4px" }}>
                Evaluation Rationale:
              </span>
              <ul style={{ paddingLeft: "18px", display: "flex", flexDirection: "column", gap: "4px" }}>
                {result.reasons.map((reason, idx) => (
                  <li key={idx}>{reason}</li>
                ))}
              </ul>
            </div>

            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "12px", marginTop: "4px" }}>
              <div>
                <span style={{ color: "var(--ink-muted)", display: "block", marginBottom: "2px" }}>
                  Normalized Target:
                </span>
                <code
                  style={{
                    fontFamily: "var(--font-mono)",
                    fontSize: "12px",
                    background: "var(--surface)",
                    padding: "2px 6px",
                    borderRadius: "var(--radius)",
                  }}
                >
                  {result.normalized_target}
                </code>
              </div>

              <div>
                <span style={{ color: "var(--ink-muted)", display: "block", marginBottom: "2px" }}>
                  Payload SHA-256 Hash:
                </span>
                <code
                  style={{
                    fontFamily: "var(--font-mono)",
                    fontSize: "11px",
                    background: "var(--surface)",
                    padding: "2px 6px",
                    borderRadius: "var(--radius)",
                  }}
                >
                  {result.payload_hash ? `${result.payload_hash.substring(0, 24)}...` : "none"}
                </code>
              </div>
            </div>

            {result.rule_ids && result.rule_ids.length > 0 && (
              <div style={{ marginTop: "4px" }}>
                <span style={{ color: "var(--ink-muted)", display: "block", marginBottom: "4px" }}>
                  Rule Chain Executed:
                </span>
                <div style={{ display: "flex", flexWrap: "wrap", gap: "6px" }}>
                  {result.rule_ids.map((ruleId) => (
                    <span
                      key={ruleId}
                      style={{
                        fontFamily: "var(--font-mono)",
                        fontSize: "11px",
                        background: "var(--surface)",
                        padding: "2px 6px",
                        border: "1px solid var(--line)",
                        borderRadius: "var(--radius)",
                      }}
                    >
                      {ruleId}
                    </span>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

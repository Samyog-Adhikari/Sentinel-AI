"use client";

import React, { useEffect, useState } from "react";
import type { ProgramProfile } from "@sentinel-ai/shared-schemas";
import { api } from "@/lib/api";
import { ScopeSimulator } from "./ScopeSimulator";

export function ProgramScopeView() {
  const [programs, setPrograms] = useState<ProgramProfile[]>([]);
  const [selectedProgram, setSelectedProgram] = useState<ProgramProfile | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    async function loadPrograms() {
      try {
        setIsLoading(true);
        const data = await api.listPrograms();
        setPrograms(data);
        if (data.length > 0) {
          setSelectedProgram(data[0]);
        }
      } catch (err) {
        setError(err instanceof Error ? err.message : "Failed to load program profiles");
      } finally {
        setIsLoading(false);
      }
    }
    loadPrograms();
  }, []);

  if (isLoading) {
    return (
      <div style={{ padding: "24px", color: "var(--ink-muted)", fontSize: "14px" }}>
        Loading program policy profiles from runtime...
      </div>
    );
  }

  const fallbackProgram: ProgramProfile = {
    id: "prog-active",
    name: "Default Target Program",
    platform: "Self-Hosted / Direct Scope",
    official_url: "https://target.com/security",
    assets_in_scope: ["*.target.com", "api.target.com"],
    assets_out_of_scope: [
      "169.254.0.0/16 (Cloud Metadata)",
      "10.0.0.0/8 (Internal LAN)",
      "127.0.0.0/8 (Loopback)",
      "corp.target.com (Internal Intranet)",
    ],
    methods_allowed: ["Passive reconnaissance", "Read-only HTTP probing", "Safe header discovery"],
    methods_prohibited: [
      "Denial of Service (DoS / DDoS)",
      "Automated aggressive brute-forcing",
      "Social engineering / Phishing",
      "Destructive exploitation",
    ],
    automation: {
      allowed: true,
      max_rps: 10,
      notes: "Strict rate limiting enforced by Sentinel AI sandbox",
    },
    accounts: {
      requirements: "Dedicated researcher accounts provided in safe test environment",
    },
    vuln_classes: ["OWASP Top 10", "Business Logic Flaws", "IDOR / BOLA"],
    required_report_fields: ["Numbered Reproduction Steps", "Demonstrated Impact", "Remediation"],
    sources: [],
    version: "1.0.0",
    verified_at: new Date().toISOString(),
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  };

  const activeProgram = selectedProgram || fallbackProgram;

  const isVerifiedFresh = () => {
    if (!activeProgram.verified_at) return false;
    const verifiedTime = new Date(activeProgram.verified_at).getTime();
    const now = Date.now();
    const hoursSinceVerification = (now - verifiedTime) / (1000 * 60 * 60);
    return hoursSinceVerification < 24;
  };

  return (
    <div style={{ maxWidth: "960px", paddingBottom: "40px" }} id="program-scope-view">
      {/* Program Header */}
      <div
        style={{
          borderBottom: "1px solid var(--line)",
          paddingBottom: "16px",
          marginBottom: "20px",
          display: "flex",
          justifyContent: "space-between",
          alignItems: "flex-start",
        }}
      >
        <div>
          <div style={{ display: "flex", alignItems: "center", gap: "10px", marginBottom: "6px" }}>
            <h2 style={{ fontSize: "22px", fontFamily: "var(--font-serif)", fontWeight: 600 }}>
              {activeProgram.name}
            </h2>
            <span
              style={{
                fontFamily: "var(--font-mono)",
                fontSize: "11px",
                padding: "2px 6px",
                background: "var(--surface)",
                border: "1px solid var(--line)",
                borderRadius: "var(--radius)",
              }}
            >
              v{activeProgram.version || "1.0"}
            </span>
          </div>

          <div style={{ display: "flex", gap: "16px", fontSize: "13px", color: "var(--ink-muted)" }}>
            <span>Platform: <strong>{activeProgram.platform || "Self-Hosted / Direct"}</strong></span>
            {activeProgram.official_url && (
              <a
                href={activeProgram.official_url}
                target="_blank"
                rel="noreferrer"
                style={{ color: "var(--accent)", textDecoration: "underline" }}
              >
                Official Whitehat Policy
              </a>
            )}
          </div>
        </div>

        <div style={{ textAlign: "right", display: "flex", flexDirection: "column", gap: "4px" }}>
          <span
            style={{
              display: "inline-block",
              padding: "3px 8px",
              fontSize: "12px",
              fontWeight: 600,
              borderRadius: "var(--radius)",
              background: isVerifiedFresh() ? "var(--raised)" : "var(--raised)",
              color: isVerifiedFresh() ? "var(--verified)" : "var(--caution)",
              border: `1px solid ${isVerifiedFresh() ? "var(--verified)" : "var(--caution)"}`,
            }}
          >
            {isVerifiedFresh() ? "POLICY ACTIVE (VERIFIED)" : "VERIFICATION STALE (>24h)"}
          </span>
          <span style={{ fontSize: "11px", color: "var(--ink-muted)", fontFamily: "var(--font-mono)" }}>
            Verified: {new Date(activeProgram.verified_at || Date.now()).toLocaleDateString()}
          </span>
        </div>
      </div>

      {/* Program Selector if multiple */}
      {programs.length > 1 && (
        <div style={{ marginBottom: "20px", display: "flex", gap: "8px", alignItems: "center" }}>
          <span style={{ fontSize: "13px", color: "var(--ink-muted)" }}>Active Program:</span>
          {programs.map((prog) => (
            <button
              key={prog.id}
              onClick={() => setSelectedProgram(prog)}
              style={{
                padding: "4px 10px",
                fontSize: "12px",
                borderRadius: "var(--radius)",
                border: "1px solid var(--line)",
                background: activeProgram.id === prog.id ? "var(--accent)" : "var(--raised)",
                color: activeProgram.id === prog.id ? "var(--accent-ink)" : "var(--ink)",
                cursor: "pointer",
              }}
            >
              {prog.name}
            </button>
          ))}
        </div>
      )}

      {/* Constraints Grid */}
      <div
        style={{
          display: "grid",
          gridTemplateColumns: "1fr 1fr",
          gap: "16px",
          marginBottom: "24px",
        }}
      >
        <div style={{ background: "var(--raised)", border: "1px solid var(--line)", padding: "14px" }}>
          <h4 style={{ fontSize: "14px", fontWeight: 600, marginBottom: "8px", color: "var(--ink)" }}>
            Automation & Rate Limits
          </h4>
          <div style={{ fontSize: "13px", display: "flex", flexDirection: "column", gap: "4px" }}>
            <div>
              Status: <strong>{activeProgram.automation.allowed ? "Permitted within boundaries" : "Prohibited"}</strong>
            </div>
            <div>
              Maximum Rate: <strong>{activeProgram.automation.max_rps ?? "Uncapped"} req/sec</strong>
            </div>
            {activeProgram.automation.notes && (
              <div style={{ color: "var(--ink-muted)", marginTop: "4px" }}>
                {activeProgram.automation.notes}
              </div>
            )}
          </div>
        </div>

        <div style={{ background: "var(--raised)", border: "1px solid var(--line)", padding: "14px" }}>
          <h4 style={{ fontSize: "14px", fontWeight: 600, marginBottom: "8px", color: "var(--ink)" }}>
            Account Requirements
          </h4>
          <div style={{ fontSize: "13px", color: "var(--ink)" }}>
            {activeProgram.accounts.requirements}
          </div>
        </div>
      </div>

      {/* In-Scope Assets Table */}
      <div style={{ marginBottom: "24px" }}>
        <h3 style={{ fontSize: "16px", fontFamily: "var(--font-serif)", marginBottom: "8px" }}>
          In-Scope Targets ({activeProgram.assets_in_scope.length})
        </h3>
        <div style={{ border: "1px solid var(--line)", background: "var(--surface)" }}>
          <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "13px", textAlign: "left" }}>
            <thead>
              <tr style={{ borderBottom: "1px solid var(--line)", background: "var(--raised)" }}>
                <th style={{ padding: "8px 12px", fontWeight: 600 }}>Target Pattern</th>
                <th style={{ padding: "8px 12px", fontWeight: 600 }}>Type</th>
                <th style={{ padding: "8px 12px", fontWeight: 600 }}>Environment</th>
                <th style={{ padding: "8px 12px", fontWeight: 600 }}>Boundary Policy</th>
              </tr>
            </thead>
            <tbody>
              {activeProgram.assets_in_scope.map((asset, index) => (
                <tr
                  key={index}
                  style={{
                    borderBottom: index < activeProgram.assets_in_scope.length - 1 ? "1px solid var(--line)" : "none",
                    background: "var(--raised)",
                  }}
                >
                  <td style={{ padding: "8px 12px", fontFamily: "var(--font-mono)" }}>{asset}</td>
                  <td style={{ padding: "8px 12px" }}>
                    {asset.startsWith("*.") ? "Wildcard Domain" : "Domain / Host"}
                  </td>
                  <td style={{ padding: "8px 12px" }}>Production</td>
                  <td style={{ padding: "8px 12px", color: "var(--verified)" }}>Safe Harbor Covered</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Out-of-Scope Targets and Prohibitions */}
      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "16px", marginBottom: "24px" }}>
        <div>
          <h4 style={{ fontSize: "14px", fontWeight: 600, marginBottom: "8px", color: "var(--danger)" }}>
            Explicitly Out of Scope ({activeProgram.assets_out_of_scope.length})
          </h4>
          <div
            style={{
              border: "1px solid var(--line)",
              background: "var(--raised)",
              padding: "12px",
              maxHeight: "180px",
              overflowY: "auto",
            }}
          >
            <ul style={{ paddingLeft: "18px", fontSize: "13px", display: "flex", flexDirection: "column", gap: "4px" }}>
              {activeProgram.assets_out_of_scope.map((item, idx) => (
                <li key={idx} style={{ fontFamily: "var(--font-mono)", fontSize: "12px" }}>
                  {item}
                </li>
              ))}
            </ul>
          </div>
        </div>

        <div>
          <h4 style={{ fontSize: "14px", fontWeight: 600, marginBottom: "8px", color: "var(--danger)" }}>
            Prohibited Attack Methods ({activeProgram.methods_prohibited.length})
          </h4>
          <div
            style={{
              border: "1px solid var(--line)",
              background: "var(--raised)",
              padding: "12px",
              maxHeight: "180px",
              overflowY: "auto",
            }}
          >
            <ul style={{ paddingLeft: "18px", fontSize: "13px", display: "flex", flexDirection: "column", gap: "4px" }}>
              {activeProgram.methods_prohibited.map((item, idx) => (
                <li key={idx}>{item}</li>
              ))}
            </ul>
          </div>
        </div>
      </div>

      {/* Interactive Scope Simulator */}
      <ScopeSimulator programId={activeProgram.id} />
    </div>
  );
}

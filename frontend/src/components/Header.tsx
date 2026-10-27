"use client";

import React from "react";

interface HeaderProps {
  programName: string;
  targetCount: number;
  budgetRemaining: number;
}

export function Header({ programName, targetCount, budgetRemaining }: HeaderProps) {
  return (
    <header
      id="app-header"
      style={{
        height: "56px",
        background: "var(--raised)",
        borderBottom: "1px solid var(--line)",
        display: "flex",
        alignItems: "center",
        justifyContent: "space-between",
        padding: "0 24px",
      }}
    >
      <div style={{ display: "flex", alignItems: "center", gap: "12px" }}>
        <h1 style={{ fontSize: "15px", fontWeight: 600, color: "var(--ink)", margin: 0 }}>
          {programName}
        </h1>
        <span className="badge badge-muted" style={{ fontSize: "11px" }}>
          {targetCount} {targetCount === 1 ? "finding" : "findings"} recorded
        </span>
      </div>

      <div style={{ display: "flex", alignItems: "center", gap: "18px", fontSize: "13px" }}>
        <div style={{ display: "flex", alignItems: "center", gap: "6px" }}>
          <span style={{ color: "var(--ink-muted)" }}>Token Budget:</span>
          <span style={{ fontFamily: "var(--font-mono)", fontWeight: 600, color: "var(--accent)" }}>
            ${budgetRemaining.toFixed(2)}
          </span>
        </div>
        <div style={{ height: "14px", width: "1px", background: "var(--line)" }} />
        <div style={{ display: "flex", alignItems: "center", gap: "6px" }}>
          <span style={{ color: "var(--ink-muted)" }}>Audit Ledger:</span>
          <span className="badge badge-verified">
            Immutable SHA-256
          </span>
        </div>
      </div>
    </header>
  );
}

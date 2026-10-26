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
      <div style={{ display: "flex", alignItems: "center", gap: "16px" }}>
        <h1 style={{ fontSize: "18px", margin: 0 }}>{programName}</h1>
        <span className="badge badge-muted">{targetCount} scoped assets</span>
      </div>

      <div style={{ display: "flex", alignItems: "center", gap: "20px", fontSize: "14px" }}>
        <div>
          <span style={{ color: "var(--ink-muted)", marginRight: "6px" }}>API Budget:</span>
          <span style={{ fontFamily: "var(--font-mono)", fontWeight: 600 }}>${budgetRemaining.toFixed(2)}</span>
        </div>
        <div>
          <span style={{ color: "var(--ink-muted)", marginRight: "6px" }}>Audit Trail:</span>
          <span className="badge badge-verified">Hash-chained</span>
        </div>
      </div>
    </header>
  );
}

"use client";

import React from "react";

interface NavProps {
  currentTab: string;
  onTabChange: (tab: string) => void;
}

export function Navigation({ currentTab, onTabChange }: NavProps) {
  const [runtimeStatus, setRuntimeStatus] = React.useState<"connected" | "disconnected" | "checking">("checking");
  const [version, setVersion] = React.useState<string>("0.1.0");

  React.useEffect(() => {
    let isMounted = true;
    async function check() {
      try {
        const res = await fetch("http://127.0.0.1:8765/health");
        if (res.ok) {
          const data = await res.json();
          if (isMounted) {
            setRuntimeStatus("connected");
            if (data.runtime_version) setVersion(data.runtime_version);
          }
        } else {
          if (isMounted) setRuntimeStatus("disconnected");
        }
      } catch {
        if (isMounted) setRuntimeStatus("disconnected");
      }
    }

    check();
    const interval = setInterval(check, 5000);
    return () => {
      isMounted = false;
      clearInterval(interval);
    };
  }, []);

  const navItems = [
    { id: "overview", label: "Program & Scope" },
    { id: "findings", label: "Findings & Triage" },
    { id: "evidence", label: "Evidence Vault" },
    { id: "tasks", label: "Agent Orchestration" },
    { id: "approvals", label: "Human Approvals" },
    { id: "reports", label: "Reports" },
  ];

  return (
    <nav className="sidebar" id="main-navigation" aria-label="Main Navigation">
      <div style={{ padding: "20px 16px", borderBottom: "1px solid var(--line)" }}>
        <h2 style={{ fontSize: "16px", letterSpacing: "0.05em", textTransform: "uppercase", color: "var(--accent)" }}>
          Sentinel AI
        </h2>
        <span style={{ fontSize: "12px", color: "var(--ink-muted)", fontFamily: "var(--font-mono)" }}>
          Local Runtime v{version}
        </span>
      </div>

      <div style={{ padding: "12px 8px", display: "flex", flexDirection: "column", gap: "2px", flex: 1 }}>
        {navItems.map((item) => {
          const isActive = currentTab === item.id;
          return (
            <button
              key={item.id}
              id={`nav-${item.id}`}
              onClick={() => onTabChange(item.id)}
              style={{
                textAlign: "left",
                padding: "8px 12px",
                borderRadius: "var(--radius)",
                background: isActive ? "var(--surface)" : "transparent",
                color: isActive ? "var(--ink)" : "var(--ink-muted)",
                border: "none",
                fontWeight: isActive ? 600 : 400,
                cursor: "pointer",
              }}
            >
              {item.label}
            </button>
          );
        })}
      </div>

      <div style={{ padding: "16px", borderTop: "1px solid var(--line)", fontSize: "12px", color: "var(--ink-muted)" }}>
        <div>Runtime: 127.0.0.1:8765</div>
        <div
          style={{
            marginTop: "4px",
            color: runtimeStatus === "connected" ? "var(--verified)" : "var(--caution)",
            display: "flex",
            alignItems: "center",
            gap: "6px",
          }}
        >
          <span>●</span>
          <span>
            {runtimeStatus === "connected" && "Loopback Connected"}
            {runtimeStatus === "disconnected" && "Runtime Offline (pnpm dev:runtime)"}
            {runtimeStatus === "checking" && "Connecting..."}
          </span>
        </div>
      </div>
    </nav>
  );
}

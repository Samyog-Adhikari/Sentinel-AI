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
    const interval = setInterval(check, 4000);
    return () => {
      isMounted = false;
      clearInterval(interval);
    };
  }, []);

  const navItems = [
    { id: "overview", label: "Program & Scope", icon: "🌐" },
    { id: "findings", label: "Findings & Triage", icon: "🛡️" },
    { id: "evidence", label: "Evidence Vault", icon: "🔒" },
    { id: "tools", label: "Tools & MCP Gateway", icon: "⚡" },
    { id: "tasks", label: "Agent Orchestration", icon: "🤖" },
    { id: "approvals", label: "Human Approvals", icon: "🔑" },
    { id: "reports", label: "Reports", icon: "📄" },
  ];

  return (
    <nav className="sidebar" id="main-navigation" aria-label="Main Navigation">
      {/* Brand Header */}
      <div style={{ padding: "20px 18px", borderBottom: "1px solid var(--line)" }}>
        <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
          <div
            style={{
              width: "10px",
              height: "10px",
              borderRadius: "50%",
              background: "var(--accent)",
              boxShadow: "0 0 10px var(--accent)",
            }}
          />
          <h2 style={{ fontSize: "16px", letterSpacing: "0.02em", fontWeight: 700, color: "#FFFFFF" }}>
            SENTINEL AI
          </h2>
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: "6px", marginTop: "4px" }}>
          <span style={{ fontSize: "11px", color: "var(--ink-muted)", fontFamily: "var(--font-mono)" }}>
            Runtime v{version}
          </span>
          <span className="badge" style={{ fontSize: "9px", padding: "1px 4px", color: "var(--cyber-blue)" }}>
            MCP
          </span>
        </div>
      </div>

      {/* Navigation Links */}
      <div style={{ padding: "12px 10px", display: "flex", flexDirection: "column", gap: "3px", flex: 1 }}>
        {navItems.map((item) => {
          const isActive = currentTab === item.id;
          return (
            <button
              key={item.id}
              id={`nav-${item.id}`}
              onClick={() => onTabChange(item.id)}
              style={{
                textAlign: "left",
                padding: "9px 12px",
                borderRadius: "var(--radius)",
                background: isActive ? "var(--surface)" : "transparent",
                color: isActive ? "#FFFFFF" : "var(--ink-muted)",
                border: "1px solid",
                borderColor: isActive ? "var(--line-strong)" : "transparent",
                fontWeight: isActive ? 600 : 400,
                fontSize: "13px",
                cursor: "pointer",
                display: "flex",
                alignItems: "center",
                gap: "10px",
                transition: "all 150ms ease",
              }}
            >
              <span style={{ fontSize: "14px", opacity: isActive ? 1 : 0.7 }}>{item.icon}</span>
              <span style={{ flex: 1 }}>{item.label}</span>
              {isActive && (
                <div
                  style={{
                    width: "4px",
                    height: "12px",
                    borderRadius: "2px",
                    background: "var(--accent)",
                  }}
                />
              )}
            </button>
          );
        })}
      </div>

      {/* Footer Connection Status */}
      <div
        style={{
          padding: "16px 18px",
          borderTop: "1px solid var(--line)",
          fontSize: "12px",
          background: "rgba(0, 0, 0, 0.2)",
        }}
      >
        <div style={{ fontFamily: "var(--font-mono)", fontSize: "11px", color: "var(--ink-faint)" }}>
          127.0.0.1:8765
        </div>
        <div
          style={{
            marginTop: "6px",
            color: runtimeStatus === "connected" ? "var(--verified)" : "var(--caution)",
            display: "flex",
            alignItems: "center",
            gap: "7px",
            fontSize: "12px",
            fontWeight: 500,
          }}
        >
          <span
            style={{
              width: "7px",
              height: "7px",
              borderRadius: "50%",
              background: runtimeStatus === "connected" ? "var(--verified)" : "var(--caution)",
              boxShadow:
                runtimeStatus === "connected"
                  ? "0 0 8px var(--verified)"
                  : "0 0 8px var(--caution)",
            }}
          />
          <span>
            {runtimeStatus === "connected" && "Loopback Online"}
            {runtimeStatus === "disconnected" && "Runtime Offline"}
            {runtimeStatus === "checking" && "Connecting..."}
          </span>
        </div>
      </div>
    </nav>
  );
}

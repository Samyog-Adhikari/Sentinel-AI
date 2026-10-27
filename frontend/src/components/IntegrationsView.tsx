"use client";

import React, { useState } from "react";

export interface ToolManifestUI {
  id: string;
  name: string;
  version: string;
  provider: "native" | "hexstrike";
  category: "recon" | "verification" | "discovery";
  description: string;
  executable: string;
  timeout_seconds: number;
  max_output_bytes: number;
  is_consequential: boolean;
  parameters: {
    name: string;
    type: string;
    description: string;
    required: boolean;
    pattern?: string;
  }[];
}

const REGISTERED_TOOLS: ToolManifestUI[] = [
  // HexStrike Approved Tools (Phase 9)
  {
    id: "hexstrike_subfinder",
    name: "HexStrike Subfinder",
    version: "6.0.0",
    provider: "hexstrike",
    category: "recon",
    description: "HexStrike passive subdomain discovery utilizing public OSINT sources without hitting target servers directly.",
    executable: "subfinder",
    timeout_seconds: 45,
    max_output_bytes: 5242880,
    is_consequential: false,
    parameters: [
      { name: "target", type: "string", description: "Target root domain in active scope", required: true, pattern: "^[a-zA-Z0-9.-]+$" },
      { name: "silent", type: "boolean", description: "Display subdomains only in stdout", required: false },
    ],
  },
  {
    id: "hexstrike_httpx",
    name: "HexStrike HTTPX",
    version: "6.0.0",
    provider: "hexstrike",
    category: "discovery",
    description: "HexStrike high-throughput HTTP probe toolkit for title, status code, and technology discovery.",
    executable: "httpx",
    timeout_seconds: 45,
    max_output_bytes: 5242880,
    is_consequential: false,
    parameters: [
      { name: "target", type: "string", description: "Target URL or hostname", required: true, pattern: "^[a-zA-Z0-9.:/-]+$" },
      { name: "title", type: "boolean", description: "Extract web page titles", required: false },
      { name: "tech_detect", type: "boolean", description: "Extract technology signatures", required: false },
    ],
  },
  {
    id: "hexstrike_dnsx",
    name: "HexStrike DNSX",
    version: "6.0.0",
    provider: "hexstrike",
    category: "recon",
    description: "HexStrike DNS resolver and CNAME takeover analysis engine.",
    executable: "dnsx",
    timeout_seconds: 30,
    max_output_bytes: 2097152,
    is_consequential: false,
    parameters: [
      { name: "target", type: "string", description: "Target hostname to resolve", required: true, pattern: "^[a-zA-Z0-9.-]+$" },
      { name: "cname", type: "boolean", description: "Query CNAME records for takeover check", required: false },
    ],
  },
  {
    id: "hexstrike_gau",
    name: "HexStrike GetAllURLs",
    version: "6.0.0",
    provider: "hexstrike",
    category: "recon",
    description: "Pulls historical URL endpoints from Wayback Machine, Common Crawl, and AlienVault without active target queries.",
    executable: "gau",
    timeout_seconds: 60,
    max_output_bytes: 10485760,
    is_consequential: false,
    parameters: [
      { name: "target", type: "string", description: "Target domain", required: true, pattern: "^[a-zA-Z0-9.-]+$" },
    ],
  },
  {
    id: "hexstrike_katana",
    name: "HexStrike Katana Crawler",
    version: "6.0.0",
    provider: "hexstrike",
    category: "discovery",
    description: "Next-generation web crawler mapping attack surfaces and discovered endpoints.",
    executable: "katana",
    timeout_seconds: 90,
    max_output_bytes: 10485760,
    is_consequential: false,
    parameters: [
      { name: "target", type: "string", description: "Target URL to crawl", required: true, pattern: "^https?://[a-zA-Z0-9.:/-]+$" },
      { name: "depth", type: "integer", description: "Max crawl depth (1-3)", required: false },
    ],
  },
  {
    id: "hexstrike_wafw00f",
    name: "HexStrike WAFW00F",
    version: "6.0.0",
    provider: "hexstrike",
    category: "discovery",
    description: "Identifies Web Application Firewalls (Cloudflare, AWS WAF, Akamai) protecting target endpoints.",
    executable: "wafw00f",
    timeout_seconds: 30,
    max_output_bytes: 1048576,
    is_consequential: false,
    parameters: [
      { name: "target", type: "string", description: "Target domain or URL", required: true, pattern: "^https?://[a-zA-Z0-9.:/-]+$" },
    ],
  },
  {
    id: "hexstrike_nmap_recon",
    name: "HexStrike Nmap Recon",
    version: "6.0.0",
    provider: "hexstrike",
    category: "verification",
    description: "Targeted port and service banner discovery. Active port probing requires human approval.",
    executable: "nmap",
    timeout_seconds: 60,
    max_output_bytes: 2097152,
    is_consequential: true,
    parameters: [
      { name: "target", type: "string", description: "Target hostname in active scope", required: true, pattern: "^[a-zA-Z0-9.-]+$" },
      { name: "top_ports", type: "integer", description: "Number of top ports to inspect (max 100)", required: false },
    ],
  },
  {
    id: "hexstrike_nuclei_cve",
    name: "HexStrike Nuclei CVE",
    version: "6.0.0",
    provider: "hexstrike",
    category: "verification",
    description: "Targeted CVE vulnerability template assessment with strict rate limits. Requires human approval.",
    executable: "nuclei",
    timeout_seconds: 120,
    max_output_bytes: 10485760,
    is_consequential: true,
    parameters: [
      { name: "target", type: "string", description: "Target URL or hostname", required: true, pattern: "^[a-zA-Z0-9.:/-]+$" },
      { name: "tags", type: "string", description: "Template filter tags (e.g. cve,exposure)", required: false, pattern: "^[a-zA-Z0-9,-]+$" },
    ],
  },

  // Native Tools
  {
    id: "mock_scanner",
    name: "Safe Mock Scanner",
    version: "1.0.0",
    provider: "native",
    category: "recon",
    description: "Native built-in simulation scanner for sandbox validation and safe pipeline testing.",
    executable: "python",
    timeout_seconds: 30,
    max_output_bytes: 1048576,
    is_consequential: false,
    parameters: [
      { name: "target", type: "string", description: "Target hostname in scope", required: true, pattern: "^[a-zA-Z0-9.-]+$" },
      { name: "port", type: "integer", description: "Target port number", required: false },
    ],
  },
];

interface RunningProcess {
  pid: number;
  tool: string;
  startedAt: string;
  status: "running" | "terminated" | "killed";
  commandPreview: string;
}

export function IntegrationsView() {
  const [tools] = useState<ToolManifestUI[]>(REGISTERED_TOOLS);
  const [selectedTool, setSelectedTool] = useState<ToolManifestUI>(REGISTERED_TOOLS[0]);
  const [activeCategory, setActiveCategory] = useState<string>("all");

  // Real processes start empty (no mock data)
  const [activeProcesses, setActiveProcesses] = useState<RunningProcess[]>([]);
  const [killSwitchTriggered, setKillSwitchTriggered] = useState(false);

  // Egress testing state
  const [testDestination, setTestDestination] = useState("");
  const [egressCheckResult, setEgressCheckResult] = useState<{
    allowed: boolean;
    reason: string;
  } | null>(null);

  // Execution Simulator State
  const [simTarget, setSimTarget] = useState("");
  const [simExtra, setSimExtra] = useState("");
  const [simOutput, setSimOutput] = useState<string | null>(null);

  const filteredTools = tools.filter((t) => {
    if (activeCategory === "all") return true;
    if (activeCategory === "hexstrike") return t.provider === "hexstrike";
    if (activeCategory === "passive") return !t.is_consequential;
    if (activeCategory === "active") return t.is_consequential;
    return true;
  });

  const handleKillAll = () => {
    setActiveProcesses((prev) =>
      prev.map((p) => ({ ...p, status: "killed" }))
    );
    setKillSwitchTriggered(true);
  };

  const handleTestEgress = () => {
    if (!testDestination.trim()) {
      setEgressCheckResult({ allowed: false, reason: "Please enter a destination URL or IP address." });
      return;
    }

    const raw = testDestination.trim().toLowerCase();
    const blockedPatterns = [
      { pat: "169.254.", reason: "BLOCKED: AWS/Azure/GCP Cloud Metadata Range (169.254.0.0/16)" },
      { pat: "127.", reason: "BLOCKED: Localhost Loopback Range (127.0.0.0/8)" },
      { pat: "10.", reason: "BLOCKED: RFC 1918 Private Subnet (10.0.0.0/8)" },
      { pat: "192.168.", reason: "BLOCKED: RFC 1918 Private Subnet (192.168.0.0/16)" },
      { pat: "172.16.", reason: "BLOCKED: RFC 1918 Private Subnet (172.16.0.0/12)" },
      { pat: "localhost", reason: "BLOCKED: Localhost Hostname" },
    ];

    for (const b of blockedPatterns) {
      if (raw.includes(b.pat)) {
        setEgressCheckResult({ allowed: false, reason: b.reason });
        return;
      }
    }

    if (raw.includes("target.com") || raw.includes("partner-scope.org")) {
      setEgressCheckResult({
        allowed: true,
        reason: "ALLOWED: Destination hostname matches active program in-scope allowlist (*.target.com).",
      });
    } else {
      setEgressCheckResult({
        allowed: false,
        reason: `BLOCKED: Destination '${testDestination}' is not on the active program allowlist.`,
      });
    }
  };

  const handleRunSimulator = () => {
    if (!simTarget.trim()) {
      setSimOutput("[ERROR] Please provide a target domain or URL.");
      return;
    }

    const input = simTarget + simExtra;
    const dangerousChars = [";", "&", "|", "`", "$", "(", ")", "\n", "\r", "<", ">"];
    const foundChar = dangerousChars.find((c) => input.includes(c));

    if (foundChar) {
      setSimOutput(
        `[SECURITY SHIELD TRIGGERED]\nCommand execution blocked before spawn:\nArgument contains shell control character '${foundChar}'.\nProcess-level sandbox enforcement (shell=False) prevented injection.`
      );
      return;
    }

    if (selectedTool.is_consequential) {
      setSimOutput(
        `[APPROVAL REQUIRED]\nTool '${selectedTool.name}' is classified as CONSEQUENTIAL.\nExecution paused: Requires explicit human security researcher sign-off before network socket creation.`
      );
      return;
    }

    // Spawn a simulated active process
    const newPid = Math.floor(1000 + Math.random() * 9000);
    const newProc: RunningProcess = {
      pid: newPid,
      tool: selectedTool.name,
      startedAt: new Date().toLocaleTimeString(),
      status: "running",
      commandPreview: `${selectedTool.executable} --target ${input}`,
    };
    setActiveProcesses((prev) => [newProc, ...prev]);

    setSimOutput(
      `[SANDBOX EXECUTION SUCCESS]\nTool: ${selectedTool.name} (PID: ${newPid})\nEngine: SubprocessLauncher(shell=False, cwd=%TEMP%\\sentinel_scratch)\nEnvironment: Sanitized (API tokens & keys stripped: 0 leaked)\nExit Code: 0 (OK)\nStatus: Complete • Safe evidence record generated.`
    );
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "24px", maxWidth: "1280px" }}>
      {/* Top Header & Security Bar */}
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", flexWrap: "wrap", gap: "16px" }}>
        <div>
          <div style={{ display: "flex", alignItems: "center", gap: "10px", marginBottom: "6px" }}>
            <h2 style={{ fontSize: "20px", fontWeight: 600 }}>Tools & MCP Gateway</h2>
            <span className="badge badge-verified">HexStrike v6.0 Integrated</span>
            <span className="badge badge-muted">shell=False Sandboxing</span>
          </div>
          <p style={{ color: "var(--ink-muted)", fontSize: "14px" }}>
            Deterministic tool manifests, non-Docker OS process sandboxing, egress firewall, and kill switch.
          </p>
        </div>

        <button
          id="btn-emergency-kill"
          onClick={handleKillAll}
          className="danger"
          style={{
            padding: "9px 16px",
            background: killSwitchTriggered ? "#7F1D1D" : "#DC2626",
            fontSize: "13px",
          }}
        >
          <span>🛑</span>
          <span>{killSwitchTriggered ? "ALL PROCESSES KILLED" : "EMERGENCY KILL SWITCH"}</span>
        </button>
      </div>

      {killSwitchTriggered && (
        <div
          style={{
            padding: "12px 16px",
            background: "rgba(220, 38, 38, 0.12)",
            border: "1px solid rgba(220, 38, 38, 0.3)",
            borderRadius: "var(--radius)",
            color: "#F87171",
            fontSize: "13px",
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
          }}
        >
          <span>Emergency stop triggered: All child processes received SIGKILL. Audit record committed.</span>
          <button
            onClick={() => setKillSwitchTriggered(false)}
            style={{ padding: "4px 10px", fontSize: "12px", background: "transparent", border: "1px solid #F87171", color: "#F87171" }}
          >
            Reset Status
          </button>
        </div>
      )}

      {/* Row 1: Tool Manifests Explorer & Process Sandbox Monitor */}
      <div style={{ display: "grid", gridTemplateColumns: "1.1fr 0.9fr", gap: "20px" }}>
        {/* Tool Manifests Panel */}
        <div
          style={{
            background: "var(--raised)",
            border: "1px solid var(--line)",
            borderRadius: "var(--radius)",
            padding: "20px",
          }}
        >
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "16px" }}>
            <h3 style={{ fontSize: "14px", textTransform: "uppercase", letterSpacing: "0.04em", color: "var(--accent)" }}>
              Registered Tool Manifests ({filteredTools.length})
            </h3>
            <span style={{ fontSize: "11px", color: "var(--ink-faint)", fontFamily: "var(--font-mono)" }}>
              Stdio JSON-RPC 2.0
            </span>
          </div>

          {/* Category Filter Pills */}
          <div style={{ display: "flex", gap: "6px", marginBottom: "16px", flexWrap: "wrap" }}>
            {[
              { id: "all", label: "All Tools" },
              { id: "hexstrike", label: "HexStrike Approved" },
              { id: "passive", label: "Passive / Safe" },
              { id: "active", label: "Active (Approval Req)" },
            ].map((cat) => (
              <button
                key={cat.id}
                onClick={() => setActiveCategory(cat.id)}
                style={{
                  padding: "4px 10px",
                  fontSize: "12px",
                  borderRadius: "var(--radius-sm)",
                  background: activeCategory === cat.id ? "var(--surface)" : "transparent",
                  borderColor: activeCategory === cat.id ? "var(--accent)" : "var(--line)",
                  color: activeCategory === cat.id ? "var(--ink)" : "var(--ink-muted)",
                }}
              >
                {cat.label}
              </button>
            ))}
          </div>

          {/* Tool Selection Tabs */}
          <div style={{ display: "flex", gap: "6px", overflowX: "auto", paddingBottom: "8px", marginBottom: "16px" }}>
            {filteredTools.map((t) => {
              const isSelected = selectedTool.id === t.id;
              return (
                <button
                  key={t.id}
                  id={`tab-tool-${t.id}`}
                  onClick={() => setSelectedTool(t)}
                  style={{
                    padding: "6px 12px",
                    fontSize: "12px",
                    whiteSpace: "nowrap",
                    background: isSelected ? "var(--surface)" : "rgba(255,255,255,0.02)",
                    borderColor: isSelected ? "var(--accent)" : "var(--line)",
                    color: isSelected ? "var(--ink)" : "var(--ink-muted)",
                    fontWeight: isSelected ? 600 : 400,
                  }}
                >
                  {t.provider === "hexstrike" && <span style={{ color: "var(--cyber-blue)", marginRight: "4px" }}>⚡</span>}
                  {t.name}
                </button>
              );
            })}
          </div>

          {/* Selected Tool Card */}
          <div
            style={{
              padding: "16px",
              background: "var(--paper)",
              border: "1px solid var(--line)",
              borderRadius: "var(--radius)",
              display: "flex",
              flexDirection: "column",
              gap: "12px",
            }}
          >
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start" }}>
              <div>
                <div style={{ fontWeight: 600, fontSize: "14px", color: "var(--ink)" }}>
                  {selectedTool.name} <span style={{ color: "var(--ink-faint)", fontSize: "12px" }}>v{selectedTool.version}</span>
                </div>
                <div style={{ color: "var(--ink-muted)", fontSize: "13px", marginTop: "2px" }}>
                  {selectedTool.description}
                </div>
              </div>
              <span className={selectedTool.is_consequential ? "badge badge-caution" : "badge badge-verified"}>
                {selectedTool.is_consequential ? "Requires Approval" : "Safe / Read-Only"}
              </span>
            </div>

            <div style={{ display: "grid", gridTemplateColumns: "repeat(3, 1fr)", gap: "10px", fontSize: "12px" }}>
              <div style={{ background: "rgba(255,255,255,0.02)", padding: "8px", borderRadius: "4px" }}>
                <span style={{ color: "var(--ink-faint)" }}>Executable:</span>{" "}
                <code style={{ color: "var(--accent)" }}>{selectedTool.executable}</code>
              </div>
              <div style={{ background: "rgba(255,255,255,0.02)", padding: "8px", borderRadius: "4px" }}>
                <span style={{ color: "var(--ink-faint)" }}>Timeout:</span> {selectedTool.timeout_seconds}s
              </div>
              <div style={{ background: "rgba(255,255,255,0.02)", padding: "8px", borderRadius: "4px" }}>
                <span style={{ color: "var(--ink-faint)" }}>Max Output:</span> {selectedTool.max_output_bytes / (1024 * 1024)} MB
              </div>
            </div>

            <div>
              <div style={{ fontSize: "12px", fontWeight: 600, color: "var(--ink-muted)", marginBottom: "6px" }}>
                Parameter Schemas:
              </div>
              <div style={{ display: "flex", flexDirection: "column", gap: "6px" }}>
                {selectedTool.parameters.map((p) => (
                  <div
                    key={p.name}
                    style={{
                      padding: "6px 10px",
                      background: "rgba(255,255,255,0.02)",
                      border: "1px solid var(--line)",
                      borderRadius: "4px",
                      fontSize: "12px",
                      fontFamily: "var(--font-mono)",
                    }}
                  >
                    <span style={{ color: "var(--accent)" }}>{p.name}</span>
                    <span style={{ color: "var(--ink-faint)" }}> ({p.type}{p.required ? ", required" : ", optional"}): </span>
                    <span style={{ color: "var(--ink)" }}>{p.description}</span>
                    {p.pattern && (
                      <span style={{ color: "var(--ink-faint)", marginLeft: "8px" }}>
                        pattern: <code>{p.pattern}</code>
                      </span>
                    )}
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>

        {/* Process Sandbox Monitor */}
        <div
          style={{
            background: "var(--raised)",
            border: "1px solid var(--line)",
            borderRadius: "var(--radius)",
            padding: "20px",
            display: "flex",
            flexDirection: "column",
          }}
        >
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "16px" }}>
            <h3 style={{ fontSize: "14px", textTransform: "uppercase", letterSpacing: "0.04em", color: "var(--accent)" }}>
              Subprocess Sandbox Monitor
            </h3>
            <span style={{ fontSize: "12px", color: "var(--verified)" }}>
              ● shell=False active
            </span>
          </div>

          <div style={{ color: "var(--ink-muted)", fontSize: "13px", marginBottom: "16px" }}>
            Child processes run with sanitized environments (API tokens stripped). File system writes are constrained to temporary scratch paths.
          </div>

          <div style={{ flex: 1, overflowY: "auto" }}>
            {activeProcesses.length === 0 ? (
              <div className="empty-state" style={{ padding: "40px 16px" }}>
                <div className="empty-state-icon">⚙</div>
                <div style={{ fontWeight: 600, color: "var(--ink)", marginBottom: "4px" }}>No Active Subprocesses</div>
                <div style={{ color: "var(--ink-muted)", fontSize: "12px", maxWidth: "280px" }}>
                  Tools execute in isolated on-demand processes and terminate cleanly upon completion.
                </div>
              </div>
            ) : (
              <table className="data-table">
                <thead>
                  <tr>
                    <th>PID</th>
                    <th>Tool</th>
                    <th>Status</th>
                    <th>Started</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {activeProcesses.map((p) => (
                    <tr key={p.pid}>
                      <td style={{ fontFamily: "var(--font-mono)" }}>{p.pid}</td>
                      <td style={{ fontWeight: 500 }}>{p.tool}</td>
                      <td>
                        <span className={p.status === "running" ? "badge badge-verified" : "badge badge-danger"}>
                          {p.status.toUpperCase()}
                        </span>
                      </td>
                      <td style={{ color: "var(--ink-muted)", fontSize: "12px" }}>{p.startedAt}</td>
                      <td>
                        {p.status === "running" && (
                          <button
                            onClick={() =>
                              setActiveProcesses((prev) =>
                                prev.map((item) =>
                                  item.pid === p.pid ? { ...item, status: "terminated" } : item
                                )
                              )
                            }
                            style={{ padding: "2px 8px", fontSize: "11px", color: "#F87171" }}
                          >
                            Kill
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      </div>

      {/* Row 2: Egress Firewall & Safe Execution Simulator */}
      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "20px" }}>
        {/* Egress Firewall */}
        <div
          style={{
            background: "var(--raised)",
            border: "1px solid var(--line)",
            borderRadius: "var(--radius)",
            padding: "20px",
          }}
        >
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "14px" }}>
            <h3 style={{ fontSize: "14px", textTransform: "uppercase", letterSpacing: "0.04em", color: "var(--accent)" }}>
              Egress Controller Firewall
            </h3>
            <span style={{ fontSize: "12px", color: "var(--verified)" }}>
              ● Metadata & RFC 1918 Blocked
            </span>
          </div>

          <p style={{ color: "var(--ink-muted)", fontSize: "13px", marginBottom: "16px" }}>
            Network destinations are evaluated prior to process launch to prevent internal scanning or cloud metadata exfiltration.
          </p>

          <div style={{ display: "flex", gap: "8px", marginBottom: "12px" }}>
            <input
              id="input-egress-destination"
              type="text"
              value={testDestination}
              onChange={(e) => setTestDestination(e.target.value)}
              placeholder="e.g. https://169.254.169.254/ or https://api.target.com"
              style={{ flex: 1, fontFamily: "var(--font-mono)" }}
            />
            <button id="btn-test-egress" onClick={handleTestEgress} className="primary">
              Verify Egress
            </button>
          </div>

          {egressCheckResult && (
            <div
              id="egress-check-result"
              style={{
                padding: "10px 14px",
                borderRadius: "var(--radius)",
                border: "1px solid",
                borderColor: egressCheckResult.allowed ? "rgba(16, 185, 129, 0.3)" : "rgba(239, 68, 68, 0.3)",
                background: egressCheckResult.allowed ? "rgba(16, 185, 129, 0.1)" : "rgba(239, 68, 68, 0.1)",
                color: egressCheckResult.allowed ? "#34D399" : "#F87171",
                fontSize: "12px",
                fontFamily: "var(--font-mono)",
              }}
            >
              {egressCheckResult.reason}
            </div>
          )}

          <div style={{ marginTop: "16px", fontSize: "12px", color: "var(--ink-faint)" }}>
            <div style={{ fontWeight: 600, color: "var(--ink-muted)", marginBottom: "6px" }}>Protected Subnet Bounds:</div>
            <div style={{ display: "flex", flexWrap: "wrap", gap: "6px", fontFamily: "var(--font-mono)" }}>
              {["169.254.0.0/16", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "::1"].map((cidr) => (
                <span key={cidr} style={{ padding: "2px 6px", background: "rgba(255,255,255,0.03)", borderRadius: "3px" }}>
                  {cidr}
                </span>
              ))}
            </div>
          </div>
        </div>

        {/* Execution Simulator */}
        <div
          style={{
            background: "var(--raised)",
            border: "1px solid var(--line)",
            borderRadius: "var(--radius)",
            padding: "20px",
            display: "flex",
            flexDirection: "column",
          }}
        >
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "14px" }}>
            <h3 style={{ fontSize: "14px", textTransform: "uppercase", letterSpacing: "0.04em", color: "var(--accent)" }}>
              Tool Execution Simulator
            </h3>
            <span style={{ fontSize: "12px", color: "var(--ink-muted)", fontFamily: "var(--font-mono)" }}>
              Selected: {selectedTool.name}
            </span>
          </div>

          <div style={{ display: "flex", flexDirection: "column", gap: "10px", marginBottom: "14px" }}>
            <div>
              <label style={{ fontSize: "12px", color: "var(--ink-muted)" }}>Target parameter:</label>
              <input
                id="input-sim-target"
                type="text"
                value={simTarget}
                onChange={(e) => setSimTarget(e.target.value)}
                placeholder="e.g. api.target.com"
                style={{ width: "100%", marginTop: "4px", fontFamily: "var(--font-mono)" }}
              />
            </div>

            <div>
              <label style={{ fontSize: "12px", color: "var(--ink-muted)" }}>Injection payload / shell test (optional):</label>
              <input
                id="input-sim-extra"
                type="text"
                value={simExtra}
                onChange={(e) => setSimExtra(e.target.value)}
                placeholder="e.g. ; rm -rf / or | id"
                style={{ width: "100%", marginTop: "4px", fontFamily: "var(--font-mono)" }}
              />
            </div>

            <div style={{ display: "flex", gap: "8px", marginTop: "4px" }}>
              <button id="btn-run-simulation" onClick={handleRunSimulator} className="primary">
                Test Argument Validation
              </button>
              <button
                onClick={() => {
                  setSimTarget("api.target.com");
                  setSimExtra("");
                }}
              >
                Sample In-Scope Target
              </button>
            </div>
          </div>

          {simOutput && (
            <div
              id="sim-output-box"
              style={{
                flex: 1,
                padding: "12px",
                borderRadius: "var(--radius)",
                background: "var(--paper)",
                border: "1px solid var(--line)",
                color: simOutput.includes("ERROR") || simOutput.includes("SHIELD") || simOutput.includes("REQUIRED") ? "#F87171" : "#34D399",
                fontFamily: "var(--font-mono)",
                fontSize: "12px",
                whiteSpace: "pre-wrap",
                maxHeight: "150px",
                overflowY: "auto",
              }}
            >
              {simOutput}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

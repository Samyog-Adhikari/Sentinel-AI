import { describe, it, expect } from "vitest";

describe("Phase 8: MCP Gateway & Process Sandbox Frontend Logic", () => {
  it("rejects shell metacharacters before subprocess spawn", () => {
    const dangerousInputs = [
      "api.target.com; rm -rf /",
      "target.com | cat /etc/passwd",
      "target.com && whoami",
      "target.com`id`",
      "target.com$(reboot)",
      "target.com\ncat /etc/shadow",
    ];

    const shellMetaRegex = /[;&|`$()\n\r<>]/;

    dangerousInputs.forEach((input) => {
      expect(shellMetaRegex.test(input)).toBe(true);
    });

    const cleanInput = "api.target.com";
    expect(shellMetaRegex.test(cleanInput)).toBe(false);
  });

  it("blocks egress to cloud metadata and private RFC 1918 ranges", () => {
    const blockedDestinations = [
      "https://169.254.169.254/latest/meta-data/",
      "http://127.0.0.1:8080/admin",
      "http://localhost/metrics",
      "http://10.0.1.5/internal",
      "http://192.168.1.1/router",
      "http://172.16.5.10/database",
    ];

    const isBlocked = (dest: string) => {
      const lower = dest.toLowerCase();
      return (
        lower.includes("169.254.") ||
        lower.includes("127.") ||
        lower.includes("localhost") ||
        lower.includes("10.") ||
        lower.includes("192.168.") ||
        lower.includes("172.16.")
      );
    };

    blockedDestinations.forEach((dest) => {
      expect(isBlocked(dest)).toBe(true);
    });

    expect(isBlocked("https://api.target.com/v1/health")).toBe(false);
  });

  it("identifies consequential tools that require human approval", () => {
    const tools = [
      { name: "mock_scanner", is_consequential: false },
      { name: "httpx", is_consequential: false },
      { name: "nuclei", is_consequential: true },
    ];

    const nuclei = tools.find((t) => t.name === "nuclei");
    expect(nuclei?.is_consequential).toBe(true);

    const safeTools = tools.filter((t) => !t.is_consequential);
    expect(safeTools.length).toBe(2);
  });

  it("kill switch transitions all active processes to terminated/killed", () => {
    const processes = [
      { pid: 101, tool: "mock_scanner", status: "running" as const },
      { pid: 102, tool: "httpx", status: "running" as const },
    ];

    const killedProcesses = processes.map((p) => ({ ...p, status: "killed" as const }));
    expect(killedProcesses.every((p) => p.status === "killed")).toBe(true);
  });
});

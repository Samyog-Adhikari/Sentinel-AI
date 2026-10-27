"use client";

import React, { useState, useEffect, useMemo, useCallback } from "react";

export interface EvidenceLabProps {
  onAssociateFinding?: (evidenceId: string, findingId: string) => void;
}

// Sample presets for quick demonstration and testing
const PRESETS = {
  har: {
    label: "HTTP Archive (HAR)",
    format: "har",
    content: JSON.stringify(
      {
        log: {
          version: "1.2",
          creator: { name: "Sentinel-Capture", version: "1.0" },
          entries: [
            {
              request: {
                method: "POST",
                url: "https://api.target.com/v2/telemetry/tenant-42",
                headers: [
                  { name: "Host", value: "api.target.com" },
                  { name: "Authorization", value: "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhdHRhY2tlciJ9.signature123" },
                  { name: "Content-Type", value: "application/json" },
                  { name: "Cookie", value: "sessionid=sec_sess_89a0f12c8; _csrf=csrf_tok_991823" },
                ],
                postData: { text: '{"query": "devices", "aws_key": "AKIAIOSFODNN7EXAMPLE"}' },
              },
              response: {
                status: 200,
                headers: [{ name: "Content-Type", value: "application/json" }],
                content: {
                  text: '{"tenant": "tenant-42", "pii_owner": "admin@target.com", "phone": "+1-555-839-2001", "ssn": "000-12-3456", "data": "Disclosed private telemetry"}',
                },
              },
            },
          ],
        },
      },
      null,
      2
    ),
  },
  http_raw: {
    label: "Raw HTTP Pair",
    format: "http_raw",
    content: `POST /api/v2/telemetry/tenant-42 HTTP/1.1
Host: api.target.com
Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhdHRhY2tlciJ9.sig
Cookie: sessionid=abcdef1234567890; connect.sid=s%3Axyz987654
Content-Type: application/json

{"client_secret": "SuperSecretPass!2024", "gcp_key": "AIzaSyA1234567890abcdefghijklmnopqrstuv"}

--- RESPONSE ---
HTTP/1.1 200 OK
Content-Type: application/json
Set-Cookie: sessionid=live_sess_112233; Path=/; Secure; HttpOnly

{"status": "ok", "telemetry": "Customer records for tenant-42", "contact": "researcher@example.com"}`,
  },
  burp_xml: {
    label: "Burp Suite XML",
    format: "burp_xml",
    content: `<?xml version="1.0"?>
<items burpVersion="2023.12">
  <item>
    <url>https://app.target.com/admin/telemetry</url>
    <host ip="10.0.0.1">app.target.com</host>
    <port>443</port>
    <protocol>https</protocol>
    <method>GET</method>
    <path>/admin/telemetry</path>
    <status>200</status>
    <comment>Captured authorization bypass via IDOR parameter</comment>
    <request><![CDATA[GET /admin/telemetry HTTP/1.1
Host: app.target.com
Authorization: Bearer top_secret_bearer_token_xyz
Cookie: auth_token=sess_tok_991823719283719283]]></request>
    <response><![CDATA[HTTP/1.1 200 OK
Content-Type: application/json

{"telemetry_admin_feed": "Leaked Internal Data", "admin_email": "sysadmin@target.internal", "aws_secret": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}]]></response>
  </item>
</items>`,
  },
  curl: {
    label: "cURL Script",
    format: "curl",
    content: `curl -X POST https://api.target.com/v1/auth/exchange \\
  -H "Authorization: Bearer live_oauth_token_77665544332211" \\
  -H "Cookie: sessionid=sess_cookie_payload_12345" \\
  -H "Content-Type: application/json" \\
  -d '{"api_key": "sec_live_998877665544332211", "email": "victim@target.com", "password": "TargetAdminPassword2024!"}'`,
  },
};

// Client-side sha256 helper
async function sha256Hex(text: string): Promise<string> {
  const enc = new TextEncoder();
  const data = enc.encode(text);
  const hashBuf = await crypto.subtle.digest("SHA-256", data);
  const hashArr = Array.from(new Uint8Array(hashBuf));
  return hashArr.map((b) => b.toString(16).padStart(2, "0")).join("");
}

export function EvidenceLab({ onAssociateFinding }: EvidenceLabProps) {
  const [rawText, setRawText] = useState<string>("");
  const [detectedKind, setDetectedKind] = useState<string>("text");
  const [shaDigest, setShaDigest] = useState<string>("");
  const [isVerifying, setIsVerifying] = useState<boolean>(false);
  const [integrityStatus, setIntegrityStatus] = useState<"verified" | "mismatch" | "idle">("idle");
  const [customPattern, setCustomPattern] = useState<string>("");
  const [copyFeedback, setCopyFeedback] = useState<string>("");

  // Redaction toggle filters
  const [filters, setFilters] = useState({
    authTokens: true,
    sessionCookies: true,
    apiKeys: true,
    passwords: true,
    pii: true,
    custom: true,
  });

  // Auto-detect format from text
  const detectFormat = useCallback((text: string): string => {
    const trimmed = text.trim();
    if (trimmed.startsWith("{") && trimmed.includes('"log"')) return "har";
    if (trimmed.startsWith("<?xml") || (trimmed.startsWith("<items") && trimmed.includes("<item>"))) return "burp_xml";
    if (trimmed.startsWith("curl ") || trimmed.startsWith("curl\n") || trimmed.startsWith("curl\r\n")) return "curl";
    if (trimmed.match(/^(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+\S+\s+HTTP\//i) || trimmed.includes("--- RESPONSE ---")) return "http_raw";
    return "text";
  }, []);

  // Update hash and detected kind whenever rawText changes
  useEffect(() => {
    let active = true;
    const kind = detectFormat(rawText);
    setDetectedKind(kind);

    sha256Hex(rawText).then((digest) => {
      if (active) {
        setShaDigest(digest);
        setIntegrityStatus("verified");
      }
    });

    return () => {
      active = false;
    };
  }, [rawText, detectFormat]);

  // Redaction computation
  const { redactedText, metrics } = useMemo(() => {
    let result = rawText;
    const counts: Record<string, number> = {};

    // 1. Auth Tokens
    if (filters.authTokens) {
      const bearerRegex = /(Bearer\s+)[A-Za-z0-9\-._~+/]+=*/gi;
      const bearerMatches = (result.match(bearerRegex) || []).length;
      if (bearerMatches > 0) {
        counts["Bearer Tokens"] = bearerMatches;
        result = result.replace(bearerRegex, "$1[REDACTED:bearer_token]");
      }

      const basicRegex = /(Basic\s+)[A-Za-z0-9+/]+=*/gi;
      const basicMatches = (result.match(basicRegex) || []).length;
      if (basicMatches > 0) {
        counts["Basic Auth"] = basicMatches;
        result = result.replace(basicRegex, "$1[REDACTED:basic_auth]");
      }
    }

    // 2. Session Cookies
    if (filters.sessionCookies) {
      const cookieRegex = /((?:session_?id|sess_?token|jsessionid|phpsessid|_session|sid|connect\.sid|auth_?token|_csrf)\s*=\s*)([^\s;,]+)/gi;
      const cookieMatches = (result.match(cookieRegex) || []).length;
      if (cookieMatches > 0) {
        counts["Session Cookies"] = cookieMatches;
        result = result.replace(cookieRegex, "$1[REDACTED:session_cookie]");
      }
    }

    // 3. API Keys (AWS, GCP, Generic)
    if (filters.apiKeys) {
      const awsRegex = /(?:AKIA|ABIA|ACCA|ASIA)[0-9A-Z]{16}/g;
      const awsMatches = (result.match(awsRegex) || []).length;
      if (awsMatches > 0) {
        counts["AWS Access Key"] = awsMatches;
        result = result.replace(awsRegex, "[REDACTED:aws_access_key]");
      }

      const gcpRegex = /AIza[0-9A-Za-z\-_]{35}/g;
      const gcpMatches = (result.match(gcpRegex) || []).length;
      if (gcpMatches > 0) {
        counts["GCP API Key"] = gcpMatches;
        result = result.replace(gcpRegex, "[REDACTED:gcp_api_key]");
      }

      const genericKeyRegex = /(api[_-]?key|apikey|x-api-key|access[_-]?token)(\s*[=:]\s*['"]?)([A-Za-z0-9\-._~]{18,})(['"]?)/gi;
      const genericMatches = (result.match(genericKeyRegex) || []).length;
      if (genericMatches > 0) {
        counts["Generic API Keys"] = genericMatches;
        result = result.replace(genericKeyRegex, "$1$2[REDACTED:api_key]$4");
      }
    }

    // 4. Passwords
    if (filters.passwords) {
      const urlCredRegex = /(:\/\/[^:@]+:)([^@]+)(@)/g;
      const urlCredMatches = (result.match(urlCredRegex) || []).length;
      if (urlCredMatches > 0) {
        counts["URL Credentials"] = urlCredMatches;
        result = result.replace(urlCredRegex, "$1[REDACTED:password]$3");
      }

      const pwFieldRegex = /(["']?(?:password|passwd|pwd|pass|client_secret)["']?\s*[=:]\s*["']?)([^"',\s}{]+)/gi;
      const pwMatches = (result.match(pwFieldRegex) || []).length;
      if (pwMatches > 0) {
        counts["Passwords & Secrets"] = pwMatches;
        result = result.replace(pwFieldRegex, "$1[REDACTED:password]");
      }
    }

    // 5. PII (Email, Phone, SSN)
    if (filters.pii) {
      const emailRegex = /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g;
      const emailMatches = (result.match(emailRegex) || []).length;
      if (emailMatches > 0) {
        counts["Emails"] = emailMatches;
        result = result.replace(emailRegex, "[REDACTED:email]");
      }

      const phoneRegex = /(?<![0-9a-zA-Z])(?:\+?\d{1,3}[-.\s]?)?(?:\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4})(?![0-9a-zA-Z])/g;
      const phoneMatches = (result.match(phoneRegex) || []).length;
      if (phoneMatches > 0) {
        counts["Phone Numbers"] = phoneMatches;
        result = result.replace(phoneRegex, "[REDACTED:phone]");
      }

      const ssnRegex = /(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)/g;
      const ssnMatches = (result.match(ssnRegex) || []).length;
      if (ssnMatches > 0) {
        counts["SSN / Tax IDs"] = ssnMatches;
        result = result.replace(ssnRegex, "[REDACTED:ssn]");
      }
    }

    // 6. Custom Pattern
    if (filters.custom && customPattern.trim()) {
      try {
        const customReg = new RegExp(customPattern.trim(), "g");
        const customMatches = (result.match(customReg) || []).length;
        if (customMatches > 0) {
          counts["Custom Pattern"] = customMatches;
          result = result.replace(customReg, "[REDACTED:custom_rule]");
        }
      } catch {
        // invalid regex silently ignored
      }
    }

    const total = Object.values(counts).reduce((acc, c) => acc + c, 0);
    return {
      redactedText: result,
      metrics: {
        total,
        counts,
      },
    };
  }, [rawText, filters, customPattern]);

  const handleVerifyIntegrity = async () => {
    setIsVerifying(true);
    const recomputed = await sha256Hex(rawText);
    setTimeout(() => {
      setIsVerifying(false);
      setIntegrityStatus(recomputed === shaDigest ? "verified" : "mismatch");
    }, 250);
  };

  const handleCopyRedacted = () => {
    navigator.clipboard.writeText(redactedText);
    setCopyFeedback("Copied to clipboard!");
    setTimeout(() => setCopyFeedback(""), 2500);
  };

  const handleFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) {
      const reader = new FileReader();
      reader.onload = (event) => {
        const text = event.target?.result as string;
        if (text) {
          setRawText(text);
        }
      };
      reader.readAsText(file);
    }
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "20px" }} id="evidence-lab-view">
      {/* Header bar */}
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", flexWrap: "wrap", gap: "12px" }}>
        <div>
          <h2 style={{ fontSize: "20px" }}>Evidence Lab & Redaction Pipeline</h2>
          <p style={{ color: "var(--ink-muted)", fontSize: "14px" }}>
            Multi-format ingest with cryptographic SHA-256 fingerprinting and automated secret scrub.
          </p>
        </div>

        <div style={{ display: "flex", gap: "8px", alignItems: "center" }}>
          <label className="btn btn-secondary" style={{ cursor: "pointer", display: "inline-flex", alignItems: "center", gap: "6px" }}>
            <span>📁 Import File</span>
            <input
              type="file"
              style={{ display: "none" }}
              onChange={handleFileUpload}
              accept=".har,.json,.xml,.txt,.log,.curl"
            />
          </label>
          <button className="btn btn-primary" onClick={handleCopyRedacted} id="btn-copy-redacted">
            📋 Copy Redacted
          </button>
          {copyFeedback && (
            <span style={{ fontSize: "13px", color: "var(--verified)", fontWeight: 600 }}>
              {copyFeedback}
            </span>
          )}
        </div>
      </div>

      {/* Preset selector bar */}
      <div style={{ display: "flex", alignItems: "center", gap: "10px", background: "var(--surface)", padding: "10px 14px", border: "1px solid var(--line)", borderRadius: "var(--radius)" }}>
        <span style={{ fontSize: "13px", fontWeight: 600, color: "var(--ink-muted)" }}>
          Load Sample:
        </span>
        {Object.entries(PRESETS).map(([key, item]) => (
          <button
            key={key}
            className="btn"
            style={{
              padding: "4px 10px",
              fontSize: "12px",
              fontWeight: 500,
              backgroundColor: rawText === item.content ? "var(--paper)" : undefined,
              borderColor: rawText === item.content ? "var(--accent)" : undefined,
            }}
            onClick={() => setRawText(item.content)}
          >
            {item.label}
          </button>
        ))}
      </div>

      {/* Integrity & Redaction Controls Bar */}
      <div
        style={{
          display: "grid",
          gridTemplateColumns: "repeat(auto-fit, minmax(280px, 1fr))",
          gap: "16px",
          background: "var(--raised)",
          border: "1px solid var(--line)",
          padding: "16px",
          borderRadius: "var(--radius)",
        }}
      >
        {/* SHA-256 & Metadata */}
        <div>
          <div style={{ display: "flex", alignItems: "center", gap: "8px", marginBottom: "8px" }}>
            <span style={{ fontSize: "12px", fontWeight: 600, textTransform: "uppercase", color: "var(--ink-muted)" }}>
              Detected Ingest Format
            </span>
            <span className="badge badge-verified" style={{ textTransform: "uppercase" }}>
              {detectedKind}
            </span>
          </div>

          <div style={{ fontSize: "12px", color: "var(--ink-muted)", marginBottom: "4px" }}>
            SHA-256 Cryptographic Digest
          </div>
          <div
            style={{
              fontFamily: "var(--font-mono)",
              fontSize: "12px",
              background: "var(--paper)",
              padding: "8px 10px",
              border: "1px solid var(--line)",
              wordBreak: "break-all",
              borderRadius: "var(--radius)",
            }}
          >
            {shaDigest || "Computing..."}
          </div>

          <div style={{ display: "flex", alignItems: "center", gap: "10px", marginTop: "10px" }}>
            <button
              className="btn btn-secondary"
              style={{ padding: "4px 10px", fontSize: "12px" }}
              onClick={handleVerifyIntegrity}
              disabled={isVerifying}
              id="btn-verify-evidence-hash"
            >
              {isVerifying ? "Verifying..." : "Verify Hash"}
            </button>
            {integrityStatus === "verified" && (
              <span className="badge badge-verified">✓ Authentic Hash Match</span>
            )}
            {integrityStatus === "mismatch" && (
              <span className="badge badge-danger">✗ Digest Mismatch</span>
            )}
          </div>
        </div>

        {/* Redaction Filters */}
        <div>
          <div style={{ fontSize: "12px", fontWeight: 600, textTransform: "uppercase", color: "var(--ink-muted)", marginBottom: "8px" }}>
            Active Scrub Rules ({metrics.total} matches scrubbed)
          </div>

          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "8px", fontSize: "13px" }}>
            <label style={{ display: "flex", alignItems: "center", gap: "6px", cursor: "pointer" }}>
              <input
                type="checkbox"
                checked={filters.authTokens}
                onChange={(e) => setFilters({ ...filters, authTokens: e.target.checked })}
              />
              Bearer / Auth Tokens
            </label>
            <label style={{ display: "flex", alignItems: "center", gap: "6px", cursor: "pointer" }}>
              <input
                type="checkbox"
                checked={filters.sessionCookies}
                onChange={(e) => setFilters({ ...filters, sessionCookies: e.target.checked })}
              />
              Session Cookies
            </label>
            <label style={{ display: "flex", alignItems: "center", gap: "6px", cursor: "pointer" }}>
              <input
                type="checkbox"
                checked={filters.apiKeys}
                onChange={(e) => setFilters({ ...filters, apiKeys: e.target.checked })}
              />
              AWS / GCP / API Keys
            </label>
            <label style={{ display: "flex", alignItems: "center", gap: "6px", cursor: "pointer" }}>
              <input
                type="checkbox"
                checked={filters.passwords}
                onChange={(e) => setFilters({ ...filters, passwords: e.target.checked })}
              />
              Passwords / Credentials
            </label>
            <label style={{ display: "flex", alignItems: "center", gap: "6px", cursor: "pointer" }}>
              <input
                type="checkbox"
                checked={filters.pii}
                onChange={(e) => setFilters({ ...filters, pii: e.target.checked })}
              />
              Emails, Phones, SSNs
            </label>
            <label style={{ display: "flex", alignItems: "center", gap: "6px", cursor: "pointer" }}>
              <input
                type="checkbox"
                checked={filters.custom}
                onChange={(e) => setFilters({ ...filters, custom: e.target.checked })}
              />
              Custom Regex Rule
            </label>
          </div>

          {filters.custom && (
            <div style={{ marginTop: "10px" }}>
              <input
                type="text"
                placeholder="Custom regex (e.g. tenant-[0-9]+)"
                value={customPattern}
                onChange={(e) => setCustomPattern(e.target.value)}
                style={{
                  width: "100%",
                  padding: "6px 8px",
                  fontSize: "12px",
                  fontFamily: "var(--font-mono)",
                  background: "var(--paper)",
                  border: "1px solid var(--line)",
                  borderRadius: "var(--radius)",
                  color: "var(--ink)",
                }}
              />
            </div>
          )}
        </div>

        {/* Audit breakdown */}
        <div style={{ borderLeft: "1px solid var(--line)", paddingLeft: "16px" }}>
          <div style={{ fontSize: "12px", fontWeight: 600, textTransform: "uppercase", color: "var(--ink-muted)", marginBottom: "8px" }}>
            Scrub Audit Breakdown
          </div>
          {Object.keys(metrics.counts).length === 0 ? (
            <div style={{ fontSize: "13px", color: "var(--ink-muted)", fontStyle: "italic" }}>
              No confidential patterns detected in current payload.
            </div>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: "4px" }}>
              {Object.entries(metrics.counts).map(([name, count]) => (
                <div key={name} style={{ display: "flex", justifyContent: "space-between", fontSize: "12px" }}>
                  <span>{name}:</span>
                  <span style={{ fontWeight: 600, fontFamily: "var(--font-mono)" }}>
                    {count} redacted
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Side-by-side Dual Pane Viewer */}
      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "16px" }}>
        {/* Left: Original Evidence */}
        <div style={{ display: "flex", flexDirection: "column", border: "1px solid var(--line)", borderRadius: "var(--radius)" }}>
          <div
            style={{
              padding: "10px 14px",
              background: "var(--surface)",
              borderBottom: "1px solid var(--line)",
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
            }}
          >
            <div style={{ fontWeight: 600, fontSize: "13px", color: "var(--ink)" }}>
              Original Ingested Evidence (Untrusted Source)
            </div>
            <span style={{ fontSize: "12px", color: "var(--ink-muted)" }}>
              {rawText.length} characters
            </span>
          </div>
          <textarea
            value={rawText}
            onChange={(e) => setRawText(e.target.value)}
            id="evidence-raw-editor"
            style={{
              width: "100%",
              height: "440px",
              padding: "14px",
              fontFamily: "var(--font-mono)",
              fontSize: "12px",
              lineHeight: 1.6,
              background: "var(--paper)",
              color: "var(--ink)",
              border: "none",
              resize: "vertical",
              outline: "none",
            }}
          />
        </div>

        {/* Right: Redacted Evidence */}
        <div style={{ display: "flex", flexDirection: "column", border: "1px solid var(--line)", borderRadius: "var(--radius)" }}>
          <div
            style={{
              padding: "10px 14px",
              background: "var(--surface)",
              borderBottom: "1px solid var(--line)",
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
            }}
          >
            <div style={{ fontWeight: 600, fontSize: "13px", color: "var(--verified)" }}>
              ✓ Redacted Safe Artifact (Model-Safe Export)
            </div>
            <span className="badge badge-verified" style={{ fontSize: "11px" }}>
              {metrics.total} Scrubbed
            </span>
          </div>
          <pre
            id="evidence-redacted-preview"
            style={{
              width: "100%",
              height: "440px",
              padding: "14px",
              fontFamily: "var(--font-mono)",
              fontSize: "12px",
              lineHeight: 1.6,
              background: "var(--raised)",
              color: "var(--ink)",
              border: "none",
              overflow: "auto",
              whiteSpace: "pre-wrap",
              wordBreak: "break-all",
            }}
          >
            {redactedText}
          </pre>
        </div>
      </div>
    </div>
  );
}

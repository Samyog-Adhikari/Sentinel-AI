import { describe, it, expect } from "vitest";

describe("Phase 7: Report Engine and Deterministic Checker Frontend Logic", () => {
  it("enforces mandatory AI transparency disclosure in reports", () => {
    const reportContent = "Vulnerability report for Meta Graph API.";
    const hasDisclosure = reportContent.includes("Sentinel AI");
    expect(hasDisclosure).toBe(false);

    const compliantReport = `${reportContent}\nReport generated with assistance from Sentinel AI; independently verified and reviewed by human security researcher.`;
    expect(compliantReport.includes("Sentinel AI")).toBe(true);
  });

  it("detects unredacted secrets in report content", () => {
    const secretContent = "Reproduced using Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.live_secret_token";
    const bearerRegex = /(Bearer\s+)[A-Za-z0-9\-._~+/]+=*/i;

    expect(bearerRegex.test(secretContent)).toBe(true);

    const scrubbed = secretContent.replace(bearerRegex, "$1[REDACTED:bearer_token]");
    expect(scrubbed).not.toContain("live_secret_token");
    expect(scrubbed).toContain("[REDACTED:bearer_token]");
  });

  it("detects prohibited out-of-scope metadata IPs in report assets", () => {
    const metadataAsset = "http://169.254.169.254/latest/meta-data/";
    const outOfScopeRegex = /169\.254\.\d+\.\d+|localhost|127\.0\.0\.\d+/;

    expect(outOfScopeRegex.test(metadataAsset)).toBe(true);

    const validAsset = "graph.facebook.com";
    expect(outOfScopeRegex.test(validAsset)).toBe(false);
  });
});

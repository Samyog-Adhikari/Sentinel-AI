import { describe, it, expect } from "vitest";
import type { Finding, ProgramProfile } from "@sentinel-ai/shared-schemas";

describe("Shared Schemas Type Integration", () => {
  it("imports and validates domain model types", () => {
    const finding: Partial<Finding> = {
      id: "fnd-test-01",
      title: "Test IDOR",
      state: "verified",
      severity: "high",
    };
    expect(finding.id).toBe("fnd-test-01");
    expect(finding.state).toBe("verified");
  });
});

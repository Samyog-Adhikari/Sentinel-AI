import { describe, it, expect, vi, beforeEach } from "vitest";
import { RuntimeApiClient } from "../lib/api";
import type { ActionProposal, ScopeEvaluationResult } from "@sentinel-ai/shared-schemas";

describe("RuntimeApiClient", () => {
  let client: RuntimeApiClient;

  beforeEach(() => {
    client = new RuntimeApiClient({
      baseUrl: "http://127.0.0.1:8765",
      authToken: "test-token-xyz",
    });
    vi.restoreAllMocks();
  });

  it("sends correct bearer token and CSRF header", async () => {
    const mockFetch = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => [{ id: "prog-meta-whitehat", name: "Meta Bug Bounty" }],
    });
    globalThis.fetch = mockFetch;

    const programs = await client.listPrograms();
    expect(programs).toHaveLength(1);
    expect(programs[0].id).toBe("prog-meta-whitehat");

    expect(mockFetch).toHaveBeenCalledWith(
      "http://127.0.0.1:8765/v1/programs",
      expect.objectContaining({
        headers: expect.any(Headers),
      }),
    );

    const callHeaders = mockFetch.mock.calls[0][1].headers as Headers;
    expect(callHeaders.get("Authorization")).toBe("Bearer test-token-xyz");
    expect(callHeaders.get("X-CSRF-Token")).toBe("test-token-xyz");
  });

  it("posts scope proposals to /v1/scope/evaluate", async () => {
    const expectedResult: ScopeEvaluationResult = {
      decision: "allow",
      reasons: ["Target matched in-scope wildcard *.instagram.com"],
      rule_ids: ["RULE-01-HOST-CHECK", "RULE-05-IN-SCOPE-MATCH"],
      normalized_target: "https://instagram.com/api",
      payload_hash: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      evaluated_at: new Date().toISOString(),
    };

    const mockFetch = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => expectedResult,
    });
    globalThis.fetch = mockFetch;

    const proposal: ActionProposal = {
      action_type: "http_request",
      tool: "curl",
      target: "https://instagram.com/api",
    };

    const result = await client.evaluateScope(proposal, "prog-meta-whitehat");
    expect(result.decision).toBe("allow");
    expect(result.rule_ids).toContain("RULE-05-IN-SCOPE-MATCH");

    const callOptions = mockFetch.mock.calls[0][1];
    expect(callOptions.method).toBe("POST");
    expect(JSON.parse(callOptions.body)).toEqual(proposal);
  });
});

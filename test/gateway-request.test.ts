import { describe, expect, it } from "vitest";
import { GatewayRequestSchema } from "../src/gateway/request-schema.js";

describe("GatewayRequestSchema", () => {
  const validRequest = {
    mandateId: "mandate-001",
    action: "github.issue.create",
    resource: "repo:owner/project",
    params: {},
  };

  it("accepts a valid request", () => {
    expect(GatewayRequestSchema.safeParse(validRequest).success).toBe(true);
  });

  it("accepts an optional approval", () => {
    expect(
      GatewayRequestSchema.safeParse({
        ...validRequest,
        approval: { signature: "0x123" },
      }).success,
    ).toBe(true);
  });

  it("rejects an agent-supplied identity", () => {
    expect(
      GatewayRequestSchema.safeParse({
        ...validRequest,
        agentId: "attacker-agent",
      }).success,
    ).toBe(false);
  });

  it("rejects an owner address supplied by the agent", () => {
    expect(
      GatewayRequestSchema.safeParse({
        ...validRequest,
        ownerAddress: "0x0000000000000000000000000000000000000001",
      }).success,
    ).toBe(false);
  });

  it("rejects unexpected fields", () => {
    expect(
      GatewayRequestSchema.safeParse({
        ...validRequest,
        revoked: false,
      }).success,
    ).toBe(false);
  });

  it("rejects missing required fields", () => {
    expect(
      GatewayRequestSchema.safeParse({
        mandateId: "mandate-001",
        action: "github.issue.create",
      }).success,
    ).toBe(false);
  });

  it("rejects empty identifiers and whitespace-only values", () => {
    expect(
      GatewayRequestSchema.safeParse({
        ...validRequest,
        mandateId: "   ",
      }).success,
    ).toBe(false);
  });
});

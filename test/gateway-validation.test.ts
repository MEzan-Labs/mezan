import { describe, expect, it, vi } from "vitest";
import { evaluateGatewayRequest } from "../src/gateway/policy-service.js";
import type { Mandate } from "../src/core/authorization.js";

const mandate: Mandate = {
  id: "mandate-001",
  ownerAddress: "0x0000000000000000000000000000000000000001",
  agentAddress: "0x0000000000000000000000000000000000000003",
  agentId: "agent-001",
  allowedActions: ["github.issue.read"],
  deniedActions: [],
  allowedResources: ["repo:owner/project"],
  requiresApprovalActions: [],
  expiresAt: 2_000_000_000_000,
  revoked: false,
};

const request = {
  mandateId: "mandate-001",
  action: "github.issue.read",
  resource: "repo:owner/project",
  params: {},
};

function dependencies(storedMandate: unknown = mandate) {
  return {
    getMandate: vi.fn().mockResolvedValue(storedMandate),
    getMandateStatus: vi.fn().mockResolvedValue("ACTIVE"),
    approvalDomain: { name: "Test", version: "1", chainId: 31337 },
    nonceStore: {} as never,
    now: () => 1_900_000_000_000,
  };
}

describe("Gateway runtime validation", () => {
  it("rejects malformed requests before mandate lookup", async () => {
    const deps = dependencies();

    const result = await evaluateGatewayRequest({
      request: { ...request, agentId: "attacker" },
      authenticatedAgent: { agentId: "agent-001", agentAddress: mandate.agentAddress },
      dependencies: deps,
    });

    expect(result).toEqual({
      status: "DENY",
      reason: "INVALID_GATEWAY_REQUEST",
    });
    expect(deps.getMandate).not.toHaveBeenCalled();
  });

  it("rejects a mandate with an invalid owner address", async () => {
    const deps = dependencies({
      ...mandate,
      ownerAddress: "not-an-address",
    });

    const result = await evaluateGatewayRequest({
      request,
      authenticatedAgent: { agentId: "agent-001", agentAddress: mandate.agentAddress },
      dependencies: deps,
    });

    expect(result.reason).toBe("INVALID_MANDATE");
  });

  it("rejects malformed permission entries", async () => {
    const deps = dependencies({
      ...mandate,
      allowedActions: ["github.issue.read", "   "],
    });

    const result = await evaluateGatewayRequest({
      request,
      authenticatedAgent: { agentId: "agent-001", agentAddress: mandate.agentAddress },
      dependencies: deps,
    });

    expect(result.reason).toBe("INVALID_MANDATE");
  });

  it("rejects a mandate whose stored ID differs from the requested ID", async () => {
    const deps = dependencies({
      ...mandate,
      id: "different-mandate",
    });

    const result = await evaluateGatewayRequest({
      request,
      authenticatedAgent: { agentId: "agent-001", agentAddress: mandate.agentAddress },
      dependencies: deps,
    });

    expect(result.reason).toBe("MANDATE_ID_MISMATCH");
  });

  it("rejects unexpected mandate properties", async () => {
    const deps = dependencies({
      ...mandate,
      admin: true,
    });

    const result = await evaluateGatewayRequest({
      request,
      authenticatedAgent: { agentId: "agent-001", agentAddress: mandate.agentAddress },
      dependencies: deps,
    });

    expect(result.reason).toBe("INVALID_MANDATE");
  });
  it("rejects permission arrays exceeding the configured limit", async () => {
    const deps = dependencies({
      ...mandate,
      allowedActions: Array.from(
        { length: 65 },
        (_, index) => `github.action.${index}`
      ),
    });

    const result = await evaluateGatewayRequest({
      request,
      authenticatedAgent: { agentId: "agent-001", agentAddress: mandate.agentAddress },
      dependencies: deps,
    });

    expect(result.reason).toBe("INVALID_MANDATE");
  });

});

import { describe, expect, it, vi } from "vitest";
import { getAddress } from "ethers";
import { evaluateGatewayRequest } from "../src/gateway/policy-service.js";
import type { Mandate } from "../src/core/authorization.js";
import type { GatewayRequest } from "../src/gateway/request-schema.js";

const mandate: Mandate = {
  id: "mandate-001",
  ownerAddress: "0x0000000000000000000000000000000000000001",
  agentAddress: "0x0000000000000000000000000000000000000003",
  agentId: "agent-001",
  allowedActions: ["github.issue.create", "github.repo.delete"],
  deniedActions: ["github.repo.delete"],
  allowedResources: ["repo:owner/project"],
  requiresApprovalActions: ["github.issue.create"],
  expiresAt: 2_000_000_000_000,
  revoked: false,
};

const request: GatewayRequest = {
  mandateId: "mandate-001",
  action: "github.issue.create",
  resource: "repo:owner/project",
  params: {},
};

function dependencies(overrides: Record<string, unknown> = {}) {
  return {
    getMandate: vi.fn().mockResolvedValue(mandate),
    getMandateStatus: vi.fn().mockResolvedValue("ACTIVE"),
    approvalDomain: { name: "Test", version: "1", chainId: 31337 },
    nonceStore: {} as never,
    now: () => 1_900_000_000_000,
    ...overrides,
  };
}

describe("Gateway policy service", () => {
  it("denies an unknown mandate", async () => {
    const deps = dependencies({
      getMandate: vi.fn().mockResolvedValue(null),
    });

    const result = await evaluateGatewayRequest({
      request,
      authenticatedAgent: { agentId: "agent-001", agentAddress: mandate.agentAddress },
      dependencies: deps,
    });

    expect(result).toEqual({
      status: "DENY",
      reason: "MANDATE_NOT_FOUND",
    });
  });

  it("fails closed when mandate lookup fails", async () => {
    const deps = dependencies({
      getMandate: vi.fn().mockRejectedValue(new Error("database unavailable")),
    });

    const result = await evaluateGatewayRequest({
      request,
      authenticatedAgent: { agentId: "agent-001", agentAddress: mandate.agentAddress },
      dependencies: deps,
    });

    expect(result.reason).toBe("MANDATE_LOOKUP_FAILED");
  });

  it("denies an agent that does not match the mandate", async () => {
    const result = await evaluateGatewayRequest({
      request,
      authenticatedAgent: { agentId: "attacker-agent", agentAddress: mandate.agentAddress },
      dependencies: dependencies(),
    });

    expect(result).toEqual({
      status: "DENY",
      reason: "AGENT_MISMATCH",
    });
  });

  it("denies explicitly prohibited actions", async () => {
    const result = await evaluateGatewayRequest({
      request: {
        ...request,
        action: "github.repo.delete",
      },
      authenticatedAgent: { agentId: "agent-001", agentAddress: mandate.agentAddress },
      dependencies: dependencies(),
    });

    expect(result.reason).toBe("ACTION_EXPLICITLY_DENIED");
  });

  it("denies resources outside the mandate", async () => {
    const result = await evaluateGatewayRequest({
      request: {
        ...request,
        resource: "repo:other/private",
      },
      authenticatedAgent: { agentId: "agent-001", agentAddress: mandate.agentAddress },
      dependencies: dependencies(),
    });

    expect(result.reason).toBe("RESOURCE_NOT_PERMITTED");
  });

  it("requires owner approval for sensitive actions", async () => {
    const result = await evaluateGatewayRequest({
      request,
      authenticatedAgent: { agentId: "agent-001", agentAddress: mandate.agentAddress },
      dependencies: dependencies(),
    });

    expect(result).toEqual({
      status: "DENY",
      reason: "OWNER_APPROVAL_REQUIRED",
    });
  });

  it("denies invalid authenticated identity", async () => {
    const deps = dependencies();

    const result = await evaluateGatewayRequest({
      request,
      authenticatedAgent: { agentId: " ", agentAddress: mandate.agentAddress },
      dependencies: deps,
    });

    expect(result.reason).toBe("INVALID_AGENT_IDENTITY");
    expect(deps.getMandate).not.toHaveBeenCalled();
  });

  it("rejects a malformed agent address before mandate lookup", async () => {
    const deps = dependencies();

    const result = await evaluateGatewayRequest({
      request,
      authenticatedAgent: {
        agentId: "agent-001",
        agentAddress: "not-an-ethereum-address",
      },
      dependencies: deps,
    });

    expect(result).toEqual({
      status: "DENY",
      reason: "INVALID_AGENT_IDENTITY",
    });
    expect(deps.getMandate).not.toHaveBeenCalled();
  });

  it("rejects a valid agent address that differs from the mandate", async () => {
    const deps = dependencies();

    const result = await evaluateGatewayRequest({
      request,
      authenticatedAgent: {
        agentId: "agent-001",
        agentAddress: "0x0000000000000000000000000000000000000004",
      },
      dependencies: deps,
    });

    expect(result).toEqual({
      status: "DENY",
      reason: "AGENT_ADDRESS_MISMATCH",
    });
    expect(deps.getMandate).toHaveBeenCalledOnce();
    expect(deps.getMandateStatus).not.toHaveBeenCalled();
  });

  it("accepts an equivalent agent address with different casing", async () => {
    const checksummedAddress = getAddress(
      "0x5b38da6a701c568545dcfcb03fcb875f56beddc4",
    );

    const deps = dependencies({
      getMandate: vi.fn().mockResolvedValue({
        ...mandate,
        agentAddress: checksummedAddress,
      }),
    });

    const result = await evaluateGatewayRequest({
      request,
      authenticatedAgent: {
        agentId: "agent-001",
        agentAddress: checksummedAddress.toLowerCase(),
      },
      dependencies: deps,
    });

    expect(result.reason).toBe("OWNER_APPROVAL_REQUIRED");
  });

  it("denies invalid clock values", async () => {
    const result = await evaluateGatewayRequest({
      request,
      authenticatedAgent: { agentId: "agent-001", agentAddress: mandate.agentAddress },
      dependencies: dependencies({ now: () => Number.NaN }),
    });

    expect(result.reason).toBe("INVALID_TIME");
  });
  it("rejects invalid parameters before mandate lookup", async () => {
    const deps = dependencies();

    const result = await evaluateGatewayRequest({
      request: { ...request, params: { invalid: 1n } },
      authenticatedAgent: { agentId: "agent-001", agentAddress: mandate.agentAddress },
      dependencies: deps,
    });

    expect(result).toEqual({
      status: "DENY",
      reason: "INVALID_PARAMS",
    });
    expect(deps.getMandate).not.toHaveBeenCalled();
  });

  it("returns a deeply frozen parameter snapshot on ALLOW", async () => {
    const originalParams = {
      issue: { title: "original title" },
    };
    const deps = dependencies({
      getMandate: vi.fn().mockResolvedValue({
        ...mandate,
        requiresApprovalActions: [],
      }),
    });

    const result = await evaluateGatewayRequest({
      request: { ...request, params: originalParams },
      authenticatedAgent: { agentId: "agent-001", agentAddress: mandate.agentAddress },
      dependencies: deps,
    });

    expect(result.status).toBe("ALLOW");

    if (result.status === "ALLOW") {
      expect(result.params).toEqual(originalParams);
      expect(Object.isFrozen(result.params)).toBe(true);
      expect(Object.isFrozen(result.params.issue)).toBe(true);
    }

    originalParams.issue.title = "mutated title";

    if (result.status === "ALLOW") {
      expect(result.params.issue).toEqual({ title: "original title" });
    }
  });

  it("fails closed when the clock dependency throws", async () => {
    const result = await evaluateGatewayRequest({
      request,
      authenticatedAgent: { agentId: "agent-001", agentAddress: mandate.agentAddress },
      dependencies: dependencies({
        now: () => {
          throw new Error("clock unavailable");
        },
      }),
    });

    expect(result).toEqual({
      status: "DENY",
      reason: "CLOCK_UNAVAILABLE",
    });
  });

  it("denies a mandate revoked by the authoritative source", async () => {
    const deps = dependencies({
      getMandateStatus: vi.fn().mockResolvedValue("REVOKED"),
    });

    const result = await evaluateGatewayRequest({
      request: {
        ...request,
        approval: { invalid: true },
      },
      authenticatedAgent: { agentId: "agent-001", agentAddress: mandate.agentAddress },
      dependencies: deps,
    });

    expect(result).toEqual({
      status: "DENY",
      reason: "MANDATE_REVOKED",
    });
  });

  it("fails closed when the revocation source is unavailable", async () => {
    const deps = dependencies({
      getMandateStatus: vi.fn().mockRejectedValue(
        new Error("RPC unavailable")
      ),
    });

    const result = await evaluateGatewayRequest({
      request,
      authenticatedAgent: { agentId: "agent-001", agentAddress: mandate.agentAddress },
      dependencies: deps,
    });

    expect(result).toEqual({
      status: "DENY",
      reason: "MANDATE_STATUS_UNAVAILABLE",
    });
  });

  it("rejects an invalid authoritative revocation response", async () => {
    const deps = dependencies({
      getMandateStatus: vi.fn().mockResolvedValue("false" as never),
    });

    const result = await evaluateGatewayRequest({
      request,
      authenticatedAgent: { agentId: "agent-001", agentAddress: mandate.agentAddress },
      dependencies: deps,
    });

    expect(result).toEqual({
      status: "DENY",
      reason: "INVALID_MANDATE_STATUS",
    });
  });


  it.each([
    { status: "EXPIRED", reason: "MANDATE_EXPIRED" },
    { status: "NOT_FOUND", reason: "MANDATE_NOT_FOUND" },
    { status: "MISMATCH", reason: "MANDATE_CHAIN_MISMATCH" },
    { status: "UNAVAILABLE", reason: "MANDATE_STATUS_UNAVAILABLE" },
  ] as const)(
    "denies mandate status $status with $reason",
    async ({ status, reason }) => {
      const deps = dependencies({
        getMandateStatus: vi.fn().mockResolvedValue(status),
      });

      const result = await evaluateGatewayRequest({
        request,
        authenticatedAgent: { agentId: "agent-001", agentAddress: mandate.agentAddress },
        dependencies: deps,
      });

      expect(result).toEqual({
        status: "DENY",
        reason,
      });
    },
  );

});

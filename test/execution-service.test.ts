import { describe, expect, it, vi } from "vitest";
import type { Mandate } from "../src/core/authorization.js";
import {
  executeGatewayAction,
  type ExecutionDependencies,
} from "../src/gateway/execution-service.js";

const mandate: Mandate = {
  id: "mandate-001",
  ownerAddress: "0x0000000000000000000000000000000000000001",
  agentAddress: "0x0000000000000000000000000000000000000003",
  agentId: "agent-001",
  allowedActions: ["github.repo.read"],
  deniedActions: [],
  allowedResources: ["repo:owner/project"],
  requiresApprovalActions: [],
  expiresAt: 2_000_000_000_000,
  revoked: false,
};

const request = {
  mandateId: mandate.id,
  action: "github.repo.read",
  resource: "repo:owner/project",
  params: {},
};

function makeDependencies(
  overrides: Record<string, unknown> = {},
) {
  return {
    getMandate: vi.fn().mockResolvedValue(mandate),
    getMandateStatus: vi.fn().mockResolvedValue("ACTIVE"),
    approvalDomain: {
      name: "Test",
      version: "1",
      chainId: 31337,
    },
    nonceStore: {} as never,
    now: () => 1_900_000_000_000,
    executeAction: vi.fn().mockResolvedValue({
      success: true,
      data: "test-result",
    }),
    ...overrides,
  } as ExecutionDependencies;
}

describe("Gateway execution service", () => {
  it("executes an authorized action", async () => {
    const dependencies = makeDependencies();

    const result = await executeGatewayAction({
      request,
      authenticatedAgent: { agentId: "agent-001", agentAddress: mandate.agentAddress },
      dependencies,
    });

    expect(result).toEqual({
      status: "EXECUTED",
      result: {
        success: true,
        data: "test-result",
      },
    });

    expect(dependencies.getMandateStatus).toHaveBeenCalledTimes(2);
    expect(dependencies.executeAction).toHaveBeenCalledTimes(1);
  });

  it("executes using the immutable parameter snapshot despite request mutation", async () => {
    const originalParams = {
      nested: { title: "authorized title" },
    };
    const mutableRequest = {
      ...request,
      params: originalParams,
    };

    const getMandateStatus = vi.fn()
      .mockResolvedValueOnce("ACTIVE")
      .mockImplementationOnce(() => {
        originalParams.nested.title = "mutated title";
        return Promise.resolve("ACTIVE");
      });

    const dependencies = makeDependencies({ getMandateStatus });

    const result = await executeGatewayAction({
      request: mutableRequest,
      authenticatedAgent: { agentId: "agent-001", agentAddress: mandate.agentAddress },
      dependencies,
    });

    expect(result.status).toBe("EXECUTED");
    expect(dependencies.executeAction).toHaveBeenCalledTimes(1);

    const executedAction = vi.mocked(dependencies.executeAction).mock.calls[0][0];

    expect(executedAction.params).toEqual({
      nested: { title: "authorized title" },
    });
    expect(Object.isFrozen(executedAction.params)).toBe(true);
    expect(Object.isFrozen(executedAction.params.nested)).toBe(true);
    expect(originalParams.nested.title).toBe("mutated title");
  });

  it("never calls the adapter when policy denies the request", async () => {
    const dependencies = makeDependencies();

    const result = await executeGatewayAction({
      request,
      authenticatedAgent: { agentId: "attacker-agent", agentAddress: mandate.agentAddress },
      dependencies,
    });

    expect(result).toEqual({
      status: "DENIED",
      reason: "AGENT_MISMATCH",
    });

    expect(dependencies.executeAction).not.toHaveBeenCalled();
  });

  it("denies execution if the mandate is revoked at the final check", async () => {
    const dependencies = makeDependencies({
      getMandateStatus: vi.fn()
        .mockResolvedValueOnce("ACTIVE")
        .mockResolvedValueOnce("REVOKED"),
    });

    const result = await executeGatewayAction({
      request,
      authenticatedAgent: { agentId: "agent-001", agentAddress: mandate.agentAddress },
      dependencies,
    });

    expect(result).toEqual({
      status: "DENIED",
      reason: "MANDATE_REVOKED",
    });

    expect(dependencies.getMandateStatus).toHaveBeenCalledTimes(2);
    expect(dependencies.executeAction).not.toHaveBeenCalled();
  });

  it("fails closed if the final revocation check throws", async () => {
    const dependencies = makeDependencies({
      getMandateStatus: vi.fn()
        .mockResolvedValueOnce("ACTIVE")
        .mockRejectedValueOnce(new Error("RPC unavailable")),
    });

    const result = await executeGatewayAction({
      request,
      authenticatedAgent: { agentId: "agent-001", agentAddress: mandate.agentAddress },
      dependencies,
    });

    expect(result).toEqual({
      status: "DENIED",
      reason: "MANDATE_STATUS_UNAVAILABLE",
    });

    expect(dependencies.executeAction).not.toHaveBeenCalled();
  });

  it("fails closed if the final revocation response is invalid", async () => {
    const dependencies = makeDependencies({
      getMandateStatus: vi.fn()
        .mockResolvedValueOnce("ACTIVE")
        .mockResolvedValueOnce("false" as never),
    });

    const result = await executeGatewayAction({
      request,
      authenticatedAgent: { agentId: "agent-001", agentAddress: mandate.agentAddress },
      dependencies,
    });

    expect(result).toEqual({
      status: "DENIED",
      reason: "INVALID_MANDATE_STATUS",
    });

    expect(dependencies.executeAction).not.toHaveBeenCalled();
  });

  it("reports adapter failures without claiming execution succeeded", async () => {
    const dependencies = makeDependencies({
      executeAction: vi.fn().mockRejectedValue(
        new Error("External API unavailable"),
      ),
    });

    const result = await executeGatewayAction({
      request,
      authenticatedAgent: { agentId: "agent-001", agentAddress: mandate.agentAddress },
      dependencies,
    });

    expect(result).toEqual({
      status: "FAILED",
      reason: "ACTION_EXECUTION_FAILED",
    });

    expect(dependencies.executeAction).toHaveBeenCalledTimes(1);
  });
});

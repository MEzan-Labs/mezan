import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { ApprovalNonceStore } from "../src/identity/nonce-store.js";
import { MandateStore } from "../src/mandates/mandate-store.js";
import { createMandateStorePolicyDependencies } from "../src/gateway/mandate-store-adapter.js";
import { evaluateGatewayRequest } from "../src/gateway/policy-service.js";
import { executeGatewayAction } from "../src/gateway/execution-service.js";

const NOW = 1_900_000_000_000;

const domain = {
  name: "HARBOR Agent Authorization",
  version: "1",
  chainId: 31337,
};

describe("MandateStore gateway adapter", () => {
  let directory: string;
  let mandateStore: MandateStore;
  let nonceStore: ApprovalNonceStore;
  let dependencies: ReturnType<typeof createMandateStorePolicyDependencies>;

  const mandate = {
    id: "adapter-mandate-001",
    ownerAddress: "0x0000000000000000000000000000000000000001",
    agentAddress: "0x0000000000000000000000000000000000000003",
    agentId: "agent-001",
    allowedActions: ["github.issue.create"],
    deniedActions: ["github.repository.delete"],
    allowedResources: ["owner/repo"],
    requiresApprovalActions: ["github.issue.close"],
    expiresAt: 2_000_000_000_000,
    revoked: false,
  };

  const request = {
    mandateId: mandate.id,
    action: "github.issue.create",
    resource: "owner/repo",
    params: {},
  };

  const authenticatedAgent = {
    agentId: "agent-001",
    agentAddress: mandate.agentAddress,
  };

  beforeEach(() => {
    directory = mkdtempSync(join(tmpdir(), "mandate-store-adapter-"));

    mandateStore = new MandateStore(join(directory, "mandates.db"));
    nonceStore = new ApprovalNonceStore(join(directory, "nonces.db"));

    mandateStore.create(mandate, NOW);

    dependencies = createMandateStorePolicyDependencies({
      mandateStore,
      nonceStore,
      approvalDomain: domain,
      now: () => NOW,
    });
  });

  afterEach(() => {
    mandateStore.close();
    nonceStore.close();
    rmSync(directory, { recursive: true, force: true });
  });

  it("loads a mandate from persistent SQLite storage", async () => {
    await expect(
      dependencies.getMandate(mandate.id)
    ).resolves.toMatchObject({
      id: mandate.id,
      agentId: mandate.agentId,
      revoked: false,
    });
  });

  it("returns the persistent revocation state", async () => {
    await expect(
      dependencies.getMandateStatus(mandate)
    ).resolves.toBe("ACTIVE");

    mandateStore.revoke(mandate.id, mandate.ownerAddress, NOW + 1);

    await expect(
      dependencies.getMandateStatus(mandate)
    ).resolves.toBe("REVOKED");
  });

  it("allows a permitted action while the mandate is active", async () => {
    const result = await evaluateGatewayRequest({
      request,
      authenticatedAgent,
      dependencies,
    });

    expect(result).toEqual({
      status: "ALLOW",
      reason: "AUTHORIZED",
      mandate,
      params: {},
    });
  });

  it("denies a request after the mandate is revoked", async () => {
    mandateStore.revoke(mandate.id, mandate.ownerAddress, NOW + 1);

    const result = await evaluateGatewayRequest({
      request,
      authenticatedAgent,
      dependencies,
    });

    expect(result).toEqual({
      status: "DENY",
      reason: "MANDATE_REVOKED",
    });
  });

  it("does not invoke the action adapter after revocation", async () => {
    mandateStore.revoke(mandate.id, mandate.ownerAddress, NOW + 1);

    const executeAction = vi.fn(async () => ({
      success: true,
    }));

    const result = await executeGatewayAction({
      request,
      authenticatedAgent,
      dependencies: {
        ...dependencies,
        executeAction,
      },
    });

    expect(result).toEqual({
      status: "DENIED",
      reason: "MANDATE_REVOKED",
    });

    expect(executeAction).not.toHaveBeenCalled();
  });

  it("fails closed when the mandate is missing", async () => {
    const result = await evaluateGatewayRequest({
      request: {
        ...request,
        mandateId: "missing-mandate",
      },
      authenticatedAgent,
      dependencies,
    });

    expect(result).toEqual({
      status: "DENY",
      reason: "MANDATE_NOT_FOUND",
    });
  });

  it("blocks execution when revocation occurs after the policy check", async () => {
    let revocationChecks = 0;

    const executeAction = vi.fn(async () => ({
      success: true,
    }));

    const raceDependencies = {
      ...dependencies,
      getMandateStatus: async (mandateInput: typeof mandate) => {
        revocationChecks += 1;

        if (revocationChecks === 1) {
          return "ACTIVE" as const;
        }

        mandateStore.revoke(
          mandateInput.id,
          mandateInput.ownerAddress,
          NOW + 1,
        );

        return dependencies.getMandateStatus(mandateInput);
      },
      executeAction,
    };

    const result = await executeGatewayAction({
      request,
      authenticatedAgent,
      dependencies: raceDependencies,
    });

    expect(result).toEqual({
      status: "DENIED",
      reason: "MANDATE_REVOKED",
    });

    expect(revocationChecks).toBe(2);
    expect(executeAction).not.toHaveBeenCalled();
  });

  it("fails closed when the revocation store is unavailable", async () => {
    const failingDependencies = {
      ...dependencies,
      getMandateStatus: async () => {
        throw new Error("database unavailable");
      },
    };

    const result = await evaluateGatewayRequest({
      request,
      authenticatedAgent,
      dependencies: failingDependencies,
    });

    expect(result).toEqual({
      status: "DENY",
      reason: "MANDATE_STATUS_UNAVAILABLE",
    });
  });
});

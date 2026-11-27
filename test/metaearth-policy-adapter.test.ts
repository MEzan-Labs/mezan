import { describe, it, expect, vi } from "vitest";

import {
  createMetaEarthPolicyDependencies,
} from "../src/gateway/metaearth-policy-adapter.js";

import type { Mandate } from "../src/core/authorization.js";
import type { MandateStore } from "../src/mandates/mandate-store.js";
import type { ApprovalNonceStore } from "../src/identity/nonce-store.js";

const mandate: Mandate = {
  id: "mandate-test-001",
  ownerAddress: "0x7233e1D3Ed78C374E77fc9591fA74703323Db957",
  agentAddress: "0x0000000000000000000000000000000000000003",
  agentId: "agent-test-001",
  allowedActions: ["read"],
  deniedActions: [],
  allowedResources: ["repository:test"],
  requiresApprovalActions: [],
  expiresAt: 1_900_000_000_000,
  revoked: false,
};

describe("MetaEarth policy adapter", () => {
  it("loads the full mandate document from MandateStore", async () => {
    const get = vi.fn().mockReturnValue(mandate);

    const mandateStore = {
      get,
    } as unknown as MandateStore;

    const nonceStore = {} as ApprovalNonceStore;
    const approvalDomain = {
      name: "Test Approval",
      version: "1",
      chainId: 400,
    };

    const mandateStatusReader = vi.fn().mockResolvedValue("ACTIVE");

    const dependencies = createMetaEarthPolicyDependencies({
      mandateStore,
      nonceStore,
      approvalDomain,
      mandateStatusReader,
      now: () => 1_800_000_000_000,
    });

    await expect(
      dependencies.getMandate(mandate.id)
    ).resolves.toEqual(mandate);

    expect(get).toHaveBeenCalledOnce();
    expect(get).toHaveBeenCalledWith(mandate.id);
  });

  it("delegates mandate status exclusively to the MetaEarth reader", async () => {
    const get = vi.fn().mockReturnValue(mandate);
    const mandateStore = {
      get,
    } as unknown as MandateStore;

    const mandateStatusReader = vi.fn().mockResolvedValue("UNAVAILABLE");

    const dependencies = createMetaEarthPolicyDependencies({
      mandateStore,
      nonceStore: {} as ApprovalNonceStore,
      approvalDomain: {
        name: "Test Approval",
        version: "1",
        chainId: 400,
      },
      mandateStatusReader,
      now: () => 1_800_000_000_000,
    });

    await expect(
      dependencies.getMandateStatus(mandate)
    ).resolves.toBe("UNAVAILABLE");

    expect(mandateStatusReader).toHaveBeenCalledOnce();
    expect(mandateStatusReader).toHaveBeenCalledWith(mandate);
    expect(get).not.toHaveBeenCalled();
  });

  it("passes approval dependencies and clock through unchanged", () => {
    const mandateStore = {
      get: vi.fn(),
    } as unknown as MandateStore;

    const nonceStore = {} as ApprovalNonceStore;
    const approvalDomain = {
      name: "Test Approval",
      version: "1",
      chainId: 400,
    };
    const now = vi.fn(() => 1_800_000_000_000);

    const dependencies = createMetaEarthPolicyDependencies({
      mandateStore,
      nonceStore,
      approvalDomain,
      mandateStatusReader: vi.fn().mockResolvedValue("ACTIVE"),
      now,
    });

    expect(dependencies.nonceStore).toBe(nonceStore);
    expect(dependencies.approvalDomain).toBe(approvalDomain);
    expect(dependencies.now).toBe(now);
  });

  it("does not convert a MetaEarth reader exception into local status", async () => {
    const mandateStore = {
      get: vi.fn().mockReturnValue(mandate),
    } as unknown as MandateStore;

    const readerError = new Error("RPC unavailable");
    const mandateStatusReader = vi.fn().mockRejectedValue(readerError);

    const dependencies = createMetaEarthPolicyDependencies({
      mandateStore,
      nonceStore: {} as ApprovalNonceStore,
      approvalDomain: {
        name: "Test Approval",
        version: "1",
        chainId: 400,
      },
      mandateStatusReader,
      now: () => 1_800_000_000_000,
    });

    await expect(
      dependencies.getMandateStatus(mandate)
    ).rejects.toBe(readerError);

    expect(mandateStore.get).not.toHaveBeenCalled();
  });
});

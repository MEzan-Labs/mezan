import { Wallet } from "ethers";

import { describe, it, expect } from "vitest";
import {
  verifyOwnerApproval,
  type OwnerApproval,
  type ApprovalDomain
} from "../src/identity/approval.js";

const owner = Wallet.createRandom();
const attacker = Wallet.createRandom();

const domain: ApprovalDomain = {
  name: "HARBOR Agent Authorization",
  version: "1",
  chainId: 31337
};

const NOW = 1_800_000_000_000;

const baseApproval: OwnerApproval = {
  mandateId: "mandate-001",
  agentId: "agent-001",
  action: "issues:create",
  resource: "owner/project-a",
  paramsHash: "0x" + "11".repeat(32),
  expiresAt: NOW + 60_000,
  nonce: 1n,
  signature: ""
};

async function signApproval(
  approval: OwnerApproval,
  signer = owner
): Promise<OwnerApproval> {
  const signature = await signer.signTypedData(
    domain,
    {
      OwnerApproval: [
        { name: "mandateId", type: "string" },
        { name: "agentId", type: "string" },
        { name: "action", type: "string" },
        { name: "resource", type: "string" },
        { name: "paramsHash", type: "bytes32" },
        { name: "expiresAt", type: "uint256" },
        { name: "nonce", type: "uint256" }
      ]
    },
    {
      mandateId: approval.mandateId,
      agentId: approval.agentId,
      action: approval.action,
      resource: approval.resource,
      paramsHash: approval.paramsHash,
      expiresAt: BigInt(approval.expiresAt),
      nonce: approval.nonce
    }
  );

  return { ...approval, signature };
}

describe("Owner approval verification", () => {
  it("accepts a valid owner signature", async () => {
    const approval = await signApproval(baseApproval);

    const result = verifyOwnerApproval({
      approval,
      expectedOwnerAddress: owner.address,
      domain,
      nowMs: NOW
    });

    expect(result.valid).toBe(true);
    expect(result.reason).toBe("APPROVAL_VERIFIED");
    expect(result.signer).toBe(owner.address);
  });

  it("rejects a signature from another wallet", async () => {
    const approval = await signApproval(baseApproval, attacker);

    const result = verifyOwnerApproval({
      approval,
      expectedOwnerAddress: owner.address,
      domain,
      nowMs: NOW
    });

    expect(result.valid).toBe(false);
    expect(result.reason).toBe("SIGNER_MISMATCH");
  });

  it("rejects an expired approval", async () => {
    const approval = await signApproval({
      ...baseApproval,
      expiresAt: NOW - 1
    });

    const result = verifyOwnerApproval({
      approval,
      expectedOwnerAddress: owner.address,
      domain,
      nowMs: NOW
    });

    expect(result.valid).toBe(false);
    expect(result.reason).toBe("APPROVAL_EXPIRED");
  });

  it("rejects approval data modified after signing", async () => {
    const signed = await signApproval(baseApproval);

    const modified = {
      ...signed,
      resource: "owner/project-b"
    };

    const result = verifyOwnerApproval({
      approval: modified,
      expectedOwnerAddress: owner.address,
      domain,
      nowMs: NOW
    });

    expect(result.valid).toBe(false);
    expect(result.reason).toBe("SIGNER_MISMATCH");
  });

  it("rejects a signature verified against another chain ID", async () => {
    const approval = await signApproval(baseApproval);

    const result = verifyOwnerApproval({
      approval,
      expectedOwnerAddress: owner.address,
      domain: { ...domain, chainId: 99999 },
      nowMs: NOW
    });

    expect(result.valid).toBe(false);
    expect(result.reason).toBe("SIGNER_MISMATCH");
  });

  it("rejects an invalid signature", () => {
    const approval = {
      ...baseApproval,
      signature: "0x1234"
    };

    const result = verifyOwnerApproval({
      approval,
      expectedOwnerAddress: owner.address,
      domain,
      nowMs: NOW
    });

    expect(result.valid).toBe(false);
    expect(result.reason).toBe("INVALID_SIGNATURE");
  });

  it("rejects an invalid owner address", async () => {
    const approval = await signApproval(baseApproval);

    const result = verifyOwnerApproval({
      approval,
      expectedOwnerAddress: "not-an-address",
      domain,
      nowMs: NOW
    });

    expect(result.valid).toBe(false);
    expect(result.reason).toBe("INVALID_APPROVAL_INPUT");
  });

  it("rejects an invalid nonce", () => {
    const approval: OwnerApproval = {
      ...baseApproval,
      nonce: -1n,
      signature: "0x1234"
    };

    const result = verifyOwnerApproval({
      approval,
      expectedOwnerAddress: owner.address,
      domain,
      nowMs: NOW
    });

    expect(result.valid).toBe(false);
    expect(result.reason).toBe("INVALID_APPROVAL_INPUT");
  });
});

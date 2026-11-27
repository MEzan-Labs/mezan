import { Wallet } from "ethers";
import { describe, it, expect } from "vitest";
import {
  mkdtempSync,
  rmSync
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { ApprovalNonceStore } from "../src/identity/nonce-store.js";
import {
  verifyAndConsumeApproval,
  type ExpectedApprovalContext
} from "../src/identity/approval-service.js";

import type {
  OwnerApproval,
  ApprovalDomain
} from "../src/identity/approval.js";

const owner = Wallet.createRandom();
const attacker = Wallet.createRandom();

const domain: ApprovalDomain = {
  name: "HARBOR Agent Authorization",
  version: "1",
  chainId: 31337
};

const NOW = 1_800_000_000_000;

const expected: ExpectedApprovalContext = {
  mandateId: "mandate-001",
  agentId: "agent-001",
  action: "issues:create",
  resource: "owner/project-a",
  paramsHash: "0x" + "11".repeat(32)
};

const baseApproval: OwnerApproval = {
  ...expected,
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

function withStore(
  run: (store: ApprovalNonceStore) => Promise<void> | void
): () => Promise<void> {
  return async () => {
    const directory = mkdtempSync(
      join(tmpdir(), "harbor-service-")
    );
    const path = join(directory, "test.db");
    const store = new ApprovalNonceStore(path);

    try {
      await run(store);
    } finally {
      store.close();
      rmSync(directory, { recursive: true, force: true });
    }
  };
}

describe("Integrated approval service", () => {
  it("verifies and consumes a valid approval", withStore(async (store) => {
    const approval = await signApproval(baseApproval);

    const result = verifyAndConsumeApproval({
      approval,
      expectedOwnerAddress: owner.address,
      domain,
      expected,
      nowMs: NOW,
      nonceStore: store
    });

    expect(result).toEqual({
      valid: true,
      reason: "APPROVAL_VERIFIED_AND_CONSUMED"
    });
  }));

  it("rejects replay of a consumed approval", withStore(async (store) => {
    const approval = await signApproval(baseApproval);

    const params = {
      approval,
      expectedOwnerAddress: owner.address,
      domain,
      expected,
      nowMs: NOW,
      nonceStore: store
    };

    expect(verifyAndConsumeApproval(params).valid).toBe(true);

    expect(verifyAndConsumeApproval(params)).toEqual({
      valid: false,
      reason: "APPROVAL_ALREADY_USED"
    });
  }));

  it("rejects an approval for another resource", withStore(async (store) => {
    const approval = await signApproval(baseApproval);

    const result = verifyAndConsumeApproval({
      approval,
      expectedOwnerAddress: owner.address,
      domain,
      expected: {
        ...expected,
        resource: "owner/project-b"
      },
      nowMs: NOW,
      nonceStore: store
    });

    expect(result.reason).toBe("APPROVAL_CONTEXT_MISMATCH");

    expect(store.consume({
      chainId: domain.chainId,
      ownerAddress: owner.address,
      nonce: approval.nonce,
      consumedAt: NOW
    })).toBe("CONSUMED");
  }));

  it("rejects an approval signed by an attacker", withStore(async (store) => {
    const approval = await signApproval(baseApproval, attacker);

    const result = verifyAndConsumeApproval({
      approval,
      expectedOwnerAddress: owner.address,
      domain,
      expected,
      nowMs: NOW,
      nonceStore: store
    });

    expect(result.reason).toBe("SIGNER_MISMATCH");
  }));

  it("does not consume an expired approval", withStore(async (store) => {
    const approval = await signApproval({
      ...baseApproval,
      expiresAt: NOW - 1
    });

    const result = verifyAndConsumeApproval({
      approval,
      expectedOwnerAddress: owner.address,
      domain,
      expected,
      nowMs: NOW,
      nonceStore: store
    });

    expect(result.reason).toBe("APPROVAL_EXPIRED");

    expect(store.consume({
      chainId: domain.chainId,
      ownerAddress: owner.address,
      nonce: approval.nonce,
      consumedAt: NOW
    })).toBe("CONSUMED");
  }));

  it("fails closed when nonce storage is unavailable", async () => {
    const directory = mkdtempSync(
      join(tmpdir(), "harbor-closed-")
    );
    const path = join(directory, "test.db");
    const store = new ApprovalNonceStore(path);

    const approval = await signApproval(baseApproval);
    store.close();

    try {
      const result = verifyAndConsumeApproval({
        approval,
        expectedOwnerAddress: owner.address,
        domain,
        expected,
        nowMs: NOW,
        nonceStore: store
      });

      expect(result).toEqual({
        valid: false,
        reason: "NONCE_STORE_ERROR"
      });
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });
});

  it("rejects null approval without consuming a nonce", withStore((store) => {
    const result = verifyAndConsumeApproval({
      approval: null,
      expectedOwnerAddress: owner.address,
      domain,
      expected,
      nowMs: NOW,
      nonceStore: store
    });

    expect(result).toEqual({
      valid: false,
      reason: "INVALID_APPROVAL_INPUT"
    });

    expect(store.consume({
      chainId: domain.chainId,
      ownerAddress: owner.address,
      nonce: 1n,
      consumedAt: NOW
    })).toBe("CONSUMED");
  }));

  it("rejects malformed approval fields without consuming a nonce", withStore((store) => {
    const malformed = {
      ...baseApproval,
      expiresAt: "not-a-timestamp"
    };

    const result = verifyAndConsumeApproval({
      approval: malformed,
      expectedOwnerAddress: owner.address,
      domain,
      expected,
      nowMs: NOW,
      nonceStore: store
    });

    expect(result).toEqual({
      valid: false,
      reason: "INVALID_APPROVAL_INPUT"
    });

    expect(store.consume({
      chainId: domain.chainId,
      ownerAddress: owner.address,
      nonce: 1n,
      consumedAt: NOW
    })).toBe("CONSUMED");
  }));

  it("rejects unexpected approval properties without consuming a nonce", withStore((store) => {
    const malformed = {
      ...baseApproval,
      signature: "0x1234",
      admin: true
    };

    const result = verifyAndConsumeApproval({
      approval: malformed,
      expectedOwnerAddress: owner.address,
      domain,
      expected,
      nowMs: NOW,
      nonceStore: store
    });

    expect(result).toEqual({
      valid: false,
      reason: "INVALID_APPROVAL_INPUT"
    });

    expect(store.consume({
      chainId: domain.chainId,
      ownerAddress: owner.address,
      nonce: 1n,
      consumedAt: NOW
    })).toBe("CONSUMED");
  }));


it("rejects a mismatched parameter hash without consuming the nonce", withStore(async (store) => {
  const approval = await signApproval(baseApproval);

  const result = verifyAndConsumeApproval({
    approval,
    expectedOwnerAddress: owner.address,
    domain,
    expected: {
      ...expected,
      paramsHash: "0x" + "22".repeat(32),
    },
    nowMs: NOW,
    nonceStore: store,
  });

  expect(result).toEqual({
    valid: false,
    reason: "APPROVAL_CONTEXT_MISMATCH",
  });

  expect(store.consume({
    chainId: domain.chainId,
    ownerAddress: owner.address,
    nonce: approval.nonce,
    consumedAt: NOW,
  })).toBe("CONSUMED");
}));

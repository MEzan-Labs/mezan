import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import {
  Wallet,
  getAddress,
  TypedDataEncoder,
  keccak256,
  toUtf8Bytes,
} from "ethers";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  computeMandateHash,
  verifyAndConsumeLifecycleAuthorization,
} from "../src/mandates/lifecycle-authorization.js";
import { ApprovalNonceStore } from "../src/identity/nonce-store.js";

const NOW = 1_900_000_000_000;

const domain = {
  name: "HARBOR Agent Authorization",
  version: "1",
  chainId: 31337,
};

const types = {
  MandateLifecycleAuthorization: [
    { name: "operation", type: "string" },
    { name: "mandateId", type: "string" },
    { name: "mandateHash", type: "bytes32" },
    { name: "mandateExpiresAtMs", type: "uint256" },
    { name: "expiresAt", type: "uint256" },
    { name: "nonce", type: "uint256" },
  ],
};

const mandate = {
  id: "mandate-001",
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

describe("Mandate lifecycle authorization", () => {
  let directory: string;
  let nonceStore: ApprovalNonceStore;
  let wallet: Wallet;

  beforeEach(() => {
    directory = mkdtempSync(join(tmpdir(), "lifecycle-auth-"));
    nonceStore = new ApprovalNonceStore(join(directory, "nonces.db"));
    wallet = new Wallet(
      "0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    );
  });

  afterEach(() => {
    nonceStore.close();
    rmSync(directory, { recursive: true, force: true });
  });

  async function sign(
    operation: "CREATE" | "REVOKE" = "CREATE",
    overrides: Record<string, unknown> = {}
  ) {
    const message = {
      operation,
      mandateId: mandate.id,
      mandateHash: computeMandateHash(mandate),
      mandateExpiresAtMs: mandate.expiresAt,
      expiresAt: NOW + 60_000,
      nonce: 1n,
      ...overrides,
    };

    const signature = await wallet.signTypedData(domain, types, message);

    return { ...message, signature };
  }

  function verify(
    authorization: unknown,
    overrides: Record<string, unknown> = {}
  ) {
    return verifyAndConsumeLifecycleAuthorization({
      authorization,
      expectedOperation: "CREATE",
      expectedMandateId: mandate.id,
      expectedMandateHash: computeMandateHash(mandate),
      expectedMandateExpiresAtMs: mandate.expiresAt,
      expectedOwnerAddress: wallet.address,
      domain,
      nowMs: NOW,
      nonceStore,
      ...overrides,
    });
  }

  it("accepts a valid owner signature", async () => {
    const authorization = await sign();

    expect(verify(authorization)).toMatchObject({
      valid: true,
      reason: "LIFECYCLE_AUTHORIZATION_VERIFIED",
      signer: wallet.address,
    });
  });

  it("rejects an invalid signature", async () => {
    const authorization = await sign();

    expect(verify({
      ...authorization,
      signature: "0x1234",
    })).toMatchObject({
      valid: false,
      reason: "INVALID_LIFECYCLE_SIGNATURE",
    });
  });

  it("rejects a different signer", async () => {
    const authorization = await sign();

    expect(verify(authorization, {
      expectedOwnerAddress: "0x0000000000000000000000000000000000000002",
    })).toMatchObject({
      valid: false,
      reason: "LIFECYCLE_SIGNER_MISMATCH",
    });
  });

  it("rejects a different mandate ID", async () => {
    const authorization = await sign();

    expect(verify(authorization, {
      expectedMandateId: "mandate-002",
    })).toMatchObject({
      valid: false,
      reason: "LIFECYCLE_CONTEXT_MISMATCH",
    });
  });

  it("rejects a different mandate hash", async () => {
    const authorization = await sign();

    expect(verify(authorization, {
      expectedMandateHash: keccak256(toUtf8Bytes("different mandate")),
    })).toMatchObject({
      valid: false,
      reason: "LIFECYCLE_CONTEXT_MISMATCH",
    });
  });

  it("rejects a different mandate expiry", async () => {
    const authorization = await sign("CREATE", {
      mandateExpiresAtMs: mandate.expiresAt - 1,
    });

    expect(verify(authorization)).toMatchObject({
      valid: false,
      reason: "LIFECYCLE_CONTEXT_MISMATCH",
    });
  });

  it("rejects CREATE authorization used for REVOKE", async () => {
    const authorization = await sign("CREATE");

    expect(verify(authorization, {
      expectedOperation: "REVOKE",
    })).toMatchObject({
      valid: false,
      reason: "LIFECYCLE_CONTEXT_MISMATCH",
    });
  });

  it("rejects expired authorization", async () => {
    const authorization = await sign("CREATE", {
      expiresAt: NOW,
    });

    expect(verify(authorization)).toMatchObject({
      valid: false,
      reason: "LIFECYCLE_AUTHORIZATION_EXPIRED",
    });
  });

  it("rejects a replayed nonce", async () => {
    const authorization = await sign();

    expect(verify(authorization).valid).toBe(true);
    expect(verify(authorization)).toMatchObject({
      valid: false,
      reason: "LIFECYCLE_AUTHORIZATION_ALREADY_USED",
    });
  });

  it("rejects malformed authorization input", () => {
    expect(verify({ operation: "CREATE" })).toMatchObject({
      valid: false,
      reason: "INVALID_LIFECYCLE_AUTHORIZATION",
    });
  });

  it("rejects a malformed expected hash", async () => {
    const authorization = await sign();

    expect(verify(authorization, {
      expectedMandateHash: "invalid",
    })).toMatchObject({
      valid: false,
      reason: "INVALID_LIFECYCLE_AUTHORIZATION",
    });
  });

  it("binds the signature to the EIP-712 domain", async () => {
    const authorization = await sign();

    expect(verify(authorization, {
      domain: { ...domain, chainId: 31338 },
    })).toMatchObject({
      valid: false,
      reason: "LIFECYCLE_SIGNER_MISMATCH",
    });
  });

  it("computes a stable hash for identical mandate definitions", () => {
    expect(computeMandateHash(mandate))
      .toBe(computeMandateHash({ ...mandate }));
  });

  it("changes the hash when mandate permissions change", () => {
    const changed = {
      ...mandate,
      allowedActions: ["github.issue.create", "github.issue.edit"],
    };

    expect(computeMandateHash(changed))
      .not.toBe(computeMandateHash(mandate));
  });

  it("changes the hash when the agent address changes", () => {
    const changed = {
      ...mandate,
      agentAddress: "0x0000000000000000000000000000000000000004",
    };

    expect(computeMandateHash(changed))
      .not.toBe(computeMandateHash(mandate));
  });

  it("normalizes the agent address before hashing", () => {
    const checksummed = getAddress(
      "0x5b38da6a701c568545dcfcb03fcb875f56beddc4"
    );

    expect(computeMandateHash({
      ...mandate,
      agentAddress: checksummed,
    })).toBe(computeMandateHash({
      ...mandate,
      agentAddress: checksummed.toLowerCase(),
    }));
  });

  it("changes the hash when any immutable mandate field changes", () => {
    const variants = [
      { ...mandate, id: "mandate-002" },
      {
        ...mandate,
        ownerAddress: "0x0000000000000000000000000000000000000002",
      },
      {
        ...mandate,
        agentAddress: "0x0000000000000000000000000000000000000004",
      },
      { ...mandate, agentId: "agent-002" },
      { ...mandate, allowedActions: ["github.issue.edit"] },
      { ...mandate, deniedActions: ["github.issue.create"] },
      { ...mandate, allowedResources: ["other/repo"] },
      {
        ...mandate,
        requiresApprovalActions: ["github.issue.create"],
      },
      { ...mandate, expiresAt: mandate.expiresAt + 1 },
    ];

    for (const changed of variants) {
      expect(computeMandateHash(changed))
        .not.toBe(computeMandateHash(mandate));
    }
  });

  it("rejects revoked mandates when computing a creation hash", () => {
    expect(() => computeMandateHash({
      ...mandate,
      revoked: true,
    })).toThrow("INVALID_MANDATE_FOR_HASH");
  });

  it("rejects a signature from a different EIP-712 domain version", async () => {
    const authorization = await sign();

    expect(verify(authorization, {
      domain: { ...domain, version: "2" },
    })).toMatchObject({
      valid: false,
      reason: "LIFECYCLE_SIGNER_MISMATCH",
    });
  });

  it("rejects a malformed EIP-712 domain name", async () => {
    const authorization = await sign();

    expect(verify(authorization, {
      domain: { ...domain, name: "   " },
    })).toMatchObject({
      valid: false,
      reason: "INVALID_LIFECYCLE_AUTHORIZATION",
    });
  });

  it("rejects a malformed EIP-712 domain version", async () => {
    const authorization = await sign();

    expect(verify(authorization, {
      domain: { ...domain, version: 123 } as never,
    })).toMatchObject({
      valid: false,
      reason: "INVALID_LIFECYCLE_AUTHORIZATION",
    });
  });

  it("rejects an invalid chain ID", async () => {
    const authorization = await sign();

    expect(verify(authorization, {
      domain: { ...domain, chainId: 0 },
    })).toMatchObject({
      valid: false,
      reason: "INVALID_LIFECYCLE_AUTHORIZATION",
    });
  });

  it("rejects an invalid verifying contract", async () => {
    const authorization = await sign();

    expect(verify(authorization, {
      domain: { ...domain, verifyingContract: "not-an-address" },
    })).toMatchObject({
      valid: false,
      reason: "INVALID_LIFECYCLE_AUTHORIZATION",
    });
  });

  it("rejects an invalid expected owner address", async () => {
    const authorization = await sign();

    expect(verify(authorization, {
      expectedOwnerAddress: "not-an-address",
    })).toMatchObject({
      valid: false,
      reason: "INVALID_LIFECYCLE_AUTHORIZATION",
    });
  });

  it("rejects a negative clock value", async () => {
    const authorization = await sign();

    expect(verify(authorization, {
      nowMs: -1,
    })).toMatchObject({
      valid: false,
      reason: "INVALID_LIFECYCLE_AUTHORIZATION",
    });
  });

  it("rejects a missing nonce store", async () => {
    const authorization = await sign();

    expect(verify(authorization, {
      nonceStore: null as unknown as ApprovalNonceStore,
    })).toMatchObject({
      valid: false,
      reason: "INVALID_LIFECYCLE_AUTHORIZATION",
    });
  });

});

import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { Wallet } from "ethers";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { ApprovalNonceStore } from "../src/identity/nonce-store.js";
import { MandateStore } from "../src/mandates/mandate-store.js";
import { MandateLifecycleService } from "../src/mandates/mandate-lifecycle-service.js";
import { computeMandateHash } from "../src/mandates/lifecycle-authorization.js";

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

describe("MandateLifecycleService", () => {
  let directory: string;
  let mandateStore: MandateStore;
  let nonceStore: ApprovalNonceStore;
  let service: MandateLifecycleService;
  let owner: Wallet;
  let other: Wallet;
  let mandateStoreClosed: boolean;
  let nonceStoreClosed: boolean;

  beforeEach(() => {
    directory = mkdtempSync(join(tmpdir(), "mandate-lifecycle-service-"));
    mandateStore = new MandateStore(join(directory, "mandates.db"));
    nonceStore = new ApprovalNonceStore(join(directory, "nonces.db"));

    owner = new Wallet(
      "0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    );

    other = new Wallet(
      "0xabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd"
    );

    mandateStoreClosed = false;
    nonceStoreClosed = false;

    service = new MandateLifecycleService({
      mandateStore,
      nonceStore,
      domain,
      now: () => NOW,
    });
  });

  afterEach(() => {
    if (!mandateStoreClosed) mandateStore.close();
    if (!nonceStoreClosed) nonceStore.close();

    rmSync(directory, { recursive: true, force: true });
  });

  function makeMandate(overrides: Record<string, unknown> = {}) {
    return {
      id: "mandate-service-001",
      ownerAddress: owner.address,
      agentAddress: "0x0000000000000000000000000000000000000003",
      agentId: "agent-001",
      allowedActions: ["github.issue.create"],
      deniedActions: ["github.repository.delete"],
      allowedResources: ["owner/repo"],
      requiresApprovalActions: ["github.issue.close"],
      expiresAt: 2_000_000_000_000,
      revoked: false,
      ...overrides,
    };
  }

  async function sign(
    mandate: ReturnType<typeof makeMandate>,
    operation: "CREATE" | "REVOKE",
    nonce: bigint,
    signer: Wallet = owner
  ) {
    const message = {
      operation,
      mandateId: mandate.id,
      mandateHash: computeMandateHash(mandate),
      mandateExpiresAtMs: mandate.expiresAt,
      expiresAt: NOW + 60_000,
      nonce,
    };

    return {
      ...message,
      signature: await signer.signTypedData(domain, types, message),
    };
  }

  it("creates a mandate after verifying the owner's signature", async () => {
    const mandate = makeMandate();
    const authorization = await sign(mandate, "CREATE", 1n);

    const result = service.createMandate(mandate, authorization);

    expect(result).toMatchObject({
      success: true,
      reason: "MANDATE_CREATED",
      data: {
        mandateId: mandate.id,
        ownerAddress: owner.address,
      },
    });

    expect(mandateStore.get(mandate.id)).toMatchObject(mandate);
  });

  it("rejects a CREATE signature from a different wallet", async () => {
    const mandate = makeMandate();
    const authorization = await sign(mandate, "CREATE", 1n, other);

    const result = service.createMandate(mandate, authorization);

    expect(result).toMatchObject({
      success: false,
      reason: "LIFECYCLE_SIGNER_MISMATCH",
    });

    expect(mandateStore.get(mandate.id)).toBeNull();
  });

  it("rejects a mandate altered after its authorization was signed", async () => {
    const original = makeMandate();
    const authorization = await sign(original, "CREATE", 1n);

    const altered = makeMandate({
      allowedActions: ["github.issue.create", "github.issue.edit"],
    });

    const result = service.createMandate(altered, authorization);

    expect(result).toMatchObject({
      success: false,
      reason: "LIFECYCLE_CONTEXT_MISMATCH",
    });

    expect(mandateStore.get(altered.id)).toBeNull();
  });

  it("rejects a replayed CREATE authorization", async () => {
    const mandate = makeMandate();
    const authorization = await sign(mandate, "CREATE", 1n);

    expect(service.createMandate(mandate, authorization).success).toBe(true);

    expect(service.createMandate(mandate, authorization)).toMatchObject({
      success: false,
      reason: "LIFECYCLE_AUTHORIZATION_ALREADY_USED",
    });
  });

  it("rejects a REVOKE authorization when creating a mandate", async () => {
    const mandate = makeMandate();
    const authorization = await sign(mandate, "REVOKE", 1n);

    expect(service.createMandate(mandate, authorization)).toMatchObject({
      success: false,
      reason: "LIFECYCLE_CONTEXT_MISMATCH",
    });

    expect(mandateStore.get(mandate.id)).toBeNull();
  });

  it("revokes a mandate using the recovered owner identity", async () => {
    const mandate = makeMandate();
    const createAuthorization = await sign(mandate, "CREATE", 1n);

    expect(service.createMandate(mandate, createAuthorization).success).toBe(true);

    const revokeAuthorization = await sign(mandate, "REVOKE", 2n);
    const result = service.revokeMandate(mandate.id, revokeAuthorization);

    expect(result).toMatchObject({
      success: true,
      reason: "MANDATE_REVOKED",
      data: {
        mandateId: mandate.id,
        revocation: "REVOKED",
      },
    });

    expect(mandateStore.get(mandate.id)?.revoked).toBe(true);
  });

  it("does not revoke a mandate when another wallet signs", async () => {
    const mandate = makeMandate();
    const createAuthorization = await sign(mandate, "CREATE", 1n);

    service.createMandate(mandate, createAuthorization);

    const revokeAuthorization = await sign(mandate, "REVOKE", 2n, other);
    const result = service.revokeMandate(mandate.id, revokeAuthorization);

    expect(result).toMatchObject({
      success: false,
      reason: "MANDATE_NOT_FOUND_OR_UNAUTHORIZED",
    });

    expect(mandateStore.get(mandate.id)?.revoked).toBe(false);
  });

  it("rejects a CREATE authorization used for revocation", async () => {
    const mandate = makeMandate();
    const createAuthorization = await sign(mandate, "CREATE", 1n);

    service.createMandate(mandate, createAuthorization);

    const wrongAuthorization = await sign(mandate, "CREATE", 2n);
    const result = service.revokeMandate(mandate.id, wrongAuthorization);

    expect(result).toMatchObject({
      success: false,
      reason: "MANDATE_NOT_FOUND_OR_UNAUTHORIZED",
    });

    expect(mandateStore.get(mandate.id)?.revoked).toBe(false);
  });

  it("handles an already-revoked mandate idempotently", async () => {
    const mandate = makeMandate();

    service.createMandate(
      mandate,
      await sign(mandate, "CREATE", 1n)
    );

    const first = service.revokeMandate(
      mandate.id,
      await sign(mandate, "REVOKE", 2n)
    );

    expect(first.reason).toBe("MANDATE_REVOKED");

    const second = service.revokeMandate(
      mandate.id,
      await sign(mandate, "REVOKE", 3n)
    );

    expect(second).toMatchObject({
      success: true,
      reason: "MANDATE_ALREADY_REVOKED",
      data: { revocation: "ALREADY_REVOKED" },
    });
  });

  it("does not disclose whether an unknown mandate exists", () => {
    expect(
      service.revokeMandate("unknown-mandate", {})
    ).toMatchObject({
      success: false,
      reason: "MANDATE_NOT_FOUND_OR_UNAUTHORIZED",
    });
  });

  it("rejects a new mandate already marked revoked", () => {
    const mandate = makeMandate({ revoked: true });

    expect(service.createMandate(mandate, {})).toMatchObject({
      success: false,
      reason: "INVALID_MANDATE",
    });
  });

  it("fails closed when the clock is unavailable", async () => {
    const brokenService = new MandateLifecycleService({
      mandateStore,
      nonceStore,
      domain,
      now: () => {
        throw new Error("clock unavailable");
      },
    });

    const mandate = makeMandate();
    const authorization = await sign(mandate, "CREATE", 1n);

    expect(
      brokenService.createMandate(mandate, authorization)
    ).toMatchObject({
      success: false,
      reason: "CLOCK_UNAVAILABLE",
    });

    expect(mandateStore.get(mandate.id)).toBeNull();
  });

  it("does not reuse a nonce when persistence fails after verification", async () => {
    const mandate = makeMandate();
    const authorization = await sign(mandate, "CREATE", 77n);

    mandateStore.close();
    mandateStoreClosed = true;

    expect(
      service.createMandate(mandate, authorization)
    ).toMatchObject({
      success: false,
      reason: "MANDATE_PERSISTENCE_FAILED",
    });

    expect(
      service.createMandate(mandate, authorization)
    ).toMatchObject({
      success: false,
      reason: "LIFECYCLE_AUTHORIZATION_ALREADY_USED",
    });
  });

  it("fails closed when the nonce database is unavailable", async () => {
    const mandate = makeMandate();
    const authorization = await sign(mandate, "CREATE", 88n);

    nonceStore.close();
    nonceStoreClosed = true;

    expect(
      service.createMandate(mandate, authorization)
    ).toMatchObject({
      success: false,
      reason: "LIFECYCLE_NONCE_STORE_ERROR",
    });

    expect(mandateStore.get(mandate.id)).toBeNull();
  });
});

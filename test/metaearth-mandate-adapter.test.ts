import { describe, expect, it, vi } from "vitest";
import {
  Interface,
  keccak256,
  type Provider,
} from "ethers";

import {
  createMetaEarthMandateStatusReader,
  META_EARTH_REGISTRY_ADDRESS,
} from "../src/gateway/metaearth-mandate-adapter.js";
import { computeMandateHash } from "../src/mandates/lifecycle-authorization.js";

const ABI = [
  "error MandateNotFound()",
  "function getMandate(string mandateId) view returns (address owner, bytes32 mandateHash, uint64 expiresAtMs, uint64 createdAt, bool revoked)",
];

const registryInterface = new Interface(ABI);

const TEST_CODE = "0x60006000";
const TEST_RUNTIME_HASH = keccak256(TEST_CODE);
const BLOCK_NUMBER = 123;
const BLOCK_TIMESTAMP = 1_900_000_000;

const mandate = {
  id: "metaearth-adapter-test-001",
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

const mandateHash = computeMandateHash(mandate);

function encodeRecord(overrides: {
  owner?: string;
  hash?: string;
  expiry?: bigint;
  createdAt?: bigint;
  revoked?: boolean;
} = {}) {
  return registryInterface.encodeFunctionResult("getMandate", [
    overrides.owner ?? mandate.ownerAddress,
    overrides.hash ?? mandateHash,
    overrides.expiry ?? BigInt(mandate.expiresAt),
    overrides.createdAt ?? 1_899_000_000n,
    overrides.revoked ?? false,
  ]);
}

function createHarness(options: {
  chainId?: bigint;
  code?: string;
  blockTimestamp?: number;
  result?: string;
  callError?: unknown;
  owner?: string;
  hash?: string;
  expiry?: bigint;
  revoked?: boolean;
} = {}) {
  const provider = {
    getNetwork: vi.fn(async () => ({
      chainId: options.chainId ?? 400n,
    })),
    getBlockNumber: vi.fn(async () => BLOCK_NUMBER),
    getBlock: vi.fn(async () => ({
      timestamp: options.blockTimestamp ?? BLOCK_TIMESTAMP,
    })),
    getCode: vi.fn(async () => options.code ?? TEST_CODE),
    call: vi.fn(async () => {
      if (options.callError) {
        throw options.callError;
      }

      return options.result ?? encodeRecord({
        owner: options.owner,
        hash: options.hash,
        expiry: options.expiry,
        revoked: options.revoked,
      });
    }),
  };

  const reader = createMetaEarthMandateStatusReader({
    provider: provider as unknown as Provider,
    contractAddress: META_EARTH_REGISTRY_ADDRESS,
    expectedChainId: 400n,
    expectedRuntimeCodeHash: TEST_RUNTIME_HASH,
  });

  return { provider, reader };
}

describe("MetaEarth mandate status adapter", () => {
  it("returns ACTIVE for a matching, unrevoked, unexpired mandate", async () => {
    const { reader } = createHarness();

    await expect(reader(mandate)).resolves.toBe("ACTIVE");
  });

  it("returns REVOKED for a matching revoked mandate", async () => {
    const { reader } = createHarness({ revoked: true });

    await expect(reader(mandate)).resolves.toBe("REVOKED");
  });

  it("returns EXPIRED when the pinned block timestamp reaches expiry", async () => {
    const { reader } = createHarness({
      blockTimestamp: 2_000_000_000,
    });

    await expect(reader(mandate)).resolves.toBe("EXPIRED");
  });

  it("returns MISMATCH when the owner differs", async () => {
    const { reader } = createHarness({
      owner: "0x0000000000000000000000000000000000000002",
    });

    await expect(reader(mandate)).resolves.toBe("MISMATCH");
  });

  it("returns MISMATCH when the immutable mandate hash differs", async () => {
    const { reader } = createHarness({
      hash: `0x${"11".repeat(32)}`,
    });

    await expect(reader(mandate)).resolves.toBe("MISMATCH");
  });

  it("returns MISMATCH when the expiry differs", async () => {
    const { reader } = createHarness({
      expiry: BigInt(mandate.expiresAt + 1),
    });

    await expect(reader(mandate)).resolves.toBe("MISMATCH");
  });

  it("returns NOT_FOUND only for the recognized contract error", async () => {
    const { reader } = createHarness({
      callError: {
        data: registryInterface.encodeErrorResult("MandateNotFound"),
      },
    });

    await expect(reader(mandate)).resolves.toBe("NOT_FOUND");
  });

  it("returns UNAVAILABLE for an unrecognized contract error", async () => {
    const { reader } = createHarness({
      callError: new Error("execution reverted"),
    });

    await expect(reader(mandate)).resolves.toBe("UNAVAILABLE");
  });

  it("returns UNAVAILABLE on the wrong chain", async () => {
    const { reader, provider } = createHarness({
      chainId: 1n,
    });

    await expect(reader(mandate)).resolves.toBe("UNAVAILABLE");
    expect(provider.getCode).not.toHaveBeenCalled();
  });

  it("returns UNAVAILABLE when contract code is missing", async () => {
    const { reader } = createHarness({ code: "0x" });

    await expect(reader(mandate)).resolves.toBe("UNAVAILABLE");
  });

  it("returns UNAVAILABLE when runtime code does not match", async () => {
    const { reader } = createHarness({
      code: "0x60016001",
    });

    await expect(reader(mandate)).resolves.toBe("UNAVAILABLE");
  });

  it("returns UNAVAILABLE when the provider fails", async () => {
    const provider = {
      getNetwork: vi.fn(async () => {
        throw new Error("RPC unavailable");
      }),
    };

    const reader = createMetaEarthMandateStatusReader({
      provider: provider as unknown as Provider,
      expectedRuntimeCodeHash: TEST_RUNTIME_HASH,
    });

    await expect(reader(mandate)).resolves.toBe("UNAVAILABLE");
  });

  it("returns MISMATCH when the supplied mandate cannot be hashed", async () => {
    const { reader } = createHarness();

    await expect(
      reader({ ...mandate, revoked: true }),
    ).resolves.toBe("MISMATCH");
  });
});

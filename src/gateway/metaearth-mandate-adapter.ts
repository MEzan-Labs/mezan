import {
  Contract,
  Interface,
  JsonRpcProvider,
  getAddress,
  isAddress,
  keccak256,
  type Provider,
} from "ethers";

import type { Mandate } from "../core/authorization.js";
import { computeMandateHash } from "../mandates/lifecycle-authorization.js";
import type { MandateStatus } from "./mandate-status.js";

export const META_EARTH_CHAIN_ID = 400n;

export const META_EARTH_RPC_URL = "http://118.175.0.249:8545";

export const META_EARTH_REGISTRY_ADDRESS =
  "0x2e2Bad17D516E231B96e96D85926B37dEDF61aDA";

// Independently verified deployed runtime-code hash.
// This is NOT the creation-bytecode hash in the deployment record.
export const META_EARTH_REGISTRY_RUNTIME_HASH =
  "0xd667664305bf1cd329ed2f18b4949470554a27a4eb741e9659a087ca9a6462e0";

const REGISTRY_ABI = [
  "error MandateNotFound()",
  "function getMandate(string mandateId) view returns (address owner, bytes32 mandateHash, uint64 expiresAtMs, uint64 createdAt, bool revoked)",
];

const registryInterface = new Interface(REGISTRY_ABI);

interface MetaEarthAdapterOptions {
  provider: Provider;
  contractAddress?: string;
  expectedChainId?: bigint;
  expectedRuntimeCodeHash?: string;
}

function findRevertData(
  value: unknown,
  visited = new Set<object>(),
  depth = 0,
): string | null {
  if (depth > 6 || !value || typeof value !== "object") {
    return null;
  }

  if (visited.has(value)) {
    return null;
  }

  visited.add(value);

  const record = value as Record<string, unknown>;

  if (
    typeof record.data === "string" &&
    /^0x[0-9a-fA-F]+$/.test(record.data)
  ) {
    return record.data;
  }

  for (const key of ["error", "info", "cause", "value", "data"]) {
    const nested = record[key];

    if (nested && typeof nested === "object") {
      const result = findRevertData(nested, visited, depth + 1);

      if (result) {
        return result;
      }
    }
  }

  return null;
}

function isMandateNotFound(error: unknown): boolean {
  const data = findRevertData(error);

  if (!data) {
    return false;
  }

  try {
    return registryInterface.parseError(data)?.name === "MandateNotFound";
  } catch {
    return false;
  }
}

/**
 * Creates a read-only MetaEarth mandate status reader.
 *
 * The mandate supplied here must already have passed gateway schema
 * validation. The adapter independently verifies its immutable commitment
 * against the deployed registry.
 *
 * No transaction signing or state-changing contract method is used.
 */
export function createMetaEarthMandateStatusReader(
  options: MetaEarthAdapterOptions,
): (mandate: Mandate) => Promise<MandateStatus> {
  const contractAddress = getAddress(
    options.contractAddress ?? META_EARTH_REGISTRY_ADDRESS,
  );

  const expectedChainId =
    options.expectedChainId ?? META_EARTH_CHAIN_ID;

  const expectedRuntimeCodeHash =
    options.expectedRuntimeCodeHash ?? META_EARTH_REGISTRY_RUNTIME_HASH;

  if (
    !/^0x[0-9a-fA-F]{64}$/.test(expectedRuntimeCodeHash) ||
    expectedChainId <= 0n
  ) {
    throw new Error("INVALID_METAEARTH_ADAPTER_CONFIGURATION");
  }

  const normalizedRuntimeHash = expectedRuntimeCodeHash.toLowerCase();

  const registry = new Contract(
    contractAddress,
    REGISTRY_ABI,
    options.provider,
  );

  return async (mandate: Mandate): Promise<MandateStatus> => {
    try {
      // 1. Verify the connected network.
      const network = await options.provider.getNetwork();

      if (network.chainId !== expectedChainId) {
        return "UNAVAILABLE";
      }

      // 2. Pin all subsequent reads to one block.
      const blockNumber = await options.provider.getBlockNumber();
      const block = await options.provider.getBlock(blockNumber);

      if (
        !block ||
        !Number.isSafeInteger(block.timestamp) ||
        block.timestamp < 0
      ) {
        return "UNAVAILABLE";
      }

      // 3. Verify the deployed contract code at that block.
      const runtimeCode = await options.provider.getCode(
        contractAddress,
        blockNumber,
      );

      if (!runtimeCode || runtimeCode === "0x") {
        return "UNAVAILABLE";
      }

      if (keccak256(runtimeCode).toLowerCase() !== normalizedRuntimeHash) {
        return "UNAVAILABLE";
      }

      // 4. Compute the expected immutable mandate commitment.
      let expectedMandateHash: string;

      try {
        expectedMandateHash = computeMandateHash(mandate);
      } catch {
        return "MISMATCH";
      }

      // 5. Read the registry record at the same block.
      let record;

      try {
        record = await registry
          .getFunction("getMandate")
          .staticCall(mandate.id, { blockTag: blockNumber });
      } catch (error) {
        return isMandateNotFound(error) ? "NOT_FOUND" : "UNAVAILABLE";
      }

      const [
        onChainOwner,
        onChainMandateHash,
        onChainExpiryMs,
        ,
        onChainRevoked,
      ] = record;

      // 6. Compare the complete on-chain commitment.
      if (
        typeof onChainOwner !== "string" ||
        typeof onChainMandateHash !== "string" ||
        typeof onChainRevoked !== "boolean"
      ) {
        return "UNAVAILABLE";
      }

      if (
        !isAddress(onChainOwner) ||
        getAddress(onChainOwner).toLowerCase() !==
          getAddress(mandate.ownerAddress).toLowerCase() ||
        onChainMandateHash.toLowerCase() !==
          expectedMandateHash.toLowerCase() ||
        BigInt(onChainExpiryMs) !== BigInt(mandate.expiresAt)
      ) {
        return "MISMATCH";
      }

      if (onChainRevoked) {
        return "REVOKED";
      }

      // 7. Use the timestamp of the same block as the registry read.
      const chainTimeMs = BigInt(block.timestamp) * 1000n;

      if (chainTimeMs >= BigInt(onChainExpiryMs)) {
        return "EXPIRED";
      }

      return "ACTIVE";
    } catch {
      // Network, provider, decoding, and unexpected failures fail closed.
      return "UNAVAILABLE";
    }
  };
}

/**
 * Convenience constructor for the configured MetaEarth testnet RPC.
 * The returned provider is read-only when used with this adapter.
 */
export function createMetaEarthJsonRpcProvider(): JsonRpcProvider {
  return new JsonRpcProvider(META_EARTH_RPC_URL);
}

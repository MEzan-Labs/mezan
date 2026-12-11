import { getAddress } from "ethers";

import {
  META_EARTH_CHAIN_ID,
  META_EARTH_REGISTRY_ADDRESS,
  META_EARTH_REGISTRY_RUNTIME_HASH,
} from "../gateway/metaearth-mandate-adapter.js";

/**
 * Narrow configuration for the owner CLI. It deliberately does NOT use the
 * gateway's loadConfig(), which demands unrelated gateway settings.
 *
 * Operational: MEZAN_RPC_URL, MEZAN_MANDATE_DB (or --db),
 *   MEZAN_ALLOW_PLAINTEXT_RPC, MEZAN_RPC_TIMEOUT_MS.
 * Consistency checks only: MEZAN_CHAIN_ID, MEZAN_REGISTRY_ADDRESS,
 *   MEZAN_REGISTRY_RUNTIME_HASH. They can make the CLI refuse; they never
 *   change what is verified. Verification always uses the pinned constants.
 *
 * Errors name variables, never their values (an RPC URL can carry a key).
 */

export type OwnerCliConfigErrorCode = "CONFIG_INVALID" | "CONFIG_PINNED_MISMATCH";

export class OwnerCliConfigError extends Error {
  readonly code: OwnerCliConfigErrorCode;
  readonly variables: readonly string[];

  constructor(code: OwnerCliConfigErrorCode, variables: readonly string[]) {
    super(`${code}: ${variables.join(", ")}`);
    this.name = "OwnerCliConfigError";
    this.code = code;
    this.variables = variables;
  }
}

export interface OwnerCliConfig {
  rpcUrl: string;
  rpcTimeoutMs: number;
  mandateDbPath: string;
  chainId: bigint;
  registryAddress: string;
  registryRuntimeCodeHash: string;
}

const DEFAULT_RPC_TIMEOUT_MS = 5_000;

export function loadOwnerCliConfig(
  env: Record<string, string | undefined>,
  overrides: { db?: string | undefined } = {}
): OwnerCliConfig {
  const invalid: string[] = [];
  const mismatched: string[] = [];

  // MEZAN_RPC_URL
  const rawUrl = env.MEZAN_RPC_URL;
  let rpcUrl = "";

  // MEZAN_ALLOW_PLAINTEXT_RPC
  const rawPlain = env.MEZAN_ALLOW_PLAINTEXT_RPC;
  let plaintextAllowed = false;

  if (rawPlain !== undefined) {
    if (rawPlain === "true") plaintextAllowed = true;
    else if (rawPlain !== "false") invalid.push("MEZAN_ALLOW_PLAINTEXT_RPC");
  }

  if (typeof rawUrl !== "string" || rawUrl.length === 0 || rawUrl.length > 2048) {
    invalid.push("MEZAN_RPC_URL");
  } else {
    try {
      const url = new URL(rawUrl);

      if (url.protocol === "https:" || (url.protocol === "http:" && plaintextAllowed)) {
        rpcUrl = rawUrl;
      } else {
        invalid.push("MEZAN_RPC_URL");
      }
    } catch {
      invalid.push("MEZAN_RPC_URL");
    }
  }

  // MEZAN_RPC_TIMEOUT_MS
  let rpcTimeoutMs = DEFAULT_RPC_TIMEOUT_MS;
  const rawTimeout = env.MEZAN_RPC_TIMEOUT_MS;

  if (rawTimeout !== undefined) {
    const parsed = /^\d{1,6}$/.test(rawTimeout) ? Number(rawTimeout) : NaN;

    if (Number.isInteger(parsed) && parsed >= 1_000 && parsed <= 60_000) {
      rpcTimeoutMs = parsed;
    } else {
      invalid.push("MEZAN_RPC_TIMEOUT_MS");
    }
  }

  // MEZAN_MANDATE_DB or --db
  const dbPath = overrides.db ?? env.MEZAN_MANDATE_DB;

  if (
    typeof dbPath !== "string" ||
    dbPath.length === 0 ||
    dbPath.length > 1024 ||
    dbPath.includes("\0")
  ) {
    invalid.push(overrides.db !== undefined ? "--db" : "MEZAN_MANDATE_DB");
  }

  // Consistency checks against the pinned deployment.
  const rawChain = env.MEZAN_CHAIN_ID;

  if (rawChain !== undefined) {
    if (!/^\d{1,15}$/.test(rawChain)) invalid.push("MEZAN_CHAIN_ID");
    else if (BigInt(rawChain) !== META_EARTH_CHAIN_ID) mismatched.push("MEZAN_CHAIN_ID");
  }

  const rawRegistry = env.MEZAN_REGISTRY_ADDRESS;

  if (rawRegistry !== undefined) {
    try {
      if (
        getAddress(rawRegistry).toLowerCase() !==
        getAddress(META_EARTH_REGISTRY_ADDRESS).toLowerCase()
      ) {
        mismatched.push("MEZAN_REGISTRY_ADDRESS");
      }
    } catch {
      invalid.push("MEZAN_REGISTRY_ADDRESS");
    }
  }

  const rawHash = env.MEZAN_REGISTRY_RUNTIME_HASH;

  if (rawHash !== undefined) {
    if (!/^0x[0-9a-fA-F]{64}$/.test(rawHash)) invalid.push("MEZAN_REGISTRY_RUNTIME_HASH");
    else if (rawHash.toLowerCase() !== META_EARTH_REGISTRY_RUNTIME_HASH.toLowerCase()) {
      mismatched.push("MEZAN_REGISTRY_RUNTIME_HASH");
    }
  }

  if (invalid.length > 0) {
    throw new OwnerCliConfigError("CONFIG_INVALID", invalid);
  }

  if (mismatched.length > 0) {
    throw new OwnerCliConfigError("CONFIG_PINNED_MISMATCH", mismatched);
  }

  return {
    rpcUrl,
    rpcTimeoutMs,
    mandateDbPath: dbPath as string,
    chainId: META_EARTH_CHAIN_ID,
    registryAddress: getAddress(META_EARTH_REGISTRY_ADDRESS),
    registryRuntimeCodeHash: META_EARTH_REGISTRY_RUNTIME_HASH,
  };
}

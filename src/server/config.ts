import { z } from "zod";

import {
  META_EARTH_CHAIN_ID,
  META_EARTH_REGISTRY_ADDRESS,
  META_EARTH_REGISTRY_RUNTIME_HASH,
} from "../gateway/metaearth-mandate-adapter.js";
import { gatewayAudienceSchema } from "../identity/agent-request.js";

/**
 * Framework-independent gateway configuration.
 *
 * Everything security-relevant is REQUIRED and explicit: nothing falls back to
 * a hardcoded RPC endpoint, chain, registry, runtime-code hash, audience or
 * signing domain. Error messages name variables, never their values (an RPC
 * URL may contain an API key).
 */

export class ConfigError extends Error {
  readonly problems: readonly string[];

  constructor(problems: string[]) {
    super(`INVALID_GATEWAY_CONFIGURATION: ${problems.join("; ")}`);
    this.name = "ConfigError";
    this.problems = Object.freeze([...problems]);
  }
}

export interface GatewayConfig {
  host: string;
  port: number;
  audience: string;
  mandateDbPath: string;
  approvalNonceDbPath: string;
  agentNonceDbPath: string;
  rpcUrl: string;
  rpcTimeoutMs: number;
  chainId: number;
  registryAddress: string;
  registryRuntimeCodeHash: string;
  agentDomain: { name: string; version: string };
  approvalDomain: { name: string; version: string; verifyingContract?: string };
  bodyLimitBytes: number;
  rateLimit: { ratePerSecond: number; burst: number };
  shutdownTimeoutMs: number;
}

const LOOPBACK_HOSTS = new Set(["127.0.0.1"]);
const ADDRESS = /^0x[0-9a-fA-F]{40}$/;
const HASH32 = /^0x[0-9a-fA-F]{64}$/;

const integer = (min: number, max: number) =>
  z.string().regex(/^[0-9]{1,15}$/).transform(Number).pipe(z.number().int().min(min).max(max));

const text = z.string().min(1).max(128).regex(/^[\x20-\x7e]+$/);

export function loadConfig(env: Record<string, string | undefined>): GatewayConfig {
  const problems: string[] = [];

  function read<T>(name: string, schema: z.ZodType<T>, fallback?: string): T | undefined {
    const raw = env[name] ?? fallback;

    if (raw === undefined || raw === "") {
      problems.push(`${name} is required`);
      return undefined;
    }

    const parsed = schema.safeParse(raw);

    if (!parsed.success) {
      problems.push(`${name} is invalid`);
      return undefined;
    }

    return parsed.data;
  }

  const host = read("MEZAN_GATEWAY_HOST", z.string(), "127.0.0.1");

  if (host !== undefined && !LOOPBACK_HOSTS.has(host)) {
    problems.push("MEZAN_GATEWAY_HOST must be 127.0.0.1");
  }

  const port = read("MEZAN_GATEWAY_PORT", integer(1, 65535), "8787");
  const audience = read("MEZAN_GATEWAY_AUDIENCE", gatewayAudienceSchema);
  const mandateDbPath = read("MEZAN_MANDATE_DB", z.string().min(1).max(1024));
  const approvalNonceDbPath = read("MEZAN_APPROVAL_NONCE_DB", z.string().min(1).max(1024));
  const agentNonceDbPath = read("MEZAN_AGENT_NONCE_DB", z.string().min(1).max(1024));

  const paths = [mandateDbPath, approvalNonceDbPath, agentNonceDbPath].filter(
    (p): p is string => p !== undefined
  );

  if (new Set(paths).size !== paths.length) {
    problems.push("the mandate, approval-nonce and agent-nonce database paths must all differ");
  }

  const rpcUrl = read("MEZAN_RPC_URL", z.string().min(1).max(2048));
  const plaintextAllowed = env.MEZAN_ALLOW_PLAINTEXT_RPC === "true";

  if (env.MEZAN_ALLOW_PLAINTEXT_RPC !== undefined && !["true", "false"].includes(env.MEZAN_ALLOW_PLAINTEXT_RPC)) {
    problems.push("MEZAN_ALLOW_PLAINTEXT_RPC must be true or false");
  }

  if (rpcUrl !== undefined) {
    let protocol: string | null = null;

    try {
      protocol = new URL(rpcUrl).protocol;
    } catch {
      problems.push("MEZAN_RPC_URL is not a valid URL");
    }

    if (protocol !== null && protocol !== "https:" && !(protocol === "http:" && plaintextAllowed)) {
      problems.push(
        "MEZAN_RPC_URL must use https (plaintext http needs MEZAN_ALLOW_PLAINTEXT_RPC=true, and exposes every chain read to tampering)"
      );
    }
  }

  const rpcTimeoutMs = read("MEZAN_RPC_TIMEOUT_MS", integer(1_000, 60_000), "10000");
  const chainId = read("MEZAN_CHAIN_ID", integer(1, Number.MAX_SAFE_INTEGER));
  const registryAddress = read("MEZAN_REGISTRY_ADDRESS", z.string().regex(ADDRESS));
  const registryRuntimeCodeHash = read("MEZAN_REGISTRY_RUNTIME_HASH", z.string().regex(HASH32));

  // Deployment identity: the known MetaEarth chain, registry and runtime-code
  // hash are pinned. Any other deployment needs an explicit opt-in, so a typo
  // or a swapped environment cannot silently point the gateway elsewhere.
  const customDeployment = env.MEZAN_ALLOW_CUSTOM_DEPLOYMENT === "true";

  if (
    env.MEZAN_ALLOW_CUSTOM_DEPLOYMENT !== undefined &&
    !["true", "false"].includes(env.MEZAN_ALLOW_CUSTOM_DEPLOYMENT)
  ) {
    problems.push("MEZAN_ALLOW_CUSTOM_DEPLOYMENT must be true or false");
  }

  if (!customDeployment) {
    if (chainId !== undefined && BigInt(chainId) !== META_EARTH_CHAIN_ID) {
      problems.push("MEZAN_CHAIN_ID is not the pinned MetaEarth chain (set MEZAN_ALLOW_CUSTOM_DEPLOYMENT=true to override)");
    }

    if (
      registryAddress !== undefined &&
      registryAddress.toLowerCase() !== META_EARTH_REGISTRY_ADDRESS.toLowerCase()
    ) {
      problems.push("MEZAN_REGISTRY_ADDRESS is not the pinned MEzan registry (set MEZAN_ALLOW_CUSTOM_DEPLOYMENT=true to override)");
    }

    if (
      registryRuntimeCodeHash !== undefined &&
      registryRuntimeCodeHash.toLowerCase() !== META_EARTH_REGISTRY_RUNTIME_HASH.toLowerCase()
    ) {
      problems.push("MEZAN_REGISTRY_RUNTIME_HASH is not the pinned MEzan runtime hash (set MEZAN_ALLOW_CUSTOM_DEPLOYMENT=true to override)");
    }
  }

  const agentName = read("MEZAN_AGENT_DOMAIN_NAME", text);
  const agentVersion = read("MEZAN_AGENT_DOMAIN_VERSION", text);
  const approvalName = read("MEZAN_APPROVAL_DOMAIN_NAME", text);
  const approvalVersion = read("MEZAN_APPROVAL_DOMAIN_VERSION", text);

  // Optional: owner approvals are signed under a domain that may or may not pin
  // a verifying contract. Omit it only if the owner tooling omits it.
  const approvalContractRaw = env.MEZAN_APPROVAL_VERIFYING_CONTRACT;

  if (approvalContractRaw !== undefined && !ADDRESS.test(approvalContractRaw)) {
    problems.push("MEZAN_APPROVAL_VERIFYING_CONTRACT is invalid");
  }

  const bodyLimitBytes = read("MEZAN_BODY_LIMIT_BYTES", integer(1_024, 1_048_576), "65536");
  const ratePerSecond = read("MEZAN_RATE_PER_SECOND", integer(1, 10_000), "20");
  const burst = read("MEZAN_RATE_BURST", integer(1, 100_000), "40");
  const shutdownTimeoutMs = read("MEZAN_SHUTDOWN_TIMEOUT_MS", integer(1_000, 120_000), "10000");

  if (ratePerSecond !== undefined && burst !== undefined && burst < ratePerSecond) {
    problems.push("MEZAN_RATE_BURST must be at least MEZAN_RATE_PER_SECOND");
  }

  if (problems.length > 0) {
    throw new ConfigError(problems);
  }

  return {
    host: host!,
    port: port!,
    audience: audience!,
    mandateDbPath: mandateDbPath!,
    approvalNonceDbPath: approvalNonceDbPath!,
    agentNonceDbPath: agentNonceDbPath!,
    rpcUrl: rpcUrl!,
    rpcTimeoutMs: rpcTimeoutMs!,
    chainId: chainId!,
    registryAddress: registryAddress!,
    registryRuntimeCodeHash: registryRuntimeCodeHash!,
    agentDomain: { name: agentName!, version: agentVersion! },
    approvalDomain: {
      name: approvalName!,
      version: approvalVersion!,
      ...(approvalContractRaw !== undefined ? { verifyingContract: approvalContractRaw } : {}),
    },
    bodyLimitBytes: bodyLimitBytes!,
    rateLimit: { ratePerSecond: ratePerSecond!, burst: burst! },
    shutdownTimeoutMs: shutdownTimeoutMs!,
  };
}

import { getAddress } from "ethers";

import { getAgentRequestTypes } from "../identity/agent-request.js";
import type { GatewayConfig } from "./config.js";

/**
 * Public, static description of this gateway for integrators: what to sign and
 * where to send it. Built ONCE from validated configuration. Serving it needs
 * no chain, database or authorization access, and it grants no authority.
 *
 * Only an explicit allowlist of public values is copied. Host, port, RPC URL,
 * database paths, rate limits, body limit and timeouts are never included.
 */
export interface DiscoveryDocument {
  readonly protocol: string;
  readonly discoveryVersion: number;
  readonly mode: "authorization-only";
  readonly authorizedIsPointInTime: true;
  readonly audience: string;
  readonly chain: {
    readonly chainId: number;
    readonly registryAddress: string;
    readonly registryRuntimeCodeHash: string;
  };
  readonly agentRequest: {
    readonly primaryType: "AgentRequest";
    readonly eip712Domain: {
      readonly name: string;
      readonly version: string;
      readonly chainId: number;
      readonly verifyingContract: string;
    };
    readonly fields: ReadonlyArray<{ readonly name: string; readonly type: string }>;
    readonly paramsHash: string;
    readonly requestBody: {
      readonly fields: readonly string[];
      readonly agentAuthFields: readonly string[];
    };
  };
  readonly endpoints: {
    readonly authorize: { readonly method: "POST"; readonly path: string };
    readonly health: { readonly method: "GET"; readonly path: string };
    readonly discovery: { readonly method: "GET"; readonly path: string };
  };
  readonly responses: {
    readonly authorizationOutcomes: ReadonlyArray<{
      readonly http: readonly number[];
      readonly status: "AUTHORIZED" | "DENIED" | "UNAVAILABLE";
    }>;
    readonly transportErrors: ReadonlyArray<{
      readonly http: number;
      readonly status: "ERROR";
      readonly reason: string;
    }>;
    readonly clientRule: string;
  };
}

function deepFreeze<T>(value: T): T {
  if (value !== null && typeof value === "object" && !Object.isFrozen(value)) {
    Object.freeze(value);

    for (const child of Object.values(value as Record<string, unknown>)) {
      deepFreeze(child);
    }
  }

  return value;
}

export function buildDiscoveryDocument(config: GatewayConfig): DiscoveryDocument {
  const registryAddress = getAddress(config.registryAddress);

  const fields = getAgentRequestTypes().AgentRequest.map((field) => ({
    name: field.name,
    type: field.type,
  }));

  const document: DiscoveryDocument = {
    protocol: "MEzan AI Agent Authorization Protocol",
    discoveryVersion: 1,
    mode: "authorization-only",
    authorizedIsPointInTime: true,
    audience: config.audience,
    chain: {
      chainId: config.chainId,
      registryAddress,
      registryRuntimeCodeHash: config.registryRuntimeCodeHash,
    },
    agentRequest: {
      primaryType: "AgentRequest",
      eip712Domain: {
        name: config.agentDomain.name,
        version: config.agentDomain.version,
        chainId: config.chainId,
        verifyingContract: registryAddress,
      },
      fields,
      paramsHash: "Canonical hash of the params object, as produced by hashParams in the reference implementation.",
      requestBody: {
        fields: ["mandateId", "action", "resource", "params", "agentAuth"],
        agentAuthFields: ["agentId", "issuedAt", "expiresAt", "nonce", "signature"],
      },
    },
    endpoints: {
      authorize: { method: "POST", path: "/v1/authorize" },
      health: { method: "GET", path: "/health" },
      discovery: { method: "GET", path: "/.well-known/mezan" },
    },
    responses: {
      authorizationOutcomes: [
        { http: [200], status: "AUTHORIZED" },
        { http: [400, 403], status: "DENIED" },
        { http: [503], status: "UNAVAILABLE" },
      ],
      transportErrors: [
        { http: 400, status: "ERROR", reason: "BAD_REQUEST" },
        { http: 404, status: "ERROR", reason: "NOT_FOUND" },
        { http: 413, status: "ERROR", reason: "PAYLOAD_TOO_LARGE" },
        { http: 415, status: "ERROR", reason: "BAD_REQUEST" },
        { http: 429, status: "ERROR", reason: "RATE_LIMITED" },
        { http: 500, status: "ERROR", reason: "INTERNAL_ERROR" },
      ],
      clientRule: "Treat any response other than HTTP 200 with status AUTHORIZED as no access.",
    },
  };

  return deepFreeze(document);
}

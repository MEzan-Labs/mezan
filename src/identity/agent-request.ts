import {
  getAddress,
  isAddress,
  verifyTypedData,
  type TypedDataDomain,
  type TypedDataField,
} from "ethers";
import { z } from "zod";

/**
 * Agent-signed request authentication (EIP-712).
 *
 * The gateway derives the caller's identity from the RECOVERED SIGNER and
 * checks it against the mandate's agentAddress. Nothing in the request body
 * is trusted as identity.
 *
 * Domain separation: agent requests use their own domain (name, version,
 * chainId, verifyingContract) and their own primary type "AgentRequest", so
 * a signature made for one protocol role can never validate as another.
 */

/** Longest allowed validity window for a single signed request. */
export const AGENT_REQUEST_MAX_WINDOW_MS = 60_000;
/** Tolerated clock skew for an issuedAt slightly in the future. */
export const AGENT_REQUEST_CLOCK_SKEW_MS = 5_000;

/**
 * The ONE definition of a valid gateway audience. The gateway validates its
 * configured value with this schema, the verifier validates again, and the
 * validated value itself (never a trimmed or otherwise altered copy) is what
 * the agent must have signed.
 *
 * Printable ASCII without spaces, 1-128 characters: no padding, control or
 * look-alike characters that could make two "equal" audiences differ.
 */
export const gatewayAudienceSchema = z
  .string()
  .min(1)
  .max(128)
  .regex(/^[\x21-\x7e]+$/);

export interface AgentRequestDomain {
  name: string;
  version: string;
  chainId: number;
  verifyingContract: string;
}

/**
 * Field order is part of the signature: agent tooling must match it.
 * `audience` names the gateway deployment the request is meant for, so a
 * signature for one gateway cannot be replayed at another that shares the
 * same chain and registry.
 */
const REQUEST_FIELDS: ReadonlyArray<Readonly<TypedDataField>> = [
    { name: "mandateId", type: "string" },
    { name: "audience", type: "string" },
    { name: "agentId", type: "string" },
    { name: "action", type: "string" },
    { name: "resource", type: "string" },
    { name: "paramsHash", type: "bytes32" },
    { name: "issuedAt", type: "uint256" },
    { name: "expiresAt", type: "uint256" },
    { name: "nonce", type: "uint256" },
];

/** Deep-frozen public copy: importers cannot alter what the verifier accepts. */
export const AGENT_REQUEST_TYPES: Readonly<
  Record<string, ReadonlyArray<Readonly<TypedDataField>>>
> = Object.freeze({
  AgentRequest: Object.freeze(
    REQUEST_FIELDS.map((field) => Object.freeze({ ...field }))
  ),
});

/**
 * A fresh, mutable copy for signing tools (ethers wants mutable arrays). The
 * verifier itself uses a new copy on every call, never the frozen export.
 */
export function getAgentRequestTypes(): Record<string, TypedDataField[]> {
  return { AgentRequest: REQUEST_FIELDS.map((field) => ({ ...field })) };
}
const privateTypes = getAgentRequestTypes;

const UINT256_MAX = (1n << 256n) - 1n;

const nonceSchema = z.preprocess(
  (value) => {
    if (typeof value === "string" && /^(0|[1-9]\d{0,77})$/.test(value)) {
      return BigInt(value);
    }
    return value;
  },
  z.bigint().refine((value) => value >= 0n && value <= UINT256_MAX)
);

const agentAuthSchema = z.object({
  agentId: z.string().trim().min(1).max(128),
  issuedAt: z.number().int().safe().nonnegative(),
  expiresAt: z.number().int().safe().nonnegative(),
  nonce: nonceSchema,
  signature: z.string().min(1).max(1024),
}).strict();

export type AgentAuth = z.infer<typeof agentAuthSchema>;

const domainSchema = z.object({
  name: z.string().trim().min(1).max(100),
  version: z.string().trim().min(1).max(50),
  chainId: z.number().int().positive().safe(),
  verifyingContract: z.string().refine(isAddress),
}).strict();

/**
 * CLOCK_BEHIND: the gateway's clock is earlier than the latest time it has
 * already accepted a request at (beyond tolerance). Nothing is consumed.
 */
export type AgentNonceConsumption =
  | "CONSUMED"
  | "ALREADY_CONSUMED"
  | "CLOCK_BEHIND";

export interface AgentNonceConsumer {
  consume(input: {
    chainId: number;
    agentAddress: string;
    nonce: bigint | string;
    expiresAtMs: number;
    /** The gateway's own current time (not agent-supplied). */
    consumedAt: number;
  }): AgentNonceConsumption;
}

export interface VerifiedAgent {
  agentId: string;
  agentAddress: string;
}

export type AgentVerificationResult =
  | { valid: true; agent: VerifiedAgent }
  | { valid: false; reason: string };

const deny = (reason: string): AgentVerificationResult => ({
  valid: false,
  reason,
});

/**
 * Check order (cheap context first, nonce last):
 *   parse -> agentId -> time window -> signature -> signer == mandate agent
 *   -> atomic nonce consumption (which also enforces clock high-water).
 * A request that fails any earlier step never consumes a nonce.
 *
 * `nowMs` must be read immediately before this call, after any awaited
 * lookups, so a request cannot be accepted after it expired mid-lookup.
 */
export function verifyAndConsumeAgentRequest(params: {
  auth: unknown;
  mandate: { id: string; agentId: string; agentAddress: string };
  /** This gateway deployment's identifier (see gatewayAudienceSchema); the
   *  agent must have signed exactly this value. */
  audience: string;
  action: string;
  resource: string;
  paramsHash: string;
  domain: AgentRequestDomain;
  nowMs: number;
  nonceStore: AgentNonceConsumer;
}): AgentVerificationResult {
  const auth = agentAuthSchema.safeParse(params.auth);
  const domain = domainSchema.safeParse(params.domain);
  const audience = gatewayAudienceSchema.safeParse(params.audience);

  if (
    !auth.success ||
    !domain.success ||
    !Number.isSafeInteger(params.nowMs) ||
    params.nowMs < 0 ||
    !audience.success ||
    typeof params.paramsHash !== "string" ||
    !/^0x[0-9a-fA-F]{64}$/.test(params.paramsHash) ||
    typeof params.mandate?.agentAddress !== "string" ||
    !isAddress(params.mandate.agentAddress) ||
    !params.nonceStore ||
    typeof params.nonceStore.consume !== "function"
  ) {
    return deny("INVALID_AGENT_AUTH");
  }

  const request = auth.data;
  const nowMs = params.nowMs;

  if (request.agentId !== params.mandate.agentId) {
    return deny("AGENT_ID_MISMATCH");
  }

  if (request.expiresAt <= request.issuedAt) {
    return deny("INVALID_AGENT_AUTH");
  }

  if (request.expiresAt - request.issuedAt > AGENT_REQUEST_MAX_WINDOW_MS) {
    return deny("AGENT_AUTH_WINDOW_TOO_LONG");
  }

  if (request.issuedAt > nowMs + AGENT_REQUEST_CLOCK_SKEW_MS) {
    return deny("AGENT_AUTH_NOT_YET_VALID");
  }

  if (nowMs >= request.expiresAt) {
    return deny("AGENT_AUTH_EXPIRED");
  }

  const typedDomain: TypedDataDomain = {
    name: domain.data.name,
    version: domain.data.version,
    chainId: domain.data.chainId,
    verifyingContract: domain.data.verifyingContract,
  };

  let signer: string;

  try {
    signer = getAddress(
      verifyTypedData(
        typedDomain,
        privateTypes(),
        {
          mandateId: params.mandate.id,
          audience: audience.data,
          agentId: request.agentId,
          action: params.action,
          resource: params.resource,
          paramsHash: params.paramsHash,
          issuedAt: BigInt(request.issuedAt),
          expiresAt: BigInt(request.expiresAt),
          nonce: request.nonce,
        },
        request.signature
      )
    );
  } catch {
    return deny("INVALID_AGENT_SIGNATURE");
  }

  const expectedAgent = getAddress(params.mandate.agentAddress);

  if (signer.toLowerCase() !== expectedAgent.toLowerCase()) {
    return deny("AGENT_SIGNER_MISMATCH");
  }

  try {
    const consumption = params.nonceStore.consume({
      chainId: domain.data.chainId,
      agentAddress: signer,
      nonce: request.nonce,
      expiresAtMs: request.expiresAt,
      consumedAt: nowMs,
    });

    // Fail closed: anything other than an explicit CONSUMED is a denial.
    if (consumption === "ALREADY_CONSUMED") {
      return deny("AGENT_REQUEST_ALREADY_USED");
    }

    if (consumption === "CLOCK_BEHIND") {
      return deny("AGENT_CLOCK_ROLLBACK_DETECTED");
    }

    if (consumption !== "CONSUMED") {
      return deny("AGENT_NONCE_STORE_ERROR");
    }
  } catch {
    return deny("AGENT_NONCE_STORE_ERROR");
  }

  return {
    valid: true,
    agent: { agentId: params.mandate.agentId, agentAddress: expectedAgent },
  };
}

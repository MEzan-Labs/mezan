import {
  getAddress,
  isAddress,
  keccak256,
  toUtf8Bytes,
  verifyTypedData,
  type TypedDataField,
  type TypedDataDomain,
} from "ethers";
import { z } from "zod";

import type { ApprovalDomain } from "../identity/approval.js";
import type { ApprovalNonceStore } from "../identity/nonce-store.js";
import { MandateSchema, type ValidatedMandate } from "./mandate-schema.js";

const UINT256_MAX = (1n << 256n) - 1n;

const nonceSchema = z.preprocess(
  (value) => {
    if (
      typeof value === "string" &&
      /^(0|[1-9]\d{0,77})$/.test(value)
    ) {
      return BigInt(value);
    }
    return value;
  },
  z.bigint().refine(
    (value) => value >= 0n && value <= UINT256_MAX
  )
);

const authorizationSchema = z.object({
  operation: z.enum(["CREATE", "REVOKE"]),
  mandateId: z.string().trim().min(1).max(128),
  mandateHash: z.string().regex(/^0x[0-9a-fA-F]{64}$/),
  mandateExpiresAtMs: z.number().int().safe().nonnegative(),
  expiresAt: z.number().int().safe(),
  nonce: nonceSchema,
  signature: z.string().min(1).max(1024),
}).strict();

export interface MandateLifecycleAuthorization {
  operation: "CREATE" | "REVOKE";
  mandateId: string;
  mandateHash: string;
  mandateExpiresAtMs: number;
  expiresAt: number;
  nonce: bigint;
  signature: string;
}

export interface LifecycleAuthorizationResult {
  valid: boolean;
  reason: string;
  signer?: string;
}

const LIFECYCLE_TYPES: Record<string, TypedDataField[]> = {
  MandateLifecycleAuthorization: [
    { name: "operation", type: "string" },
    { name: "mandateId", type: "string" },
    { name: "mandateHash", type: "bytes32" },
    { name: "mandateExpiresAtMs", type: "uint256" },
    { name: "expiresAt", type: "uint256" },
    { name: "nonce", type: "uint256" },
  ],
};

/**
 * Hashes the complete immutable mandate definition.
 * The revocation state is deliberately excluded.
 */
export function computeMandateHash(input: unknown): string {
  const parsed = MandateSchema.safeParse(input);

  if (!parsed.success || parsed.data.revoked !== false) {
    throw new Error("INVALID_MANDATE_FOR_HASH");
  }

  const mandate = parsed.data;

  const canonicalMandate = {
    id: mandate.id,
    ownerAddress: getAddress(mandate.ownerAddress).toLowerCase(),
    agentAddress: getAddress(mandate.agentAddress).toLowerCase(),
    agentId: mandate.agentId,
    allowedActions: mandate.allowedActions,
    deniedActions: mandate.deniedActions,
    allowedResources: mandate.allowedResources,
    requiresApprovalActions: mandate.requiresApprovalActions,
    expiresAt: mandate.expiresAt,
  };

  return keccak256(toUtf8Bytes(JSON.stringify(canonicalMandate)));
}

export function parseLifecycleAuthorization(
  input: unknown
): MandateLifecycleAuthorization | null {
  const parsed = authorizationSchema.safeParse(input);

  return parsed.success ? parsed.data : null;
}

export function verifyAndConsumeLifecycleAuthorization(params: {
  authorization: unknown;
  expectedOperation: "CREATE" | "REVOKE";
  expectedMandateId: string;
  expectedMandateHash: string;
  expectedMandateExpiresAtMs: number;
  expectedOwnerAddress: string;
  domain: ApprovalDomain;
  nowMs: number;
  nonceStore: ApprovalNonceStore;
}): LifecycleAuthorizationResult {
  if (!params || typeof params !== "object") {
    return {
      valid: false,
      reason: "INVALID_LIFECYCLE_AUTHORIZATION",
    };
  }

  const domainInput: unknown = params.domain;

  if (
    !domainInput ||
    typeof domainInput !== "object" ||
    Array.isArray(domainInput)
  ) {
    return {
      valid: false,
      reason: "INVALID_LIFECYCLE_AUTHORIZATION",
    };
  }

  const domainFields = domainInput as Record<string, unknown>;

  const validDomain =
    typeof domainFields.name === "string" &&
    domainFields.name.trim().length > 0 &&
    typeof domainFields.version === "string" &&
    domainFields.version.trim().length > 0 &&
    typeof domainFields.chainId === "number" &&
    Number.isSafeInteger(domainFields.chainId) &&
    domainFields.chainId > 0 &&
    (
      domainFields.verifyingContract === undefined ||
      (
        typeof domainFields.verifyingContract === "string" &&
        isAddress(domainFields.verifyingContract)
      )
    );

  const authorization = parseLifecycleAuthorization(
    params.authorization
  );

  if (
    !authorization ||
    !validDomain ||
    typeof params.expectedOwnerAddress !== "string" ||
    !isAddress(params.expectedOwnerAddress) ||
    typeof params.expectedMandateId !== "string" ||
    !params.expectedMandateId.trim() ||
    typeof params.expectedMandateHash !== "string" ||
    !/^0x[0-9a-fA-F]{64}$/.test(params.expectedMandateHash) ||
    !Number.isSafeInteger(params.expectedMandateExpiresAtMs) ||
    params.expectedMandateExpiresAtMs < 0 ||
    !Number.isSafeInteger(params.nowMs) ||
    params.nowMs < 0 ||
    !params.nonceStore ||
    typeof params.nonceStore.consume !== "function"
  ) {
    return {
      valid: false,
      reason: "INVALID_LIFECYCLE_AUTHORIZATION",
    };
  }

  if (
    authorization.operation !== params.expectedOperation ||
    authorization.mandateId !== params.expectedMandateId ||
    authorization.mandateHash.toLowerCase() !==
      params.expectedMandateHash.toLowerCase() ||
    authorization.mandateExpiresAtMs !== params.expectedMandateExpiresAtMs
  ) {
    return {
      valid: false,
      reason: "LIFECYCLE_CONTEXT_MISMATCH",
    };
  }

  if (params.nowMs >= authorization.expiresAt) {
    return {
      valid: false,
      reason: "LIFECYCLE_AUTHORIZATION_EXPIRED",
    };
  }

  const domain: TypedDataDomain = {
    name: params.domain.name,
    version: params.domain.version,
    chainId: params.domain.chainId,
    ...(params.domain.verifyingContract
      ? { verifyingContract: params.domain.verifyingContract }
      : {}),
  };

  let signer: string;

  try {
    signer = getAddress(
      verifyTypedData(
        domain,
        LIFECYCLE_TYPES,
        {
          operation: authorization.operation,
          mandateId: authorization.mandateId,
          mandateHash: authorization.mandateHash,
          mandateExpiresAtMs: BigInt(authorization.mandateExpiresAtMs),
          expiresAt: BigInt(authorization.expiresAt),
          nonce: authorization.nonce,
        },
        authorization.signature
      )
    );
  } catch {
    return {
      valid: false,
      reason: "INVALID_LIFECYCLE_SIGNATURE",
    };
  }

  if (
    signer.toLowerCase() !==
    getAddress(params.expectedOwnerAddress).toLowerCase()
  ) {
    return {
      valid: false,
      reason: "LIFECYCLE_SIGNER_MISMATCH",
      signer,
    };
  }

  try {
    const consumption = params.nonceStore.consume({
      chainId: params.domain.chainId,
      ownerAddress: signer,
      nonce: authorization.nonce,
      consumedAt: params.nowMs,
    });

    if (consumption === "ALREADY_CONSUMED") {
      return {
        valid: false,
        reason: "LIFECYCLE_AUTHORIZATION_ALREADY_USED",
      };
    }

    return {
      valid: true,
      reason: "LIFECYCLE_AUTHORIZATION_VERIFIED",
      signer,
    };
  } catch {
    return {
      valid: false,
      reason: "LIFECYCLE_NONCE_STORE_ERROR",
    };
  }
}

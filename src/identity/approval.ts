import {
  getAddress,
  isAddress,
  verifyTypedData,
  type TypedDataDomain,
  type TypedDataField
} from "ethers";
import { z } from "zod";

export interface ApprovalDomain {
  name: string;
  version: string;
  chainId: number;
  verifyingContract?: string;
}

export interface OwnerApproval {
  mandateId: string;
  agentId: string;
  action: string;
  resource: string;
  paramsHash: string;
  expiresAt: number;
  nonce: bigint;
  signature: string;
}

export interface ApprovalVerificationResult {
  valid: boolean;
  reason: string;
  signer?: string;
}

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

const ownerApprovalSchema = z.object({
  mandateId: z.string().trim().min(1).max(200),
  agentId: z.string().trim().min(1).max(200),
  action: z.string().trim().min(1).max(200),
  resource: z.string().trim().min(1).max(500),
  paramsHash: z.string().regex(/^0x[0-9a-fA-F]{64}$/),
  expiresAt: z.number().int().safe(),
  nonce: nonceSchema,
  signature: z.string().min(1).max(1024)
}).strict();

const domainSchema = z.object({
  name: z.string().trim().min(1).max(100),
  version: z.string().trim().min(1).max(50),
  chainId: z.number().int().positive().safe(),
  verifyingContract: z.string().refine(isAddress).optional()
}).strict();

const APPROVAL_TYPES: Record<string, TypedDataField[]> = {
  OwnerApproval: [
    { name: "mandateId", type: "string" },
    { name: "agentId", type: "string" },
    { name: "action", type: "string" },
    { name: "resource", type: "string" },
    { name: "paramsHash", type: "bytes32" },
    { name: "expiresAt", type: "uint256" },
    { name: "nonce", type: "uint256" }
  ]
};

export function parseOwnerApproval(
  input: unknown
): OwnerApproval | null {
  const parsed = ownerApprovalSchema.safeParse(input);
  return parsed.success ? parsed.data : null;
}

export function verifyOwnerApproval(params: {
  approval: unknown;
  expectedOwnerAddress: string;
  domain: ApprovalDomain;
  nowMs: number;
}): ApprovalVerificationResult {
  const approval = parseOwnerApproval(params.approval);
  const domainResult = domainSchema.safeParse(params.domain);

  if (
    !approval ||
    !domainResult.success ||
    !isAddress(params.expectedOwnerAddress) ||
    !Number.isSafeInteger(params.nowMs)
  ) {
    return {
      valid: false,
      reason: "INVALID_APPROVAL_INPUT"
    };
  }

  if (params.nowMs >= approval.expiresAt) {
    return {
      valid: false,
      reason: "APPROVAL_EXPIRED"
    };
  }

  const domain = domainResult.data;

  const typedDataDomain: TypedDataDomain = {
    name: domain.name,
    version: domain.version,
    chainId: domain.chainId,
    ...(domain.verifyingContract
      ? { verifyingContract: domain.verifyingContract }
      : {})
  };

  const message = {
    mandateId: approval.mandateId,
    agentId: approval.agentId,
    action: approval.action,
    resource: approval.resource,
    paramsHash: approval.paramsHash,
    expiresAt: BigInt(approval.expiresAt),
    nonce: approval.nonce
  };

  try {
    const signer = getAddress(
      verifyTypedData(
        typedDataDomain,
        APPROVAL_TYPES,
        message,
        approval.signature
      )
    );

    if (
      signer.toLowerCase() !==
      getAddress(params.expectedOwnerAddress).toLowerCase()
    ) {
      return {
        valid: false,
        reason: "SIGNER_MISMATCH",
        signer
      };
    }

    return {
      valid: true,
      reason: "APPROVAL_VERIFIED",
      signer
    };
  } catch {
    return {
      valid: false,
      reason: "INVALID_SIGNATURE"
    };
  }
}

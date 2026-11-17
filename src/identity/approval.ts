import {
  getAddress,
  isAddress,
  verifyTypedData,
  type TypedDataDomain,
  type TypedDataField
} from "ethers";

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
  expiresAt: number;
  nonce: bigint;
  signature: string;
}

export interface ApprovalVerificationResult {
  valid: boolean;
  reason: string;
  signer?: string;
}

const APPROVAL_TYPES: Record<string, TypedDataField[]> = {
  OwnerApproval: [
    { name: "mandateId", type: "string" },
    { name: "agentId", type: "string" },
    { name: "action", type: "string" },
    { name: "resource", type: "string" },
    { name: "expiresAt", type: "uint256" },
    { name: "nonce", type: "uint256" }
  ]
};

export function verifyOwnerApproval(params: {
  approval: OwnerApproval;
  expectedOwnerAddress: string;
  domain: ApprovalDomain;
  nowMs: number;
}): ApprovalVerificationResult {
  const { approval, expectedOwnerAddress, domain, nowMs } = params;

  if (
    !isAddress(expectedOwnerAddress) ||
    !Number.isSafeInteger(nowMs) ||
    !Number.isSafeInteger(approval.expiresAt) ||
    !Number.isSafeInteger(domain.chainId) ||
    domain.chainId <= 0 ||
    approval.nonce < 0n ||
    !approval.mandateId.trim() ||
    !approval.agentId.trim() ||
    !approval.action.trim() ||
    !approval.resource.trim() ||
    !domain.name.trim() ||
    !domain.version.trim() ||
    (domain.verifyingContract !== undefined &&
      !isAddress(domain.verifyingContract))
  ) {
    return { valid: false, reason: "INVALID_APPROVAL_INPUT" };
  }

  if (nowMs >= approval.expiresAt) {
    return { valid: false, reason: "APPROVAL_EXPIRED" };
  }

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

    if (signer !== getAddress(expectedOwnerAddress)) {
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

import {
  parseOwnerApproval,
  verifyOwnerApproval,
  type ApprovalDomain
} from "./approval.js";

import { ApprovalNonceStore } from "./nonce-store.js";

export interface ExpectedApprovalContext {
  mandateId: string;
  agentId: string;
  action: string;
  resource: string;
  paramsHash: string;
}

export interface ApprovalServiceResult {
  valid: boolean;
  reason: string;
}

export function verifyAndConsumeApproval(params: {
  approval: unknown;
  expectedOwnerAddress: string;
  domain: ApprovalDomain;
  expected: ExpectedApprovalContext;
  nowMs: number;
  nonceStore: ApprovalNonceStore;
}): ApprovalServiceResult {
  const approval = parseOwnerApproval(params.approval);

  if (!approval || !Number.isSafeInteger(params.nowMs)) {
    return {
      valid: false,
      reason: "INVALID_APPROVAL_INPUT"
    };
  }

  const matchesExpectedContext =
    approval.mandateId === params.expected.mandateId &&
    approval.agentId === params.expected.agentId &&
    approval.action === params.expected.action &&
    approval.resource === params.expected.resource &&
    approval.paramsHash.toLowerCase() === params.expected.paramsHash.toLowerCase();

  if (!matchesExpectedContext) {
    return {
      valid: false,
      reason: "APPROVAL_CONTEXT_MISMATCH"
    };
  }

  const verification = verifyOwnerApproval({
    approval,
    expectedOwnerAddress: params.expectedOwnerAddress,
    domain: params.domain,
    nowMs: params.nowMs
  });

  if (!verification.valid) {
    return {
      valid: false,
      reason: verification.reason
    };
  }

  try {
    const consumption = params.nonceStore.consume({
      chainId: params.domain.chainId,
      ownerAddress: params.expectedOwnerAddress,
      nonce: approval.nonce,
      consumedAt: params.nowMs
    });

    if (consumption === "ALREADY_CONSUMED") {
      return {
        valid: false,
        reason: "APPROVAL_ALREADY_USED"
      };
    }

    return {
      valid: true,
      reason: "APPROVAL_VERIFIED_AND_CONSUMED"
    };
  } catch {
    return {
      valid: false,
      reason: "NONCE_STORE_ERROR"
    };
  }
}

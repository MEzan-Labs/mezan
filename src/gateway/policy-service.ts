import { isAddress } from "ethers";
import {
  authorize,
  type Mandate,
} from "../core/authorization.js";
import { hashParams, type JsonValue } from "../core/params-hash.js";

import {
  verifyAndConsumeApproval,
  type ExpectedApprovalContext,
} from "../identity/approval-service.js";

import type { ApprovalDomain } from "../identity/approval.js";
import type { ApprovalNonceStore } from "../identity/nonce-store.js";
import { GatewayRequestSchema } from "./request-schema.js";
import { MandateSchema } from "../mandates/mandate-schema.js";
import { mandateStatusDenialReason, type MandateStatus } from "./mandate-status.js";

export interface AuthenticatedAgent {
  agentId: string;
  agentAddress: string;
}

export interface PolicyDependencies {
  getMandate(mandateId: string): Promise<unknown>;
  getMandateStatus(mandate: Mandate): Promise<MandateStatus>;
  approvalDomain: ApprovalDomain;
  nonceStore: ApprovalNonceStore;
  now(): number;
}

export type PolicyResult =
  | {
      status: "ALLOW";
      reason: string;
      mandate: Mandate;
      params: Readonly<Record<string, JsonValue>>;
    }
  | {
      status: "DENY";
      reason: string;
    };

export async function evaluateGatewayRequest(params: {
  request: unknown;
  authenticatedAgent: AuthenticatedAgent;
  dependencies: PolicyDependencies;
}): Promise<PolicyResult> {
  const { request, authenticatedAgent, dependencies } = params;

  if (
    typeof authenticatedAgent?.agentId !== "string" ||
    !authenticatedAgent.agentId.trim() ||
    typeof authenticatedAgent?.agentAddress !== "string" ||
    !isAddress(authenticatedAgent.agentAddress)
  ) {
    return { status: "DENY", reason: "INVALID_AGENT_IDENTITY" };
  }

  const parsedRequest = GatewayRequestSchema.safeParse(request);

  if (!parsedRequest.success) {
    return { status: "DENY", reason: "INVALID_GATEWAY_REQUEST" };
  }

  const validatedRequest = parsedRequest.data;

  let parameterSnapshot: ReturnType<typeof hashParams>;

  try {
    parameterSnapshot = hashParams(validatedRequest.params);
  } catch {
    return { status: "DENY", reason: "INVALID_PARAMS" };
  }

  let storedMandate: unknown;

  try {
    storedMandate = await dependencies.getMandate(
      validatedRequest.mandateId
    );
  } catch {
    return { status: "DENY", reason: "MANDATE_LOOKUP_FAILED" };
  }

  if (storedMandate === null || storedMandate === undefined) {
    return { status: "DENY", reason: "MANDATE_NOT_FOUND" };
  }

  const parsedMandate = MandateSchema.safeParse(storedMandate);

  if (!parsedMandate.success) {
    return { status: "DENY", reason: "INVALID_MANDATE" };
  }

  const mandate: Mandate = parsedMandate.data;

  if (mandate.id !== validatedRequest.mandateId) {
    return { status: "DENY", reason: "MANDATE_ID_MISMATCH" };
  }

  if (
    authenticatedAgent.agentAddress.toLowerCase() !==
    mandate.agentAddress.toLowerCase()
  ) {
    return { status: "DENY", reason: "AGENT_ADDRESS_MISMATCH" };
  }

  if (mandate.revoked) {
    return { status: "DENY", reason: "MANDATE_REVOKED" };
  }

  let mandateStatus: unknown;

  try {
    mandateStatus = await dependencies.getMandateStatus(mandate);
  } catch {
    return {
      status: "DENY",
      reason: "MANDATE_STATUS_UNAVAILABLE",
    };
  }

  const statusDenialReason = mandateStatusDenialReason(mandateStatus);

  if (statusDenialReason !== null) {
    return {
      status: "DENY",
      reason: statusDenialReason,
    };
  }

  let nowMs: number;

  try {
    nowMs = dependencies.now();
  } catch {
    return { status: "DENY", reason: "CLOCK_UNAVAILABLE" };
  }

  if (!Number.isSafeInteger(nowMs)) {
    return { status: "DENY", reason: "INVALID_TIME" };
  }

  const decision = authorize(mandate, {
    agentId: authenticatedAgent.agentId,
    action: validatedRequest.action,
    resource: validatedRequest.resource,
    now: nowMs,
  });

  if (decision.status === "DENY") {
    return { status: "DENY", reason: decision.reason };
  }

  if (decision.status === "ALLOW") {
    return {
      status: "ALLOW",
      reason: "AUTHORIZED",
      mandate,
      params: parameterSnapshot.params,
    };
  }

  if (decision.status !== "REQUIRES_APPROVAL") {
    return { status: "DENY", reason: "UNKNOWN_POLICY_RESULT" };
  }

  if (validatedRequest.approval === undefined) {
    return { status: "DENY", reason: "OWNER_APPROVAL_REQUIRED" };
  }

  const expected: ExpectedApprovalContext = {
    mandateId: mandate.id,
    agentId: authenticatedAgent.agentId,
    action: validatedRequest.action,
    resource: validatedRequest.resource,
    paramsHash: parameterSnapshot.hash,
  };

  const approvalResult = verifyAndConsumeApproval({
    approval: validatedRequest.approval,
    expectedOwnerAddress: mandate.ownerAddress,
    domain: dependencies.approvalDomain,
    expected,
    nowMs,
    nonceStore: dependencies.nonceStore,
  });

  if (!approvalResult.valid) {
    return { status: "DENY", reason: approvalResult.reason };
  }

  return {
    status: "ALLOW",
    reason: "OWNER_APPROVAL_VERIFIED",
    mandate,
    params: parameterSnapshot.params,
  };
}

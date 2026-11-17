export interface Mandate {
  id: string;
  ownerAddress: string;
  agentId: string;
  allowedActions: string[];
  deniedActions: string[];
  allowedResources: string[];
  requiresApprovalActions: string[];
  expiresAt: number;
  revoked: boolean;
}

export interface Approval {
  mandateId: string;
  agentId: string;
  action: string;
  resource: string;
  expiresAt: number;
}

export interface AuthorizationRequest {
  agentId: string;
  action: string;
  resource: string;
  now: number;
  approval?: Approval;
}

export type AuthorizationStatus =
  | "ALLOW"
  | "DENY"
  | "REQUIRES_APPROVAL";

export interface AuthorizationResult {
  status: AuthorizationStatus;
  reason: string;
}

export function authorize(
  mandate: Mandate,
  request: AuthorizationRequest
): AuthorizationResult {
  if (!mandate.id || !mandate.agentId || !mandate.ownerAddress) {
    return { status: "DENY", reason: "INVALID_MANDATE" };
  }

  if (
    !Number.isFinite(request.now) ||
    !Number.isFinite(mandate.expiresAt)
  ) {
    return { status: "DENY", reason: "INVALID_TIME" };
  }

  if (mandate.revoked) {
    return { status: "DENY", reason: "MANDATE_REVOKED" };
  }

  if (request.now >= mandate.expiresAt) {
    return { status: "DENY", reason: "MANDATE_EXPIRED" };
  }

  if (request.agentId !== mandate.agentId) {
    return { status: "DENY", reason: "AGENT_MISMATCH" };
  }

  if (!request.action || !request.resource) {
    return { status: "DENY", reason: "INVALID_REQUEST" };
  }

  if (mandate.deniedActions.includes(request.action)) {
    return { status: "DENY", reason: "ACTION_EXPLICITLY_DENIED" };
  }

  if (!mandate.allowedActions.includes(request.action)) {
    return { status: "DENY", reason: "ACTION_NOT_PERMITTED" };
  }

  if (!mandate.allowedResources.includes(request.resource)) {
    return { status: "DENY", reason: "RESOURCE_NOT_PERMITTED" };
  }

  if (mandate.requiresApprovalActions.includes(request.action)) {
    const approval = request.approval;

    if (!approval) {
      return {
        status: "REQUIRES_APPROVAL",
        reason: "OWNER_APPROVAL_REQUIRED"
      };
    }

    // Approval signatures must be verified before passing an approval here.
    const approvalMatches =
      approval.mandateId === mandate.id &&
      approval.agentId === request.agentId &&
      approval.action === request.action &&
      approval.resource === request.resource &&
      Number.isFinite(approval.expiresAt) &&
      request.now < approval.expiresAt;

    if (!approvalMatches) {
      return {
        status: "DENY",
        reason: "INVALID_OR_EXPIRED_APPROVAL"
      };
    }
  }

  return { status: "ALLOW", reason: "AUTHORIZED" };
}

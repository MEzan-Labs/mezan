export interface Mandate {
  id: string;
  ownerAddress: string;
  agentAddress: string;
  agentId: string;
  allowedActions: string[];
  deniedActions: string[];
  allowedResources: string[];
  requiresApprovalActions: string[];
  expiresAt: number;
  revoked: boolean;
}

export interface AuthorizationRequest {
  agentId: string;
  action: string;
  resource: string;
  now: number;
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
  if (
    !mandate.id ||
    !mandate.agentId ||
    !mandate.ownerAddress ||
    !mandate.agentAddress ||
    !Array.isArray(mandate.allowedActions) ||
    !Array.isArray(mandate.deniedActions) ||
    !Array.isArray(mandate.allowedResources) ||
    !Array.isArray(mandate.requiresApprovalActions)
  ) {
    return {
      status: "DENY",
      reason: "INVALID_MANDATE"
    };
  }

  if (
    !Number.isSafeInteger(request.now) ||
    !Number.isSafeInteger(mandate.expiresAt)
  ) {
    return {
      status: "DENY",
      reason: "INVALID_TIME"
    };
  }

  if (mandate.revoked) {
    return {
      status: "DENY",
      reason: "MANDATE_REVOKED"
    };
  }

  if (request.now >= mandate.expiresAt) {
    return {
      status: "DENY",
      reason: "MANDATE_EXPIRED"
    };
  }

  if (request.agentId !== mandate.agentId) {
    return {
      status: "DENY",
      reason: "AGENT_MISMATCH"
    };
  }

  if (
    typeof request.action !== "string" ||
    !request.action.trim() ||
    typeof request.resource !== "string" ||
    !request.resource.trim()
  ) {
    return {
      status: "DENY",
      reason: "INVALID_REQUEST"
    };
  }

  if (mandate.deniedActions.includes(request.action)) {
    return {
      status: "DENY",
      reason: "ACTION_EXPLICITLY_DENIED"
    };
  }

  if (!mandate.allowedActions.includes(request.action)) {
    return {
      status: "DENY",
      reason: "ACTION_NOT_PERMITTED"
    };
  }

  if (!mandate.allowedResources.includes(request.resource)) {
    return {
      status: "DENY",
      reason: "RESOURCE_NOT_PERMITTED"
    };
  }

  if (mandate.requiresApprovalActions.includes(request.action)) {
    return {
      status: "REQUIRES_APPROVAL",
      reason: "OWNER_APPROVAL_REQUIRED"
    };
  }

  return {
    status: "ALLOW",
    reason: "AUTHORIZED"
  };
}

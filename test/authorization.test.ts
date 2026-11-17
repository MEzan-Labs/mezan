import { describe, expect, it } from "vitest";
import {
  authorize,
  type Mandate,
  type AuthorizationRequest
} from "../src/core/authorization.js";

const NOW = 1_800_000_000_000;

const mandate: Mandate = {
  id: "mandate-001",
  ownerAddress: "0x1234567890123456789012345678901234567890",
  agentId: "agent-001",
  allowedActions: ["issues:read", "issues:create"],
  deniedActions: ["repository:delete"],
  allowedResources: ["owner/project-a"],
  requiresApprovalActions: ["issues:create"],
  expiresAt: NOW + 86_400_000,
  revoked: false
};

const request: AuthorizationRequest = {
  agentId: "agent-001",
  action: "issues:read",
  resource: "owner/project-a",
  now: NOW
};

describe("Authorization engine", () => {
  it("allows a permitted action on an allowed resource", () => {
    expect(authorize(mandate, request)).toEqual({
      status: "ALLOW",
      reason: "AUTHORIZED"
    });
  });

  it("denies an unregistered agent", () => {
    expect(authorize(mandate, {
      ...request,
      agentId: "agent-999"
    }).reason).toBe("AGENT_MISMATCH");
  });

  it("denies an action outside the mandate", () => {
    expect(authorize(mandate, {
      ...request,
      action: "repository:delete"
    }).reason).toBe("ACTION_EXPLICITLY_DENIED");
  });

  it("denies an unlisted action", () => {
    expect(authorize(mandate, {
      ...request,
      action: "repository:settings:update"
    }).reason).toBe("ACTION_NOT_PERMITTED");
  });

  it("denies access to an unlisted repository", () => {
    expect(authorize(mandate, {
      ...request,
      resource: "owner/project-b"
    }).reason).toBe("RESOURCE_NOT_PERMITTED");
  });

  it("denies a revoked mandate", () => {
    expect(authorize({
      ...mandate,
      revoked: true
    }, request).reason).toBe("MANDATE_REVOKED");
  });

  it("denies an expired mandate", () => {
    expect(authorize({
      ...mandate,
      expiresAt: NOW
    }, request).reason).toBe("MANDATE_EXPIRED");
  });

  it("requires owner approval for sensitive actions", () => {
    expect(authorize(mandate, {
      ...request,
      action: "issues:create"
    }).status).toBe("REQUIRES_APPROVAL");
  });

  it("accepts a matching, unexpired approval", () => {
    expect(authorize(mandate, {
      ...request,
      action: "issues:create",
      approval: {
        mandateId: mandate.id,
        agentId: request.agentId,
        action: "issues:create",
        resource: request.resource,
        expiresAt: NOW + 60_000
      }
    }).status).toBe("ALLOW");
  });

  it("rejects an approval for a different resource", () => {
    const result = authorize(mandate, {
      ...request,
      action: "issues:create",
      approval: {
        mandateId: mandate.id,
        agentId: request.agentId,
        action: "issues:create",
        resource: "owner/project-b",
        expiresAt: NOW + 60_000
      }
    });

    expect(result.reason).toBe("INVALID_OR_EXPIRED_APPROVAL");
  });
});

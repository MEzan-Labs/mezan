import { z } from "zod";

import { hashParams } from "../core/params-hash.js";
import {
  gatewayAudienceSchema,
  verifyAndConsumeAgentRequest,
  type AgentNonceConsumer,
  type AgentRequestDomain,
} from "../identity/agent-request.js";
import { MandateSchema } from "../mandates/mandate-schema.js";
import {
  authorizeGatewayRequest,
  executeGatewayAction,
  type AuthorizationResult,
  type ExecutionDependencies,
  type ExecutionResult,
} from "./execution-service.js";
import { GatewayRequestSchema } from "./request-schema.js";
import type { PolicyDependencies } from "./policy-service.js";

export interface SignedAuthorizationDependencies extends PolicyDependencies {
  agentRequestDomain: AgentRequestDomain;
  agentNonceStore: AgentNonceConsumer;
  /**
   * REQUIRED. Identifies THIS gateway deployment; agents must sign exactly
   * this value. Validated with gatewayAudienceSchema on every call.
   */
  gatewayAudience: string;
}

export interface SignedExecutionDependencies
  extends SignedAuthorizationDependencies, ExecutionDependencies {}

const SignedRequestSchema = z.object({
  ...GatewayRequestSchema.shape,
  agentAuth: z.unknown().optional(),
}).strict();

type AuthenticatedRequest = {
  request: ReturnType<typeof GatewayRequestSchema.parse>;
  authenticatedAgent: {
    agentId: string;
    agentAddress: string;
  };
};

type AuthenticationResult =
  | { status: "DENIED"; reason: string }
  | ({ status: "AUTHENTICATED" } & AuthenticatedRequest);

const denied = (reason: string): { status: "DENIED"; reason: string } => ({
  status: "DENIED",
  reason,
});

/**
 * Shared signed-request authentication.
 *
 * Preserves the security-sensitive order:
 * audience -> request -> params snapshot -> mandate lookup and validation
 * -> clock -> signature verification and atomic nonce consumption.
 *
 * A successfully authenticated request has spent its nonce, even if later
 * policy or authorization checks deny it.
 */
async function authenticateSignedRequest(params: {
  request: unknown;
  dependencies: SignedAuthorizationDependencies;
}): Promise<AuthenticationResult> {
  const { request, dependencies } = params;

  const audience = gatewayAudienceSchema.safeParse(dependencies.gatewayAudience);

  if (!audience.success) {
    return denied("INVALID_GATEWAY_AUDIENCE");
  }

  const parsed = SignedRequestSchema.safeParse(request);

  if (!parsed.success) {
    return denied("INVALID_GATEWAY_REQUEST");
  }

  const { agentAuth, ...gatewayRequest } = parsed.data;

  if (agentAuth === undefined) {
    return denied("AGENT_AUTH_REQUIRED");
  }

  let hashed;

  try {
    hashed = hashParams(gatewayRequest.params);
  } catch {
    return denied("INVALID_PARAMS");
  }

  let stored: unknown;

  try {
    stored = await dependencies.getMandate(gatewayRequest.mandateId);
  } catch {
    return denied("MANDATE_LOOKUP_FAILED");
  }

  if (stored === null || stored === undefined) {
    return denied("MANDATE_NOT_FOUND");
  }

  const mandate = MandateSchema.safeParse(stored);

  if (!mandate.success) {
    return denied("INVALID_MANDATE");
  }

  if (mandate.data.id !== gatewayRequest.mandateId) {
    return denied("MANDATE_ID_MISMATCH");
  }

  // Read the clock after the awaited mandate lookup.
  let nowMs: number;

  try {
    nowMs = dependencies.now();
  } catch {
    return denied("CLOCK_UNAVAILABLE");
  }

  if (!Number.isSafeInteger(nowMs)) {
    return denied("INVALID_TIME");
  }

  const verification = verifyAndConsumeAgentRequest({
    auth: agentAuth,
    mandate: mandate.data,
    audience: audience.data,
    action: gatewayRequest.action,
    resource: gatewayRequest.resource,
    paramsHash: hashed.hash,
    domain: dependencies.agentRequestDomain,
    nowMs,
    nonceStore: dependencies.agentNonceStore,
  });

  if (!verification.valid) {
    return denied(verification.reason);
  }

  return {
    status: "AUTHENTICATED",
    request: { ...gatewayRequest, params: hashed.params },
    authenticatedAgent: verification.agent,
  };
}

/**
 * Authenticates and authorizes a signed request without executing an action.
 *
 * This entry point has no action-handler dependency and cannot invoke one.
 * AUTHORIZED is a point-in-time decision; it reserves no resources and does
 * not prevent a subsequent mandate revocation. The agent nonce is spent.
 */
export async function authorizeSignedRequest(params: {
  request: unknown;
  dependencies: SignedAuthorizationDependencies;
}): Promise<AuthorizationResult> {
  const authentication = await authenticateSignedRequest(params);

  if (authentication.status !== "AUTHENTICATED") {
    return authentication;
  }

  return authorizeGatewayRequest({
    request: authentication.request,
    authenticatedAgent: authentication.authenticatedAgent,
    dependencies: params.dependencies,
  });
}

/**
 * Authenticates, authorizes, and executes a signed request.
 *
 * The authentication order and nonce-consumption semantics are shared with
 * authorizeSignedRequest. The action adapter is reached only after policy
 * approval and the final authoritative mandate-status check.
 */
export async function executeSignedRequest(params: {
  request: unknown;
  dependencies: SignedExecutionDependencies;
}): Promise<ExecutionResult> {
  const authentication = await authenticateSignedRequest(params);

  if (authentication.status !== "AUTHENTICATED") {
    return authentication;
  }

  return executeGatewayAction({
    request: authentication.request,
    authenticatedAgent: authentication.authenticatedAgent,
    dependencies: params.dependencies,
  });
}

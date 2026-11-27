import {
  evaluateGatewayRequest,
  type AuthenticatedAgent,
  type PolicyDependencies,
} from "./policy-service.js";
import { mandateStatusDenialReason } from "./mandate-status.js";
import type { JsonValue } from "../core/params-hash.js";

import { GatewayRequestSchema } from "./request-schema.js";

export interface GatewayAction {
  mandateId: string;
  agentId: string;
  action: string;
  resource: string;
  params: Readonly<Record<string, JsonValue>>;
}

export interface ExecutionDependencies extends PolicyDependencies {
  executeAction(action: GatewayAction): Promise<unknown>;
}

export type ExecutionResult =
  | {
      status: "DENIED";
      reason: string;
    }
  | {
      status: "FAILED";
      reason: string;
    }
  | {
      status: "EXECUTED";
      result: unknown;
    };

/**
 * Result of an authorization-only decision. Nothing was executed.
 *
 * AUTHORIZED is a POINT-IN-TIME decision: policy and the final authoritative
 * mandate-status check passed at the moment they ran. It reserves nothing and
 * does not stop a later revocation or expiry. Any consumed approval or agent
 * nonce stays spent whatever the outcome.
 */
export type AuthorizationResult =
  | {
      status: "DENIED";
      reason: string;
    }
  | {
      status: "AUTHORIZED";
      reason: string;
      mandateId: string;
      agentId: string;
      action: string;
      resource: string;
    };

type CoreResult =
  | {
      status: "DENIED";
      reason: string;
    }
  | {
      status: "AUTHORIZED";
      reason: string;
      request: ReturnType<typeof GatewayRequestSchema.parse>;
      params: GatewayAction["params"];
    };

/**
 * Shared decision core for authorizeGatewayRequest and executeGatewayAction.
 *
 * Order: request validation -> policy (mandate status, owner approval) ->
 * final authoritative mandate-status check. It never calls executeAction and
 * has no access to one.
 */
async function authorizeCore(params: {
  request: unknown;
  authenticatedAgent: AuthenticatedAgent;
  dependencies: PolicyDependencies;
}): Promise<CoreResult> {
  const { request, authenticatedAgent, dependencies } = params;

  const parsedRequest = GatewayRequestSchema.safeParse(request);

  if (!parsedRequest.success) {
    return {
      status: "DENIED",
      reason: "INVALID_GATEWAY_REQUEST",
    };
  }

  let policyResult;

  try {
    policyResult = await evaluateGatewayRequest({
      request: parsedRequest.data,
      authenticatedAgent,
      dependencies,
    });
  } catch {
    return {
      status: "DENIED",
      reason: "POLICY_EVALUATION_FAILED",
    };
  }

  if (policyResult.status !== "ALLOW") {
    return {
      status: "DENIED",
      reason: policyResult.reason,
    };
  }

  // Final authoritative mandate-status check immediately before execution.
  let finalMandateStatus: unknown;

  try {
    finalMandateStatus = await dependencies.getMandateStatus(
      policyResult.mandate
    );
  } catch {
    return {
      status: "DENIED",
      reason: "MANDATE_STATUS_UNAVAILABLE",
    };
  }

  const finalStatusDenialReason =
    mandateStatusDenialReason(finalMandateStatus);

  if (finalStatusDenialReason !== null) {
    return {
      status: "DENIED",
      reason: finalStatusDenialReason,
    };
  }

  return {
    status: "AUTHORIZED",
    reason: policyResult.reason,
    request: parsedRequest.data,
    params: policyResult.params,
  };
}

/**
 * Identity-trusting authorization without execution. Like
 * executeGatewayAction it takes an ALREADY AUTHENTICATED agent, so it must
 * stay internal; the signed entry point is authorizeSignedRequest.
 */
export async function authorizeGatewayRequest(params: {
  request: unknown;
  authenticatedAgent: AuthenticatedAgent;
  dependencies: PolicyDependencies;
}): Promise<AuthorizationResult> {
  const decision = await authorizeCore(params);

  if (decision.status !== "AUTHORIZED") {
    return {
      status: "DENIED",
      reason: decision.reason,
    };
  }

  return {
    status: "AUTHORIZED",
    reason: decision.reason,
    mandateId: decision.request.mandateId,
    agentId: params.authenticatedAgent.agentId,
    action: decision.request.action,
    resource: decision.request.resource,
  };
}

export async function executeGatewayAction(params: {
  request: unknown;
  authenticatedAgent: AuthenticatedAgent;
  dependencies: ExecutionDependencies;
}): Promise<ExecutionResult> {
  const { authenticatedAgent, dependencies } = params;

  const decision = await authorizeCore(params);

  if (decision.status !== "AUTHORIZED") {
    return {
      status: "DENIED",
      reason: decision.reason,
    };
  }

  // No adapter call occurs before policy and final revocation checks pass.
  try {
    const result = await dependencies.executeAction({
      mandateId: decision.request.mandateId,
      agentId: authenticatedAgent.agentId,
      action: decision.request.action,
      resource: decision.request.resource,
      params: decision.params,
    });

    return {
      status: "EXECUTED",
      result,
    };
  } catch {
    return {
      status: "FAILED",
      reason: "ACTION_EXECUTION_FAILED",
    };
  }
}

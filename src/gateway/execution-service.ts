import {
  evaluateGatewayRequest,
  type AuthenticatedAgent,
  type PolicyDependencies,
} from "./policy-service.js";

import { GatewayRequestSchema } from "./request-schema.js";

export interface GatewayAction {
  mandateId: string;
  agentId: string;
  action: string;
  resource: string;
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

export async function executeGatewayAction(params: {
  request: unknown;
  authenticatedAgent: AuthenticatedAgent;
  dependencies: ExecutionDependencies;
}): Promise<ExecutionResult> {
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

  // Final authoritative revocation check immediately before execution.
  let revoked: boolean;

  try {
    revoked = await dependencies.getRevocationState(
      parsedRequest.data.mandateId
    );
  } catch {
    return {
      status: "DENIED",
      reason: "FINAL_REVOCATION_CHECK_FAILED",
    };
  }

  if (typeof revoked !== "boolean") {
    return {
      status: "DENIED",
      reason: "INVALID_FINAL_REVOCATION_STATE",
    };
  }

  if (revoked) {
    return {
      status: "DENIED",
      reason: "MANDATE_REVOKED",
    };
  }

  // No adapter call occurs before policy and final revocation checks pass.
  try {
    const result = await dependencies.executeAction({
      mandateId: parsedRequest.data.mandateId,
      agentId: authenticatedAgent.agentId,
      action: parsedRequest.data.action,
      resource: parsedRequest.data.resource,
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

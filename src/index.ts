// Public API surface of the HARBOR gateway.
//
// Only the authenticated entry point is exported for execution. The policy
// and execution services (evaluateGatewayRequest, executeGatewayAction) take
// an identity supplied by their caller and must stay internal: exporting them
// would let a consumer skip agent signature verification.
// test/public-api.test.ts enforces this list.

export { executeSignedRequest } from "./gateway/signed-gateway.js";
export type { SignedExecutionDependencies } from "./gateway/signed-gateway.js";
export type { ExecutionResult, GatewayAction } from "./gateway/execution-service.js";

export {
  AGENT_REQUEST_TYPES,
  getAgentRequestTypes,
  AGENT_REQUEST_MAX_WINDOW_MS,
  AGENT_REQUEST_CLOCK_SKEW_MS,
} from "./identity/agent-request.js";
export type { AgentRequestDomain } from "./identity/agent-request.js";

// Agents and owner tooling must hash params with the same canonicalizer.
export { hashParams } from "./core/params-hash.js";

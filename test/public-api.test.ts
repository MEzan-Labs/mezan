import { describe, expect, it } from "vitest";

import * as api from "../src/index.js";

describe("public API surface", () => {
  it("exports exactly the authenticated entry point and agent signing helpers", () => {
    expect(Object.keys(api).sort()).toEqual([
      "AGENT_REQUEST_CLOCK_SKEW_MS",
      "AGENT_REQUEST_MAX_WINDOW_MS",
      "AGENT_REQUEST_TYPES",
      "executeSignedRequest",
      "getAgentRequestTypes",
      "hashParams",
    ]);
  });

  it("does not expose entry points that accept a caller-supplied identity", () => {
    const exported = Object.keys(api);

    for (const internal of [
      "executeGatewayAction",
      "evaluateGatewayRequest",
      "verifyAndConsumeAgentRequest",
      "verifyAndConsumeApproval",
      "authorize",
    ]) {
      expect(exported).not.toContain(internal);
    }
  });
});

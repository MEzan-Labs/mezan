import { Wallet } from "ethers";
import { describe, expect, it, vi } from "vitest";

import { hashParams } from "../src/core/params-hash.js";
import { authorizeSignedRequest, executeSignedRequest, type SignedExecutionDependencies } from "../src/gateway/signed-gateway.js";
import type { GatewayAction } from "../src/gateway/execution-service.js";
import type { MandateStatus } from "../src/gateway/mandate-status.js";
import { getAgentRequestTypes, type AgentNonceConsumer, type AgentRequestDomain } from "../src/identity/agent-request.js";
import type { ApprovalNonceStore } from "../src/identity/nonce-store.js";

const NOW = 1_800_000_000_000;
const AUDIENCE = "harbor-gateway-test";

const AGENT_DOMAIN: AgentRequestDomain = {
  name: "HARBOR Agent Request",
  version: "1",
  chainId: 31337,
  verifyingContract: "0x0000000000000000000000000000000000000099",
};

const owner = Wallet.createRandom();
const agent = Wallet.createRandom();

const mandate = {
  id: "mandate-001",
  ownerAddress: owner.address,
  agentAddress: agent.address,
  agentId: "agent-001",
  allowedActions: ["github.issue.create", "github.issue.read"],
  deniedActions: [],
  allowedResources: ["repo:owner/project"],
  requiresApprovalActions: ["github.issue.create"],
  expiresAt: NOW + 3_600_000,
  revoked: false,
};

function nonceStore() {
  const used = new Set<string>();

  const store: AgentNonceConsumer & { used: Set<string> } = {
    used,
    consume(input) {
      const key = `${input.chainId}:${input.agentAddress.toLowerCase()}:${input.nonce}`;

      if (used.has(key)) return "ALREADY_CONSUMED";

      used.add(key);
      return "CONSUMED";
    },
  };

  return store;
}

function makeDeps(statuses: MandateStatus[] = []) {
  const queue = [...statuses];
  const agentNonces = nonceStore();

  const deps = {
    getMandate: vi.fn(async () => ({ ...mandate })),
    getMandateStatus: vi.fn(async (): Promise<MandateStatus> => queue.shift() ?? "ACTIVE"),
    approvalDomain: { name: "HARBOR Test", version: "1", chainId: 31337 },
    nonceStore: { consume: () => "CONSUMED" } as unknown as ApprovalNonceStore,
    now: vi.fn(() => NOW),
    executeAction: vi.fn(async (_a: GatewayAction) => ({ ok: true })),
    agentRequestDomain: AGENT_DOMAIN,
    agentNonceStore: agentNonces,
    gatewayAudience: AUDIENCE,
  };

  return { deps, agentNonces };
}

async function signedRequest(nonce: bigint, action = "github.issue.read", params: Record<string, unknown> = { issue: 7 }) {
  const message: Record<string, unknown> = {
    mandateId: mandate.id,
    audience: AUDIENCE,
    agentId: mandate.agentId,
    action,
    resource: "repo:owner/project",
    paramsHash: hashParams(params as Record<string, never>).hash,
    issuedAt: NOW - 1_000,
    expiresAt: NOW + 30_000,
    nonce,
  };

  const types = getAgentRequestTypes();
  const signature = await agent.signTypedData(
    AGENT_DOMAIN,
    types,
    Object.fromEntries(types.AgentRequest.map((f) => [f.name, message[f.name]]))
  );

  return {
    mandateId: mandate.id,
    action,
    resource: "repo:owner/project",
    params,
    agentAuth: {
      agentId: mandate.agentId,
      issuedAt: message.issuedAt,
      expiresAt: message.expiresAt,
      nonce: nonce.toString(),
      signature,
    },
  };
}

describe("authorizeSignedRequest", () => {
  it("authorizes a correctly signed request and never executes", async () => {
    const { deps } = makeDeps();
    const request = await signedRequest(1n);

    // Pass ONLY the authorization dependencies: the executor is not reachable.
    const { executeAction: _unused, ...authorizationOnly } = deps;
    const result = await authorizeSignedRequest({ request, dependencies: authorizationOnly });

    expect(result).toEqual({
      status: "AUTHORIZED",
      reason: "AUTHORIZED",
      mandateId: mandate.id,
      agentId: mandate.agentId,
      action: "github.issue.read",
      resource: "repo:owner/project",
    });
    expect(deps.executeAction).not.toHaveBeenCalled();
  });

  it("returns the same decision as executeSignedRequest for the same request", async () => {
    const a = makeDeps();
    const b = makeDeps();

    const authorized = await authorizeSignedRequest({ request: await signedRequest(2n), dependencies: a.deps });
    const executed = await executeSignedRequest({ request: await signedRequest(2n), dependencies: b.deps as SignedExecutionDependencies });

    expect(authorized.status).toBe("AUTHORIZED");
    expect(executed.status).toBe("EXECUTED");
    expect(a.deps.executeAction).not.toHaveBeenCalled();
    expect(b.deps.executeAction).toHaveBeenCalledTimes(1);
  });

  it("performs the final authoritative status check before saying AUTHORIZED", async () => {
    // First status read (policy) ACTIVE, second (final check) REVOKED.
    const { deps } = makeDeps(["ACTIVE", "REVOKED"]);

    const result = await authorizeSignedRequest({ request: await signedRequest(3n), dependencies: deps });

    expect(result.status).toBe("DENIED");
    expect(deps.getMandateStatus).toHaveBeenCalledTimes(2);
  });

  it("fails closed when the final status read is unavailable", async () => {
    const { deps } = makeDeps();
    let calls = 0;

    deps.getMandateStatus.mockImplementation(async () => {
      calls += 1;

      if (calls === 2) throw new Error("rpc down");

      return "ACTIVE";
    });

    const result = await authorizeSignedRequest({ request: await signedRequest(4n), dependencies: deps });

    expect(result).toEqual({ status: "DENIED", reason: "MANDATE_STATUS_UNAVAILABLE" });
  });

  it("spends the agent nonce even when policy denies", async () => {
    const { deps, agentNonces } = makeDeps(["REVOKED"]);

    const first = await authorizeSignedRequest({ request: await signedRequest(5n), dependencies: deps });

    expect(first.status).toBe("DENIED");
    expect(agentNonces.used.size).toBe(1);

    const replay = await authorizeSignedRequest({ request: await signedRequest(5n), dependencies: deps });

    expect(replay).toEqual({ status: "DENIED", reason: expect.any(String) });
    expect(replay.status === "DENIED" && replay.reason).not.toBe("MANDATE_REVOKED");
  });

  it("is single-use: an authorized signature cannot be authorized twice", async () => {
    const { deps } = makeDeps();
    const request = await signedRequest(6n);

    expect((await authorizeSignedRequest({ request, dependencies: deps })).status).toBe("AUTHORIZED");
    expect((await authorizeSignedRequest({ request, dependencies: deps })).status).toBe("DENIED");
  });

  it("requires agent authentication and a valid audience", async () => {
    const { deps } = makeDeps();
    const { agentAuth: _a, ...unsigned } = await signedRequest(7n);

    expect(await authorizeSignedRequest({ request: unsigned, dependencies: deps })).toEqual({ status: "DENIED", reason: "AGENT_AUTH_REQUIRED" });

    const bad = { ...deps, gatewayAudience: "has space" };

    expect(await authorizeSignedRequest({ request: await signedRequest(8n), dependencies: bad })).toEqual({ status: "DENIED", reason: "INVALID_GATEWAY_AUDIENCE" });
  });

  it("does not consume a nonce for an unauthenticated or malformed request", async () => {
    const { deps, agentNonces } = makeDeps();

    await authorizeSignedRequest({ request: { nonsense: true }, dependencies: deps });
    await authorizeSignedRequest({ request: null, dependencies: deps });

    expect(agentNonces.used.size).toBe(0);
    expect(deps.getMandate).not.toHaveBeenCalled();
  });

  it("rejects a signature over different params (tamper)", async () => {
    const { deps, agentNonces } = makeDeps();
    const request = await signedRequest(9n);

    const result = await authorizeSignedRequest({ request: { ...request, params: { issue: 8 } }, dependencies: deps });

    expect(result.status).toBe("DENIED");
    expect(agentNonces.used.size).toBe(0);
  });
});

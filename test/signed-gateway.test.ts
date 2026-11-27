import { Wallet, type TypedDataField } from "ethers";
import { describe, expect, it, vi } from "vitest";

import { hashParams } from "../src/core/params-hash.js";
import {
  executeSignedRequest,
  type SignedExecutionDependencies,
} from "../src/gateway/signed-gateway.js";
import type { GatewayAction } from "../src/gateway/execution-service.js";
import type { MandateStatus } from "../src/gateway/mandate-status.js";
import {
  getAgentRequestTypes,
  type AgentNonceConsumer,
  type AgentRequestDomain,
} from "../src/identity/agent-request.js";
import type { ApprovalNonceStore } from "../src/identity/nonce-store.js";

const NOW = 1_800_000_000_000;
const AUDIENCE = "harbor-gateway-test";

const AGENT_DOMAIN: AgentRequestDomain = {
  name: "HARBOR Agent Request",
  version: "1",
  chainId: 31337,
  verifyingContract: "0x0000000000000000000000000000000000000099",
};

const APPROVAL_DOMAIN = { name: "HARBOR Test", version: "1", chainId: 31337 };

const OWNER_TYPES: Record<string, TypedDataField[]> = {
  OwnerApproval: [
    { name: "mandateId", type: "string" },
    { name: "agentId", type: "string" },
    { name: "action", type: "string" },
    { name: "resource", type: "string" },
    { name: "paramsHash", type: "bytes32" },
    { name: "expiresAt", type: "uint256" },
    { name: "nonce", type: "uint256" },
  ],
};

const owner = Wallet.createRandom();
const agent = Wallet.createRandom();
const stranger = Wallet.createRandom();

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

function agentStore() {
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

function approvalStore() {
  const used = new Set<string>();

  return {
    used,
    consume(e: { chainId: number; ownerAddress: string; nonce: bigint }) {
      const key = `${e.chainId}:${e.ownerAddress.toLowerCase()}:${e.nonce}`;

      if (used.has(key)) return "ALREADY_CONSUMED";

      used.add(key);
      return "CONSUMED";
    },
  } as { used: Set<string> } & ApprovalNonceStore;
}

function makeDeps(
  options: {
    statuses?: MandateStatus[];
    getMandate?: () => Promise<unknown>;
    now?: () => number;
    gatewayAudience?: unknown;
  } = {}
) {
  const statuses = [...(options.statuses ?? [])];
  const agentNonces = agentStore();
  const approvalNonces = approvalStore();

  const deps = {
    getMandate: vi.fn(options.getMandate ?? (async () => ({ ...mandate }))),
    getMandateStatus: vi.fn(
      async (): Promise<MandateStatus> => statuses.shift() ?? "ACTIVE"
    ),
    approvalDomain: APPROVAL_DOMAIN,
    nonceStore: approvalNonces,
    now: vi.fn(options.now ?? (() => NOW)),
    executeAction: vi.fn(async (_a: GatewayAction) => ({ ok: true })),
    agentRequestDomain: AGENT_DOMAIN,
    agentNonceStore: agentNonces,
    gatewayAudience: "gatewayAudience" in options ? options.gatewayAudience : AUDIENCE,
  };

  return { deps: deps as SignedExecutionDependencies & typeof deps, agentNonces, approvalNonces };
}

async function agentAuth(
  input: { action: string; resource?: string; params?: unknown },
  overrides: Record<string, unknown> = {},
  signer: Pick<Wallet, "signTypedData"> = agent
) {
  const message: Record<string, unknown> = {
    mandateId: mandate.id,
    audience: AUDIENCE,
    agentId: mandate.agentId,
    action: input.action,
    resource: input.resource ?? "repo:owner/project",
    paramsHash: hashParams((input.params ?? {}) as Record<string, never>).hash,
    issuedAt: NOW - 1_000,
    expiresAt: NOW + 30_000,
    nonce: 1n,
    ...overrides,
  };

  const types = getAgentRequestTypes();

  const signature = await signer.signTypedData(
    AGENT_DOMAIN,
    types,
    Object.fromEntries(types.AgentRequest.map((f) => [f.name, message[f.name]]))
  );

  return {
    agentId: message.agentId,
    issuedAt: message.issuedAt,
    expiresAt: message.expiresAt,
    nonce: message.nonce,
    signature,
  };
}

async function readRequest(
  params: unknown = { issue: 7 },
  overrides: Record<string, unknown> = {}
) {
  return {
    mandateId: mandate.id,
    action: "github.issue.read",
    resource: "repo:owner/project",
    params,
    agentAuth: await agentAuth({ action: "github.issue.read", params }, overrides),
  };
}

describe("executeSignedRequest", () => {
  it("executes a correctly signed request with the verified identity", async () => {
    const { deps } = makeDeps();
    const request = await readRequest();

    const result = await executeSignedRequest({ request, dependencies: deps });

    expect(result).toEqual({ status: "EXECUTED", result: { ok: true } });
    expect(deps.executeAction).toHaveBeenCalledTimes(1);

    const action = deps.executeAction.mock.calls[0][0];

    expect(action).toMatchObject({
      mandateId: mandate.id,
      agentId: "agent-001",
      action: "github.issue.read",
      resource: "repo:owner/project",
    });
    expect(action.params).toEqual({ issue: 7 });
    expect(Object.isFrozen(action.params)).toBe(true);
  });

  it("requires params, as the gateway request schema does", async () => {
    const { deps } = makeDeps();
    const { params: _omit, ...request } = await readRequest({});

    const result = await executeSignedRequest({ request, dependencies: deps });

    expect(result).toEqual({ status: "DENIED", reason: "INVALID_GATEWAY_REQUEST" });
    expect(deps.getMandate).not.toHaveBeenCalled();
    expect(deps.executeAction).not.toHaveBeenCalled();
  });

  it("denies a signature made for a different gateway audience", async () => {
    const { deps, agentNonces } = makeDeps();
    const request = {
      ...(await readRequest()),
      agentAuth: await agentAuth(
        { action: "github.issue.read", params: { issue: 7 } },
        { audience: "another-gateway" }
      ),
    };

    const result = await executeSignedRequest({ request, dependencies: deps });

    expect(result).toEqual({ status: "DENIED", reason: "AGENT_SIGNER_MISMATCH" });
    expect(agentNonces.used.size).toBe(0);
    expect(deps.executeAction).not.toHaveBeenCalled();
  });

  describe("authentication is mandatory", () => {
    it("denies a request without agentAuth before any lookup", async () => {
      const { deps } = makeDeps();
      const { agentAuth: _omit, ...request } = await readRequest();

      const result = await executeSignedRequest({ request, dependencies: deps });

      expect(result).toEqual({ status: "DENIED", reason: "AGENT_AUTH_REQUIRED" });
      expect(deps.getMandate).not.toHaveBeenCalled();
      expect(deps.getMandateStatus).not.toHaveBeenCalled();
      expect(deps.executeAction).not.toHaveBeenCalled();
    });

    it("rejects a body-supplied agentId (identity is not a request field)", async () => {
      const { deps } = makeDeps();
      const request = { ...(await readRequest()), agentId: "agent-001" };

      const result = await executeSignedRequest({ request, dependencies: deps });

      expect(result).toEqual({ status: "DENIED", reason: "INVALID_GATEWAY_REQUEST" });
      expect(deps.executeAction).not.toHaveBeenCalled();
    });

    it("denies a signature from a key that is not the mandate's agent", async () => {
      const { deps, agentNonces } = makeDeps();
      const request = {
        ...(await readRequest()),
        agentAuth: await agentAuth(
          { action: "github.issue.read", params: { issue: 7 } },
          {},
          stranger
        ),
      };

      const result = await executeSignedRequest({ request, dependencies: deps });

      expect(result).toEqual({ status: "DENIED", reason: "AGENT_SIGNER_MISMATCH" });
      expect(agentNonces.used.size).toBe(0);
      expect(deps.getMandateStatus).not.toHaveBeenCalled();
      expect(deps.executeAction).not.toHaveBeenCalled();
    });

    it("denies params changed after signing", async () => {
      const { deps } = makeDeps();
      const request = { ...(await readRequest({ issue: 7 })), params: { issue: 8 } };

      const result = await executeSignedRequest({ request, dependencies: deps });

      expect(result).toEqual({ status: "DENIED", reason: "AGENT_SIGNER_MISMATCH" });
      expect(deps.executeAction).not.toHaveBeenCalled();
    });

    it("denies an action changed after signing", async () => {
      const { deps } = makeDeps();
      const request = { ...(await readRequest()), action: "github.issue.create" };

      const result = await executeSignedRequest({ request, dependencies: deps });

      expect(result).toEqual({ status: "DENIED", reason: "AGENT_SIGNER_MISMATCH" });
      expect(deps.executeAction).not.toHaveBeenCalled();
    });

    it("denies replay: the same signed request executes once", async () => {
      const { deps } = makeDeps();
      const request = await readRequest();

      const first = await executeSignedRequest({ request, dependencies: deps });
      const second = await executeSignedRequest({ request, dependencies: deps });

      expect(first.status).toBe("EXECUTED");
      expect(second).toEqual({
        status: "DENIED",
        reason: "AGENT_REQUEST_ALREADY_USED",
      });
      expect(deps.executeAction).toHaveBeenCalledTimes(1);
    });
  });

  describe("fails closed before authentication", () => {
    it("denies invalid params before any lookup", async () => {
      const { deps } = makeDeps();
      const request = {
        ...(await readRequest()),
        params: { amount: 1.5 },
      };

      const result = await executeSignedRequest({ request, dependencies: deps });

      expect(result).toEqual({ status: "DENIED", reason: "INVALID_PARAMS" });
      expect(deps.getMandate).not.toHaveBeenCalled();
    });

    it("denies when the mandate lookup throws", async () => {
      const { deps } = makeDeps({
        getMandate: async () => {
          throw new Error("db down");
        },
      });

      const result = await executeSignedRequest({
        request: await readRequest(),
        dependencies: deps,
      });

      expect(result).toEqual({ status: "DENIED", reason: "MANDATE_LOOKUP_FAILED" });
    });

    it("denies an unknown mandate", async () => {
      const { deps } = makeDeps({ getMandate: async () => null });

      const result = await executeSignedRequest({
        request: await readRequest(),
        dependencies: deps,
      });

      expect(result).toEqual({ status: "DENIED", reason: "MANDATE_NOT_FOUND" });
    });

    it("denies an invalid stored mandate", async () => {
      const { deps } = makeDeps({ getMandate: async () => ({ id: "mandate-001" }) });

      const result = await executeSignedRequest({
        request: await readRequest(),
        dependencies: deps,
      });

      expect(result).toEqual({ status: "DENIED", reason: "INVALID_MANDATE" });
    });
  });

  describe("clock is read after the mandate lookup", () => {
    it("reads the clock only after getMandate has returned", async () => {
      const { deps } = makeDeps();

      await executeSignedRequest({ request: await readRequest(), dependencies: deps });

      const lookup = deps.getMandate.mock.invocationCallOrder[0];
      const firstClockRead = deps.now.mock.invocationCallOrder[0];

      expect(lookup).toBeLessThan(firstClockRead);
    });

    it("denies a request that expires during the mandate lookup", async () => {
      let clock = NOW;
      const { deps, agentNonces } = makeDeps({
        now: () => clock,
        getMandate: async () => {
          clock = NOW + 30_000; // the signature's expiresAt passes while waiting
          return { ...mandate };
        },
      });

      const result = await executeSignedRequest({
        request: await readRequest(),
        dependencies: deps,
      });

      expect(result).toEqual({ status: "DENIED", reason: "AGENT_AUTH_EXPIRED" });
      expect(agentNonces.used.size).toBe(0);
      expect(deps.executeAction).not.toHaveBeenCalled();
    });

    it("denies when the clock throws, after the lookup, consuming nothing", async () => {
      const { deps, agentNonces } = makeDeps({
        now: () => {
          throw new Error("no clock");
        },
      });

      const result = await executeSignedRequest({
        request: await readRequest(),
        dependencies: deps,
      });

      expect(result).toEqual({ status: "DENIED", reason: "CLOCK_UNAVAILABLE" });
      expect(agentNonces.used.size).toBe(0);
      expect(deps.executeAction).not.toHaveBeenCalled();
    });

    it("denies a non-integer clock value", async () => {
      const { deps, agentNonces } = makeDeps({ now: () => 1.5 });

      const result = await executeSignedRequest({
        request: await readRequest(),
        dependencies: deps,
      });

      expect(result).toEqual({ status: "DENIED", reason: "INVALID_TIME" });
      expect(agentNonces.used.size).toBe(0);
    });
  });

  describe("gateway audience dependency", () => {
    it.each([
      ["missing", undefined],
      ["empty", ""],
      ["padded", " harbor-gateway-test"],
      ["not a string", 7],
    ])("denies every request when the audience is %s", async (_name, gatewayAudience) => {
      const { deps, agentNonces } = makeDeps({ gatewayAudience });

      const result = await executeSignedRequest({
        request: await readRequest(),
        dependencies: deps,
      });

      expect(result).toEqual({ status: "DENIED", reason: "INVALID_GATEWAY_AUDIENCE" });
      expect(deps.getMandate).not.toHaveBeenCalled();
      expect(agentNonces.used.size).toBe(0);
    });
  });

  describe("a consumed nonce is not refunded", () => {
    it("spends the nonce even when policy later denies the action", async () => {
      // Status check says the mandate is not ACTIVE, so execution is denied
      // AFTER the signature was verified and its nonce consumed.
      const { deps, agentNonces } = makeDeps({ statuses: ["REVOKED"] });
      const request = await readRequest();

      const first = await executeSignedRequest({ request, dependencies: deps });

      expect(first.status).toBe("DENIED");
      expect(deps.executeAction).not.toHaveBeenCalled();
      expect(agentNonces.used.size).toBe(1);

      // Retrying the same signed request is a replay, not a second attempt.
      const retry = await executeSignedRequest({ request, dependencies: deps });

      expect(retry).toEqual({ status: "DENIED", reason: "AGENT_REQUEST_ALREADY_USED" });
    });
  });

  describe("snapshot integrity across awaits", () => {
    it("executes the signed snapshot even if the caller mutates params mid-flight", async () => {
      const params = { issue: 7 };
      const { deps } = makeDeps({
        getMandate: async () => {
          params.issue = 999; // mutate while the gateway awaits
          return { ...mandate };
        },
      });

      const request = { ...(await readRequest({ issue: 7 })), params };

      const result = await executeSignedRequest({ request, dependencies: deps });

      expect(result.status).toBe("EXECUTED");
      expect(deps.executeAction.mock.calls[0][0].params).toEqual({ issue: 7 });
    });

    it("denies when policy reads a different agentAddress than was verified", async () => {
      let reads = 0;
      const { deps } = makeDeps({
        getMandate: async () => {
          reads++;

          // First read (authentication) is genuine; second read (policy) is not.
          return reads === 1
            ? { ...mandate }
            : { ...mandate, agentAddress: stranger.address };
        },
      });

      const result = await executeSignedRequest({
        request: await readRequest(),
        dependencies: deps,
      });

      expect(result).toEqual({ status: "DENIED", reason: "AGENT_ADDRESS_MISMATCH" });
      expect(deps.executeAction).not.toHaveBeenCalled();
    });
  });

  describe("existing safeguards still apply after authentication", () => {
    it.each(["REVOKED", "EXPIRED", "MISMATCH", "UNAVAILABLE"] as MandateStatus[])(
      "denies on a %s mandate status",
      async (status) => {
        const { deps } = makeDeps({ statuses: [status] });

        const result = await executeSignedRequest({
          request: await readRequest(),
          dependencies: deps,
        });

        expect(result.status).toBe("DENIED");
        expect(deps.executeAction).not.toHaveBeenCalled();
      }
    );

    it("still re-checks status immediately before execution", async () => {
      const { deps } = makeDeps({ statuses: ["ACTIVE", "REVOKED"] });

      const result = await executeSignedRequest({
        request: await readRequest(),
        dependencies: deps,
      });

      expect(result.status).toBe("DENIED");
      expect(deps.getMandateStatus).toHaveBeenCalledTimes(2);
      expect(deps.executeAction).not.toHaveBeenCalled();
    });

    it("requires owner approval bound to the same params", async () => {
      const params = { title: "A" };
      const paramsHash = hashParams(params).hash;

      const sign = async (approvalParamsHash: string) => {
        const message = {
          mandateId: mandate.id,
          agentId: mandate.agentId,
          action: "github.issue.create",
          resource: "repo:owner/project",
          paramsHash: approvalParamsHash,
          expiresAt: NOW + 60_000,
          nonce: 1n,
        };

        return {
          ...message,
          signature: await owner.signTypedData(APPROVAL_DOMAIN, OWNER_TYPES, message),
        };
      };

      const build = async (approval: unknown) => ({
        mandateId: mandate.id,
        action: "github.issue.create",
        resource: "repo:owner/project",
        params,
        approval,
        agentAuth: await agentAuth({ action: "github.issue.create", params }),
      });

      // No approval: denied, even though the agent signature is valid.
      const none = makeDeps();
      expect(await executeSignedRequest({
        request: await build(undefined),
        dependencies: none.deps,
      })).toEqual({ status: "DENIED", reason: "OWNER_APPROVAL_REQUIRED" });

      // Approval for different params: denied.
      const wrong = makeDeps();
      expect(await executeSignedRequest({
        request: await build(await sign(hashParams({ title: "B" }).hash)),
        dependencies: wrong.deps,
      })).toEqual({ status: "DENIED", reason: "APPROVAL_CONTEXT_MISMATCH" });
      expect(wrong.approvalNonces.used.size).toBe(0);

      // Matching approval: executes.
      const good = makeDeps();
      expect(await executeSignedRequest({
        request: await build(await sign(paramsHash)),
        dependencies: good.deps,
      })).toEqual({ status: "EXECUTED", result: { ok: true } });
    });
  });
});

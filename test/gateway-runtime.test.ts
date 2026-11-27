import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { Wallet, keccak256, type Provider } from "ethers";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { hashParams } from "../src/core/params-hash.js";
import { buildGatewayApp } from "../src/server/app.js";
import { loadConfig, type GatewayConfig } from "../src/server/config.js";
import { createTokenBucket } from "../src/server/rate-limiter.js";
import { createGatewayRuntime } from "../src/server/runtime.js";
import { MandateStore } from "../src/mandates/mandate-store.js";
import { getAgentRequestTypes } from "../src/identity/agent-request.js";

const NOW = 1_800_000_000_000;
const CHAIN_ID = 400;
const REGISTRY = "0x2e2Bad17D516E231B96e96D85926B37dEDF61aDA";
const REGISTRY_CODE = "0x6001600155";
const owner = Wallet.createRandom();
const agent = Wallet.createRandom();

let dir: string;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "harbor-gateway-"));
});

afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

function config(overrides: Record<string, string> = {}): GatewayConfig {
  return loadConfig({
    MEZAN_GATEWAY_AUDIENCE: "harbor-gateway-test",
    MEZAN_MANDATE_DB: join(dir, "mandates.db"),
    MEZAN_APPROVAL_NONCE_DB: join(dir, "approval.db"),
    MEZAN_AGENT_NONCE_DB: join(dir, "agent.db"),
    MEZAN_RPC_URL: "https://rpc.invalid",
    MEZAN_CHAIN_ID: String(CHAIN_ID),
    MEZAN_REGISTRY_ADDRESS: REGISTRY,
    MEZAN_REGISTRY_RUNTIME_HASH: keccak256(REGISTRY_CODE),
    MEZAN_AGENT_DOMAIN_NAME: "MEzan Agent Request",
    MEZAN_AGENT_DOMAIN_VERSION: "1",
    MEZAN_APPROVAL_DOMAIN_NAME: "MEzan Agent Authorization",
    MEZAN_APPROVAL_DOMAIN_VERSION: "1",
    // Test fixtures use a fake registry code, so the pin is overridden here.
    MEZAN_ALLOW_CUSTOM_DEPLOYMENT: "true",
    ...overrides,
  });
}

function fakeProvider(options: { chainId?: bigint; code?: string; fail?: boolean } = {}): Provider {
  return {
    getNetwork: async () => {
      if (options.fail) throw new Error("down");
      return { chainId: options.chainId ?? BigInt(CHAIN_ID) };
    },
    getCode: async () => options.code ?? REGISTRY_CODE,
    // Anything else a chain read would need is deliberately absent: the
    // status reader then fails closed with UNAVAILABLE.
  } as unknown as Provider;
}

describe("gateway runtime preflight", () => {
  it("passes for the expected chain and runtime code", async () => {
    const runtime = createGatewayRuntime(config(), { provider: fakeProvider() });

    await expect(runtime.preflight()).resolves.toBeUndefined();
    runtime.close();
  });

  it("fails for a wrong chain id, wrong code, empty code, or an unreachable node", async () => {
    for (const [provider, code] of [
      [fakeProvider({ chainId: 1n }), "PREFLIGHT_CHAIN_ID_MISMATCH"],
      [fakeProvider({ code: "0x6002" }), "PREFLIGHT_REGISTRY_CODE_MISMATCH"],
      [fakeProvider({ code: "0x" }), "PREFLIGHT_REGISTRY_CODE_MISMATCH"],
      [fakeProvider({ fail: true }), "PREFLIGHT_RPC_UNREACHABLE"],
    ] as const) {
      const runtime = createGatewayRuntime(config(), { provider });

      await expect(runtime.preflight()).rejects.toThrow(code);
      runtime.close();
    }
  });
});

describe("gateway over HTTP with real signatures and real stores", () => {
  async function signedBody(nonce: bigint, overrides: Record<string, unknown> = {}) {
    const cfg = config();
    const params = { issue: 7 };
    const message: Record<string, unknown> = {
      mandateId: "m-http-1",
      audience: cfg.audience,
      agentId: "agent-http",
      action: "github.issue.read",
      resource: "repo:owner/project",
      paramsHash: hashParams(params).hash,
      issuedAt: NOW - 1_000,
      expiresAt: NOW + 30_000,
      nonce,
      ...overrides,
    };

    const types = getAgentRequestTypes();
    const signature = await agent.signTypedData(
      { name: cfg.agentDomain.name, version: cfg.agentDomain.version, chainId: CHAIN_ID, verifyingContract: REGISTRY },
      types,
      Object.fromEntries(types.AgentRequest.map((f) => [f.name, message[f.name]]))
    );

    return {
      mandateId: "m-http-1",
      action: "github.issue.read",
      resource: "repo:owner/project",
      params,
      agentAuth: {
        agentId: "agent-http",
        issuedAt: message.issuedAt,
        expiresAt: message.expiresAt,
        nonce: nonce.toString(),
        signature,
      },
    };
  }

  function seedMandate(): void {
    const store = new MandateStore(config().mandateDbPath);

    store.create(
      {
        id: "m-http-1",
        ownerAddress: owner.address,
        agentAddress: agent.address,
        agentId: "agent-http",
        allowedActions: ["github.issue.read"],
        deniedActions: [],
        allowedResources: ["repo:owner/project"],
        requiresApprovalActions: [],
        expiresAt: NOW + 3_600_000,
        revoked: false,
      },
      NOW - 10_000
    );

    (store as unknown as { close?: () => void }).close?.();
  }

  function appFor(status?: () => Promise<"ACTIVE" | "REVOKED">) {
    const runtime = createGatewayRuntime(config(), {
      provider: fakeProvider(),
      now: () => NOW,
      ...(status ? { mandateStatusReader: status } : {}),
    });

    const app = buildGatewayApp({
      authorize: (request) => runtime.authorize(request),
      limiter: createTokenBucket({ ratePerSecond: 20, burst: 40, nowMs: () => 0 }),
      bodyLimitBytes: 65_536,
    });

    return { app, runtime };
  }

  const send = (app: ReturnType<typeof appFor>["app"], body: unknown) =>
    app.inject({ method: "POST", url: "/v1/authorize", headers: { "content-type": "application/json" }, payload: JSON.stringify(body) });

  it("fails closed (503) when the chain status cannot be read, and the nonce is spent", async () => {
    seedMandate();
    const { app, runtime } = appFor();

    // The fake provider cannot serve the registry read, so the real status
    // reader returns UNAVAILABLE: authorization must never be granted.
    const first = await send(app, await signedBody(1n));

    expect(first.statusCode).toBe(503);
    expect(first.json().status).toBe("UNAVAILABLE");

    // Same signature again: replay, whatever the reason string is.
    const replay = await send(app, await signedBody(1n));

    expect(replay.statusCode).toBeGreaterThanOrEqual(400);
    expect(replay.json().reason).not.toBe("MANDATE_STATUS_UNAVAILABLE");

    await app.close();
    runtime.close();
  });

  it("authorizes over HTTP (200) once, and the replay is refused", async () => {
    seedMandate();
    const { app, runtime } = appFor(async () => "ACTIVE");

    const ok = await send(app, await signedBody(10n));

    expect(ok.statusCode).toBe(200);
    expect(ok.json()).toEqual({
      status: "AUTHORIZED",
      reason: "AUTHORIZED",
      mandateId: "m-http-1",
      agentId: "agent-http",
      action: "github.issue.read",
      resource: "repo:owner/project",
    });

    const replay = await send(app, await signedBody(10n));

    expect(replay.json().status).toBe("DENIED");
    expect(replay.statusCode).toBe(403);

    await app.close();
    runtime.close();
  });

  it("denies when the chain says REVOKED, even though SQLite does not", async () => {
    seedMandate();
    const { app, runtime } = appFor(async () => "REVOKED");

    const response = await send(app, await signedBody(11n));

    expect(response.statusCode).toBe(403);
    expect(response.json().status).toBe("DENIED");

    await app.close();
    runtime.close();
  });

  it("denies an unknown mandate and a tampered request without a chain read", async () => {
    const { app, runtime } = appFor();

    const unknown = await send(app, await signedBody(2n));

    expect(unknown.json()).toEqual({ status: "DENIED", reason: "MANDATE_NOT_FOUND" });
    expect(unknown.statusCode).toBe(403);

    const noAuth = await send(app, { mandateId: "m-http-1", action: "github.issue.read", resource: "repo:owner/project", params: {} });

    expect(noAuth.json()).toEqual({ status: "DENIED", reason: "AGENT_AUTH_REQUIRED" });

    await app.close();
    runtime.close();
  });
});

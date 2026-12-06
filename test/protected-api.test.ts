import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { Wallet, keccak256, type Provider } from "ethers";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import {
  MOCK_CUSTOMER_NOTES,
  PROTECTED_ACTION,
  PROTECTED_RESOURCE,
  buildProtectedApi,
} from "../examples/protected-api/server.js";
import { hashParams } from "../src/core/params-hash.js";
import type { AuthorizationResult } from "../src/gateway/execution-service.js";
import { getAgentRequestTypes } from "../src/identity/agent-request.js";
import { MandateStore } from "../src/mandates/mandate-store.js";
import { loadConfig, type GatewayConfig } from "../src/server/config.js";
import { createTokenBucket } from "../src/server/rate-limiter.js";
import { createGatewayRuntime } from "../src/server/runtime.js";

const URL_PATH = "/v1/customer-notes";

const AUTHORIZED: AuthorizationResult = {
  status: "AUTHORIZED",
  reason: "AUTHORIZED",
  mandateId: "m-1",
  agentId: "a-1",
  action: PROTECTED_ACTION,
  resource: PROTECTED_RESOURCE,
};

function makeApp(
  authorize: (request: unknown) => Promise<AuthorizationResult>,
  options: {
    burst?: number;
    nowMs?: () => number;
    bodyLimitBytes?: number;
    readNotes?: () => typeof MOCK_CUSTOMER_NOTES;
  } = {}
) {
  const readNotes = vi.fn(options.readNotes ?? (() => MOCK_CUSTOMER_NOTES));

  const app = buildProtectedApi({
    authorize,
    limiter: createTokenBucket({
      ratePerSecond: 20,
      burst: options.burst ?? 40,
      nowMs: options.nowMs ?? (() => 0),
    }),
    bodyLimitBytes: options.bodyLimitBytes ?? 65_536,
    readNotes,
  });

  return { app, readNotes };
}

type App = ReturnType<typeof makeApp>["app"];

const post = (
  app: App,
  payload: unknown,
  headers: Record<string, string> = { "content-type": "application/json" }
) =>
  app.inject({
    method: "POST",
    url: URL_PATH,
    headers,
    payload: typeof payload === "string" ? payload : JSON.stringify(payload),
  });

describe("protected API: HTTP boundary with a stubbed authorize", () => {
  it("returns the mock notes only for a verified AUTHORIZED on the protected pair", async () => {
    const authorize = vi.fn(async () => AUTHORIZED);
    const { app, readNotes } = makeApp(authorize);

    const response = await post(app, { any: "body" });

    expect(response.statusCode).toBe(200);
    expect(response.headers["cache-control"]).toBe("no-store");
    expect(response.json()).toEqual({
      status: "AUTHORIZED",
      reason: "AUTHORIZED",
      mandateId: "m-1",
      agentId: "a-1",
      action: PROTECTED_ACTION,
      resource: PROTECTED_RESOURCE,
      notes: MOCK_CUSTOMER_NOTES,
    });
    expect(authorize).toHaveBeenCalledWith({ any: "body" });
    expect(readNotes).toHaveBeenCalledTimes(1);
    await app.close();
  });

  it("refuses a valid authorization for a different action", async () => {
    const { app, readNotes } = makeApp(async () => ({ ...AUTHORIZED, action: "github.issue.read" }) as AuthorizationResult);

    const response = await post(app, {});

    expect(response.statusCode).toBe(403);
    expect(response.json()).toEqual({ status: "DENIED", reason: "RESOURCE_NOT_PERMITTED" });
    expect(readNotes).not.toHaveBeenCalled();
    await app.close();
  });

  it("refuses a valid authorization for a different resource", async () => {
    const { app, readNotes } = makeApp(async () => ({ ...AUTHORIZED, resource: "repo:owner/project" }) as AuthorizationResult);

    const response = await post(app, {});

    expect(response.statusCode).toBe(403);
    expect(response.json()).toEqual({ status: "DENIED", reason: "RESOURCE_NOT_PERMITTED" });
    expect(readNotes).not.toHaveBeenCalled();
    await app.close();
  });

  it("does not trust request-body action or resource, only the verified result", async () => {
    const { app, readNotes } = makeApp(async () => ({ ...AUTHORIZED, resource: "repo:owner/project" }) as AuthorizationResult);

    const response = await post(app, { action: PROTECTED_ACTION, resource: PROTECTED_RESOURCE });

    expect(response.statusCode).toBe(403);
    expect(response.json()).not.toHaveProperty("notes");
    expect(readNotes).not.toHaveBeenCalled();
    await app.close();
  });

  it("maps every denial like the gateway and never returns or reads data", async () => {
    const cases: Array<[string, number, string]> = [
      ["INVALID_GATEWAY_REQUEST", 400, "DENIED"],
      ["AGENT_AUTH_REQUIRED", 400, "DENIED"],
      ["AGENT_SIGNATURE_INVALID", 403, "DENIED"],
      ["MANDATE_REVOKED", 403, "DENIED"],
      ["MANDATE_NOT_FOUND", 403, "DENIED"],
      ["MANDATE_STATUS_UNAVAILABLE", 503, "UNAVAILABLE"],
      ["MANDATE_LOOKUP_FAILED", 503, "UNAVAILABLE"],
      ["CLOCK_UNAVAILABLE", 503, "UNAVAILABLE"],
    ];

    for (const [reason, statusCode, status] of cases) {
      const { app, readNotes } = makeApp(async () => ({ status: "DENIED", reason }));

      const response = await post(app, {});

      expect(response.statusCode).toBe(statusCode);
      expect(response.json()).toEqual({ status, reason });
      expect(readNotes).not.toHaveBeenCalled();
      await app.close();
    }
  });

  it("fails closed with an opaque 500 when authorize throws", async () => {
    const { app, readNotes } = makeApp(async () => {
      throw new Error("database path /secret/mandates.db exploded");
    });

    const response = await post(app, {});

    expect(response.statusCode).toBe(500);
    expect(response.json()).toEqual({ status: "ERROR", reason: "INTERNAL_ERROR" });
    expect(response.body).not.toContain("secret");
    expect(readNotes).not.toHaveBeenCalled();
    await app.close();
  });

  it("returns an opaque 500 and no data when the data handler itself throws", async () => {
    const { app } = makeApp(async () => AUTHORIZED, {
      readNotes: () => {
        throw new Error("storage path /secret/notes exploded");
      },
    });

    const response = await post(app, {});

    expect(response.statusCode).toBe(500);
    expect(response.json()).toEqual({ status: "ERROR", reason: "INTERNAL_ERROR" });
    expect(response.body).not.toContain("secret");
    await app.close();
  });

  it("rate limits before reading the body and never calls authorize or the data handler", async () => {
    let now = 0;
    const authorize = vi.fn(async () => AUTHORIZED);
    const { app, readNotes } = makeApp(authorize, { burst: 1, nowMs: () => now });

    expect((await post(app, {})).statusCode).toBe(200);

    const limited = await post(app, "this is not json at all");

    expect(limited.statusCode).toBe(429);
    expect(limited.headers["retry-after"]).toBe("1");
    expect(limited.json()).toEqual({ status: "ERROR", reason: "RATE_LIMITED" });
    expect(authorize).toHaveBeenCalledTimes(1);
    expect(readNotes).toHaveBeenCalledTimes(1);

    now += 1_000;
    expect((await post(app, {})).statusCode).toBe(200);
    await app.close();
  });

  it("rejects oversized and malformed bodies without calling authorize", async () => {
    const authorize = vi.fn(async () => AUTHORIZED);
    const { app, readNotes } = makeApp(authorize, { bodyLimitBytes: 1_024 });

    const large = await post(app, { blob: "x".repeat(5_000) });

    expect(large.statusCode).toBe(413);
    expect(large.json()).toEqual({ status: "ERROR", reason: "PAYLOAD_TOO_LARGE" });

    const malformed = await post(app, "{not json");

    expect(malformed.statusCode).toBe(400);
    expect(malformed.json()).toEqual({ status: "ERROR", reason: "BAD_REQUEST" });

    expect(authorize).not.toHaveBeenCalled();
    expect(readNotes).not.toHaveBeenCalled();
    await app.close();
  });

  it("answers /health without touching authorize or the data handler", async () => {
    const authorize = vi.fn(async () => AUTHORIZED);
    const { app, readNotes } = makeApp(authorize);

    const response = await app.inject({ method: "GET", url: "/health" });

    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual({ status: "ok" });
    expect(authorize).not.toHaveBeenCalled();
    expect(readNotes).not.toHaveBeenCalled();
    await app.close();
  });

  it("exposes no other routes or methods", async () => {
    const authorize = vi.fn(async () => AUTHORIZED);
    const { app, readNotes } = makeApp(authorize);

    for (const [method, url] of [
      ["GET", URL_PATH],
      ["PUT", URL_PATH],
      ["DELETE", URL_PATH],
      ["POST", "/v1/authorize"],
      ["POST", "/v1/execute"],
      ["POST", "/health"],
      ["GET", "/"],
    ] as const) {
      const response = await app.inject({
        method,
        url,
        payload: method === "POST" ? "{}" : undefined,
        ...(method === "POST" ? { headers: { "content-type": "application/json" } } : {}),
      });

      expect([404, 405]).toContain(response.statusCode);
    }

    expect(authorize).not.toHaveBeenCalled();
    expect(readNotes).not.toHaveBeenCalled();
    await app.close();
  });
});

// ---------------------------------------------------------------------------
// Real signatures, real stores, real nonce consumption. Chain status is
// injected through the runtime's test seams: NO transaction is sent and no
// network is used. These tests do not claim an on-chain revocation happened.
// ---------------------------------------------------------------------------

const NOW = 1_800_000_000_000;
const CHAIN_ID = 400;
const REGISTRY = "0x2e2Bad17D516E231B96e96D85926B37dEDF61aDA";
const REGISTRY_CODE = "0x6001600155";
const OTHER_ACTION = "github.issue.read";
const OTHER_RESOURCE = "repo:owner/project";
const owner = Wallet.createRandom();
const agent = Wallet.createRandom();

let dir: string;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "mezan-protected-api-"));
});

afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

function config(): GatewayConfig {
  return loadConfig({
    MEZAN_GATEWAY_AUDIENCE: "mezan-gateway-test",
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
  });
}

function fakeProvider(): Provider {
  return {
    getNetwork: async () => ({ chainId: BigInt(CHAIN_ID) }),
    getCode: async () => REGISTRY_CODE,
    // Anything else a chain read needs is deliberately absent: the real status
    // reader then fails closed with UNAVAILABLE.
  } as unknown as Provider;
}

async function signedBody(
  nonce: bigint,
  options: { action?: string; resource?: string; bodyAction?: string } = {}
) {
  const cfg = config();
  const action = options.action ?? PROTECTED_ACTION;
  const resource = options.resource ?? PROTECTED_RESOURCE;
  const params = { limit: 3 };
  const message: Record<string, unknown> = {
    mandateId: "m-notes-1",
    audience: cfg.audience,
    agentId: "agent-notes",
    action,
    resource,
    paramsHash: hashParams(params).hash,
    issuedAt: NOW - 1_000,
    expiresAt: NOW + 30_000,
    nonce,
  };

  const types = getAgentRequestTypes();
  const signature = await agent.signTypedData(
    { name: cfg.agentDomain.name, version: cfg.agentDomain.version, chainId: CHAIN_ID, verifyingContract: REGISTRY },
    types,
    Object.fromEntries(types.AgentRequest.map((f) => [f.name, message[f.name]]))
  );

  return {
    mandateId: "m-notes-1",
    // The body may disagree with what was signed (tamper test).
    action: options.bodyAction ?? action,
    resource,
    params,
    agentAuth: {
      agentId: "agent-notes",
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
      id: "m-notes-1",
      ownerAddress: owner.address,
      agentAddress: agent.address,
      agentId: "agent-notes",
      // The mandate also allows an unrelated pair, so the "authorized for
      // something else" case reaches the demo with a genuine AUTHORIZED.
      allowedActions: [PROTECTED_ACTION, OTHER_ACTION],
      deniedActions: [],
      allowedResources: [PROTECTED_RESOURCE, OTHER_RESOURCE],
      requiresApprovalActions: [],
      expiresAt: NOW + 3_600_000,
      revoked: false,
    },
    NOW - 10_000
  );

  (store as unknown as { close?: () => void }).close?.();
}

function realApp(status?: () => Promise<"ACTIVE" | "REVOKED">) {
  const runtime = createGatewayRuntime(config(), {
    provider: fakeProvider(),
    now: () => NOW,
    ...(status ? { mandateStatusReader: status } : {}),
  });

  const readNotes = vi.fn(() => MOCK_CUSTOMER_NOTES);

  const app = buildProtectedApi({
    authorize: (request) => runtime.authorize(request),
    limiter: createTokenBucket({ ratePerSecond: 20, burst: 40, nowMs: () => 0 }),
    bodyLimitBytes: 65_536,
    readNotes,
  });

  return { app, runtime, readNotes };
}

describe("protected API: real signatures, stores and nonces", () => {
  it("returns the mock notes for a valid signed request, and refuses the replay", async () => {
    seedMandate();
    const { app, runtime, readNotes } = realApp(async () => "ACTIVE");

    const ok = await post(app, await signedBody(1n));

    expect(ok.statusCode).toBe(200);
    expect(ok.json().notes).toEqual(MOCK_CUSTOMER_NOTES);
    expect(ok.json().action).toBe(PROTECTED_ACTION);
    expect(ok.json().resource).toBe(PROTECTED_RESOURCE);
    expect(readNotes).toHaveBeenCalledTimes(1);

    const replay = await post(app, await signedBody(1n));

    expect(replay.statusCode).toBe(403);
    expect(replay.json().status).toBe("DENIED");
    expect(replay.json()).not.toHaveProperty("notes");
    expect(readNotes).toHaveBeenCalledTimes(1);

    await app.close();
    runtime.close();
  });

  it("denies when the chain status is REVOKED, with no data", async () => {
    seedMandate();
    const { app, runtime, readNotes } = realApp(async () => "REVOKED");

    const response = await post(app, await signedBody(2n));

    expect(response.statusCode).toBe(403);
    expect(response.json().status).toBe("DENIED");
    expect(response.json()).not.toHaveProperty("notes");
    expect(readNotes).not.toHaveBeenCalled();

    await app.close();
    runtime.close();
  });

  it("fails closed (503) when chain status cannot be read, with no data", async () => {
    seedMandate();
    const { app, runtime, readNotes } = realApp();

    const response = await post(app, await signedBody(3n));

    expect(response.statusCode).toBe(503);
    expect(response.json().status).toBe("UNAVAILABLE");
    expect(response.json()).not.toHaveProperty("notes");
    expect(readNotes).not.toHaveBeenCalled();

    await app.close();
    runtime.close();
  });

  it("refuses a genuinely authorized request for a different action and resource", async () => {
    seedMandate();
    const { app, runtime, readNotes } = realApp(async () => "ACTIVE");

    const response = await post(
      app,
      await signedBody(4n, { action: OTHER_ACTION, resource: OTHER_RESOURCE })
    );

    expect(response.statusCode).toBe(403);
    expect(response.json()).toEqual({ status: "DENIED", reason: "RESOURCE_NOT_PERMITTED" });
    expect(readNotes).not.toHaveBeenCalled();

    await app.close();
    runtime.close();
  });

  it("refuses a request whose body action differs from what was signed", async () => {
    seedMandate();
    const { app, runtime, readNotes } = realApp(async () => "ACTIVE");

    const response = await post(
      app,
      await signedBody(5n, { action: OTHER_ACTION, bodyAction: PROTECTED_ACTION })
    );

    expect(response.statusCode).toBeGreaterThanOrEqual(400);
    expect(response.json()).not.toHaveProperty("notes");
    expect(readNotes).not.toHaveBeenCalled();

    await app.close();
    runtime.close();
  });

  it("denies a missing signature block and an unknown mandate, with no data", async () => {
    const { app, runtime, readNotes } = realApp();

    const unknown = await post(app, await signedBody(6n));

    expect(unknown.statusCode).toBe(403);
    expect(unknown.json()).toEqual({ status: "DENIED", reason: "MANDATE_NOT_FOUND" });

    const noAuth = await post(app, {
      mandateId: "m-notes-1",
      action: PROTECTED_ACTION,
      resource: PROTECTED_RESOURCE,
      params: {},
    });

    expect(noAuth.statusCode).toBe(400);
    expect(noAuth.json()).toEqual({ status: "DENIED", reason: "AGENT_AUTH_REQUIRED" });
    expect(readNotes).not.toHaveBeenCalled();

    await app.close();
    runtime.close();
  });
});

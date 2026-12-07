import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { Wallet, keccak256, type Provider } from "ethers";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { hashParams } from "../src/core/params-hash.js";
import type { AuthorizationResult } from "../src/gateway/execution-service.js";
import { getAgentRequestTypes } from "../src/identity/agent-request.js";
import { MandateStore } from "../src/mandates/mandate-store.js";
import { buildGatewayApp } from "../src/server/app.js";
import { loadConfig, type GatewayConfig } from "../src/server/config.js";
import { buildDiscoveryDocument } from "../src/server/discovery.js";
import { createTokenBucket } from "../src/server/rate-limiter.js";
import { createGatewayRuntime } from "../src/server/runtime.js";

const NOW = 1_800_000_000_000;
const CHAIN_ID = 400;
const REGISTRY = "0x2e2Bad17D516E231B96e96D85926B37dEDF61aDA";
const REGISTRY_CODE = "0x6001600155";
const RPC_SENTINEL = "https://rpc.invalid/key-SENTINEL-9f3a7c";
const owner = Wallet.createRandom();
const agent = Wallet.createRandom();

let dir: string;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "mezan-discovery-"));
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
    MEZAN_RPC_URL: RPC_SENTINEL,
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

const AUTHORIZED: AuthorizationResult = {
  status: "AUTHORIZED",
  reason: "AUTHORIZED",
  mandateId: "m-1",
  agentId: "a-1",
  action: "github.issue.read",
  resource: "repo:owner/project",
};

function makeApp(
  authorize: (request: unknown) => Promise<AuthorizationResult>,
  options: { withDiscovery?: boolean; burst?: number; bodyLimitBytes?: number } = {}
) {
  const limiter = createTokenBucket({
    ratePerSecond: 20,
    burst: options.burst ?? 40,
    nowMs: () => 0,
  });

  const app = buildGatewayApp({
    authorize,
    limiter,
    bodyLimitBytes: options.bodyLimitBytes ?? 65_536,
    ...(options.withDiscovery === false ? {} : { discovery: buildDiscoveryDocument(config()) }),
  });

  return { app, limiter };
}

const json = { "content-type": "application/json" };

describe("discovery document", () => {
  it("matches the configuration exactly", () => {
    const doc = buildDiscoveryDocument(config());

    expect(doc.protocol).toBe("MEzan AI Agent Authorization Protocol");
    expect(doc.mode).toBe("authorization-only");
    expect(doc.authorizedIsPointInTime).toBe(true);
    expect(doc.audience).toBe("mezan-gateway-test");
    expect(doc.chain).toEqual({
      chainId: CHAIN_ID,
      registryAddress: REGISTRY,
      registryRuntimeCodeHash: keccak256(REGISTRY_CODE),
    });
    expect(doc.agentRequest.primaryType).toBe("AgentRequest");
    expect(doc.agentRequest.eip712Domain).toEqual({
      name: "MEzan Agent Request",
      version: "1",
      chainId: CHAIN_ID,
      verifyingContract: REGISTRY,
    });
  });

  it("takes the signed fields from the verifier's own type definition", () => {
    const doc = buildDiscoveryDocument(config());
    const expected = getAgentRequestTypes().AgentRequest.map((f) => ({ name: f.name, type: f.type }));

    expect(doc.agentRequest.fields).toEqual(expected);
    expect(doc.agentRequest.fields.length).toBeGreaterThan(0);
  });

  it("has only allowlisted keys, so any future addition must be reviewed", () => {
    const doc = buildDiscoveryDocument(config());

    expect(Object.keys(doc).sort()).toEqual(
      [
        "agentRequest",
        "audience",
        "authorizedIsPointInTime",
        "chain",
        "discoveryVersion",
        "endpoints",
        "mode",
        "protocol",
        "responses",
      ].sort()
    );
    expect(Object.keys(doc.chain).sort()).toEqual(["chainId", "registryAddress", "registryRuntimeCodeHash"]);
    expect(Object.keys(doc.agentRequest).sort()).toEqual(
      ["eip712Domain", "fields", "paramsHash", "primaryType", "requestBody"].sort()
    );
    expect(Object.keys(doc.agentRequest.eip712Domain).sort()).toEqual(
      ["chainId", "name", "verifyingContract", "version"]
    );
    expect(Object.keys(doc.endpoints).sort()).toEqual(["authorize", "discovery", "health"]);
    expect(Object.keys(doc.responses).sort()).toEqual(["authorizationOutcomes", "clientRule", "transportErrors"]);
  });

  it("never contains private configuration", () => {
    const text = JSON.stringify(buildDiscoveryDocument(config()));

    for (const secret of [RPC_SENTINEL, "SENTINEL", dir, "mezan-discovery-", ".db", "127.0.0.1", "rpc"]) {
      expect(text).not.toContain(secret);
    }

    for (const key of ["rpcUrl", "host", "port", "mandateDbPath", "rateLimit", "bodyLimit", "timeout"]) {
      expect(text.toLowerCase()).not.toContain(`"${key.toLowerCase()}`);
    }
  });

  it("is deeply frozen", () => {
    const doc = buildDiscoveryDocument(config());

    expect(Object.isFrozen(doc)).toBe(true);
    expect(Object.isFrozen(doc.chain)).toBe(true);
    expect(Object.isFrozen(doc.agentRequest.fields)).toBe(true);
    expect(Object.isFrozen(doc.responses.transportErrors)).toBe(true);
  });
});

describe("discovery route", () => {
  it("serves the document without touching authorize or the rate limiter", async () => {
    const authorize = vi.fn(async () => AUTHORIZED);
    const { app, limiter } = makeApp(authorize);
    const take = vi.spyOn(limiter, "tryTake");

    const response = await app.inject({ method: "GET", url: "/.well-known/mezan" });

    expect(response.statusCode).toBe(200);
    expect(response.headers["content-type"]).toContain("application/json");
    expect(response.headers["cache-control"]).toBe("no-store");
    expect(response.json()).toEqual(JSON.parse(JSON.stringify(buildDiscoveryDocument(config()))));
    expect(authorize).not.toHaveBeenCalled();
    expect(take).not.toHaveBeenCalled();
    await app.close();
  });

  it("allows only GET", async () => {
    const authorize = vi.fn(async () => AUTHORIZED);
    const { app } = makeApp(authorize);

    for (const method of ["POST", "PUT", "DELETE", "PATCH"] as const) {
      const response = await app.inject({
        method,
        url: "/.well-known/mezan",
        headers: json,
        payload: "{}",
      });

      expect([404, 405]).toContain(response.statusCode);
    }

    expect(authorize).not.toHaveBeenCalled();
    await app.close();
  });

  it("does not exist unless a document is supplied", async () => {
    const { app } = makeApp(async () => AUTHORIZED, { withDiscovery: false });

    const response = await app.inject({ method: "GET", url: "/.well-known/mezan" });

    expect(response.statusCode).toBe(404);
    expect(response.json()).toEqual({ status: "ERROR", reason: "NOT_FOUND" });
    await app.close();
  });

  it("leaves the other routes working", async () => {
    const { app } = makeApp(async () => AUTHORIZED);

    expect((await app.inject({ method: "GET", url: "/health" })).json()).toEqual({ status: "ok" });

    const authorized = await app.inject({ method: "POST", url: "/v1/authorize", headers: json, payload: "{}" });

    expect(authorized.statusCode).toBe(200);
    expect(authorized.json().status).toBe("AUTHORIZED");
    await app.close();
  });
});

describe("documented status table matches the gateway", () => {
  it("every observed outcome and transport error is documented", async () => {
    const doc = buildDiscoveryDocument(config());

    const outcome = (http: number, status: string) =>
      doc.responses.authorizationOutcomes.some((o) => o.http.includes(http) && o.status === status);

    const transport = (http: number, reason: string) =>
      doc.responses.transportErrors.some((e) => e.http === http && e.reason === reason);

    const outcomes: Array<[AuthorizationResult, number, string]> = [
      [AUTHORIZED, 200, "AUTHORIZED"],
      [{ status: "DENIED", reason: "INVALID_PARAMS" }, 400, "DENIED"],
      [{ status: "DENIED", reason: "MANDATE_REVOKED" }, 403, "DENIED"],
      [{ status: "DENIED", reason: "MANDATE_STATUS_UNAVAILABLE" }, 503, "UNAVAILABLE"],
    ];

    for (const [result, http, status] of outcomes) {
      const { app } = makeApp(async () => result);
      const response = await app.inject({ method: "POST", url: "/v1/authorize", headers: json, payload: "{}" });

      expect(response.statusCode).toBe(http);
      expect(response.json().status).toBe(status);
      expect(outcome(response.statusCode, response.json().status)).toBe(true);
      await app.close();
    }

    const observed: Array<[number, string]> = [];

    {
      const { app } = makeApp(async () => AUTHORIZED);
      const r = await app.inject({ method: "POST", url: "/v1/authorize", headers: json, payload: "{not json" });
      observed.push([r.statusCode, r.json().reason]);
      await app.close();
    }
    {
      const { app } = makeApp(async () => AUTHORIZED);
      const r = await app.inject({ method: "GET", url: "/nope" });
      observed.push([r.statusCode, r.json().reason]);
      await app.close();
    }
    {
      const { app } = makeApp(async () => AUTHORIZED, { bodyLimitBytes: 1_024 });
      const r = await app.inject({
        method: "POST",
        url: "/v1/authorize",
        headers: json,
        payload: JSON.stringify({ blob: "x".repeat(5_000) }),
      });
      observed.push([r.statusCode, r.json().reason]);
      await app.close();
    }
    {
      const { app } = makeApp(async () => AUTHORIZED);
      const r = await app.inject({
        method: "POST",
        url: "/v1/authorize",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        payload: "a=b",
      });
      observed.push([r.statusCode, r.json().reason]);
      await app.close();
    }
    {
      const { app } = makeApp(async () => AUTHORIZED, { burst: 1 });
      await app.inject({ method: "POST", url: "/v1/authorize", headers: json, payload: "{}" });
      const r = await app.inject({ method: "POST", url: "/v1/authorize", headers: json, payload: "{}" });
      observed.push([r.statusCode, r.json().reason]);
      await app.close();
    }
    {
      const { app } = makeApp(async () => {
        throw new Error("boom");
      });
      const r = await app.inject({ method: "POST", url: "/v1/authorize", headers: json, payload: "{}" });
      observed.push([r.statusCode, r.json().reason]);
      await app.close();
    }

    expect(observed.map(([http]) => http).sort()).toEqual([400, 404, 413, 415, 429, 500]);

    for (const [http, reason] of observed) {
      expect(transport(http, reason)).toBe(true);
    }

    // Every documented transport error was actually observed.
    expect(doc.responses.transportErrors.length).toBe(observed.length);
  });

  it("every response to odd input is an exact documented pair", async () => {
    const doc = buildDiscoveryDocument(config());

    const documentedError = (http: number, reason: string) =>
      doc.responses.transportErrors.some((e) => e.http === http && e.reason === reason);

    const documentedOutcome = (http: number, status: string) =>
      doc.responses.authorizationOutcomes.some((o) => o.http.includes(http) && o.status === status);

    const form = { "content-type": "application/x-www-form-urlencoded" };
    const cases: Array<
      [string, "GET" | "POST", string, Record<string, string>, string | undefined, number, string, string | undefined]
    > = [
      ["form-encoded body", "POST", "/v1/authorize", form, "a=b", 415, "ERROR", "BAD_REQUEST"],
      ["no content-type", "POST", "/v1/authorize", {}, "{}", 415, "ERROR", "BAD_REQUEST"],
      ["empty json body", "POST", "/v1/authorize", json, "", 400, "ERROR", "BAD_REQUEST"],
      ["malformed json", "POST", "/v1/authorize", json, "{x", 400, "ERROR", "BAD_REQUEST"],
      ["json array", "POST", "/v1/authorize", json, "[]", 403, "DENIED", undefined],
      ["GET on authorize", "GET", "/v1/authorize", {}, undefined, 404, "ERROR", "NOT_FOUND"],
      ["unknown path", "GET", "/nope", {}, undefined, 404, "ERROR", "NOT_FOUND"],
    ];

    for (const [name, method, url, headers, payload, http, status, reason] of cases) {
      const { app } = makeApp(async () => ({ status: "DENIED", reason: "PROBE" }));
      const response = await app.inject({ method, url, headers, payload });
      const body = response.json();

      expect([name, response.statusCode, body.status]).toEqual([name, http, status]);

      if (body.status === "ERROR") {
        expect(reason).toBeDefined();
        expect([name, body.reason]).toEqual([name, reason]);
        expect([name, documentedError(response.statusCode, body.reason)]).toEqual([name, true]);
      } else {
        expect([name, documentedOutcome(response.statusCode, body.status)]).toEqual([name, true]);
      }

      await app.close();
    }
  });
});

// ---------------------------------------------------------------------------
// The published domain and fields are what the real verifier accepts. The
// request is signed using ONLY values read from the discovery document.
// Chain status is injected through the runtime's test seam: no transaction and
// no network are used.
// ---------------------------------------------------------------------------

function fakeProvider(): Provider {
  return {
    getNetwork: async () => ({ chainId: BigInt(CHAIN_ID) }),
    getCode: async () => REGISTRY_CODE,
  } as unknown as Provider;
}

function seedMandate(): void {
  const store = new MandateStore(config().mandateDbPath);

  store.create(
    {
      id: "m-disc-1",
      ownerAddress: owner.address,
      agentAddress: agent.address,
      agentId: "agent-disc",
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

async function signFromDocument(nonce: bigint, tamperVerifyingContract = false) {
  const doc = buildDiscoveryDocument(config());
  const params = { issue: 7 };
  const message: Record<string, unknown> = {
    mandateId: "m-disc-1",
    audience: doc.audience,
    agentId: "agent-disc",
    action: "github.issue.read",
    resource: "repo:owner/project",
    paramsHash: hashParams(params).hash,
    issuedAt: NOW - 1_000,
    expiresAt: NOW + 30_000,
    nonce,
  };

  const domain = {
    ...doc.agentRequest.eip712Domain,
    ...(tamperVerifyingContract ? { verifyingContract: "0x0000000000000000000000000000000000000001" } : {}),
  };
  const fields = doc.agentRequest.fields.map((f) => ({ name: f.name, type: f.type }));
  const signature = await agent.signTypedData(
    domain,
    { [doc.agentRequest.primaryType]: fields },
    Object.fromEntries(fields.map((f) => [f.name, message[f.name]]))
  );

  return {
    mandateId: "m-disc-1",
    action: "github.issue.read",
    resource: "repo:owner/project",
    params,
    agentAuth: {
      agentId: "agent-disc",
      issuedAt: message.issuedAt,
      expiresAt: message.expiresAt,
      nonce: nonce.toString(),
      signature,
    },
  };
}

describe("published signing parameters against the real runtime", () => {
  function realApp() {
    const runtime = createGatewayRuntime(config(), {
      provider: fakeProvider(),
      now: () => NOW,
      mandateStatusReader: async () => "ACTIVE",
    });

    const app = buildGatewayApp({
      authorize: (request) => runtime.authorize(request),
      limiter: createTokenBucket({ ratePerSecond: 20, burst: 40, nowMs: () => 0 }),
      bodyLimitBytes: 65_536,
      discovery: buildDiscoveryDocument(config()),
    });

    return { app, runtime };
  }

  const send = (app: ReturnType<typeof realApp>["app"], body: unknown) =>
    app.inject({ method: "POST", url: "/v1/authorize", headers: json, payload: JSON.stringify(body) });

  it("authorizes a request signed using only the published domain and fields", async () => {
    seedMandate();
    const { app, runtime } = realApp();

    const response = await send(app, await signFromDocument(1n));

    expect(response.statusCode).toBe(200);
    expect(response.json().status).toBe("AUTHORIZED");

    await app.close();
    runtime.close();
  });

  it("denies the same request when the published domain is tampered with", async () => {
    seedMandate();
    const { app, runtime } = realApp();

    const response = await send(app, await signFromDocument(2n, true));

    expect(response.statusCode).toBeGreaterThanOrEqual(400);
    expect(response.json().status).toBe("DENIED");

    await app.close();
    runtime.close();
  });
});

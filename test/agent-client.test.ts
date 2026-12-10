import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { Wallet, keccak256, verifyTypedData, type Provider } from "ethers";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { createAgentClient, type AgentClientOptions } from "../examples/agent-client/client.js";
import { hashParams } from "../src/core/params-hash.js";
import { AGENT_REQUEST_MAX_WINDOW_MS, getAgentRequestTypes } from "../src/identity/agent-request.js";
import { MandateStore } from "../src/mandates/mandate-store.js";
import { buildGatewayApp } from "../src/server/app.js";
import { loadConfig, type GatewayConfig } from "../src/server/config.js";
import { buildDiscoveryDocument } from "../src/server/discovery.js";
import { createTokenBucket } from "../src/server/rate-limiter.js";
import { createGatewayRuntime } from "../src/server/runtime.js";

// Real signatures, real stores, real nonce consumption, real HTTP on 127.0.0.1.
// Chain status is injected through the runtime's test seams: no transaction is
// sent and no chain is read. These tests make no on-chain claim.

const NOW = 1_800_000_000_000;
const CHAIN_ID = 400;
const REGISTRY = "0x2e2Bad17D516E231B96e96D85926B37dEDF61aDA";
const REGISTRY_CODE = "0x6001600155";
const AUDIENCE = "mezan-gateway-test";
const ACTION = "demo.notes.read";
const RESOURCE = "demo:customer-notes";
const MANDATE_ID = "m-client-1";
const AGENT_ID = "agent-client";
const PINS = { audience: AUDIENCE, chainId: CHAIN_ID, registryAddress: REGISTRY };
const owner = Wallet.createRandom();
const agent = Wallet.createRandom();

let dir: string;
const cleanups: Array<() => Promise<void>> = [];

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "mezan-agent-client-"));
});

afterEach(async () => {
  for (const cleanup of cleanups.splice(0)) await cleanup();
  rmSync(dir, { recursive: true, force: true });
});

function config(): GatewayConfig {
  return loadConfig({
    MEZAN_GATEWAY_AUDIENCE: AUDIENCE,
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
  } as unknown as Provider;
}

function seedMandate(): void {
  const store = new MandateStore(config().mandateDbPath);

  store.create(
    {
      id: MANDATE_ID,
      ownerAddress: owner.address,
      agentAddress: agent.address,
      agentId: AGENT_ID,
      allowedActions: [ACTION],
      deniedActions: [],
      allowedResources: [RESOURCE],
      requiresApprovalActions: [],
      expiresAt: NOW + 3_600_000,
      revoked: false,
    },
    NOW - 10_000
  );

  (store as unknown as { close?: () => void }).close?.();
}

async function startGateway(status: () => Promise<"ACTIVE" | "REVOKED"> = async () => "ACTIVE") {
  seedMandate();

  const runtime = createGatewayRuntime(config(), {
    provider: fakeProvider(),
    now: () => NOW,
    mandateStatusReader: status,
  });

  const app = buildGatewayApp({
    authorize: (request) => runtime.authorize(request),
    limiter: createTokenBucket({ ratePerSecond: 20, burst: 40, nowMs: () => 0 }),
    bodyLimitBytes: 65_536,
    discovery: buildDiscoveryDocument(config()),
  });

  const url = await app.listen({ host: "127.0.0.1", port: 0 });

  cleanups.push(async () => {
    await app.close();
    await runtime.close();
  });

  return { url };
}

interface Recorded {
  url: string;
  method: string;
  body: string | undefined;
}

/** Passes through to the real network, recording every call. */
function recordingFetch() {
  const calls: Recorded[] = [];

  const fn: typeof fetch = async (input, init) => {
    calls.push({
      url: String(input),
      method: init?.method ?? "GET",
      body: typeof init?.body === "string" ? init.body : undefined,
    });

    return fetch(input, init);
  };

  return { fn, calls };
}

/** No network: serves the real discovery document and a chosen authorize reply. */
function stubFetch(authorizeReply: () => Response | Promise<Response>) {
  const document = buildDiscoveryDocument(config());
  const calls: Recorded[] = [];

  const fn: typeof fetch = async (input, init) => {
    const url = String(input);

    calls.push({ url, method: init?.method ?? "GET", body: typeof init?.body === "string" ? init.body : undefined });

    if (url.endsWith("/.well-known/mezan")) {
      return new Response(JSON.stringify(document), { status: 200, headers: { "content-type": "application/json" } });
    }

    if (url.endsWith("/v1/authorize")) return authorizeReply();

    return new Response("{}", { status: 404 });
  };

  return { fn, calls };
}

function spySigner() {
  return {
    address: agent.address,
    signTypedData: vi.fn(
      (
        domain: Parameters<typeof agent.signTypedData>[0],
        types: Parameters<typeof agent.signTypedData>[1],
        value: Parameters<typeof agent.signTypedData>[2]
      ) => agent.signTypedData(domain, types, value)
    ),
  };
}

function makeClient(overrides: Partial<AgentClientOptions> & { fetch: typeof fetch }) {
  return createAgentClient({
    gatewayUrl: "http://gateway.test",
    signer: agent,
    agentId: AGENT_ID,
    expect: PINS,
    now: () => NOW,
    ...overrides,
  });
}

const GOOD = { mandateId: MANDATE_ID, action: ACTION, resource: RESOURCE, params: { limit: 3 } };

const postsTo = (calls: Recorded[], suffix: string) => calls.filter((c) => c.method === "POST" && c.url.endsWith(suffix));
const getsOf = (calls: Recorded[], suffix: string) => calls.filter((c) => c.method === "GET" && c.url.endsWith(suffix));

describe("agent client against the real gateway over HTTP", () => {
  it("fetches the discovery document exactly once, however many requests follow", async () => {
    const { url } = await startGateway();
    const { fn, calls } = recordingFetch();
    const client = makeClient({ gatewayUrl: url, fetch: fn });

    const first = await client.request(GOOD);
    const second = await client.request(GOOD);

    expect(first.authorized).toBe(true);
    expect(second.authorized).toBe(true);
    expect(getsOf(calls, "/.well-known/mezan")).toHaveLength(1);
    expect(postsTo(calls, "/v1/authorize")).toHaveLength(2);
  });

  it("authorizes a valid request: HTTP 200 and status AUTHORIZED", async () => {
    const { url } = await startGateway();
    const client = makeClient({ gatewayUrl: url, fetch: recordingFetch().fn });

    const result = await client.request(GOOD);

    expect(result).toMatchObject({ authorized: true, stage: "gateway", http: 200, status: "AUTHORIZED" });
  });

  it("signs with the published domain: the signature recovers to the agent address", async () => {
    const { url } = await startGateway();
    const { fn, calls } = recordingFetch();
    const client = makeClient({ gatewayUrl: url, fetch: fn });

    await client.request(GOOD);

    const document = (await (await fetch(`${url}/.well-known/mezan`)).json()) as {
      agentRequest: { eip712Domain: { name: string; version: string; chainId: number; verifyingContract: string } };
    };
    const sent = JSON.parse(postsTo(calls, "/v1/authorize")[0]!.body!) as {
      params: Record<string, unknown>;
      agentAuth: { issuedAt: number; expiresAt: number; nonce: string; signature: string; agentId: string };
    };

    const recovered = verifyTypedData(
      document.agentRequest.eip712Domain,
      getAgentRequestTypes(),
      {
        mandateId: MANDATE_ID,
        audience: AUDIENCE,
        agentId: AGENT_ID,
        action: ACTION,
        resource: RESOURCE,
        paramsHash: hashParams(sent.params).hash,
        issuedAt: BigInt(sent.agentAuth.issuedAt),
        expiresAt: BigInt(sent.agentAuth.expiresAt),
        nonce: BigInt(sent.agentAuth.nonce),
      },
      sent.agentAuth.signature
    );

    expect(recovered).toBe(agent.address);
  });

  it("refuses a replay of the same signed body", async () => {
    const { url } = await startGateway();
    const { fn, calls } = recordingFetch();
    const client = makeClient({ gatewayUrl: url, fetch: fn });

    expect((await client.request(GOOD)).authorized).toBe(true);

    const captured = postsTo(calls, "/v1/authorize")[0]!.body!;
    const replay = await fetch(`${url}/v1/authorize`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: captured,
    });

    expect(replay.status).toBe(403);
    expect(await replay.json()).toMatchObject({ status: "DENIED", reason: "AGENT_REQUEST_ALREADY_USED" });
  });

  it("is not authorized when the chain status is REVOKED", async () => {
    const { url } = await startGateway(async () => "REVOKED");
    const client = makeClient({ gatewayUrl: url, fetch: recordingFetch().fn });

    const result = await client.request(GOOD);

    expect(result).toMatchObject({ authorized: false, stage: "gateway", http: 403, status: "DENIED", reason: "MANDATE_REVOKED" });
  });

  it("is not authorized when the agent ID differs from the mandate's", async () => {
    const { url } = await startGateway();
    const client = makeClient({ gatewayUrl: url, agentId: "someone-else", fetch: recordingFetch().fn });

    const result = await client.request(GOOD);

    expect(result.authorized).toBe(false);
    expect(result.status).toBe("DENIED");
    expect(result.reason).toBe("AGENT_ID_MISMATCH");
  });

  it("is not authorized for an action or resource outside the mandate", async () => {
    const { url } = await startGateway();
    const client = makeClient({ gatewayUrl: url, fetch: recordingFetch().fn });

    const action = await client.request({ ...GOOD, action: "other.action" });
    const resource = await client.request({ ...GOOD, resource: "demo:other-resource" });

    expect(action.authorized).toBe(false);
    expect(resource.authorized).toBe(false);
  });

  it("rejects invalid params locally: nothing is signed or sent, and no nonce is spent", async () => {
    const { url } = await startGateway();
    const { fn, calls } = recordingFetch();
    const signer = spySigner();
    const client = makeClient({ gatewayUrl: url, signer, fetch: fn });

    const decimal = await client.request({ ...GOOD, params: { limit: 1.5 } });
    const nested = await client.request({ ...GOOD, params: { a: undefined } });

    expect(decimal).toMatchObject({ authorized: false, stage: "local", reason: "INVALID_PARAMS" });
    expect(nested).toMatchObject({ authorized: false, stage: "local", reason: "INVALID_PARAMS" });
    expect(signer.signTypedData).not.toHaveBeenCalled();
    expect(calls).toHaveLength(0);

    // A valid request still works afterwards.
    expect((await client.request(GOOD)).authorized).toBe(true);
  });
});

describe("agent client: pins, local checks and request shape (no gateway needed)", () => {
  it("refuses to sign when the published audience, chain ID or registry differs from the pins", async () => {
    const cases: Array<[string, Partial<typeof PINS>, string]> = [
      ["audience", { audience: "some-other-gateway" }, "PIN_MISMATCH_AUDIENCE"],
      ["chainId", { chainId: 401 }, "PIN_MISMATCH_CHAIN_ID"],
      ["registry", { registryAddress: Wallet.createRandom().address }, "PIN_MISMATCH_REGISTRY"],
    ];

    for (const [, change, reason] of cases) {
      const { fn, calls } = stubFetch(() => new Response("{}", { status: 200 }));
      const signer = spySigner();
      const client = makeClient({ signer, expect: { ...PINS, ...change }, fetch: fn });

      const result = await client.request(GOOD);

      expect(result).toMatchObject({ authorized: false, stage: "discovery", reason });
      expect(signer.signTypedData).not.toHaveBeenCalled();
      expect(postsTo(calls, "/v1/authorize")).toHaveLength(0);
    }
  });

  it("rejects values that differ from their trimmed form before signing", async () => {
    const { fn, calls } = stubFetch(() => new Response("{}", { status: 200 }));
    const signer = spySigner();
    const client = makeClient({ signer, fetch: fn });

    const results = await Promise.all([
      client.request({ ...GOOD, action: ` ${ACTION}` }),
      client.request({ ...GOOD, resource: `${RESOURCE} ` }),
      client.request({ ...GOOD, mandateId: `${MANDATE_ID}\n` }),
      client.request({ ...GOOD, action: "" }),
    ]);

    for (const result of results) {
      expect(result).toMatchObject({ authorized: false, stage: "local" });
    }

    expect(signer.signTypedData).not.toHaveBeenCalled();
    expect(postsTo(calls, "/v1/authorize")).toHaveLength(0);
  });

  it("uses a fresh random 128-bit nonce for every request", async () => {
    const { fn, calls } = stubFetch(() => new Response(JSON.stringify({ status: "DENIED", reason: "X" }), { status: 403 }));
    const client = makeClient({ fetch: fn });

    for (let i = 0; i < 25; i += 1) await client.request(GOOD);

    const nonces = postsTo(calls, "/v1/authorize").map(
      (c) => (JSON.parse(c.body!) as { agentAuth: { nonce: string } }).agentAuth.nonce
    );

    expect(new Set(nonces).size).toBe(25);

    for (const nonce of nonces) {
      expect(nonce).toMatch(/^(0|[1-9]\d*)$/);
      expect(BigInt(nonce) < 1n << 128n).toBe(true);
    }
  });

  it("keeps the validity window at 30 seconds, well inside the gateway maximum", async () => {
    const { fn, calls } = stubFetch(() => new Response(JSON.stringify({ status: "DENIED", reason: "X" }), { status: 403 }));
    const client = makeClient({ fetch: fn });

    await client.request(GOOD);

    const sent = JSON.parse(postsTo(calls, "/v1/authorize")[0]!.body!) as { agentAuth: { issuedAt: number; expiresAt: number } };

    expect(sent.agentAuth.issuedAt).toBe(NOW - 1_000);
    expect(sent.agentAuth.expiresAt - sent.agentAuth.issuedAt).toBe(30_000);
    expect(sent.agentAuth.expiresAt - sent.agentAuth.issuedAt).toBeLessThanOrEqual(AGENT_REQUEST_MAX_WINDOW_MS);
  });

  it("sends only the documented fields and never a key", async () => {
    const { fn, calls } = stubFetch(() => new Response(JSON.stringify({ status: "DENIED", reason: "X" }), { status: 403 }));
    const client = makeClient({ fetch: fn });

    await client.request(GOOD);

    const raw = postsTo(calls, "/v1/authorize")[0]!.body!;
    const sent = JSON.parse(raw) as Record<string, unknown> & { agentAuth: Record<string, unknown> };

    expect(Object.keys(sent).sort()).toEqual(["action", "agentAuth", "mandateId", "params", "resource"]);
    expect(Object.keys(sent.agentAuth).sort()).toEqual(["agentId", "expiresAt", "issuedAt", "nonce", "signature"]);
    expect(raw).not.toContain(agent.privateKey);
    expect(raw).not.toContain(agent.privateKey.slice(2));
    expect(raw).not.toContain(owner.privateKey.slice(2));
  });

  it("treats only HTTP 200 with status AUTHORIZED as authorization", async () => {
    const replies: Array<[number, unknown]> = [
      [201, { status: "AUTHORIZED", reason: "AUTHORIZED" }],
      [200, { status: "DENIED", reason: "X" }],
      [200, { status: "UNAVAILABLE", reason: "X" }],
      [200, { reason: "no status" }],
      [403, { status: "AUTHORIZED", reason: "AUTHORIZED" }],
      [200, { status: "AUTHORIZED", mandateId: "a-different-mandate" }],
      [200, { status: "AUTHORIZED", action: "other.action" }],
    ];

    for (const [http, payload] of replies) {
      const { fn } = stubFetch(() => new Response(JSON.stringify(payload), { status: http }));
      const result = await makeClient({ fetch: fn }).request(GOOD);

      expect(result.authorized).toBe(false);
    }

    const ok = stubFetch(() => new Response(JSON.stringify({ status: "AUTHORIZED", reason: "AUTHORIZED", mandateId: MANDATE_ID }), { status: 200 }));

    expect((await makeClient({ fetch: ok.fn }).request(GOOD)).authorized).toBe(true);
  });

  it("fails closed on malformed JSON, non-object JSON and network errors", async () => {
    const malformed = stubFetch(() => new Response("<html>not json</html>", { status: 200 }));
    const array = stubFetch(() => new Response("[]", { status: 200 }));

    expect(await makeClient({ fetch: malformed.fn }).request(GOOD)).toMatchObject({ authorized: false, stage: "response", reason: "MALFORMED_RESPONSE" });
    expect(await makeClient({ fetch: array.fn }).request(GOOD)).toMatchObject({ authorized: false, stage: "response" });

    const authorizeDown: typeof fetch = async (input) => {
      if (String(input).endsWith("/.well-known/mezan")) {
        return new Response(JSON.stringify(buildDiscoveryDocument(config())), { status: 200 });
      }

      throw new TypeError("connection refused");
    };

    expect(await makeClient({ fetch: authorizeDown }).request(GOOD)).toMatchObject({ authorized: false, stage: "network", reason: "NETWORK_ERROR" });

    const discoveryDown: typeof fetch = async () => {
      throw new TypeError("connection refused");
    };

    expect(await makeClient({ fetch: discoveryDown }).request(GOOD)).toMatchObject({ authorized: false, stage: "discovery", reason: "DISCOVERY_UNAVAILABLE" });

    const discoveryBad = stubFetch(() => new Response("{}", { status: 200 }));
    const badFetch: typeof fetch = async (input, init) =>
      String(input).endsWith("/.well-known/mezan") ? new Response("not json", { status: 200 }) : discoveryBad.fn(input, init);

    expect(await makeClient({ fetch: badFetch }).request(GOOD)).toMatchObject({ authorized: false, stage: "discovery", reason: "DISCOVERY_INVALID" });
  });

  it("refuses a discovery document whose signed field list changed", async () => {
    const document = JSON.parse(JSON.stringify(buildDiscoveryDocument(config()))) as {
      agentRequest: { fields: Array<{ name: string; type: string }> };
    };

    document.agentRequest.fields.push({ name: "extra", type: "string" });

    const signer = spySigner();
    const fn: typeof fetch = async () => new Response(JSON.stringify(document), { status: 200 });

    const result = await makeClient({ signer, fetch: fn }).request(GOOD);

    expect(result).toMatchObject({ authorized: false, stage: "discovery", reason: "DISCOVERY_FIELDS_UNSUPPORTED" });
    expect(signer.signTypedData).not.toHaveBeenCalled();
  });

  it("refuses an oversized response by BYTES, even when the character count is under the limit", async () => {
    // 150,000 two-byte characters: 150,000 chars but 300,000 bytes (limit 262,144).
    const big = JSON.stringify({ status: "DENIED", reason: "\u00e9".repeat(150_000) });
    expect(big.length).toBeLessThan(262_144);
    expect(new TextEncoder().encode(big).byteLength).toBeGreaterThan(262_144);

    const tooLarge = stubFetch(() => new Response(big, { status: 403 }));
    const result = await makeClient({ fetch: tooLarge.fn }).request(GOOD);

    expect(result).toMatchObject({ authorized: false, stage: "response", reason: "RESPONSE_TOO_LARGE" });

    // The same oversized body, even as an AUTHORIZED reply, is never authorization.
    const authorized = stubFetch(
      () => new Response(JSON.stringify({ status: "AUTHORIZED", pad: "\u00e9".repeat(150_000) }), { status: 200 })
    );

    expect((await makeClient({ fetch: authorized.fn }).request(GOOD)).authorized).toBe(false);
  });

  it("refuses an oversized discovery document and does not sign", async () => {
    const signer = spySigner();
    const fn: typeof fetch = async () =>
      new Response(JSON.stringify({ filler: "x".repeat(300_000) }), { status: 200 });

    const result = await makeClient({ signer, fetch: fn }).request(GOOD);

    expect(result).toMatchObject({ authorized: false, stage: "discovery", reason: "RESPONSE_TOO_LARGE" });
    expect(signer.signTypedData).not.toHaveBeenCalled();
  });

  it("refuses an oversized body that arrives as a stream with no Content-Length", async () => {
    const chunk = new TextEncoder().encode("a".repeat(65_536));
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        for (let i = 0; i < 6; i += 1) controller.enqueue(chunk);
        controller.close();
      },
    });

    const fn = stubFetch(() => new Response(stream, { status: 200 })).fn;
    const result = await makeClient({ fetch: fn }).request(GOOD);

    expect(result).toMatchObject({ authorized: false, stage: "response", reason: "RESPONSE_TOO_LARGE" });
  });

  it("is not affected by the caller changing the options object after construction", async () => {
    const { fn, calls } = stubFetch(() => new Response(JSON.stringify({ status: "DENIED", reason: "X" }), { status: 403 }));
    const original = spySigner();
    const impostor = spySigner();
    const options: AgentClientOptions = {
      gatewayUrl: "http://gateway.test",
      signer: original,
      agentId: AGENT_ID,
      expect: { ...PINS },
      fetch: fn,
      now: () => NOW,
    };
    const client = createAgentClient(options);

    // Mutations after construction must change nothing.
    options.expect.audience = "an-attacker-gateway";
    options.expect.chainId = 1;
    options.agentId = "someone-else";
    options.signer = impostor;

    const result = await client.request(GOOD);
    const sent = JSON.parse(postsTo(calls, "/v1/authorize")[0]!.body!) as { agentAuth: { agentId: string } };

    expect(result).toMatchObject({ stage: "gateway", http: 403 });
    expect(sent.agentAuth.agentId).toBe(AGENT_ID);
    expect(original.signTypedData).toHaveBeenCalledTimes(1);
    expect(impostor.signTypedData).not.toHaveBeenCalled();
  });

  it("refuses a discovery document that publishes a different authorize path", async () => {
    const document = JSON.parse(JSON.stringify(buildDiscoveryDocument(config()))) as {
      endpoints: { authorize: { method: string; path: string } };
    };

    document.endpoints.authorize.path = "/v2/elsewhere";

    const signer = spySigner();
    const fn: typeof fetch = async () => new Response(JSON.stringify(document), { status: 200 });

    const result = await makeClient({ signer, fetch: fn }).request(GOOD);

    expect(result).toMatchObject({ authorized: false, stage: "discovery", reason: "DISCOVERY_ENDPOINT_UNSUPPORTED" });
    expect(signer.signTypedData).not.toHaveBeenCalled();
  });

  it("validates its own options", () => {
    const fn = stubFetch(() => new Response("{}")).fn;

    expect(() => makeClient({ gatewayUrl: "ftp://gateway.test", fetch: fn })).toThrow(TypeError);
    expect(() => makeClient({ gatewayUrl: "not a url", fetch: fn })).toThrow(TypeError);
    expect(() => makeClient({ gatewayUrl: "https://gateway.test/prefix", fetch: fn })).toThrow(TypeError);
    expect(() => makeClient({ gatewayUrl: "https://user:pass@gateway.test", fetch: fn })).toThrow(TypeError);
    expect(() => makeClient({ agentId: " padded ", fetch: fn })).toThrow(TypeError);
    expect(() => makeClient({ expect: { ...PINS, audience: "has space" }, fetch: fn })).toThrow(TypeError);
    expect(() => makeClient({ expect: { ...PINS, registryAddress: "0x123" }, fetch: fn })).toThrow(TypeError);
  });
});

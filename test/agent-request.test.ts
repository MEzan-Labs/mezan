import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { Wallet, type TypedDataField } from "ethers";
import { describe, expect, it, vi } from "vitest";

import {
  AGENT_REQUEST_CLOCK_SKEW_MS,
  AGENT_REQUEST_MAX_WINDOW_MS,
  AGENT_REQUEST_TYPES,
  getAgentRequestTypes,
  verifyAndConsumeAgentRequest,
  type AgentNonceConsumer,
  type AgentRequestDomain,
} from "../src/identity/agent-request.js";
import { AgentNonceStore } from "../src/identity/agent-nonce-store.js";

const NOW = 1_800_000_000_000;
const HASH = "0x" + "ab".repeat(32);
const AUDIENCE = "harbor-gateway-test";

const DOMAIN: AgentRequestDomain = {
  name: "HARBOR Agent Request",
  version: "1",
  chainId: 31337,
  verifyingContract: "0x0000000000000000000000000000000000000099",
};

const agent = Wallet.createRandom();
const stranger = Wallet.createRandom();

const mandate = {
  id: "mandate-001",
  agentId: "agent-001",
  agentAddress: agent.address,
};

function fakeStore() {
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

async function sign(
  overrides: Record<string, unknown> = {},
  options: {
    signer?: Pick<Wallet, "signTypedData">;
    domain?: Record<string, unknown>;
    types?: Record<string, TypedDataField[]>;
  } = {}
) {
  const message: Record<string, unknown> = {
    mandateId: mandate.id,
    audience: AUDIENCE,
    agentId: mandate.agentId,
    action: "github.issue.read",
    resource: "repo:owner/project",
    paramsHash: HASH,
    issuedAt: NOW - 1_000,
    expiresAt: NOW + 30_000,
    nonce: 1n,
    ...overrides,
  };

  const types = options.types ?? getAgentRequestTypes();
  const typed: Record<string, unknown> = {};
  for (const field of Object.values(types)[0]) typed[field.name] = message[field.name];

  const signature = await (options.signer ?? agent).signTypedData(
    { ...DOMAIN, ...(options.domain ?? {}) },
    types,
    typed
  );

  return {
    agentId: message.agentId,
    issuedAt: message.issuedAt,
    expiresAt: message.expiresAt,
    nonce: message.nonce,
    signature,
  };
}

function verify(
  auth: unknown,
  overrides: Record<string, unknown> = {},
  store: AgentNonceConsumer = fakeStore()
) {
  return verifyAndConsumeAgentRequest({
    auth,
    mandate,
    audience: AUDIENCE,
    action: "github.issue.read",
    resource: "repo:owner/project",
    paramsHash: HASH,
    domain: DOMAIN,
    nowMs: NOW,
    nonceStore: store,
    ...overrides,
  } as never);
}

describe("agent request authentication", () => {
  it("accepts a valid request and returns the mandate's identity", async () => {
    const result = verify(await sign());

    expect(result).toEqual({
      valid: true,
      agent: { agentId: "agent-001", agentAddress: agent.address },
    });
  });

  it("denies a signature from a different key and consumes no nonce", async () => {
    const store = fakeStore();
    const result = verify(await sign({}, { signer: stranger }), {}, store);

    expect(result).toEqual({ valid: false, reason: "AGENT_SIGNER_MISMATCH" });
    expect(store.used.size).toBe(0);
  });

  it.each([
    ["action", { action: "github.repo.delete" }],
    ["resource", { resource: "repo:owner/other" }],
    ["paramsHash", { paramsHash: "0x" + "cd".repeat(32) }],
    ["mandate id", { mandate: { ...mandate, id: "mandate-002" } }],
    ["gateway audience", { audience: "another-gateway" }],
  ])("binds the signature to the %s", async (_name, change) => {
    const store = fakeStore();
    const result = verify(await sign(), change, store);

    expect(result).toEqual({ valid: false, reason: "AGENT_SIGNER_MISMATCH" });
    expect(store.used.size).toBe(0);
  });

  it("rejects an agentId that differs from the mandate's", async () => {
    const store = fakeStore();
    const result = verify(await sign({ agentId: "attacker" }), {}, store);

    expect(result).toEqual({ valid: false, reason: "AGENT_ID_MISMATCH" });
    expect(store.used.size).toBe(0);
  });

  it("rejects replay of the same request", async () => {
    const store = fakeStore();
    const auth = await sign();

    expect(verify(auth, {}, store)).toMatchObject({ valid: true });
    expect(verify(auth, {}, store)).toEqual({
      valid: false,
      reason: "AGENT_REQUEST_ALREADY_USED",
    });
  });

  describe("time window", () => {
    it("rejects an expired request", async () => {
      const auth = await sign({ issuedAt: NOW - 20_000, expiresAt: NOW });

      expect(verify(auth)).toEqual({ valid: false, reason: "AGENT_AUTH_EXPIRED" });
    });

    it("accepts a request one millisecond before expiry", async () => {
      const auth = await sign({ issuedAt: NOW - 20_000, expiresAt: NOW + 1 });

      expect(verify(auth)).toMatchObject({ valid: true });
    });

    it("tolerates issuedAt up to the clock skew in the future", async () => {
      const ok = await sign({
        issuedAt: NOW + AGENT_REQUEST_CLOCK_SKEW_MS,
        expiresAt: NOW + AGENT_REQUEST_CLOCK_SKEW_MS + 10_000,
      });
      const early = await sign({
        issuedAt: NOW + AGENT_REQUEST_CLOCK_SKEW_MS + 1,
        expiresAt: NOW + AGENT_REQUEST_CLOCK_SKEW_MS + 10_000,
        nonce: 2n,
      });

      expect(verify(ok)).toMatchObject({ valid: true });
      expect(verify(early)).toEqual({
        valid: false,
        reason: "AGENT_AUTH_NOT_YET_VALID",
      });
    });

    it("rejects a window longer than the maximum", async () => {
      const auth = await sign({
        issuedAt: NOW - 1_000,
        expiresAt: NOW - 1_000 + AGENT_REQUEST_MAX_WINDOW_MS + 1,
      });

      expect(verify(auth)).toEqual({
        valid: false,
        reason: "AGENT_AUTH_WINDOW_TOO_LONG",
      });
    });

    it("accepts a window exactly at the maximum", async () => {
      const auth = await sign({
        issuedAt: NOW - 1_000,
        expiresAt: NOW - 1_000 + AGENT_REQUEST_MAX_WINDOW_MS,
      });

      expect(verify(auth)).toMatchObject({ valid: true });
    });

    it("rejects expiresAt not after issuedAt", async () => {
      const auth = await sign({ issuedAt: NOW, expiresAt: NOW });

      expect(verify(auth)).toEqual({ valid: false, reason: "INVALID_AGENT_AUTH" });
    });
  });

  describe("domain and type separation", () => {
    it.each([
      ["name", { name: "HARBOR Agent Authorization" }],
      ["version", { version: "2" }],
      ["chain id", { chainId: 400 }],
      ["verifying contract", { verifyingContract: "0x0000000000000000000000000000000000000098" }],
    ])("rejects a signature made under a different %s", async (_n, domain) => {
      const store = fakeStore();
      const result = verify(await sign({}, { domain }), {}, store);

      expect(result).toEqual({ valid: false, reason: "AGENT_SIGNER_MISMATCH" });
      expect(store.used.size).toBe(0);
    });

    it("rejects an owner-approval-shaped signature by the agent key", async () => {
      const approvalTypes: Record<string, TypedDataField[]> = {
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

      const store = fakeStore();
      const result = verify(await sign({}, { types: approvalTypes }), {}, store);

      expect(result.valid).toBe(false);
      expect(store.used.size).toBe(0);
    });
  });

  describe("types are protected from mutation", () => {
    it("exports deeply frozen type definitions", () => {
      const types = AGENT_REQUEST_TYPES as unknown as Record<string, Array<Record<string, string>>>;

      expect(Object.isFrozen(AGENT_REQUEST_TYPES)).toBe(true);
      expect(Object.isFrozen(types.AgentRequest)).toBe(true);
      expect(Object.isFrozen(types.AgentRequest[0])).toBe(true);

      expect(() => { types.AgentRequest.push({ name: "x", type: "string" }); }).toThrow(TypeError);
      expect(() => { types.AgentRequest[0].name = "evil"; }).toThrow(TypeError);
      expect(() => { (AGENT_REQUEST_TYPES as Record<string, unknown>).Other = []; }).toThrow(TypeError);
    });

    it("includes the audience field, in the documented order", () => {
      const names = AGENT_REQUEST_TYPES.AgentRequest.map((field) => field.name);

      expect(names).toEqual([
        "mandateId", "audience", "agentId", "action", "resource",
        "paramsHash", "issuedAt", "expiresAt", "nonce",
      ]);
    });

    it("hands signers an independent mutable copy", () => {
      const copy = getAgentRequestTypes();
      copy.AgentRequest.pop();

      expect(getAgentRequestTypes().AgentRequest).toHaveLength(9);
      expect(AGENT_REQUEST_TYPES.AgentRequest).toHaveLength(9);
    });

    it("verification is unaffected by mutating a returned copy", async () => {
      getAgentRequestTypes().AgentRequest.length = 0;

      expect(verify(await sign())).toMatchObject({ valid: true });
    });
  });

  describe("malformed input fails closed", () => {
    it.each([
      ["missing", undefined],
      ["not a string", 42],
      ["empty", ""],
      ["blank", "  "],
      ["padded with a space", " harbor-gateway-test"],
      ["trailing newline", "harbor-gateway-test\n"],
      ["containing a space", "harbor gateway"],
      ["non-ASCII", "harbor-gatewaу"],
      ["too long", "a".repeat(129)],
    ])("rejects a %s gateway audience", async (_name, audience) => {
      const store = fakeStore();

      expect(verify(await sign(), { audience }, store)).toEqual({
        valid: false,
        reason: "INVALID_AGENT_AUTH",
      });
      expect(store.used.size).toBe(0);
    });

    it("accepts an audience of exactly the maximum length", async () => {
      const audience = "a".repeat(128);

      expect(verify(await sign({ audience }), { audience })).toMatchObject({ valid: true });
    });

    it.each([
      ["undefined", undefined],
      ["null", null],
      ["string", "sig"],
      ["empty object", {}],
    ])("rejects %s", (_name, auth) => {
      expect(verify(auth)).toEqual({ valid: false, reason: "INVALID_AGENT_AUTH" });
    });

    it("rejects unknown fields", async () => {
      const auth = { ...(await sign()), extra: true };

      expect(verify(auth)).toEqual({ valid: false, reason: "INVALID_AGENT_AUTH" });
    });

    it("rejects a malformed nonce", async () => {
      const auth = { ...(await sign()), nonce: "-1" };

      expect(verify(auth)).toEqual({ valid: false, reason: "INVALID_AGENT_AUTH" });
    });

    it("rejects a garbage signature", async () => {
      const auth = { ...(await sign()), signature: "0x1234" };

      expect(verify(auth)).toEqual({ valid: false, reason: "INVALID_AGENT_SIGNATURE" });
    });

    it("rejects a domain without a verifying contract", async () => {
      const { verifyingContract: _omit, ...partial } = DOMAIN;

      expect(verify(await sign(), { domain: partial })).toEqual({
        valid: false,
        reason: "INVALID_AGENT_AUTH",
      });
    });

    it("rejects a malformed params hash", async () => {
      expect(verify(await sign(), { paramsHash: "0x1234" })).toEqual({
        valid: false,
        reason: "INVALID_AGENT_AUTH",
      });
    });

    it("denies when the nonce store throws", async () => {
      const store: AgentNonceConsumer = {
        consume() {
          throw new Error("disk full");
        },
      };

      expect(verify(await sign(), {}, store)).toEqual({
        valid: false,
        reason: "AGENT_NONCE_STORE_ERROR",
      });
    });
  });

  describe("audience binding", () => {
    it("requires the exact audience string that was signed (case matters)", async () => {
      const store = fakeStore();

      expect(verify(await sign(), { audience: AUDIENCE.toUpperCase() }, store)).toEqual({
        valid: false,
        reason: "AGENT_SIGNER_MISMATCH",
      });
      expect(store.used.size).toBe(0);
    });
  });

  describe("nonce store results", () => {
    it("maps CLOCK_BEHIND to a rollback denial", async () => {
      const store: AgentNonceConsumer = { consume: () => "CLOCK_BEHIND" };

      expect(verify(await sign(), {}, store)).toEqual({
        valid: false,
        reason: "AGENT_CLOCK_ROLLBACK_DETECTED",
      });
    });

    it("fails closed on any result other than CONSUMED", async () => {
      for (const odd of [undefined, null, "OK", 1, true]) {
        const store = { consume: () => odd } as unknown as AgentNonceConsumer;

        expect(verify(await sign(), {}, store)).toEqual({
          valid: false,
          reason: "AGENT_NONCE_STORE_ERROR",
        });
      }
    });

    it("verifies the signature before touching the nonce store", async () => {
      const consume = vi.fn(() => "CONSUMED" as const);
      const store: AgentNonceConsumer = { consume };

      verify(await sign({}, { signer: stranger }), {}, store); // wrong signer
      verify(await sign({ issuedAt: NOW - 20_000, expiresAt: NOW }), {}, store); // expired
      verify({ ...(await sign()), signature: "0x1234" }, {}, store); // garbage signature

      expect(consume).not.toHaveBeenCalled();
    });

    it("passes the gateway's time, the signed expiry and the recovered signer to the store", async () => {
      const calls: unknown[] = [];
      const store: AgentNonceConsumer = {
        consume(input) {
          calls.push(input);
          return "CONSUMED";
        },
      };

      expect(verify(await sign({ nonce: 5n }), {}, store)).toMatchObject({ valid: true });
      expect(calls).toEqual([
        {
          chainId: DOMAIN.chainId,
          agentAddress: agent.address,
          nonce: 5n,
          expiresAtMs: NOW + 30_000,
          consumedAt: NOW,
        },
      ]);
    });
  });

  describe("with the real nonce store", () => {
    function withStore(run: (store: AgentNonceStore) => Promise<void>) {
      return async () => {
        const directory = mkdtempSync(join(tmpdir(), "harbor-agent-request-"));
        const store = new AgentNonceStore(join(directory, "nonces.db"));

        try {
          await run(store);
        } finally {
          store.close();
          rmSync(directory, { recursive: true, force: true });
        }
      };
    }

    it("accepts once and rejects the replay", withStore(async (store) => {
      const auth = await sign();

      expect(verify(auth, {}, store)).toMatchObject({ valid: true });
      expect(verify(auth, {}, store)).toEqual({
        valid: false,
        reason: "AGENT_REQUEST_ALREADY_USED",
      });
    }));

    it("cannot replay a pruned signature by rolling the clock back", withStore(async (store) => {
      const first = await sign({ nonce: 1n }); // valid until NOW + 30_000
      const LATER = NOW + 1_000_000;
      const second = await sign({ nonce: 2n, issuedAt: LATER - 1_000, expiresAt: LATER + 30_000 });

      expect(verify(first, { nowMs: NOW }, store)).toMatchObject({ valid: true });
      expect(verify(second, { nowMs: LATER }, store)).toMatchObject({ valid: true });
      expect(store.prune(LATER)).toBe(1); // the first nonce row is gone

      // Clock rolled back into the first signature's validity window: without
      // the high-water mark this replay would be accepted.
      expect(verify(first, { nowMs: NOW + 10_000 }, store)).toEqual({
        valid: false,
        reason: "AGENT_CLOCK_ROLLBACK_DETECTED",
      });

      // Even a brand-new, correctly signed request is refused while behind.
      const fresh = await sign({ nonce: 3n, issuedAt: NOW + 9_000, expiresAt: NOW + 39_000 });

      expect(verify(fresh, { nowMs: NOW + 10_000 }, store)).toEqual({
        valid: false,
        reason: "AGENT_CLOCK_ROLLBACK_DETECTED",
      });

      // That refusal consumed nothing: once time is sane the same request works.
      const recovered = await sign({ nonce: 3n, issuedAt: LATER, expiresAt: LATER + 30_000 });

      expect(verify(recovered, { nowMs: LATER }, store)).toMatchObject({ valid: true });
    }));
  });
});

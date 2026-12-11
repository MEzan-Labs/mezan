import { createServer, type IncomingMessage, type Server } from "node:http";
import type { AddressInfo, Socket } from "node:net";

import { FetchRequest, JsonRpcProvider } from "ethers";
import { describe, expect, it } from "vitest";

import type { Mandate } from "../src/core/authorization.js";
import {
  META_EARTH_CHAIN_ID,
  META_EARTH_REGISTRY_ADDRESS,
  META_EARTH_REGISTRY_RUNTIME_HASH,
  createMetaEarthMandateStatusReader,
} from "../src/gateway/metaearth-mandate-adapter.js";
import type { ValidatedMandate } from "../src/mandates/mandate-schema.js";
import { buildAgentView } from "../src/owner/agent-view.js";
import type { LocalRow } from "../src/owner/mandate-reader.js";

// Real ethers JsonRpcProvider and the real status reader against local servers
// that hang. What this pins down (measured against real ethers, not assumed):
//
//   * destroy() stops NEW requests and rejects QUEUED ones, but it does NOT
//     abort a request that is already in flight. A first version of this test
//     (30 s request timeout, 2 s grace) failed with "abandoned 2" for exactly
//     that reason.
//   * So the bound on how long a lookup can outlive the deadline is the
//     provider's request timeout. The CLI therefore sets the grace period to
//     (request timeout + 1 s); here: timeout 1500 ms, grace 2500 ms.
//
// The assertions: the server really received requests, the deadline really
// fired, NO new request was sent after the deadline, every lookup ended inside
// the grace period (abandonedLookups 0), and every row is reported UNKNOWN.

const OWNER = "0x1111111111111111111111111111111111111111";
const AGENT = "0x2222222222222222222222222222222222222222";
const REQUEST_TIMEOUT_MS = 1500;
const DEADLINE_MS = 700;
const GRACE_MS = REQUEST_TIMEOUT_MS + 1000;

function row(id: string): LocalRow {
  const mandate: ValidatedMandate = {
    id,
    ownerAddress: OWNER,
    agentAddress: AGENT,
    agentId: `agent-${id}`,
    allowedActions: ["demo.notes.read"],
    deniedActions: [],
    allowedResources: ["demo:customer-notes"],
    requiresApprovalActions: [],
    expiresAt: 4_102_444_800_000,
    revoked: false,
  };

  return { ok: true, mandate, createdAt: 1000, revokedAt: null };
}

async function readBody(request: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];

  for await (const chunk of request) {
    chunks.push(Buffer.from(chunk as Uint8Array));
  }

  return Buffer.concat(chunks).toString("utf8");
}

type Mode = "hang-everything" | "answer-chain-id-then-hang";

async function scenario(mode: Mode): Promise<void> {
  const sockets = new Set<Socket>();
  const methods: string[] = [];
  let requestsAtDeadline = -1;

  const server: Server = createServer((request, response) => {
    void (async () => {
      let parsed: unknown;

      try {
        parsed = JSON.parse(await readBody(request));
      } catch {
        parsed = null;
      }

      const calls = (Array.isArray(parsed) ? parsed : [parsed]) as Array<{
        id?: number;
        method?: string;
      } | null>;

      for (const call of calls) methods.push(call?.method ?? "?");

      const onlyChainId =
        calls.length > 0 && calls.every((call) => call?.method === "eth_chainId");

      if (mode === "answer-chain-id-then-hang" && onlyChainId) {
        const replies = calls.map((call) => ({
          jsonrpc: "2.0",
          id: call?.id,
          result: "0x190", // 400
        }));

        response.setHeader("content-type", "application/json");
        response.end(JSON.stringify(Array.isArray(parsed) ? replies : replies[0]));
        return;
      }

      // Anything else: never answer.
    })();
  });

  server.on("connection", (socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as AddressInfo).port;

  const fetchRequest = new FetchRequest(`http://127.0.0.1:${port}`);
  fetchRequest.timeout = REQUEST_TIMEOUT_MS;
  const provider = new JsonRpcProvider(fetchRequest);

  const reader = createMetaEarthMandateStatusReader({
    provider,
    contractAddress: META_EARTH_REGISTRY_ADDRESS,
    expectedChainId: META_EARTH_CHAIN_ID,
    expectedRuntimeCodeHash: META_EARTH_REGISTRY_RUNTIME_HASH,
  });

  const started = Date.now();
  let deadlineCallbackRan = false;
  let destroyedAfterMs = -1;

  try {
    const result = await buildAgentView({
      owner: OWNER,
      rows: [row("m-1"), row("m-2"), row("m-3")],
      truncated: false,
      statusReader: (mandate) => reader(mandate as unknown as Mandate),
      now: () => Date.now(),
      concurrency: 2,
      deadlineMs: DEADLINE_MS,
      abandonGraceMs: GRACE_MS,
      onDeadline: () => {
        deadlineCallbackRan = true;
        destroyedAfterMs = Date.now() - started;
        requestsAtDeadline = methods.length;
        provider.destroy();
      },
    });

    const elapsed = Date.now() - started;

    console.info(
      `real-provider gate [${mode}]: server saw [${methods.join(",")}], destroy() at ${destroyedAfterMs}ms, view finished at ${elapsed}ms, abandoned ${result.abandonedLookups}`
    );

    // Not a vacuous pass.
    expect(methods.length).toBeGreaterThanOrEqual(1);
    expect(deadlineCallbackRan).toBe(true);
    expect(destroyedAfterMs).toBeGreaterThanOrEqual(600);

    // destroy() stopped new work: nothing was sent after the deadline.
    expect(methods.length).toBe(requestsAtDeadline);

    // Every lookup ended inside the grace period; none was abandoned.
    expect(result.abandonedLookups).toBe(0);
    expect(elapsed).toBeLessThan(DEADLINE_MS + GRACE_MS + 500);

    // The rows are all reported, never as ACTIVE.
    expect(result.count).toBe(3);
    expect(
      result.mandates.every((entry) => "chain" in entry && entry.chain.status === "UNKNOWN")
    ).toBe(true);

    if (mode === "answer-chain-id-then-hang") {
      // The chain id was answered, so the lookups got past network detection and
      // were stuck on a later call.
      expect(methods).toContain("eth_chainId");
      expect(methods.length).toBeGreaterThanOrEqual(2);
    }
  } finally {
    provider.destroy();

    for (const socket of sockets) socket.destroy();

    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

describe("real ethers provider against servers that hang", () => {
  it("node never answers: lookups end within request timeout + 1 s, nothing sent after the deadline", async () => {
    await scenario("hang-everything");
  }, 30_000);

  it("chain id answered, next call hangs: same bound holds past network detection", async () => {
    await scenario("answer-chain-id-then-hang");
  }, 30_000);
});

import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { Wallet, keccak256, type Provider } from "ethers";

import { MandateStore } from "../../src/mandates/mandate-store.js";
import { buildGatewayApp } from "../../src/server/app.js";
import { loadConfig } from "../../src/server/config.js";
import { buildDiscoveryDocument } from "../../src/server/discovery.js";
import { createTokenBucket } from "../../src/server/rate-limiter.js";
import { createGatewayRuntime } from "../../src/server/runtime.js";
import { createAgentClient, type AgentClientResult } from "./client.js";

/**
 * LOCAL DEMO of the agent client.
 *
 * It starts the real gateway on 127.0.0.1 with a throwaway owner, a throwaway
 * agent and a mandate in a temporary database, then drives it with the client
 * over real HTTP: discovery, an authorized request, a request outside the
 * mandate, and a request after the mandate status flips to REVOKED.
 *
 * The chain is NOT used. The registry check and the mandate status are
 * injected, so this is a demonstration of the client and the gateway's
 * decisions, not on-chain evidence. The live testnet run is recorded in
 * docs/testnet-verification.md.
 *
 * Run:  npx tsx examples/agent-client/main.ts
 */

const CHAIN_ID = 400;
const REGISTRY = "0x2e2Bad17D516E231B96e96D85926B37dEDF61aDA";
const REGISTRY_CODE = "0x6001600155";
const AUDIENCE = "mezan-agent-client-demo";
const ACTION = "demo.notes.read";
const RESOURCE = "demo:customer-notes";
const MANDATE_ID = "mezan-client-demo-mandate";
const AGENT_ID = "client-demo-agent";

function show(label: string, result: AgentClientResult): void {
  console.log(
    `${label.padEnd(34)} authorized=${String(result.authorized).padEnd(5)} http=${String(result.http)} ${result.status ?? "-"} ${result.reason ?? ""}`
  );
}

async function main(): Promise<void> {
  const dir = mkdtempSync(join(tmpdir(), "mezan-agent-client-"));
  const owner = Wallet.createRandom();
  const agent = Wallet.createRandom();
  let chainStatus: "ACTIVE" | "REVOKED" = "ACTIVE";
  let failed = false;

  const config = loadConfig({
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
    // The demo uses a stand-in registry, so the deployment pin is overridden.
    MEZAN_ALLOW_CUSTOM_DEPLOYMENT: "true",
  });

  const store = new MandateStore(config.mandateDbPath);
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
      expiresAt: Date.now() + 3_600_000,
      revoked: false,
    },
    Date.now() - 10_000
  );
  (store as unknown as { close?: () => void }).close?.();

  const provider = {
    getNetwork: async () => ({ chainId: BigInt(CHAIN_ID) }),
    getCode: async () => REGISTRY_CODE,
  } as unknown as Provider;

  const runtime = createGatewayRuntime(config, {
    provider,
    now: () => Date.now(),
    mandateStatusReader: async () => chainStatus,
  });

  const app = buildGatewayApp({
    authorize: (request) => runtime.authorize(request),
    limiter: createTokenBucket({ ratePerSecond: 20, burst: 40, nowMs: () => Date.now() }),
    bodyLimitBytes: 65_536,
    discovery: buildDiscoveryDocument(config),
  });

  try {
    const gatewayUrl = await app.listen({ host: "127.0.0.1", port: 0 });
    console.log("Local gateway:", gatewayUrl, "(chain status is injected, not read from a chain)");
    console.log("Agent address: ", agent.address, "\n");

    const client = createAgentClient({
      gatewayUrl,
      signer: agent,
      agentId: AGENT_ID,
      // The caller's own expectations. The client refuses to sign if the
      // gateway's discovery document disagrees.
      expect: { audience: AUDIENCE, chainId: CHAIN_ID, registryAddress: REGISTRY },
    });

    const allowed = await client.request({ mandateId: MANDATE_ID, action: ACTION, resource: RESOURCE, params: { limit: 3 } });
    show("1. request inside the mandate", allowed);
    if (!allowed.authorized) failed = true;

    const outside = await client.request({ mandateId: MANDATE_ID, action: ACTION, resource: "demo:other-resource", params: {} });
    show("2. resource outside the mandate", outside);
    if (outside.authorized) failed = true;

    chainStatus = "REVOKED";
    const revoked = await client.request({ mandateId: MANDATE_ID, action: ACTION, resource: RESOURCE, params: { limit: 3 } });
    show("3. same request, status REVOKED", revoked);
    if (revoked.authorized) failed = true;

    console.log(failed ? "\nDEMO FAILED: an outcome was not what the mandate requires." : "\nDEMO PASSED: allowed once, refused outside the mandate, refused after revocation.");
    console.log("(Local gateway with injected chain status: a code demonstration, not on-chain evidence.)");
  } finally {
    await app.close();
    await runtime.close();
    rmSync(dir, { recursive: true, force: true });
  }

  if (failed) process.exitCode = 1;
}

main().catch((error) => {
  console.error("DEMO FAILED:", error instanceof Error ? error.message : "unknown error");
  process.exitCode = 1;
});

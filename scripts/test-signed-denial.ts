// Throwaway-wallet integration check for the authorization gateway.
//
//   cd ~/harbor-agent-authorization
//   (set -a; . "$HOME/<your gateway env file>"; set +a; npx tsx scripts/test-signed-denial.ts)
//
// What it does (read-only against the chain):
//   - creates a fresh random wallet IN MEMORY (no funds, never saved, never printed,
//     never connected to a provider, so it cannot send a transaction)
//   - writes a mandate for it into a TEMPORARY SQLite database (deleted at the end)
//   - builds the gateway in-process (no network port) against the REAL MetaEarth RPC
//   - sends a correctly signed request, a replay of it, and a params-tampered request
//
// Expected: the mandate is NOT registered on chain, so the signed request must NOT be
// authorized (DENIED or UNAVAILABLE). An AUTHORIZED result here is a failure.
//
// It reads the gateway's environment variables, then OVERRIDES the three database paths
// with temporary files and ABORTS if the parsed config does not use them. It never reads or writes any key,
// mnemonic or your real databases, and it sends no transaction.
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { Wallet } from "ethers";

import { hashParams } from "../src/core/params-hash.js";
import { getAgentRequestTypes } from "../src/identity/agent-request.js";
import { MandateStore } from "../src/mandates/mandate-store.js";
import { buildGatewayApp } from "../src/server/app.js";
import { loadConfig } from "../src/server/config.js";
import { createTokenBucket } from "../src/server/rate-limiter.js";
import { createGatewayRuntime } from "../src/server/runtime.js";

const dir = mkdtempSync(join(tmpdir(), "harbor-signed-denial-"));
let failures = 0;

function check(label: string, ok: boolean, detail: string): void {
  console.log(`${ok ? "PASS" : "FAIL"}  ${label}  ${detail}`);
  if (!ok) failures += 1;
}

async function main(): Promise<void> {
  const config = loadConfig({
    ...process.env,
    MEZAN_MANDATE_DB: join(dir, "mandates.db"),
    MEZAN_APPROVAL_NONCE_DB: join(dir, "approval-nonces.db"),
    MEZAN_AGENT_NONCE_DB: join(dir, "agent-nonces.db"),
  });

  // SAFETY GUARD, independent of environment-variable names: the PARSED config must
  // point every database inside the temporary directory, or nothing is opened or written.
  for (const [label, path] of [
    ["mandate", config.mandateDbPath],
    ["approval-nonce", config.approvalNonceDbPath],
    ["agent-nonce", config.agentNonceDbPath],
  ] as const) {
    if (!path.startsWith(`${dir}/`)) {
      throw new Error(`ABORTED: the ${label} database is not the temporary one; no database was touched`);
    }
  }

  console.log("databases: all three are temporary files");

  const agent = Wallet.createRandom(); // in memory only
  const owner = Wallet.createRandom(); // in memory only
  const now = Date.now();
  const mandateId = `throwaway-${now}`;

  const store = new MandateStore(config.mandateDbPath);

  store.create(
    {
      id: mandateId,
      ownerAddress: owner.address,
      agentAddress: agent.address,
      agentId: "throwaway-agent",
      allowedActions: ["github.issue.read"],
      deniedActions: [],
      allowedResources: ["repo:owner/project"],
      requiresApprovalActions: [],
      expiresAt: now + 3_600_000,
      revoked: false,
    },
    now - 1_000
  );

  (store as unknown as { close?: () => void }).close?.();

  const runtime = createGatewayRuntime(config);

  try {
    await runtime.preflight();
    console.log("preflight ok (chain id and registry runtime hash match)");

    const app = buildGatewayApp({
      authorize: (request) => runtime.authorize(request),
      limiter: createTokenBucket(config.rateLimit),
      bodyLimitBytes: config.bodyLimitBytes,
    });

    const types = getAgentRequestTypes();
    const domain = {
      name: config.agentDomain.name,
      version: config.agentDomain.version,
      chainId: config.chainId,
      verifyingContract: config.registryAddress,
    };

    async function signed(nonce: bigint, params: Record<string, unknown>, signedParams = params) {
      const message: Record<string, unknown> = {
        mandateId,
        audience: config.audience,
        agentId: "throwaway-agent",
        action: "github.issue.read",
        resource: "repo:owner/project",
        paramsHash: hashParams(signedParams).hash,
        issuedAt: Date.now() - 1_000,
        expiresAt: Date.now() + 30_000,
        nonce,
      };

      const signature = await agent.signTypedData(
        domain,
        types,
        Object.fromEntries(types.AgentRequest.map((f) => [f.name, message[f.name]]))
      );

      return {
        mandateId,
        action: "github.issue.read",
        resource: "repo:owner/project",
        params,
        agentAuth: {
          agentId: "throwaway-agent",
          issuedAt: message.issuedAt,
          expiresAt: message.expiresAt,
          nonce: nonce.toString(),
          signature,
        },
      };
    }

    const send = async (body: unknown) => {
      const response = await app.inject({
        method: "POST",
        url: "/v1/authorize",
        headers: { "content-type": "application/json" },
        payload: JSON.stringify(body),
      });

      return { code: response.statusCode, body: response.json() as { status: string; reason?: string } };
    };

    const nonce = BigInt(now);
    const request = await signed(nonce, { issue: 7 });

    const first = await send(request);

    console.log("first :", first.code, JSON.stringify(first.body));
    check("signed request for an unregistered mandate is NOT authorized", first.body.status !== "AUTHORIZED", `(${first.body.status} ${first.body.reason})`);

    const replay = await send(request);

    console.log("replay:", replay.code, JSON.stringify(replay.body));
    check(
      "replay of the same signature is rejected because the nonce was spent",
      replay.code === 403 && replay.body.reason === "AGENT_REQUEST_ALREADY_USED",
      `(${replay.body.status} ${replay.body.reason})`
    );

    const tampered = await send(await signed(nonce + 1n, { issue: 8 }, { issue: 7 }));

    console.log("tamper:", tampered.code, JSON.stringify(tampered.body));
    check(
      "params changed after signing is rejected as a signature failure",
      tampered.body.status === "DENIED" &&
        (tampered.body.reason === "AGENT_SIGNER_MISMATCH" || tampered.body.reason === "INVALID_AGENT_SIGNATURE"),
      `(${tampered.body.status} ${tampered.body.reason})`
    );

    await app.close();
  } finally {
    runtime.close();
  }
}

main()
  .catch((error: unknown) => {
    failures += 1;
    console.error("FAIL  script error:", error instanceof Error ? error.message : "unknown");
  })
  .finally(() => {
    rmSync(dir, { recursive: true, force: true });
    console.log(failures === 0 ? "\nAll checks passed. Temporary databases removed." : `\n${failures} check(s) failed.`);
    process.exit(failures === 0 ? 0 : 1);
  });

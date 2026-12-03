/**
 * MEzan live AUTHORIZED demo (MetaEarth testnet, chain 400).
 *
 * Default: PREFLIGHT ONLY. Builds a canonical demo mandate, signs the owner's
 * CREATE authorization and simulates the on-chain registration. Nothing is
 * written to any database and nothing is sent on-chain.
 *
 * With --broadcast (and the typed confirmation phrase): stores the mandate in
 * TEMPORARY SQLite files via MandateLifecycleService, registers the exact same
 * mandate on-chain, then asks the gateway runtime to authorize one request
 * signed by a throwaway in-memory agent key, and replays it (expected DENIED).
 * By default it does NOT revoke: the mandate expires by itself after one hour.
 *
 * With --broadcast --with-revoke: after the steps above, and behind a SECOND
 * typed confirmation, the owner revokes the mandate ON-CHAIN ONLY (the local
 * SQLite record is left untouched), then a fresh signed request is expected
 * to be DENIED. That proves the chain overrides the local database.
 *
 * Secrets: the owner key is only ever opened from the encrypted keystore with
 * a hidden password prompt. The agent key exists only in memory. Neither is
 * printed or written.
 *
 * Run (env sourced first):
 *   set -a; . <your gateway env file>; set +a
 *   npx tsx scripts/live-authorized-demo.ts            # preflight only
 *   npx tsx scripts/live-authorized-demo.ts --broadcast
 *   npx tsx scripts/live-authorized-demo.ts --broadcast --with-revoke
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { randomUUID } from "node:crypto";
import { Contract, JsonRpcProvider, Wallet } from "ethers";

import { loadConfig } from "../src/server/config.js";
import { createGatewayRuntime } from "../src/server/runtime.js";
import {
  META_EARTH_CHAIN_ID,
  META_EARTH_REGISTRY_ADDRESS,
  META_EARTH_RPC_URL,
} from "../src/gateway/metaearth-mandate-adapter.js";
import { MandateStore } from "../src/mandates/mandate-store.js";
import { MandateLifecycleService } from "../src/mandates/mandate-lifecycle-service.js";
import { computeMandateHash } from "../src/mandates/lifecycle-authorization.js";
import { ApprovalNonceStore } from "../src/identity/nonce-store.js";
import { getAgentRequestTypes } from "../src/identity/agent-request.js";
import { hashParams } from "../src/core/params-hash.js";

const EXPECTED_OWNER = "0x7233e1D3Ed78C374E77fc9591fA74703323Db957";
const WALLET_FILE = path.join(process.env.HOME ?? "", ".me-deployment-wallet", "wallet.json");
const ABI_FILE = "build/contracts/MandateRegistry.paris.abi";
const BROADCAST = process.argv.includes("--broadcast");
const WITH_REVOKE = process.argv.includes("--with-revoke");
const REVOKE_CONFIRMATION = "REVOKE MEZAN DEMO MANDATE";
const CONFIRMATION = "REGISTER MEZAN DEMO MANDATE AND TEST AUTHORIZATION";

const LIFECYCLE_TYPES = {
  MandateLifecycleAuthorization: [
    { name: "operation", type: "string" },
    { name: "mandateId", type: "string" },
    { name: "mandateHash", type: "bytes32" },
    { name: "mandateExpiresAtMs", type: "uint256" },
    { name: "expiresAt", type: "uint256" },
    { name: "nonce", type: "uint256" },
  ],
};

function readHidden(prompt: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const stdin = process.stdin;
    if (!stdin.isTTY || typeof stdin.setRawMode !== "function") {
      reject(new Error("Interactive terminal required."));
      return;
    }
    let value = "";
    process.stdout.write(prompt);
    stdin.setEncoding("utf8");
    stdin.setRawMode(true);
    stdin.resume();

    function finish(error?: Error) {
      stdin.setRawMode(false);
      stdin.removeListener("data", onData);
      stdin.pause();
      process.stdout.write("\n");
      if (error) reject(error);
      else resolve(value);
    }

    function onData(chunk: string) {
      for (const char of chunk) {
        if (char === "\u0003") return finish(new Error("Cancelled."));
        if (char === "\r" || char === "\n") return finish();
        if (char === "\u007f" || char === "\b") {
          value = value.slice(0, -1);
          continue;
        }
        if (char >= " ") value += char;
      }
    }
    stdin.on("data", onData);
  });
}

function freshNonce(): bigint {
  return BigInt(Date.now()) * 1_000_000n + BigInt(Math.floor(Math.random() * 1_000_000));
}

function closeQuietly(x: unknown): void {
  try {
    (x as { close?: () => void }).close?.();
  } catch {
    /* ignore */
  }
}

interface RunState {
  mandateId?: string;
  mandateHash?: string;
  mandateExpiresAtMs?: number;
  createTxHash?: string;
  createConfirmed: boolean; // receipt status 1
  createVerified: boolean; // registry reads matched afterwards
  revokeTxHash?: string;
  revokeConfirmed?: boolean; // receipt status 1
}

interface Handles {
  provider?: JsonRpcProvider;
  mandateStore?: unknown;
  lifecycleNonces?: unknown;
}

async function runInner(dir: string, state: RunState, handles: Handles): Promise<void> {
  if (WITH_REVOKE && !BROADCAST) {
    throw new Error("--with-revoke requires --broadcast.");
  }
  if (!fs.existsSync(WALLET_FILE)) throw new Error("Encrypted deployment wallet not found.");
  if (!fs.existsSync(ABI_FILE)) throw new Error("Contract ABI missing.");

  // Isolated temporary databases (directory created and removed by main()):
  // the demo can never touch your real databases.
  const mandateDb = path.join(dir, "mandates.db");
  const approvalNonceDb = path.join(dir, "approval-nonces.db");
  const agentNonceDb = path.join(dir, "agent-nonces.db");
  const lifecycleNonceDb = path.join(dir, "lifecycle-nonces.db");

  const config = loadConfig({
    ...process.env,
    MEZAN_MANDATE_DB: mandateDb,
    MEZAN_APPROVAL_NONCE_DB: approvalNonceDb,
    MEZAN_AGENT_NONCE_DB: agentNonceDb,
  });

  if (BigInt(config.chainId) !== META_EARTH_CHAIN_ID) {
    throw new Error("Configured chain is not MetaEarth testnet (400).");
  }
  // The CREATE transaction and the gateway's status reader must target the
  // same deployment and endpoint.
  if (config.registryAddress.toLowerCase() !== META_EARTH_REGISTRY_ADDRESS.toLowerCase()) {
    throw new Error("Configured registry differs from the registry this script registers on.");
  }
  if (config.rpcUrl !== META_EARTH_RPC_URL) {
    throw new Error("Configured RPC URL differs from the RPC this script uses for CREATE.");
  }

  const provider = new JsonRpcProvider(META_EARTH_RPC_URL);
  handles.provider = provider;
  const network = await provider.getNetwork();
  if (network.chainId !== META_EARTH_CHAIN_ID) throw new Error(`Wrong network: ${network.chainId}`);

  const abi = JSON.parse(fs.readFileSync(ABI_FILE, "utf8"));

  let password = await readHidden("Wallet password: ");
  if (!password) throw new Error("Empty password.");
  let owner: Wallet;
  try {
    const decrypted = await Wallet.fromEncryptedJson(fs.readFileSync(WALLET_FILE, "utf8"), password);
    owner = new Wallet(decrypted.privateKey, provider);
  } finally {
    password = "";
  }
  if (owner.address.toLowerCase() !== EXPECTED_OWNER.toLowerCase()) {
    throw new Error("Wallet address does not match expected owner.");
  }

  const contract = new Contract(META_EARTH_REGISTRY_ADDRESS, abi, owner);

  // Throwaway agent key: memory only.
  const agent = Wallet.createRandom();

  const nowMs = Date.now();
  const mandate = {
    id: `mezan-demo-${randomUUID()}`,
    ownerAddress: owner.address,
    agentAddress: agent.address,
    agentId: "mezan-demo-agent",
    allowedActions: ["demo.report.read"],
    deniedActions: [] as string[],
    allowedResources: ["demo://mezan/report"],
    requiresApprovalActions: [] as string[],
    expiresAt: nowMs + 60 * 60 * 1000,
    revoked: false,
  };

  const mandateHash = computeMandateHash(mandate);
  const authorizationExpiresAt = nowMs + 10 * 60 * 1000;

  state.mandateId = mandate.id;
  state.mandateHash = mandateHash;
  state.mandateExpiresAtMs = mandate.expiresAt;

  let createNonce = freshNonce();
  while (await contract.usedNonces(owner.address, createNonce)) createNonce = freshNonce();

  const lifecycleDomain = {
    name: "MEzan Agent Authorization",
    version: "1",
    chainId: Number(META_EARTH_CHAIN_ID),
    verifyingContract: META_EARTH_REGISTRY_ADDRESS,
  };

  const createValue = {
    operation: "CREATE",
    mandateId: mandate.id,
    mandateHash,
    mandateExpiresAtMs: BigInt(mandate.expiresAt),
    expiresAt: BigInt(authorizationExpiresAt),
    nonce: createNonce,
  };
  const createSignature = await owner.signTypedData(lifecycleDomain, LIFECYCLE_TYPES, createValue);

  console.log("\n===== MEZAN LIVE AUTHORIZED DEMO: PREFLIGHT =====");
  console.log("Chain ID:           ", network.chainId.toString());
  console.log("Registry:           ", META_EARTH_REGISTRY_ADDRESS);
  console.log("Owner:              ", owner.address);
  console.log("Demo agent address: ", agent.address);
  console.log("Mandate ID:         ", mandate.id);
  console.log("Mandate hash:       ", mandateHash);
  console.log("Mandate expires:    ", new Date(mandate.expiresAt).toISOString());
  console.log("Action / resource:  ", mandate.allowedActions[0], "/", mandate.allowedResources[0]);
  console.log("Temp DB directory:  ", dir);

  await contract.registerMandate.staticCall(
    mandate.id,
    mandateHash,
    BigInt(mandate.expiresAt),
    BigInt(authorizationExpiresAt),
    createNonce,
    createSignature,
  );
  console.log("CREATE signature + contract simulation: PASSED");

  if (!BROADCAST) {
    console.log("\nPREFLIGHT ONLY: nothing was written or broadcast.");
    return;
  }

  const confirmation = await readHidden(`Type exactly "${CONFIRMATION}" to broadcast: `);
  if (confirmation !== CONFIRMATION) throw new Error("Confirmation did not match. Nothing broadcast.");

  // 1. Local record first (reversible by simply never being registered on-chain).
  const mandateStore = new MandateStore(mandateDb);
  handles.mandateStore = mandateStore;
  const lifecycleNonces = new ApprovalNonceStore(lifecycleNonceDb);
  handles.lifecycleNonces = lifecycleNonces;
  const service = new MandateLifecycleService({
    mandateStore,
    nonceStore: lifecycleNonces,
    domain: lifecycleDomain,
    now: () => Date.now(),
  });
  const created = service.createMandate(mandate, {
    ...createValue,
    mandateExpiresAtMs: mandate.expiresAt,
    expiresAt: authorizationExpiresAt,
    signature: createSignature,
  });
  if (!created.success) throw new Error(`Local mandate creation failed: ${created.reason}`);
  console.log("\nLocal mandate stored:", created.reason);

  // 2. On-chain CREATE.
  console.log("Submitting on-chain CREATE...");
  const tx = await contract.registerMandate(
    mandate.id,
    mandateHash,
    BigInt(mandate.expiresAt),
    BigInt(authorizationExpiresAt),
    createNonce,
    createSignature,
  );
  console.log("CREATE transaction:", tx.hash);
  state.createTxHash = tx.hash;
  const receipt = await tx.wait();
  if (!receipt || receipt.status !== 1) throw new Error("CREATE transaction failed.");
  state.createConfirmed = true;

  const onChain = await contract.getMandate(mandate.id);
  const onChainExpiry = BigInt(onChain.expiresAtMs ?? onChain[2]);
  if (
    onChain.owner.toLowerCase() !== owner.address.toLowerCase() ||
    onChain.mandateHash !== mandateHash ||
    onChain.revoked !== false
  ) {
    throw new Error("On-chain CREATE verification failed.");
  }
  if (onChainExpiry !== BigInt(mandate.expiresAt)) {
    throw new Error("On-chain expiry mismatch.");
  }
  const active = await contract.isActive(mandate.id);
  if (active !== true) throw new Error("Newly registered mandate is not active.");
  state.createVerified = true;
  console.log("On-chain CREATE verified; active:", active);

  // 3. Gateway authorization with an agent-signed request.
  const runtime = createGatewayRuntime(config);
  try {
    await runtime.preflight();

    const types = getAgentRequestTypes();
    const agentDomain = {
      name: config.agentDomain.name,
      version: config.agentDomain.version,
      chainId: Number(META_EARTH_CHAIN_ID),
      verifyingContract: META_EARTH_REGISTRY_ADDRESS,
    };

    // Builds one freshly signed agent request (new timestamps, new nonce).
    async function makeRequest() {
      const params = { topic: "demo" };
      const issuedAt = Date.now() - 1_000;
      const message: Record<string, unknown> = {
        mandateId: mandate.id,
        audience: config.audience,
        agentId: mandate.agentId,
        action: mandate.allowedActions[0],
        resource: mandate.allowedResources[0],
        paramsHash: hashParams(params).hash,
        issuedAt,
        expiresAt: issuedAt + 30_000,
        nonce: BigInt(Date.now()),
      };
      const signature = await agent.signTypedData(
        agentDomain,
        types,
        Object.fromEntries(types.AgentRequest.map((f) => [f.name, message[f.name]])),
      );

      return {
        mandateId: mandate.id,
        action: message.action,
        resource: message.resource,
        params,
        agentAuth: {
          agentId: mandate.agentId,
          issuedAt,
          expiresAt: message.expiresAt,
          nonce: String(message.nonce),
          signature,
        },
      };
    }

    const request = await makeRequest();
    const first = await runtime.authorize(request);
    console.log("\n===== GATEWAY RESULT =====");
    console.log("Request:", first.status, first.reason);

    if (first.status !== "AUTHORIZED" || first.reason !== "AUTHORIZED") {
      throw new Error(`Expected AUTHORIZED, received ${first.status}: ${first.reason}`);
    }

    const replay = await runtime.authorize(request);
    console.log("Replay: ", replay.status, replay.reason);

    if (replay.status !== "DENIED" || replay.reason !== "AGENT_REQUEST_ALREADY_USED") {
      throw new Error(`Expected replay denial, received ${replay.status}: ${replay.reason}`);
    }

    console.log("\nDEMO PASSED: first request AUTHORIZED, replay DENIED.");
    console.log("(Authorization decision only: no external action was executed.)");

    if (!WITH_REVOKE) {
      console.log("Mandate is still ACTIVE on-chain and expires at", new Date(mandate.expiresAt).toISOString());
      return;
    }

    // 4. Optional phase: owner revokes ON-CHAIN ONLY. The local SQLite record
    // is deliberately left untouched, so a DENIED result below proves the
    // chain overrides the local database.
    console.log("\n===== REVOKE PHASE =====");

    let revokeNonce = freshNonce();
    while (await contract.usedNonces(owner.address, revokeNonce)) revokeNonce = freshNonce();
    const revokeAuthExpiresAt = Date.now() + 10 * 60 * 1000;

    const revokeValue = {
      operation: "REVOKE",
      mandateId: mandate.id,
      mandateHash,
      mandateExpiresAtMs: BigInt(mandate.expiresAt),
      expiresAt: BigInt(revokeAuthExpiresAt),
      nonce: revokeNonce,
    };
    const revokeSignature = await owner.signTypedData(lifecycleDomain, LIFECYCLE_TYPES, revokeValue);

    await contract.revokeMandate.staticCall(
      mandate.id,
      BigInt(revokeAuthExpiresAt),
      revokeNonce,
      revokeSignature,
    );
    console.log("REVOKE signature + contract simulation: PASSED");

    const revokeConfirmation = await readHidden(`Type exactly "${REVOKE_CONFIRMATION}" to revoke on-chain: `);
    if (revokeConfirmation !== REVOKE_CONFIRMATION) {
      throw new Error("Revoke confirmation did not match. Mandate left active.");
    }

    console.log("Submitting on-chain REVOKE...");
    const revokeTx = await contract.revokeMandate(
      mandate.id,
      BigInt(revokeAuthExpiresAt),
      revokeNonce,
      revokeSignature,
    );
    console.log("REVOKE transaction:", revokeTx.hash);
    state.revokeTxHash = revokeTx.hash;
    const revokeReceipt = await revokeTx.wait();
    if (!revokeReceipt || revokeReceipt.status !== 1) throw new Error("REVOKE transaction failed.");
    state.revokeConfirmed = true;

    // Read the stored record (the same getMandate used elsewhere in this
    // script and by the gateway adapter) instead of a separate helper method.
    const revokedRecord = await contract.getMandate(mandate.id);
    const revoked = revokedRecord.revoked ?? revokedRecord[4];
    const stillActive = await contract.isActive(mandate.id);
    if (revoked !== true || stillActive !== false) throw new Error("On-chain REVOKE verification failed.");
    console.log("On-chain REVOKE verified; revoked:", revoked, "active:", stillActive);

    const afterRevoke = await runtime.authorize(await makeRequest());
    console.log("\n===== GATEWAY RESULT AFTER REVOKE =====");
    console.log("Request:", afterRevoke.status, afterRevoke.reason);
    console.log("(Local SQLite record was NOT changed: the chain alone decided.)");

    // REVOKED from the chain maps to MANDATE_REVOKED (src/gateway/mandate-status.ts).
    // Any other reason would mean the denial was not caused by the revocation.
    if (afterRevoke.status !== "DENIED" || afterRevoke.reason !== "MANDATE_REVOKED") {
      throw new Error(
        `Expected DENIED / MANDATE_REVOKED after revoke, received ${afterRevoke.status}: ${afterRevoke.reason}`,
      );
    }
    console.log("\nREVOKE DEMO PASSED: request DENIED after on-chain revocation.");
  } finally {
    // The runtime owns its own handles; ours are closed by run().
    await runtime.close();
  }
}

async function run(dir: string, state: RunState): Promise<void> {
  const handles: Handles = {};

  try {
    await runInner(dir, state, handles);
  } finally {
    // Covers every path, including failures before the runtime exists.
    closeQuietly(handles.mandateStore);
    closeQuietly(handles.lifecycleNonces);
    try {
      handles.provider?.destroy();
    } catch {
      /* ignore */
    }
  }
}

async function main(): Promise<void> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mezan-demo-"));
  const state: RunState = { createConfirmed: false, createVerified: false };

  try {
    await run(dir, state);
  } catch (error) {
    console.error("\nDEMO FAILED:", error instanceof Error ? error.message : "unknown error");
    process.exitCode = 1;
  } finally {
    // run() closes its database handles in its own finally blocks.
    fs.rmSync(dir, { recursive: true, force: true });

    if (state.createTxHash !== undefined) {
      console.log(
        state.revokeTxHash !== undefined
          ? "\n===== ON-CHAIN RECORD ====="
          : "\n===== ON-CHAIN RECORD (still registered; revoke separately) =====",
      );
      console.log("CREATE confirmed (receipt status 1):", state.createConfirmed);
      console.log("Post-registration reads verified:  ", state.createVerified);
      console.log("CREATE tx:       ", state.createTxHash);
      console.log("Mandate ID:      ", state.mandateId);
      console.log("Mandate hash:    ", state.mandateHash);
      console.log("Expires at (ms): ", state.mandateExpiresAtMs);
      if (state.revokeTxHash !== undefined) {
        console.log("REVOKE tx:       ", state.revokeTxHash);
        console.log("REVOKE confirmed (receipt status 1):", state.revokeConfirmed === true);
      } else {
        console.log("The mandate stays registered until it expires or is revoked.");
      }
    }
  }
}

main();

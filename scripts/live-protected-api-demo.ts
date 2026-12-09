/**
 * MEzan live PROTECTED API demo (MetaEarth testnet, chain 400).
 *
 * Shows that an application can release data only while the owner's on-chain
 * mandate is active: the mock customer notes are returned before revocation
 * and refused after it. The protected resource is a fixed, invented list.
 * The protected resource is local mock data and nothing is executed on anyone's
 * behalf. The script reads MetaEarth chain state over RPC. With --broadcast it
 * sends the owner's CREATE transaction; with --with-revoke it also sends the
 * owner's REVOKE transaction after a second typed confirmation.
 *
 * Default: PREFLIGHT ONLY. Free, nothing is written to a persistent database
 * and nothing is sent on-chain. It checks the chain ID and registry code,
 * the owner address and balance, simulates the CREATE, reports a gas estimate
 * and price, and runs a LOCAL REHEARSAL of the protected API (temporary
 * databases, injected ACTIVE status; this is a code check, NOT on-chain
 * evidence).
 *
 * With --broadcast (and a typed confirmation phrase): registers a new mandate
 * on-chain, then drives the protected API with agent-signed requests through
 * the real gateway runtime: one request must return the notes, its replay must
 * be refused.
 *
 * With --broadcast --with-revoke: after that, and behind a SECOND typed
 * confirmation, the owner revokes the mandate ON-CHAIN ONLY (the local SQLite
 * record is left untouched); a fresh request must then be refused with
 * MANDATE_REVOKED, proving the chain alone decided.
 *
 * Partial runs: CREATE can succeed while a later step fails. The transaction
 * hashes and every step result are printed and saved to a run record file in
 * your home folder (no secrets) even then.
 *
 * Secrets: the owner key is only ever opened from the encrypted keystore with
 * a hidden password prompt. The agent keys exist only in memory. Neither is
 * printed or written.
 *
 * Run (env sourced first):
 *   set -a; . "$HOME/mezan-gateway.env"; set +a
 *   npx tsx scripts/live-protected-api-demo.ts            # preflight only
 *   npx tsx scripts/live-protected-api-demo.ts --broadcast
 *   npx tsx scripts/live-protected-api-demo.ts --broadcast --with-revoke
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { randomUUID } from "node:crypto";
import { Contract, HDNodeWallet, JsonRpcProvider, Wallet, formatEther, formatUnits } from "ethers";
import type { FastifyInstance } from "fastify";

import {
  MOCK_CUSTOMER_NOTES,
  PROTECTED_ACTION,
  PROTECTED_RESOURCE,
  buildProtectedApi,
} from "../examples/protected-api/server.js";
import { loadConfig, type GatewayConfig } from "../src/server/config.js";
import { createGatewayRuntime, type GatewayRuntime } from "../src/server/runtime.js";
import { createTokenBucket } from "../src/server/rate-limiter.js";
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
const CONFIRMATION = "REGISTER MEZAN PROTECTED API DEMO MANDATE";
const REVOKE_CONFIRMATION = "REVOKE MEZAN PROTECTED API DEMO MANDATE";

// Reference only: gas actually USED by the earlier recorded runs. Never a
// promise about what a new transaction will use.
const HISTORICAL_GAS_USED = { create: "123,346", revoke: "64,157" };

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

// Wallet.createRandom() returns an HDNodeWallet; the helpers only need .address and .signTypedData.
type AgentWallet = Wallet | HDNodeWallet;

interface TypedDomain {
  name: string;
  version: string;
  chainId: number;
  verifyingContract: string;
}

interface DemoMandate {
  id: string;
  ownerAddress: string;
  agentAddress: string;
  agentId: string;
  allowedActions: string[];
  deniedActions: string[];
  allowedResources: string[];
  requiresApprovalActions: string[];
  expiresAt: number;
  revoked: boolean;
}

interface Step {
  step: string;
  http?: number;
  status?: string;
  reason?: string;
  notesReturned?: boolean;
  readerCalls?: number;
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
  gas: Record<string, string>;
  steps: Step[];
  error?: string;
}

interface Handles {
  provider?: JsonRpcProvider;
  stores: unknown[];
}

interface ApiResult {
  http: number;
  body: Record<string, unknown>;
}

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

function shortError(error: unknown): string {
  return error instanceof Error ? error.message.split("(")[0]!.trim().slice(0, 120) : "unknown error";
}

function makeMandate(prefix: string, ownerAddress: string, agent: AgentWallet, expiresAt: number): DemoMandate {
  return {
    id: `${prefix}-${randomUUID()}`,
    ownerAddress,
    agentAddress: agent.address,
    agentId: `${prefix}-agent`,
    allowedActions: [PROTECTED_ACTION],
    deniedActions: [],
    allowedResources: [PROTECTED_RESOURCE],
    requiresApprovalActions: [],
    expiresAt,
    revoked: false,
  };
}

function agentDomainFor(config: GatewayConfig): TypedDomain {
  return {
    name: config.agentDomain.name,
    version: config.agentDomain.version,
    chainId: Number(META_EARTH_CHAIN_ID),
    verifyingContract: META_EARTH_REGISTRY_ADDRESS,
  };
}

// Builds one freshly signed agent request (new timestamps, new nonce).
async function makeRequest(mandate: DemoMandate, agent: AgentWallet, config: GatewayConfig) {
  const types = getAgentRequestTypes();
  const params = { limit: 3 };
  const issuedAt = Date.now() - 1_000;
  const message: Record<string, unknown> = {
    mandateId: mandate.id,
    audience: config.audience,
    agentId: mandate.agentId,
    action: PROTECTED_ACTION,
    resource: PROTECTED_RESOURCE,
    paramsHash: hashParams(params).hash,
    issuedAt,
    expiresAt: issuedAt + 30_000,
    nonce: BigInt(Date.now()),
  };
  const signature = await agent.signTypedData(
    agentDomainFor(config),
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

async function callApi(app: FastifyInstance, request: unknown): Promise<ApiResult> {
  const response = await app.inject({
    method: "POST",
    url: "/v1/customer-notes",
    headers: { "content-type": "application/json" },
    payload: JSON.stringify(request),
  });

  return { http: response.statusCode, body: response.json() as Record<string, unknown> };
}

function show(r: ApiResult): string {
  return `${r.http} ${String(r.body.status)} ${String(r.body.reason)}`;
}

function assertGranted(label: string, r: ApiResult, readerCalls: number, expectedCalls: number): void {
  const notes = r.body.notes;

  if (
    r.http !== 200 ||
    r.body.status !== "AUTHORIZED" ||
    !Array.isArray(notes) ||
    notes.length !== MOCK_CUSTOMER_NOTES.length ||
    readerCalls !== expectedCalls
  ) {
    throw new Error(`${label}: expected 200 with the mock notes, received ${show(r)}`);
  }
}

function assertRefused(label: string, r: ApiResult, reason: string, readerCalls: number, expectedCalls: number): void {
  if (
    r.http !== 403 ||
    r.body.status !== "DENIED" ||
    r.body.reason !== reason ||
    "notes" in r.body ||
    readerCalls !== expectedCalls
  ) {
    throw new Error(`${label}: expected 403 DENIED ${reason} with no notes, received ${show(r)}`);
  }
}

function buildApi(runtime: GatewayRuntime, config: GatewayConfig, counter: { reads: number }): FastifyInstance {
  return buildProtectedApi({
    // The runtime's own authorize: the same function the real gateway uses.
    authorize: (request) => runtime.authorize(request),
    limiter: createTokenBucket(config.rateLimit),
    bodyLimitBytes: config.bodyLimitBytes,
    readNotes: () => {
      counter.reads += 1;
      return MOCK_CUSTOMER_NOTES;
    },
  });
}

function configFor(dir: string, prefix: string): GatewayConfig {
  return loadConfig({
    ...process.env,
    MEZAN_MANDATE_DB: path.join(dir, `${prefix}mandates.db`),
    MEZAN_APPROVAL_NONCE_DB: path.join(dir, `${prefix}approval-nonces.db`),
    MEZAN_AGENT_NONCE_DB: path.join(dir, `${prefix}agent-nonces.db`),
  });
}

// LOCAL REHEARSAL: temporary databases, a throwaway agent, and an INJECTED
// ACTIVE status. It checks the protected API steps (notes, then replay refusal,
// with the data reader called exactly once) before any gas is spent. It is a
// code check and is NOT on-chain evidence.
type FeeSample =
  | { mode: "eip1559"; price: bigint; maxFeePerGas: bigint; maxPriorityFeePerGas: bigint }
  | { mode: "legacy"; price: bigint; gasPrice: bigint };

/** Sample fees and keep the mode getFeeData() reports. Fails closed if unusable. */
async function sampleFees(provider: JsonRpcProvider): Promise<FeeSample> {
  let fee;
  try {
    fee = await provider.getFeeData();
  } catch (error) {
    throw new Error("Fee data unavailable (" + shortError(error) + "); refusing to continue. Nothing broadcast.");
  }
  if (fee.maxFeePerGas !== null && fee.maxPriorityFeePerGas !== null && fee.maxFeePerGas > 0n) {
    if (fee.maxPriorityFeePerGas > fee.maxFeePerGas) {
      throw new Error("Inconsistent fee data (priority fee above max fee); refusing to continue. Nothing broadcast.");
    }
    return {
      mode: "eip1559",
      price: fee.maxFeePerGas,
      maxFeePerGas: fee.maxFeePerGas,
      maxPriorityFeePerGas: fee.maxPriorityFeePerGas,
    };
  }
  if (fee.gasPrice !== null && fee.gasPrice > 0n) {
    return { mode: "legacy", price: fee.gasPrice, gasPrice: fee.gasPrice };
  }
  throw new Error("No usable fee data; refusing to continue. Nothing broadcast.");
}

/** gasLimit = estimate +25% (rounded up); cost = gasLimit x the checked price (a true upper bound for that tx). */
function withGasLimit(fees: FeeSample, estimate: bigint) {
  const gasLimit = (estimate * 125n + 99n) / 100n; // ceiling: the margin is never rounded down
  const overrides =
    fees.mode === "eip1559"
      ? { gasLimit, maxFeePerGas: fees.maxFeePerGas, maxPriorityFeePerGas: fees.maxPriorityFeePerGas }
      : { gasLimit, gasPrice: fees.gasPrice };
  return { gasLimit, cost: gasLimit * fees.price, overrides };
}

async function localRehearsal(
  dir: string,
  owner: Wallet,
  lifecycleDomain: TypedDomain,
  handles: Handles,
): Promise<void> {
  const config = configFor(dir, "rehearsal-");
  const agent = Wallet.createRandom();
  const nowMs = Date.now();
  const mandate = makeMandate("mezan-rehearsal", owner.address, agent, nowMs + 5 * 60 * 1000);
  const mandateHash = computeMandateHash(mandate);
  const authorizationExpiresAt = nowMs + 60 * 1000;

  const createValue = {
    operation: "CREATE",
    mandateId: mandate.id,
    mandateHash,
    mandateExpiresAtMs: BigInt(mandate.expiresAt),
    expiresAt: BigInt(authorizationExpiresAt),
    nonce: freshNonce(),
  };
  const createSignature = await owner.signTypedData(lifecycleDomain, LIFECYCLE_TYPES, createValue);

  const store = new MandateStore(config.mandateDbPath);
  const nonces = new ApprovalNonceStore(path.join(dir, "rehearsal-lifecycle-nonces.db"));
  handles.stores.push(store, nonces);

  const service = new MandateLifecycleService({
    mandateStore: store,
    nonceStore: nonces,
    domain: lifecycleDomain,
    now: () => Date.now(),
  });
  const created = service.createMandate(mandate, {
    ...createValue,
    mandateExpiresAtMs: mandate.expiresAt,
    expiresAt: authorizationExpiresAt,
    signature: createSignature,
  });
  if (!created.success) throw new Error(`Rehearsal: local mandate creation failed: ${created.reason}`);
  closeQuietly(store);

  const runtime = createGatewayRuntime(config, { mandateStatusReader: async () => "ACTIVE" });
  const counter = { reads: 0 };
  const app = buildApi(runtime, config, counter);

  try {
    await runtime.preflight();
    console.log("Gateway preflight (chain ID and registry runtime hash): PASSED");

    const request = await makeRequest(mandate, agent, config);
    assertGranted("Rehearsal request", await callApi(app, request), counter.reads, 1);
    assertRefused("Rehearsal replay", await callApi(app, request), "AGENT_REQUEST_ALREADY_USED", counter.reads, 1);
    console.log("LOCAL REHEARSAL PASSED: notes returned once, replay refused, data reader called once.");
    console.log("(Injected ACTIVE status, temporary databases: a code check, not on-chain evidence.)");
  } finally {
    await app.close();
    await runtime.close();
  }
}

async function runInner(dir: string, state: RunState, handles: Handles): Promise<void> {
  if (WITH_REVOKE && !BROADCAST) {
    throw new Error("--with-revoke requires --broadcast.");
  }
  if (!fs.existsSync(WALLET_FILE)) throw new Error("Encrypted deployment wallet not found.");
  if (!fs.existsSync(ABI_FILE)) throw new Error("Contract ABI missing.");

  // Isolated temporary databases (directory created and removed by main()):
  // the demo can never touch your real databases.
  const config = configFor(dir, "");
  const lifecycleNonceDb = path.join(dir, "lifecycle-nonces.db");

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
  const mandate = makeMandate("mezan-notes", owner.address, agent, nowMs + 60 * 60 * 1000);
  const mandateHash = computeMandateHash(mandate);
  const authorizationExpiresAt = nowMs + 10 * 60 * 1000;

  state.mandateId = mandate.id;
  state.mandateHash = mandateHash;
  state.mandateExpiresAtMs = mandate.expiresAt;

  let createNonce = freshNonce();
  while (await contract.usedNonces(owner.address, createNonce)) createNonce = freshNonce();

  const lifecycleDomain: TypedDomain = {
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

  console.log("\n===== MEZAN LIVE PROTECTED API DEMO: PREFLIGHT =====");
  console.log("Chain ID:           ", network.chainId.toString());
  console.log("Registry:           ", META_EARTH_REGISTRY_ADDRESS);
  console.log("Owner:              ", owner.address);
  console.log("Demo agent address: ", agent.address);
  console.log("Mandate ID:         ", mandate.id);
  console.log("Mandate hash:       ", mandateHash);
  console.log("Mandate expires:    ", new Date(mandate.expiresAt).toISOString());
  console.log("Action / resource:  ", PROTECTED_ACTION, "/", PROTECTED_RESOURCE);
  console.log("Temp DB directory:  ", dir);

  const createArgs = [
    mandate.id,
    mandateHash,
    BigInt(mandate.expiresAt),
    BigInt(authorizationExpiresAt),
    createNonce,
    createSignature,
  ] as const;

  await contract.registerMandate.staticCall(...createArgs);
  console.log("CREATE signature + contract simulation: PASSED");

  // Gas and cost: estimates only, never promises.
  const balance = await provider.getBalance(owner.address);
  console.log("Owner balance:       ", formatEther(balance), "(native units)");

  // Fee parameters are sampled here, checked, and then passed explicitly to the
  // transaction, so the affordability check uses exactly what is submitted. The
  // fee MODE returned by getFeeData() is preserved (no forced legacy type).
  const feeSample = await sampleFees(provider);
  console.log("Fee mode:            ", feeSample.mode);
  console.log("Price used for checks:", formatUnits(feeSample.price, "gwei"), "gwei (per gas, upper limit for this tx)");

  let createEstimate: bigint | undefined;
  try {
    createEstimate = (await contract.registerMandate.estimateGas(...createArgs)) as bigint;
    state.gas.createEstimate = createEstimate.toString();
    console.log("CREATE gas estimate: ", createEstimate.toString(), "(an estimate, not a guarantee)");
  } catch (error) {
    console.log("CREATE gas estimate:  FAILED (" + shortError(error) + ")");
  }

  if (createEstimate !== undefined) {
    const planned = withGasLimit(feeSample, createEstimate);
    state.gas.createCostBound = formatEther(planned.cost);
    console.log("CREATE cost bound:   ", formatEther(planned.cost), "(native units; gasLimit = estimate +25%, times the checked price)");
  }
  console.log("REVOKE gas estimate:  available after CREATE (needs an active mandate)");
  console.log(
    `Historical gas USED by earlier runs (reference only): CREATE ${HISTORICAL_GAS_USED.create}, REVOKE ${HISTORICAL_GAS_USED.revoke}`,
  );

  await localRehearsal(dir, owner, lifecycleDomain, handles);

  if (!BROADCAST) {
    console.log("\nPREFLIGHT ONLY: nothing was written or broadcast.");
    return;
  }

  // Fail closed: broadcasting needs a usable estimate (fees were already checked).
  if (createEstimate === undefined) {
    throw new Error("CREATE gas estimate unavailable; refusing to broadcast. Nothing broadcast.");
  }
  {
    const planned = withGasLimit(feeSample, createEstimate);
    if (balance < planned.cost) {
      throw new Error("Owner balance is below the estimated CREATE cost. Nothing broadcast.");
    }
  }

  console.log("\nWARNING: CREATE can succeed while a later step fails. A registered mandate stays active");
  console.log("until it expires (1 hour) or is revoked. Transaction hashes and every step result are");
  console.log("printed and saved to a run record in your home folder even if a later step fails.");

  const confirmation = await readHidden(`Type exactly "${CONFIRMATION}" to broadcast: `);
  if (confirmation !== CONFIRMATION) throw new Error("Confirmation did not match. Nothing broadcast.");

  // 1. Local record first (reversible by simply never being registered on-chain).
  const mandateStore = new MandateStore(config.mandateDbPath);
  const lifecycleNonces = new ApprovalNonceStore(lifecycleNonceDb);
  handles.stores.push(mandateStore, lifecycleNonces);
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
  // Fresh fee sample, estimate and balance immediately before submitting.
  const createFees = await sampleFees(provider);
  const createEstimateNow = (await contract.registerMandate.estimateGas(...createArgs)) as bigint;
  const createPlan = withGasLimit(createFees, createEstimateNow);
  const balanceBeforeCreate = await provider.getBalance(owner.address);
  state.gas.createCostBound = formatEther(createPlan.cost);
  console.log("CREATE final check: ", createFees.mode, "price", formatUnits(createFees.price, "gwei"), "gwei, gas limit", createPlan.gasLimit.toString(), "cost bound", formatEther(createPlan.cost));
  if (balanceBeforeCreate < createPlan.cost) {
    throw new Error("Owner balance is below the CREATE cost bound at submission. Nothing broadcast on-chain.");
  }
  console.log("Submitting on-chain CREATE...");
  const tx = await contract.registerMandate(...createArgs, createPlan.overrides);
  console.log("CREATE transaction:", tx.hash);
  state.createTxHash = tx.hash;
  const receipt = await tx.wait();
  if (!receipt || receipt.status !== 1) throw new Error("CREATE transaction failed.");
  state.createConfirmed = true;
  state.gas.createUsed = receipt.gasUsed.toString();
  state.gas.createFee = formatEther(receipt.fee);
  console.log(
    "CREATE confirmed; block",
    receipt.blockNumber,
    "gas used",
    receipt.gasUsed.toString(),
    "actual fee",
    formatEther(receipt.fee),
  );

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

  // 3. The protected API, in front of the real gateway runtime.
  const runtime = createGatewayRuntime(config);
  const counter = { reads: 0 };
  const app = buildApi(runtime, config, counter);

  try {
    await runtime.preflight();

    const request = await makeRequest(mandate, agent, config);
    const first = await callApi(app, request);
    console.log("\n===== PROTECTED API RESULT =====");
    console.log("Request:", show(first), "| notes returned:", Array.isArray(first.body.notes));
    state.steps.push({
      step: "authorized read",
      http: first.http,
      status: String(first.body.status),
      reason: String(first.body.reason),
      notesReturned: Array.isArray(first.body.notes),
      readerCalls: counter.reads,
    });
    assertGranted("Authorized read", first, counter.reads, 1);

    const replay = await callApi(app, request);
    console.log("Replay: ", show(replay), "| notes returned:", "notes" in replay.body);
    state.steps.push({
      step: "replay",
      http: replay.http,
      status: String(replay.body.status),
      reason: String(replay.body.reason),
      notesReturned: "notes" in replay.body,
      readerCalls: counter.reads,
    });
    assertRefused("Replay", replay, "AGENT_REQUEST_ALREADY_USED", counter.reads, 1);

    console.log("\nDEMO PASSED: notes returned once, replay refused, data reader called once.");
    console.log("(Authorization decision before access: a mock resource, no external action executed.)");

    if (!WITH_REVOKE) {
      console.log("Mandate is still ACTIVE on-chain and expires at", new Date(mandate.expiresAt).toISOString());
      return;
    }

    // 4. Optional phase: owner revokes ON-CHAIN ONLY. The local SQLite record
    // is deliberately left untouched, so a refusal below proves the chain
    // overrides the local database.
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
    const revokeArgs = [mandate.id, BigInt(revokeAuthExpiresAt), revokeNonce, revokeSignature] as const;

    await contract.revokeMandate.staticCall(...revokeArgs);
    console.log("REVOKE signature + contract simulation: PASSED");

    // Fail closed: a REVOKE needs a usable estimate, a cost and enough balance.
    // Refusing leaves the mandate active until it expires (1 hour); nothing is sent.
    let revokeEstimate: bigint;
    try {
      revokeEstimate = (await contract.revokeMandate.estimateGas(...revokeArgs)) as bigint;
    } catch (error) {
      throw new Error(
        "REVOKE gas estimate failed (" + shortError(error) + "); refusing to revoke. Mandate left active until it expires.",
      );
    }
    state.gas.revokeEstimate = revokeEstimate.toString();
    console.log("REVOKE gas estimate: ", revokeEstimate.toString(), "(an estimate, not a guarantee)");

    const revokeFees0 = await sampleFees(provider);
    const revokePlan0 = withGasLimit(revokeFees0, revokeEstimate);
    const balanceNow = await provider.getBalance(owner.address);
    state.gas.revokeCostBound = formatEther(revokePlan0.cost);
    console.log(
      "REVOKE cost bound:",
      formatEther(revokePlan0.cost),
      "(native units; gasLimit = estimate +25%, times the checked price); owner balance now",
      formatEther(balanceNow),
    );
    if (balanceNow < revokePlan0.cost) {
      throw new Error("Owner balance is below the estimated REVOKE cost; refusing to revoke. Mandate left active until it expires.");
    }

    const revokeConfirmation = await readHidden(`Type exactly "${REVOKE_CONFIRMATION}" to revoke on-chain: `);
    if (revokeConfirmation !== REVOKE_CONFIRMATION) {
      throw new Error("Revoke confirmation did not match. Mandate left active.");
    }

    // Fresh fee sample, gas estimate and balance immediately before submitting.
    const revokeFees = await sampleFees(provider);
    let revokeEstimateNow: bigint;
    try {
      revokeEstimateNow = (await contract.revokeMandate.estimateGas(...revokeArgs)) as bigint;
    } catch (error) {
      throw new Error(
        "REVOKE gas estimate failed at submission (" + shortError(error) + "); refusing to revoke. Mandate left active until it expires.",
      );
    }
    state.gas.revokeEstimate = revokeEstimateNow.toString();
    const revokePlan = withGasLimit(revokeFees, revokeEstimateNow);
    const balanceBeforeRevoke = await provider.getBalance(owner.address);
    state.gas.revokeCostBound = formatEther(revokePlan.cost);
    if (balanceBeforeRevoke < revokePlan.cost) {
      throw new Error("Owner balance is below the REVOKE cost bound at submission; refusing to revoke. Mandate left active until it expires.");
    }
    console.log("Submitting on-chain REVOKE...");
    const revokeTx = await contract.revokeMandate(...revokeArgs, revokePlan.overrides);
    console.log("REVOKE transaction:", revokeTx.hash);
    state.revokeTxHash = revokeTx.hash;
    const revokeReceipt = await revokeTx.wait();
    if (!revokeReceipt || revokeReceipt.status !== 1) throw new Error("REVOKE transaction failed.");
    state.revokeConfirmed = true;
    state.gas.revokeUsed = revokeReceipt.gasUsed.toString();
    state.gas.revokeFee = formatEther(revokeReceipt.fee);
    console.log(
      "REVOKE confirmed; block",
      revokeReceipt.blockNumber,
      "gas used",
      revokeReceipt.gasUsed.toString(),
      "actual fee",
      formatEther(revokeReceipt.fee),
    );

    const revokedRecord = await contract.getMandate(mandate.id);
    const revoked = revokedRecord.revoked ?? revokedRecord[4];
    const stillActive = await contract.isActive(mandate.id);
    if (revoked !== true || stillActive !== false) throw new Error("On-chain REVOKE verification failed.");
    console.log("On-chain REVOKE verified; revoked:", revoked, "active:", stillActive);

    const afterRevoke = await callApi(app, await makeRequest(mandate, agent, config));
    console.log("\n===== PROTECTED API RESULT AFTER REVOKE =====");
    console.log("Request:", show(afterRevoke), "| notes returned:", "notes" in afterRevoke.body);
    console.log("(Local SQLite record was NOT changed: the chain alone decided.)");
    state.steps.push({
      step: "read after on-chain revoke",
      http: afterRevoke.http,
      status: String(afterRevoke.body.status),
      reason: String(afterRevoke.body.reason),
      notesReturned: "notes" in afterRevoke.body,
      readerCalls: counter.reads,
    });

    // REVOKED from the chain maps to MANDATE_REVOKED (src/gateway/mandate-status.ts).
    // Any other reason would mean the refusal was not caused by the revocation.
    assertRefused("Read after revoke", afterRevoke, "MANDATE_REVOKED", counter.reads, 1);
    console.log("\nREVOKE DEMO PASSED: notes refused after on-chain revocation; data reader never called again.");
  } finally {
    await app.close();
    await runtime.close();
  }
}

async function run(dir: string, state: RunState): Promise<void> {
  const handles: Handles = { stores: [] };

  try {
    await runInner(dir, state, handles);
  } finally {
    // Covers every path, including failures before the runtime exists.
    for (const store of handles.stores) closeQuietly(store);
    try {
      handles.provider?.destroy();
    } catch {
      /* ignore */
    }
  }
}

function saveRunRecord(state: RunState): void {
  try {
    const stamp = new Date().toISOString().replace(/[:.]/g, "-");
    const file = path.join(process.env.HOME ?? os.homedir(), `mezan-live-run-${stamp}.json`);
    const record = { savedAt: new Date().toISOString(), withRevoke: WITH_REVOKE, ...state };
    fs.writeFileSync(file, JSON.stringify(record, null, 2) + "\n", { mode: 0o600 });
    console.log("Run record saved:", file);
  } catch {
    console.log("Run record could not be saved; copy the lines above.");
  }
}

async function main(): Promise<void> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mezan-demo-"));
  const state: RunState = { createConfirmed: false, createVerified: false, gas: {}, steps: [] };

  try {
    await run(dir, state);
  } catch (error) {
    state.error = error instanceof Error ? error.message : "unknown error";
    console.error("\nDEMO FAILED:", state.error);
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

    if (BROADCAST) saveRunRecord(state);
  }
}

main();

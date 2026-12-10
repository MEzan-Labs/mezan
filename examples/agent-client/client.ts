import { randomBytes } from "node:crypto";

import { getAddress, isAddress } from "ethers";

import { hashParams } from "../../src/core/params-hash.js";

/**
 * MEzan agent client (example, v1).
 *
 * What it does: reads the gateway's public discovery document, builds the
 * EIP-712 "AgentRequest" the gateway expects, signs it with the AGENT's own
 * key, and POSTs it to the gateway's authorize endpoint.
 *
 * What it never does: it never sees the owner's key, never signs anything but
 * an AgentRequest, and never treats anything except "HTTP 200 + status
 * AUTHORIZED" as permission. Every other outcome, including a malformed reply
 * or a network failure, means NOT authorized.
 *
 * Trust: the discovery document is fetched from the gateway itself and is NOT
 * authenticated. The caller therefore PINS the audience, chain ID and registry
 * address it expects. If the document disagrees, the client refuses to sign.
 * Without that, a hostile gateway could publish another gateway's audience and
 * collect signatures meant for it.
 *
 * Only the parameters hash comes from this repository (hashParams): it is the
 * canonical form the gateway uses, so the client must use the same function.
 */

/** The signing key of the agent. An ethers Wallet satisfies this. */
export interface AgentSigner {
  readonly address: string;
  signTypedData(
    domain: { name: string; version: string; chainId: number; verifyingContract: string },
    types: Record<string, Array<{ name: string; type: string }>>,
    value: Record<string, unknown>
  ): Promise<string>;
}

export interface GatewayPins {
  /** The gateway deployment identifier the agent intends to talk to. */
  audience: string;
  chainId: number;
  registryAddress: string;
}

export interface AgentClientOptions {
  /** Base URL of the gateway, for example "https://gateway.example". */
  gatewayUrl: string;
  signer: AgentSigner;
  /** Must equal the agentId in the owner's mandate. */
  agentId: string;
  expect: GatewayPins;
  /** Injectable for tests and for runtimes without a global fetch. */
  fetch?: typeof fetch;
  /** Injectable clock (milliseconds). */
  now?: () => number;
  /** Per-request timeout in milliseconds. Default 10000. */
  timeoutMs?: number;
}

export interface AgentRequestInput {
  mandateId: string;
  action: string;
  resource: string;
  /** A plain object. See README for the canonical-form rules. */
  params: Record<string, unknown>;
}

export type FailureStage = "local" | "discovery" | "network" | "response" | "gateway";

export interface AgentClientResult {
  /** True only for HTTP 200 with status AUTHORIZED. */
  authorized: boolean;
  stage: FailureStage;
  http: number | undefined;
  status: string | undefined;
  reason: string | undefined;
  body: Record<string, unknown> | undefined;
}

export interface AgentClient {
  request(input: AgentRequestInput): Promise<AgentClientResult>;
}

/** The exact signed field list, in order. A different published list is refused. */
const EXPECTED_FIELDS: ReadonlyArray<{ name: string; type: string }> = [
  { name: "mandateId", type: "string" },
  { name: "audience", type: "string" },
  { name: "agentId", type: "string" },
  { name: "action", type: "string" },
  { name: "resource", type: "string" },
  { name: "paramsHash", type: "bytes32" },
  { name: "issuedAt", type: "uint256" },
  { name: "expiresAt", type: "uint256" },
  { name: "nonce", type: "uint256" },
];

const WINDOW_MS = 30_000; // the gateway accepts at most 60_000
const BACKDATE_MS = 1_000;
const MAX_RESPONSE_BYTES = 262_144;
const DEFAULT_TIMEOUT_MS = 10_000;
const AUDIENCE_PATTERN = /^[\x21-\x7e]{1,128}$/;
/** The one endpoint this client talks to. A different published path is refused. */
const AUTHORIZE_PATH = "/v1/authorize";

interface Published {
  domain: { name: string; version: string; chainId: number; verifyingContract: string };
  authorizeUrl: string;
}

type Discovered = { ok: true; value: Published } | { ok: false; result: AgentClientResult };

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function failure(
  stage: FailureStage,
  reason: string,
  extra: { http?: number; status?: string; body?: Record<string, unknown> } = {}
): AgentClientResult {
  return {
    authorized: false,
    stage,
    http: extra.http,
    status: extra.status,
    reason,
    body: extra.body,
  };
}

/** Same rule as the gateway's request schema: trimmed, 1..max characters. */
function validField(value: unknown, max: number): value is string {
  return typeof value === "string" && value.length >= 1 && value.length <= max && value === value.trim();
}

function sameAddress(a: unknown, b: string): boolean {
  if (typeof a !== "string" || !isAddress(a)) return false;
  return getAddress(a) === getAddress(b);
}

function randomNonce(): bigint {
  return BigInt("0x" + randomBytes(16).toString("hex"));
}

/**
 * Reads a response body as UTF-8 text, enforcing a real BYTE limit while the
 * stream is consumed. Returns undefined if the body is too large or is not
 * valid UTF-8. A declared Content-Length above the limit is refused up front.
 */
async function readBoundedText(response: Response, maxBytes: number): Promise<string | undefined> {
  const declared = response.headers.get("content-length");

  if (declared !== null && /^\d+$/.test(declared) && Number(declared) > maxBytes) {
    await response.body?.cancel().catch(() => undefined);
    return undefined;
  }

  if (response.body === null) return "";

  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  for (;;) {
    const { done, value } = await reader.read();

    if (done) break;

    total += value.byteLength;

    if (total > maxBytes) {
      await reader.cancel().catch(() => undefined);
      return undefined;
    }

    chunks.push(value);
  }

  const bytes = new Uint8Array(total);
  let offset = 0;

  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }

  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return undefined;
  }
}

function validateDiscovery(doc: unknown, pins: GatewayPins, base: URL): { ok: true; value: Published } | { ok: false; reason: string } {
  if (!isRecord(doc)) return { ok: false, reason: "DISCOVERY_INVALID" };
  if (doc.discoveryVersion !== 1) return { ok: false, reason: "DISCOVERY_VERSION_UNSUPPORTED" };
  if (doc.mode !== "authorization-only") return { ok: false, reason: "DISCOVERY_MODE_UNSUPPORTED" };
  if (doc.audience !== pins.audience) return { ok: false, reason: "PIN_MISMATCH_AUDIENCE" };

  const chain = doc.chain;
  if (!isRecord(chain)) return { ok: false, reason: "DISCOVERY_INVALID" };
  if (chain.chainId !== pins.chainId) return { ok: false, reason: "PIN_MISMATCH_CHAIN_ID" };
  if (!sameAddress(chain.registryAddress, pins.registryAddress)) return { ok: false, reason: "PIN_MISMATCH_REGISTRY" };

  const request = doc.agentRequest;
  if (!isRecord(request) || request.primaryType !== "AgentRequest") return { ok: false, reason: "DISCOVERY_INVALID" };

  const domain = request.eip712Domain;
  if (!isRecord(domain)) return { ok: false, reason: "DISCOVERY_INVALID" };
  if (typeof domain.name !== "string" || domain.name.length === 0) return { ok: false, reason: "DISCOVERY_INVALID" };
  if (typeof domain.version !== "string" || domain.version.length === 0) return { ok: false, reason: "DISCOVERY_INVALID" };
  if (domain.chainId !== pins.chainId) return { ok: false, reason: "PIN_MISMATCH_CHAIN_ID" };
  if (!sameAddress(domain.verifyingContract, pins.registryAddress)) return { ok: false, reason: "PIN_MISMATCH_REGISTRY" };

  const fields = request.fields;
  if (!Array.isArray(fields) || fields.length !== EXPECTED_FIELDS.length) {
    return { ok: false, reason: "DISCOVERY_FIELDS_UNSUPPORTED" };
  }
  for (let i = 0; i < EXPECTED_FIELDS.length; i += 1) {
    const published = fields[i];
    const expected = EXPECTED_FIELDS[i];
    if (!isRecord(published) || expected === undefined || published.name !== expected.name || published.type !== expected.type) {
      return { ok: false, reason: "DISCOVERY_FIELDS_UNSUPPORTED" };
    }
  }

  const endpoints = doc.endpoints;
  const authorize = isRecord(endpoints) ? endpoints.authorize : undefined;
  if (!isRecord(authorize) || authorize.method !== "POST" || typeof authorize.path !== "string") {
    return { ok: false, reason: "DISCOVERY_INVALID" };
  }
  if (authorize.path !== AUTHORIZE_PATH) return { ok: false, reason: "DISCOVERY_ENDPOINT_UNSUPPORTED" };

  const authorizeUrl = new URL(AUTHORIZE_PATH, base);

  return {
    ok: true,
    value: {
      domain: {
        name: domain.name,
        version: domain.version,
        chainId: pins.chainId,
        verifyingContract: getAddress(pins.registryAddress),
      },
      authorizeUrl: authorizeUrl.toString(),
    },
  };
}

export function createAgentClient(options: AgentClientOptions): AgentClient {
  let base: URL;

  try {
    base = new URL(options.gatewayUrl);
  } catch {
    throw new TypeError("gatewayUrl must be an absolute http(s) URL");
  }

  if (base.protocol !== "http:" && base.protocol !== "https:") {
    throw new TypeError("gatewayUrl must be an http(s) URL");
  }

  // Origin only: discovery and authorize live at fixed root paths.
  if (base.pathname !== "/" || base.search !== "" || base.hash !== "" || base.username !== "" || base.password !== "") {
    throw new TypeError("gatewayUrl must be an origin only, for example https://gateway.example");
  }

  // Everything below is copied once. Later changes to the caller's options
  // object cannot alter what this client signs or what it expects.
  const agentId = options.agentId;
  const signer = options.signer;
  const expected = options.expect;

  if (!validField(agentId, 128)) {
    throw new TypeError("agentId must be a trimmed string of 1-128 characters");
  }

  if (!isAddress(signer.address) || typeof signer.signTypedData !== "function") {
    throw new TypeError("signer must have an address and signTypedData");
  }

  if (
    typeof expected.audience !== "string" ||
    !AUDIENCE_PATTERN.test(expected.audience) ||
    !Number.isSafeInteger(expected.chainId) ||
    expected.chainId <= 0 ||
    !isAddress(expected.registryAddress)
  ) {
    throw new TypeError("expect must pin a valid audience, chainId and registryAddress");
  }

  const pins: Readonly<GatewayPins> = Object.freeze({
    audience: expected.audience,
    chainId: expected.chainId,
    registryAddress: getAddress(expected.registryAddress),
  });

  const doFetch = options.fetch ?? fetch;
  const now = options.now ?? Date.now;
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;

  let published: Published | undefined;
  let inflight: Promise<Discovered> | undefined;

  async function loadDiscovery(): Promise<Discovered> {
    let response: Response;

    try {
      response = await doFetch(new URL("/.well-known/mezan", base).toString(), {
        method: "GET",
        headers: { accept: "application/json" },
        redirect: "error",
        signal: AbortSignal.timeout(timeoutMs),
      });
    } catch {
      return { ok: false, result: failure("discovery", "DISCOVERY_UNAVAILABLE") };
    }

    if (response.status !== 200) {
      return { ok: false, result: failure("discovery", "DISCOVERY_UNAVAILABLE", { http: response.status }) };
    }

    let document: unknown;
    let text: string | undefined;

    try {
      text = await readBoundedText(response, MAX_RESPONSE_BYTES);
    } catch {
      return { ok: false, result: failure("discovery", "DISCOVERY_UNAVAILABLE") };
    }

    if (text === undefined) return { ok: false, result: failure("discovery", "RESPONSE_TOO_LARGE") };

    try {
      document = JSON.parse(text);
    } catch {
      return { ok: false, result: failure("discovery", "DISCOVERY_INVALID") };
    }

    const checked = validateDiscovery(document, pins, base);

    return checked.ok
      ? { ok: true, value: checked.value }
      : { ok: false, result: failure("discovery", checked.reason) };
  }

  async function discover(): Promise<Discovered> {
    if (published !== undefined) return { ok: true, value: published };

    inflight ??= loadDiscovery().finally(() => {
      inflight = undefined;
    });

    const outcome = await inflight;

    // Only a successful, pin-checked document is kept. A failure is retried.
    if (outcome.ok) published = outcome.value;

    return outcome;
  }

  async function request(input: AgentRequestInput): Promise<AgentClientResult> {
    // 1. Local checks. Nothing is signed and no nonce is used on failure.
    if (!isRecord(input)) return failure("local", "INVALID_INPUT");
    if (!validField(input.mandateId, 128)) return failure("local", "INVALID_MANDATE_ID");
    if (!validField(input.action, 128)) return failure("local", "INVALID_ACTION");
    if (!validField(input.resource, 512)) return failure("local", "INVALID_RESOURCE");

    let hashed: { hash: string; params: Readonly<Record<string, unknown>> };

    try {
      hashed = hashParams(input.params);
    } catch {
      return failure("local", "INVALID_PARAMS");
    }

    // 2. Published signing parameters, checked against the caller's pins.
    const discovered = await discover();
    if (!discovered.ok) return discovered.result;

    // 3. Build and sign exactly what the gateway will verify.
    const issuedAt = now() - BACKDATE_MS;
    const expiresAt = issuedAt + WINDOW_MS;

    if (!Number.isSafeInteger(issuedAt) || issuedAt < 0) return failure("local", "CLOCK_INVALID");

    const nonce = randomNonce();

    let signature: string;

    try {
      signature = await signer.signTypedData(
        discovered.value.domain,
        { AgentRequest: EXPECTED_FIELDS.map((field) => ({ ...field })) },
        {
          mandateId: input.mandateId,
          audience: pins.audience,
          agentId,
          action: input.action,
          resource: input.resource,
          paramsHash: hashed.hash,
          issuedAt: BigInt(issuedAt),
          expiresAt: BigInt(expiresAt),
          nonce,
        }
      );
    } catch {
      return failure("local", "SIGNING_FAILED");
    }

    // The body holds the signature only: no key, no secret.
    const body = JSON.stringify({
      mandateId: input.mandateId,
      action: input.action,
      resource: input.resource,
      params: hashed.params,
      agentAuth: {
        agentId,
        issuedAt,
        expiresAt,
        nonce: nonce.toString(),
        signature,
      },
    });

    // 4. Send. Redirects are refused so the signed body cannot be forwarded.
    let response: Response;

    try {
      response = await doFetch(discovered.value.authorizeUrl, {
        method: "POST",
        headers: { "content-type": "application/json", accept: "application/json" },
        body,
        redirect: "error",
        signal: AbortSignal.timeout(timeoutMs),
      });
    } catch {
      return failure("network", "NETWORK_ERROR");
    }

    // 5. Fail closed on anything that is not a well-formed gateway answer.
    let parsed: unknown;
    let text: string | undefined;

    try {
      text = await readBoundedText(response, MAX_RESPONSE_BYTES);
    } catch {
      return failure("network", "NETWORK_ERROR", { http: response.status });
    }

    if (text === undefined) return failure("response", "RESPONSE_TOO_LARGE", { http: response.status });

    try {
      parsed = JSON.parse(text);
    } catch {
      return failure("response", "MALFORMED_RESPONSE", { http: response.status });
    }

    if (!isRecord(parsed)) return failure("response", "MALFORMED_RESPONSE", { http: response.status });

    const status = typeof parsed.status === "string" ? parsed.status : undefined;
    const reason = typeof parsed.reason === "string" ? parsed.reason : undefined;

    // If the gateway echoes what it authorized, it must be what was asked.
    const echoes: Array<[string, string]> = [
      ["mandateId", input.mandateId],
      ["action", input.action],
      ["resource", input.resource],
      ["agentId", agentId],
    ];
    const echoMismatch = echoes.some(([key, expected]) => key in parsed && parsed[key] !== expected);

    const authorized = response.status === 200 && status === "AUTHORIZED" && !echoMismatch;

    return {
      authorized,
      stage: echoMismatch && response.status === 200 && status === "AUTHORIZED" ? "response" : "gateway",
      http: response.status,
      status,
      reason: echoMismatch && response.status === 200 && status === "AUTHORIZED" ? "RESPONSE_MISMATCH" : reason,
      body: parsed,
    };
  }

  return { request };
}

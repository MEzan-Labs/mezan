import { parseArgs } from "node:util";

import { FetchRequest, JsonRpcProvider, getAddress, type Provider } from "ethers";

import type { Mandate } from "../core/authorization.js";
import type { MandateStatus } from "../gateway/mandate-status.js";
import { createMetaEarthMandateStatusReader } from "../gateway/metaearth-mandate-adapter.js";
import type { ValidatedMandate } from "../mandates/mandate-schema.js";
import {
  VIEW_SCOPE,
  buildAgentView,
  type AgentViewResult,
  type MandateView,
} from "./agent-view.js";
import {
  OwnerCliConfigError,
  loadOwnerCliConfig,
  type OwnerCliConfig,
} from "./cli-config.js";
import {
  DEFAULT_LIST_LIMIT,
  MAX_LIST_LIMIT,
  OwnerReadError,
  openMandateReader,
  type MandateReader,
} from "./mandate-reader.js";

/**
 * Owner CLI: list the agents authorized by one owner, with the registry's
 * verdict next to the owner's local record. Read-only: no signing, no keys, no
 * transactions, no SQLite writes. Chain status is the headline.
 *
 * Exit codes: 0 every entry verified; 2 usage error; 3 at least one entry is
 * UNKNOWN or corrupt; 4 fatal setup error (config, database, ...).
 */

export interface ListAgentsDeps {
  env: Record<string, string | undefined>;
  stdout: (text: string) => void;
  stderr: (text: string) => void;
  now?: () => number;
  // Test seams. The real CLI passes none of them.
  createProvider?: (config: OwnerCliConfig) => Provider;
  createStatusReader?: (
    provider: Provider,
    config: OwnerCliConfig
  ) => (mandate: ValidatedMandate) => Promise<MandateStatus>;
  deadlineMs?: number;
  abandonGraceMs?: number;
}

export interface ListAgentsOutcome {
  exitCode: number;
  /** When > 0, lookups may still be running: the caller should exit hard. */
  abandonedLookups: number;
}

const USAGE = [
  "usage: list-agents --owner 0x... [--db PATH] [--limit N] [--json]",
  "",
  "  --owner   owner address (required)",
  "  --db      mandate database (default: MEZAN_MANDATE_DB)",
  `  --limit   1-${MAX_LIST_LIMIT}, default ${DEFAULT_LIST_LIMIT}`,
  "  --json    machine-readable output",
  "",
  "Reads MEZAN_RPC_URL (and optional MEZAN_ALLOW_PLAINTEXT_RPC, MEZAN_RPC_TIMEOUT_MS)",
  "from the environment. Read-only: no keys, no transactions, no database writes.",
].join("\n");

/** Owner-chosen strings can contain terminal escape sequences. */
export function escapeForTerminal(value: string): string {
  return value.replace(
    /[\u0000-\u001f\u007f-\u009f\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069]/g,
    (character) =>
      "\\u" + character.charCodeAt(0).toString(16).padStart(4, "0")
  );
}

function isoOrRaw(ms: number): string {
  try {
    return new Date(ms).toISOString();
  } catch {
    return String(ms);
  }
}

function list(values: readonly string[]): string {
  return values.length === 0
    ? "(none)"
    : values.map((value) => escapeForTerminal(value)).join(", ");
}

export function formatText(result: AgentViewResult, chainId: bigint): string {
  const lines: string[] = [];

  lines.push(
    `MEzan authorized agents for ${result.owner}: ${result.count} mandate(s)` +
      (result.truncated ? " (more exist; raise --limit)" : "")
  );
  lines.push(`SCOPE: ${VIEW_SCOPE.note}`);
  lines.push(
    `"recorded" = owner's local store. "chain" = MetaEarth registry (chain ${chainId}), checked now.`
  );

  const tally = new Map<string, number>();

  result.mandates.forEach((entry, index) => {
    lines.push("");

    if ("error" in entry) {
      lines.push(`${index + 1}. mandate ${escapeForTerminal(entry.mandateId)}`);
      lines.push(`   ! local record unreadable: ${entry.error}`);
      tally.set("LOCAL_RECORD_ERROR", (tally.get("LOCAL_RECORD_ERROR") ?? 0) + 1);
      return;
    }

    const view: MandateView = entry;
    const status =
      view.chain.status +
      (view.chain.reason !== undefined ? ` (${view.chain.reason})` : "");

    tally.set(view.chain.status, (tally.get(view.chain.status) ?? 0) + 1);

    lines.push(`${index + 1}. mandate ${escapeForTerminal(view.mandateId)}`);
    lines.push(
      `   recorded: agent "${escapeForTerminal(view.agentId)}" (label chosen by owner, not verified)`
    );
    lines.push(`   recorded: agent key ${view.agentAddress}`);
    lines.push(`   recorded: allowed actions ${list(view.allowedActions)}`);
    lines.push(`   recorded: denied actions ${list(view.deniedActions)}`);
    lines.push(`   recorded: approval required ${list(view.requiresApprovalActions)}`);
    lines.push(`   recorded: resources ${list(view.allowedResources)}`);
    lines.push(`   recorded: expires ${isoOrRaw(view.expiresAt)}`);
    lines.push(`   recorded: ${view.local.revoked ? "revoked locally" : "not revoked locally"}`);
    lines.push(`   chain:    ${status}, checked ${isoOrRaw(view.chain.checkedAtMs)}`);

    if (view.discrepancy === "LOCAL_REVOKED_CHAIN_NOT_REVOKED") {
      lines.push(
        "   ! revoked locally but NOT revoked on chain: the gateway follows the chain"
      );
    } else if (view.discrepancy === "CHAIN_REVOKED_LOCAL_NOT_REVOKED") {
      lines.push("   note: revoked on chain; the local store was not updated");
    }
  });

  lines.push("");
  lines.push(
    "summary: " +
      (tally.size === 0
        ? "no mandates"
        : [...tally.entries()].map(([name, count]) => `${name} ${count}`).join(", "))
  );

  if (result.abandonedLookups > 0) {
    lines.push(
      `warning: ${result.abandonedLookups} lookup(s) were still running at the deadline and were abandoned`
    );
  }

  return lines.join("\n") + "\n";
}

/**
 * destroy() cannot abort a request that is already in flight (see
 * BuildAgentViewParams.abandonGraceMs), so after the deadline a lookup can
 * still run for up to one request timeout. The grace period must cover that.
 */
export function defaultAbandonGraceMs(config: OwnerCliConfig): number {
  return config.rpcTimeoutMs + 1_000;
}

function defaultCreateProvider(config: OwnerCliConfig): Provider {
  const request = new FetchRequest(config.rpcUrl);
  request.timeout = config.rpcTimeoutMs;
  // No static network: the reader's getNetwork() must really ask the node.
  return new JsonRpcProvider(request);
}

function defaultCreateStatusReader(provider: Provider, config: OwnerCliConfig) {
  const reader = createMetaEarthMandateStatusReader({
    provider,
    contractAddress: config.registryAddress,
    expectedChainId: config.chainId,
    expectedRuntimeCodeHash: config.registryRuntimeCodeHash,
  });

  // The adapter validates and hashes the mandate itself.
  return (mandate: ValidatedMandate) => reader(mandate as unknown as Mandate);
}

function destroy(provider: Provider | undefined): void {
  try {
    (provider as unknown as { destroy?: () => void } | undefined)?.destroy?.();
  } catch {
    // Best effort.
  }
}

export async function runListAgentsCli(
  argv: readonly string[],
  deps: ListAgentsDeps
): Promise<ListAgentsOutcome> {
  const now = deps.now ?? (() => Date.now());
  const fail = (exitCode: number, message: string): ListAgentsOutcome => {
    deps.stderr(message + "\n");
    return { exitCode, abandonedLookups: 0 };
  };

  let values: {
    owner?: string | undefined;
    db?: string | undefined;
    limit?: string | undefined;
    json?: boolean | undefined;
    help?: boolean | undefined;
  };

  try {
    values = parseArgs({
      args: [...argv],
      options: {
        owner: { type: "string" },
        db: { type: "string" },
        limit: { type: "string" },
        json: { type: "boolean" },
        help: { type: "boolean" },
      },
      allowPositionals: false,
      strict: true,
    }).values;
  } catch {
    return fail(2, "error: UNKNOWN_OR_INVALID_OPTION\n" + USAGE);
  }

  if (values.help === true) {
    deps.stdout(USAGE + "\n");
    return { exitCode: 0, abandonedLookups: 0 };
  }

  if (values.owner === undefined) {
    return fail(2, "error: OWNER_REQUIRED\n" + USAGE);
  }

  let owner: string;

  try {
    owner = getAddress(values.owner);
  } catch {
    return fail(2, "error: INVALID_OWNER_ADDRESS");
  }

  let limit = DEFAULT_LIST_LIMIT;

  if (values.limit !== undefined) {
    const parsed = /^\d{1,4}$/.test(values.limit) ? Number(values.limit) : NaN;

    if (!Number.isInteger(parsed) || parsed < 1 || parsed > MAX_LIST_LIMIT) {
      return fail(2, "error: INVALID_LIMIT\n" + USAGE);
    }

    limit = parsed;
  }

  let config: OwnerCliConfig;

  try {
    config = loadOwnerCliConfig(deps.env, { db: values.db });
  } catch (error) {
    if (error instanceof OwnerCliConfigError) {
      return fail(4, `error: ${error.code} (${error.variables.join(", ")})`);
    }

    return fail(4, "error: CONFIG_INVALID");
  }

  let reader: MandateReader | undefined;
  let provider: Provider | undefined;

  try {
    let local;

    try {
      reader = openMandateReader(config.mandateDbPath);
      local = reader.listByOwner(owner, limit);
    } catch (error) {
      return fail(
        4,
        `error: ${error instanceof OwnerReadError ? error.code : "DB_READ_FAILED"}`
      );
    }

    // Nothing to verify means no RPC connection at all.
    const needsChain = local.rows.some((row) => row.ok);
    let statusReader: (m: ValidatedMandate) => Promise<MandateStatus> = async () =>
      "UNAVAILABLE";

    if (needsChain) {
      provider = (deps.createProvider ?? defaultCreateProvider)(config);
      statusReader = (deps.createStatusReader ?? defaultCreateStatusReader)(
        provider,
        config
      );
    }

    const activeProvider = provider;
    const result = await buildAgentView({
      owner,
      rows: local.rows,
      truncated: local.truncated,
      statusReader,
      now,
      ...(deps.deadlineMs !== undefined ? { deadlineMs: deps.deadlineMs } : {}),
      abandonGraceMs: deps.abandonGraceMs ?? defaultAbandonGraceMs(config),
      onDeadline: () => destroy(activeProvider),
    });

    deps.stdout(
      values.json === true
        ? JSON.stringify(result, null, 2) + "\n"
        : formatText(result, config.chainId)
    );

    const incomplete = result.mandates.some(
      (entry) => "error" in entry || entry.chain.status === "UNKNOWN"
    );

    return {
      exitCode: incomplete ? 3 : 0,
      abandonedLookups: result.abandonedLookups,
    };
  } finally {
    destroy(provider);
    reader?.close();
  }
}

import type { MandateStatus } from "../gateway/mandate-status.js";
import type { ValidatedMandate } from "../mandates/mandate-schema.js";
import type { LocalRow } from "./mandate-reader.js";

/**
 * Owner-facing view: what the owner recorded locally, next to what the
 * MetaEarth registry says. The chain status is the headline; it is never
 * derived from local data.
 */

export type ViewStatus =
  | "ACTIVE"
  | "REVOKED"
  | "EXPIRED"
  | "NOT_FOUND"
  | "MISMATCH" // owner, mandate hash or expiry disagrees with the registry
  | "UNKNOWN"; // the chain could not be read or the result could not be verified

export type UnknownReason = "LOOKUP_FAILED" | "NOT_CHECKED_DEADLINE";

export type Discrepancy =
  | "LOCAL_REVOKED_CHAIN_NOT_REVOKED"
  | "CHAIN_REVOKED_LOCAL_NOT_REVOKED"
  | null;

export interface MandateView {
  mandateId: string;
  /** A label chosen by the owner. It is not verified by anyone. */
  agentId: string;
  /** The signing key bound in the mandate: the cryptographic agent identity. */
  agentAddress: string;
  ownerAddress: string;
  allowedActions: string[];
  deniedActions: string[];
  allowedResources: string[];
  requiresApprovalActions: string[];
  expiresAt: number;
  local: { revoked: boolean; createdAt: number };
  chain: { status: ViewStatus; reason?: UnknownReason; checkedAtMs: number };
  discrepancy: Discrepancy;
}

export interface CorruptEntry {
  mandateId: string;
  error: "CORRUPT_MANDATE_RECORD";
}

export type ViewEntry = MandateView | CorruptEntry;

/**
 * What this list is, and is not. It is always part of the result so that no
 * consumer can mistake it for a complete on-chain enumeration.
 */
export interface ViewScope {
  source: "LOCAL_STORE";
  exhaustive: false;
  note: string;
}

export const VIEW_SCOPE: ViewScope = {
  source: "LOCAL_STORE",
  exhaustive: false,
  note:
    "Lists mandates recorded in the local store for this owner. " +
    "Each valid returned record is checked individually against MetaEarth when the lookup can be completed; a result may be UNKNOWN (LOOKUP_FAILED or NOT_CHECKED_DEADLINE). " +
    "This is not an enumeration of every on-chain mandate. " +
    "SQLite may silently omit records when the database or its WAL file is damaged, which this tool cannot detect.",
};

export interface AgentViewResult {
  scope: ViewScope;
  owner: string;
  /** Number of returned entries, including corrupt-record entries. */
  count: number;
  truncated: boolean;
  generatedAtMs: number;
  /** Lookups still running when the view was finalized (see abandonGraceMs). */
  abandonedLookups: number;
  mandates: ViewEntry[];
}

export interface BuildAgentViewParams {
  owner: string;
  rows: readonly LocalRow[];
  truncated: boolean;
  statusReader: (mandate: ValidatedMandate) => Promise<MandateStatus>;
  now: () => number;
  /** Maximum lookups outstanding at once. Default 4. */
  concurrency?: number;
  /** After this, no new lookup starts and onDeadline is called. Default 60000. */
  deadlineMs?: number;
  /**
   * After the deadline, how long to wait for running lookups. Default 5000.
   *
   * It must be LONGER than the provider's request timeout. ethers' destroy()
   * rejects requests that are still queued and stops new ones, but it cannot
   * abort an HTTP request that is already in flight; that one ends only when
   * the node answers or the request timeout fires. The CLI therefore passes
   * (request timeout + 1 s).
   */
  abandonGraceMs?: number;
  /** Called once at the deadline; the CLI uses it to destroy the provider (no new requests). */
  onDeadline?: () => void;
}

export const DEFAULT_CONCURRENCY = 4;
export const DEFAULT_DEADLINE_MS = 60_000;
export const DEFAULT_ABANDON_GRACE_MS = 5_000;

const KNOWN: ReadonlySet<string> = new Set([
  "ACTIVE",
  "REVOKED",
  "EXPIRED",
  "NOT_FOUND",
  "MISMATCH",
]);

function toViewStatus(
  raw: unknown
): { status: ViewStatus; reason?: UnknownReason } {
  if (typeof raw === "string" && KNOWN.has(raw)) {
    return { status: raw as ViewStatus };
  }

  // "UNAVAILABLE" and anything unexpected: never guess.
  return { status: "UNKNOWN", reason: "LOOKUP_FAILED" };
}

function discrepancyOf(localRevoked: boolean, status: ViewStatus): Discrepancy {
  // An expired mandate is already inactive on chain, so it is not a revocation
  // discrepancy: only "chain says ACTIVE" contradicts a local revocation.
  if (localRevoked && status === "ACTIVE") {
    return "LOCAL_REVOKED_CHAIN_NOT_REVOKED";
  }

  if (!localRevoked && status === "REVOKED") {
    return "CHAIN_REVOKED_LOCAL_NOT_REVOKED";
  }

  return null;
}

function buildView(
  mandate: ValidatedMandate,
  createdAt: number,
  chain: { status: ViewStatus; reason?: UnknownReason },
  checkedAtMs: number
): MandateView {
  return {
    mandateId: mandate.id,
    agentId: mandate.agentId,
    agentAddress: mandate.agentAddress,
    ownerAddress: mandate.ownerAddress,
    allowedActions: [...mandate.allowedActions],
    deniedActions: [...mandate.deniedActions],
    allowedResources: [...mandate.allowedResources],
    requiresApprovalActions: [...mandate.requiresApprovalActions],
    expiresAt: mandate.expiresAt,
    local: { revoked: mandate.revoked, createdAt },
    chain: {
      status: chain.status,
      ...(chain.reason !== undefined ? { reason: chain.reason } : {}),
      checkedAtMs,
    },
    discrepancy: discrepancyOf(mandate.revoked, chain.status),
  };
}

export async function buildAgentView(
  params: BuildAgentViewParams
): Promise<AgentViewResult> {
  const concurrency = params.concurrency ?? DEFAULT_CONCURRENCY;
  const deadlineMs = params.deadlineMs ?? DEFAULT_DEADLINE_MS;
  const graceMs = params.abandonGraceMs ?? DEFAULT_ABANDON_GRACE_MS;

  const entries: Array<ViewEntry | undefined> = new Array(params.rows.length);
  const queue: number[] = [];

  params.rows.forEach((row, index) => {
    if (row.ok) {
      queue.push(index);
    } else {
      entries[index] = { mandateId: row.id, error: row.error };
    }
  });

  const started = new Set<number>();
  let next = 0;
  let deadlineHit = false;
  let finalized = false;

  async function checkOne(index: number): Promise<void> {
    const row = params.rows[index];

    if (row === undefined || !row.ok) {
      return;
    }

    let chain: { status: ViewStatus; reason?: UnknownReason };

    try {
      // The hash covers the immutable definition only, and the hash function
      // rejects revoked: true. The reader gets a copy with revoked: false; the
      // local revocation value is kept for display and for the discrepancy.
      const status = await params.statusReader({ ...row.mandate, revoked: false });
      chain = toViewStatus(status);
    } catch {
      chain = { status: "UNKNOWN", reason: "LOOKUP_FAILED" };
    }

    if (!finalized) {
      entries[index] = buildView(row.mandate, row.createdAt, chain, params.now());
    }
  }

  // A worker takes its next lookup only after the previous one has really
  // settled, so the number of outstanding lookups never exceeds `concurrency`.
  const workers: Array<Promise<void>> = [];

  for (let i = 0; i < Math.min(concurrency, queue.length); i += 1) {
    workers.push(
      (async () => {
        while (!deadlineHit) {
          const position = next;
          next += 1;
          const index = queue[position];

          if (index === undefined) return;

          started.add(index);
          await checkOne(index);
        }
      })()
    );
  }

  let deadlineTimer: ReturnType<typeof setTimeout> | undefined;
  let graceTimer: ReturnType<typeof setTimeout> | undefined;

  const abandon = new Promise<void>((resolve) => {
    deadlineTimer = setTimeout(() => {
      deadlineHit = true;

      try {
        params.onDeadline?.();
      } catch {
        // Cancellation is best effort.
      }

      graceTimer = setTimeout(resolve, graceMs);
    }, deadlineMs);
  });

  try {
    await Promise.race([Promise.all(workers), abandon]);
  } finally {
    if (deadlineTimer !== undefined) clearTimeout(deadlineTimer);
    if (graceTimer !== undefined) clearTimeout(graceTimer);
    finalized = true;
  }

  const finishedAt = params.now();
  let abandoned = 0;

  const mandates: ViewEntry[] = params.rows.map((row, index) => {
    const entry = entries[index];

    if (entry !== undefined) return entry;

    // Only ok rows can be missing here.
    if (!row.ok) {
      return { mandateId: row.id, error: row.error };
    }

    let reason: UnknownReason = "NOT_CHECKED_DEADLINE";

    if (started.has(index)) {
      reason = "LOOKUP_FAILED";
      abandoned += 1;
    }

    return buildView(
      row.mandate,
      row.createdAt,
      { status: "UNKNOWN", reason },
      finishedAt
    );
  });

  return {
    scope: VIEW_SCOPE,
    owner: params.owner,
    count: mandates.length,
    truncated: params.truncated,
    generatedAtMs: finishedAt,
    abandonedLookups: abandoned,
    mandates,
  };
}

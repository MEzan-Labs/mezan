import { DatabaseSync } from "node:sqlite";
import { getAddress, isAddress } from "ethers";
import { z } from "zod";

import type { AgentNonceConsumption } from "./agent-request.js";

/**
 * Replay protection for agent-signed gateway requests.
 *
 * Deliberately separate from ApprovalNonceStore: different table, different
 * signer role (agent, not owner) and different lifetime. A nonce used by an
 * agent can never collide with an owner approval or lifecycle nonce.
 *
 * NONCE SCOPE (requirement for agents): nonces are unique per agent address
 * per chain, across ALL mandates and requests. Reusing a nonce, even for a
 * different mandate, is rejected as a replay. Agents should draw a random
 * 256-bit value for every request.
 *
 * DEPLOYMENT: the uniqueness guarantee holds only for gateways that share
 * this database file on one host. Separate nonce databases need separate
 * audiences (see gatewayAudience) so signatures cannot cross between them.
 *
 * CLOCK HIGH-WATER: the database also persists the latest gateway time at
 * which a request was accepted. A request is refused (CLOCK_BEHIND, nothing
 * consumed) when the gateway's current time is more than
 * AGENT_CLOCK_ROLLBACK_TOLERANCE_MS behind that value. Pruning deletes rows
 * only well behind the high-water mark, so after pruning a backward clock
 * adjustment cannot make a deleted row's signature valid again.
 */

/**
 * A nonce row is kept this long after its signature expired. It MUST stay
 * strictly larger than AGENT_CLOCK_ROLLBACK_TOLERANCE_MS (asserted by tests):
 * that margin is what makes pruned rows unreplayable.
 */
export const AGENT_NONCE_RETENTION_GRACE_MS = 300_000;

/** How far behind its high-water mark the gateway clock may drift. */
export const AGENT_CLOCK_ROLLBACK_TOLERANCE_MS = 60_000;

const UINT256_MAX = (1n << 256n) - 1n;

const inputSchema = z.object({
  chainId: z.number().int().positive().safe(),
  agentAddress: z.string().refine(isAddress),
  nonce: z.union([
    z.bigint(),
    z.string().regex(/^(0|[1-9]\d{0,77})$/),
  ]),
  expiresAtMs: z.number().int().safe().nonnegative(),
  consumedAt: z.number().int().safe().nonnegative(),
}).strict();

export class AgentNonceStore {
  private readonly db: DatabaseSync;

  constructor(databasePath: string) {
    this.db = new DatabaseSync(databasePath);

    this.db.exec("PRAGMA busy_timeout = 5000");
    this.db.exec("PRAGMA journal_mode = WAL");

    this.db.exec(`
      CREATE TABLE IF NOT EXISTS consumed_agent_nonces (
        chain_id TEXT NOT NULL,
        agent_address TEXT NOT NULL,
        nonce TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        consumed_at INTEGER NOT NULL,
        PRIMARY KEY (chain_id, agent_address, nonce)
      )
    `);

    this.db.exec(`
      CREATE INDEX IF NOT EXISTS idx_consumed_agent_nonces_expires
      ON consumed_agent_nonces (expires_at)
    `);

    // Single-row table: the latest gateway time a request was accepted at.
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS agent_nonce_clock (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        high_water_ms INTEGER NOT NULL
      )
    `);

    // A database that already holds rows but no high-water mark (older
    // layout) starts from the newest recorded consumption time.
    const newest = this.db.prepare(`
      SELECT MAX(consumed_at) AS newest FROM consumed_agent_nonces
    `).get() as { newest: number | null };

    if (newest.newest !== null) {
      this.db.prepare(`
        INSERT OR IGNORE INTO agent_nonce_clock (id, high_water_ms) VALUES (1, ?)
      `).run(Number(newest.newest));
    }
  }

  /**
   * Atomic (one IMMEDIATE transaction): the clock check, the nonce insert
   * and the high-water update succeed or fail together, and the primary key
   * makes exactly one caller win a given nonce. If the high-water update
   * fails, the nonce insert is rolled back too.
   *
   * `consumedAt` is the gateway's current time. Returns CLOCK_BEHIND, with
   * nothing written, if it is more than AGENT_CLOCK_ROLLBACK_TOLERANCE_MS
   * behind the persisted high-water mark.
   */
  consume(input: {
    chainId: number;
    agentAddress: string;
    nonce: bigint | string;
    expiresAtMs: number;
    consumedAt: number;
  }): AgentNonceConsumption {
    const parsed = inputSchema.safeParse(input);

    if (!parsed.success) {
      throw new Error("INVALID_NONCE_INPUT");
    }

    const nonce = BigInt(parsed.data.nonce);

    if (nonce < 0n || nonce > UINT256_MAX) {
      throw new Error("INVALID_NONCE_INPUT");
    }

    this.db.exec("BEGIN IMMEDIATE");

    try {
      const clock = this.db.prepare(`
        SELECT high_water_ms AS highWater FROM agent_nonce_clock WHERE id = 1
      `).get() as { highWater: number } | undefined;

      if (
        clock !== undefined &&
        parsed.data.consumedAt < Number(clock.highWater) - AGENT_CLOCK_ROLLBACK_TOLERANCE_MS
      ) {
        this.db.exec("ROLLBACK");
        return "CLOCK_BEHIND";
      }

      // 1. Insert the nonce first.
      const result = this.db.prepare(`
        INSERT OR IGNORE INTO consumed_agent_nonces
          (chain_id, agent_address, nonce, expires_at, consumed_at)
        VALUES (?, ?, ?, ?, ?)
      `).run(
        String(parsed.data.chainId),
        getAddress(parsed.data.agentAddress).toLowerCase(),
        nonce.toString(),
        parsed.data.expiresAtMs,
        parsed.data.consumedAt
      );

      const inserted = Number(result.changes) === 1;

      // 2. Advance the high-water mark only for a NEW nonce, in the same
      //    transaction. A replay (already consumed) never moves the clock.
      if (inserted) {
        this.db.prepare(`
          INSERT INTO agent_nonce_clock (id, high_water_ms) VALUES (1, ?)
          ON CONFLICT(id) DO UPDATE
          SET high_water_ms = MAX(high_water_ms, excluded.high_water_ms)
        `).run(parsed.data.consumedAt);
      }

      this.db.exec("COMMIT");

      return inserted ? "CONSUMED" : "ALREADY_CONSUMED";
    } catch (error) {
      try {
        this.db.exec("ROLLBACK");
      } catch {
        // No open transaction to roll back; surface the original error.
      }

      throw error;
    }
  }

  /** Latest gateway time a request was accepted at, or null if none yet. */
  getClockHighWater(): number | null {
    const row = this.db.prepare(`
      SELECT high_water_ms AS highWater FROM agent_nonce_clock WHERE id = 1
    `).get() as { highWater: number } | undefined;

    return row === undefined ? null : Number(row.highWater);
  }

  /**
   * Deletes rows that can no longer protect a still-valid signature.
   *
   * A row is removed only when its signature expired more than
   * AGENT_NONCE_RETENTION_GRACE_MS before the cutoff, where the cutoff is the
   * EARLIER of `nowMs` and the persisted clock high-water mark.
   *
   * Why this is safe: every later request is accepted only at a gateway time
   * of at least (high-water - AGENT_CLOCK_ROLLBACK_TOLERANCE_MS), and the
   * high-water mark never decreases. A deleted row's signature expired at
   * least GRACE before the high-water mark, and GRACE exceeds the tolerance,
   * so any time at which the gateway would still accept requests is already
   * past that expiry. A pruning clock that is wrong in either direction only
   * deletes less.
   */
  prune(nowMs: number): number {
    if (!Number.isSafeInteger(nowMs) || nowMs < 0) {
      throw new Error("INVALID_PRUNE_TIME");
    }

    const highWater = this.getClockHighWater();

    if (highWater === null) return 0;

    const cutoff = Math.min(nowMs, highWater) - AGENT_NONCE_RETENTION_GRACE_MS;

    if (cutoff < 0) return 0;

    const result = this.db.prepare(`
      DELETE FROM consumed_agent_nonces WHERE expires_at <= ?
    `).run(cutoff);

    return Number(result.changes);
  }

  close(): void {
    this.db.close();
  }
}

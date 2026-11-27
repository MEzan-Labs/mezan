import { DatabaseSync } from "node:sqlite";
import { getAddress } from "ethers";
import { MandateSchema, type ValidatedMandate } from "./mandate-schema.js";

export type RevokeResult =
  | "REVOKED"
  | "ALREADY_REVOKED"
  | "NOT_FOUND_OR_NOT_OWNER";

export class MandateStore {
  private readonly db: DatabaseSync;

  constructor(databasePath: string) {
    this.db = new DatabaseSync(databasePath);

    this.db.exec("PRAGMA busy_timeout = 5000");
    this.db.exec("PRAGMA journal_mode = WAL");

    this.db.exec(`
      CREATE TABLE IF NOT EXISTS mandates (
        id TEXT PRIMARY KEY,
        owner_address TEXT NOT NULL,
        agent_id TEXT NOT NULL,
        mandate_json TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        revoked_at INTEGER
      )
    `);

    // Only allow a one-way revocation transition.
    // Mandate identity and permissions cannot be modified.
    this.db.exec(`
      CREATE TRIGGER IF NOT EXISTS enforce_mandate_immutability
      BEFORE UPDATE ON mandates
      WHEN
        NEW.id IS NOT OLD.id
        OR NEW.owner_address IS NOT OLD.owner_address
        OR NEW.agent_id IS NOT OLD.agent_id
        OR NEW.mandate_json IS NOT OLD.mandate_json
        OR NEW.created_at IS NOT OLD.created_at
        OR OLD.revoked_at IS NOT NULL
        OR NEW.revoked_at IS NULL
      BEGIN
        SELECT RAISE(ABORT, 'MANDATE_IMMUTABLE');
      END
    `);
  }

  create(input: unknown, createdAt: number): ValidatedMandate {
    const parsed = MandateSchema.safeParse(input);

    if (!parsed.success) {
      throw new Error("INVALID_MANDATE");
    }

    if (parsed.data.revoked !== false) {
      throw new Error("NEW_MANDATE_CANNOT_BE_REVOKED");
    }

    if (!Number.isSafeInteger(createdAt) || createdAt < 0) {
      throw new Error("INVALID_CREATED_AT");
    }

    const mandate: ValidatedMandate = {
      ...parsed.data,
      ownerAddress: getAddress(parsed.data.ownerAddress),
      agentAddress: getAddress(parsed.data.agentAddress),
    };

    const statement = this.db.prepare(`
      INSERT INTO mandates (
        id,
        owner_address,
        agent_id,
        mandate_json,
        created_at,
        revoked_at
      )
      VALUES (?, ?, ?, ?, ?, NULL)
    `);

    try {
      statement.run(
        mandate.id,
        mandate.ownerAddress.toLowerCase(),
        mandate.agentId,
        JSON.stringify(mandate),
        createdAt
      );
    } catch {
      throw new Error("MANDATE_CREATE_FAILED");
    }

    return mandate;
  }

  get(mandateId: string): ValidatedMandate | null {
    if (typeof mandateId !== "string" || !mandateId.trim()) {
      throw new Error("INVALID_MANDATE_ID");
    }

    const statement = this.db.prepare(`
      SELECT id, owner_address, agent_id, mandate_json, revoked_at
      FROM mandates
      WHERE id = ?
    `);

    const row = statement.get(mandateId) as
      | {
          id: string;
          owner_address: string;
          agent_id: string;
          mandate_json: string;
          revoked_at: number | null;
        }
      | undefined;

    if (!row) return null;

    let stored: unknown;

    try {
      stored = JSON.parse(row.mandate_json);
    } catch {
      throw new Error("CORRUPT_MANDATE_RECORD");
    }

    const parsed = MandateSchema.safeParse(stored);

    if (!parsed.success) {
      throw new Error("CORRUPT_MANDATE_RECORD");
    }

    const mandate: ValidatedMandate = {
      ...parsed.data,
      revoked: row.revoked_at !== null,
    };

    if (
      mandate.id !== row.id ||
      mandate.agentId !== row.agent_id ||
      mandate.ownerAddress.toLowerCase() !== row.owner_address
    ) {
      throw new Error("CORRUPT_MANDATE_RECORD");
    }

    return mandate;
  }

  getRevocationState(mandateId: string): boolean {
    if (typeof mandateId !== "string" || !mandateId.trim()) {
      throw new Error("INVALID_MANDATE_ID");
    }

    const statement = this.db.prepare(`
      SELECT revoked_at
      FROM mandates
      WHERE id = ?
    `);

    const row = statement.get(mandateId) as
      | { revoked_at: number | null }
      | undefined;

    if (!row) {
      throw new Error("MANDATE_NOT_FOUND");
    }

    return row.revoked_at !== null;
  }

  revoke(
    mandateId: string,
    verifiedOwnerAddress: string,
    revokedAt: number
  ): RevokeResult {
    if (typeof mandateId !== "string" || !mandateId.trim()) {
      throw new Error("INVALID_MANDATE_ID");
    }

    if (!Number.isSafeInteger(revokedAt) || revokedAt < 0) {
      throw new Error("INVALID_REVOKED_AT");
    }

    let ownerAddress: string;

    try {
      ownerAddress = getAddress(verifiedOwnerAddress).toLowerCase();
    } catch {
      throw new Error("INVALID_OWNER_ADDRESS");
    }

    const update = this.db.prepare(`
      UPDATE mandates
      SET revoked_at = ?
      WHERE id = ?
        AND owner_address = ?
        AND revoked_at IS NULL
    `);

    const result = update.run(
      revokedAt,
      mandateId,
      ownerAddress
    );

    if (Number(result.changes) === 1) {
      return "REVOKED";
    }

    const lookup = this.db.prepare(`
      SELECT owner_address, revoked_at
      FROM mandates
      WHERE id = ?
    `);

    const row = lookup.get(mandateId) as
      | { owner_address: string; revoked_at: number | null }
      | undefined;

    if (!row || row.owner_address !== ownerAddress) {
      return "NOT_FOUND_OR_NOT_OWNER";
    }

    if (row.revoked_at !== null) {
      return "ALREADY_REVOKED";
    }

    throw new Error("MANDATE_REVOCATION_FAILED");
  }

  close(): void {
    this.db.close();
  }
}

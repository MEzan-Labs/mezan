import { existsSync, statSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";

import { getAddress } from "ethers";

import {
  MandateSchema,
  type ValidatedMandate,
} from "../mandates/mandate-schema.js";

/**
 * Read-only view of the owner's local mandate store.
 *
 * Why this is not MandateStore: its constructor runs PRAGMA journal_mode = WAL,
 * CREATE TABLE and CREATE TRIGGER, and would create a database that does not
 * exist. Inspecting records must never write anything, so this reader opens the
 * file with { readOnly: true }, runs SELECT statements only, and has no
 * writable fallback. If the file cannot be opened read-only, it fails.
 */

export const DEFAULT_LIST_LIMIT = 100;
export const MAX_LIST_LIMIT = 200;

export type OwnerReadErrorCode =
  | "INVALID_DB_PATH"
  | "DB_NOT_FOUND"
  | "DB_OPEN_FAILED"
  | "DB_NOT_A_MANDATE_STORE"
  | "DB_READ_FAILED"
  | "INVALID_OWNER_ADDRESS"
  | "INVALID_LIMIT";

export class OwnerReadError extends Error {
  readonly code: OwnerReadErrorCode;

  constructor(code: OwnerReadErrorCode) {
    super(code);
    this.name = "OwnerReadError";
    this.code = code;
  }
}

export type LocalRow =
  | {
      ok: true;
      mandate: ValidatedMandate;
      createdAt: number;
      revokedAt: number | null;
    }
  | { ok: false; id: string; error: "CORRUPT_MANDATE_RECORD" };

export interface ListResult {
  rows: LocalRow[];
  /** True when more records exist than were returned. */
  truncated: boolean;
}

export interface MandateReader {
  listByOwner(owner: string, limit?: number): ListResult;
  close(): void;
}

const REQUIRED_COLUMNS = [
  "id",
  "owner_address",
  "agent_id",
  "mandate_json",
  "created_at",
  "revoked_at",
] as const;

function parseRow(raw: Record<string, unknown>): LocalRow {
  const id = typeof raw.id === "string" ? raw.id : "<unreadable>";
  const corrupt: LocalRow = { ok: false, id, error: "CORRUPT_MANDATE_RECORD" };

  const { owner_address, agent_id, mandate_json, created_at, revoked_at } = raw;

  if (
    typeof raw.id !== "string" ||
    typeof owner_address !== "string" ||
    typeof agent_id !== "string" ||
    typeof mandate_json !== "string" ||
    typeof created_at !== "number" ||
    !Number.isSafeInteger(created_at) ||
    !(
      revoked_at === null ||
      (typeof revoked_at === "number" && Number.isSafeInteger(revoked_at))
    )
  ) {
    return corrupt;
  }

  let stored: unknown;

  try {
    stored = JSON.parse(mandate_json);
  } catch {
    return corrupt;
  }

  const parsed = MandateSchema.safeParse(stored);

  if (!parsed.success) {
    return corrupt;
  }

  // Same integrity checks as MandateStore.get(): the JSON must agree with the
  // indexed columns, otherwise the record is not trusted.
  if (
    parsed.data.id !== raw.id ||
    parsed.data.agentId !== agent_id ||
    parsed.data.ownerAddress.toLowerCase() !== owner_address
  ) {
    return corrupt;
  }

  return {
    ok: true,
    mandate: { ...parsed.data, revoked: revoked_at !== null },
    createdAt: created_at,
    revokedAt: revoked_at,
  };
}

export function openMandateReader(dbPath: string): MandateReader {
  if (
    typeof dbPath !== "string" ||
    dbPath.length === 0 ||
    dbPath.length > 1024 ||
    dbPath.includes("\0")
  ) {
    throw new OwnerReadError("INVALID_DB_PATH");
  }

  // Never create a database: a missing path is an error, not an empty store.
  let isFile = false;

  try {
    isFile = existsSync(dbPath) && statSync(dbPath).isFile();
  } catch {
    isFile = false;
  }

  if (!isFile) {
    throw new OwnerReadError("DB_NOT_FOUND");
  }

  let db: DatabaseSync;

  try {
    db = new DatabaseSync(dbPath, { readOnly: true });
  } catch {
    throw new OwnerReadError("DB_OPEN_FAILED");
  }

  try {
    // A connection setting only; it changes nothing in the file.
    db.exec("PRAGMA busy_timeout = 5000");

    const columns = db.prepare("PRAGMA table_info(mandates)").all() as Array<{
      name?: unknown;
    }>;
    const names = new Set(columns.map((column) => column.name));

    if (!REQUIRED_COLUMNS.every((column) => names.has(column))) {
      throw new OwnerReadError("DB_NOT_A_MANDATE_STORE");
    }
  } catch (error) {
    try {
      db.close();
    } catch {
      // Best effort.
    }

    if (error instanceof OwnerReadError) {
      throw error;
    }

    throw new OwnerReadError("DB_READ_FAILED");
  }

  let closed = false;

  return {
    listByOwner(owner: string, limit: number = DEFAULT_LIST_LIMIT): ListResult {
      let ownerLower: string;

      try {
        ownerLower = getAddress(owner).toLowerCase();
      } catch {
        throw new OwnerReadError("INVALID_OWNER_ADDRESS");
      }

      if (
        !Number.isSafeInteger(limit) ||
        limit < 1 ||
        limit > MAX_LIST_LIMIT
      ) {
        throw new OwnerReadError("INVALID_LIMIT");
      }

      if (closed) {
        throw new OwnerReadError("DB_READ_FAILED");
      }

      let raw: Array<Record<string, unknown>>;

      try {
        // limit + 1: the extra row is the only reliable way to know that
        // more records exist.
        raw = db
          .prepare(
            `SELECT id, owner_address, agent_id, mandate_json, created_at, revoked_at
             FROM mandates
             WHERE owner_address = ?
             ORDER BY created_at DESC, id ASC
             LIMIT ?`
          )
          .all(ownerLower, limit + 1) as Array<Record<string, unknown>>;
      } catch {
        throw new OwnerReadError("DB_READ_FAILED");
      }

      const truncated = raw.length > limit;

      return {
        rows: raw.slice(0, limit).map(parseRow),
        truncated,
      };
    },

    close(): void {
      if (closed) return;
      closed = true;

      try {
        db.close();
      } catch {
        // Best effort.
      }
    },
  };
}

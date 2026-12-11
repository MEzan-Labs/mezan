import { createHash } from "node:crypto";
import {
  chmodSync,
  copyFileSync,
  existsSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";

import { getAddress } from "ethers";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { MandateStore } from "../src/mandates/mandate-store.js";
import {
  OwnerReadError,
  openMandateReader,
} from "../src/owner/mandate-reader.js";

// Real node:sqlite files, created with the real MandateStore (so they are in
// WAL mode like production). No network.

const OWNER = "0xabcdefabcdefabcdefabcdefabcdefabcdefabcd";
const OTHER_OWNER = "0x1111111111111111111111111111111111111111";
const AGENT = "0x2222222222222222222222222222222222222222";
const FAR_FUTURE = 4_102_444_800_000;

function mandate(id: string, ownerAddress = OWNER) {
  return {
    id,
    ownerAddress,
    agentAddress: AGENT,
    agentId: `agent-${id}`,
    allowedActions: ["demo.notes.read"],
    deniedActions: [],
    allowedResources: ["demo:customer-notes"],
    requiresApprovalActions: [],
    expiresAt: FAR_FUTURE,
    revoked: false,
  };
}

function fileHash(path: string): string | null {
  return existsSync(path)
    ? createHash("sha256").update(readFileSync(path)).digest("hex")
    : null;
}

function codeOf(fn: () => unknown): string {
  try {
    fn();
  } catch (error) {
    return error instanceof OwnerReadError ? error.code : `OTHER:${String(error)}`;
  }

  return "NO_ERROR";
}

let dir: string;
let dbPath: string;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "mezan-reader-"));
  dbPath = join(dir, "mandates.db");
});

afterEach(() => {
  try {
    chmodSync(dir, 0o755);
  } catch {
    // Already gone.
  }

  rmSync(dir, { recursive: true, force: true });
});

describe("read-only mandate reader", () => {
  it("fails on a missing path and creates nothing", () => {
    expect(codeOf(() => openMandateReader(join(dir, "missing.db")))).toBe("DB_NOT_FOUND");
    expect(readdirSync(dir)).toHaveLength(0);
  });

  it("rejects an invalid path", () => {
    expect(codeOf(() => openMandateReader(""))).toBe("INVALID_DB_PATH");
    expect(codeOf(() => openMandateReader("a\0b"))).toBe("INVALID_DB_PATH");
    expect(codeOf(() => openMandateReader(dir))).toBe("DB_NOT_FOUND");
  });

  it("rejects a valid SQLite file that is not a mandate store", () => {
    const other = new DatabaseSync(dbPath);
    other.exec("CREATE TABLE something_else (a TEXT)");
    other.close();

    expect(codeOf(() => openMandateReader(dbPath))).toBe("DB_NOT_A_MANDATE_STORE");
  });

  it("rejects a file that is not a database at all", () => {
    writeFileSync(dbPath, "this is not a sqlite file at all, just text".repeat(20));

    expect(["DB_READ_FAILED", "DB_OPEN_FAILED"]).toContain(
      codeOf(() => openMandateReader(dbPath))
    );
  });

  it("lists only the requested owner, newest first, and finds a checksummed address", () => {
    const store = new MandateStore(dbPath);
    store.create(mandate("m-1"), 1000);
    store.create(mandate("m-2"), 2000);
    store.create(mandate("m-other", OTHER_OWNER), 1500);
    store.close();

    const reader = openMandateReader(dbPath);

    try {
      const result = reader.listByOwner(getAddress(OWNER));
      const ids = result.rows.map((row) => (row.ok ? row.mandate.id : row.id));

      expect(ids).toEqual(["m-2", "m-1"]);
      expect(result.truncated).toBe(false);
      expect(reader.listByOwner(OTHER_OWNER).rows).toHaveLength(1);
      expect(reader.listByOwner("0x3333333333333333333333333333333333333333").rows).toHaveLength(0);
    } finally {
      reader.close();
    }
  });

  it("validates the owner address and the limit", () => {
    const store = new MandateStore(dbPath);
    store.close();
    const reader = openMandateReader(dbPath);

    try {
      expect(codeOf(() => reader.listByOwner("nope"))).toBe("INVALID_OWNER_ADDRESS");
      expect(codeOf(() => reader.listByOwner(OWNER, 0))).toBe("INVALID_LIMIT");
      expect(codeOf(() => reader.listByOwner(OWNER, 201))).toBe("INVALID_LIMIT");
      expect(codeOf(() => reader.listByOwner(OWNER, 1.5))).toBe("INVALID_LIMIT");
    } finally {
      reader.close();
    }
  });

  it("reports truncation by fetching limit + 1 rows", () => {
    const store = new MandateStore(dbPath);
    store.create(mandate("m-1"), 1000);
    store.create(mandate("m-2"), 2000);
    store.create(mandate("m-3"), 3000);
    store.close();

    const reader = openMandateReader(dbPath);

    try {
      const two = reader.listByOwner(OWNER, 2);
      expect(two.rows).toHaveLength(2);
      expect(two.truncated).toBe(true);

      const three = reader.listByOwner(OWNER, 3);
      expect(three.rows).toHaveLength(3);
      expect(three.truncated).toBe(false);
    } finally {
      reader.close();
    }
  });

  it("overlays the local revocation state like the gateway does", () => {
    const store = new MandateStore(dbPath);
    store.create(mandate("m-1"), 1000);
    expect(store.revoke("m-1", OWNER, 5000)).toBe("REVOKED");
    store.close();

    const reader = openMandateReader(dbPath);

    try {
      const row = reader.listByOwner(OWNER).rows[0];
      expect(row?.ok).toBe(true);

      if (row?.ok) {
        expect(row.mandate.revoked).toBe(true);
        expect(row.revokedAt).toBe(5000);
      }
    } finally {
      reader.close();
    }
  });

  it("reports corrupt records instead of omitting them", () => {
    const store = new MandateStore(dbPath);
    store.create(mandate("m-good"), 1000);
    store.close();

    const raw = new DatabaseSync(dbPath);
    const insert = raw.prepare(
      "INSERT INTO mandates (id, owner_address, agent_id, mandate_json, created_at, revoked_at) VALUES (?, ?, ?, ?, ?, NULL)"
    );
    insert.run("m-badjson", OWNER, "x", "{not json", 2000);
    insert.run(
      "m-wrongcolumn",
      OWNER,
      "different-agent",
      JSON.stringify(mandate("m-wrongcolumn")),
      3000
    );
    insert.run(
      "m-wrongowner",
      OWNER,
      "agent-m-wrongowner",
      JSON.stringify(mandate("m-wrongowner", OTHER_OWNER)),
      4000
    );
    raw.close();

    const reader = openMandateReader(dbPath);

    try {
      const rows = reader.listByOwner(OWNER).rows;

      expect(rows).toHaveLength(4);
      expect(rows.filter((row) => row.ok)).toHaveLength(1);
      expect(
        rows
          .filter((row) => !row.ok)
          .map((row) => (row.ok ? "" : `${row.id}:${row.error}`))
          .sort()
      ).toEqual([
        "m-badjson:CORRUPT_MANDATE_RECORD",
        "m-wrongcolumn:CORRUPT_MANDATE_RECORD",
        "m-wrongowner:CORRUPT_MANDATE_RECORD",
      ]);
    } finally {
      reader.close();
    }
  });
});

describe("read-only guarantees and WAL behaviour", () => {
  it("does not change the database bytes or WAL contents, and keeps WAL mode", () => {
    const store = new MandateStore(dbPath);
    store.create(mandate("m-1"), 1000);
    store.create(mandate("m-2"), 2000);

    // The store is still open: committed rows may live in the -wal file.
    const before = { db: fileHash(dbPath), wal: fileHash(`${dbPath}-wal`) };

    const reader = openMandateReader(dbPath);
    const result = reader.listByOwner(OWNER);
    reader.close();

    const after = { db: fileHash(dbPath), wal: fileHash(`${dbPath}-wal`) };

    expect(result.rows).toHaveLength(2);
    expect(after.db).toBe(before.db);
    expect(after.wal).toBe(before.wal);

    const probe = new DatabaseSync(dbPath);
    const mode = probe.prepare("PRAGMA journal_mode").get() as { journal_mode: string };
    probe.close();
    store.close();

    expect(mode.journal_mode).toBe("wal");
  });

  it("exposes no write method", () => {
    const store = new MandateStore(dbPath);
    store.close();
    const reader = openMandateReader(dbPath);

    try {
      expect(Object.keys(reader).sort()).toEqual(["close", "listByOwner"]);
    } finally {
      reader.close();
    }
  });

  it("lists correctly while the original store is still open", () => {
    const store = new MandateStore(dbPath);
    store.create(mandate("m-1"), 1000);

    const reader = openMandateReader(dbPath);

    try {
      expect(reader.listByOwner(OWNER).rows).toHaveLength(1);
    } finally {
      reader.close();
      store.close();
    }
  });

  it("lists correctly after the original store has closed", () => {
    const store = new MandateStore(dbPath);
    store.create(mandate("m-1"), 1000);
    store.close();

    const reader = openMandateReader(dbPath);

    try {
      expect(reader.listByOwner(OWNER).rows).toHaveLength(1);
    } finally {
      reader.close();
    }
  });

  it("fails cleanly, never writes, when the folder is read-only and sidecars are gone", () => {
    if (typeof process.getuid === "function" && process.getuid() === 0) {
      return; // chmod does not restrict root
    }

    const store = new MandateStore(dbPath);
    store.create(mandate("m-1"), 1000);
    store.close();

    for (const suffix of ["-wal", "-shm"]) {
      rmSync(`${dbPath}${suffix}`, { force: true });
    }

    const before = fileHash(dbPath);
    chmodSync(dir, 0o555);

    let outcome: string;

    try {
      const reader = openMandateReader(dbPath);

      try {
        outcome = `ROWS:${reader.listByOwner(OWNER).rows.length}`;
      } finally {
        reader.close();
      }
    } catch (error) {
      outcome = error instanceof OwnerReadError ? error.code : `OTHER:${String(error)}`;
    } finally {
      chmodSync(dir, 0o755);
    }

    // SQLite may legitimately read it, or it may refuse. Both are acceptable;
    // a crash, a hang, a write or a partial read is not.
    expect(["ROWS:1", "DB_OPEN_FAILED", "DB_READ_FAILED"]).toContain(outcome);
    expect(fileHash(dbPath)).toBe(before);
  });

  it("gives a clean error, or the exact rows, when the table itself lives in a damaged WAL", () => {
    const store = new MandateStore(dbPath);
    store.create(mandate("m-1"), 1000);
    store.create(mandate("m-2"), 2000);

    // Snapshot the files while the store is open, so committed rows are in the
    // -wal file, then damage the copy's WAL.
    const copyDir = mkdtempSync(join(tmpdir(), "mezan-reader-wal-"));
    const copyDb = join(copyDir, "mandates.db");

    try {
      copyFileSync(dbPath, copyDb);

      if (existsSync(`${dbPath}-wal`)) {
        const wal = readFileSync(`${dbPath}-wal`);

        for (let i = 40; i < wal.length; i += 7) {
          wal[i] = (wal[i] ?? 0) ^ 0xff;
        }

        writeFileSync(`${copyDb}-wal`, wal);
      }

      const dbBefore = fileHash(copyDb);
      const walBefore = fileHash(`${copyDb}-wal`);
      let outcome: string;

      try {
        const reader = openMandateReader(copyDb);

        try {
          const ids = reader
            .listByOwner(OWNER)
            .rows.map((row) => (row.ok ? row.mandate.id : row.id))
            .sort();
          outcome = `ROWS:${ids.join(",")}`;
        } finally {
          reader.close();
        }
      } catch (error) {
        outcome = error instanceof OwnerReadError ? error.code : `OTHER:${String(error)}`;
      }

      // Here the table definition and every row live in the damaged -wal, so
      // the main file has no mandates table: accepted outcomes are a clean
      // error or exactly the committed records. (When some rows ARE in the
      // main file, SQLite cannot tell and a shorter list is possible: see the
      // KNOWN LIMITATION test below. The CLI output says so.)
      expect([
        "ROWS:m-1,m-2",
        "DB_OPEN_FAILED",
        "DB_READ_FAILED",
        "DB_NOT_A_MANDATE_STORE",
      ]).toContain(outcome);

      // Whatever the outcome, the reader changed neither file's contents.
      expect(fileHash(copyDb)).toBe(dbBefore);
      expect(fileHash(`${copyDb}-wal`)).toBe(walBefore);
    } finally {
      store.close();
      rmSync(copyDir, { recursive: true, force: true });
    }
  });

  it("KNOWN LIMITATION: SQLite itself silently drops damaged WAL frames; the reader cannot detect it and changes nothing", () => {
    // Rows 2 and 3 exist only in the -wal file. SQLite treats frames that fail
    // their checksum as the end of the log and reports NO error, so a damaged
    // -wal can shorten the list without any signal the reader could detect.
    // This test documents that limit and checks what the reader still
    // guarantees: it never returns a record that was not committed, it never
    // writes, and it never crashes.
    let store = new MandateStore(dbPath);
    store.create(mandate("m-1"), 1000);
    store.close(); // m-1 is now in the main file

    store = new MandateStore(dbPath);
    store.create(mandate("m-2"), 2000);
    store.create(mandate("m-3"), 3000);

    const copyDir = mkdtempSync(join(tmpdir(), "mezan-reader-wal2-"));
    const copyDb = join(copyDir, "mandates.db");

    try {
      copyFileSync(dbPath, copyDb);
      const wal = readFileSync(`${dbPath}-wal`);

      for (let i = 40; i < wal.length; i += 7) {
        wal[i] = (wal[i] ?? 0) ^ 0xff;
      }

      writeFileSync(`${copyDb}-wal`, wal);

      const dbBefore = fileHash(copyDb);
      const walBefore = fileHash(`${copyDb}-wal`);
      const reader = openMandateReader(copyDb);
      let ids: string[];

      try {
        ids = reader
          .listByOwner(OWNER)
          .rows.map((row) => (row.ok ? row.mandate.id : row.id));
      } finally {
        reader.close();
      }

      // Only committed ids, in any prefix: never an invented record.
      for (const id of ids) {
        expect(["m-1", "m-2", "m-3"]).toContain(id);
      }

      expect(fileHash(copyDb)).toBe(dbBefore);
      expect(fileHash(`${copyDb}-wal`)).toBe(walBefore);
    } finally {
      store.close();
      rmSync(copyDir, { recursive: true, force: true });
    }
  });
});

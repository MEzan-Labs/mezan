import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";

import { describe, expect, it } from "vitest";

import {
  AGENT_CLOCK_ROLLBACK_TOLERANCE_MS,
  AGENT_NONCE_RETENTION_GRACE_MS,
  AgentNonceStore,
} from "../src/identity/agent-nonce-store.js";

const GRACE = AGENT_NONCE_RETENTION_GRACE_MS;
const TOL = AGENT_CLOCK_ROLLBACK_TOLERANCE_MS;

const agent = "0x5b38da6a701c568545dcfcb03fcb875f56beddc4";

function withDatabase(run: (path: string) => void): void {
  const directory = mkdtempSync(join(tmpdir(), "harbor-agent-nonce-"));

  try {
    run(join(directory, "test.db"));
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

/** Counts stored nonce rows through an independent connection. */
function rowCount(path: string): number {
  const db = new DatabaseSync(path);

  try {
    const row = db.prepare("SELECT COUNT(*) AS n FROM consumed_agent_nonces").get() as {
      n: number;
    };

    return Number(row.n);
  } finally {
    db.close();
  }
}

const entry = (overrides: Record<string, unknown> = {}) => ({
  chainId: 31337,
  agentAddress: agent,
  nonce: 1n,
  expiresAtMs: 10_000,
  consumedAt: 1_000,
  ...overrides,
});

describe("AgentNonceStore", () => {
  it("consumes a nonce once", () => {
    withDatabase((path) => {
      const store = new AgentNonceStore(path);

      expect(store.consume(entry())).toBe("CONSUMED");
      expect(store.consume(entry())).toBe("ALREADY_CONSUMED");

      store.close();
    });
  });

  it("treats address case as the same agent", () => {
    withDatabase((path) => {
      const store = new AgentNonceStore(path);

      expect(store.consume(entry())).toBe("CONSUMED");
      expect(store.consume(entry({ agentAddress: agent.toUpperCase().replace("0X", "0x") })))
        .toBe("ALREADY_CONSUMED");

      store.close();
    });
  });

  it("separates nonces by agent and by chain", () => {
    withDatabase((path) => {
      const store = new AgentNonceStore(path);

      expect(store.consume(entry())).toBe("CONSUMED");
      expect(store.consume(entry({
        agentAddress: "0x0000000000000000000000000000000000000002",
      }))).toBe("CONSUMED");
      expect(store.consume(entry({ chainId: 400 }))).toBe("CONSUMED");

      store.close();
    });
  });

  it("persists across reopening", () => {
    withDatabase((path) => {
      const first = new AgentNonceStore(path);
      expect(first.consume(entry({ nonce: 7n }))).toBe("CONSUMED");
      first.close();

      const second = new AgentNonceStore(path);
      expect(second.consume(entry({ nonce: 7n }))).toBe("ALREADY_CONSUMED");
      second.close();
    });
  });

  it("allows exactly one winner across two connections (sequential)", () => {
    withDatabase((path) => {
      const first = new AgentNonceStore(path);
      const second = new AgentNonceStore(path);

      const results = [
        first.consume(entry({ nonce: 12n })),
        second.consume(entry({ nonce: 12n })),
      ];

      expect(results.sort()).toEqual(["ALREADY_CONSUMED", "CONSUMED"]);

      first.close();
      second.close();
    });
  });

  it("rejects invalid input", () => {
    withDatabase((path) => {
      const store = new AgentNonceStore(path);

      for (const bad of [
        { nonce: -1n },
        { agentAddress: "invalid" },
        { chainId: 0 },
        { expiresAtMs: -1 },
        { consumedAt: 1.5 },
        { nonce: (1n << 256n) },
        { extra: true },
      ]) {
        expect(() => store.consume(entry(bad))).toThrow("INVALID_NONCE_INPUT");
      }

      store.close();
    });
  });

  describe("clock high-water", () => {
    it("keeps the retention grace strictly larger than the rollback tolerance", () => {
      // This margin is what makes pruned rows unreplayable after a rollback.
      expect(AGENT_NONCE_RETENTION_GRACE_MS).toBeGreaterThan(AGENT_CLOCK_ROLLBACK_TOLERANCE_MS);
    });

    it("starts empty and only moves forward", () => {
      withDatabase((path) => {
        const store = new AgentNonceStore(path);

        expect(store.getClockHighWater()).toBeNull();

        store.consume(entry({ nonce: 1n, consumedAt: 1_000_000 }));
        expect(store.getClockHighWater()).toBe(1_000_000);

        // Slightly behind (within tolerance) is accepted but never lowers it.
        expect(store.consume(entry({ nonce: 2n, consumedAt: 1_000_000 - TOL })))
          .toBe("CONSUMED");
        expect(store.getClockHighWater()).toBe(1_000_000);

        store.consume(entry({ nonce: 3n, consumedAt: 1_500_000 }));
        expect(store.getClockHighWater()).toBe(1_500_000);

        store.close();
      });
    });

    it("fails closed beyond the tolerance and writes nothing", () => {
      withDatabase((path) => {
        const store = new AgentNonceStore(path);

        store.consume(entry({ nonce: 1n, consumedAt: 1_000_000 }));

        expect(store.consume(entry({ nonce: 9n, consumedAt: 1_000_000 - TOL - 1 })))
          .toBe("CLOCK_BEHIND");
        expect(store.getClockHighWater()).toBe(1_000_000);
        expect(rowCount(path)).toBe(1);

        // The refused nonce was not consumed: it works once the clock is sane.
        expect(store.consume(entry({ nonce: 9n, consumedAt: 1_000_001 })))
          .toBe("CONSUMED");

        store.close();
      });
    });

    it("refuses a replay with CLOCK_BEHIND when the clock is rolled back", () => {
      withDatabase((path) => {
        const store = new AgentNonceStore(path);

        store.consume(entry({ nonce: 1n, expiresAtMs: 1_030_000, consumedAt: 1_000_000 }));
        store.consume(entry({ nonce: 2n, expiresAtMs: 2_030_000, consumedAt: 2_000_000 }));

        expect(store.consume(entry({
          nonce: 1n,
          expiresAtMs: 1_030_000,
          consumedAt: 1_010_000,
        }))).toBe("CLOCK_BEHIND");

        store.close();
      });
    });

    it("does not advance the high-water mark for an already-consumed nonce", () => {
      withDatabase((path) => {
        const store = new AgentNonceStore(path);

        store.consume(entry({ nonce: 1n, consumedAt: 1_000_000 }));

        expect(store.consume(entry({ nonce: 1n, consumedAt: 1_050_000 })))
          .toBe("ALREADY_CONSUMED");
        expect(store.getClockHighWater()).toBe(1_000_000);

        store.close();
      });
    });

    it("rolls the nonce insert back if the high-water update fails (one transaction)", () => {
      withDatabase((path) => {
        const store = new AgentNonceStore(path);

        store.consume(entry({ nonce: 1n, consumedAt: 1_000_000 }));

        // Make every write to the clock table fail, from another connection.
        const saboteur = new DatabaseSync(path);
        saboteur.exec(`
          CREATE TRIGGER sabotage_clock BEFORE INSERT ON agent_nonce_clock
          BEGIN SELECT RAISE(ABORT, 'sabotaged'); END
        `);

        expect(() => store.consume(entry({ nonce: 2n, consumedAt: 1_100_000 })))
          .toThrow("sabotaged");

        // Neither the nonce nor the clock moved.
        expect(rowCount(path)).toBe(1);
        expect(store.getClockHighWater()).toBe(1_000_000);

        saboteur.exec("DROP TRIGGER sabotage_clock");
        saboteur.close();

        // The insert really was rolled back: the same nonce is still free.
        expect(store.consume(entry({ nonce: 2n, consumedAt: 1_100_000 }))).toBe("CONSUMED");
        expect(rowCount(path)).toBe(2);

        store.close();
      });
    });

    it("persists the high-water mark across reopening", () => {
      withDatabase((path) => {
        const first = new AgentNonceStore(path);
        first.consume(entry({ nonce: 1n, consumedAt: 5_000_000 }));
        first.close();

        const second = new AgentNonceStore(path);

        expect(second.getClockHighWater()).toBe(5_000_000);
        expect(second.consume(entry({ nonce: 2n, consumedAt: 5_000_000 - TOL - 1 })))
          .toBe("CLOCK_BEHIND");

        second.close();
      });
    });

    it("is shared by independent connections to the same database", () => {
      withDatabase((path) => {
        const first = new AgentNonceStore(path);
        const second = new AgentNonceStore(path);

        first.consume(entry({ nonce: 1n, consumedAt: 5_000_000 }));

        expect(second.consume(entry({ nonce: 2n, consumedAt: 5_000_000 - TOL - 1 })))
          .toBe("CLOCK_BEHIND");

        first.close();
        second.close();
      });
    });

    it("seeds the high-water mark from existing rows in an older database", () => {
      withDatabase((path) => {
        const legacy = new DatabaseSync(path);

        legacy.exec(`
          CREATE TABLE consumed_agent_nonces (
            chain_id TEXT NOT NULL,
            agent_address TEXT NOT NULL,
            nonce TEXT NOT NULL,
            expires_at INTEGER NOT NULL,
            consumed_at INTEGER NOT NULL,
            PRIMARY KEY (chain_id, agent_address, nonce)
          )
        `);
        legacy.exec(`
          INSERT INTO consumed_agent_nonces VALUES ('31337', '${agent}', '1', 5030000, 5000000)
        `);
        legacy.close();

        const store = new AgentNonceStore(path);

        expect(store.getClockHighWater()).toBe(5_000_000);
        expect(store.consume(entry({ nonce: 2n, consumedAt: 4_000_000 }))).toBe("CLOCK_BEHIND");

        store.close();
      });
    });

    it("does not move the high-water mark when input is invalid", () => {
      withDatabase((path) => {
        const store = new AgentNonceStore(path);

        expect(() => store.consume(entry({ agentAddress: "invalid", consumedAt: 9_000_000 })))
          .toThrow("INVALID_NONCE_INPUT");
        expect(store.getClockHighWater()).toBeNull();

        store.close();
      });
    });
  });

  describe("pruning", () => {
    // With the high-water mark at HW, the cutoff is HW - GRACE, so a row is
    // deleted exactly when expires_at <= HW - GRACE.
    const HW = 1_300_000;
    const CUTOFF = HW - GRACE; // 1_000_000

    it("deletes rows at or before the cutoff and keeps later ones", () => {
      withDatabase((path) => {
        const store = new AgentNonceStore(path);

        store.consume(entry({ nonce: 1n, expiresAtMs: CUTOFF - 1, consumedAt: HW }));
        store.consume(entry({ nonce: 2n, expiresAtMs: CUTOFF, consumedAt: HW }));
        store.consume(entry({ nonce: 3n, expiresAtMs: CUTOFF + 1, consumedAt: HW }));
        expect(rowCount(path)).toBe(3);

        expect(store.prune(HW)).toBe(2);
        expect(rowCount(path)).toBe(1);

        // The survivor still blocks replay; the deleted ones no longer do.
        expect(store.consume(entry({ nonce: 3n, expiresAtMs: CUTOFF + 1, consumedAt: HW })))
          .toBe("ALREADY_CONSUMED");

        store.close();
      });
    });

    it("keeps unexpired nonces protected against replay", () => {
      withDatabase((path) => {
        const store = new AgentNonceStore(path);

        store.consume(entry({ nonce: 1n, expiresAtMs: HW + 30_000, consumedAt: HW }));

        expect(store.prune(HW)).toBe(0);
        expect(store.consume(entry({ nonce: 1n, expiresAtMs: HW + 30_000, consumedAt: HW })))
          .toBe("ALREADY_CONSUMED");

        store.close();
      });
    });

    it("never prunes more because the pruning clock is ahead", () => {
      withDatabase((path) => {
        const store = new AgentNonceStore(path);

        store.consume(entry({ nonce: 1n, expiresAtMs: CUTOFF + 1, consumedAt: HW }));

        // A wildly wrong future clock must not purge live replay protection.
        expect(store.prune(Number.MAX_SAFE_INTEGER)).toBe(0);
        expect(rowCount(path)).toBe(1);

        store.close();
      });
    });

    it("never prunes more because the pruning clock is behind", () => {
      withDatabase((path) => {
        const store = new AgentNonceStore(path);

        store.consume(entry({ nonce: 1n, expiresAtMs: CUTOFF, consumedAt: HW }));

        // Earlier pruning clock: cutoff = (HW - 100_000) - GRACE < row expiry.
        expect(store.prune(HW - 100_000)).toBe(0);
        expect(rowCount(path)).toBe(1);

        store.close();
      });
    });

    it("stays safe after pruning: a rolled-back clock cannot revive a pruned signature", () => {
      withDatabase((path) => {
        const store = new AgentNonceStore(path);

        // Nonce 1 is valid until 1_030_000; the gateway later serves at 2_000_000.
        store.consume(entry({ nonce: 1n, expiresAtMs: 1_030_000, consumedAt: 1_000_000 }));
        store.consume(entry({ nonce: 2n, expiresAtMs: 2_030_000, consumedAt: 2_000_000 }));

        expect(store.prune(2_000_000)).toBe(1); // nonce 1 is gone
        expect(rowCount(path)).toBe(1);

        // Rolled back into nonce 1's validity window: refused outright.
        expect(store.consume(entry({
          nonce: 1n,
          expiresAtMs: 1_030_000,
          consumedAt: 1_020_000,
        }))).toBe("CLOCK_BEHIND");

        // The earliest time the gateway will still accept anything is already
        // past nonce 1's expiry, so the pruned row is no longer needed.
        expect(2_000_000 - TOL).toBeGreaterThan(1_030_000);

        store.close();
      });
    });

    it("returns 0 on an empty table or when the cutoff would be negative", () => {
      withDatabase((path) => {
        const store = new AgentNonceStore(path);

        expect(store.prune(10_000_000)).toBe(0);

        store.consume(entry({ nonce: 1n, expiresAtMs: 5_000, consumedAt: 1_000 }));
        expect(store.prune(10_000_000)).toBe(0); // 1_000 - GRACE < 0

        store.close();
      });
    });

    it("rejects an invalid prune time", () => {
      withDatabase((path) => {
        const store = new AgentNonceStore(path);

        expect(() => store.prune(-1)).toThrow("INVALID_PRUNE_TIME");
        expect(() => store.prune(1.5)).toThrow("INVALID_PRUNE_TIME");

        store.close();
      });
    });
  });

  describe("concurrent consumption (separate OS processes)", () => {
    const ROOT = join(import.meta.dirname, "..");
    const STORE_FILE = join(ROOT, "src", "identity", "agent-nonce-store.ts");
    const WORKERS = 8;

    // The workers load the TypeScript store through the repository's `tsx`
    // dev dependency. Without it they cannot start, so the test is skipped
    // rather than reported as a false failure.
    const canRun = existsSync(join(ROOT, "node_modules", "tsx"));
    const concurrent = canRun ? it : it.skip;

    const WORKER_SOURCE = `
      import { existsSync, writeFileSync } from "node:fs";
      import { pathToFileURL } from "node:url";

      const [storeFile, dbPath, dir, index, mode] = process.argv.slice(2);
      const { AgentNonceStore } = await import(pathToFileURL(storeFile).href);
      const i = Number(index);
      const store = new AgentNonceStore(dbPath);

      writeFileSync(dir + "/ready-" + i, "1");

      // Barrier: every worker is open and waiting before any of them consumes.
      const pause = new Int32Array(new SharedArrayBuffer(4));
      const deadline = Date.now() + 60000;
      while (!existsSync(dir + "/go")) {
        if (Date.now() > deadline) { console.log(JSON.stringify({ error: "GO_TIMEOUT" })); process.exit(1); }
        Atomics.wait(pause, 0, 0, 1);
      }

      const consumedAt = 1000000 + i * 1000;

      try {
        const result = store.consume({
          chainId: 31337,
          agentAddress: "${agent}",
          nonce: mode === "same" ? 1n : BigInt(i + 1),
          expiresAtMs: 2000000,
          consumedAt,
        });
        console.log(JSON.stringify({ result, consumedAt }));
      } catch (error) {
        console.log(JSON.stringify({ error: String(error && error.message) }));
      }

      store.close();
    `;

    type WorkerOutput = { result?: string; consumedAt?: number; error?: string };

    async function race(mode: "same" | "distinct", path: string, dir: string) {
      const script = join(dir, "worker.mjs");
      writeFileSync(script, WORKER_SOURCE);

      const children = Array.from({ length: WORKERS }, (_unused, index) => {
        const child = spawn(
          process.execPath,
          ["--import", "tsx", script, STORE_FILE, path, dir, String(index), mode],
          { cwd: ROOT, stdio: ["ignore", "pipe", "pipe"] }
        );

        let stdout = "";
        let stderr = "";
        child.stdout.on("data", (chunk) => { stdout += String(chunk); });
        child.stderr.on("data", (chunk) => { stderr += String(chunk); });

        const done = new Promise<{ code: number | null; stdout: string; stderr: string }>(
          (resolve) => child.on("close", (code) => resolve({ code, stdout, stderr }))
        );

        return { child, done };
      });

      // Wait until every worker has opened the database.
      const waitUntil = Date.now() + 60_000;

      while (
        !Array.from({ length: WORKERS }, (_u, i) => existsSync(join(dir, `ready-${i}`))).every(Boolean)
      ) {
        if (children.some(({ child }) => child.exitCode !== null)) {
          const finished = await Promise.all(children.map(({ done }) => done));
          throw new Error(`worker exited before the race: ${JSON.stringify(finished)}`);
        }

        if (Date.now() > waitUntil) {
          children.forEach(({ child }) => child.kill());
          throw new Error("workers did not become ready in time");
        }

        await new Promise((resolve) => setTimeout(resolve, 25));
      }

      writeFileSync(join(dir, "go"), "1");

      const finished = await Promise.all(children.map(({ done }) => done));

      return finished.map((entryResult) => {
        expect(entryResult.code).toBe(0);

        const line = entryResult.stdout.trim().split("\n").pop() ?? "";

        return JSON.parse(line) as WorkerOutput;
      });
    }

    concurrent("lets exactly one of several racing processes consume the same nonce", { timeout: 120_000 }, async () => {
      const dir = mkdtempSync(join(tmpdir(), "harbor-agent-race-"));

      try {
        const path = join(dir, "race.db");

        // Create the schema (and switch to WAL) before the race starts.
        new AgentNonceStore(path).close();

        const outputs = await race("same", path, dir);

        expect(outputs.filter((o) => o.error !== undefined)).toEqual([]);

        const winners = outputs.filter((o) => o.result === "CONSUMED");
        const losers = outputs.filter((o) => o.result === "ALREADY_CONSUMED");

        expect(winners).toHaveLength(1);
        expect(losers).toHaveLength(WORKERS - 1);
        expect(rowCount(path)).toBe(1);

        // Only the winner's insert may advance the clock, even though the
        // losers presented later timestamps.
        const store = new AgentNonceStore(path);
        expect(store.getClockHighWater()).toBe(winners[0]?.consumedAt);
        store.close();
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    });

    concurrent("consumes distinct nonces from racing processes and keeps the maximum high-water mark", { timeout: 120_000 }, async () => {
      const dir = mkdtempSync(join(tmpdir(), "harbor-agent-race-"));

      try {
        const path = join(dir, "race.db");

        new AgentNonceStore(path).close();

        const outputs = await race("distinct", path, dir);

        expect(outputs.filter((o) => o.error !== undefined)).toEqual([]);
        expect(outputs.every((o) => o.result === "CONSUMED")).toBe(true);
        expect(rowCount(path)).toBe(WORKERS);

        const store = new AgentNonceStore(path);
        expect(store.getClockHighWater()).toBe(1_000_000 + (WORKERS - 1) * 1_000);
        store.close();
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    });
  });
});

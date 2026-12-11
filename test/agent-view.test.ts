import { describe, expect, it } from "vitest";

import type { MandateStatus } from "../src/gateway/mandate-status.js";
import { computeMandateHash } from "../src/mandates/lifecycle-authorization.js";
import type { ValidatedMandate } from "../src/mandates/mandate-schema.js";
import {
  VIEW_SCOPE,
  buildAgentView,
  type AgentViewResult,
  type MandateView,
} from "../src/owner/agent-view.js";
import type { LocalRow } from "../src/owner/mandate-reader.js";

// Pure logic: the chain reader is injected, no network, no database.

const OWNER = "0x1111111111111111111111111111111111111111";
const AGENT = "0x2222222222222222222222222222222222222222";
const NOW = 1_800_000_000_000;

function okRow(id: string, revoked = false): LocalRow {
  const mandate: ValidatedMandate = {
    id,
    ownerAddress: OWNER,
    agentAddress: AGENT,
    agentId: `agent-${id}`,
    allowedActions: ["demo.notes.read"],
    deniedActions: [],
    allowedResources: ["demo:customer-notes"],
    requiresApprovalActions: [],
    expiresAt: 4_102_444_800_000,
    revoked,
  };

  return { ok: true, mandate, createdAt: 1000, revokedAt: revoked ? 5000 : null };
}

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

function view(result: AgentViewResult, index: number): MandateView {
  const entry = result.mandates[index];

  if (entry === undefined || "error" in entry) {
    throw new Error(`entry ${index} is not a mandate view`);
  }

  return entry;
}

function run(
  rows: LocalRow[],
  statusReader: (m: ValidatedMandate) => Promise<MandateStatus>,
  extra: Partial<Parameters<typeof buildAgentView>[0]> = {}
) {
  return buildAgentView({
    owner: OWNER,
    rows,
    truncated: false,
    statusReader,
    now: () => NOW,
    ...extra,
  });
}

describe("status mapping", () => {
  it("passes chain statuses through and renames UNAVAILABLE to UNKNOWN", async () => {
    const byId: Record<string, unknown> = {
      a: "ACTIVE",
      b: "REVOKED",
      c: "EXPIRED",
      d: "NOT_FOUND",
      e: "MISMATCH",
      f: "UNAVAILABLE",
      g: "SOMETHING_NEW",
      h: undefined,
    };

    const result = await run(
      Object.keys(byId).map((id) => okRow(id)),
      async (m) => byId[m.id] as MandateStatus
    );

    expect(result.mandates.map((_, i) => view(result, i).chain.status)).toEqual([
      "ACTIVE",
      "REVOKED",
      "EXPIRED",
      "NOT_FOUND",
      "MISMATCH",
      "UNKNOWN",
      "UNKNOWN",
      "UNKNOWN",
    ]);
    expect(view(result, 5).chain.reason).toBe("LOOKUP_FAILED");
    expect(view(result, 0).chain.reason).toBeUndefined();
    expect("reason" in view(result, 0).chain).toBe(false);
  });

  it("never turns a mismatch or a failed read into ACTIVE", async () => {
    for (const status of ["MISMATCH", "UNAVAILABLE", "NOT_FOUND"] as const) {
      const result = await run([okRow("m")], async () => status);
      expect(view(result, 0).chain.status).not.toBe("ACTIVE");
    }
  });
});

describe("locally revoked mandates", () => {
  it("checks a copy with revoked false, so the commitment hash is unchanged", async () => {
    const revokedRow = okRow("m-1", true);
    const activeRow = okRow("m-1", false);

    if (!revokedRow.ok || !activeRow.ok) throw new Error("fixture");

    Object.freeze(revokedRow.mandate);

    const received: ValidatedMandate[] = [];
    const result = await run([revokedRow], async (m) => {
      received.push(m);
      // The real hash function rejects revoked: true, so this would throw
      // for the raw local record.
      computeMandateHash(m);
      return "ACTIVE";
    });

    expect(received).toHaveLength(1);
    expect(received[0]?.revoked).toBe(false);
    expect(computeMandateHash(received[0])).toBe(computeMandateHash(activeRow.mandate));
    expect(() => computeMandateHash(revokedRow.mandate)).toThrow("INVALID_MANDATE_FOR_HASH");

    // The original value is kept for display, and the record is untouched.
    expect(view(result, 0).local.revoked).toBe(true);
    expect(revokedRow.mandate.revoked).toBe(true);
  });

  it("reports discrepancies between the local store and the chain", async () => {
    const cases: Array<[boolean, MandateStatus, string | null]> = [
      [true, "ACTIVE", "LOCAL_REVOKED_CHAIN_NOT_REVOKED"],
      [true, "EXPIRED", null], // already inactive on chain: not a revocation discrepancy
      [true, "REVOKED", null],
      [false, "REVOKED", "CHAIN_REVOKED_LOCAL_NOT_REVOKED"],
      [false, "ACTIVE", null],
      [false, "EXPIRED", null],
      [true, "UNAVAILABLE", null],
      [false, "MISMATCH", null],
    ];

    for (const [localRevoked, status, expected] of cases) {
      const result = await run([okRow("m", localRevoked)], async () => status);
      expect(view(result, 0).discrepancy).toBe(expected);
    }
  });
});

describe("per-row isolation and corrupt records", () => {
  it("one failing lookup never drops or changes the other rows", async () => {
    const result = await run(
      [okRow("m-1"), okRow("m-2"), okRow("m-3"), okRow("m-4")],
      async (m) => {
        if (m.id === "m-2") throw new Error("sync-style failure");
        if (m.id === "m-3") return Promise.reject(new Error("rejected"));
        return "ACTIVE";
      }
    );

    expect(result.count).toBe(4);
    expect(result.mandates.map((_, i) => view(result, i).chain.status)).toEqual([
      "ACTIVE",
      "UNKNOWN",
      "UNKNOWN",
      "ACTIVE",
    ]);
    expect(view(result, 1).chain.reason).toBe("LOOKUP_FAILED");
  });

  it("keeps corrupt records in place, counts them, and never looks them up", async () => {
    const seen: string[] = [];
    const rows: LocalRow[] = [
      okRow("m-1"),
      { ok: false, id: "m-bad", error: "CORRUPT_MANDATE_RECORD" },
      okRow("m-3"),
    ];

    const result = await run(rows, async (m) => {
      seen.push(m.id);
      return "ACTIVE";
    });

    expect(result.count).toBe(3);
    expect(result.mandates[1]).toEqual({ mandateId: "m-bad", error: "CORRUPT_MANDATE_RECORD" });
    expect(seen.sort()).toEqual(["m-1", "m-3"]);
  });

  it("calls no reader at all when there is nothing to verify", async () => {
    let calls = 0;
    const result = await run(
      [{ ok: false, id: "x", error: "CORRUPT_MANDATE_RECORD" }],
      async () => {
        calls += 1;
        return "ACTIVE";
      }
    );

    expect(calls).toBe(0);
    expect(result.count).toBe(1);
  });
});

describe("concurrency, deadline and cancellation", () => {
  it("never has more than four lookups outstanding", async () => {
    let inFlight = 0;
    let max = 0;

    const result = await run(
      Array.from({ length: 12 }, (_, i) => okRow(`m-${i}`)),
      async () => {
        inFlight += 1;
        max = Math.max(max, inFlight);
        await sleep(5);
        inFlight -= 1;
        return "ACTIVE";
      }
    );

    expect(result.count).toBe(12);
    expect(max).toBeLessThanOrEqual(4);
    expect(max).toBeGreaterThan(1);
  });

  it("honours a smaller concurrency setting", async () => {
    let inFlight = 0;
    let max = 0;

    await run(
      Array.from({ length: 6 }, (_, i) => okRow(`m-${i}`)),
      async () => {
        inFlight += 1;
        max = Math.max(max, inFlight);
        await sleep(5);
        inFlight -= 1;
        return "ACTIVE";
      },
      { concurrency: 1 }
    );

    expect(max).toBe(1);
  });

  it("at the deadline: cancels in-flight work, starts nothing new, marks the rest", async () => {
    // The fake reader only settles when cancelled, like a request on a
    // provider that is destroyed. The test proves the work really ended.
    const pending: Array<(error: Error) => void> = [];
    let started = 0;
    let settled = 0;
    let inFlight = 0;
    let max = 0;

    const result = await run(
      Array.from({ length: 8 }, (_, i) => okRow(`m-${i}`)),
      () =>
        new Promise<MandateStatus>((_, reject) => {
          started += 1;
          inFlight += 1;
          max = Math.max(max, inFlight);
          pending.push((error) => {
            settled += 1;
            inFlight -= 1;
            reject(error);
          });
        }),
      {
        concurrency: 2,
        deadlineMs: 40,
        abandonGraceMs: 2000,
        onDeadline: () => {
          for (const cancel of pending) cancel(new Error("cancelled"));
        },
      }
    );

    expect(started).toBe(2);
    expect(settled).toBe(2); // the underlying work actually ended
    expect(max).toBeLessThanOrEqual(2);
    expect(result.abandonedLookups).toBe(0);
    expect(view(result, 0).chain.reason).toBe("LOOKUP_FAILED");
    expect(view(result, 1).chain.reason).toBe("LOOKUP_FAILED");

    for (let i = 2; i < 8; i += 1) {
      expect(view(result, i).chain.status).toBe("UNKNOWN");
      expect(view(result, i).chain.reason).toBe("NOT_CHECKED_DEADLINE");
    }
  });

  it("if cancellation does not work, gives up after the grace period and says so", async () => {
    const resolvers: Array<(status: MandateStatus) => void> = [];
    let started = 0;

    const result = await run(
      Array.from({ length: 5 }, (_, i) => okRow(`m-${i}`)),
      () =>
        new Promise<MandateStatus>((resolve) => {
          started += 1;
          resolvers.push(resolve);
        }),
      { concurrency: 2, deadlineMs: 30, abandonGraceMs: 30 }
    );

    expect(started).toBe(2); // nothing new started after the deadline
    expect(result.abandonedLookups).toBe(2);
    expect(view(result, 0).chain.reason).toBe("LOOKUP_FAILED");
    expect(view(result, 2).chain.reason).toBe("NOT_CHECKED_DEADLINE");

    // A lookup that settles late cannot change the finished result.
    const snapshot = JSON.stringify(result);
    for (const resolve of resolvers) resolve("ACTIVE");
    await sleep(20);

    expect(started).toBe(2);
    expect(JSON.stringify(result)).toBe(snapshot);
  });
});

describe("result shape", () => {
  it("has the documented JSON fields", async () => {
    const result = await run([okRow("m-1")], async () => "ACTIVE", { });
    const json = JSON.parse(JSON.stringify({ ...result, truncated: true }));

    expect(Object.keys(json).sort()).toEqual([
      "abandonedLookups",
      "count",
      "generatedAtMs",
      "mandates",
      "owner",
      "scope",
      "truncated",
    ]);
    expect(json.scope).toEqual({
      source: "LOCAL_STORE",
      exhaustive: false,
      note: VIEW_SCOPE.note,
    });
    expect(json.scope.note).toContain("not an enumeration of every on-chain mandate");
    expect(json.scope.note).toContain("when the lookup can be completed");
    expect(json.scope.note).toContain("NOT_CHECKED_DEADLINE");
    expect(json.scope.note).toContain("cannot detect");
    expect(Object.keys(json.mandates[0]).sort()).toEqual([
      "agentAddress",
      "agentId",
      "allowedActions",
      "allowedResources",
      "chain",
      "deniedActions",
      "discrepancy",
      "expiresAt",
      "local",
      "mandateId",
      "ownerAddress",
      "requiresApprovalActions",
    ]);
    expect(json.mandates[0].chain.checkedAtMs).toBe(NOW);
    expect(json.generatedAtMs).toBe(NOW);
    expect(json.owner).toBe(OWNER);
  });

  it("passes truncation through", async () => {
    const result = await run([okRow("m-1")], async () => "ACTIVE", {});
    expect(result.truncated).toBe(false);

    const truncated = await buildAgentView({
      owner: OWNER,
      rows: [okRow("m-1")],
      truncated: true,
      statusReader: async () => "ACTIVE",
      now: () => NOW,
    });
    expect(truncated.truncated).toBe(true);
  });
});

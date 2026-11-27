import { describe, it, expect, afterEach } from "vitest";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { MandateStore } from "../src/mandates/mandate-store.js";

const OWNER = "0x0000000000000000000000000000000000000001";
const OTHER_OWNER = "0x0000000000000000000000000000000000000002";

const mandate = {
  id: "mandate-001",
  ownerAddress: OWNER,
  agentAddress: "0x0000000000000000000000000000000000000003",
  agentId: "agent-001",
  allowedActions: ["github.issue.create"],
  deniedActions: ["github.repository.delete"],
  allowedResources: ["owner/repo"],
  requiresApprovalActions: ["github.issue.close"],
  expiresAt: 2_000_000_000_000,
  revoked: false,
};

describe("MandateStore", () => {
  let directory: string;
  let store: MandateStore;

  function setup() {
    directory = mkdtempSync(join(tmpdir(), "mandate-store-"));
    store = new MandateStore(join(directory, "mandates.db"));
    return store;
  }

  afterEach(() => {
    store?.close();
    if (directory) rmSync(directory, { recursive: true, force: true });
  });

  it("creates and retrieves a mandate", () => {
    const db = setup();
    const created = db.create(mandate, 1_900_000_000_000);

    expect(created.id).toBe(mandate.id);
    expect(db.get(mandate.id)).toEqual(mandate);
  });

  it("rejects invalid mandates", () => {
    const db = setup();

    expect(() => db.create({ ...mandate, extra: true }, 100))
      .toThrow("INVALID_MANDATE");
  });

  it("rejects mandates with an invalid agent address", () => {
    const db = setup();

    expect(() => db.create({
      ...mandate,
      agentAddress: "not-an-address",
    }, 100)).toThrow("INVALID_MANDATE");
  });

  it("rejects mandates where the agent address equals the owner address", () => {
    const db = setup();

    expect(() => db.create({
      ...mandate,
      agentAddress: mandate.ownerAddress,
    }, 100)).toThrow("INVALID_MANDATE");
  });

  it("rejects initially revoked mandates", () => {
    const db = setup();

    expect(() => db.create({ ...mandate, revoked: true }, 100))
      .toThrow("NEW_MANDATE_CANNOT_BE_REVOKED");
  });

  it("rejects duplicate mandate IDs", () => {
    const db = setup();

    db.create(mandate, 100);

    expect(() => db.create(mandate, 200))
      .toThrow("MANDATE_CREATE_FAILED");
  });

  it("persists mandates across database reopen", () => {
    const db = setup();
    db.create(mandate, 100);
    db.close();

    store = new MandateStore(join(directory, "mandates.db"));

    expect(store.get(mandate.id)).toEqual(mandate);
  });

  it("returns null for unknown mandates", () => {
    const db = setup();

    expect(db.get("missing")).toBeNull();
  });

  it("returns active revocation state for a new mandate", () => {
    const db = setup();
    db.create(mandate, 100);

    expect(db.getRevocationState(mandate.id)).toBe(false);
  });

  it("throws for unknown revocation state", () => {
    const db = setup();

    expect(() => db.getRevocationState("missing"))
      .toThrow("MANDATE_NOT_FOUND");
  });

  it("allows the owner to revoke a mandate", () => {
    const db = setup();
    db.create(mandate, 100);

    expect(db.revoke(mandate.id, OWNER, 200)).toBe("REVOKED");
    expect(db.getRevocationState(mandate.id)).toBe(true);
    expect(db.get(mandate.id)?.revoked).toBe(true);
  });

  it("rejects revocation by a different owner", () => {
    const db = setup();
    db.create(mandate, 100);

    expect(db.revoke(mandate.id, OTHER_OWNER, 200))
      .toBe("NOT_FOUND_OR_NOT_OWNER");

    expect(db.getRevocationState(mandate.id)).toBe(false);
  });

  it("makes repeated revocation idempotent", () => {
    const db = setup();
    db.create(mandate, 100);

    expect(db.revoke(mandate.id, OWNER, 200)).toBe("REVOKED");
    expect(db.revoke(mandate.id, OWNER, 300)).toBe("ALREADY_REVOKED");
  });

  it("does not allow revocation to be reversed", () => {
    const db = setup();
    db.create(mandate, 100);
    db.revoke(mandate.id, OWNER, 200);

    const raw = new DatabaseSync(join(directory, "mandates.db"));

    expect(() => raw.prepare(
      "UPDATE mandates SET revoked_at = NULL WHERE id = ?"
    ).run(mandate.id)).toThrow();

    raw.close();

    expect(db.getRevocationState(mandate.id)).toBe(true);
  });

  it("prevents permission mutation directly in SQLite", () => {
    const db = setup();
    db.create(mandate, 100);

    const raw = new DatabaseSync(join(directory, "mandates.db"));

    expect(() => raw.prepare(
      "UPDATE mandates SET mandate_json = ? WHERE id = ?"
    ).run(JSON.stringify({ ...mandate, allowedActions: ["*"] }), mandate.id))
      .toThrow();

    raw.close();

    expect(db.get(mandate.id)?.allowedActions)
      .toEqual(["github.issue.create"]);
  });

  it("rejects invalid revocation timestamps", () => {
    const db = setup();
    db.create(mandate, 100);

    expect(() => db.revoke(mandate.id, OWNER, -1))
      .toThrow("INVALID_REVOKED_AT");
  });

  it("rejects invalid owner addresses", () => {
    const db = setup();
    db.create(mandate, 100);

    expect(() => db.revoke(mandate.id, "invalid", 200))
      .toThrow("INVALID_OWNER_ADDRESS");
  });
});

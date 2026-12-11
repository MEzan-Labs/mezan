import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";

import type { Provider } from "ethers";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import type { MandateStatus } from "../src/gateway/mandate-status.js";
import { MandateStore } from "../src/mandates/mandate-store.js";
import { OwnerCliConfigError, loadOwnerCliConfig } from "../src/owner/cli-config.js";
import {
  defaultAbandonGraceMs,
  escapeForTerminal,
  runListAgentsCli,
} from "../src/owner/list-agents-cli.js";

// No network: provider and status reader are injected fakes.

const OWNER = "0xabcdefabcdefabcdefabcdefabcdefabcdefabcd";
const AGENT = "0x2222222222222222222222222222222222222222";
const SECRET_URL = "https://rpc.example/key-SECRET-123456";
const REGISTRY = "0x2e2Bad17D516E231B96e96D85926B37dEDF61aDA";
const HASH = "0xd667664305bf1cd329ed2f18b4949470554a27a4eb741e9659a087ca9a6462e0";
const NOW = 1_800_000_000_000;

function mandate(id: string, agentId = `agent-${id}`) {
  return {
    id,
    ownerAddress: OWNER,
    agentAddress: AGENT,
    agentId,
    allowedActions: ["demo.notes.read"],
    deniedActions: [],
    allowedResources: ["demo:customer-notes"],
    requiresApprovalActions: [],
    expiresAt: 4_102_444_800_000,
    revoked: false,
  };
}

function codeOf(fn: () => unknown): string {
  try {
    fn();
  } catch (error) {
    return error instanceof OwnerCliConfigError
      ? `${error.code}:${error.variables.join(",")}`
      : `OTHER:${String(error)}`;
  }

  return "NO_ERROR";
}

describe("owner CLI configuration", () => {
  const base = { MEZAN_RPC_URL: SECRET_URL, MEZAN_MANDATE_DB: "/tmp/x.db" };

  it("accepts a minimal valid environment and pins the deployment", () => {
    const config = loadOwnerCliConfig(base);

    expect(config.rpcTimeoutMs).toBe(5000);
    expect(config.chainId).toBe(400n);
    expect(config.registryAddress).toBe(REGISTRY);
    expect(config.registryRuntimeCodeHash).toBe(HASH);
    expect(config.mandateDbPath).toBe("/tmp/x.db");
  });

  it("lets --db override the environment and requires one of them", () => {
    expect(loadOwnerCliConfig(base, { db: "/tmp/other.db" }).mandateDbPath).toBe("/tmp/other.db");
    expect(codeOf(() => loadOwnerCliConfig({ MEZAN_RPC_URL: SECRET_URL }))).toBe(
      "CONFIG_INVALID:MEZAN_MANDATE_DB"
    );
  });

  it("refuses plaintext http unless explicitly allowed", () => {
    const http = { ...base, MEZAN_RPC_URL: "http://118.175.0.249:8545" };

    expect(codeOf(() => loadOwnerCliConfig(http))).toBe("CONFIG_INVALID:MEZAN_RPC_URL");
    expect(loadOwnerCliConfig({ ...http, MEZAN_ALLOW_PLAINTEXT_RPC: "true" }).rpcUrl).toBe(
      "http://118.175.0.249:8545"
    );
    expect(codeOf(() => loadOwnerCliConfig({ ...http, MEZAN_ALLOW_PLAINTEXT_RPC: "false" }))).toBe(
      "CONFIG_INVALID:MEZAN_RPC_URL"
    );
    expect(codeOf(() => loadOwnerCliConfig({ ...base, MEZAN_ALLOW_PLAINTEXT_RPC: "yes" }))).toBe(
      "CONFIG_INVALID:MEZAN_ALLOW_PLAINTEXT_RPC"
    );
  });

  it("rejects a missing, malformed or non-http RPC URL", () => {
    expect(codeOf(() => loadOwnerCliConfig({ MEZAN_MANDATE_DB: "/tmp/x.db" }))).toBe(
      "CONFIG_INVALID:MEZAN_RPC_URL"
    );
    expect(codeOf(() => loadOwnerCliConfig({ ...base, MEZAN_RPC_URL: "not a url" }))).toBe(
      "CONFIG_INVALID:MEZAN_RPC_URL"
    );
    expect(codeOf(() => loadOwnerCliConfig({ ...base, MEZAN_RPC_URL: "file:///etc/passwd" }))).toBe(
      "CONFIG_INVALID:MEZAN_RPC_URL"
    );
  });

  it("validates the timeout and never silently defaults a malformed one", () => {
    expect(loadOwnerCliConfig({ ...base, MEZAN_RPC_TIMEOUT_MS: "2500" }).rpcTimeoutMs).toBe(2500);

    for (const bad of ["999", "60001", "abc", "1e3", "", "-5", "10.5"]) {
      expect(codeOf(() => loadOwnerCliConfig({ ...base, MEZAN_RPC_TIMEOUT_MS: bad }))).toBe(
        "CONFIG_INVALID:MEZAN_RPC_TIMEOUT_MS"
      );
    }
  });

  it("accepts matching deployment variables and refuses conflicting ones", () => {
    const ok = loadOwnerCliConfig({
      ...base,
      MEZAN_CHAIN_ID: "400",
      MEZAN_REGISTRY_ADDRESS: REGISTRY.toLowerCase(),
      MEZAN_REGISTRY_RUNTIME_HASH: HASH.toUpperCase().replace("0X", "0x"),
    });

    expect(ok.chainId).toBe(400n);

    expect(codeOf(() => loadOwnerCliConfig({ ...base, MEZAN_CHAIN_ID: "401" }))).toBe(
      "CONFIG_PINNED_MISMATCH:MEZAN_CHAIN_ID"
    );
    expect(
      codeOf(() =>
        loadOwnerCliConfig({
          ...base,
          MEZAN_REGISTRY_ADDRESS: "0x3333333333333333333333333333333333333333",
        })
      )
    ).toBe("CONFIG_PINNED_MISMATCH:MEZAN_REGISTRY_ADDRESS");
    expect(
      codeOf(() => loadOwnerCliConfig({ ...base, MEZAN_REGISTRY_RUNTIME_HASH: `0x${"ab".repeat(32)}` }))
    ).toBe("CONFIG_PINNED_MISMATCH:MEZAN_REGISTRY_RUNTIME_HASH");
  });

  it("fails closed on malformed deployment variables, and malformed beats mismatched", () => {
    expect(codeOf(() => loadOwnerCliConfig({ ...base, MEZAN_CHAIN_ID: "four hundred" }))).toBe(
      "CONFIG_INVALID:MEZAN_CHAIN_ID"
    );
    expect(codeOf(() => loadOwnerCliConfig({ ...base, MEZAN_REGISTRY_ADDRESS: "0x12" }))).toBe(
      "CONFIG_INVALID:MEZAN_REGISTRY_ADDRESS"
    );
    expect(codeOf(() => loadOwnerCliConfig({ ...base, MEZAN_REGISTRY_RUNTIME_HASH: "0x12" }))).toBe(
      "CONFIG_INVALID:MEZAN_REGISTRY_RUNTIME_HASH"
    );
    expect(
      codeOf(() => loadOwnerCliConfig({ ...base, MEZAN_CHAIN_ID: "401", MEZAN_RPC_TIMEOUT_MS: "x" }))
    ).toBe("CONFIG_INVALID:MEZAN_RPC_TIMEOUT_MS");
  });

  it("never puts a variable's value in an error", () => {
    try {
      loadOwnerCliConfig({ ...base, MEZAN_RPC_TIMEOUT_MS: "x", MEZAN_CHAIN_ID: "401" });
    } catch (error) {
      expect(String(error)).not.toContain("SECRET");
      expect(String((error as Error).message)).not.toContain("SECRET");
    }
  });
});

describe("abandon grace", () => {
  it("is longer than the request timeout, because destroy() cannot abort an in-flight request", () => {
    const config = loadOwnerCliConfig({ MEZAN_RPC_URL: SECRET_URL, MEZAN_MANDATE_DB: "/tmp/x.db" });

    expect(defaultAbandonGraceMs(config)).toBe(config.rpcTimeoutMs + 1000);
    expect(
      defaultAbandonGraceMs(
        loadOwnerCliConfig({
          MEZAN_RPC_URL: SECRET_URL,
          MEZAN_MANDATE_DB: "/tmp/x.db",
          MEZAN_RPC_TIMEOUT_MS: "20000",
        })
      )
    ).toBe(21000);
  });
});

describe("terminal escaping", () => {
  it("escapes control, escape and bidi characters", () => {
    const hostile = "a\u001b[31mred\u0007\u202eb\u009bc\nd";
    const safe = escapeForTerminal(hostile);

    expect(safe).not.toMatch(/[\u0000-\u001f\u007f-\u009f\u202e]/);
    expect(safe).toContain("\\u001b");
    expect(safe).toContain("\\u202e");
    expect(escapeForTerminal("plain text 123")).toBe("plain text 123");
  });
});

describe("list-agents CLI", () => {
  let dir: string;
  let dbPath: string;
  let out: string[];
  let err: string[];
  let providersCreated: number;
  let providersDestroyed: number;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "mezan-cli-"));
    dbPath = join(dir, "mandates.db");
    out = [];
    err = [];
    providersCreated = 0;
    providersDestroyed = 0;
  });

  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  function seed(agentIdForSecond = "agent-m-2") {
    const store = new MandateStore(dbPath);
    store.create(mandate("m-1"), 1000);
    store.create(mandate("m-2", agentIdForSecond), 2000);
    store.close();
  }

  function deps(
    statusFor: (id: string) => Promise<MandateStatus> | MandateStatus = () => "ACTIVE",
    extra: Record<string, unknown> = {},
    env: Record<string, string | undefined> = {
      MEZAN_RPC_URL: SECRET_URL,
      MEZAN_MANDATE_DB: dbPath,
    }
  ) {
    return {
      env,
      stdout: (text: string) => void out.push(text),
      stderr: (text: string) => void err.push(text),
      now: () => NOW,
      createProvider: () => {
        providersCreated += 1;
        return { destroy: () => void (providersDestroyed += 1) } as unknown as Provider;
      },
      createStatusReader: () => async (m: { id: string }) => statusFor(m.id),
      ...extra,
    };
  }

  const text = () => out.join("");
  const errText = () => err.join("");

  it("shows usage errors with exit 2 and starts nothing", async () => {
    for (const argv of [
      [],
      ["--bogus"],
      ["--owner", "nope"],
      ["--owner", OWNER, "--limit", "0"],
      ["--owner", OWNER, "--limit", "201"],
      ["--owner", OWNER, "--limit", "abc"],
      ["--owner", OWNER, "stray"],
    ]) {
      const outcome = await runListAgentsCli(argv, deps());
      expect(outcome.exitCode).toBe(2);
    }

    expect(providersCreated).toBe(0);
    expect(errText()).toContain("OWNER_REQUIRED");
    expect(errText()).toContain("INVALID_OWNER_ADDRESS");
    expect(errText()).toContain("INVALID_LIMIT");
  });

  it("prints help with exit 0", async () => {
    const outcome = await runListAgentsCli(["--help"], deps());

    expect(outcome.exitCode).toBe(0);
    expect(text()).toContain("--owner");
  });

  it("exits 4 on a bad configuration without echoing any value", async () => {
    const outcome = await runListAgentsCli(
      ["--owner", OWNER],
      deps(undefined, {}, { MEZAN_RPC_URL: SECRET_URL, MEZAN_MANDATE_DB: dbPath, MEZAN_RPC_TIMEOUT_MS: "x" })
    );

    expect(outcome.exitCode).toBe(4);
    expect(errText()).toContain("MEZAN_RPC_TIMEOUT_MS");
    expect(errText()).not.toContain("SECRET");
    expect(providersCreated).toBe(0);
  });

  it("exits 4 for a missing database and creates nothing", async () => {
    const outcome = await runListAgentsCli(["--owner", OWNER], deps());

    expect(outcome.exitCode).toBe(4);
    expect(errText()).toContain("DB_NOT_FOUND");
    expect(providersCreated).toBe(0);
  });

  it("prints JSON with exit 0 when every mandate is verified", async () => {
    seed();
    const outcome = await runListAgentsCli(["--owner", OWNER, "--json"], deps());
    const json = JSON.parse(text());

    expect(outcome.exitCode).toBe(0);
    expect(json.count).toBe(2);
    expect(json.truncated).toBe(false);
    expect(json.scope.source).toBe("LOCAL_STORE");
    expect(json.scope.exhaustive).toBe(false);
    expect(json.mandates.map((m: { mandateId: string }) => m.mandateId)).toEqual(["m-2", "m-1"]);
    expect(json.mandates[0].chain.status).toBe("ACTIVE");
    expect(text()).not.toContain("SECRET");
    expect(providersDestroyed).toBeGreaterThanOrEqual(1);
  });

  it("exits 3 when any lookup is UNKNOWN, and still reports every row", async () => {
    seed();
    const outcome = await runListAgentsCli(
      ["--owner", OWNER, "--json"],
      deps((id) => (id === "m-1" ? "UNAVAILABLE" : "REVOKED"))
    );
    const json = JSON.parse(text());

    expect(outcome.exitCode).toBe(3);
    expect(json.count).toBe(2);
    expect(json.mandates[0].chain.status).toBe("REVOKED");
    expect(json.mandates[0].discrepancy).toBe("CHAIN_REVOKED_LOCAL_NOT_REVOKED");
    expect(json.mandates[1].chain.status).toBe("UNKNOWN");
  });

  it("exits 3 and keeps a corrupt local record in the output", async () => {
    seed();
    const raw = new DatabaseSync(dbPath);
    raw
      .prepare(
        "INSERT INTO mandates (id, owner_address, agent_id, mandate_json, created_at, revoked_at) VALUES (?, ?, ?, ?, ?, NULL)"
      )
      .run("m-bad", OWNER, "x", "{broken", 3000);
    raw.close();

    const outcome = await runListAgentsCli(["--owner", OWNER, "--json"], deps());
    const json = JSON.parse(text());

    expect(outcome.exitCode).toBe(3);
    expect(json.count).toBe(3);
    expect(json.mandates[0]).toEqual({ mandateId: "m-bad", error: "CORRUPT_MANDATE_RECORD" });
  });

  it("text output separates recorded data from chain status and labels agentId", async () => {
    seed();
    const outcome = await runListAgentsCli(["--owner", OWNER], deps());

    expect(outcome.exitCode).toBe(0);
    expect(text()).toContain("SCOPE:");
    expect(text()).toContain("not an enumeration of every on-chain mandate");
    expect(text()).toContain("when the lookup can be completed");
    expect(text()).toContain("cannot detect");
    expect(text()).toContain("label chosen by owner, not verified");
    expect(text()).toContain("recorded:");
    expect(text()).toContain("chain:    ACTIVE");
    expect(text()).toContain("summary: ACTIVE 2");
  });

  it("escapes hostile agent labels in text output", async () => {
    seed("evil\u001b[2Jlabel\u202e");
    await runListAgentsCli(["--owner", OWNER], deps());

    expect(text()).not.toContain("\u001b");
    expect(text()).not.toContain("\u202e");
    expect(text()).toContain("\\u001b");
  });

  it("does not open any RPC connection when the owner has no mandates", async () => {
    seed();
    const outcome = await runListAgentsCli(
      ["--owner", "0x3333333333333333333333333333333333333333"],
      deps()
    );

    expect(outcome.exitCode).toBe(0);
    expect(providersCreated).toBe(0);
    expect(text()).toContain("0 mandate(s)");
  });

  it("reports truncation when more records exist than --limit", async () => {
    seed();
    const outcome = await runListAgentsCli(["--owner", OWNER, "--limit", "1", "--json"], deps());
    const json = JSON.parse(text());

    expect(outcome.exitCode).toBe(0);
    expect(json.count).toBe(1);
    expect(json.truncated).toBe(true);
  });

  it("finishes at the deadline even if lookups never end, and reports abandoned ones", async () => {
    seed();
    const outcome = await runListAgentsCli(
      ["--owner", OWNER, "--json"],
      deps(() => new Promise<MandateStatus>(() => undefined), {
        deadlineMs: 30,
        abandonGraceMs: 30,
      })
    );
    const json = JSON.parse(text());

    expect(outcome.exitCode).toBe(3);
    expect(outcome.abandonedLookups).toBe(2);
    expect(json.abandonedLookups).toBe(2);
    expect(providersDestroyed).toBeGreaterThanOrEqual(1);
  });
});

import { describe, expect, it } from "vitest";

import { ConfigError, loadConfig } from "../src/server/config.js";

const VALID: Record<string, string> = {
  MEZAN_GATEWAY_AUDIENCE: "harbor-gateway-local",
  MEZAN_MANDATE_DB: "/data/mandates.db",
  MEZAN_APPROVAL_NONCE_DB: "/data/approval-nonces.db",
  MEZAN_AGENT_NONCE_DB: "/data/agent-nonces.db",
  MEZAN_RPC_URL: "https://rpc.example.org",
  MEZAN_CHAIN_ID: "400",
  MEZAN_REGISTRY_ADDRESS: "0x2e2Bad17D516E231B96e96D85926B37dEDF61aDA",
  MEZAN_REGISTRY_RUNTIME_HASH:
    "0xd667664305bf1cd329ed2f18b4949470554a27a4eb741e9659a087ca9a6462e0",
  MEZAN_AGENT_DOMAIN_NAME: "MEzan Agent Request",
  MEZAN_AGENT_DOMAIN_VERSION: "1",
  MEZAN_APPROVAL_DOMAIN_NAME: "MEzan Agent Authorization",
  MEZAN_APPROVAL_DOMAIN_VERSION: "1",
};

function problems(env: Record<string, string | undefined>): readonly string[] {
  try {
    loadConfig(env);
  } catch (error) {
    expect(error).toBeInstanceOf(ConfigError);
    return (error as ConfigError).problems;
  }

  return [];
}

describe("loadConfig", () => {
  it("accepts a complete configuration and applies safe defaults", () => {
    const config = loadConfig(VALID);

    expect(config.host).toBe("127.0.0.1");
    expect(config.port).toBe(8787);
    expect(config.rateLimit).toEqual({ ratePerSecond: 20, burst: 40 });
    expect(config.chainId).toBe(400);
    expect(config.approvalDomain.verifyingContract).toBeUndefined();
  });

  for (const name of Object.keys(VALID)) {
    it(`requires ${name} (no hidden default)`, () => {
      const env = { ...VALID };
      delete env[name];

      expect(problems(env)).toContain(`${name} is required`);
    });
  }

  it("refuses a non-loopback host", () => {
    for (const host of ["0.0.0.0", "::", "::1", "192.168.1.5", "localhost", "example.org"]) {
      expect(problems({ ...VALID, MEZAN_GATEWAY_HOST: host }).join(" ")).toContain("must be 127.0.0.1");
    }

    expect(problems({ ...VALID, MEZAN_GATEWAY_HOST: "127.0.0.1" })).toEqual([]);
  });

  it("refuses plaintext RPC unless explicitly opted in", () => {
    const env = { ...VALID, MEZAN_RPC_URL: "http://118.175.0.249:8545" };

    expect(problems(env).join(" ")).toContain("https");
    expect(problems({ ...env, MEZAN_ALLOW_PLAINTEXT_RPC: "true" })).toEqual([]);
    expect(problems({ ...env, MEZAN_ALLOW_PLAINTEXT_RPC: "false" }).join(" ")).toContain("https");
    expect(problems({ ...env, MEZAN_ALLOW_PLAINTEXT_RPC: "yes" }).join(" ")).toContain("true or false");
  });

  it("never puts the RPC URL (which may carry a key) in an error", () => {
    const secret = "https://rpc.example.org/v1/SUPER-SECRET-KEY";
    const bad = { ...VALID, MEZAN_RPC_URL: secret, MEZAN_CHAIN_ID: "nope" };

    try {
      loadConfig(bad);
      throw new Error("expected failure");
    } catch (error) {
      expect(String((error as Error).message)).not.toContain("SUPER-SECRET-KEY");
    }

    expect(problems({ ...VALID, MEZAN_RPC_URL: "ftp://x" }).join(" ")).toContain("https");
  });

  it("rejects malformed chain, registry, hash, audience and domain values", () => {
    expect(problems({ ...VALID, MEZAN_CHAIN_ID: "0" })).toContain("MEZAN_CHAIN_ID is invalid");
    expect(problems({ ...VALID, MEZAN_CHAIN_ID: "4e2" })).toContain("MEZAN_CHAIN_ID is invalid");
    expect(problems({ ...VALID, MEZAN_REGISTRY_ADDRESS: "0x123" })).toContain("MEZAN_REGISTRY_ADDRESS is invalid");
    expect(problems({ ...VALID, MEZAN_REGISTRY_RUNTIME_HASH: "0x12" })).toContain("MEZAN_REGISTRY_RUNTIME_HASH is invalid");
    expect(problems({ ...VALID, MEZAN_GATEWAY_AUDIENCE: "has space" })).toContain("MEZAN_GATEWAY_AUDIENCE is invalid");
    expect(problems({ ...VALID, MEZAN_AGENT_DOMAIN_NAME: "" })).toContain("MEZAN_AGENT_DOMAIN_NAME is required");
    expect(problems({ ...VALID, MEZAN_APPROVAL_VERIFYING_CONTRACT: "0xabc" })).toContain("MEZAN_APPROVAL_VERIFYING_CONTRACT is invalid");
  });

  it("pins the MetaEarth deployment unless explicitly overridden", () => {
    const other = {
      MEZAN_CHAIN_ID: "401",
      MEZAN_REGISTRY_ADDRESS: "0x0000000000000000000000000000000000000001",
      MEZAN_REGISTRY_RUNTIME_HASH: "0x" + "11".repeat(32),
    };

    for (const [name, value] of Object.entries(other)) {
      expect(problems({ ...VALID, [name]: value }).join(" ")).toContain(`${name} is not the pinned`);
    }

    expect(problems({ ...VALID, ...other, MEZAN_ALLOW_CUSTOM_DEPLOYMENT: "true" })).toEqual([]);
    expect(problems({ ...VALID, MEZAN_ALLOW_CUSTOM_DEPLOYMENT: "maybe" }).join(" ")).toContain("true or false");
    // Case differences in the address and hash are not a different deployment.
    expect(problems({ ...VALID, MEZAN_REGISTRY_ADDRESS: VALID.MEZAN_REGISTRY_ADDRESS.toLowerCase() })).toEqual([]);
  });

  it("requires the three database paths to differ", () => {
    expect(
      problems({ ...VALID, MEZAN_AGENT_NONCE_DB: VALID.MEZAN_MANDATE_DB }).join(" ")
    ).toContain("must all differ");
  });

  it("validates port, body limit and rate-limit ranges", () => {
    expect(problems({ ...VALID, MEZAN_GATEWAY_PORT: "0" })).toContain("MEZAN_GATEWAY_PORT is invalid");
    expect(problems({ ...VALID, MEZAN_GATEWAY_PORT: "65536" })).toContain("MEZAN_GATEWAY_PORT is invalid");
    expect(problems({ ...VALID, MEZAN_BODY_LIMIT_BYTES: "10" })).toContain("MEZAN_BODY_LIMIT_BYTES is invalid");
    expect(problems({ ...VALID, MEZAN_RATE_PER_SECOND: "50", MEZAN_RATE_BURST: "10" }).join(" ")).toContain("at least");
  });

  it("reports every problem at once", () => {
    expect(problems({}).length).toBeGreaterThan(8);
  });
});

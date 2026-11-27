import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";

import { describe, expect, it } from "vitest";

// STATIC SOURCE CHECK, not a security boundary.
//
// This is a regression guard: it fails if source files in this repository
// start referencing the identity-trusting services (which take an already
// authenticated agent) from anywhere except the authenticated path. It reads
// source text only. It does NOT stop an external consumer from importing any
// module by deep path, and it does not detect indirect or dynamic references.
// Controlling what the package exposes is a separate distribution decision.

const SRC = join(import.meta.dirname, "..", "src");

const ALLOWED_CALLERS: Record<string, string[]> = {
  // identifier -> files allowed to reference it (relative to src/)
  evaluateGatewayRequest: ["gateway/policy-service.ts", "gateway/execution-service.ts"],
  executeGatewayAction: ["gateway/execution-service.ts", "gateway/signed-gateway.ts"],
  verifyAndConsumeAgentRequest: ["identity/agent-request.ts", "gateway/signed-gateway.ts"],
  // Identity-trusting authorization core (no execution).
  authorizeGatewayRequest: ["gateway/execution-service.ts", "gateway/signed-gateway.ts"],
  // Authorization-only signed entry point: the signed gateway and the server
  // composition root that wires it.
  authorizeSignedRequest: ["gateway/signed-gateway.ts", "server/runtime.ts"],
  // Executing signed entry point: public API only.
  executeSignedRequest: ["gateway/signed-gateway.ts", "index.ts"],
};

function sourceFiles(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);

    if (statSync(path).isDirectory()) return sourceFiles(path);

    return path.endsWith(".ts") ? [path] : [];
  });
}

const stripComments = (text: string) =>
  text.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:])\/\/.*$/gm, "$1");

describe("import boundary", () => {
  for (const [identifier, allowed] of Object.entries(ALLOWED_CALLERS)) {
    it(`only the authenticated path references ${identifier}`, () => {
      const offenders = sourceFiles(SRC)
        .map((file) => relative(SRC, file).split("\\").join("/"))
        .filter((file) => {
          const text = stripComments(readFileSync(join(SRC, file), "utf8"));
          return new RegExp(`\\b${identifier}\\b`).test(text);
        })
        .filter((file) => !allowed.includes(file));

      expect(offenders).toEqual([]);
    });
  }

  it("keeps the HTTP server authorization-only: no executor, signer or write path", () => {
    const forbidden = [
      "executeAction",
      "executeSignedRequest",
      "executeGatewayAction",
      "ExecutionDependencies",
      "signTypedData",
      "signMessage",
      "sendTransaction",
      "Wallet",
      "privateKey",
      "mandateStore.create",
      "mandateStore.revoke",
    ];

    const offenders = sourceFiles(join(SRC, "server")).flatMap((file) => {
      const text = stripComments(readFileSync(file, "utf8"));

      return forbidden
        .filter((word) => text.includes(word))
        .map((word) => `${relative(SRC, file)}: ${word}`);
    });

    expect(offenders).toEqual([]);
  });

  it("keeps the identity-trusting services out of the public index", () => {
    const index = stripComments(readFileSync(join(SRC, "index.ts"), "utf8"));

    // Type-only re-exports are harmless; value re-exports of the policy or
    // execution service would hand consumers an identity-trusting entry point.
    const valueReexports = index
      .split(";")
      .filter((statement) => /\bexport\b/.test(statement))
      .filter((statement) => !/\bexport\s+type\b/.test(statement))
      .filter((statement) => /(policy|execution)-service\.js/.test(statement));

    expect(valueReexports).toEqual([]);
    expect(index).not.toContain("evaluateGatewayRequest");
    expect(index).not.toContain("executeGatewayAction");
    expect(index).not.toContain("authorizeGatewayRequest");
    expect(index).not.toContain("authorizeSignedRequest");
  });
});

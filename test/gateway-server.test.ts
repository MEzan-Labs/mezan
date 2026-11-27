import { describe, expect, it, vi } from "vitest";

import type { AuthorizationResult } from "../src/gateway/execution-service.js";
import { buildGatewayApp, httpStatusFor, outcomeFor } from "../src/server/app.js";
import { createTokenBucket } from "../src/server/rate-limiter.js";

const AUTHORIZED: AuthorizationResult = {
  status: "AUTHORIZED",
  reason: "AUTHORIZED",
  mandateId: "m-1",
  agentId: "a-1",
  action: "github.issue.read",
  resource: "repo:owner/project",
};

function makeApp(
  authorize: (request: unknown) => Promise<AuthorizationResult>,
  options: { burst?: number; nowMs?: () => number; bodyLimitBytes?: number } = {}
) {
  return buildGatewayApp({
    authorize,
    limiter: createTokenBucket({
      ratePerSecond: 20,
      burst: options.burst ?? 40,
      nowMs: options.nowMs ?? (() => 0),
    }),
    bodyLimitBytes: options.bodyLimitBytes ?? 65_536,
  });
}

const post = (app: ReturnType<typeof makeApp>, payload: unknown, headers: Record<string, string> = { "content-type": "application/json" }) =>
  app.inject({ method: "POST", url: "/v1/authorize", headers, payload: typeof payload === "string" ? payload : JSON.stringify(payload) });

describe("gateway HTTP wrapper", () => {
  it("returns 200 with only the authorization facts", async () => {
    const authorize = vi.fn(async () => ({ ...AUTHORIZED, secretInternal: "x" }) as AuthorizationResult);
    const app = makeApp(authorize);

    const response = await post(app, { any: "body" });

    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual({
      status: "AUTHORIZED",
      reason: "AUTHORIZED",
      mandateId: "m-1",
      agentId: "a-1",
      action: "github.issue.read",
      resource: "repo:owner/project",
    });
    expect(response.headers["cache-control"]).toBe("no-store");
    expect(authorize).toHaveBeenCalledWith({ any: "body" });
    await app.close();
  });

  it("maps denials to 400/403 (DENIED) and dependency failures to 503 (UNAVAILABLE)", async () => {
    const cases: Array<[string, number]> = [
      ["INVALID_GATEWAY_REQUEST", 400],
      ["AGENT_AUTH_REQUIRED", 400],
      ["INVALID_PARAMS", 400],
      ["AGENT_SIGNATURE_INVALID", 403],
      ["MANDATE_REVOKED", 403],
      ["OWNER_APPROVAL_REQUIRED", 403],
      ["MANDATE_STATUS_UNAVAILABLE", 503],
      ["MANDATE_LOOKUP_FAILED", 503],
      ["CLOCK_UNAVAILABLE", 503],
    ];

    for (const [reason, status] of cases) {
      const app = makeApp(async () => ({ status: "DENIED", reason }));
      const response = await post(app, {});

      expect(response.statusCode).toBe(status);
      expect(response.json()).toEqual({
        status: status === 503 ? "UNAVAILABLE" : "DENIED",
        reason,
      });
      await app.close();
    }

    expect(httpStatusFor({ status: "DENIED", reason: "anything-new" })).toBe(403);
    expect(outcomeFor({ status: "DENIED", reason: "anything-new" })).toBe("DENIED");
    expect(outcomeFor({ status: "DENIED", reason: "MANDATE_STATUS_UNAVAILABLE" })).toBe("UNAVAILABLE");
  });

  it("fails closed with an opaque 500 when authorize throws", async () => {
    const app = makeApp(async () => {
      throw new Error("database path /secret/mandates.db exploded");
    });

    const response = await post(app, {});

    expect(response.statusCode).toBe(500);
    expect(response.json()).toEqual({ status: "ERROR", reason: "INTERNAL_ERROR" });
    expect(response.body).not.toContain("secret");
    await app.close();
  });

  it("answers /health without touching authorize", async () => {
    const authorize = vi.fn(async () => AUTHORIZED);
    const app = makeApp(authorize);

    const response = await app.inject({ method: "GET", url: "/health" });

    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual({ status: "ok" });
    expect(authorize).not.toHaveBeenCalled();
    await app.close();
  });

  it("exposes no other routes or methods", async () => {
    const authorize = vi.fn(async () => AUTHORIZED);
    const app = makeApp(authorize);

    for (const [method, url] of [
      ["GET", "/v1/authorize"],
      ["PUT", "/v1/authorize"],
      ["POST", "/v1/execute"],
      ["POST", "/v1/mandates"],
      ["POST", "/v1/mandates/m-1/revoke"],
      ["POST", "/health"],
      ["GET", "/"],
    ] as const) {
      const response = await app.inject({
        method,
        url,
        payload: method === "POST" ? "{}" : undefined,
        ...(method === "POST" ? { headers: { "content-type": "application/json" } } : {}),
      });

      expect([404, 405]).toContain(response.statusCode);
    }

    expect(authorize).not.toHaveBeenCalled();
    await app.close();
  });

  it("rate limits globally before reading the body, and refills", async () => {
    let now = 0;
    const authorize = vi.fn(async () => AUTHORIZED);
    const app = makeApp(authorize, { burst: 2, nowMs: () => now });

    expect((await post(app, {})).statusCode).toBe(200);
    expect((await post(app, {})).statusCode).toBe(200);

    const limited = await post(app, "this is not json at all");

    expect(limited.statusCode).toBe(429);
    expect(limited.headers["retry-after"]).toBe("1");
    expect(limited.json()).toEqual({ status: "ERROR", reason: "RATE_LIMITED" });
    expect(authorize).toHaveBeenCalledTimes(2);

    // /health is not rate limited.
    expect((await app.inject({ method: "GET", url: "/health" })).statusCode).toBe(200);

    now += 1_000;
    expect((await post(app, {})).statusCode).toBe(200);
    await app.close();
  });

  it("rejects oversized bodies with 413 and never calls authorize", async () => {
    const authorize = vi.fn(async () => AUTHORIZED);
    const app = makeApp(authorize, { bodyLimitBytes: 1_024 });

    const response = await post(app, { blob: "x".repeat(5_000) });

    expect(response.statusCode).toBe(413);
    expect(response.json()).toEqual({ status: "ERROR", reason: "PAYLOAD_TOO_LARGE" });
    expect(authorize).not.toHaveBeenCalled();
    await app.close();
  });

  it("rejects malformed JSON and non-JSON content types without internals", async () => {
    const authorize = vi.fn(async () => AUTHORIZED);
    const app = makeApp(authorize);

    const malformed = await post(app, "{not json");

    expect(malformed.statusCode).toBe(400);
    expect(malformed.json()).toEqual({ status: "ERROR", reason: "BAD_REQUEST" });

    const wrongType = await post(app, "a=b", { "content-type": "application/x-www-form-urlencoded" });

    expect(wrongType.statusCode).toBeGreaterThanOrEqual(400);
    expect(wrongType.statusCode).toBeLessThan(500);
    expect(authorize).not.toHaveBeenCalled();
    await app.close();
  });

  it("does not let a prototype-pollution body reach authorize as polluted", async () => {
    const authorize = vi.fn(async () => AUTHORIZED);
    const app = makeApp(authorize);

    const response = await post(app, '{"__proto__":{"polluted":true},"a":1}');

    expect(response.statusCode).toBeGreaterThanOrEqual(400);
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
    await app.close();
  });
});

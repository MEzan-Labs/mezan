import Fastify, { type FastifyInstance } from "fastify";

import type { AuthorizationResult } from "../gateway/execution-service.js";
import type { DiscoveryDocument } from "./discovery.js";
import type { TokenBucket } from "./rate-limiter.js";

/**
 * HTTP wrapper. It knows nothing about signatures, mandates or chains: it is
 * handed ONE function, `authorize`, and translates its result to HTTP. The
 * wrapper has no execution capability to misuse.
 *
 * 200 AUTHORIZED means "authorized at this instant" and nothing more: no
 * resource is reserved and a later revocation is not prevented. The agent
 * nonce is spent on every outcome after signature verification.
 */
export interface GatewayAppOptions {
  authorize: (request: unknown) => Promise<AuthorizationResult>;
  limiter: TokenBucket;
  bodyLimitBytes: number;
  /** When set, serves it at GET /.well-known/mezan. Static: no chain, database or authorize access. */
  discovery?: DiscoveryDocument;
}

const BAD_REQUEST = new Set(["INVALID_GATEWAY_REQUEST", "INVALID_PARAMS", "AGENT_AUTH_REQUIRED"]);

const UNAVAILABLE = new Set([
  "MANDATE_LOOKUP_FAILED",
  "MANDATE_STATUS_UNAVAILABLE",
  "CLOCK_UNAVAILABLE",
  "INVALID_TIME",
  "INVALID_GATEWAY_AUDIENCE",
  "POLICY_EVALUATION_FAILED",
]);

/**
 * Outcome shown to callers: AUTHORIZED, DENIED (a decision), or UNAVAILABLE (a
 * dependency failed, no decision was reached; retry later with a NEW nonce if
 * the signature had already verified).
 */
export function outcomeFor(result: AuthorizationResult): "AUTHORIZED" | "DENIED" | "UNAVAILABLE" {
  if (result.status === "AUTHORIZED") return "AUTHORIZED";
  return UNAVAILABLE.has(result.reason) ? "UNAVAILABLE" : "DENIED";
}

export function httpStatusFor(result: AuthorizationResult): number {
  if (result.status === "AUTHORIZED") return 200;
  if (BAD_REQUEST.has(result.reason)) return 400;
  if (UNAVAILABLE.has(result.reason)) return 503;
  return 403;
}

export function buildGatewayApp(options: GatewayAppOptions): FastifyInstance {
  const app = Fastify({
    logger: false,
    bodyLimit: options.bodyLimitBytes,
    trustProxy: false,
    // Reject the request if the client is slow to send it.
    requestTimeout: 15_000,
    connectionTimeout: 30_000,
  });

  app.addHook("onSend", async (_request, reply) => {
    reply.header("cache-control", "no-store");
  });

  app.setErrorHandler((error, _request, reply) => {
    const code = (error as { statusCode?: number }).statusCode;

    if (code === 413) {
      return reply.code(413).send({ status: "ERROR", reason: "PAYLOAD_TOO_LARGE" });
    }

    if (typeof code === "number" && code >= 400 && code < 500) {
      return reply.code(code).send({ status: "ERROR", reason: "BAD_REQUEST" });
    }

    // Never echo internal error text to a caller.
    return reply.code(500).send({ status: "ERROR", reason: "INTERNAL_ERROR" });
  });

  app.setNotFoundHandler((_request, reply) =>
    reply.code(404).send({ status: "ERROR", reason: "NOT_FOUND" })
  );

  // Liveness only. Deliberately no RPC, database or mandate access.
  app.get("/health", async () => ({ status: "ok" }));

  if (options.discovery !== undefined) {
    const discovery = options.discovery;

    // Static public description. Deliberately no limiter, authorize or chain access.
    app.get("/.well-known/mezan", async () => discovery);
  }

  app.post(
    "/v1/authorize",
    {
      // Runs before the body is read or parsed.
      onRequest: async (_request, reply) => {
        if (!options.limiter.tryTake()) {
          reply.header("retry-after", "1");
          return reply.code(429).send({ status: "ERROR", reason: "RATE_LIMITED" });
        }
      },
    },
    async (request, reply) => {
      let result: AuthorizationResult;

      try {
        result = await options.authorize(request.body);
      } catch {
        // Fail closed: an unexpected throw is never an authorization.
        return reply.code(500).send({ status: "ERROR", reason: "INTERNAL_ERROR" });
      }

      // Re-shape explicitly so nothing unexpected from the core reaches a caller.
      if (result.status === "AUTHORIZED") {
        return reply.code(200).send({
          status: "AUTHORIZED",
          reason: result.reason,
          mandateId: result.mandateId,
          agentId: result.agentId,
          action: result.action,
          resource: result.resource,
        });
      }

      return reply
        .code(httpStatusFor(result))
        .send({ status: outcomeFor(result), reason: result.reason });
    }
  );

  return app;
}

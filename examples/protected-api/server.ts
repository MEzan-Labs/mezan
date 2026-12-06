import Fastify, { type FastifyInstance } from "fastify";

import type { AuthorizationResult } from "../../src/gateway/execution-service.js";
import { httpStatusFor, outcomeFor } from "../../src/server/app.js";
import type { TokenBucket } from "../../src/server/rate-limiter.js";

/**
 * DEMO ONLY. A tiny application that protects ONE fixed, fake resource with a
 * MEzan authorization decision. It does not call any real third-party API, it
 * holds no keys and it can sign or send nothing.
 *
 * Order of checks, each one fail-closed:
 *   1. global rate limit (before the body is read)
 *   2. authorize(body): signature, mandate, nonce, policy, live chain status
 *   3. the result must be AUTHORIZED
 *   4. the VERIFIED action and resource of that result must be the protected
 *      pair. The request body is never trusted for this: only the signed
 *      values that authorize() returns are compared.
 *   5. only then the data handler runs.
 *
 * AUTHORIZED is point-in-time: a later revocation is not prevented for data
 * already returned.
 */
export const PROTECTED_ACTION = "demo.notes.read";
export const PROTECTED_RESOURCE = "demo:customer-notes";

export interface CustomerNote {
  id: string;
  customer: string;
  note: string;
}

// Fixed, invented rows. Nothing here is real customer data.
export const MOCK_CUSTOMER_NOTES: readonly CustomerNote[] = [
  { id: "note-1", customer: "Example Customer A", note: "Asked about the renewal date." },
  { id: "note-2", customer: "Example Customer B", note: "Prefers email over phone." },
  { id: "note-3", customer: "Example Customer C", note: "Sample note for the MEzan demo." },
];

export interface ProtectedApiOptions {
  authorize: (request: unknown) => Promise<AuthorizationResult>;
  limiter: TokenBucket;
  bodyLimitBytes: number;
  /** The protected data handler. Called only after a verified AUTHORIZED. */
  readNotes?: () => readonly CustomerNote[];
}

export function buildProtectedApi(options: ProtectedApiOptions): FastifyInstance {
  const readNotes = options.readNotes ?? (() => MOCK_CUSTOMER_NOTES);

  const app = Fastify({
    logger: false,
    bodyLimit: options.bodyLimitBytes,
    trustProxy: false,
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

  // Liveness only. No authorization, chain or data access.
  app.get("/health", async () => ({ status: "ok" }));

  app.post(
    "/v1/customer-notes",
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

      if (result.status !== "AUTHORIZED") {
        return reply
          .code(httpStatusFor(result))
          .send({ status: outcomeFor(result), reason: result.reason });
      }

      // The agent may hold a valid authorization for something else. That must
      // never open this resource.
      if (result.action !== PROTECTED_ACTION || result.resource !== PROTECTED_RESOURCE) {
        return reply.code(403).send({ status: "DENIED", reason: "RESOURCE_NOT_PERMITTED" });
      }

      let notes: readonly CustomerNote[];

      try {
        notes = readNotes();
      } catch {
        return reply.code(500).send({ status: "ERROR", reason: "INTERNAL_ERROR" });
      }

      return reply.code(200).send({
        status: "AUTHORIZED",
        reason: result.reason,
        mandateId: result.mandateId,
        agentId: result.agentId,
        action: result.action,
        resource: result.resource,
        notes,
      });
    }
  );

  return app;
}

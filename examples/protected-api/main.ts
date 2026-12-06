import { ConfigError, loadConfig, type GatewayConfig } from "../../src/server/config.js";
import { createTokenBucket } from "../../src/server/rate-limiter.js";
import { createGatewayRuntime } from "../../src/server/runtime.js";
import { buildProtectedApi } from "./server.js";

// DEMO ONLY: protects one fake local resource. Uses the same configuration as
// the gateway (MEZAN_* variables) and its own port.
async function main(): Promise<void> {
  let config: GatewayConfig;

  try {
    config = loadConfig(process.env);
  } catch (error) {
    if (error instanceof ConfigError) {
      console.error(error.message);
    } else {
      console.error("INVALID_GATEWAY_CONFIGURATION");
    }

    process.exit(1);
  }

  const rawPort = process.env.MEZAN_PROTECTED_API_PORT ?? "8788";
  const port = Number(rawPort);

  if (!Number.isInteger(port) || port < 1 || port > 65_535) {
    console.error("INVALID_MEZAN_PROTECTED_API_PORT");
    process.exit(1);
  }

  const runtime = createGatewayRuntime(config);

  try {
    await runtime.preflight();
  } catch (error) {
    console.error(error instanceof Error ? error.message : "PREFLIGHT_FAILED");
    runtime.close();
    process.exit(1);
  }

  const app = buildProtectedApi({
    authorize: (request) => runtime.authorize(request),
    limiter: createTokenBucket(config.rateLimit),
    bodyLimitBytes: config.bodyLimitBytes,
  });

  let shuttingDown = false;

  async function shutdown(signal: string): Promise<void> {
    if (shuttingDown) {
      process.exit(1);
    }

    shuttingDown = true;
    console.error(`${signal} received; draining in-flight requests`);

    const force = setTimeout(() => {
      console.error("shutdown timed out");
      process.exit(1);
    }, config.shutdownTimeoutMs);

    force.unref();

    try {
      await app.close();
      runtime.close();
      process.exit(0);
    } catch {
      process.exit(1);
    }
  }

  process.on("SIGINT", () => void shutdown("SIGINT"));
  process.on("SIGTERM", () => void shutdown("SIGTERM"));

  await app.listen({ host: config.host, port });
  console.error(
    `mezan protected-api demo listening on ${config.host}:${port} (mock resource only)`
  );
}

main().catch(() => {
  console.error("PROTECTED_API_STARTUP_FAILED");
  process.exit(1);
});

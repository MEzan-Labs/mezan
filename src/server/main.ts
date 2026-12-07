import { buildGatewayApp } from "./app.js";
import { ConfigError, loadConfig, type GatewayConfig } from "./config.js";
import { createTokenBucket } from "./rate-limiter.js";
import { buildDiscoveryDocument } from "./discovery.js";
import { createGatewayRuntime } from "./runtime.js";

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

  const runtime = createGatewayRuntime(config);

  try {
    await runtime.preflight();
  } catch (error) {
    console.error(error instanceof Error ? error.message : "PREFLIGHT_FAILED");
    runtime.close();
    process.exit(1);
  }

  const app = buildGatewayApp({
    authorize: (request) => runtime.authorize(request),
    limiter: createTokenBucket(config.rateLimit),
    bodyLimitBytes: config.bodyLimitBytes,
    discovery: buildDiscoveryDocument(config),
  });

  let shuttingDown = false;

  async function shutdown(signal: string): Promise<void> {
    if (shuttingDown) {
      // A second signal forces exit.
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
      // Stops accepting connections and waits for in-flight requests.
      await app.close();
      runtime.close();
      process.exit(0);
    } catch {
      process.exit(1);
    }
  }

  process.on("SIGINT", () => void shutdown("SIGINT"));
  process.on("SIGTERM", () => void shutdown("SIGTERM"));

  await app.listen({ host: config.host, port: config.port });
  console.error(`mezan gateway listening on ${config.host}:${config.port} (authorization only)`);
}

main().catch(() => {
  console.error("GATEWAY_STARTUP_FAILED");
  process.exit(1);
});

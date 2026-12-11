import { runListAgentsCli } from "../src/owner/list-agents-cli.js";

// Thin wrapper: all logic lives in src/owner/list-agents-cli.ts.
// Usage: npx tsx scripts/list-agents.ts --owner 0x... [--db PATH] [--limit N] [--json]
// ethers prints progress notices (for example "failed to detect network, retry
// in 1s") with console.log, which writes to stdout and would corrupt --json
// output. Route console.log to stderr so stdout carries only this tool's output.
console.log = (...args: unknown[]): void => {
  console.error(...args);
};

async function main(): Promise<void> {
  const outcome = await runListAgentsCli(process.argv.slice(2), {
    env: process.env,
    stdout: (text) => process.stdout.write(text),
    stderr: (text) => process.stderr.write(text),
  });

  // A lookup still running at the deadline could keep the process alive, so
  // exit explicitly once the output has been flushed.
  process.stdout.write("", () => process.exit(outcome.exitCode));
}

main().catch(() => {
  process.stderr.write("error: UNEXPECTED_FAILURE\n");
  process.exit(4);
});

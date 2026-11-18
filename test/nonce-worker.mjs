import { parentPort, workerData } from "node:worker_threads";
import { DatabaseSync } from "node:sqlite";

const db = new DatabaseSync(workerData.databasePath);

db.exec("PRAGMA busy_timeout = 10000");

parentPort.postMessage("READY");

Atomics.wait(
  new Int32Array(workerData.sharedBuffer),
  0,
  0
);

try {
  const statement = db.prepare(`
    INSERT OR IGNORE INTO consumed_approval_nonces
      (chain_id, owner_address, nonce, consumed_at)
    VALUES (?, ?, ?, ?)
  `);

  const result = statement.run(
    "31337",
    workerData.ownerAddress.toLowerCase(),
    "777",
    1800000000000
  );

  parentPort.postMessage(
    Number(result.changes) === 1 ? "CONSUMED" : "ALREADY_CONSUMED"
  );
} catch (error) {
  parentPort.postMessage(`ERROR:${error.message}`);
} finally {
  db.close();
}

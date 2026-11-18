import { DatabaseSync } from "node:sqlite";
import { getAddress, isAddress } from "ethers";
import { z } from "zod";

const UINT256_MAX = (1n << 256n) - 1n;

const nonceInputSchema = z.object({
  chainId: z.number().int().positive().safe(),
  ownerAddress: z.string().refine(isAddress),
  nonce: z.union([
    z.bigint(),
    z.string().regex(/^(0|[1-9]\d{0,77})$/)
  ]),
  consumedAt: z.number().int().safe()
}).strict();

export type NonceConsumptionResult =
  | "CONSUMED"
  | "ALREADY_CONSUMED";

export class ApprovalNonceStore {
  private readonly db: DatabaseSync;

  constructor(databasePath: string) {
    this.db = new DatabaseSync(databasePath);

    this.db.exec("PRAGMA busy_timeout = 5000");
    this.db.exec("PRAGMA journal_mode = WAL");

    this.db.exec(`
      CREATE TABLE IF NOT EXISTS consumed_approval_nonces (
        chain_id TEXT NOT NULL,
        owner_address TEXT NOT NULL,
        nonce TEXT NOT NULL,
        consumed_at INTEGER NOT NULL,
        PRIMARY KEY (chain_id, owner_address, nonce)
      )
    `);
  }

  consume(input: {
    chainId: number;
    ownerAddress: string;
    nonce: bigint | string;
    consumedAt: number;
  }): NonceConsumptionResult {
    const parsed = nonceInputSchema.safeParse(input);

    if (!parsed.success) {
      throw new Error("INVALID_NONCE_INPUT");
    }

    const nonce = BigInt(parsed.data.nonce);

    if (nonce < 0n || nonce > UINT256_MAX) {
      throw new Error("INVALID_NONCE_INPUT");
    }

    const ownerAddress = getAddress(
      parsed.data.ownerAddress
    ).toLowerCase();

    const statement = this.db.prepare(`
      INSERT OR IGNORE INTO consumed_approval_nonces
        (chain_id, owner_address, nonce, consumed_at)
      VALUES (?, ?, ?, ?)
    `);

    const result = statement.run(
      String(parsed.data.chainId),
      ownerAddress,
      nonce.toString(),
      parsed.data.consumedAt
    );

    return Number(result.changes) === 1
      ? "CONSUMED"
      : "ALREADY_CONSUMED";
  }

  close(): void {
    this.db.close();
  }
}

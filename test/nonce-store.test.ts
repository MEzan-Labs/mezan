import { describe, it, expect } from "vitest";
import {
  mkdtempSync,
  rmSync
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ApprovalNonceStore } from "../src/identity/nonce-store.js";

const owner = "0x0000000000000000000000000000000000000001";

function withDatabase(
  run: (path: string) => void
): void {
  const directory = mkdtempSync(
    join(tmpdir(), "harbor-nonce-")
  );
  const path = join(directory, "test.db");

  try {
    run(path);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

describe("Approval nonce store", () => {
  it("consumes a nonce once", () => {
    withDatabase((path) => {
      const store = new ApprovalNonceStore(path);

      expect(store.consume({
        chainId: 31337,
        ownerAddress: owner,
        nonce: 1n,
        consumedAt: 1000
      })).toBe("CONSUMED");

      store.close();
    });
  });

  it("rejects reuse of an already consumed nonce", () => {
    withDatabase((path) => {
      const store = new ApprovalNonceStore(path);

      const input = {
        chainId: 31337,
        ownerAddress: owner,
        nonce: 1n,
        consumedAt: 1000
      };

      expect(store.consume(input)).toBe("CONSUMED");
      expect(store.consume(input)).toBe("ALREADY_CONSUMED");

      store.close();
    });
  });

  it("persists consumed nonces after reopening the database", () => {
    withDatabase((path) => {
      const first = new ApprovalNonceStore(path);

      expect(first.consume({
        chainId: 31337,
        ownerAddress: owner,
        nonce: 7n,
        consumedAt: 1000
      })).toBe("CONSUMED");

      first.close();

      const second = new ApprovalNonceStore(path);

      expect(second.consume({
        chainId: 31337,
        ownerAddress: owner,
        nonce: 7n,
        consumedAt: 2000
      })).toBe("ALREADY_CONSUMED");

      second.close();
    });
  });

  it("allows different owners to use the same nonce", () => {
    withDatabase((path) => {
      const store = new ApprovalNonceStore(path);

      expect(store.consume({
        chainId: 31337,
        ownerAddress: owner,
        nonce: 1n,
        consumedAt: 1000
      })).toBe("CONSUMED");

      expect(store.consume({
        chainId: 31337,
        ownerAddress: "0x0000000000000000000000000000000000000002",
        nonce: 1n,
        consumedAt: 1000
      })).toBe("CONSUMED");

      store.close();
    });
  });

  it("separates nonce consumption by chain", () => {
    withDatabase((path) => {
      const store = new ApprovalNonceStore(path);

      expect(store.consume({
        chainId: 31337,
        ownerAddress: owner,
        nonce: 1n,
        consumedAt: 1000
      })).toBe("CONSUMED");

      expect(store.consume({
        chainId: 99999,
        ownerAddress: owner,
        nonce: 1n,
        consumedAt: 1000
      })).toBe("CONSUMED");

      store.close();
    });
  });

  it("rejects duplicate consumption across independent connections", () => {
    withDatabase((path) => {
      const first = new ApprovalNonceStore(path);
      const second = new ApprovalNonceStore(path);

      const input = {
        chainId: 31337,
        ownerAddress: owner,
        nonce: 12n,
        consumedAt: 1000
      };

      const results = [
        first.consume(input),
        second.consume(input)
      ];

      expect(results.sort()).toEqual([
        "ALREADY_CONSUMED",
        "CONSUMED"
      ]);

      first.close();
      second.close();
    });
  });

  it("rejects a negative nonce", () => {
    withDatabase((path) => {
      const store = new ApprovalNonceStore(path);

      expect(() => store.consume({
        chainId: 31337,
        ownerAddress: owner,
        nonce: -1n,
        consumedAt: 1000
      })).toThrow("INVALID_NONCE_INPUT");

      store.close();
    });
  });

  it("rejects an invalid owner address", () => {
    withDatabase((path) => {
      const store = new ApprovalNonceStore(path);

      expect(() => store.consume({
        chainId: 31337,
        ownerAddress: "invalid",
        nonce: 1n,
        consumedAt: 1000
      })).toThrow("INVALID_NONCE_INPUT");

      store.close();
    });
  });
});

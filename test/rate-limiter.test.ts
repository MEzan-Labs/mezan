import { describe, expect, it } from "vitest";

import { createTokenBucket } from "../src/server/rate-limiter.js";

describe("createTokenBucket", () => {
  it("allows the burst, then refuses", () => {
    let now = 1_000;
    const bucket = createTokenBucket({ ratePerSecond: 20, burst: 40, nowMs: () => now });

    for (let i = 0; i < 40; i++) expect(bucket.tryTake()).toBe(true);

    expect(bucket.tryTake()).toBe(false);
  });

  it("refills at the configured rate and never above the burst", () => {
    let now = 0;
    const bucket = createTokenBucket({ ratePerSecond: 20, burst: 40, nowMs: () => now });

    for (let i = 0; i < 40; i++) bucket.tryTake();

    now += 100; // 2 tokens
    expect(bucket.tryTake()).toBe(true);
    expect(bucket.tryTake()).toBe(true);
    expect(bucket.tryTake()).toBe(false);

    now += 3_600_000; // an hour: capped at the burst
    let granted = 0;
    while (bucket.tryTake() && granted < 1_000) granted++;

    expect(granted).toBe(40);
  });

  it("does not refill when the clock goes backwards", () => {
    let now = 10_000;
    const bucket = createTokenBucket({ ratePerSecond: 20, burst: 2, nowMs: () => now });

    bucket.tryTake();
    bucket.tryTake();
    now = 0;

    expect(bucket.tryTake()).toBe(false);

    now = 10_000; // back to where `last` still is: no gain from the round trip
    expect(bucket.tryTake()).toBe(false);
  });

  it("rejects invalid configuration", () => {
    for (const [ratePerSecond, burst] of [[0, 1], [-1, 1], [1, 0], [Number.NaN, 1], [1, Number.POSITIVE_INFINITY]]) {
      expect(() => createTokenBucket({ ratePerSecond, burst })).toThrow("INVALID_RATE_LIMIT");
    }
  });
});

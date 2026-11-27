/**
 * Global token bucket (one bucket for the whole process, not per client).
 *
 * The gateway is private and localhost-only; this bounds how fast ANY caller
 * can drive signature verification, SQLite writes and chain reads. It uses a
 * monotonic clock so wall-clock changes cannot refill the bucket.
 */
export interface TokenBucket {
  tryTake(): boolean;
}

export function monotonicNowMs(): number {
  return Number(process.hrtime.bigint() / 1_000_000n);
}

export function createTokenBucket(options: {
  ratePerSecond: number;
  burst: number;
  nowMs?: () => number;
}): TokenBucket {
  const { ratePerSecond, burst } = options;
  const nowMs = options.nowMs ?? monotonicNowMs;

  if (
    !Number.isFinite(ratePerSecond) ||
    !Number.isFinite(burst) ||
    ratePerSecond <= 0 ||
    burst < 1
  ) {
    throw new Error("INVALID_RATE_LIMIT");
  }

  let tokens = burst;
  let last = nowMs();

  return {
    tryTake(): boolean {
      const now = nowMs();

      // A clock that goes backwards adds nothing and does not rewind `last`.
      if (now > last) {
        tokens = Math.min(burst, tokens + ((now - last) / 1000) * ratePerSecond);
        last = now;
      }

      if (tokens >= 1) {
        tokens -= 1;
        return true;
      }

      return false;
    },
  };
}

import { randomUUID } from 'node:crypto';

/**
 * Sliding-window-log rate limiter.
 *
 * Unlike a fixed window (which allows 2x the limit across a window boundary), this stores the
 * timestamp of every accepted hit and counts only those inside the trailing window, so the limit
 * holds for ANY interval of `windowMs`.
 *
 * All implementations share one interface:
 *   hit(key, limit, windowMs) -> { allowed, limit, remaining, resetSec, retryAfterSec }
 *
 *   remaining     hits still available in the current window
 *   resetSec      seconds until the oldest counted hit leaves the window (a slot frees up)
 *   retryAfterSec 0 when allowed, otherwise the same wait, minimum 1 (for the Retry-After header)
 */

const result = (allowed, limit, remaining, resetMs) => {
  const resetSec = Math.max(0, Math.ceil(resetMs / 1000));
  return {
    allowed,
    limit,
    remaining: Math.max(0, remaining),
    resetSec,
    retryAfterSec: allowed ? 0 : Math.max(1, resetSec),
  };
};

export class MemorySlidingWindow {
  constructor({ sweepEveryMs = 60_000 } = {}) {
    this.hits = new Map(); // key -> { times: number[], windowMs }
    this.timer = setInterval(() => this.sweep(), sweepEveryMs);
    this.timer.unref?.();
  }

  async hit(key, limit, windowMs, now = Date.now()) {
    const entry = this.hits.get(key) ?? { times: [], windowMs };
    entry.windowMs = windowMs;
    const cutoff = now - windowMs;
    entry.times = entry.times.filter((t) => t > cutoff);

    const allowed = entry.times.length < limit;
    if (allowed) entry.times.push(now);
    this.hits.set(key, entry);

    const resetMs = entry.times.length ? entry.times[0] + windowMs - now : 0;
    return result(allowed, limit, limit - entry.times.length, resetMs);
  }

  sweep(now = Date.now()) {
    for (const [key, entry] of this.hits) {
      const last = entry.times[entry.times.length - 1];
      if (last === undefined || last <= now - entry.windowMs) this.hits.delete(key);
    }
  }

  close() {
    clearInterval(this.timer);
  }
}

// Atomic in Redis: trim, count, conditionally add, report reset time, all in one Lua call so
// concurrent requests (or multiple app instances) cannot race past the limit.
// Shared by the ioredis (TCP) and Upstash (REST) adapters.
export const SLIDING_WINDOW_LUA = `
local key    = KEYS[1]
local now    = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local limit  = tonumber(ARGV[3])
local member = ARGV[4]
redis.call('ZREMRANGEBYSCORE', key, 0, now - window)
local count = redis.call('ZCARD', key)
local allowed = 0
if count < limit then
  redis.call('ZADD', key, now, member)
  redis.call('PEXPIRE', key, window)
  count = count + 1
  allowed = 1
end
local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
local resetMs = 0
if oldest[2] then resetMs = tonumber(oldest[2]) + window - now end
return {allowed, limit - count, resetMs}
`;

export class RedisSlidingWindow {
  /** @param redis an ioredis client (works with Upstash's rediss:// TCP endpoint too) */
  constructor(redis, { prefix = 'rl:' } = {}) {
    this.redis = redis;
    this.prefix = prefix;
  }

  async hit(key, limit, windowMs, now = Date.now()) {
    const [allowed, remaining, resetMs] = await this.redis.eval(
      SLIDING_WINDOW_LUA,
      1,
      this.prefix + key,
      now,
      windowMs,
      limit,
      `${now}-${randomUUID()}`,
    );
    return result(Number(allowed) === 1, limit, Number(remaining), Number(resetMs));
  }

  async close() {
    await this.redis.quit();
  }
}

/**
 * Upstash Redis over its REST API (`@upstash/redis`): the right choice from serverless / edge
 * runtimes where raw TCP is unavailable. Same Lua script, same semantics.
 *
 * @param redis an `@upstash/redis` client, e.g. `Redis.fromEnv()`; only `eval(script, keys, args)` is used
 */
export class UpstashSlidingWindow {
  constructor(redis, { prefix = 'rl:' } = {}) {
    this.redis = redis;
    this.prefix = prefix;
  }

  async hit(key, limit, windowMs, now = Date.now()) {
    const [allowed, remaining, resetMs] = await this.redis.eval(
      SLIDING_WINDOW_LUA,
      [this.prefix + key],
      [now, windowMs, limit, `${now}-${randomUUID()}`],
    );
    return result(Number(allowed) === 1, limit, Number(remaining), Number(resetMs));
  }

  async close() {} // REST client holds no connection
}

/**
 * Wraps a shared limiter (Redis/Upstash) with an explicit outage policy, because "what happens
 * when the limiter itself is down" is a security decision, not an implementation detail:
 *
 *  - keys starting with a `failClosedPrefixes` entry (login, refresh) are DENIED during an
 *    outage: brute-force protection must not vanish just because Redis did.
 *  - everything else falls back to a per-process in-memory limiter, so the API keeps serving
 *    with approximate (per-instance) limits.
 */
export class ResilientLimiter {
  constructor(
    primary,
    {
      failClosedPrefixes = ['login:', 'refresh:'],
      fallback = new MemorySlidingWindow(),
      timeoutMs = 250,
      onError = null,
    } = {},
  ) {
    Object.assign(this, { primary, failClosedPrefixes, fallback, timeoutMs, onError });
  }

  async hit(key, limit, windowMs) {
    let timer;
    try {
      return await Promise.race([
        this.primary.hit(key, limit, windowMs),
        new Promise((_, rej) => {
          timer = setTimeout(() => rej(new Error('rate limiter timeout')), this.timeoutMs);
        }),
      ]);
    } catch (err) {
      try {
        this.onError?.(err, key);
      } catch {}
      if (this.failClosedPrefixes.some((p) => key.startsWith(p))) {
        return { allowed: false, limit, remaining: 0, resetSec: 5, retryAfterSec: 5 };
      }
      return this.fallback.hit(key, limit, windowMs);
    } finally {
      clearTimeout(timer);
    }
  }

  async close() {
    this.fallback.close?.();
    await this.primary.close?.();
  }
}

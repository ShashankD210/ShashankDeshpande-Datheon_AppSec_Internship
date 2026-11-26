/**
 * Fixed-window limiter. In-memory means per-instance only: use Redis/Upstash in production.
 * Limit is read per call from RATE_LIMIT_MAX (default 30/min) so CI can raise it for scanners.
 */
const hits = new Map<string, { n: number; reset: number }>();
const MAX_KEYS = 10_000;

export function rateLimit(key: string, limit?: number, windowMs = 60_000) {
  const max = limit ?? (Number(process.env.RATE_LIMIT_MAX ?? "30") || 30);
  const now = Date.now();

  if (hits.size > MAX_KEYS) {
    for (const [k, v] of hits) if (v.reset < now) hits.delete(k);
    if (hits.size > MAX_KEYS) hits.clear(); // last resort: bound memory under an IP-flood
  }

  const e = hits.get(key);
  if (!e || e.reset < now) {
    hits.set(key, { n: 1, reset: now + windowMs });
    return { allowed: true, retryAfter: 0 };
  }
  e.n += 1;
  return { allowed: e.n <= max, retryAfter: Math.ceil((e.reset - now) / 1000) };
}

/** Test helper. */
export const _resetRateLimit = () => hits.clear();

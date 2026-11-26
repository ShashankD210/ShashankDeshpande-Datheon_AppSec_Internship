import { NextResponse } from "next/server";

const BASE = { "Cache-Control": "no-store", "Content-Type": "application/json; charset=utf-8" };

export const ok = (body: unknown) => NextResponse.json(body, { headers: BASE });

/** One uniform response for malformed and unknown IDs: no enumeration oracle. */
export const notFound = () =>
  NextResponse.json({ error: "not_found" }, { status: 404, headers: BASE });

export const tooMany = (retryAfter: number) =>
  NextResponse.json(
    { error: "rate_limited" },
    { status: 429, headers: { ...BASE, "Retry-After": String(retryAfter) } },
  );

/**
 * Client IP for rate limiting. X-Forwarded-For is client-controllable on its left side,
 * so we take the entry appended by OUR proxy: `parts.length - TRUSTED_PROXY_HOPS`.
 * Set TRUSTED_PROXY_HOPS to the number of reverse proxies you run (default 1).
 */
export function clientIp(req: Request): string {
  const hops = Math.max(1, Number(process.env.TRUSTED_PROXY_HOPS ?? "1") || 1);
  const parts = (req.headers.get("x-forwarded-for") ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  if (parts.length === 0) return "unknown";
  return parts[Math.max(0, parts.length - hops)];
}

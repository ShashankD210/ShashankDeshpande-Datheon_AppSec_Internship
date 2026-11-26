// lib/csrf.ts
// Custom Route Handlers using cookie sessions get no automatic CSRF protection.
// For state-changing methods we require the request to be same-origin:
//   - If an Origin header is present it must match this site.
//   - If it is absent, Sec-Fetch-Site must not say "cross-site".
// Pair this with SameSite=Lax (NextAuth default) session cookies.

const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

function allowedOrigins(req: Request): Set<string> {
  const allowed = new Set<string>();
  const host = req.headers.get("x-forwarded-host") ?? req.headers.get("host");
  if (host) {
    allowed.add(`https://${host}`);
    if (process.env.NODE_ENV !== "production") allowed.add(`http://${host}`);
  }
  if (process.env.NEXTAUTH_URL) {
    try {
      allowed.add(new URL(process.env.NEXTAUTH_URL).origin);
    } catch {
      /* ignore malformed NEXTAUTH_URL */
    }
  }
  return allowed;
}

export function isCrossSiteWrite(req: Request): boolean {
  if (SAFE_METHODS.has(req.method.toUpperCase())) return false;

  const origin = req.headers.get("origin");
  if (origin) return !allowedOrigins(req).has(origin);

  return req.headers.get("sec-fetch-site") === "cross-site";
}

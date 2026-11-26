// middleware.ts  (project root)
//
// Edge-level gate: rejects unauthenticated calls to /api/* early and adds security headers.
// This is DEFENSE IN DEPTH ONLY. Middleware cannot check object ownership (no DB access
// at the edge, and CVE-2025-29927 showed middleware can be bypassed on unpatched Next.js
// versions). Per-route withAuth + the data-access layer remain the real authorization.

import { NextResponse, type NextRequest } from "next/server";
import { getToken } from "next-auth/jwt";

const PUBLIC_API = [/^\/api\/auth\//, /^\/api\/health$/];

function harden(res: NextResponse) {
  res.headers.set("X-Content-Type-Options", "nosniff");
  res.headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
  res.headers.set("X-Frame-Options", "DENY");
  // This API serves JSON only: no scripts, styles, frames or subresources are ever needed.
  res.headers.set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'");
  res.headers.set("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  if (process.env.NODE_ENV === "production") {
    res.headers.set("Strict-Transport-Security", "max-age=63072000; includeSubDomains");
  }
  return res;
}

export async function middleware(req: NextRequest) {
  const { pathname } = req.nextUrl;

  if (pathname.startsWith("/api/") && !PUBLIC_API.some((r) => r.test(pathname))) {
    const token = await getToken({ req, secret: process.env.NEXTAUTH_SECRET });
    if (!token?.email) {
      return harden(
        NextResponse.json(
          { error: { code: "unauthenticated", message: "Authentication required." } },
          { status: 401, headers: { "Cache-Control": "no-store", "WWW-Authenticate": "Bearer" } }
        )
      );
    }
  }

  return harden(NextResponse.next());
}

export const config = { matcher: ["/api/:path*"] };

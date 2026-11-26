// examples/nextjs/middleware.js
//
// ILLUSTRATIVE: Next.js is not a dependency of this repo, so this file is not executed by the test
// suite. The verifier it relies on (src/edge/verifyJwt.js) IS tested against tokens signed by the
// real server. Copy that file into your Next.js project (or publish it as a package) and adjust
// the import below.
//
// Architecture: the Express auth module (src/app.js) owns login / refresh / logout and sets the
// HttpOnly cookies. This middleware runs at the edge in front of your pages and does a cheap
// signature + expiry check so unauthenticated visitors never reach protected routes. It cannot
// see revocations, so your API must still call TokenService.verifyAccess() (the requireAuth
// middleware does) for the authoritative decision.

import { NextResponse } from 'next/server';
import { verifyHs256Jwt } from './lib/verifyJwt.js'; // copy of src/edge/verifyJwt.js

const keys = [{ kid: 'k-current', key: new TextEncoder().encode(process.env.SESSION_SECRET) }];
// During key rotation also accept the previous key:
if (process.env.SESSION_SECRET_PREV) keys.push({ kid: 'k-prev', key: new TextEncoder().encode(process.env.SESSION_SECRET_PREV) });

export const config = { matcher: ['/dashboard/:path*', '/account/:path*', '/api/private/:path*'] };

export async function middleware(request) {
  // Next.js Cookies API: request.cookies. The value is readable here (server side) but was never
  // readable by page JavaScript because the cookie is HttpOnly.
  const token = request.cookies.get('__Host-at')?.value;
  const claims = token
    ? await verifyHs256Jwt(token, keys, { issuer: 'secure-session-demo', audience: 'secure-session-demo-api' })
    : null;

  if (claims) return NextResponse.next();

  if (request.nextUrl.pathname.startsWith('/api/')) {
    return NextResponse.json({ error: 'unauthenticated' }, { status: 401 });
  }
  // Access token missing/expired: send the browser to a page that calls POST /auth/refresh
  // (with the X-CSRF header) and then returns, or to the login page.
  const url = new URL('/login', request.url);
  url.searchParams.set('next', request.nextUrl.pathname);
  return NextResponse.redirect(url);
}

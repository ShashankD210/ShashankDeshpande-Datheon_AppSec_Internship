import express from 'express';
import { hashPassword, verifyPassword } from './passwords.js';

export const ACCESS_COOKIE = '__Host-at'; // __Host-: Secure, Path=/, no Domain => can't be set by subdomains
export const REFRESH_COOKIE = '__Secure-rt'; // Path=/auth: only ever sent to the auth endpoints

export const DEFAULT_LIMITS = {
  loginIp: { limit: 20, windowMs: 5 * 60_000 }, // credential stuffing from one IP
  // Keyed on (ip, account): an attacker hammering "alice" only locks THEMSELVES out, not Alice.
  loginPair: { limit: 5, windowMs: 15 * 60_000 },
  // Looser ceiling per account across ALL IPs: catches distributed guessing without letting a
  // single source trivially lock a victim out.
  loginAccount: { limit: 20, windowMs: 60 * 60_000 },
  refreshIp: { limit: 30, windowMs: 5 * 60_000 },
  apiIp: { limit: 120, windowMs: 60_000 }, // per-IP request budget
  apiSession: { limit: 60, windowMs: 60_000 }, // per-session (token) request budget
  authFailIp: { limit: 20, windowMs: 10 * 60_000 }, // invalid/forged/guessed tokens
};

export function parseCookies(header = '') {
  const out = {};
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}

function setCookie(name, value, { maxAgeSec, path, sameSite }) {
  return `${name}=${value}; Max-Age=${maxAgeSec}; Path=${path}; HttpOnly; Secure; SameSite=${sameSite}`;
}

// Express 4 does not catch rejected promises from async handlers; without this a store/Redis
// error would leave the request hanging.
const ah = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

const clientMeta = (req) => ({ ip: req.ip, ua: (req.get('user-agent') ?? '').slice(0, 200) });

/**
 * Reusable authentication module. Mount the pieces in any Express app:
 *
 *   const auth = await createAuth({ tokens, limiter, users, origin });
 *   app.set('trust proxy', 1);                 // if behind a proxy, so req.ip is the client
 *   app.use('/auth', auth.authRouter);         // POST /login /refresh /logout
 *   app.use('/api', auth.apiIpLimiter);        // per-IP budget + X-RateLimit-* headers
 *   app.use('/api/sessions', auth.sessionsRouter);
 *   app.get('/api/private', auth.requireAuth, handler);   // req.auth = { sub, sid }
 *   app.use(auth.errorHandler());
 *
 * @param {object} deps
 * @param {import('./tokens.js').TokenService} deps.tokens
 * @param {{hit: Function}} deps.limiter
 * @param {Map<string,{id:string,name:string,hash:string}>} deps.users  keyed by lowercase username
 * @param {string} deps.origin    exact browser origin allowed to call state-changing endpoints
 * @param {object} [deps.limits]
 * @param {'Lax'|'Strict'} [deps.sameSite]  SameSite for the ACCESS cookie (default Lax). The
 *        refresh cookie is path-scoped to /auth and only used by POSTs, so it is always Strict.
 */
export async function createAuth({ tokens, limiter, users, origin, limits = DEFAULT_LIMITS, sameSite = 'Lax' }) {
  if (!['Lax', 'Strict'].includes(sameSite)) throw new Error("sameSite must be 'Lax' or 'Strict'");

  // Used to burn equal CPU for unknown usernames, so response time doesn't reveal which accounts exist.
  const dummyHash = await hashPassword('dummy-password-for-timing');

  // ---- rate-limit response headers --------------------------------------------------------
  // Headers describe the MOST RESTRICTIVE limiter that applied to the request, so clients see
  // the budget that will actually run out first.
  const setRate = (res, r) => {
    res.locals.rate = r;
    res.set({
      'X-RateLimit-Limit': String(r.limit),
      'X-RateLimit-Remaining': String(r.remaining),
      'X-RateLimit-Reset': String(r.resetSec),
    });
  };
  const applyRate = (res, r) => {
    const cur = res.locals.rate;
    if (!cur || r.remaining < cur.remaining || (r.remaining === cur.remaining && r.limit < cur.limit)) setRate(res, r);
  };
  const tooMany = (res, r) => {
    setRate(res, r); // the limiter that blocked is the one we describe
    res.set('Retry-After', String(r.retryAfterSec));
    return res.status(429).json({ error: 'too_many_requests' });
  };

  // ---- CSRF -------------------------------------------------------------------------------
  // Defence in depth on top of SameSite (Lax still sends cookies on top-level GET navigations,
  // and SameSite is not a substitute for CSRF protection):
  //  1) Origin header, when present, must match exactly
  //  2) a custom header, which cross-site forms cannot send and cross-origin fetch cannot send
  //     without a CORS preflight (which this server never approves)
  function csrf(req, res, next) {
    const o = req.get('origin');
    if (o && o !== origin) return res.status(403).json({ error: 'bad_origin' });
    if (req.get('x-csrf') !== '1') return res.status(403).json({ error: 'missing_csrf_header' });
    next();
  }

  function issueCookies(res, { access, refresh }) {
    res.append('Set-Cookie', setCookie(ACCESS_COOKIE, access, { maxAgeSec: tokens.accessTtlSec, path: '/', sameSite }));
    res.append('Set-Cookie', setCookie(REFRESH_COOKIE, refresh, { maxAgeSec: tokens.refreshIdleSec, path: '/auth', sameSite: 'Strict' }));
  }
  function clearCookies(res) {
    res.append('Set-Cookie', setCookie(ACCESS_COOKIE, '', { maxAgeSec: 0, path: '/', sameSite }));
    res.append('Set-Cookie', setCookie(REFRESH_COOKIE, '', { maxAgeSec: 0, path: '/auth', sameSite: 'Strict' }));
  }

  // ---- middleware -------------------------------------------------------------------------

  /** Per-IP request budget for everything under the mount point. */
  const apiIpLimiter = ah(async (req, res, next) => {
    const r = await limiter.hit(`api:ip:${req.ip}`, limits.apiIp.limit, limits.apiIp.windowMs);
    applyRate(res, r);
    if (!r.allowed) return tooMany(res, r);
    next();
  });

  /** Verifies the signed cookie (signature, expiry, issuer, audience, revocation) then applies the per-session budget. */
  const requireAuth = ah(async (req, res, next) => {
    const token = parseCookies(req.headers.cookie)[ACCESS_COOKIE];
    const claims = token && (await tokens.verifyAccess(token));
    if (claims) {
      const r = await limiter.hit(`api:sid:${claims.sid}`, limits.apiSession.limit, limits.apiSession.windowMs);
      applyRate(res, r);
      if (!r.allowed) return tooMany(res, r);
      req.auth = claims;
      return next();
    }
    // Every bad/forged/expired credential counts against the caller's IP, so automated guessing
    // is throttled long before it matters (256-bit tokens are unguessable anyway; this bounds
    // noise, scanning and DoS cost).
    const f = await limiter.hit(`authfail:ip:${req.ip}`, limits.authFailIp.limit, limits.authFailIp.windowMs);
    applyRate(res, f);
    if (!f.allowed) return tooMany(res, f);
    res.status(401).json({ error: 'unauthenticated' });
  });

  // ---- /auth routes -----------------------------------------------------------------------

  const authRouter = express.Router();
  authRouter.use(express.json({ limit: '10kb' }));

  authRouter.post(
    '/login',
    csrf,
    ah(async (req, res) => {
      const username = String(req.body?.username ?? '').toLowerCase().slice(0, 64);
      const password = String(req.body?.password ?? '').slice(0, 256);

      const L = limits;
      const checks = await Promise.all([
        limiter.hit(`login:ip:${req.ip}`, L.loginIp.limit, L.loginIp.windowMs),
        limiter.hit(`login:pair:${req.ip}:${username}`, L.loginPair.limit, L.loginPair.windowMs),
        limiter.hit(`login:acct:${username}`, L.loginAccount.limit, L.loginAccount.windowMs),
      ]);
      checks.forEach((c) => applyRate(res, c));
      const blocked = checks.find((c) => !c.allowed);
      if (blocked) return tooMany(res, blocked);

      const user = users.get(username);
      const ok = await verifyPassword(password, user?.hash ?? dummyHash);
      if (!user || !ok) return res.status(401).json({ error: 'invalid_credentials' });

      // OWASP: use a fresh session identifier after authentication and destroy the old one
      // (session-fixation defence). A new family (new IDs) is minted below; here we kill any
      // session this browser was already carrying.
      await tokens.revokeByRefresh(parseCookies(req.headers.cookie)[REFRESH_COOKIE]);

      const { family, refresh } = await tokens.createSession(user.id, clientMeta(req));
      const access = await tokens.issueAccess(user.id, family);
      issueCookies(res, { access, refresh });
      // No token in the body: JavaScript on the page never sees either token.
      res.json({ user: { id: user.id, name: user.name } });
    }),
  );

  authRouter.post(
    '/refresh',
    csrf,
    ah(async (req, res) => {
      const r = await limiter.hit(`refresh:ip:${req.ip}`, limits.refreshIp.limit, limits.refreshIp.windowMs);
      applyRate(res, r);
      if (!r.allowed) return tooMany(res, r);

      const next = await tokens.rotate(parseCookies(req.headers.cookie)[REFRESH_COOKIE], clientMeta(req));
      if (!next) {
        clearCookies(res);
        return res.status(401).json({ error: 'invalid_refresh' });
      }
      const access = await tokens.issueAccess(next.sub, next.family);
      issueCookies(res, { access, refresh: next.refresh });
      res.json({ ok: true });
    }),
  );

  authRouter.post(
    '/logout',
    csrf,
    ah(async (req, res) => {
      const cookies = parseCookies(req.headers.cookie);
      await tokens.revokeByRefresh(cookies[REFRESH_COOKIE]);
      const claims = cookies[ACCESS_COOKIE] && (await tokens.verifyAccess(cookies[ACCESS_COOKIE]));
      if (claims) await tokens.revokeFamily(claims.sid);
      clearCookies(res);
      // Also ask the browser to drop cookies and any Web Storage left behind (OWASP: clear client state on logout).
      res.set('Clear-Site-Data', '"cookies", "storage"');
      res.status(204).end();
    }),
  );

  // ---- session management -----------------------------------------------------------------

  const sessionsRouter = express.Router();

  sessionsRouter.get(
    '/',
    requireAuth,
    ah(async (req, res) => {
      const sessions = await tokens.listSessions(req.auth.sub);
      res.json({ sessions: sessions.map((s) => ({ ...s, current: s.id === req.auth.sid })) });
    }),
  );

  sessionsRouter.delete(
    '/:id',
    csrf,
    requireAuth,
    ah(async (req, res) => {
      // Only sessions belonging to the caller are revocable (no IDOR).
      const mine = (await tokens.listSessions(req.auth.sub)).some((s) => s.id === req.params.id);
      if (!mine) return res.status(404).json({ error: 'not_found' });
      await tokens.revokeFamily(req.params.id);
      if (req.params.id === req.auth.sid) clearCookies(res);
      res.status(204).end();
    }),
  );

  // Revokes every session for this user (all devices). Use after password change or suspected theft.
  sessionsRouter.post(
    '/revoke-all',
    csrf,
    requireAuth,
    ah(async (req, res) => {
      const revoked = await tokens.revokeAllForUser(req.auth.sub, clientMeta(req));
      clearCookies(res);
      res.json({ revoked });
    }),
  );

  /** Generic error handler: never leak internals; fail closed. Register last. */
  const errorHandler =
    (onError) =>
    // eslint-disable-next-line no-unused-vars
    (err, req, res, next) => {
      try {
        onError?.(err);
      } catch {}
      if (res.headersSent) return;
      if (err?.type === 'entity.too.large') return res.status(413).json({ error: 'payload_too_large' });
      if (err?.type === 'entity.parse.failed') return res.status(400).json({ error: 'bad_json' });
      res.status(500).json({ error: 'internal_error' });
    };

  return { authRouter, sessionsRouter, requireAuth, apiIpLimiter, csrf, errorHandler };
}

/** Example application wiring the module together (this is what `npm start` and the tests run). */
export async function createApp({ tokens, limiter, users, origin, limits = DEFAULT_LIMITS, trustProxy = false, sameSite = 'Lax', onError }) {
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', trustProxy);

  app.use((req, res, next) => {
    res.set({
      'Cache-Control': 'no-store',
      'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
      'X-Content-Type-Options': 'nosniff',
      'Strict-Transport-Security': 'max-age=63072000; includeSubDomains',
      'Referrer-Policy': 'no-referrer',
    });
    next();
  });

  const auth = await createAuth({ tokens, limiter, users, origin, limits, sameSite });

  // Liveness probe for load balancers / containers. No auth, no state, no secrets.
  app.get('/healthz', (req, res) => res.json({ ok: true }));

  app.use('/auth', auth.authRouter);
  app.use('/api', auth.apiIpLimiter);
  app.use('/api/sessions', auth.sessionsRouter);

  app.get('/api/me', auth.requireAuth, (req, res) => {
    const user = [...users.values()].find((u) => u.id === req.auth.sub);
    res.json({ id: user.id, name: user.name });
  });

  app.use(auth.errorHandler(onError));
  return app;
}

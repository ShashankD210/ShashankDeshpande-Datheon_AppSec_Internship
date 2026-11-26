import jwt from 'jsonwebtoken';
import { randomBytes, randomUUID, createHash } from 'node:crypto';
import { MemoryTokenStore } from './stores.js';

const sha256 = (s) => createHash('sha256').update(s).digest('base64url');

const verifyAsync = (token, getKey, options) =>
  new Promise((resolve, reject) =>
    jwt.verify(token, getKey, options, (err, payload) => (err ? reject(err) : resolve(payload))),
  );

/**
 * Two-token design:
 *
 *  - Access token: short-lived (minutes) signed JWT (HS256, pinned algorithm, `kid` for key
 *    rotation). Signature/claims are verified statelessly; one cheap store lookup checks the
 *    session family is still live so logout / theft detection take effect immediately.
 *
 *  - Refresh token: opaque 256-bit random value. Only its SHA-256 is stored, so a store dump
 *    does not yield usable tokens. Single-use: each refresh issues a new one. Presenting an
 *    already-used token means it was copied, so the whole family is revoked.
 *
 * State lives in a pluggable store (MemoryTokenStore for dev/tests, RedisTokenStore for
 * production). `onEvent` receives security events (reuse_detected, ...) for logging/alerting.
 */
export class TokenService {
  constructor({
    keys, // [{ kid, key: Uint8Array }] first signs, all verify
    store = new MemoryTokenStore(),
    issuer = 'secure-session-demo',
    audience = 'secure-session-demo-api',
    // Defaults follow the OWASP Session Management guidance for a low-risk app (idle 15-30 min,
    // absolute timeout of hours). Tighten for high-value apps (idle ~5-15 min, absolute 4h).
    accessTtlSec = 10 * 60,
    refreshIdleSec = 30 * 60, // idle timeout: a session unused this long needs a fresh login
    sessionAbsoluteSec = 8 * 3600, // absolute timeout regardless of activity
    // Opt-in tolerance for two tabs refreshing at the same instant. 0 = strict.
    reuseGraceMs = 0,
    onEvent = null,
  }) {
    if (!keys?.length) throw new Error('at least one signing key required');
    this.keys = keys.map((k) => ({ kid: k.kid, key: Buffer.from(k.key) }));
    this.keyMap = new Map(this.keys.map((k) => [k.kid, k.key]));
    this.store = store;
    this.issuer = issuer;
    this.audience = audience;
    this.accessTtlSec = accessTtlSec;
    this.refreshIdleSec = refreshIdleSec;
    this.sessionAbsoluteSec = sessionAbsoluteSec;
    this.reuseGraceMs = reuseGraceMs;
    this.onEvent = onEvent;
  }

  #emit(event) {
    try {
      this.onEvent?.({ at: new Date().toISOString(), ...event });
    } catch {
      /* alerting must never break auth */
    }
  }

  // ---------- access tokens ----------

  async issueAccess(sub, family) {
    // HMAC-SHA256 (HS256). `kid` selects the signing key so keys can be rotated.
    return jwt.sign({ sid: family }, this.keys[0].key, {
      algorithm: 'HS256',
      keyid: this.keys[0].kid,
      subject: sub,
      issuer: this.issuer,
      audience: this.audience,
      expiresIn: this.accessTtlSec,
      jwtid: randomUUID(),
    });
  }

  /** @returns {{sub: string, sid: string} | null} */
  async verifyAccess(token) {
    let payload;
    try {
      payload = await verifyAsync(
        token,
        (header, cb) => {
          const key = this.keyMap.get(header.kid);
          return key ? cb(null, key) : cb(new Error('unknown kid'));
        },
        {
          issuer: this.issuer,
          audience: this.audience,
          algorithms: ['HS256'], // never trust the header's alg ("none" / algorithm confusion)
          clockTolerance: 5,
        },
      );
    } catch {
      return null;
    }
    // Store errors are NOT swallowed: if the store is down we must not silently accept tokens.
    if (!(await this.store.isActive(payload.sid))) return null;
    return { sub: payload.sub, sid: payload.sid };
  }

  // ---------- refresh tokens / sessions ----------

  async createSession(sub, meta = {}) {
    const family = randomUUID();
    const now = Date.now();
    await this.store.createFamily(family, {
      sub,
      absoluteExp: now + this.sessionAbsoluteSec * 1000,
      createdAt: now,
      ip: meta.ip,
      ua: meta.ua,
    });
    const refresh = await this.#mintRefresh(sub, family);
    return { family, refresh };
  }

  async #mintRefresh(sub, family) {
    const token = randomBytes(32).toString('base64url');
    await this.store.putRefresh(sha256(token), { sub, family, exp: Date.now() + this.refreshIdleSec * 1000 });
    return token;
  }

  /** Consume a refresh token, return a fresh one. Null on any failure. */
  async rotate(token, meta = {}) {
    if (typeof token !== 'string' || token.length < 20 || token.length > 100) return null;
    const newToken = randomBytes(32).toString('base64url');
    const now = Date.now();
    const res = await this.store.rotate({
      hash: sha256(token),
      newHash: sha256(newToken),
      newExp: now + this.refreshIdleSec * 1000,
      now,
      graceMs: this.reuseGraceMs,
    });
    if (res.status === 'reuse') {
      this.#emit({ type: 'refresh_reuse_detected', sub: res.sub, family: res.family, ip: meta.ip, ua: meta.ua });
      return null;
    }
    if (res.status === 'grace') {
      this.#emit({ type: 'refresh_reuse_within_grace', sub: res.sub, family: res.family, ip: meta.ip });
    }
    if (res.status !== 'ok' && res.status !== 'grace') return null;
    return { sub: res.sub, family: res.family, refresh: newToken };
  }

  async revokeByRefresh(token) {
    if (typeof token !== 'string') return;
    const family = await this.store.familyOfRefresh(sha256(token));
    if (family) await this.store.revokeFamily(family);
  }

  revokeFamily(family) {
    return this.store.revokeFamily(family);
  }

  /** "Log out everywhere". */
  async revokeAllForUser(sub, meta = {}) {
    const n = await this.store.revokeAllForUser(sub);
    this.#emit({ type: 'sessions_revoked_all', sub, count: n, ip: meta.ip });
    return n;
  }

  listSessions(sub) {
    return this.store.listSessions(sub);
  }

  sweep() {
    return this.store.sweep();
  }
}

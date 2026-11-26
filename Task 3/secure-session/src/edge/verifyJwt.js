/**
 * Edge-runtime-safe HS256 JWT verifier (Web Crypto only: no Node APIs, no dependencies), so it
 * can run in Next.js `middleware.js`, Cloudflare Workers, Vercel Edge, Deno, etc., where the
 * `jsonwebtoken` package (which needs Node's crypto) is unavailable.
 *
 * What it checks: algorithm is exactly HS256 (rejects "none" and anything else), key selected by
 * `kid`, constant-time HMAC verification (crypto.subtle.verify), `exp` present and not expired,
 * `nbf`, and optionally `iss` / `aud`.
 *
 * What it CANNOT check: whether the session was revoked (logout / theft detection). That needs
 * the token store. Treat this as a cheap first filter at the edge and let your API (which calls
 * TokenService.verifyAccess) be the authoritative check.
 *
 * @param {string} token
 * @param {{kid: string, key: Uint8Array}[]} keys   same keys the signer uses
 * @param {{issuer?: string, audience?: string, nowSec?: number, clockToleranceSec?: number}} [opts]
 * @returns {Promise<object|null>} the claims, or null if anything is wrong
 */
const enc = new TextEncoder();
const dec = new TextDecoder();

function b64urlDecode(s) {
  if (!/^[A-Za-z0-9_-]*$/.test(s)) throw new Error('bad base64url');
  const pad = '='.repeat((4 - (s.length % 4)) % 4);
  const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/') + pad);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

export async function verifyHs256Jwt(token, keys, { issuer, audience, nowSec = Math.floor(Date.now() / 1000), clockToleranceSec = 5 } = {}) {
  try {
    if (typeof token !== 'string' || token.length > 4096) return null;
    const parts = token.split('.');
    if (parts.length !== 3) return null;
    const [h, p, s] = parts;

    const header = JSON.parse(dec.decode(b64urlDecode(h)));
    if (header.alg !== 'HS256') return null; // pin the algorithm: no "none", no RS/HS confusion

    const entry = keys.find((k) => k.kid === header.kid);
    if (!entry) return null;

    const key = await crypto.subtle.importKey('raw', entry.key, { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']);
    const valid = await crypto.subtle.verify('HMAC', key, b64urlDecode(s), enc.encode(`${h}.${p}`)); // constant-time
    if (!valid) return null;

    const claims = JSON.parse(dec.decode(b64urlDecode(p)));
    if (typeof claims.exp !== 'number' || claims.exp + clockToleranceSec <= nowSec) return null;
    if (typeof claims.nbf === 'number' && claims.nbf - clockToleranceSec > nowSec) return null;
    if (issuer && claims.iss !== issuer) return null;
    if (audience) {
      const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
      if (!aud.includes(audience)) return null;
    }
    return claims;
  } catch {
    return null;
  }
}

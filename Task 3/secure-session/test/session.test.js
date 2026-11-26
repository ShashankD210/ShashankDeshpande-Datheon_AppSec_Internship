import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import Redis from 'ioredis';
import { createApp, DEFAULT_LIMITS } from '../src/app.js';
import { TokenService } from '../src/tokens.js';
import { MemoryTokenStore, RedisTokenStore } from '../src/stores.js';
import { MemorySlidingWindow, RedisSlidingWindow, ResilientLimiter } from '../src/rateLimiter.js';
import { hashPassword } from '../src/passwords.js';

const ORIGIN = 'https://app.example.com';
const REDIS_URL = process.env.TEST_REDIS_URL ?? 'redis://127.0.0.1:6390';
const enc = (s) => new TextEncoder().encode(s);

// Probe Redis once; Redis-backed tests are skipped (not failed) if it is unreachable.
let redisUp = false;
{
  const probe = new Redis(REDIS_URL, { lazyConnect: true, maxRetriesPerRequest: 0, retryStrategy: () => null });
  probe.on('error', () => {});
  try {
    await probe.connect();
    redisUp = (await probe.ping()) === 'PONG';
  } catch {}
  probe.disconnect();
}

const users = async () =>
  new Map([
    ['alice', { id: 'u_1', name: 'Alice', hash: await hashPassword('pw-correct') }],
    ['bob', { id: 'u_2', name: 'Bob', hash: await hashPassword('pw-bob') }],
  ]);

// Every booted server/Redis client is registered here so a FAILED assertion can't leak handles
// and hang the run.
const cleanups = [];
after(async () => {
  for (const c of cleanups) await c();
});

async function boot({ backend = 'memory', limits = DEFAULT_LIMITS, tokenOpts = {}, sameSite } = {}) {
  const events = [];
  const errors = [];
  let store, limiter, redis;
  if (backend === 'redis') {
    const prefix = `t${randomUUID()}:`; // isolate every test run
    redis = new Redis(REDIS_URL);
    store = new RedisTokenStore(redis, { prefix });
    limiter = new RedisSlidingWindow(redis, { prefix: `${prefix}rl:` });
  } else {
    store = new MemoryTokenStore();
    limiter = new MemorySlidingWindow();
  }
  const tokens = new TokenService({
    keys: [{ kid: 'k1', key: enc('x'.repeat(48)) }],
    store,
    onEvent: (e) => events.push(e),
    ...tokenOpts,
  });
  let app;
  try {
    app = await createApp({ tokens, limiter, users: await users(), origin: ORIGIN, limits, trustProxy: true, sameSite, onError: (e) => errors.push(e) });
  } catch (err) {
    await limiter.close(); // don't leak the Redis client when startup is (expectedly) rejected
    throw err;
  }
  const server = app.listen(0);
  const base = `http://127.0.0.1:${server.address().port}`;
  let closed = false;
  const close = async () => {
    if (closed) return;
    closed = true;
    server.close();
    server.closeAllConnections?.();
    await limiter.close();
  };
  cleanups.push(close);
  return { base, tokens, events, errors, store, close };
}

const H = { 'content-type': 'application/json', 'x-csrf': '1', origin: ORIGIN };
const post = (base, path, body, headers = {}) =>
  fetch(base + path, { method: 'POST', headers: { ...H, ...headers }, body: body ? JSON.stringify(body) : undefined });
const del = (base, path, headers = {}) => fetch(base + path, { method: 'DELETE', headers: { ...H, ...headers } });

// Minimal cookie jar: returns {name: value} and raw Set-Cookie lines.
function jar(res) {
  const raw = res.headers.getSetCookie();
  const c = {};
  for (const line of raw) {
    const [pair] = line.split(';');
    const i = pair.indexOf('=');
    c[pair.slice(0, i)] = pair.slice(i + 1);
  }
  return { c, raw };
}
const ck = (c) => Object.entries(c).map(([k, v]) => `${k}=${v}`).join('; ');
const login = (base, pw = 'pw-correct', user = 'alice', headers = {}) =>
  post(base, '/auth/login', { username: user, password: pw }, headers);
const me = (base, c) => fetch(base + '/api/me', { headers: { cookie: ck(c) } });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function suite(backend) {
  const t = (name, fn) => test(`[${backend}] ${name}`, { skip: backend === 'redis' && !redisUp && 'redis not reachable' }, fn);
  const opts = (o = {}) => ({ backend, ...o });

  t('login sets HttpOnly+Secure cookies: access SameSite=Lax (per brief), refresh SameSite=Strict, no token in body', async () => {
    const { base, close } = await boot(opts());
    const res = await login(base);
    assert.equal(res.status, 200);
    assert.deepEqual(Object.keys(await res.json()), ['user']);
    const { raw } = jar(res);
    assert.equal(raw.length, 2);
    for (const line of raw) {
      assert.match(line, /HttpOnly/);
      assert.match(line, /Secure/);
    }
    const at = raw.find((l) => l.startsWith('__Host-at='));
    const rt = raw.find((l) => l.startsWith('__Secure-rt='));
    assert.match(at, /Path=\/;/);
    assert.match(at, /SameSite=Lax/);
    assert.match(rt, /Path=\/auth;/);
    assert.match(rt, /SameSite=Strict/);
    assert.doesNotMatch(at, /Domain=/); // __Host- prefix requirement
    await close();
  });

  t('sameSite option "Strict" applies to the access cookie; invalid values are rejected at startup', async () => {
    const { base, close } = await boot(opts({ sameSite: 'Strict' }));
    const { raw } = jar(await login(base));
    assert.match(raw.find((l) => l.startsWith('__Host-at=')), /SameSite=Strict/);
    await close();
    await assert.rejects(() => boot(opts({ sameSite: 'None' })), /sameSite must be/);
  });

  t('protected route: ok with cookie, 401 without, rejects tampered and alg=none tokens', async () => {
    const { base, close } = await boot(opts());
    const { c } = jar(await login(base));
    const ok = await me(base, c);
    assert.equal(ok.status, 200);
    assert.equal((await ok.json()).name, 'Alice');
    assert.equal((await fetch(base + '/api/me')).status, 401);

    const [h, p, s] = c['__Host-at'].split('.');
    const flipped = p.slice(0, -2) + (p.at(-2) === 'A' ? 'B' : 'A') + p.at(-1);
    assert.equal((await me(base, { '__Host-at': `${h}.${flipped}.${s}` })).status, 401);
    const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
    assert.equal((await me(base, { '__Host-at': `${b64({ alg: 'none', typ: 'JWT' })}.${p}.` })).status, 401);
    await close();
  });

  t('refresh rotates; reuse revokes the session and emits a security event', async () => {
    const { base, events, close } = await boot(opts());
    const first = jar(await login(base)).c;
    const r1 = await post(base, '/auth/refresh', null, { cookie: ck(first) });
    assert.equal(r1.status, 200);
    const second = jar(r1).c;
    assert.notEqual(second['__Secure-rt'], first['__Secure-rt']);
    assert.equal((await me(base, second)).status, 200);

    assert.equal((await post(base, '/auth/refresh', null, { cookie: ck(first) })).status, 401); // replay
    assert.equal((await post(base, '/auth/refresh', null, { cookie: ck(second) })).status, 401); // family dead
    assert.equal((await me(base, second)).status, 401);

    const ev = events.find((e) => e.type === 'refresh_reuse_detected');
    assert.ok(ev, 'reuse event emitted');
    assert.equal(ev.sub, 'u_1');
    await close();
  });

  t('atomic rotation: 20 concurrent refreshes with one token => exactly one success', async () => {
    const { base, close } = await boot(opts());
    const first = jar(await login(base)).c;
    const results = await Promise.all(
      Array.from({ length: 20 }, () => post(base, '/auth/refresh', null, { cookie: ck(first) }).then((r) => r.status)),
    );
    assert.equal(results.filter((s) => s === 200).length, 1);
    assert.equal(results.filter((s) => s === 401).length, 19);
    await close();
  });

  t('logout revokes the session server-side (stolen access token dies too)', async () => {
    const { base, close } = await boot(opts());
    const { c } = jar(await login(base));
    assert.equal((await post(base, '/auth/logout', null, { cookie: ck(c) })).status, 204);
    assert.equal((await me(base, c)).status, 401);
    await close();
  });

  t('expired access token is rejected', async () => {
    const { base, close } = await boot(opts({ tokenOpts: { accessTtlSec: -60 } }));
    const { c } = jar(await login(base));
    assert.equal((await me(base, c)).status, 401);
    await close();
  });

  t('CSRF: wrong Origin and missing custom header are refused', async () => {
    const { base, close } = await boot(opts());
    assert.equal((await login(base, 'pw-correct', 'alice', { origin: 'https://evil.example' })).status, 403);
    const noHeader = await fetch(base + '/auth/login', {
      method: 'POST',
      headers: { 'content-type': 'application/json', origin: ORIGIN },
      body: JSON.stringify({ username: 'alice', password: 'pw-correct' }),
    });
    assert.equal(noHeader.status, 403);
    await close();
  });

  t('same IP + same account: 5 failures allowed, then 429 + Retry-After even for the right password', async () => {
    const { base, close } = await boot(opts());
    for (let i = 0; i < 5; i++) assert.equal((await login(base, 'wrong')).status, 401);
    const blocked = await login(base, 'pw-correct');
    assert.equal(blocked.status, 429);
    assert.ok(Number(blocked.headers.get('retry-after')) > 0);
    await close();
  });

  t('anti-lockout: an attacker hammering alice does not lock alice out from her own IP', async () => {
    const { base, close } = await boot(opts());
    const attacker = { 'x-forwarded-for': '9.9.9.9' };
    for (let i = 0; i < 5; i++) assert.equal((await login(base, 'guess', 'alice', attacker)).status, 401);
    assert.equal((await login(base, 'guess', 'alice', attacker)).status, 429); // attacker is throttled...
    assert.equal((await login(base, 'pw-correct', 'alice', { 'x-forwarded-for': '1.1.1.1' })).status, 200); // ...alice is not
    await close();
  });

  t('distributed guessing: per-account ceiling across many IPs triggers 429', async () => {
    const limits = { ...DEFAULT_LIMITS, loginAccount: { limit: 3, windowMs: 60_000 } };
    const { base, close } = await boot(opts({ limits }));
    const statuses = [];
    for (let i = 1; i <= 5; i++) statuses.push((await login(base, 'guess', 'alice', { 'x-forwarded-for': `8.8.8.${i}` })).status);
    assert.deepEqual(statuses, [401, 401, 401, 429, 429]);
    await close();
  });

  t('repeated forged tokens from one IP get throttled', async () => {
    const limits = { ...DEFAULT_LIMITS, authFailIp: { limit: 3, windowMs: 60_000 } };
    const { base, close } = await boot(opts({ limits }));
    const statuses = [];
    for (let i = 0; i < 5; i++) statuses.push((await me(base, { '__Host-at': `guess${i}` })).status);
    assert.deepEqual(statuses, [401, 401, 401, 429, 429]);
    await close();
  });

  t('grace window: near-simultaneous refresh tolerated, late replay revokes everything', async () => {
    const { base, close } = await boot(opts({ tokenOpts: { reuseGraceMs: 400 } }));
    const first = jar(await login(base)).c;
    const a = await post(base, '/auth/refresh', null, { cookie: ck(first) });
    const b = await post(base, '/auth/refresh', null, { cookie: ck(first) });
    assert.equal(a.status, 200);
    assert.equal(b.status, 200);
    await sleep(450);
    assert.equal((await post(base, '/auth/refresh', null, { cookie: ck(first) })).status, 401);
    assert.equal((await post(base, '/auth/refresh', null, { cookie: ck(jar(b).c) })).status, 401);
    await close();
  });

  t('revoke-all kills sessions on every device and emits an event', async () => {
    const { base, events, close } = await boot(opts());
    const phone = jar(await login(base)).c;
    const laptop = jar(await login(base)).c;
    const res = await post(base, '/api/sessions/revoke-all', null, { cookie: ck(phone) });
    assert.equal(res.status, 200);
    assert.equal((await res.json()).revoked, 2);
    assert.equal((await me(base, laptop)).status, 401);
    assert.equal((await post(base, '/auth/refresh', null, { cookie: ck(laptop) })).status, 401);
    assert.ok(events.find((e) => e.type === 'sessions_revoked_all' && e.count === 2));
    await close();
  });

  t('session list shows devices; revoking one leaves others; cannot revoke another user\'s session', async () => {
    const { base, close } = await boot(opts());
    const phone = jar(await login(base, 'pw-correct', 'alice', { 'user-agent': 'PhoneApp/1.0' })).c;
    const laptop = jar(await login(base, 'pw-correct', 'alice', { 'user-agent': 'Laptop/2.0' })).c;
    const bob = jar(await login(base, 'pw-bob', 'bob')).c;

    const list = await (await fetch(base + '/api/sessions', { headers: { cookie: ck(phone) } })).json();
    assert.equal(list.sessions.length, 2);
    assert.deepEqual(list.sessions.map((s) => s.ua).sort(), ['Laptop/2.0', 'PhoneApp/1.0']);
    assert.equal(list.sessions.filter((s) => s.current).length, 1);

    const laptopId = list.sessions.find((s) => s.ua === 'Laptop/2.0').id;
    assert.equal((await del(base, `/api/sessions/${laptopId}`, { cookie: ck(bob) })).status, 404); // IDOR blocked
    assert.equal((await me(base, laptop)).status, 200);

    assert.equal((await del(base, `/api/sessions/${laptopId}`, { cookie: ck(phone) })).status, 204);
    assert.equal((await me(base, laptop)).status, 401);
    assert.equal((await me(base, phone)).status, 200);
    await close();
  });

  t('store outage fails CLOSED: valid cookie is not accepted when revocation cannot be checked', async () => {
    const { base, tokens, errors, close } = await boot(opts());
    const { c } = jar(await login(base));
    tokens.store.isActive = async () => {
      throw new Error('store down');
    };
    assert.equal((await me(base, c)).status, 500);
    assert.equal(errors.length, 1);
    await close();
  });

  t('rate-limit headers: Limit/Remaining count down per request; 429 adds Retry-After with Remaining 0', async () => {
    const limits = { ...DEFAULT_LIMITS, apiIp: { limit: 5, windowMs: 60_000 } };
    const { base, close } = await boot(opts({ limits }));
    const { c } = jar(await login(base));
    const seen = [];
    for (let i = 0; i < 6; i++) {
      const r = await me(base, c);
      seen.push([r.status, r.headers.get('x-ratelimit-limit'), r.headers.get('x-ratelimit-remaining'), r.headers.get('retry-after')]);
      if (i === 5) assert.ok(Number(r.headers.get('x-ratelimit-reset')) >= 1);
    }
    assert.deepEqual(seen.map((x) => x.slice(0, 3)), [
      [200, '5', '4'], [200, '5', '3'], [200, '5', '2'], [200, '5', '1'], [200, '5', '0'], [429, '5', '0'],
    ]);
    assert.ok(Number(seen[5][3]) >= 1); // Retry-After present on the 429 only
    assert.equal(seen[0][3], null);
    await close();
  });

  t('login responses expose the most restrictive limiter (IP+account pair, 5 attempts)', async () => {
    const { base, close } = await boot(opts());
    const r = await login(base, 'wrong');
    assert.equal(r.status, 401);
    assert.equal(r.headers.get('x-ratelimit-limit'), '5');
    assert.equal(r.headers.get('x-ratelimit-remaining'), '4');
    await close();
  });

  t('per-session budget: one session is throttled while another session stays unaffected', async () => {
    const limits = { ...DEFAULT_LIMITS, apiSession: { limit: 3, windowMs: 60_000 } };
    const { base, close } = await boot(opts({ limits }));
    const s1 = jar(await login(base)).c;
    const s2 = jar(await login(base)).c;
    const codes = [];
    for (let i = 0; i < 4; i++) codes.push((await me(base, s1)).status);
    assert.deepEqual(codes, [200, 200, 200, 429]);
    const other = await me(base, s2);
    assert.equal(other.status, 200);
    assert.equal(other.headers.get('x-ratelimit-limit'), '3'); // session budget is the tightest one here
    await close();
  });

  t('logout sends Clear-Site-Data and expires both cookies', async () => {
    const { base, close } = await boot(opts());
    const { c } = jar(await login(base));
    const out = await post(base, '/auth/logout', null, { cookie: ck(c) });
    assert.equal(out.status, 204);
    assert.equal(out.headers.get('clear-site-data'), '"cookies", "storage"');
    const raw = out.headers.getSetCookie();
    assert.equal(raw.length, 2);
    for (const l of raw) assert.match(l, /Max-Age=0/);
    await close();
  });

  t('logging in again destroys the session the browser was carrying (fresh ID after authentication)', async () => {
    const { base, close } = await boot(opts());
    const a = jar(await login(base)).c;
    const b = jar(await login(base, 'pw-correct', 'alice', { cookie: ck(a) })).c;
    assert.notEqual(a['__Host-at'], b['__Host-at']);
    assert.notEqual(a['__Secure-rt'], b['__Secure-rt']);
    assert.equal((await me(base, a)).status, 401); // old session is dead
    assert.equal((await me(base, b)).status, 200);
    await close();
  });

  t('idle timeout: an unused session cannot be refreshed after refreshIdleSec', async () => {
    const { base, close } = await boot(opts({ tokenOpts: { refreshIdleSec: 1 } }));
    const c = jar(await login(base)).c;
    await sleep(1200);
    assert.equal((await post(base, '/auth/refresh', null, { cookie: ck(c) })).status, 401);
    await close();
  });

  t('absolute timeout: the session dies after sessionAbsoluteSec even though the access token is still valid', async () => {
    const { base, close } = await boot(opts({ tokenOpts: { sessionAbsoluteSec: 1, refreshIdleSec: 100 } }));
    const c = jar(await login(base)).c;
    assert.equal((await me(base, c)).status, 200);
    await sleep(1200);
    assert.equal((await me(base, c)).status, 401);
    assert.equal((await post(base, '/auth/refresh', null, { cookie: ck(c) })).status, 401);
    await close();
  });

  t('healthz is public, cheap and still carries the security headers', async () => {
    const { base, close } = await boot(opts());
    const res = await fetch(base + '/healthz');
    assert.equal(res.status, 200);
    assert.deepEqual(await res.json(), { ok: true });
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(res.headers.get('cache-control'), 'no-store');
    await close();
  });

  t('malformed and oversized bodies are rejected cleanly', async () => {
    const { base, close } = await boot(opts());
    const bad = await fetch(base + '/auth/login', { method: 'POST', headers: H, body: '{not json' });
    assert.equal(bad.status, 400);
    const big = await fetch(base + '/auth/login', { method: 'POST', headers: H, body: JSON.stringify({ username: 'a'.repeat(20_000) }) });
    assert.equal(big.status, 413);
    await close();
  });
}

suite('memory');
suite('redis');

// ---------------- rate limiter unit tests ----------------

test('memory sliding window has no fixed-window boundary burst', async () => {
  const rl = new MemorySlidingWindow();
  const T = 1_000_000;
  for (const dt of [900, 950, 990]) assert.ok((await rl.hit('k', 3, 1000, T + dt)).allowed);
  assert.equal((await rl.hit('k', 3, 1000, T + 1010)).allowed, false); // fixed window would allow 3 more here
  assert.equal((await rl.hit('k', 3, 1000, T + 1901)).allowed, true); // oldest aged out => one slot
  assert.equal((await rl.hit('k', 3, 1000, T + 1902)).allowed, false);
  rl.close();
});

test('[redis] limiter matches memory semantics and is atomic under 50 parallel hits', { skip: !redisUp && 'redis not reachable' }, async () => {
  const redis = new Redis(REDIS_URL);
  const rl = new RedisSlidingWindow(redis, { prefix: `t${randomUUID()}:rl:` });
  const T = Date.now();
  for (const dt of [900, 950, 990]) assert.ok((await rl.hit('k', 3, 1000, T + dt)).allowed);
  assert.equal((await rl.hit('k', 3, 1000, T + 1010)).allowed, false);
  assert.equal((await rl.hit('k', 3, 1000, T + 1901)).allowed, true);
  assert.equal((await rl.hit('k', 3, 1000, T + 1902)).allowed, false);

  const burst = await Promise.all(Array.from({ length: 50 }, () => rl.hit('burst', 10, 60_000)));
  assert.equal(burst.filter((r) => r.allowed).length, 10); // never exceeds the limit, even concurrently
  await rl.close();
});

test('ResilientLimiter: fails CLOSED for login/refresh, falls back to local limits for the API', async () => {
  const broken = { hit: async () => { throw new Error('redis down'); } };
  const seen = [];
  const rl = new ResilientLimiter(broken, { onError: (e, k) => seen.push(k) });

  const loginRes = await rl.hit('login:ip:1.2.3.4', 5, 1000);
  assert.equal(loginRes.allowed, false);
  assert.ok(loginRes.retryAfterSec > 0);

  const api = [];
  for (let i = 0; i < 4; i++) api.push((await rl.hit('api:ip:1.2.3.4', 3, 60_000)).allowed);
  assert.deepEqual(api, [true, true, true, false]); // still limited, per-instance
  assert.equal(seen.length, 5);
  await rl.close();
});

test('ResilientLimiter: a hung primary times out instead of hanging requests', async () => {
  const hung = { hit: () => new Promise(() => {}) };
  const rl = new ResilientLimiter(hung, { timeoutMs: 50 });
  const t0 = Date.now();
  assert.equal((await rl.hit('login:x', 5, 1000)).allowed, false);
  assert.ok(Date.now() - t0 < 500);
  await rl.close();
});

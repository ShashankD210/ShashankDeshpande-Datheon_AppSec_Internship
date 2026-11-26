import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import jwt from 'jsonwebtoken';
import Redis from 'ioredis';
import { verifyHs256Jwt } from '../src/edge/verifyJwt.js';
import { TokenService } from '../src/tokens.js';
import { MemorySlidingWindow, RedisSlidingWindow, UpstashSlidingWindow } from '../src/rateLimiter.js';

const REDIS_URL = process.env.TEST_REDIS_URL ?? 'redis://127.0.0.1:6390';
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

const SECRET = Buffer.from('s'.repeat(48));
const KEYS = [{ kid: 'k1', key: new Uint8Array(SECRET) }];
const ISS = 'secure-session-demo';
const AUD = 'secure-session-demo-api';

// A token minted by the REAL service, so the edge verifier is checked against production output.
async function realToken(opts = {}) {
  const svc = new TokenService({ keys: [{ kid: 'k1', key: SECRET }], ...opts });
  return svc.issueAccess('u_1', 'fam-1');
}

// ---------------- Edge (Web Crypto) verifier ----------------

test('edge verifier accepts a token minted by TokenService and returns its claims', async () => {
  const claims = await verifyHs256Jwt(await realToken(), KEYS, { issuer: ISS, audience: AUD });
  assert.equal(claims.sub, 'u_1');
  assert.equal(claims.sid, 'fam-1');
});

test('edge verifier rejects: tampered payload, wrong key, wrong kid, alg=none, wrong alg, expired, wrong iss/aud', async () => {
  const good = await realToken();
  const [h, p, s] = good.split('.');
  const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');

  const tamperedPayload = b64({ ...JSON.parse(Buffer.from(p, 'base64url')), sub: 'u_admin' });
  assert.equal(await verifyHs256Jwt(`${h}.${tamperedPayload}.${s}`, KEYS), null);

  assert.equal(await verifyHs256Jwt(good, [{ kid: 'k1', key: new Uint8Array(Buffer.from('x'.repeat(48))) }]), null);
  assert.equal(await verifyHs256Jwt(good, [{ kid: 'other', key: KEYS[0].key }]), null);

  assert.equal(await verifyHs256Jwt(`${b64({ alg: 'none', typ: 'JWT' })}.${p}.`, KEYS), null);
  const hs512 = jwt.sign({ sub: 'u_1' }, SECRET, { algorithm: 'HS512', keyid: 'k1', expiresIn: 60 });
  assert.equal(await verifyHs256Jwt(hs512, KEYS), null); // only HS256 is accepted

  assert.equal(await verifyHs256Jwt(await realToken({ accessTtlSec: -60 }), KEYS), null);
  assert.equal(await verifyHs256Jwt(good, KEYS, { issuer: 'someone-else' }), null);
  assert.equal(await verifyHs256Jwt(good, KEYS, { audience: 'another-api' }), null);

  for (const junk of ['', 'a.b', 'a.b.c.d', 'not a jwt', '....', null, undefined, 42, 'x'.repeat(5000)]) {
    assert.equal(await verifyHs256Jwt(junk, KEYS), null);
  }
});

test('edge verifier rejects a token with no exp claim (non-expiring tokens are never valid)', async () => {
  const noExp = jwt.sign({ sub: 'u_1' }, SECRET, { algorithm: 'HS256', keyid: 'k1', noTimestamp: true });
  assert.equal(await verifyHs256Jwt(noExp, KEYS), null);
});

test('server-side jsonwebtoken verify and edge verify agree on the same token set', async () => {
  const svc = new TokenService({ keys: [{ kid: 'k1', key: SECRET }] });
  const good = await svc.issueAccess('u_1', 'fam-agree');
  // The store has no such family, so the full server check (revocation lookup) says no...
  assert.equal(await svc.verifyAccess(good), null);
  // ...while the edge verifier (signature + claims only, no revocation) says yes. This is the
  // documented difference: the edge is a first filter, the API is authoritative.
  assert.ok(await verifyHs256Jwt(good, KEYS));
  // After a real session exists, both agree.
  const { family } = await svc.createSession('u_1');
  const real = await svc.issueAccess('u_1', family);
  assert.ok(await svc.verifyAccess(real));
  assert.ok(await verifyHs256Jwt(real, KEYS));
});

// ---------------- Limiter result shape (used for X-RateLimit-* headers) ----------------

test('memory limiter reports limit, remaining and reset', async () => {
  const rl = new MemorySlidingWindow();
  const T = 5_000_000;
  const a = await rl.hit('k', 3, 10_000, T);
  assert.deepEqual([a.allowed, a.limit, a.remaining, a.resetSec], [true, 3, 2, 10]);
  await rl.hit('k', 3, 10_000, T + 2000);
  const c = await rl.hit('k', 3, 10_000, T + 4000);
  assert.deepEqual([c.allowed, c.remaining, c.resetSec], [true, 0, 6]); // oldest hit frees a slot in 6 s
  const d = await rl.hit('k', 3, 10_000, T + 4500);
  assert.equal(d.allowed, false);
  assert.equal(d.retryAfterSec, 6); // ceil(5.5)
  rl.close();
});

// ---------------- Upstash REST adapter ----------------
// A live Upstash database is not available here. This test drives UpstashSlidingWindow through a
// shim exposing Upstash's eval(script, keys[], args[]) signature, backed by a real Redis, so the
// Lua script and argument/return handling are exercised for real. Only the HTTP transport is not.

test('[redis] Upstash adapter: same semantics as the TCP limiter, atomic under 50 parallel hits', { skip: !redisUp && 'redis not reachable' }, async () => {
  const redis = new Redis(REDIS_URL);
  const shim = { eval: (script, keys, args) => redis.eval(script, keys.length, ...keys, ...args) };
  const rl = new UpstashSlidingWindow(shim, { prefix: `t${randomUUID()}:rl:` });

  const T = Date.now();
  for (const dt of [900, 950, 990]) assert.ok((await rl.hit('k', 3, 1000, T + dt)).allowed);
  const blocked = await rl.hit('k', 3, 1000, T + 1010);
  assert.equal(blocked.allowed, false);
  assert.equal(blocked.remaining, 0);
  assert.ok(blocked.retryAfterSec >= 1);
  assert.equal((await rl.hit('k', 3, 1000, T + 1901)).allowed, true);

  const burst = await Promise.all(Array.from({ length: 50 }, () => rl.hit('burst', 10, 60_000)));
  assert.equal(burst.filter((r) => r.allowed).length, 10);
  await redis.quit();
});

test('[redis] TCP Redis limiter reports the same limit/remaining/reset shape as memory', { skip: !redisUp && 'redis not reachable' }, async () => {
  const redis = new Redis(REDIS_URL);
  const rl = new RedisSlidingWindow(redis, { prefix: `t${randomUUID()}:rl:` });
  const T = Date.now();
  const a = await rl.hit('k', 3, 10_000, T);
  assert.deepEqual([a.allowed, a.limit, a.remaining, a.resetSec], [true, 3, 2, 10]);
  await rl.hit('k', 3, 10_000, T + 2000);
  const c = await rl.hit('k', 3, 10_000, T + 4000);
  assert.deepEqual([c.allowed, c.remaining, c.resetSec], [true, 0, 6]);
  const d = await rl.hit('k', 3, 10_000, T + 4500);
  assert.deepEqual([d.allowed, d.retryAfterSec], [false, 6]);
  await rl.close();
});

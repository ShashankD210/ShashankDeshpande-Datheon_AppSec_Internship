import { createApp } from './app.js';
import { TokenService } from './tokens.js';
import { MemoryTokenStore, RedisTokenStore } from './stores.js';
import { MemorySlidingWindow, RedisSlidingWindow, UpstashSlidingWindow, ResilientLimiter } from './rateLimiter.js';
import { hashPassword } from './passwords.js';

const enc = (s) => new TextEncoder().encode(s);
const log = (level, obj) => console[level](JSON.stringify({ level, ...obj }));
const num = (name, fallback) => (process.env[name] ? Number(process.env[name]) : fallback);

function requireSecret(name, value) {
  if (!value || Buffer.byteLength(value) < 32) {
    throw new Error(`${name} must be set to a random value of at least 32 bytes (e.g. \`openssl rand -base64 48\`)`);
  }
  return value;
}

// Key rotation: sign with SESSION_SECRET, still accept SESSION_SECRET_PREV until old access tokens expire.
const keys = [{ kid: 'k-current', key: enc(requireSecret('SESSION_SECRET', process.env.SESSION_SECRET)) }];
if (process.env.SESSION_SECRET_PREV) {
  keys.push({ kid: 'k-prev', key: enc(requireSecret('SESSION_SECRET_PREV', process.env.SESSION_SECRET_PREV)) });
}

// SameSite for the access cookie: 'Lax' (default, matches the brief) or 'Strict' (OWASP's preferred, safest).
const sameSiteRaw = (process.env.COOKIE_SAMESITE ?? 'lax').toLowerCase();
if (!['lax', 'strict'].includes(sameSiteRaw)) throw new Error("COOKIE_SAMESITE must be 'lax' or 'strict'");
const sameSite = sameSiteRaw === 'strict' ? 'Strict' : 'Lax';

let limiter;
let store;
if (process.env.REDIS_URL) {
  // Any Redis over TCP, including Upstash's rediss:// endpoint.
  const { default: Redis } = await import('ioredis');
  const redis = new Redis(process.env.REDIS_URL, { maxRetriesPerRequest: 1, enableOfflineQueue: false });
  redis.on('error', (e) => log('error', { msg: 'redis_error', err: e.message }));
  store = new RedisTokenStore(redis);
  limiter = new ResilientLimiter(new RedisSlidingWindow(redis), {
    onError: (e, key) => log('error', { msg: 'rate_limiter_unavailable', err: e.message, keyClass: key.split(':')[0] }),
  });
  log('info', { msg: 'state backend: Redis (tokens + rate limits)' });
} else if (process.env.UPSTASH_REDIS_REST_URL && process.env.UPSTASH_REDIS_REST_TOKEN) {
  // Upstash over REST: rate limiting only. The token store uses commands the REST adapter does
  // not implement, so sessions stay in memory unless you also set REDIS_URL (Upstash offers a
  // rediss:// endpoint for the same database; prefer that for shared sessions).
  const { Redis } = await import('@upstash/redis');
  store = new MemoryTokenStore();
  limiter = new ResilientLimiter(new UpstashSlidingWindow(Redis.fromEnv()), {
    onError: (e, key) => log('error', { msg: 'rate_limiter_unavailable', err: e.message, keyClass: key.split(':')[0] }),
  });
  log('warn', { msg: 'rate limits: Upstash REST. sessions: in-memory (single instance, lost on restart). Set REDIS_URL for shared sessions.' });
} else {
  store = new MemoryTokenStore();
  limiter = new MemorySlidingWindow();
  log('warn', { msg: 'state backend: in-memory. Single instance only; sessions are lost on restart.' });
}

// Security events -> your SIEM/alerting. refresh_reuse_detected is a strong token-theft signal.
const tokens = new TokenService({
  keys,
  store,
  accessTtlSec: num('ACCESS_TTL_SEC', 10 * 60),
  refreshIdleSec: num('SESSION_IDLE_SEC', 30 * 60),
  sessionAbsoluteSec: num('SESSION_ABSOLUTE_SEC', 8 * 3600),
  reuseGraceMs: num('REFRESH_REUSE_GRACE_MS', 0),
  onEvent: (e) => log(e.type === 'refresh_reuse_detected' ? 'warn' : 'info', { security_event: true, ...e }),
});
setInterval(() => tokens.sweep().catch(() => {}), 10 * 60_000).unref();

// Demo user only. Replace with your user store.
const users = new Map([
  ['alice', { id: 'u_1', name: 'Alice', hash: await hashPassword(process.env.DEMO_PASSWORD ?? 'correct horse battery staple') }],
]);

const app = await createApp({
  tokens,
  limiter,
  users,
  origin: process.env.APP_ORIGIN ?? 'https://localhost:3000',
  trustProxy: process.env.TRUST_PROXY ? Number(process.env.TRUST_PROXY) : false,
  sameSite,
  onError: (e) => log('error', { msg: 'unhandled_error', err: e.message }),
});

const port = Number(process.env.PORT ?? 3000);
const server = app.listen(port, () => log('info', { msg: `listening on :${port}`, sameSite, note: 'terminate TLS in front; cookies are Secure' }));

for (const sig of ['SIGTERM', 'SIGINT']) {
  process.on(sig, () => server.close(async () => (await limiter.close?.(), process.exit(0))));
}

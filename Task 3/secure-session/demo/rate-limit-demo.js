// Runnable demo:  npm run demo
//
// Boots the real app in-process (in-memory store, no Redis needed) with deliberately small limits
// so the behaviour is visible in a few seconds, then shows:
//   1. login -> signed, HttpOnly, Secure, SameSite cookies (no token in the body)
//   2. a request burst -> X-RateLimit-Limit / X-RateLimit-Remaining counting down, then 429
//   3. the sliding window releasing capacity after it elapses
//   4. brute-force password guessing -> 401s, then 429 with Retry-After
//   5. automated session-token guessing -> 401s, then 429
import { createApp, DEFAULT_LIMITS } from '../src/app.js';
import { TokenService } from '../src/tokens.js';
import { MemoryTokenStore } from '../src/stores.js';
import { MemorySlidingWindow } from '../src/rateLimiter.js';
import { hashPassword } from '../src/passwords.js';

const ORIGIN = 'https://app.example.com';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const pad = (v, n) => String(v ?? '-').padEnd(n);

async function boot(limits) {
  const limiter = new MemorySlidingWindow();
  const tokens = new TokenService({
    keys: [{ kid: 'demo', key: new TextEncoder().encode('demo-only-secret-'.padEnd(48, 'x')) }],
    store: new MemoryTokenStore(),
  });
  const users = new Map([['alice', { id: 'u_1', name: 'Alice', hash: await hashPassword('correct horse') }]]);
  const app = await createApp({ tokens, limiter, users, origin: ORIGIN, limits: { ...DEFAULT_LIMITS, ...limits } });
  const server = app.listen(0);
  const base = `http://127.0.0.1:${server.address().port}`;
  return { base, close: () => (server.close(), server.closeAllConnections?.(), limiter.close()) };
}

const H = { 'content-type': 'application/json', 'x-csrf': '1', origin: ORIGIN };
const login = (base, password) =>
  fetch(`${base}/auth/login`, { method: 'POST', headers: H, body: JSON.stringify({ username: 'alice', password }) });
const me = (base, cookie) => fetch(`${base}/api/me`, { headers: { cookie } });

const header = (title) => console.log(`\n=== ${title} ${'='.repeat(Math.max(0, 66 - title.length))}`);
const cols = () => console.log(`${pad('#', 4)}${pad('status', 8)}${pad('X-RateLimit-Limit', 19)}${pad('X-RateLimit-Remaining', 23)}${pad('Retry-After', 12)}`);
const row = (i, res) =>
  console.log(
    `${pad(i, 4)}${pad(res.status, 8)}${pad(res.headers.get('x-ratelimit-limit'), 19)}${pad(res.headers.get('x-ratelimit-remaining'), 23)}${pad(res.headers.get('retry-after'), 12)}`,
  );

// ---------------------------------------------------------------- 1 + 2 + 3: login, burst, recovery
{
  const { base, close } = await boot({ apiIp: { limit: 8, windowMs: 4000 } });

  header('1. Login issues signed HttpOnly cookies (token never in the body)');
  const res = await login(base, 'correct horse');
  console.log('status:', res.status, ' body:', JSON.stringify(await res.json()));
  const set = res.headers.getSetCookie();
  for (const line of set) console.log('Set-Cookie:', line.replace(/=([^;]{6})[^;]*/, '=$1...<redacted>'));
  const cookie = set.map((l) => l.split(';')[0]).join('; ');

  header('2. Burst of 11 requests (budget: 8 per 4 s per IP)');
  cols();
  for (let i = 1; i <= 11; i++) row(i, await me(base, cookie));

  header('3. Sliding window frees capacity once old hits age out');
  console.log('waiting 4.2 s...');
  await sleep(4200);
  cols();
  row(1, await me(base, cookie));
  close();
}

// ---------------------------------------------------------------- 4: password brute force
{
  const { base, close } = await boot({});
  header('4. Brute-force login: 7 wrong passwords for "alice" from one IP (limit 5 / 15 min)');
  cols();
  for (let i = 1; i <= 7; i++) row(i, await login(base, `guess-${i}`));
  console.log('...even the CORRECT password is now refused until the window passes:');
  row('ok?', await login(base, 'correct horse'));
  close();
}

// ---------------------------------------------------------------- 5: session-token guessing
{
  const { base, close } = await boot({ apiIp: { limit: 1000, windowMs: 60_000 }, authFailIp: { limit: 10, windowMs: 60_000 } });
  header('5. Automated session-token guessing: 13 forged cookies (demo limit: 10 failures / 60 s)');
  cols();
  for (let i = 1; i <= 13; i++) {
    const forged = `__Host-at=${Buffer.from(`guess-${i}`).toString('base64url')}.${'A'.repeat(20)}.${'B'.repeat(20)}`;
    row(i, await me(base, forged));
  }
  close();
}

console.log('\nDone. Limits shown are demo-sized; production defaults live in DEFAULT_LIMITS (src/app.js).');
process.exit(0);

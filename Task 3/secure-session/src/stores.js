/**
 * Token stores. Same contract, two backends. Every method is async.
 *
 *   createFamily(id, { sub, absoluteExp, createdAt, ip, ua })
 *   putRefresh(hash, { sub, family, exp })
 *   rotate({ hash, newHash, newExp, now, graceMs })
 *       -> { status: 'ok' | 'grace' | 'reuse' | 'invalid', sub?, family? }
 *      ATOMIC: validate, mark used, and mint the successor in one step, so one refresh
 *      token can never be spent twice by two concurrent requests or two app instances.
 *   isActive(family) -> boolean
 *   familyOfRefresh(hash) -> string | null
 *   revokeFamily(id) -> boolean            (true if it was live)
 *   revokeAllForUser(sub) -> number
 *   listSessions(sub) -> [{ id, createdAt, lastUsedAt, ip, ua }]
 *   sweep()
 */

export class MemoryTokenStore {
  constructor() {
    this.records = new Map(); // refreshHash -> { sub, family, used, usedAt, exp }
    this.families = new Map(); // id -> { sub, revoked, absoluteExp, createdAt, lastUsedAt, ip, ua }
  }

  async createFamily(id, fam) {
    this.families.set(id, { ...fam, revoked: false, lastUsedAt: fam.createdAt });
  }

  async putRefresh(hash, rec) {
    this.records.set(hash, { ...rec, used: false });
  }

  // No awaits inside => runs to completion on the event loop => atomic for a single process.
  async rotate({ hash, newHash, newExp, now, graceMs }) {
    const rec = this.records.get(hash);
    if (!rec) return { status: 'invalid' };
    const fam = this.families.get(rec.family);
    if (!fam || fam.revoked) return { status: 'invalid' };

    const mint = () => {
      this.records.set(newHash, { sub: rec.sub, family: rec.family, used: false, exp: newExp });
      fam.lastUsedAt = now;
    };

    if (rec.used) {
      // graceMs must be > 0: with 0, two requests in the same millisecond would satisfy `0 <= 0`.
      if (graceMs > 0 && now - rec.usedAt <= graceMs && rec.exp >= now && fam.absoluteExp >= now) {
        mint();
        return { status: 'grace', sub: rec.sub, family: rec.family };
      }
      fam.revoked = true;
      return { status: 'reuse', sub: rec.sub, family: rec.family };
    }
    if (rec.exp < now || fam.absoluteExp < now) return { status: 'invalid' };

    rec.used = true;
    rec.usedAt = now;
    mint();
    return { status: 'ok', sub: rec.sub, family: rec.family };
  }

  async isActive(family) {
    const f = this.families.get(family);
    // The absolute timeout must be enforced server-side on every request, not only at refresh time.
    return !!f && !f.revoked && f.absoluteExp > Date.now();
  }

  async familyOfRefresh(hash) {
    return this.records.get(hash)?.family ?? null;
  }

  async revokeFamily(id) {
    const f = this.families.get(id);
    if (!f || f.revoked) return false;
    f.revoked = true;
    return true;
  }

  async revokeAllForUser(sub) {
    let n = 0;
    for (const f of this.families.values()) {
      if (f.sub === sub && !f.revoked) {
        f.revoked = true;
        n++;
      }
    }
    return n;
  }

  async listSessions(sub) {
    const now = Date.now();
    const out = [];
    for (const [id, f] of this.families) {
      if (f.sub === sub && !f.revoked && f.absoluteExp > now) {
        out.push({ id, createdAt: f.createdAt, lastUsedAt: f.lastUsedAt, ip: f.ip, ua: f.ua });
      }
    }
    return out;
  }

  async sweep() {
    const now = Date.now();
    for (const [h, r] of this.records) if (r.exp < now) this.records.delete(h);
    for (const [id, f] of this.families) if (f.absoluteExp < now) this.families.delete(id);
  }
}

// ---------------------------------------------------------------------------------------

// KEYS[1]=old refresh key, KEYS[2]=new refresh key
// ARGV: 1 family key prefix, 2 now(ms), 3 graceMs, 4 newExp(ms epoch)
// The family key is derived from data read inside the script, so on Redis Cluster you must
// co-locate keys with a hash tag, e.g. prefix "{sess}:" (see RedisTokenStore options).
const ROTATE_LUA = `
local old, new = KEYS[1], KEYS[2]
local now, grace, newExp = tonumber(ARGV[2]), tonumber(ARGV[3]), tonumber(ARGV[4])
if redis.call('EXISTS', old) == 0 then return {'invalid', '', ''} end
local rec = redis.call('HMGET', old, 'sub', 'family', 'used', 'usedAt', 'exp')
local sub, family, used = rec[1], rec[2], rec[3]
local usedAt, exp = tonumber(rec[4]), tonumber(rec[5])
local fk = ARGV[1] .. family
if redis.call('EXISTS', fk) == 0 then return {'invalid', '', ''} end
local fam = redis.call('HMGET', fk, 'revoked', 'absoluteExp')
if fam[1] == '1' then return {'invalid', '', ''} end
local absExp = tonumber(fam[2])

local function mint()
  redis.call('HSET', new, 'sub', sub, 'family', family, 'used', '0', 'exp', tostring(newExp))
  redis.call('PEXPIREAT', new, newExp)
  redis.call('HSET', fk, 'lastUsedAt', tostring(now))
end

if used == '1' then
  -- grace must be > 0: with 0, two requests in the same millisecond would satisfy 0 <= 0
  if grace > 0 and usedAt and (now - usedAt) <= grace and exp >= now and absExp >= now then
    mint()
    return {'grace', sub, family}
  end
  redis.call('HSET', fk, 'revoked', '1')
  return {'reuse', sub, family}
end
if exp < now or absExp < now then return {'invalid', '', ''} end

redis.call('HSET', old, 'used', '1', 'usedAt', tostring(now))
mint()
return {'ok', sub, family}
`;

// Revoke only if the key exists and is not already revoked (HSET on a missing key would
// create an immortal key with no TTL).
const REVOKE_LUA = `
if redis.call('EXISTS', KEYS[1]) == 0 then return 0 end
if redis.call('HGET', KEYS[1], 'revoked') == '1' then return 0 end
redis.call('HSET', KEYS[1], 'revoked', '1')
return 1
`;

export class RedisTokenStore {
  /** @param redis an ioredis client */
  constructor(redis, { prefix = 'sess:' } = {}) {
    this.r = redis;
    this.p = prefix;
  }
  #rt = (h) => `${this.p}rt:${h}`;
  #fam = (id) => `${this.p}fam:${id}`;
  #uf = (sub) => `${this.p}uf:${sub}`;

  async createFamily(id, { sub, absoluteExp, createdAt, ip, ua }) {
    await this.r
      .multi()
      .hset(this.#fam(id), { sub, revoked: '0', absoluteExp, createdAt, lastUsedAt: createdAt, ip: ip ?? '', ua: ua ?? '' })
      .pexpireat(this.#fam(id), absoluteExp) // revoked families stay denied until they would have expired anyway
      .sadd(this.#uf(sub), id)
      .pexpire(this.#uf(sub), Math.max(1, absoluteExp - createdAt))
      .exec();
  }

  async putRefresh(hash, { sub, family, exp }) {
    await this.r
      .multi()
      .hset(this.#rt(hash), { sub, family, used: '0', exp })
      .pexpireat(this.#rt(hash), exp)
      .exec();
  }

  async rotate({ hash, newHash, newExp, now, graceMs }) {
    const [status, sub, family] = await this.r.eval(
      ROTATE_LUA,
      2,
      this.#rt(hash),
      this.#rt(newHash),
      `${this.p}fam:`,
      now,
      graceMs,
      newExp,
    );
    return status === 'ok' || status === 'grace' || status === 'reuse' ? { status, sub, family } : { status: 'invalid' };
  }

  async isActive(family) {
    const [sub, revoked] = await this.r.hmget(this.#fam(family), 'sub', 'revoked');
    return sub !== null && revoked !== '1';
  }

  async familyOfRefresh(hash) {
    return (await this.r.hget(this.#rt(hash), 'family')) ?? null;
  }

  async revokeFamily(id) {
    return (await this.r.eval(REVOKE_LUA, 1, this.#fam(id))) === 1;
  }

  async revokeAllForUser(sub) {
    const ids = await this.r.smembers(this.#uf(sub));
    const results = await Promise.all(ids.map((id) => this.revokeFamily(id)));
    return results.filter(Boolean).length;
  }

  async listSessions(sub) {
    const ids = await this.r.smembers(this.#uf(sub));
    const rows = await Promise.all(ids.map((id) => this.r.hgetall(this.#fam(id)).then((h) => [id, h])));
    const out = [];
    const stale = [];
    for (const [id, h] of rows) {
      if (!h.sub) stale.push(id); // expired by TTL
      else if (h.revoked !== '1') {
        out.push({ id, createdAt: Number(h.createdAt), lastUsedAt: Number(h.lastUsedAt), ip: h.ip, ua: h.ua });
      }
    }
    if (stale.length) await this.r.srem(this.#uf(sub), ...stale);
    return out;
  }

  async sweep() {} // Redis expires keys itself
}

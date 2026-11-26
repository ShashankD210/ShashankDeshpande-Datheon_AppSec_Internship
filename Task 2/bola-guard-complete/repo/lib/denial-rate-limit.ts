// lib/denial-rate-limit.ts
//
// BOLA attacks look like one user trying many IDs. Count authorization denials per actor
// and throttle (429) when the count in a 60s window is implausible for honest use.
//
// Store: in-memory by default (single process / local dev). If UPSTASH_REDIS_REST_URL and
// UPSTASH_REDIS_REST_TOKEN are set, counts are shared across instances via Upstash Redis REST.
// Fail-open on store errors: an outage of the limiter must not take the API down. The
// denials themselves are still enforced (403) and audited.

import { notifySecurity } from "@/lib/alert";
import { logEvent, errorFields } from "@/lib/log";

const WINDOW_SECONDS = 60;
const MAX_DENIALS = Number(process.env.DENIAL_LIMIT ?? 20);

interface Store {
  incr(key: string): Promise<number>;
  get(key: string): Promise<number>;
}

class MemoryStore implements Store {
  private buckets = new Map<string, { count: number; resetAt: number }>();

  async incr(key: string) {
    const now = Date.now();
    const b = this.buckets.get(key);
    if (!b || b.resetAt < now) {
      this.buckets.set(key, { count: 1, resetAt: now + WINDOW_SECONDS * 1000 });
      return 1;
    }
    b.count += 1;
    return b.count;
  }

  async get(key: string) {
    const b = this.buckets.get(key);
    return b && b.resetAt >= Date.now() ? b.count : 0;
  }
}

class UpstashStore implements Store {
  constructor(private url: string, private token: string) {}

  private async pipeline(commands: (string | number)[][]) {
    const res = await fetch(`${this.url}/pipeline`, {
      method: "POST",
      headers: { Authorization: `Bearer ${this.token}`, "content-type": "application/json" },
      body: JSON.stringify(commands),
      signal: AbortSignal.timeout(1500),
    });
    if (!res.ok) throw new Error(`upstash responded ${res.status}`);
    return (await res.json()) as { result: unknown }[];
  }

  async incr(key: string) {
    const r = await this.pipeline([["INCR", key], ["EXPIRE", key, WINDOW_SECONDS, "NX"]]);
    return Number(r[0].result);
  }

  async get(key: string) {
    const r = await this.pipeline([["GET", key]]);
    return Number(r[0].result ?? 0);
  }
}

let store: Store | undefined;

function getStore(): Store {
  if (!store) {
    const url = process.env.UPSTASH_REDIS_REST_URL;
    const token = process.env.UPSTASH_REDIS_REST_TOKEN;
    store = url && token ? new UpstashStore(url, token) : new MemoryStore();
  }
  return store;
}

const keyFor = (actorId: string) => `denials:${actorId}`;

export async function recordDenial(actorId: string): Promise<{ blocked: boolean }> {
  try {
    const count = await getStore().incr(keyFor(actorId));
    if (count === MAX_DENIALS) {
      logEvent("error", "bola_enumeration_suspected", { actorId, windowSeconds: WINDOW_SECONDS });
      void notifySecurity("bola_enumeration_suspected", { actorId, windowSeconds: WINDOW_SECONDS });
    }
    return { blocked: count > MAX_DENIALS };
  } catch (err) {
    logEvent("error", "denial_store_failed", errorFields(err));
    return { blocked: false };
  }
}

export async function isBlocked(actorId: string): Promise<boolean> {
  try {
    return (await getStore().get(keyFor(actorId))) > MAX_DENIALS;
  } catch (err) {
    logEvent("error", "denial_store_failed", errorFields(err));
    return false;
  }
}

/** Test helper: drop the cached store so env/state changes take effect. */
export function __resetDenialStoreForTests() {
  store = undefined;
}

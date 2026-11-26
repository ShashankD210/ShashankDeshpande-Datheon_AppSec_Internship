import { describe, it, expect, vi, beforeEach } from "vitest";

vi.mock("@/lib/log", () => ({ logEvent: vi.fn(), errorFields: () => ({}) }));
vi.mock("@/lib/alert", () => ({ notifySecurity: vi.fn() }));

import { recordDenial, isBlocked, __resetDenialStoreForTests } from "./denial-rate-limit";
import { notifySecurity } from "@/lib/alert";

beforeEach(() => {
  delete process.env.UPSTASH_REDIS_REST_URL;
  delete process.env.UPSTASH_REDIS_REST_TOKEN;
  __resetDenialStoreForTests();
  vi.clearAllMocks();
});

describe("denial throttle (in-memory store)", () => {
  it("is not blocked at first", async () => {
    expect(await isBlocked("actor-1")).toBe(false);
  });

  it("blocks an actor after too many denials and alerts exactly once at the threshold", async () => {
    for (let i = 0; i < 25; i++) await recordDenial("actor-1");
    expect(await isBlocked("actor-1")).toBe(true);
    expect(notifySecurity).toHaveBeenCalledTimes(1);
  });

  it("counts actors independently", async () => {
    for (let i = 0; i < 25; i++) await recordDenial("actor-1");
    expect(await isBlocked("actor-2")).toBe(false);
  });

  it("fails open when the shared store is unreachable", async () => {
    process.env.UPSTASH_REDIS_REST_URL = "http://127.0.0.1:9";
    process.env.UPSTASH_REDIS_REST_TOKEN = "x";
    __resetDenialStoreForTests();
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new Error("network down")));
    expect(await recordDenial("actor-1")).toEqual({ blocked: false });
    expect(await isBlocked("actor-1")).toBe(false);
    vi.unstubAllGlobals();
  });
});

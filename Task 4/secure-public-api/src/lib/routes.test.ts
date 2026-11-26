import { beforeEach, describe, expect, it } from "vitest";
import { NextRequest } from "next/server";
import { GET as getCert } from "@/app/api/public/certificates/[code]/route";
import { GET as getOrder } from "@/app/api/public/orders/[trackingId]/route";
import { _resetRateLimit } from "@/lib/rate-limit";

const req = (path: string, xff = "1.1.1.1") =>
  new NextRequest(`http://localhost${path}`, { headers: { "x-forwarded-for": xff } });
const cert = (code: string, xff?: string) =>
  getCert(req(`/api/public/certificates/${code}`, xff), { params: Promise.resolve({ code }) });
const order = (trackingId: string, xff?: string) =>
  getOrder(req(`/api/public/orders/${trackingId}`, xff), { params: Promise.resolve({ trackingId }) });

beforeEach(() => {
  _resetRateLimit();
  delete process.env.RATE_LIMIT_MAX;
  delete process.env.TRUSTED_PROXY_HOPS;
});

describe("public routes", () => {
  it("certificate: 200, masked, no-store", async () => {
    const res = await cert("CERT-2025-0001");
    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toBe("no-store");
    const body = await res.json();
    expect(body.contact).toEqual({ email: "j***e@example.com", phone: "******3210" });
    expect(Object.keys(body).sort()).toEqual(["contact", "holder", "issuedAt", "programme", "status", "valid"]);
  });

  it("order: 200, masked, only allow-listed keys", async () => {
    const body = await (await order("TRK-9F3A2B7C1D")).json();
    expect(body.recipient.email).toBe("j***n@example.com");
    expect(body.destination).toEqual({ postcode: "40***" });
    expect(Object.keys(body).sort()).toEqual(["destination", "recipient", "status", "trackingId", "updatedAt"]);
  });

  it("malformed, injection-like and unknown IDs give identical 404 bodies", async () => {
    const bodies = [];
    for (const c of ["CERT-2025-9999", "garbage", "CERT-2025-0001'--", "../../etc/passwd"]) {
      const res = await cert(c);
      expect(res.status).toBe(404);
      bodies.push(await res.text());
    }
    expect(new Set(bodies).size).toBe(1);
    const o = await order("TRK-AAAAAAAAAA");
    expect(o.status).toBe(404);
    expect(await o.text()).toBe(bodies[0]);
  });

  it("rate limits per client and returns Retry-After", async () => {
    process.env.RATE_LIMIT_MAX = "3";
    for (let i = 0; i < 3; i++) expect((await cert("CERT-2025-0001")).status).toBe(200);
    const res = await cert("CERT-2025-0001");
    expect(res.status).toBe(429);
    expect(Number(res.headers.get("retry-after"))).toBeGreaterThan(0);
    expect((await cert("CERT-2025-0001", "2.2.2.2")).status).toBe(200); // other client unaffected
  });

  it("spoofing the left side of X-Forwarded-For does not evade the limit", async () => {
    process.env.RATE_LIMIT_MAX = "2";
    const statuses = [];
    for (let i = 0; i < 5; i++) statuses.push((await cert("CERT-2025-0001", `9.9.9.${i}, 1.1.1.1`)).status);
    expect(statuses).toEqual([200, 200, 429, 429, 429]);
  });
});

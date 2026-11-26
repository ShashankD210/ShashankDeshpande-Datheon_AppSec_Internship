import { describe, it, expect, vi, beforeEach } from "vitest";

vi.mock("next-auth/jwt", () => ({ getToken: vi.fn() }));

import { getToken } from "next-auth/jwt";
import { NextRequest } from "next/server";
import { middleware, config } from "./middleware";

const mocked = (fn: unknown) => fn as ReturnType<typeof vi.fn>;
const call = (path: string) => middleware(new NextRequest(`http://localhost${path}`));

beforeEach(() => vi.resetAllMocks());

describe("edge middleware (first gate only, not authorization)", () => {
  it("401s unauthenticated /api calls with a generic body and security headers", async () => {
    mocked(getToken).mockResolvedValue(null);
    const res = await call("/api/candidates");
    expect(res.status).toBe(401);
    expect(await res.text()).not.toMatch(/prisma|stack|candidate/i);
    expect(res.headers.get("Content-Security-Policy")).toContain("default-src 'none'");
    expect(res.headers.get("X-Frame-Options")).toBe("DENY");
    expect(res.headers.get("WWW-Authenticate")).toBe("Bearer");
  });

  it("lets signed-in callers through, still adding headers", async () => {
    mocked(getToken).mockResolvedValue({ email: "a@example.com" });
    const res = await call("/api/candidates");
    expect(res.status).toBe(200);
    expect(res.headers.get("X-Content-Type-Options")).toBe("nosniff");
  });

  it("keeps the auth and health endpoints public", async () => {
    mocked(getToken).mockResolvedValue(null);
    expect((await call("/api/auth/signin")).status).toBe(200);
    expect((await call("/api/health")).status).toBe(200);
  });

  it("only runs on API routes", () => {
    expect(config.matcher).toEqual(["/api/:path*"]);
  });
});

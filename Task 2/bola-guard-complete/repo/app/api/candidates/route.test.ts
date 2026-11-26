import { describe, it, expect, vi, beforeEach } from "vitest";

vi.mock("@/lib/auth-options", () => ({ authOptions: {} }));
vi.mock("next-auth/next", () => ({ getServerSession: vi.fn() }));
vi.mock("@/lib/prisma", () => ({ prisma: { user: { findUnique: vi.fn() } } }));
vi.mock("@/lib/audit", () => ({ writeAudit: vi.fn() }));
vi.mock("@/lib/denial-rate-limit", () => ({ recordDenial: vi.fn(), isBlocked: vi.fn() }));
vi.mock("@/lib/dal/candidates", () => ({ listCandidates: vi.fn(), createCandidate: vi.fn() }));

import { isBlocked } from "@/lib/denial-rate-limit";
import { listCandidates, createCandidate } from "@/lib/dal/candidates";
import { GET, POST } from "./route";
import { loginAs, req, ctx, USER_ID } from "@/tests/helpers/route-test-utils";

const mocked = (fn: unknown) => fn as ReturnType<typeof vi.fn>;

beforeEach(() => {
  vi.resetAllMocks();
  mocked(isBlocked).mockResolvedValue(false);
});

describe("GET /api/candidates", () => {
  it("401 when unauthenticated", async () => {
    loginAs(null);
    const res = await GET(req("GET", "/api/candidates"), ctx());
    expect(res.status).toBe(401);
    expect(listCandidates).not.toHaveBeenCalled();
  });

  it("lists through the DAL as the session actor, with a default page size", async () => {
    loginAs("a@example.com");
    mocked(listCandidates).mockResolvedValue({ items: [], nextCursor: null });
    const res = await GET(req("GET", "/api/candidates"), ctx());
    expect(res.status).toBe(200);
    expect(listCandidates).toHaveBeenCalledWith(expect.objectContaining({ id: USER_ID }), { limit: 25 });
  });

  it("rejects page sizes above the cap (no 'dump everything')", async () => {
    loginAs("a@example.com");
    const res = await GET(req("GET", "/api/candidates?limit=1000"), ctx());
    expect(res.status).toBe(400);
    expect(listCandidates).not.toHaveBeenCalled();
  });

  it("rejects unknown status filters and malformed cursors", async () => {
    loginAs("a@example.com");
    expect((await GET(req("GET", "/api/candidates?status=HACKED"), ctx())).status).toBe(400);
    expect((await GET(req("GET", "/api/candidates?cursor=not-a-uuid"), ctx())).status).toBe(400);
  });
});

describe("POST /api/candidates", () => {
  it("creates through the DAL; ownership is not taken from the body", async () => {
    loginAs("a@example.com");
    mocked(createCandidate).mockResolvedValue({ id: USER_ID, fullName: "Asha" });
    const res = await POST(req("POST", "/api/candidates", { body: { fullName: "Asha" } }), ctx());
    expect(res.status).toBe(201);
    expect(createCandidate).toHaveBeenCalledWith(expect.objectContaining({ id: USER_ID }), { fullName: "Asha" });
  });

  it("400 when the body tries to set ownerId, email or status", async () => {
    loginAs("a@example.com");
    for (const extra of [{ ownerId: "x" }, { email: "b@example.com" }, { status: "OFFER" }]) {
      const res = await POST(req("POST", "/api/candidates", { body: { fullName: "Asha", ...extra } }), ctx());
      expect(res.status).toBe(400);
    }
    expect(createCandidate).not.toHaveBeenCalled();
  });

  it("403 when the role may not create candidates", async () => {
    loginAs("r@example.com", "RECRUITER");
    mocked(createCandidate).mockResolvedValue(null);
    const res = await POST(req("POST", "/api/candidates", { body: { fullName: "Asha" } }), ctx());
    expect(res.status).toBe(403);
  });

  it("403 for a cross-site POST", async () => {
    loginAs("a@example.com");
    const res = await POST(
      req("POST", "/api/candidates", { body: { fullName: "Asha" }, headers: { "sec-fetch-site": "cross-site" } }),
      ctx()
    );
    expect(res.status).toBe(403);
    expect(createCandidate).not.toHaveBeenCalled();
  });
});

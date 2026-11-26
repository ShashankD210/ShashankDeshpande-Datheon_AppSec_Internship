// Route-level behavior: authentication, id validation, 401/403/429 mapping, field-level rules,
// CSRF, and that failures leak nothing. The DAL is mocked here; its scoping is covered in
// lib/dal/candidates.test.ts and against a real database in tests/integration.

import { describe, it, expect, vi, beforeEach } from "vitest";

vi.mock("@/lib/auth-options", () => ({ authOptions: {} }));
vi.mock("next-auth/next", () => ({ getServerSession: vi.fn() }));
vi.mock("@/lib/prisma", () => ({ prisma: { user: { findUnique: vi.fn() } } }));
vi.mock("@/lib/audit", () => ({ writeAudit: vi.fn() }));
vi.mock("@/lib/denial-rate-limit", () => ({ recordDenial: vi.fn(), isBlocked: vi.fn() }));
vi.mock("@/lib/dal/candidates", () => ({
  getCandidate: vi.fn(),
  updateCandidate: vi.fn(),
  deleteCandidate: vi.fn(),
}));

import { isBlocked } from "@/lib/denial-rate-limit";
import { getCandidate, updateCandidate, deleteCandidate } from "@/lib/dal/candidates";
import { GET, PATCH, DELETE } from "./route";
import { loginAs, req, ctx, USER_ID, OTHER_ID, MISSING_ID } from "@/tests/helpers/route-test-utils";

const mocked = (fn: unknown) => fn as ReturnType<typeof vi.fn>;

beforeEach(() => {
  vi.resetAllMocks();
  mocked(isBlocked).mockResolvedValue(false);
});

describe("GET /api/candidates/[id]", () => {
  it("401 when unauthenticated, and never reaches the DAL", async () => {
    loginAs(null);
    const res = await GET(req("GET", `/api/candidates/${OTHER_ID}`), ctx({ id: OTHER_ID }));
    expect(res.status).toBe(401);
    expect(getCandidate).not.toHaveBeenCalled();
  });

  it("401 for a disabled account, even though its session is still valid", async () => {
    loginAs("a@example.com", "USER", USER_ID, { disabled: true });
    const res = await GET(req("GET", `/api/candidates/${USER_ID}`), ctx({ id: USER_ID }));
    expect(res.status).toBe(401);
    expect(getCandidate).not.toHaveBeenCalled();
  });

  it("401 when the session email has no matching user row", async () => {
    loginAs("ghost@example.com", "USER", USER_ID, { unknownUser: true });
    const res = await GET(req("GET", `/api/candidates/${USER_ID}`), ctx({ id: USER_ID }));
    expect(res.status).toBe(401);
    expect(getCandidate).not.toHaveBeenCalled();
  });

  it("passes the SESSION identity to the DAL, not anything from the request", async () => {
    loginAs("a@example.com");
    mocked(getCandidate).mockResolvedValue(null);
    await GET(
      req("GET", `/api/candidates/${OTHER_ID}?userId=${OTHER_ID}&email=b@example.com`, {
        headers: { "x-user-id": OTHER_ID },
      }),
      ctx({ id: OTHER_ID })
    );
    expect(getCandidate).toHaveBeenCalledWith(expect.objectContaining({ id: USER_ID, email: "a@example.com" }), OTHER_ID);
  });

  it("403 with a generic body when A requests B's record", async () => {
    loginAs("a@example.com");
    mocked(getCandidate).mockResolvedValue(null);
    const res = await GET(req("GET", `/api/candidates/${OTHER_ID}`), ctx({ id: OTHER_ID }));
    const text = await res.text();
    expect(res.status).toBe(403);
    expect(text).not.toMatch(/prisma|candidate|select|where|stack|at \w+/i);
  });

  it("returns the same 403 for a nonexistent id (no enumeration oracle)", async () => {
    loginAs("a@example.com");
    mocked(getCandidate).mockResolvedValue(null);
    const res = await GET(req("GET", `/api/candidates/${MISSING_ID}`), ctx({ id: MISSING_ID }));
    expect(res.status).toBe(403);
  });

  it("400 on malformed ids before any DB call", async () => {
    loginAs("a@example.com");
    const res = await GET(req("GET", "/api/candidates/1%20OR%201=1"), ctx({ id: "1 OR 1=1" }));
    expect(res.status).toBe(400);
    expect(getCandidate).not.toHaveBeenCalled();
  });

  it("429 once the actor has been throttled for enumeration", async () => {
    loginAs("a@example.com");
    mocked(isBlocked).mockResolvedValue(true);
    const res = await GET(req("GET", `/api/candidates/${OTHER_ID}`), ctx({ id: OTHER_ID }));
    expect(res.status).toBe(429);
    expect(res.headers.get("Retry-After")).toBe("60");
    expect(getCandidate).not.toHaveBeenCalled();
  });

  it("500 hides internals when the DAL throws", async () => {
    loginAs("a@example.com");
    vi.spyOn(console, "error").mockImplementation(() => {});
    mocked(getCandidate).mockRejectedValue(
      new Error('Invalid `prisma.candidate.findFirst()` invocation: column "ssn" does not exist')
    );
    const res = await GET(req("GET", `/api/candidates/${OTHER_ID}`), ctx({ id: OTHER_ID }));
    const text = await res.text();
    expect(res.status).toBe(500);
    expect(text).not.toMatch(/ssn|prisma|column/i);
  });
});

describe("PATCH /api/candidates/[id]", () => {
  it("403 when the scoped update matches nothing (someone else's record)", async () => {
    loginAs("a@example.com");
    mocked(updateCandidate).mockResolvedValue(null);
    const res = await PATCH(req("PATCH", `/api/candidates/${OTHER_ID}`, { body: { fullName: "x" } }), ctx({ id: OTHER_ID }));
    expect(res.status).toBe(403);
  });

  it("400 on mass-assignment of unknown keys like ownerId", async () => {
    loginAs("a@example.com");
    const res = await PATCH(req("PATCH", `/api/candidates/${OTHER_ID}`, { body: { ownerId: USER_ID } }), ctx({ id: OTHER_ID }));
    expect(res.status).toBe(400);
    expect(updateCandidate).not.toHaveBeenCalled();
  });

  it("403 when a candidate tries to set a recruiter-only field (status)", async () => {
    loginAs("a@example.com", "USER");
    const res = await PATCH(req("PATCH", `/api/candidates/${USER_ID}`, { body: { status: "OFFER" } }), ctx({ id: USER_ID }));
    expect(res.status).toBe(403);
    expect(updateCandidate).not.toHaveBeenCalled();
  });

  it("403 when a recruiter tries to edit candidate-owned fields", async () => {
    loginAs("r@example.com", "RECRUITER");
    const res = await PATCH(req("PATCH", `/api/candidates/${OTHER_ID}`, { body: { fullName: "x" } }), ctx({ id: OTHER_ID }));
    expect(res.status).toBe(403);
    expect(updateCandidate).not.toHaveBeenCalled();
  });

  it("recruiters may set status and notes", async () => {
    loginAs("r@example.com", "RECRUITER");
    mocked(updateCandidate).mockResolvedValue({ id: OTHER_ID, status: "SCREENING" });
    const res = await PATCH(
      req("PATCH", `/api/candidates/${OTHER_ID}`, { body: { status: "SCREENING", recruiterNotes: "strong" } }),
      ctx({ id: OTHER_ID })
    );
    expect(res.status).toBe(200);
    expect(updateCandidate).toHaveBeenCalledWith(
      expect.objectContaining({ role: "RECRUITER" }),
      OTHER_ID,
      { status: "SCREENING", recruiterNotes: "strong" }
    );
  });

  it("403 for a cross-site write (CSRF) before authentication or any DB work", async () => {
    loginAs("a@example.com");
    const res = await PATCH(
      req("PATCH", `/api/candidates/${USER_ID}`, {
        body: { fullName: "x" },
        headers: { origin: "https://evil.example" },
      }),
      ctx({ id: USER_ID })
    );
    expect(res.status).toBe(403);
    expect(updateCandidate).not.toHaveBeenCalled();
  });
});

describe("DELETE /api/candidates/[id]", () => {
  it("403 when nothing was deleted (someone else's record)", async () => {
    loginAs("a@example.com");
    mocked(deleteCandidate).mockResolvedValue(false);
    const res = await DELETE(req("DELETE", `/api/candidates/${OTHER_ID}`), ctx({ id: OTHER_ID }));
    expect(res.status).toBe(403);
  });

  it("204 when the actor owns the record", async () => {
    loginAs("a@example.com");
    mocked(deleteCandidate).mockResolvedValue(true);
    const res = await DELETE(req("DELETE", `/api/candidates/${USER_ID}`), ctx({ id: USER_ID }));
    expect(res.status).toBe(204);
  });
});

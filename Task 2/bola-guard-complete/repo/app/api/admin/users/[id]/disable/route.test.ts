import { describe, it, expect, vi, beforeEach } from "vitest";

vi.mock("@/lib/auth-options", () => ({ authOptions: {} }));
vi.mock("next-auth/next", () => ({ getServerSession: vi.fn() }));
vi.mock("@/lib/prisma", () => ({ prisma: { user: { findUnique: vi.fn() } } }));
vi.mock("@/lib/audit", () => ({ writeAudit: vi.fn() }));
vi.mock("@/lib/denial-rate-limit", () => ({ recordDenial: vi.fn(), isBlocked: vi.fn() }));
vi.mock("@/lib/dal/users", () => ({ disableUser: vi.fn() }));

import { isBlocked } from "@/lib/denial-rate-limit";
import { disableUser } from "@/lib/dal/users";
import { POST } from "./route";
import { loginAs, req, ctx, USER_ID, OTHER_ID } from "@/tests/helpers/route-test-utils";

const mocked = (fn: unknown) => fn as ReturnType<typeof vi.fn>;
const call = (id: string) => POST(req("POST", `/api/admin/users/${id}/disable`), ctx({ id }));

beforeEach(() => {
  vi.resetAllMocks();
  mocked(isBlocked).mockResolvedValue(false);
});

describe("POST /api/admin/users/[id]/disable (function-level authorization)", () => {
  it("401 when unauthenticated", async () => {
    loginAs(null);
    expect((await call(OTHER_ID)).status).toBe(401);
  });

  it.each(["USER", "RECRUITER"] as const)("403 for role %s, and the DAL is never called", async (role: "USER" | "RECRUITER") => {
    loginAs("x@example.com", role);
    expect((await call(OTHER_ID)).status).toBe(403);
    expect(disableUser).not.toHaveBeenCalled();
  });

  it("admins can disable another user", async () => {
    loginAs("admin@example.com", "ADMIN");
    mocked(disableUser).mockResolvedValue("ok");
    expect((await call(OTHER_ID)).status).toBe(204);
    expect(disableUser).toHaveBeenCalledWith(expect.objectContaining({ role: "ADMIN" }), OTHER_ID);
  });

  it("admins cannot disable themselves", async () => {
    loginAs("admin@example.com", "ADMIN");
    mocked(disableUser).mockResolvedValue("self");
    expect((await call(USER_ID)).status).toBe(400);
  });

  it("404 for an unknown target (admins are allowed to learn this)", async () => {
    loginAs("admin@example.com", "ADMIN");
    mocked(disableUser).mockResolvedValue("not_found");
    expect((await call(OTHER_ID)).status).toBe(404);
  });
});

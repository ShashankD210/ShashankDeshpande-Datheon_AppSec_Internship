import { describe, it, expect, vi, beforeEach } from "vitest";

vi.mock("@/lib/auth-options", () => ({ authOptions: {} }));
vi.mock("next-auth/next", () => ({ getServerSession: vi.fn() }));
vi.mock("@/lib/prisma", () => ({ prisma: { user: { findUnique: vi.fn() } } }));
vi.mock("@/lib/audit", () => ({ writeAudit: vi.fn() }));
vi.mock("@/lib/denial-rate-limit", () => ({ recordDenial: vi.fn(), isBlocked: vi.fn() }));
vi.mock("@/lib/dal/candidates", () => ({ getResumeKey: vi.fn() }));
vi.mock("@/lib/storage", () => ({ getSignedDownloadUrl: vi.fn() }));

import { isBlocked } from "@/lib/denial-rate-limit";
import { getResumeKey } from "@/lib/dal/candidates";
import { getSignedDownloadUrl } from "@/lib/storage";
import { GET } from "./route";
import { loginAs, req, ctx, USER_ID, OTHER_ID } from "@/tests/helpers/route-test-utils";

const mocked = (fn: unknown) => fn as ReturnType<typeof vi.fn>;

beforeEach(() => {
  vi.resetAllMocks();
  mocked(isBlocked).mockResolvedValue(false);
});

describe("GET /api/candidates/[id]/resume", () => {
  it("401 when unauthenticated", async () => {
    loginAs(null);
    const res = await GET(req("GET", `/api/candidates/${OTHER_ID}/resume`), ctx({ id: OTHER_ID }));
    expect(res.status).toBe(401);
    expect(getSignedDownloadUrl).not.toHaveBeenCalled();
  });

  it("403 for someone else's resume, and no URL is ever signed", async () => {
    loginAs("a@example.com");
    mocked(getResumeKey).mockResolvedValue(null); // parent not in scope, or no resume
    const res = await GET(req("GET", `/api/candidates/${OTHER_ID}/resume`), ctx({ id: OTHER_ID }));
    expect(res.status).toBe(403);
    expect(getSignedDownloadUrl).not.toHaveBeenCalled();
  });

  it("returns only a short-lived signed URL; the storage key never leaves the server", async () => {
    loginAs("a@example.com");
    mocked(getResumeKey).mockResolvedValue("resumes/secret-internal-key.pdf");
    mocked(getSignedDownloadUrl).mockResolvedValue("https://bucket.example/signed?sig=abc");
    const res = await GET(req("GET", `/api/candidates/${USER_ID}/resume`), ctx({ id: USER_ID }));
    const text = await res.text();
    expect(res.status).toBe(200);
    expect(getSignedDownloadUrl).toHaveBeenCalledWith("resumes/secret-internal-key.pdf", { expiresInSeconds: 60 });
    expect(text).toContain("signed?sig=abc");
    expect(text).not.toContain("secret-internal-key");
  });
});

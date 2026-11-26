// DAL unit tests: the query is scoped to the actor, runs inside an actor-aware transaction,
// returns role-appropriate fields, and encrypts/decrypts internal notes.

import { describe, it, expect, vi, beforeAll, beforeEach } from "vitest";

const { tx } = vi.hoisted(() => ({
  tx: {
    $queryRaw: vi.fn(),
    candidate: {
      findFirst: vi.fn(),
      findMany: vi.fn(),
      create: vi.fn(),
      updateMany: vi.fn(),
      deleteMany: vi.fn(),
    },
  },
}));
vi.mock("@/lib/prisma", () => ({ prisma: { $transaction: vi.fn() } }));

import { prisma } from "@/lib/prisma";
import {
  getCandidate,
  listCandidates,
  createCandidate,
  updateCandidate,
  deleteCandidate,
  getResumeKey,
} from "./candidates";

const USER = { id: "u-1", email: "u@example.com", role: "USER" } as const;
const RECRUITER = { id: "r-1", email: "r@example.com", role: "RECRUITER" } as const;
const ADMIN = { id: "a-1", email: "a@example.com", role: "ADMIN" } as const;
const m = (fn: unknown) => fn as ReturnType<typeof vi.fn>;

beforeAll(() => {
  process.env.FIELD_ENCRYPTION_KEY = Buffer.alloc(32, 7).toString("base64");
});

beforeEach(() => {
  vi.resetAllMocks();
  m(prisma.$transaction).mockImplementation((cb: (t: typeof tx) => unknown) => cb(tx));
});

describe("actor-aware transaction (RLS wiring)", () => {
  it("sets app.user_id / app.role before any query runs", async () => {
    m(tx.candidate.findFirst).mockResolvedValue(null);
    await getCandidate(USER, "c-1");
    const [, ...values] = m(tx.$queryRaw).mock.calls[0];
    expect(values).toEqual([USER.id, USER.role]);
    expect(m(tx.$queryRaw).mock.invocationCallOrder[0]).toBeLessThan(
      m(tx.candidate.findFirst).mock.invocationCallOrder[0]
    );
  });
});

describe("object-level scoping", () => {
  beforeEach(() => {
    m(tx.candidate.findFirst).mockResolvedValue(null);
    m(tx.candidate.updateMany).mockResolvedValue({ count: 0 });
    m(tx.candidate.deleteMany).mockResolvedValue({ count: 0 });
    m(tx.candidate.findMany).mockResolvedValue([]);
  });

  it("USER: id AND ownerId", async () => {
    await getCandidate(USER, "c-1");
    expect(m(tx.candidate.findFirst).mock.calls[0][0].where).toEqual({ id: "c-1", ownerId: "u-1" });
  });

  it("RECRUITER: only assigned candidates", async () => {
    await getCandidate(RECRUITER, "c-1");
    expect(m(tx.candidate.findFirst).mock.calls[0][0].where).toEqual({
      id: "c-1",
      recruiters: { some: { userId: "r-1" } },
    });
  });

  it("ADMIN: unscoped", async () => {
    await getCandidate(ADMIN, "c-1");
    expect(m(tx.candidate.findFirst).mock.calls[0][0].where).toEqual({ id: "c-1" });
  });

  it("lists, updates, deletes and resume lookups are scoped too", async () => {
    await listCandidates(USER, { limit: 10, status: "NEW" });
    await updateCandidate(USER, "c-1", { fullName: "x" });
    await deleteCandidate(USER, "c-1");
    await getResumeKey(USER, "c-1");
    expect(m(tx.candidate.findMany).mock.calls[0][0].where).toEqual({ status: "NEW", ownerId: "u-1" });
    expect(m(tx.candidate.updateMany).mock.calls[0][0].where).toEqual({ id: "c-1", ownerId: "u-1" });
    expect(m(tx.candidate.deleteMany).mock.calls[0][0].where).toEqual({ id: "c-1", ownerId: "u-1" });
    expect(m(tx.candidate.findFirst).mock.calls[0][0].where).toEqual({ id: "c-1", ownerId: "u-1" });
  });

  it("a filter can narrow but never widen the scope (client cannot override ownerId)", async () => {
    await listCandidates(USER, { limit: 10 });
    expect(m(tx.candidate.findMany).mock.calls[0][0].where).toEqual({ ownerId: "u-1" });
  });

  it("returns null / false when nothing matched", async () => {
    expect(await getCandidate(USER, "c-1")).toBeNull();
    expect(await updateCandidate(USER, "c-1", { fullName: "x" })).toBeNull();
    expect(await deleteCandidate(USER, "c-1")).toBe(false);
    expect(await getResumeKey(USER, "c-1")).toBeNull();
  });
});

describe("function-level checks short-circuit before touching the database", () => {
  it("recruiters cannot create or delete", async () => {
    expect(await createCandidate(RECRUITER, { fullName: "x" })).toBeNull();
    expect(await deleteCandidate(RECRUITER, "c-1")).toBe(false);
    expect(prisma.$transaction).not.toHaveBeenCalled();
  });
});

describe("create stamps ownership from the actor", () => {
  it("uses the session's id and email", async () => {
    m(tx.candidate.create).mockResolvedValue({ id: "c-9", fullName: "Asha", email: USER.email, phone: null, status: "NEW", updatedAt: new Date() });
    await createCandidate(USER, { fullName: "Asha" });
    expect(m(tx.candidate.create).mock.calls[0][0].data).toEqual({
      fullName: "Asha",
      email: "u@example.com",
      ownerId: "u-1",
    });
  });
});

describe("property-level visibility and encryption", () => {
  const baseRow = { id: "c-1", fullName: "Asha", email: "x@example.com", phone: null, status: "NEW", updatedAt: new Date() };

  it("USER never selects recruiterNotes", async () => {
    m(tx.candidate.findFirst).mockResolvedValue(baseRow);
    const view = await getCandidate(USER, "c-1");
    expect(m(tx.candidate.findFirst).mock.calls[0][0].select).not.toHaveProperty("recruiterNotes");
    expect(view).not.toHaveProperty("recruiterNotes");
  });

  it("RECRUITER selects recruiterNotes, stored encrypted, returned decrypted", async () => {
    m(tx.candidate.updateMany).mockResolvedValue({ count: 1 });
    m(tx.candidate.findFirst).mockImplementation(async () => ({
      ...baseRow,
      recruiterNotes: m(tx.candidate.updateMany).mock.calls[0][0].data.recruiterNotes,
    }));

    const view = await updateCandidate(RECRUITER, "c-1", { recruiterNotes: "strong communicator" });

    const stored = m(tx.candidate.updateMany).mock.calls[0][0].data.recruiterNotes as string;
    expect(stored.startsWith("v1:")).toBe(true);
    expect(stored).not.toContain("strong communicator");
    expect(m(tx.candidate.findFirst).mock.calls[0][0].select).toHaveProperty("recruiterNotes");
    expect(view).toMatchObject({ recruiterNotes: "strong communicator" });
  });
});

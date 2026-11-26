import { describe, it, expect } from "vitest";
import { can, forbiddenCandidateFields, candidatePatchSchema } from "./policy";

describe("can() action matrix (function-level)", () => {
  it("only admins may disable users", () => {
    expect(can({ role: "ADMIN" }, "user:disable")).toBe(true);
    expect(can({ role: "RECRUITER" }, "user:disable")).toBe(false);
    expect(can({ role: "USER" }, "user:disable")).toBe(false);
  });

  it("internal notes are hidden from the candidate", () => {
    expect(can({ role: "USER" }, "candidate:read_notes")).toBe(false);
    expect(can({ role: "RECRUITER" }, "candidate:read_notes")).toBe(true);
  });

  it("recruiters cannot create or delete candidates", () => {
    expect(can({ role: "RECRUITER" }, "candidate:create")).toBe(false);
    expect(can({ role: "RECRUITER" }, "candidate:delete")).toBe(false);
  });
});

describe("forbiddenCandidateFields() (property-level writes)", () => {
  it("candidates may edit only name and phone", () => {
    expect(forbiddenCandidateFields({ role: "USER" }, ["fullName", "phone"])).toEqual([]);
    expect(forbiddenCandidateFields({ role: "USER" }, ["fullName", "status", "recruiterNotes"])).toEqual(["status", "recruiterNotes"]);
  });

  it("recruiters may edit only status and notes", () => {
    expect(forbiddenCandidateFields({ role: "RECRUITER" }, ["status", "recruiterNotes"])).toEqual([]);
    expect(forbiddenCandidateFields({ role: "RECRUITER" }, ["fullName"])).toEqual(["fullName"]);
  });
});

describe("candidatePatchSchema (strict)", () => {
  it("rejects keys that no role may write", () => {
    for (const bad of [{ ownerId: "x" }, { id: "x" }, { role: "ADMIN" }, { email: "a@b.c" }, { resumeKey: "k" }]) {
      expect(candidatePatchSchema.safeParse(bad).success).toBe(false);
    }
  });

  it("rejects invalid values and accepts valid partial updates", () => {
    expect(candidatePatchSchema.safeParse({ status: "HIRED" }).success).toBe(false);
    expect(candidatePatchSchema.safeParse({ fullName: "" }).success).toBe(false);
    expect(candidatePatchSchema.safeParse({ fullName: "Asha" }).success).toBe(true);
    expect(candidatePatchSchema.safeParse({}).success).toBe(true);
  });
});

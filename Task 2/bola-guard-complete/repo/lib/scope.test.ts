import { describe, it, expect } from "vitest";
import { scopeCandidates } from "./scope";

describe("scopeCandidates()", () => {
  it("USER: always adds ownerId, and a caller-supplied ownerId filter cannot win", () => {
    expect(scopeCandidates({ id: "u1", role: "USER" }, { id: "c1" })).toEqual({ id: "c1", ownerId: "u1" });
    // even if a filter tried to name another owner, the actor's id overwrites it
    expect(scopeCandidates({ id: "u1", role: "USER" }, { ownerId: "someone-else" })).toEqual({ ownerId: "u1" });
  });

  it("RECRUITER: restricted to assigned candidates", () => {
    expect(scopeCandidates({ id: "r1", role: "RECRUITER" }, { id: "c1" })).toEqual({
      id: "c1",
      recruiters: { some: { userId: "r1" } },
    });
  });

  it("ADMIN: unrestricted, filters pass through", () => {
    expect(scopeCandidates({ id: "a1", role: "ADMIN" }, { id: "c1" })).toEqual({ id: "c1" });
    expect(scopeCandidates({ id: "a1", role: "ADMIN" })).toEqual({});
  });

  it("does not mutate the caller's filter object", () => {
    const filter = { id: "c1" };
    scopeCandidates({ id: "u1", role: "USER" }, filter);
    expect(filter).toEqual({ id: "c1" });
  });
});

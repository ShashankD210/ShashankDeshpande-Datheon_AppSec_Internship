// lib/scope.ts
// Ownership scoping: builds the Prisma `where` that limits results to what the actor may see.
// Use on EVERY query against owned tables (single record, lists, updates, deletes, counts).
// Because authorization is part of the query there is no "fetch first, check later" gap.
// Add one scope<Model>() per owned model and list the model in scripts/check-unscoped-queries.mjs.

import type { Prisma } from "@prisma/client";
import type { Actor } from "@/lib/authz";

export function scopeCandidates(
  actor: Pick<Actor, "id" | "role">,
  where: Prisma.CandidateWhereInput = {}
): Prisma.CandidateWhereInput {
  if (actor.role === "ADMIN") return where;
  if (actor.role === "RECRUITER") {
    // Recruiters only see candidates they are assigned to.
    return { ...where, recruiters: { some: { userId: actor.id } } };
  }
  // Candidates (regular users) only ever see their own record.
  return { ...where, ownerId: actor.id };
}

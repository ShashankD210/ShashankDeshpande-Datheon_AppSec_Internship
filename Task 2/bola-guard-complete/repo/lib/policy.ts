// lib/policy.ts
// Function-level and field-level authorization in one place.
//
//  - BOLA (object level):  "may this actor touch THIS record?"  -> lib/scope.ts (query scoping)
//  - BFLA (function level): "may this role perform THIS action?" -> can()
//  - BOPLA (property level): "may this role read/write THIS field?" -> select + writable fields
//
// If roles/rules grow beyond a table like this, move to a policy engine (CASL, Cerbos, OpenFGA).

import { z } from "zod";
import type { Actor } from "@/lib/authz";

export type Role = Actor["role"];

export type Action =
  | "candidate:create"
  | "candidate:read"
  | "candidate:update"
  | "candidate:delete"
  | "candidate:read_notes"
  | "user:disable";

const MATRIX: Record<Action, readonly Role[]> = {
  "candidate:create": ["USER", "ADMIN"],
  "candidate:read": ["USER", "RECRUITER", "ADMIN"],
  "candidate:update": ["USER", "RECRUITER", "ADMIN"],
  "candidate:delete": ["USER", "ADMIN"],
  "candidate:read_notes": ["RECRUITER", "ADMIN"], // internal notes are never shown to the candidate
  "user:disable": ["ADMIN"],
};

export const can = (actor: Pick<Actor, "role">, action: Action): boolean =>
  MATRIX[action].includes(actor.role);

/* ---------- Field-level write permissions ---------- */

export const CANDIDATE_STATUSES = ["NEW", "SCREENING", "INTERVIEW", "OFFER", "REJECTED"] as const;

const WRITABLE_CANDIDATE_FIELDS: Record<Role, readonly string[]> = {
  USER: ["fullName", "phone"],
  RECRUITER: ["status", "recruiterNotes"],
  ADMIN: ["fullName", "phone", "status", "recruiterNotes"],
};

/** Fields in `keys` that this actor is NOT allowed to write. */
export const forbiddenCandidateFields = (actor: Pick<Actor, "role">, keys: string[]) =>
  keys.filter((k) => !WRITABLE_CANDIDATE_FIELDS[actor.role].includes(k));

/**
 * Superset schema of every field ANY role may write. Unknown keys (ownerId, role, id, ...)
 * fail validation outright (400); known-but-not-yours keys are rejected with 403 by the route.
 */
export const candidatePatchSchema = z
  .object({
    fullName: z.string().min(1).max(200),
    phone: z.string().max(30),
    status: z.enum(CANDIDATE_STATUSES),
    recruiterNotes: z.string().max(5000).nullable(),
  })
  .partial()
  .strict();

export type CandidatePatch = z.infer<typeof candidatePatchSchema>;

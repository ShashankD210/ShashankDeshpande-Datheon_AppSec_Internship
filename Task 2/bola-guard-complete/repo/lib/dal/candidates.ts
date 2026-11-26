// lib/dal/candidates.ts
// Data-access layer for candidates. This is the ONLY place routes, Server Components and
// Server Actions may reach candidate rows (scripts/check-unscoped-queries.mjs bans importing
// prisma from app/). Every function:
//   1. checks the action is allowed for the actor's role (function level),
//   2. runs inside withActorDb so Postgres RLS also knows the actor (database level),
//   3. scopes the query to the actor (object level),
//   4. returns only the fields the role may see (property level).
// "Not found" and "not yours" are both reported as null/false so callers can't tell them apart.
// `server-only` makes importing this from a Client Component a build error.

import "server-only";
import type { Prisma } from "@prisma/client";
import type { Actor } from "@/lib/authz";
import { scopeCandidates } from "@/lib/scope";
import { withActorDb } from "@/lib/db-actor";
import { can, type CandidatePatch, CANDIDATE_STATUSES } from "@/lib/policy";
import { encryptField, decryptField } from "@/lib/crypto";

type Status = (typeof CANDIDATE_STATUSES)[number];

const BASE_SELECT = {
  id: true,
  fullName: true,
  email: true,
  phone: true,
  status: true,
  updatedAt: true,
} as const;

const FULL_SELECT = { ...BASE_SELECT, recruiterNotes: true } as const;

/** Internal notes are only selected for roles allowed to read them. */
const selectFor = (actor: Actor) =>
  (can(actor, "candidate:read_notes") ? FULL_SELECT : BASE_SELECT) as typeof FULL_SELECT;

type Row = {
  id: string;
  fullName: string;
  email: string;
  phone: string | null;
  status: Status;
  updatedAt: Date;
  recruiterNotes?: string | null;
};

function toView(row: Row) {
  const { recruiterNotes, ...rest } = row;
  if (recruiterNotes === undefined) return rest; // role may not see notes: key stays absent
  return { ...rest, recruiterNotes: recruiterNotes ? decryptField(recruiterNotes) : null };
}

export async function getCandidate(actor: Actor, id: string) {
  if (!can(actor, "candidate:read")) return null;
  return withActorDb(actor, async (tx) => {
    const row = await tx.candidate.findFirst({
      where: scopeCandidates(actor, { id }),
      select: selectFor(actor),
    });
    return row ? toView(row as Row) : null;
  });
}

export async function listCandidates(
  actor: Actor,
  opts: { limit: number; cursor?: string; status?: Status }
) {
  if (!can(actor, "candidate:read")) return { items: [], nextCursor: null };
  const { limit, cursor, status } = opts;
  return withActorDb(actor, async (tx) => {
    const rows = await tx.candidate.findMany({
      where: scopeCandidates(actor, status ? { status } : {}),
      select: selectFor(actor),
      orderBy: { id: "asc" },
      take: limit + 1,
      ...(cursor ? { cursor: { id: cursor }, skip: 1 } : {}),
    });
    const hasMore = rows.length > limit;
    const page = hasMore ? rows.slice(0, limit) : rows;
    return {
      items: page.map((r) => toView(r as Row)),
      nextCursor: hasMore ? page[page.length - 1].id : null,
    };
  });
}

export async function createCandidate(actor: Actor, data: { fullName: string; phone?: string }) {
  if (!can(actor, "candidate:create")) return null;
  return withActorDb(actor, async (tx) => {
    // Ownership and email come from the session, never from the request body.
    const row = await tx.candidate.create({
      data: { ...data, email: actor.email, ownerId: actor.id },
      select: selectFor(actor),
    });
    return toView(row as Row);
  });
}

/** `data` must already be filtered through the actor's writable fields (see lib/policy.ts). */
export async function updateCandidate(actor: Actor, id: string, data: CandidatePatch) {
  if (!can(actor, "candidate:update")) return null;

  const patch: Prisma.CandidateUpdateManyMutationInput = { ...data };
  if (typeof data.recruiterNotes === "string") patch.recruiterNotes = encryptField(data.recruiterNotes);

  return withActorDb(actor, async (tx) => {
    // updateMany + scoped WHERE: the write itself is authorization-checked atomically.
    const { count } = await tx.candidate.updateMany({
      where: scopeCandidates(actor, { id }),
      data: patch,
    });
    if (count === 0) return null;

    const row = await tx.candidate.findFirst({
      where: scopeCandidates(actor, { id }),
      select: selectFor(actor),
    });
    return row ? toView(row as Row) : null;
  });
}

export async function deleteCandidate(actor: Actor, id: string): Promise<boolean> {
  if (!can(actor, "candidate:delete")) return false;
  return withActorDb(actor, async (tx) => {
    const { count } = await tx.candidate.deleteMany({
      where: scopeCandidates(actor, { id }),
    });
    return count > 0;
  });
}

/** Internal storage key for the resume; never returned to clients, only used to sign a URL. */
export async function getResumeKey(actor: Actor, id: string): Promise<string | null> {
  if (!can(actor, "candidate:read")) return null;
  return withActorDb(actor, async (tx) => {
    const row = await tx.candidate.findFirst({
      where: scopeCandidates(actor, { id }),
      select: { resumeKey: true },
    });
    return row?.resumeKey ?? null;
  });
}

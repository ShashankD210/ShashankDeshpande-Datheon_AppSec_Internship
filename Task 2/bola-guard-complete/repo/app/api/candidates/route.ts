// app/api/candidates/route.ts  (collection endpoint: list + create)
//
// The list endpoint is the most common BOLA leak: [id] is fixed but GET /api/candidates
// still returns everyone. All data access goes through the DAL, which scopes to the actor.

import { NextResponse } from "next/server";
import { z } from "zod";
import { withAuth, deny, badRequest } from "@/lib/authz";
import { listCandidates, createCandidate } from "@/lib/dal/candidates";
import { CANDIDATE_STATUSES } from "@/lib/policy";

const listQuery = z.object({
  limit: z.coerce.number().int().min(1).max(100).default(25), // hard cap: no "dump everything"
  cursor: z.string().uuid().optional(),
  status: z.enum(CANDIDATE_STATUSES).optional(),
});

export const GET = withAuth(async (req, { actor, requestId }) => {
  const q = listQuery.safeParse(Object.fromEntries(new URL(req.url).searchParams));
  if (!q.success) return badRequest(requestId);

  const result = await listCandidates(actor, q.data);
  return NextResponse.json(result, { headers: { "Cache-Control": "private, no-store" } });
});

const createSchema = z
  .object({
    fullName: z.string().min(1).max(200),
    phone: z.string().max(30).optional(),
  })
  .strict(); // ownerId / email / status in the body -> 400

export const POST = withAuth(async (req, { actor, requestId }) => {
  const body = createSchema.safeParse(await req.json().catch(() => null));
  if (!body.success) return badRequest(requestId);

  const created = await createCandidate(actor, body.data);
  if (!created) return deny(requestId, { actor, resource: "candidate", action: "create" });

  return NextResponse.json(created, { status: 201 });
});

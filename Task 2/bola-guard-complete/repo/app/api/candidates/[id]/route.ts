// app/api/candidates/[id]/route.ts
//
// ---------------------------------------------------------------
// BEFORE (vulnerable: classic BOLA/IDOR)
// ---------------------------------------------------------------
// export async function GET(req, { params }) {
//   const candidate = await prisma.candidate.findUnique({ where: { id: params.id } });
//   return Response.json(candidate);          // any ID, any caller, full row
// }
//
// Problems: no authentication, no ownership check, returns the full row
// (internal fields), and Prisma errors bubble up with schema details.
// ---------------------------------------------------------------

import { NextResponse } from "next/server";
import { withAuth, parseId, deny, badRequest } from "@/lib/authz";
import { getCandidate, updateCandidate, deleteCandidate } from "@/lib/dal/candidates";
import { candidatePatchSchema, forbiddenCandidateFields } from "@/lib/policy";

export const GET = withAuth(async (_req, { actor, params, requestId }) => {
  const id = parseId(params.id);
  if (!id) return badRequest(requestId);

  const candidate = await getCandidate(actor, id);

  // Not found and not-yours are indistinguishable to the caller, so IDs can't be enumerated.
  if (!candidate) {
    return deny(requestId, { actor, resource: "candidate", resourceId: id, action: "read" });
  }
  return NextResponse.json(candidate, { headers: { "Cache-Control": "private, no-store" } });
});

export const PATCH = withAuth(async (req, { actor, params, requestId }) => {
  const id = parseId(params.id);
  if (!id) return badRequest(requestId);

  // Unknown keys (ownerId, role, id, ...) fail here: 400. This blocks mass-assignment.
  const body = candidatePatchSchema.safeParse(await req.json().catch(() => null));
  if (!body.success) return badRequest(requestId);

  // Known fields this role may not write (e.g. a candidate setting `status`): 403 (property level).
  const forbidden = forbiddenCandidateFields(actor, Object.keys(body.data));
  if (forbidden.length > 0) {
    return deny(requestId, {
      actor,
      resource: "candidate",
      resourceId: id,
      action: `update_fields:${forbidden.join(",")}`,
    });
  }

  const updated = await updateCandidate(actor, id, body.data);
  if (!updated) {
    return deny(requestId, { actor, resource: "candidate", resourceId: id, action: "update" });
  }
  return NextResponse.json(updated, { headers: { "Cache-Control": "private, no-store" } });
});

export const DELETE = withAuth(async (_req, { actor, params, requestId }) => {
  const id = parseId(params.id);
  if (!id) return badRequest(requestId);

  const deleted = await deleteCandidate(actor, id);
  if (!deleted) {
    return deny(requestId, { actor, resource: "candidate", resourceId: id, action: "delete" });
  }
  return new NextResponse(null, { status: 204 });
});

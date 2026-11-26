// app/api/admin/users/[id]/disable/route.ts
//
// Function-level authorization (BFLA) example: only ADMIN may call this. The role gate sits in
// withAuth (so non-admins never reach the handler) and again in the DAL (so a Server Action or
// script calling disableUser() directly is also checked).

import { NextResponse } from "next/server";
import { withAuth, parseId, badRequest, notFound } from "@/lib/authz";
import { disableUser } from "@/lib/dal/users";

export const POST = withAuth(
  async (_req, { actor, params, requestId }) => {
    const id = parseId(params.id);
    if (!id) return badRequest(requestId);

    const result = await disableUser(actor, id);
    if (result === "self") return badRequest(requestId);
    if (result === "not_found") return notFound(requestId);
    if (result === "forbidden") return notFound(requestId); // unreachable behind the role gate

    return new NextResponse(null, { status: 204 });
  },
  { roles: ["ADMIN"] }
);

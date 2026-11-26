// lib/dal/users.ts
// Admin-only user operations. Function-level authorization lives here as well as on the route
// (defense in depth: a Server Action calling this directly is still checked).

import "server-only";
import type { Actor } from "@/lib/authz";
import { prisma } from "@/lib/prisma";
import { can } from "@/lib/policy";

export type DisableResult = "ok" | "forbidden" | "self" | "not_found";

export async function disableUser(actor: Actor, targetId: string): Promise<DisableResult> {
  if (!can(actor, "user:disable")) return "forbidden";
  if (actor.id === targetId) return "self"; // don't let an admin lock themselves out

  const { count } = await prisma.user.updateMany({
    where: { id: targetId },
    data: { disabled: true },
  });
  return count > 0 ? "ok" : "not_found";
}

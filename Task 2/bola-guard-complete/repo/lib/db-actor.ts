// lib/db-actor.ts
// Runs a unit of work inside a transaction whose DB session knows who the actor is, so
// Postgres row-level security (prisma/rls.sql) enforces ownership even if application
// code forgets a scope. set_config(..., true) is transaction-local: it cannot leak to the
// next request that reuses the pooled connection.

import type { Prisma } from "@prisma/client";
import { prisma } from "@/lib/prisma";
import type { Actor } from "@/lib/authz";

export type Tx = Prisma.TransactionClient;

export async function withActorDb<T>(
  actor: Pick<Actor, "id" | "role">,
  fn: (tx: Tx) => Promise<T>
): Promise<T> {
  return prisma.$transaction(async (tx) => {
    await tx.$queryRaw`SELECT set_config('app.user_id', ${actor.id}, true), set_config('app.role', ${actor.role}, true)`;
    return fn(tx);
  });
}

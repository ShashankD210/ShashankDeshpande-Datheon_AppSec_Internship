// lib/audit.ts
// Writes security events to stdout (redacted) AND to the AuditLog table.
// app_user is granted INSERT only on AuditLog (see prisma/app-role.sql), so a compromised
// app cannot rewrite history. Failures never propagate into the request.

import type { Prisma } from "@prisma/client";
import { prisma } from "@/lib/prisma";
import { logEvent, errorFields } from "@/lib/log";

export type AuditEntry = {
  event: string;
  requestId: string;
  actorId?: string;
  resource?: string;
  resourceId?: string;
  action?: string;
  meta?: Record<string, unknown>;
};

export async function writeAudit(entry: AuditEntry): Promise<void> {
  logEvent("warn", entry.event, { ...entry });
  try {
    await prisma.auditLog.create({
      data: {
        event: entry.event,
        requestId: entry.requestId,
        actorId: entry.actorId,
        resource: entry.resource,
        resourceId: entry.resourceId,
        action: entry.action,
        meta: (entry.meta ?? undefined) as Prisma.InputJsonValue | undefined,
      },
    });
  } catch (err) {
    logEvent("error", "audit_write_failed", errorFields(err));
  }
}

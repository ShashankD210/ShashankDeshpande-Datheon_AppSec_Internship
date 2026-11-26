// lib/authz.ts
// Central guard for Next.js (App Router) + Prisma + NextAuth (JWT sessions).
// Principle: identity ALWAYS comes from the verified session, never from the request
// (no ?email=, no body fields, no client-supplied userId). Object access is decided
// by the database query itself (lib/scope.ts), reached through lib/dal/*.

import { NextRequest, NextResponse } from "next/server";
import { getServerSession } from "next-auth/next";
import { randomUUID } from "crypto";
import { z } from "zod";
import { authOptions } from "@/lib/auth-options";
import { prisma } from "@/lib/prisma";
import { recordDenial, isBlocked } from "@/lib/denial-rate-limit";
import { writeAudit } from "@/lib/audit";
import { isCrossSiteWrite } from "@/lib/csrf";
import { logEvent, errorFields } from "@/lib/log";

export type Role = "USER" | "RECRUITER" | "ADMIN";

export type Actor = {
  id: string;
  email: string;
  role: Role;
};

/* ---------- Uniform, non-leaky responses ---------- */

type Status = 400 | 401 | 403 | 429 | 500;

function errorResponse(status: Status, code: string, requestId: string) {
  // Fixed bodies only: no stack traces, no Prisma messages, no table/column names,
  // no hint about whether the resource exists.
  const messages: Record<string, string> = {
    bad_request: "Invalid request.",
    unauthenticated: "Authentication required.",
    forbidden: "You do not have access to this resource.",
    rate_limited: "Too many requests. Please try again later.",
    internal: "Something went wrong.",
  };
  return NextResponse.json(
    { error: { code, message: messages[code] ?? messages.internal, requestId } },
    {
      status,
      headers: {
        "Cache-Control": "no-store",
        "X-Request-Id": requestId,
        ...(status === 401 ? { "WWW-Authenticate": "Bearer" } : {}),
        ...(status === 429 ? { "Retry-After": "60" } : {}),
      },
    }
  );
}

/* ---------- Identity ---------- */

/**
 * Resolve the caller from the verified session (JWT/cookie validated by NextAuth).
 * The email comes from the signed token; the DB lookup supplies the canonical
 * user id and role, so a stale or tampered claim can't elevate privileges, and a
 * disabled account loses access on its very next request.
 */
export async function resolveActor(): Promise<Actor | null> {
  const session = await getServerSession(authOptions);
  const email = session?.user?.email?.trim().toLowerCase();
  if (!email) return null;

  const user = await prisma.user.findUnique({
    where: { email },
    select: { id: true, email: true, role: true, disabled: true },
  });
  if (!user || user.disabled) return null;
  return { id: user.id, email: user.email, role: user.role as Role };
}

/* ---------- Input validation ---------- */

const idSchema = z.string().uuid(); // use cuid()/nanoid check if that's your ID format

export function parseId(raw: unknown): string | null {
  const r = idSchema.safeParse(raw);
  return r.success ? r.data : null;
}

/* ---------- Route wrapper ---------- */

// Next.js 15 passes params as a Promise of string | string[] | undefined values (catch-all segments).
type Ctx = { params: Promise<Record<string, string | string[] | undefined>> };
type Handler = (
  req: NextRequest,
  args: { actor: Actor; params: Record<string, string>; requestId: string }
) => Promise<Response>;

const REQUEST_ID_RE = /^[\w-]{8,64}$/;

/**
 * withAuth: same-origin check for writes, authenticates, applies the optional role gate
 * (function-level), throttles enumeration, resolves params, and converts every failure
 * into a safe response.
 *
 * Usage: export const GET = withAuth(async (req, { actor, params }) => { ... });
 *        export const POST = withAuth(handler, { roles: ["ADMIN"] });
 */
export function withAuth(handler: Handler, opts: { roles?: readonly Role[] } = {}) {
  return async (req: NextRequest, ctx: Ctx): Promise<Response> => {
    const incomingId = req.headers.get("x-request-id");
    const requestId = incomingId && REQUEST_ID_RE.test(incomingId) ? incomingId : randomUUID();

    try {
      if (isCrossSiteWrite(req)) {
        void writeAudit({ event: "csrf_blocked", requestId, action: req.method });
        return errorResponse(403, "forbidden", requestId);
      }

      const actor = await resolveActor();
      if (!actor) return errorResponse(401, "unauthenticated", requestId);

      // Actors who keep probing IDs they don't own get throttled.
      if (await isBlocked(actor.id)) return errorResponse(429, "rate_limited", requestId);

      if (opts.roles && !opts.roles.includes(actor.role)) {
        return deny(requestId, {
          actor,
          resource: new URL(req.url).pathname,
          action: req.method,
        });
      }

      // Handlers only deal with single-segment params; anything else is not a valid id and is dropped
      // (parseId() then rejects the missing value with 400).
      const rawParams = await ctx.params;
      const params: Record<string, string> = {};
      for (const [k, v] of Object.entries(rawParams ?? {})) if (typeof v === "string") params[k] = v;

      return await handler(req, { actor, params, requestId });
    } catch (err) {
      // Full detail goes to (redacted) server logs only, correlated by requestId.
      logEvent("error", "unhandled_error", { requestId, ...errorFields(err) });
      return errorResponse(500, "internal", requestId);
    }
  };
}

/** 403 for "not found" and "not yours" alike. Pass `audit` so the denial is recorded and counted. */
export const deny = (
  requestId: string,
  audit?: { actor: Actor; resource: string; resourceId?: string; action: string }
) => {
  if (audit) {
    void recordDenial(audit.actor.id);
    void writeAudit({
      event: "authz_denied",
      requestId,
      actorId: audit.actor.id,
      resource: audit.resource,
      resourceId: audit.resourceId,
      action: audit.action,
    });
  }
  return errorResponse(403, "forbidden", requestId);
};

export const badRequest = (requestId: string) => errorResponse(400, "bad_request", requestId);
export const notFound = (requestId: string) =>
  NextResponse.json(
    { error: { code: "not_found", message: "Not found.", requestId } },
    { status: 404, headers: { "Cache-Control": "no-store", "X-Request-Id": requestId } }
  );

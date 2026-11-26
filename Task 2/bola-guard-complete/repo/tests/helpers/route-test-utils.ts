// Shared helpers for route tests. Each test file must still declare its own vi.mock(...) calls
// for "next-auth/next", "@/lib/auth-options", "@/lib/prisma", "@/lib/audit" and
// "@/lib/denial-rate-limit"; these helpers pick up those mocks.

import { vi } from "vitest";
import { NextRequest } from "next/server";
import { getServerSession } from "next-auth/next";
import { prisma } from "@/lib/prisma";

export const USER_ID = "11111111-1111-4111-8111-111111111111";
export const OTHER_ID = "22222222-2222-4222-8222-222222222222"; // somebody else's record
export const MISSING_ID = "33333333-3333-4333-8333-333333333333";

type MockFn = ReturnType<typeof vi.fn>;

/**
 * Simulate a signed-in caller. `email = null` means no session at all.
 * opts.disabled: the user row exists but the account is disabled.
 * opts.unknownUser: the session is valid but there is no matching user row.
 */
export function loginAs(
  email: string | null,
  role: "USER" | "RECRUITER" | "ADMIN" = "USER",
  id: string = USER_ID,
  opts: { disabled?: boolean; unknownUser?: boolean } = {}
) {
  (getServerSession as unknown as MockFn).mockResolvedValue(email ? { user: { email } } : null);
  (prisma.user.findUnique as unknown as MockFn).mockResolvedValue(
    email && !opts.unknownUser ? { id, email, role, disabled: opts.disabled ?? false } : null
  );
}

export function req(
  method: string,
  path: string,
  opts: { body?: unknown; headers?: Record<string, string> } = {}
) {
  return new NextRequest(`http://localhost${path}`, {
    method,
    headers: {
      ...(opts.body !== undefined ? { "content-type": "application/json" } : {}),
      ...opts.headers,
    },
    body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
  });
}

export const ctx = (params: Record<string, string> = {}) => ({ params: Promise.resolve(params) });

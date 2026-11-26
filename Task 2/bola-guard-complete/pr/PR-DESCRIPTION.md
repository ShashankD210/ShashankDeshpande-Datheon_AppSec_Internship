# fix(api): remediate BOLA/IDOR on candidate endpoints

## Problem
`GET/PATCH/DELETE /api/candidates/:id`, `GET/POST /api/candidates` and `GET /api/candidates/:id/resume`
looked records up by a client-supplied id alone (`prisma.candidate.findUnique({ where: { id } })`).
Any caller, even unauthenticated, could read, change or delete any candidate's data by changing the id.
Routes also returned whole rows (internal fields, storage keys), trusted `ownerId` from the request body
(mass assignment) and let database errors bubble up to the client.

## Fix (follows the suggested approach)
| Step | Implementation |
|---|---|
| 1. Locate handlers taking the resource id | `app/api/candidates/[id]/route.ts`, `.../resume/route.ts`, the collection route |
| 2. Reject missing session with 401 | `withAuth` in `lib/authz.ts`: identity only from the verified session; disabled or unknown users also get 401 |
| 3. Query by id AND session owner | `scopeCandidates(actor, { id })` (`lib/scope.ts`) applied inside `lib/dal/candidates.ts`; writes use `updateMany`/`deleteMany` so the check is atomic |
| 4. No match -> 403/404 | One generic **403** for "not found" and "not yours" (no enumeration oracle); fixed body + request id, no DB structure or traces |
| 5. Test: User A cannot read User B's record | route tests, DAL tests, `tests/integration/bola.int.test.ts` (real Postgres), `scripts/verify-rls.sh` (real Postgres, psql only) |

Defense in depth: Postgres RLS + least-privilege role, per-role action and field policy, strict zod schemas,
same-origin check on writes, edge 401 gate + security headers, denial throttling (429), redacted logs,
append-only audit trail, encrypted recruiter notes.

## Commits
1. `fix(api)`: guard, scoped data-access layer, hardened routes
2. `test`: route, DAL, policy, scope, CSRF, crypto, log, throttle, middleware, integration and exploit-demo tests
3. `chore(security)`: RLS + role SQL, `verify-rls.sh`, middleware, CI guards/workflows, docs

## Verification status (be precise)
Done in the authoring environment (no npm registry access):
- Authorization lints pass; TypeScript 6 type check: 0 errors (typed stand-ins for Next/Prisma/vitest).
- **77 unit tests pass** running the real code under a Vitest-compatible shim; **21/21 injected vulnerabilities are caught** by them.
- **21/21 RLS checks pass on a real PostgreSQL 16** as the restricted role (cross-user read/update/delete/insert blocked, fail-closed, recruiter assignment, admin, append-only audit); broken policies are caught.

**Not run here, please run before merging:** real `vitest`, real Prisma/Next typecheck, `next build`,
`npm run test:integration` (needs Docker). Details: `docs/VERIFICATION.md`.

```bash
npm install && npx prisma generate
npm run lint:authz && npm run typecheck && npm test
npx prisma db push && DATABASE_URL=<scratch superuser url> npm run verify:rls
npm run test:integration
```

## Review focus
- `lib/authz.ts`, `lib/scope.ts`, `lib/dal/candidates.ts`, `lib/policy.ts`, `prisma/rls.sql`
- Behavior change: clients that relied on reading other users' records now get 403; watch `authz_denied` audit events during rollout.
- Responses no longer include `resumeKey`; the resume route returns only a 60s signed URL.

## Known limitations
- RLS lets an assigned recruiter UPDATE a row; the column restriction is enforced in the app (`lib/policy.ts`).
- The denial throttle is per process unless Upstash Redis is configured; it fails open if its store is down.
- Resume files are not deleted by the retention job; use a bucket lifecycle rule.

## Rollout
Connect the app as `app_user` (`prisma/app-role.sql`), set `FIELD_ENCRYPTION_KEY`, apply `prisma/rls.sql`, then watch
`authz_denied` for a week. Rotate any signed URLs/keys exposed by the old resume route.

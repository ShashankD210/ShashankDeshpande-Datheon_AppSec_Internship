# BOLA / IDOR Hardening Checklist (Next.js + Node.js)

## Where each control lives

| File | Purpose |
|---|---|
| `lib/authz.ts` | `withAuth` (session -> actor, 401, CSRF, role gate, throttle, safe errors), `deny`, `parseId` |
| `lib/scope.ts` | `scopeCandidates()`: the object-level WHERE (id AND owner / assignment) |
| `lib/policy.ts` | role -> action matrix, per-role writable fields, strict patch schema |
| `lib/dal/*` | the only code allowed to query owned data; role check + scope + RLS context + field allow-list |
| `lib/db-actor.ts`, `prisma/rls.sql`, `prisma/app-role.sql` | database-level enforcement (row-level security, least-privilege role) |
| `lib/csrf.ts`, `middleware.ts` | same-origin check for writes; edge 401 gate and security headers (not authorization) |
| `lib/audit.ts`, `lib/log.ts`, `lib/alert.ts`, `lib/denial-rate-limit.ts` | append-only audit trail, redacted logs, alerts, enumeration throttle |
| `lib/crypto.ts` | AES-256-GCM field encryption for recruiter notes |
| `scripts/check-unscoped-queries.mjs`, `scripts/check-route-tests.mjs` | CI guards against regressions |
| `app/api/**/route.test.ts`, `lib/**/*.test.ts`, `tests/integration/` | unit tests and real-Postgres integration tests |

## Code rules (apply to every endpoint)

1. **Identity from the session only.** Never read user id/email from query, body, headers, or path.
2. **Authorize in the query.** `findFirst({ where: scope(actor, { id }) })`, not fetch-then-compare.
3. **Writes use `updateMany` / `deleteMany` with the scope**, and treat `count === 0` as denied.
4. **Authorize the parent, derive the child.** Notes, documents, resumes, comments, exports.
5. **One response for "missing" and "not yours"** (403). No 404-vs-403 oracle.
6. **Allow-list fields** with `select` / DTOs. Never `return row`.
7. **`.strict()` zod schemas** on input to block mass-assignment (`ownerId`, `role`, `isAdmin`).
8. **Cap list sizes** and paginate; filters narrow the scope, never replace it.
9. **Never expose internal keys** (storage keys, tenant ids) in responses.
10. **Generic errors out, detailed errors to logs** with a request id.

## Other places BOLA hides (audit these)

- **Server Actions** and **Route Handlers** that call the same DB code: guard them identically.
- **Server Components** that fetch by `params.id` and render: the page needs the same scoped query.
- **GraphQL / tRPC resolvers**: authorize per resolver and per nested field, not just at the root query.
- **Bulk endpoints** (`POST /export { ids: [...] }`): scope the whole id array, and fail if any id is out of scope.
- **Search/autocomplete** endpoints returning other users' names or emails.
- **Webhooks and background jobs** acting on ids from a queue: re-check ownership in the worker.
- **File storage**: private buckets only, short-lived signed URLs, unguessable keys.
- **Caching**: `Cache-Control: private, no-store` on user data; never cache per-user responses on a shared CDN key.
- **Method gaps**: a guarded GET with an unguarded PUT/DELETE/OPTIONS on the same path.
- **Old API versions** (`/api/v1/...`) that still run the vulnerable handler.

## Recommended hardening, in priority order (items 1-8 are implemented in this repo)

1. **Postgres RLS** (`prisma/rls.sql`, `lib/db-actor.ts`): the database becomes the last line of defense.
2. **Upgrade Next.js** to a version patched for CVE-2025-29927 and don't rely on middleware for authorization.
3. **Centralize**: one `scope*()` helper per model; ban raw `prisma.<model>.findUnique({ where: { id } })` on owned tables.
4. **CI lint rule** to catch regressions, e.g. fail the build on:
   `grep -rnE "prisma\.(candidate|document|note)\.(findUnique|update|delete)\(" app/ --include=*.ts`
   (use ESLint `no-restricted-syntax` for a sturdier version).
5. **Two-user integration tests for every route** (seed user A + B, assert B gets 403 on A's id). Generate them from your route list so new routes can't ship without one.
6. **Audit logging** of denials plus alerts on `bola_enumeration_suspected`.
7. **Rate limit** per actor and per IP (Redis/Upstash), stricter on auth and lookup endpoints.
8. **Short session lifetimes + revocation**: re-checking `disabled` on each request (done in `resolveActor`) means a fired recruiter loses access immediately.
9. **Switch to UUIDv4/cuid IDs** if you have sequential integers. This slows enumeration but is not a fix by itself.
10. **Automated testing in CI**: run OWASP ZAP or Schemathesis against staging with two user tokens; Autorize (Burp) for manual testing.

## Rollout notes

- Roll out the scoped-query change behind the existing response shape first, then remove the old endpoints.
- Expect some legit clients to start getting 403s (they were relying on leaked access). Check the `authz_denied` logs for the first week.
- Rotate any exposed signed URLs or storage keys that were previously returned in API responses.

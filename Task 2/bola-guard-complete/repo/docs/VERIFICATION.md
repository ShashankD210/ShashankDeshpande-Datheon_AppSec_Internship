# What has been verified, and what has not

This repository was authored in an environment with **no access to the npm registry** (no `npm install`),
so the standard toolchain (Vitest, Next.js, Prisma, Docker/Testcontainers) could not be run there. Instead
the code was checked in the ways that were available. Read this before trusting any "green" claim.

## Verified

| Check | How | Result |
|---|---|---|
| Authorization lints | `node scripts/check-unscoped-queries.mjs`, `node scripts/check-route-tests.mjs` (plus negative cases that must fail) | pass |
| Types | TypeScript 6.0.3 `tsc` over every `.ts` file, with typed stand-ins for Next, next-auth, Prisma, vitest | 0 errors |
| Unit tests (77) | The real test files run against the **real** route, guard, policy, scope, DAL, CSRF, crypto, log, throttle and middleware code, with real `zod`, under a small Vitest-compatible shim | 77 passed |
| Do the tests have teeth? | 21 deliberate vulnerabilities reintroduced one at a time (drop the owner filter, drop the 401, loosen the schema, leak errors, disable CSRF, ...) | 21/21 caught |
| Database enforcement | `scripts/verify-rls.sh` against a real PostgreSQL 16: 21 checks as the restricted `app_user` role (cross-user read/update/delete/insert blocked, fail-closed with no actor, recruiter assignment, admin, append-only audit table) | 21/21 pass |
| Do the SQL checks have teeth? | Policies broken one at a time (select/insert/delete open, RLS disabled, SQL syntax error) | all caught |
| Config files | YAML (workflows, dependabot), JSON (`package.json`), shell and Node syntax | valid |

One RLS mutation, "UPDATE WITH CHECK open", is not caught, and that is expected: PostgreSQL also checks the
new row against the SELECT policy, which independently blocks handing a row to someone who cannot see it. The
UPDATE `WITH CHECK` stays as an explicit second layer.

## Not verified (run these yourself)

| Not run | Why it matters |
|---|---|
| `npm test` under real Vitest | The shim approximates Vitest. A real run may reveal differences (mock hoisting, fake timers). |
| `npm run typecheck` with the real Prisma client and Next types | Stand-ins mirror the generated Prisma shapes but are not the generated types. Expect small fixes (for example Prisma JSON input types). |
| `next build` | Next's generated route-type checks and bundling were not exercised. |
| `npm run test:integration` | Needs Docker. It drives the real route handlers against a real database through Prisma; the SQL half of this is covered by `verify-rls.sh`, the Prisma half is not. |
| Real NextAuth sign-in flow | Sessions are mocked in tests. |
| Upstash Redis and Slack alert integrations | Only the failure path (fail-open) is tested. |
| S3 signed URLs | The signing helper is mocked in tests. |

## Suggested first run

```bash
npm install
npx prisma generate
npm run lint:authz && npm run typecheck && npm test
npx prisma migrate dev --name init          # or: npx prisma db push
DATABASE_URL=<scratch superuser url> npm run verify:rls
npm run test:integration                     # Docker required
```

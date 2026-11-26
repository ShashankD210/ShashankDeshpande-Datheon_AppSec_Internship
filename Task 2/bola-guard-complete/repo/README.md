# bola-guard-nextjs

A reference implementation for fixing **Broken Object Level Authorization (BOLA / IDOR)** in a
Next.js (App Router) + Node.js API backed by Prisma and Postgres.

The vulnerable pattern it replaces:

```ts
// Any caller, any id, full row, raw errors
const candidate = await prisma.candidate.findUnique({ where: { id: params.id } });
return Response.json(candidate);
```

See it fail and see the fix side by side: `examples/vulnerable/exploit.test.ts`.

## How a request is protected (five layers)

| Layer | Question it answers | Where |
|---|---|---|
| **Session** | Who is calling? Identity comes only from the verified session; disabled users are locked out next request | `lib/authz.ts` (`withAuth`, `resolveActor`) |
| **Function level** | May this role perform this action at all? | `lib/policy.ts` (`can`), `withAuth(handler, { roles })` |
| **Object level** | May this actor touch *this record*? Ownership is part of the query | `lib/scope.ts`, `lib/dal/*` |
| **Property level** | Which fields may this role read or write? Strict schemas, per-role selects, encrypted notes | `lib/policy.ts`, `lib/dal/candidates.ts`, `lib/crypto.ts` |
| **Database** | Would Postgres allow it even if the app were wrong? Row-level security, least-privilege role | `prisma/rls.sql`, `prisma/app-role.sql`, `lib/db-actor.ts` |

Responses never reveal whether a record exists: not-found and not-yours are the same generic `403`;
unauthenticated callers get `401`; repeated denials get `429`. Error bodies are fixed strings plus a
request id. Details go to redacted server logs and an append-only `AuditLog` table.

Extra hardening: same-origin check for writes (`lib/csrf.ts`), CSP/HSTS headers (`middleware.ts`),
PII-redacting logs (`lib/log.ts`), optional Slack alerts (`lib/alert.ts`), and a denial throttle that can
use Upstash Redis for multi-instance deployments (`lib/denial-rate-limit.ts`).

## Layout

```
app/api/candidates/route.ts                  list (scoped, paginated) + create (owner from session)
app/api/candidates/[id]/route.ts             GET / PATCH / DELETE through the DAL
app/api/candidates/[id]/resume/route.ts      nested resource: authorize parent, 60s signed URL
app/api/admin/users/[id]/disable/route.ts    function-level example (ADMIN only)
app/api/**/route.test.ts                     per-route tests (every protected route needs one)
lib/authz.ts       withAuth, resolveActor, deny, parseId
lib/policy.ts      roles, actions, field-level write rules, patch schema
lib/scope.ts       scopeCandidates(): the object-level WHERE
lib/dal/           the only code allowed to touch Prisma for owned data (server-only)
lib/db-actor.ts    transaction wrapper that sets app.user_id / app.role for RLS
lib/csrf.ts  lib/crypto.ts  lib/log.ts  lib/audit.ts  lib/alert.ts  lib/denial-rate-limit.ts
middleware.ts                                edge 401 gate + security headers (defense in depth only)
prisma/schema.prisma  rls.sql  app-role.sql  models, RLS policies, least-privilege role
tests/integration/                           real Postgres via Testcontainers (needs Docker)
examples/vulnerable/                         intentionally vulnerable handler + exploit-vs-fix test
scripts/check-unscoped-queries.mjs           CI lint: unscoped owned-model queries, prisma in app/
scripts/check-route-tests.mjs                CI lint: every route has a test file
scripts/verify-rls.sh                        psql-only proof that Postgres itself blocks cross-user access
scripts/purge-stale-candidates.mjs           retention job
docs/                                        checklist, repo settings, data protection
.github/                                     CI, CodeQL, gitleaks, Dependabot, CODEOWNERS, PR template
```

> **Status:** see [`docs/VERIFICATION.md`](docs/VERIFICATION.md) for exactly what has been verified (77 unit tests, 21 real-Postgres RLS checks, mutation-tested) and what you still need to run yourself.

## Quick start

```bash
cp .env.example .env            # fill in values (generate secrets with: openssl rand -base64 32)
npm install
npx prisma migrate dev --name init
psql "$ADMIN_DATABASE_URL" -f prisma/app-role.sql -f prisma/rls.sql   # as the DB owner
# then point DATABASE_URL at app_user (change its password first)
npm run dev
```

Checks:

```bash
npm test                  # unit tests: routes, DAL scoping, CSRF, crypto, throttle, exploit demo
npm run test:integration  # real Postgres + RLS + two-user access (Docker required)
npm run verify:rls        # RLS policies against any scratch Postgres, psql only (no Docker, no Node test runner)
npm run typecheck
npm run lint:authz        # unscoped queries, prisma imports in app/, routes without tests
```

## Adding a new protected resource

1. Add the model with an `ownerId` (indexed) and an RLS policy in `prisma/rls.sql`.
2. Add `scope<Model>()` to `lib/scope.ts` and list the model in `OWNED_MODELS` (`scripts/check-unscoped-queries.mjs`).
3. Add a DAL module in `lib/dal/` with role checks, scoped queries and an explicit `select`.
4. Add actions/fields to `lib/policy.ts`.
5. Build routes with `withAuth`, `parseId`, strict zod schemas and `deny(requestId, { actor, ... })`.
6. Copy a `route.test.ts`, add a case to `tests/integration/bola.int.test.ts`. CI fails without them.

## Production notes

- Connect the app as `app_user` (no superuser, no `BYPASSRLS`), never as the owner. Run migrations with the owner role.
- Set `FIELD_ENCRYPTION_KEY`, keep keys in a secrets manager, and read `docs/DATA-PROTECTION.md`.
- Set `UPSTASH_REDIS_REST_*` if you run more than one instance; the in-memory throttle is per process.
- Keep Next.js patched (CVE-2025-29927). Middleware here is only a first gate.
- Replace `@your-username` in `.github/CODEOWNERS`, then follow `docs/REPO-SETTINGS.md`.

## Known limitations

- Example code: adapt roles, scopes and the auth provider to your data model, and review before production use.
- The denial limiter fails open if its shared store is down (denials are still enforced and audited).
- RLS lets an assigned recruiter UPDATE a candidate row; the application limits *which columns* (`lib/policy.ts`).
  Add column-level privileges or a trigger if you need the database to enforce that too.
- Resume files are not deleted by the retention job; use a bucket lifecycle rule.

## Publish to GitHub

```bash
cd bola-guard-nextjs
git init -b main
git add .
git commit -m "Add BOLA/IDOR remediation reference implementation"

# with the GitHub CLI
gh repo create bola-guard-nextjs --public --source=. --remote=origin --push

# or create an empty repo on github.com first, then:
git remote add origin https://github.com/<your-username>/bola-guard-nextjs.git
git push -u origin main
```

Update the copyright holder in `LICENSE` before publishing. After your first `npm install`, commit
`package-lock.json` and switch the CI steps to `npm ci`.

## License

MIT

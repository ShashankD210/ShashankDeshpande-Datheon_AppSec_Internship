# Security Policy

## Reporting a vulnerability

Please do not open a public issue for security problems. Use GitHub's
**Security -> Report a vulnerability** (private advisory) on this repository, or
email the maintainer listed in the repository profile. Include reproduction
steps and the affected route. You can expect an acknowledgement within a few
business days.

## Scope and intent

This repository is a defensive reference implementation for fixing Broken
Object Level Authorization (BOLA/IDOR). It is example code: review it against
your own threat model, data model and compliance requirements before using it
in production.

## Known limitations

- `middleware.ts` is a defense-in-depth gate only. It cannot check object
  ownership; authorization is enforced per route by `withAuth`, the data-access
  layer (`lib/dal`) and, underneath, Postgres row-level security.
- Row-level security only protects you if the app connects as a role that is
  subject to it (`app_user` in `prisma/app-role.sql`: not a superuser, no
  `BYPASSRLS`). Migrations and the retention job use a separate privileged role.
- RLS lets an assigned recruiter UPDATE a candidate row; which *columns* they may
  change is enforced in the application (`lib/policy.ts`), not by the database.
- The denial throttle is in-memory unless Upstash Redis is configured, and it fails
  open if its store is unreachable (denials are still enforced and audited).
- Resume files live in object storage; deleting a candidate row does not delete
  the file. Use a bucket lifecycle rule.
- The test suites were developed without access to the npm registry; run
  `npm test`, `npm run typecheck` and `npm run test:integration` in your own
  environment before relying on them.

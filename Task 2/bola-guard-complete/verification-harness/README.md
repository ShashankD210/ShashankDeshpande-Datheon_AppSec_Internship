# Verification harness (optional)

Used to check the project when the npm registry was unavailable: a Vitest-compatible shim, stub packages for
Next/next-auth/Prisma, typed stand-ins for the type check, a mutation runner, and the table DDL used to test
`scripts/verify-rls.sh` on a local PostgreSQL. These scripts expect to live in `/tmp/vh` and need Node 22.15+,
the `typescript` and `zod` packages at `/opt/npm-tools/node_modules`, and (for RLS) a local PostgreSQL 16.
You do not need any of this if you can run `npm install`: use the real `npm test` instead.

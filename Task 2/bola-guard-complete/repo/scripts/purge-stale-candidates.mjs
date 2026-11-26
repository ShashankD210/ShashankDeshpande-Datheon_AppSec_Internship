#!/usr/bin/env node
// Data-retention job: delete REJECTED candidates not updated for RETENTION_DAYS (default 365).
//
//   node scripts/purge-stale-candidates.mjs --dry-run     # count only
//   node scripts/purge-stale-candidates.mjs               # delete
//
// Run it on a schedule (cron / GitHub Actions / your platform's scheduler).
//
// IMPORTANT:
//  - Row-level security applies to the normal app role, which would see no rows here. Set
//    MAINTENANCE_DATABASE_URL to a dedicated maintenance role that is allowed to see them
//    (e.g. the table owner), and keep that credential out of the web app's environment.
//  - Private resume files live in object storage; deleting the row does not delete the object.
//    Add a bucket lifecycle rule (or extend this script) so files expire with the record.
//  - Choose the retention period with your legal/HR advisers; the default is only a placeholder.

import { PrismaClient } from "@prisma/client";

const days = Number(process.env.RETENTION_DAYS ?? 365);
if (!Number.isFinite(days) || days < 1) {
  console.error("RETENTION_DAYS must be a positive number");
  process.exit(1);
}

const dryRun = process.argv.includes("--dry-run");
const cutoff = new Date(Date.now() - days * 24 * 60 * 60 * 1000);
const where = { status: "REJECTED", updatedAt: { lt: cutoff } };

const prisma = new PrismaClient({
  datasources: { db: { url: process.env.MAINTENANCE_DATABASE_URL ?? process.env.DATABASE_URL } },
});

try {
  const count = await prisma.candidate.count({ where });
  if (dryRun) {
    console.log(`[dry-run] ${count} rejected candidate(s) older than ${days} days would be deleted.`);
  } else {
    const result = await prisma.candidate.deleteMany({ where });
    console.log(`Deleted ${result.count} rejected candidate(s) older than ${days} days (cutoff ${cutoff.toISOString()}).`);
  }
} finally {
  await prisma.$disconnect();
}

# Handling candidate data as personal data

Resumes, names, emails and phone numbers are personal data. This repository gives you technical
controls; it does not make you compliant on its own. Have the legal obligations that apply to you
reviewed by a qualified adviser. If you process data about people in India, that includes India's
Digital Personal Data Protection Act, 2023 and its rules, which are being phased in, so check
current requirements.

## Technical controls included

| Concern | Control | Where |
|---|---|---|
| Only the right people read the data | Query scoping, RLS, role and field-level policy | `lib/scope.ts`, `prisma/rls.sql`, `lib/policy.ts` |
| Sensitive free text exposed by a DB dump or backup | AES-256-GCM field encryption for `recruiterNotes` (key in `FIELD_ENCRYPTION_KEY`) | `lib/crypto.ts` |
| Resume files | Private bucket, 60-second signed URLs, storage key never sent to clients | `lib/storage.ts`, resume route |
| PII ending up in logs | Key-based and email-pattern redaction in every structured log line | `lib/log.ts` |
| Evidence of misuse | Append-only audit trail of denied access, with alerting hook | `lib/audit.ts`, `lib/alert.ts` |
| Data kept longer than needed | Retention job for stale rejected candidates | `scripts/purge-stale-candidates.mjs` |
| Erasure on request | `DELETE /api/candidates/[id]` by the owner (or an admin) | `app/api/candidates/[id]/route.ts` |

## What you still need to decide or do

- **Encryption at rest** for the database volume, backups and the bucket (managed Postgres and S3 offer it; turn it on).
- **Key management:** store `FIELD_ENCRYPTION_KEY` in a secrets manager, rotate it, and plan re-encryption (the `v1:` prefix lets you add a `v2`).
- **Encrypt more fields** (phone, email) if your risk assessment calls for it. Note that encrypted columns can't be searched or indexed directly.
- **Retention period:** set `RETENTION_DAYS` with legal/HR input, schedule the job, and add a bucket lifecycle rule so resume files expire with the record.
- **Erasure completeness:** deletion must also cover backups, analytics, caches and processors on whatever schedule your policy states.
- **Notice and consent:** privacy notice, lawful basis or consent capture, and a way for people to access and correct their data.
- **Breach response:** who is told, by when, and how. The audit log and alerts help you detect; they are not a process.
- **Processor agreements** with your cloud, email and analytics vendors.
- **Access reviews:** periodically review who has the RECRUITER and ADMIN roles and which recruiters are assigned to which candidates.

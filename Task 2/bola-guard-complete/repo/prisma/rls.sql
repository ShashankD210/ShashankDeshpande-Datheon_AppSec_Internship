-- ============================================================================
-- Postgres Row-Level Security for "Candidate"
--
-- The database enforces ownership even if a future route forgets scopeCandidates().
-- Apply AFTER the tables exist (prisma migrate / db push), and run prisma/app-role.sql so the
-- application connects as a role that is subject to these policies.
--
-- The app sets the actor per transaction (lib/db-actor.ts):
--   SELECT set_config('app.user_id', '<uuid>', true), set_config('app.role', 'USER', true);
-- If those settings are missing, every comparison is NULL/false: the policies FAIL CLOSED.
--
-- Roles: ADMIN sees everything; owners see their own rows; RECRUITER sees rows they are
-- assigned to via "CandidateRecruiter". The app must connect as a non-superuser role
-- WITHOUT BYPASSRLS (superusers and BYPASSRLS roles skip every policy).
-- ============================================================================

ALTER TABLE "Candidate" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "Candidate" FORCE ROW LEVEL SECURITY;  -- applies to the table owner too

-- Idempotent re-runs
DROP POLICY IF EXISTS candidate_select ON "Candidate";
DROP POLICY IF EXISTS candidate_insert ON "Candidate";
DROP POLICY IF EXISTS candidate_update ON "Candidate";
DROP POLICY IF EXISTS candidate_delete ON "Candidate";

CREATE POLICY candidate_select ON "Candidate"
  FOR SELECT
  USING (
    current_setting('app.role', true) = 'ADMIN'
    OR "ownerId"::text = current_setting('app.user_id', true)
    OR (
      current_setting('app.role', true) = 'RECRUITER'
      AND EXISTS (
        SELECT 1 FROM "CandidateRecruiter" cr
        WHERE cr."candidateId" = "Candidate"."id"
          AND cr."userId"::text = current_setting('app.user_id', true)
      )
    )
  );

CREATE POLICY candidate_insert ON "Candidate"
  FOR INSERT
  WITH CHECK (
    current_setting('app.role', true) = 'ADMIN'
    OR "ownerId"::text = current_setting('app.user_id', true)
  );

-- Recruiters may update candidates they are assigned to (the app limits which columns, see lib/policy.ts).
CREATE POLICY candidate_update ON "Candidate"
  FOR UPDATE
  USING (
    current_setting('app.role', true) = 'ADMIN'
    OR "ownerId"::text = current_setting('app.user_id', true)
    OR (
      current_setting('app.role', true) = 'RECRUITER'
      AND EXISTS (
        SELECT 1 FROM "CandidateRecruiter" cr
        WHERE cr."candidateId" = "Candidate"."id"
          AND cr."userId"::text = current_setting('app.user_id', true)
      )
    )
  )
  WITH CHECK (
    current_setting('app.role', true) = 'ADMIN'
    OR "ownerId"::text = current_setting('app.user_id', true)
    OR (
      current_setting('app.role', true) = 'RECRUITER'
      AND EXISTS (
        SELECT 1 FROM "CandidateRecruiter" cr
        WHERE cr."candidateId" = "Candidate"."id"
          AND cr."userId"::text = current_setting('app.user_id', true)
      )
    )
  );

-- Only owners and admins may delete.
CREATE POLICY candidate_delete ON "Candidate"
  FOR DELETE
  USING (
    current_setting('app.role', true) = 'ADMIN'
    OR "ownerId"::text = current_setting('app.user_id', true)
  );

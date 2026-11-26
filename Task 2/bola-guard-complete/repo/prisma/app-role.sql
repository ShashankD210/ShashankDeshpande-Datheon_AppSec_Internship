-- ============================================================================
-- Least-privilege application role.
--
-- Run migrations as the table owner / admin role; run the app as app_user.
-- app_user is NOT a superuser and has NOBYPASSRLS, so prisma/rls.sql applies to it.
--
-- Change the password immediately (ALTER ROLE app_user PASSWORD '...') and use it in DATABASE_URL.
-- ============================================================================

DO $$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'app_user') THEN
    CREATE ROLE app_user LOGIN PASSWORD 'change-me'
      NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
  END IF;
END
$$;

GRANT USAGE ON SCHEMA public TO app_user;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO app_user;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO app_user;

ALTER DEFAULT PRIVILEGES IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO app_user;

-- The audit trail is append-only for the application: a compromised app can't rewrite history.
REVOKE UPDATE, DELETE ON "AuditLog" FROM app_user;

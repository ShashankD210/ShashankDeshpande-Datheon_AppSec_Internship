#!/usr/bin/env bash
# Verifies prisma/app-role.sql + prisma/rls.sql against a REAL Postgres, using only `psql`.
# No Docker, no Node. It proves the database itself enforces ownership, independent of app code.
#
#   1. Point DATABASE_URL at a SCRATCH database where you are a superuser/owner
#      (this script TRUNCATES the app tables and creates the app_user role).
#   2. Apply the schema first:   npx prisma db push --skip-generate
#   3. Run:                      DATABASE_URL=postgresql://... bash scripts/verify-rls.sh
#
# Exit code 0 = every check passed.

set -u
export PGOPTIONS="${PGOPTIONS:-} -c client_min_messages=warning"   # hide "policy does not exist" notices, keep real errors
: "${DATABASE_URL:?set DATABASE_URL to a scratch Postgres database (superuser)}"
cd "$(dirname "$0")/.."

SU=(psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -tAq)

A=11111111-1111-4111-8111-111111111111   # candidate user A
B=22222222-2222-4222-8222-222222222222   # candidate user B
R=33333333-3333-4333-8333-333333333333   # recruiter assigned to B's candidate only
ADM=44444444-4444-4444-8444-444444444444 # admin
CA=aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa  # A's candidate
CB=bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb  # B's candidate

echo "== applying role + policies (as shipped) =="
"${SU[@]}" -f prisma/app-role.sql || { echo "FATAL: prisma/app-role.sql failed to apply"; exit 2; }
"${SU[@]}" -f prisma/rls.sql      || { echo "FATAL: prisma/rls.sql failed to apply"; exit 2; }

"${SU[@]}" <<SQL
TRUNCATE "AuditLog", "CandidateRecruiter", "Candidate", "User" CASCADE;
INSERT INTO "User"(id,email,role) VALUES
  ('$A','a@x.com','USER'),('$B','b@x.com','USER'),('$R','r@x.com','RECRUITER'),('$ADM','adm@x.com','ADMIN');
INSERT INTO "Candidate"(id,"ownerId","fullName",email,"updatedAt") VALUES
  ('$CA','$A','Asha','a@x.com',now()),('$CB','$B','Bharat','b@x.com',now());
INSERT INTO "CandidateRecruiter"("candidateId","userId") VALUES ('$CB','$R');
SQL

pass=0; fail=0
check() { # check <name> <actual> <expected>
  if [ "$2" = "$3" ]; then echo "PASS  $1"; pass=$((pass+1)); else echo "FAIL  $1   (expected '$3', got '$2')"; fail=$((fail+1)); fi
}

# Runs SQL as app_user with the given actor, inside one transaction that is never committed.
# Prints only the output of the final statement.
as_actor() { # as_actor <user_id> <role> <sql>
  "${SU[@]}" 2>&1 <<SQL | tail -1
BEGIN;
SET LOCAL ROLE app_user;
SELECT set_config('app.user_id','$1',true), set_config('app.role','$2',true) \g /dev/null
$3
SQL
}
# Same, but returns 1 line of text if the statement was rejected by RLS / privileges.
rejected() { # rejected <user_id> <role> <sql>
  "${SU[@]}" 2>&1 <<SQL | grep -oE 'row-level security|permission denied' | head -1
BEGIN;
SET LOCAL ROLE app_user;
SELECT set_config('app.user_id','$1',true), set_config('app.role','$2',true) \g /dev/null
$3
SQL
}
count() { as_actor "$1" "$2" "select count(*) from \"Candidate\" $3;"; }

echo "== role hardening =="
check "app_user is not superuser and not BYPASSRLS" \
  "$("${SU[@]}" -c "select rolsuper::text||rolbypassrls::text from pg_roles where rolname='app_user'")" "falsefalse"

echo "== fail closed =="
check "no actor set -> sees 0 rows" \
  "$("${SU[@]}" 2>&1 <<SQL | tail -1
BEGIN; SET LOCAL ROLE app_user;
select count(*) from "Candidate";
SQL
)" "0"

echo "== USER A (owner) =="
check "A sees only own row"                       "$(as_actor $A USER "select string_agg(id,',') from \"Candidate\";")" "$CA"
check "A cannot SELECT B's row by id"             "$(count $A USER "where id='$CB'")" "0"
check "A UPDATE on B's row touches 0 rows"        "$(as_actor $A USER "with u as (update \"Candidate\" set \"fullName\"='pwned' where id='$CB' returning 1) select count(*) from u;")" "0"
check "A DELETE on B's row touches 0 rows"        "$(as_actor $A USER "with d as (delete from \"Candidate\" where id='$CB' returning 1) select count(*) from d;")" "0"
check "A cannot INSERT a row owned by B"          "$(rejected $A USER "INSERT INTO \"Candidate\"(id,\"ownerId\",\"fullName\",email,\"updatedAt\") VALUES ('x1','$B','x','x',now());")" "row-level security"
check "A can INSERT a row owned by A"             "$(as_actor $A USER "with i as (insert into \"Candidate\"(id,\"ownerId\",\"fullName\",email,\"updatedAt\") values ('own1','$A','n','n',now()) returning 1) select count(*) from i;")" "1"
check "A cannot hand own row to B (WITH CHECK)"   "$(rejected $A USER "UPDATE \"Candidate\" SET \"ownerId\"='$B' WHERE id='$CA';")" "row-level security"

echo "== RECRUITER (assigned to B's candidate only) =="
check "recruiter sees only the assigned candidate" "$(as_actor $R RECRUITER "select string_agg(id,',') from \"Candidate\";")" "$CB"
check "recruiter cannot see A's candidate"         "$(count $R RECRUITER "where id='$CA'")" "0"
check "recruiter can update assigned candidate"    "$(as_actor $R RECRUITER "with u as (update \"Candidate\" set status='SCREENING' where id='$CB' returning 1) select count(*) from u;")" "1"
check "recruiter cannot update unassigned one"     "$(as_actor $R RECRUITER "with u as (update \"Candidate\" set status='OFFER' where id='$CA' returning 1) select count(*) from u;")" "0"
check "recruiter cannot delete assigned candidate" "$(as_actor $R RECRUITER "with d as (delete from \"Candidate\" where id='$CB' returning 1) select count(*) from d;")" "0"
check "RECRUITER claim without assignment sees nothing" "$(count $B RECRUITER "where id='$CA'")" "0"

echo "== ADMIN and forged roles =="
check "admin sees every row"                       "$(count $ADM ADMIN "")" "2"
check "forged lowercase role 'admin' gets nothing" "$(count $A admin "where id='$CB'")" "0"

echo "== append-only audit trail =="
check "app_user can INSERT audit rows"  "$(as_actor $A USER "with i as (insert into \"AuditLog\"(id,event,\"requestId\") values ('al1','t','r1') returning 1) select count(*) from i;")" "1"
check "app_user cannot UPDATE audit rows" "$(rejected $A USER "update \"AuditLog\" set event='x';")" "permission denied"
check "app_user cannot DELETE audit rows" "$(rejected $A USER "delete from \"AuditLog\";")" "permission denied"

echo "== ground truth (superuser view) =="
check "B's row is untouched after all of A's attempts" "$("${SU[@]}" -c "select \"fullName\" from \"Candidate\" where id='$CB'")" "Bharat"

echo
echo "passed=$pass failed=$fail"
[ "$fail" -eq 0 ]

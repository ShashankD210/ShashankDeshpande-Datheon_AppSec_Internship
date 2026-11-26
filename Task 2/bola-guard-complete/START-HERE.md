# BOLA / IDOR remediation (Next.js + Node.js): complete package

| Folder | What it is |
|---|---|
| `repo/` | The git repository. Branch `main` = vulnerable baseline; branch `fix/bola-idor-candidates` (checked out) = the fix, 3 commits. The working tree is the finished project. |
| `pr/` | `PR-DESCRIPTION.md` (paste into the pull request), `bola-fix.diff` (full diff main..fix), `patches/` (git format-patch, one per commit). |
| `verification-harness/` | Optional tools used to verify the code without npm access. |

## Publish the pull request
```bash
cd repo
# edit LICENSE (your name) and .github/CODEOWNERS (@your-username) first, then amend/commit
gh repo create bola-guard-nextjs --public --source=. --remote=origin --push   # pushes main + fix branch
gh pr create --base main --head fix/bola-idor-candidates --title "fix(api): remediate BOLA/IDOR on candidate endpoints" --body-file ../pr/PR-DESCRIPTION.md
```
(Or push manually and open the PR on github.com.)

## Run it first
```bash
cd repo && npm install && npx prisma generate
npm run lint:authz && npm run typecheck && npm test
npm run test:integration            # needs Docker
DATABASE_URL=<scratch superuser url> npm run verify:rls   # needs psql
```
Read `repo/docs/VERIFICATION.md` for what was verified in the authoring environment (77 unit tests, 21 real-Postgres
RLS checks, 21 injected vulnerabilities all caught) and what was not (real Vitest/Prisma/Next, Docker integration, next build).

Earlier standalone files from the conversation (authz.ts, routes, tests, checklist, ...) are superseded by `repo/`.

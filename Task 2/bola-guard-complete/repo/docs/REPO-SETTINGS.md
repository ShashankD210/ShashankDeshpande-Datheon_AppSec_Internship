# Repository settings to turn on after you push

Files in the repo (`.github/workflows`, `dependabot.yml`, `CODEOWNERS`) do half the job. These
switches live in GitHub's settings and cannot be committed.

## 1. Code security features (Settings -> Code security)

Enable: Dependency graph, Dependabot alerts, Dependabot security updates, Secret scanning, and
**Push protection** (blocks a push that contains a detected secret). CodeQL runs from
`.github/workflows/codeql.yml`; no extra setup is needed on public repositories.

## 2. Branch protection for `main`

Require the CI checks, a pull request, and code-owner review. With the GitHub CLI:

```bash
OWNER=<your-username>; REPO=bola-guard-nextjs
gh api -X PUT "repos/$OWNER/$REPO/branches/main/protection" --input - <<'JSON'
{
  "required_status_checks": { "strict": true, "contexts": ["test", "integration", "rls", "analyze", "gitleaks"] },
  "enforce_admins": true,
  "required_pull_request_reviews": { "required_approving_review_count": 1, "require_code_owner_reviews": true },
  "restrictions": null
}
JSON
```

Run it after the workflows have executed at least once, so the check names exist. Branch protection
on private repositories requires a paid GitHub plan; public repositories can use it for free.
If you work alone, set `required_approving_review_count` to 0 (GitHub does not let you approve your own PR).

## 3. CODEOWNERS

Replace `@your-username` in `.github/CODEOWNERS` with your handle or a team. Without a valid
owner the rule does nothing.

## 4. Local pre-commit hook

`npm install` points git at `.githooks/`. It runs the authorization lint and, if installed,
[gitleaks](https://github.com/gitleaks/gitleaks) on staged changes. A hook is a convenience, not a
control: the CI jobs are what actually gate merges.

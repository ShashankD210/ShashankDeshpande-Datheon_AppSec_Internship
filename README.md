# ShashankDeshpande — Datheon AppSec Internship Deliverables

Hands-on application-security engineering portfolio covering **IDOR/BOLA (Broken Access
Control)**, **cryptographic session management**, and **secure public API design**. Each
task is a self-contained, runnable project with tests, CI, and documentation.

---

## Repository layout

```
Datheon/
├── Task 1/                 # IDOR recon & responsible disclosure demo
│   └── files/idor-recon-demo/
├── Task 2/                 # BOLA/IDOR remediation (Next.js + Prisma)
│   ├── bola-guard-complete.zip
│   └── bola-guard-complete/   # extracted, browsable tree (repo/, pr/, harness)
├── Task 3/                 # Cryptographic session security (HttpOnly cookies)
│   └── secure-session/
├── Task 4/                 # Secure public lookup API (Next.js 16)
│   └── secure-public-api/
└── README.md
```

---

## Environment

All projects target **Node.js ≥ 20** and are verified with the toolchain below.

| Tool        | Version                     | Used for                          |
|-------------|-----------------------------|-----------------------------------|
| Node.js     | v26.13.0                    | Runtime (all tasks)               |
| npm / npx   | 11.20.0                     | Package management                |
| Git         | 2.47.3                      | Version control                   |
| GitHub CLI  | 2.46.0                      | Repo/PR automation                |
| Docker      | podman 5.4.2 (Docker CLI)   | Task 2/3 integration & Redis      |
| PostgreSQL  | psql 17.12                  | Task 2 RLS verification           |
| Redis CLI   | 8.0.2                       | Task 3 rate-limiter backend       |
| Python      | 3.13.5                      | Tooling / scripts                 |
| Java        | OpenJDK 21                  | (unused by tasks, available)      |

> Task 3's Redis-backed tests are **skipped** (not failed) when no Redis server is
> reachable, by design. Start one with `podman run -p 6390:6379 redis` to run the full suite.

---

## Tasks

### Task 1 — IDOR Recon & Responsible Disclosure Demo
`Task 1/files/idor-recon-demo/`

A teaching project for **Insecure Direct Object Reference (OWASP A01:2021)** showing a
vulnerable dashboard API (leaks any user's record with no auth) side-by-side with the fixed
version (authentication + object-level authorization + rate limiting + JSON audit log).
Includes a recon workflow, Postman collection, and a CVSS-scored disclosure report.

```bash
cd "Task 1/files/idor-recon-demo/secure-app"
npm install && npm test        # 7 Jest/Supertest tests
npm start                      # http://localhost:3001
# no auth -> 401, wrong owner -> 403, owner -> 200
```

### Task 2 — BOLA/IDOR Remediation (Next.js + Prisma)
`Task 2/bola-guard-complete/` (also shipped as `bola-guard-complete.zip`)

Complete package: `repo/` (branch `main` = vulnerable baseline, `fix/bola-idor-candidates` =
the fix), `pr/` (description + diff + patches), and a `verification-harness/`. Adds a guarded
data-access layer, session-scoped queries, field-level policy, uniform 401/403 responses, and
Postgres Row-Level Security.

```bash
cd "Task 2/bola-guard-complete/repo"   # or: unzip bola-guard-complete.zip first
npm install && npx prisma generate
npm run lint:authz && npm run typecheck && npm test   # 77 tests
npm run build                                         # next build
```

### Task 3 — Cryptographic Session Security
`Task 3/secure-session/`

Replaces browser-stored JWTs with **signed HttpOnly/Secure/SameSite cookies**, token rotation
with reuse detection, expiry lifetimes, and sliding-window rate limiting (Redis / Upstash /
in-memory). Ships a Next.js/Edge cookie verifier and a runnable rate-limiter demo.

```bash
cd "Task 3/secure-session"
npm install
npm test          # 33 in-memory tests pass; Redis tests skip if unreachable
npm run demo      # rate-limiter demo, no Redis needed
```

### Task 4 — Secure Public Lookup API (Next.js 16)
`Task 4/secure-public-api/`

Zero-leakage public endpoints (certificate verification, order tracking) with PII masking,
allow-list DTO serializers, nonce-based CSP, strict security headers, an in-memory rate
limiter, an OpenAPI contract with Spectral PII lint rules, and a CI security pipeline.

```bash
cd "Task 4/secure-public-api"
npm install
npm run lint && npm run typecheck && npm test   # 10 tests
npm run build && npm start && ./scripts/verify-headers.sh
```

---

## Verification status

All four tasks were installed, built, and verified in the environment above:

| Task | Checks | Result |
|------|--------|--------|
| 1 | Jest tests + live 401/403/200 smoke test | ✅ 7/7 |
| 2 | lint:authz, tsc, Vitest, next build | ✅ 77/77, build OK |
| 3 | node --test + demo | ✅ 33 pass, 0 fail |
| 4 | eslint, tsc, Vitest, next build | ✅ 10/10, build OK |

## Dependency audit

Production-dependency audit (`npm audit --omit=dev`) after remediation:

| Task | Vulnerabilities | Action taken |
|------|-----------------|--------------|
| 1 (secure-app) | 0 | Upgraded `uuid` 9 → 11 (clears GHSA-w5hq buffer-bounds moderate) |
| 2 (BOLA repo) | 2 high | `npm audit fix` cleared 5 (deepmerge-ts/effect/prisma chain); remaining need breaking majors |
| 3 (session) | 0 | — |
| 4 (public API) | 0 | — |
| vuln-app (intentional) | 0 | — |

**Recommended follow-ups (breaking — not applied):** Task 2 still has 2 high advisories that
require major upgrades — `postcss` (via `next` 15 → 16) and `zod` 3 → 4. Schedule these as a
deliberate, tested migration rather than an in-place bump.

## Notes

- `node_modules/`, `.next/`, logs, `.env` secrets, and generated artifacts are git-ignored.
- Task 2 is committed both as the browsable `bola-guard-complete/` tree and as `bola-guard-complete.zip`.

## License

Each subproject ships its own `LICENSE` (MIT).
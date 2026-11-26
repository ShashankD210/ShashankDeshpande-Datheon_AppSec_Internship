# IDOR Recon & Responsible Disclosure Demo

A small, self-contained teaching project on **Insecure Direct Object
Reference (IDOR)** — a.k.a. Broken Access Control, OWASP Top 10 A01:2021.
It shows, side by side:

1. A **vulnerable** dashboard API that leaks any user's record to anyone
   who changes a URL parameter — no login required.
2. The **same API, fixed**, with proper authentication and object-level
   authorization.
3. The black-box reconnaissance workflow (DevTools / cURL / Postman) used
   to *discover* this class of bug from the outside, with no source
   access and no credentials.
4. A professional **responsible-disclosure report template**, scored with
   CVSS v3.1.

> ⚠️ **Use responsibly.** Only point these techniques at systems you own,
> or that have explicitly authorized you to test them (your own app, a
> lab/CTF, or a program with a published vulnerability-disclosure
> policy). The vulnerable app here is intentionally insecure for
> learning — never deploy it on a public network.

## Project layout

```
idor-recon-demo/
├── vulnerable-app/          # Deliberately broken: no auth, no ownership check
│   ├── server.js
│   ├── data.js
│   └── package.json
├── secure-app/              # Same API, fixed: auth + ownership checks
│   ├── server.js
│   ├── auth.js
│   ├── audit-log.js         # Structured JSON logging of every allow/deny outcome
│   ├── data.js
│   ├── package.json
│   ├── logs/                # audit.log is written here at runtime (gitignored)
│   └── test/dashboard.test.js   # Jest/Supertest regression tests (v1 + v2, 7 total)
├── recon/
│   └── verify.sh            # Automates the recon checks below (v1 and v2/UUID)
├── postman/
│   └── IDOR-Demo.postman_collection.json   # 7 requests: v1 + v2 routes
├── docs/
│   ├── VULNERABILITY_DISCLOSURE_REPORT.md  # Completed report for this exercise
│   ├── Vulnerability_Disclosure_Report.pdf # Same report, exported to PDF
│   ├── DISCLOSURE_REPORT_TEMPLATE.md       # Blank template for a different finding
│   └── LESSONS_LEARNED.md   # What each technique below actually catches (and doesn't)
├── .github/workflows/ci.yml # Tests + smoke test + ZAP baseline scan on push/PR
├── LICENSE
└── README.md
```

## How the request flows

**Vulnerable app** — the backend never checks who's asking:

```mermaid
sequenceDiagram
    participant Attacker
    participant API as Dashboard API (vulnerable)
    Attacker->>API: GET /dashboard?userId=104 (no token)
    API-->>Attacker: 200 OK + Rahul's full record
    Note over API: No auth check, no ownership check
```

**Fixed app** — two independent gates, both enforced server-side:

```mermaid
sequenceDiagram
    participant Caller
    participant API as Dashboard API (fixed)
    Caller->>API: GET /dashboard?userId=104 (no token)
    API-->>Caller: 401 Unauthorized
    Caller->>API: GET /dashboard?userId=104 (token-101, wrong owner)
    API-->>Caller: 403 Forbidden
    Caller->>API: GET /dashboard?userId=104 (token-104, correct owner)
    API-->>Caller: 200 OK + own record only
```

## Running the demo

Each app is independent. In two terminals:

```bash
cd vulnerable-app && npm install && npm start   # http://localhost:3000
cd secure-app && npm install && npm start       # http://localhost:3001
```

### 1. Reproduce the IDOR (vulnerable app)

No login, no cookie, no token — just change the ID:

```bash
curl -i "http://localhost:3000/api/v1/dashboard?userId=104"
curl -i "http://localhost:3000/api/v1/dashboard?appId=DT-2026-003"
```

Both return a `200 OK` with another person's full record. That's the bug:
the frontend may show a login screen, but the backend API never checks it.

### 2. See the fix (secure app)

```bash
# No token at all -> blocked
curl -i "http://localhost:3001/api/v1/dashboard?userId=104"
# -> 401 Unauthorized

# Logged in, but as the WRONG user -> still blocked
curl -i -H "Authorization: Bearer token-101" \
  "http://localhost:3001/api/v1/dashboard?userId=104"
# -> 403 Forbidden

# Logged in as the actual owner -> works
curl -i -H "Authorization: Bearer token-104" \
  "http://localhost:3001/api/v1/dashboard?userId=104"
# -> 200 OK
```

The fix is two separate checks (see `secure-app/auth.js`):

- **Authentication** — is there a valid session/token at all?
- **Authorization** — does *this* caller own *this specific* record?

Either check alone is not enough; the vulnerable app had neither.

### Defense in depth, layered on top of the fix

The secure app also adds three hardening layers — none of which
*replace* the two checks above, all of which raise the cost of an
attack or shorten how long it goes unnoticed:

- **Rate limiting** (`express-rate-limit`): 20 requests/minute per IP
  to the dashboard routes. Try it:
  ```bash
  for i in $(seq 1 22); do curl -s -o /dev/null -w "%{http_code}\n" \
    -H "Authorization: Bearer token-104" \
    "http://localhost:3001/api/v1/dashboard?userId=104"; done
  # first ~20 -> 200, then -> 429
  ```
- **Non-guessable IDs** (`/api/v2/dashboard?publicId=<uuid>`): the same
  record, looked up by UUIDv4 instead of a sequential integer. Still
  requires the same auth + ownership checks — a UUID alone would not
  have fixed the original bug, it only removes the ability to *guess*
  an ID by counting. See `docs/LESSONS_LEARNED.md` for why this is
  secondary, not primary.
- **Structured audit logging** (`secure-app/audit-log.js`): every
  request outcome (`allowed` / `denied`, with a reason: `no_token`,
  `wrong_owner`, `rate_limited`, `ok`, `not_found`) is appended as one
  JSON line to `secure-app/logs/audit.log`. In production you'd ship
  this to a SIEM and alert when `denied` spikes for one IP or path —
  that pattern is what enumeration looks like from the log side.

## Automated recon script

Instead of typing each cURL command by hand, run:

```bash
# against the vulnerable app (no tokens needed)
./recon/verify.sh http://localhost:3000

# against the fixed app (pass a wrong-owner token, then the right one)
./recon/verify.sh http://localhost:3001 token-101 token-104

# also exercise the UUID-keyed v2 route: first grab a publicId from a
# v1 response, then pass it as a 4th argument
PUBLIC_ID=$(curl -s -H "Authorization: Bearer token-104" \
  "http://localhost:3001/api/v1/dashboard?userId=104" | node -pe "JSON.parse(require('fs').readFileSync(0)).publicId")
./recon/verify.sh http://localhost:3001 token-101 token-104 "$PUBLIC_ID"
```

It prints the HTTP status and body for each check and a one-line
interpretation of what each result means.

## Postman

Import [`postman/IDOR-Demo.postman_collection.json`](postman/IDOR-Demo.postman_collection.json)
into Postman. It ships with a `baseUrl` variable you can flip between
`http://localhost:3000` (vulnerable) and `http://localhost:3001` (fixed),
plus seven requests: the original four against `/api/v1` (`userId`/`appId`),
and three more against the UUID-keyed `/api/v2` route — run request 3
first and copy its `publicId` field into the collection's `{{publicId}}`
variable to make requests 5-7 work (UUIDs are regenerated each time the
server restarts).

## Regression tests + CI

`secure-app/test/dashboard.test.js` (Jest + Supertest) locks in the fix:
unauthenticated → 401, wrong-owner → 403, correct-owner → 200, unknown
id → 404. Run locally with:

```bash
cd secure-app && npm install && npm test
```

[`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs this test
suite plus a smoke test of the vulnerable app on every push/PR once this
repo is on GitHub, so a future change can't silently reintroduce the bug.

## Black-box recon methodology (no source code needed)

1. **Observe** the app normally; note every URL/query parameter that
   looks like a record ID (`?userId=104`, `?appId=DT-2026-001`).
2. **Capture** the background API call the page makes (browser DevTools
   → Network tab → right-click → Copy as cURL).
3. **Replay without credentials**: strip `Authorization`/`Cookie`
   headers and resend. A secure API returns `401`/`403`; this one
   doesn't.
4. **Confirm the pattern** with a couple of neighboring IDs you're
   authorized to test — never bulk-harvest real data.
5. **Write it up** (see `docs/DISCLOSURE_REPORT_TEMPLATE.md`) and report
   privately to the vendor before any public disclosure.

## Responsible disclosure

Two documents cover this:

- [`docs/VULNERABILITY_DISCLOSURE_REPORT.md`](docs/VULNERABILITY_DISCLOSURE_REPORT.md)
  — the **completed** report for this exact lab exercise: real cURL
  commands, real captured responses (both the vulnerable and the fixed
  build), a CVSS v3.1 score with vector string, and a mapping to OWASP
  API1:2023 (Broken Object Level Authorization). Also exported as
  `Vulnerability_Disclosure_Report.pdf`.
- [`docs/DISCLOSURE_REPORT_TEMPLATE.md`](docs/DISCLOSURE_REPORT_TEMPLATE.md)
  — a blank, reusable template with the same sections, for writing up
  a *different* finding later.

## Lessons learned: what each layer actually catches

[`docs/LESSONS_LEARNED.md`](docs/LESSONS_LEARNED.md) is the honest
comparison: what manual black-box recon, source review, the ZAP
baseline scan in CI, and the Jest regression tests each catch — and,
more importantly, what they each *miss*. The short version: ZAP's
baseline scan is good for header/config hygiene but will not by itself
flag this class of business-logic access-control bug; that's still a
job for the manual recon step or an authenticated/access-control-aware
scan configuration.

## License

MIT — for educational use. See individual `package.json` files.

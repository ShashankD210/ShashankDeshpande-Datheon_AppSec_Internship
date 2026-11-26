# Lessons Learned: What Catches an IDOR (and What Doesn't)

This project deliberately uses *one* bug (missing auth + missing
ownership check on `/api/v1/dashboard`) to compare four different ways
of finding or preventing it. The honest answer is: no single technique
here would have caught everything on its own.

## 1. Manual black-box recon (`recon/verify.sh`, Postman)

**Catches:** exactly this bug, directly and conclusively. Stripping
auth headers and replaying with a different ID is the single fastest
way to prove an IDOR exists — no source access needed, no special
tooling, just a request replayed with one field changed.

**Misses:** anything you don't think to test. If you never try an ID
that isn't yours, you'll never notice the check is missing. It also
doesn't scale — you're testing the specific endpoints and parameters
you've already found by browsing the app.

**Takeaway:** cheap, high-signal, but only as thorough as your own
curiosity about which parameters to try.

## 2. Source code review (reading `auth.js` / `server.js`)

**Catches:** this bug immediately and with certainty — in the
vulnerable app, `requireAuth`/`requireOwnership` simply don't exist in
the route handler. A reviewer doesn't need to guess; the absence is
visible in the diff. Source review also catches logic that's *subtly*
wrong (e.g. an ownership check present but comparing the wrong field),
which black-box testing might not reliably trigger if the data happens
to line up by coincidence.

**Misses:** anything that depends on runtime configuration, deployed
environment, or how a database actually enforces (or fails to enforce)
row-level permissions — a reviewer reading clean-looking code can still
miss a misconfigured proxy or an API gateway stripping headers it
shouldn't.

**Takeaway:** best for catching *why* a bug exists and confirming a fix
is structurally correct — but it requires access you often don't have
when assessing a third-party system, and it won't catch deployment or
environment drift from what the code says.

## 3. Automated DAST (the ZAP baseline scan in CI)

**Catches:** general web hygiene — missing security headers
(`X-Content-Type-Options`, `Content-Security-Policy`, etc.), verbose
server banners, insecure cookie flags, outdated-looking tech
fingerprints. It's good at finding *that class* of issue cheaply, on
every push, with zero manual effort.

**Misses — and this is the important one — business-logic access
control bugs like IDOR.** A passive baseline scan has no concept of
"this ID belongs to a different user than the one who's logged in." It
will happily report `200 OK` on the vulnerable app's dashboard endpoint
as a successful page, not as a vulnerability, because nothing about the
HTTP response *looks* wrong to a generic scanner — the bug is in what
data came back relative to who asked, which requires understanding the
application's data model. Catching that needs either the manual recon
in step 1, or a DAST tool explicitly configured with authenticated
contexts and user-identity-aware scan rules (ZAP's Access Control
Testing add-on, or a custom script, rather than the default baseline).

**Takeaway:** run DAST for cheap, continuous coverage of hygiene
issues, but don't mistake "ZAP didn't flag it" for "there's no access
control bug." It wasn't looking for one.

## 4. Automated regression tests (`secure-app/test/dashboard.test.js`)

**Catches:** reintroduction of this *specific* bug after the fix. If
someone later refactors `auth.js` and the ownership check gets dropped
or short-circuited, these tests fail in CI before the change ships.

**Misses:** anything not explicitly tested. These tests only know about
the exact scenarios (no token / wrong owner / right owner / unknown id)
that were written down — they don't generalize to a *new* endpoint that
forgets the same check, the way source review or black-box testing of
that new endpoint would.

**Takeaway:** essential for *not regressing*, useless for *discovering*
a bug nobody anticipated.

## Putting it together

| Technique | Finds this bug? | Finds the *class* of bug elsewhere? | Needs source access? |
|---|---|---|---|
| Black-box recon | Yes, directly | Only where you think to test | No |
| Source review | Yes, with certainty | Yes, across the whole codebase | Yes |
| DAST baseline scan | No (wrong tool for this) | No, not without extra config | No |
| Regression tests | Only after it's already fixed once | No | Yes (you write them) |

No single row is "the" answer. A real security program layers these:
black-box recon and source review to *find* access-control bugs,
regression tests to make sure a found-and-fixed bug stays fixed, and
DAST/CI scanning to catch the cheaper, broader class of hygiene issues
continuously — so human attention stays free for the business-logic
bugs that automation in its default configuration will walk right past.

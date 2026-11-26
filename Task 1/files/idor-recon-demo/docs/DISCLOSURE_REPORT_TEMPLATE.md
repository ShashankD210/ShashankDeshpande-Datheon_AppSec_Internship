# Vulnerability Disclosure Report (Template)

**Title:** Unauthenticated Insecure Direct Object Reference (IDOR) Exposes
[User/Student/Customer] Records via `[parameter name]`

**Report ID:** VDR-2026-XXXX
**Date:** [date]
**Reporter:** [name / handle]
**Affected Asset:** [app.example.com — Dashboard API]
**Affected Endpoint(s):** `GET /api/v1/dashboard?userId={id}`

## Summary

The dashboard endpoint returns full account records for any supplied
`userId`/`appId` value without validating that the requester is
authenticated or authorized to view that record. An unauthenticated
party with network access to the API can enumerate sequential or
predictable IDs and retrieve other users' personal data.

## Steps to Reproduce

1. Capture the dashboard's background API request via browser DevTools
   (Network tab) while logged in as a legitimate test user.
2. Replay the request with cURL/Postman after removing all
   `Authorization`/`Cookie` headers.
3. Modify the `userId` (or `appId`) value to a different, non-owned
   record.
4. Observe the HTTP response.

```bash
curl -s -i "https://app.example.com/api/v1/dashboard?userId=105"
```

## Expected Result

`401 Unauthorized` (no session) or, for an authenticated-but-unauthorized
request, `403 Forbidden`.

## Actual Result

`200 OK` with a JSON body containing another user's personal/record
data, despite no authentication material being sent.

## Impact

Any party who can guess or enumerate ID values can read other users'
personal data at scale, without ever authenticating. Depending on the
data exposed (names, contact details, academic/financial records), this
may constitute a reportable data breach under applicable privacy law
(e.g., GDPR, FERPA, state breach-notification statutes).

## CVSS v3.1 Scoring

| Metric | Value | Rationale |
|---|---|---|
| Attack Vector (AV) | Network (N) | Exploitable over the internet |
| Attack Complexity (AC) | Low (L) | Simple parameter change, no special conditions |
| Privileges Required (PR) | None (N) | No authentication needed |
| User Interaction (UI) | None (N) | No victim interaction required |
| Scope (S) | Unchanged (U) | Impact confined to the vulnerable component |
| Confidentiality (C) | High (H) | Full exposure of other users' personal records |
| Integrity (I) | None (N) | Read-only exposure, no modification demonstrated |
| Availability (A) | None (N) | No denial-of-service impact demonstrated |

**Vector String:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`
**Base Score:** 7.5 (High)

*(Adjust C/I/A and the resulting score to match what was actually
demonstrated — e.g., if write access or account takeover is also
possible, Integrity would move to High and the score would rise into
Critical range.)*

## Recommended Remediation

1. Enforce server-side authentication on every API route — reject
   unauthenticated requests by default (deny-by-default, not just
   hiding the link in the UI).
2. Enforce object-level authorization: after authenticating the caller,
   verify the requested record actually belongs to (or is shared with)
   that caller before returning it.
3. Replace sequential/predictable IDs with non-guessable identifiers
   (UUIDv4) as defense-in-depth — this reduces enumeration risk but is
   not a substitute for #2.
4. Add automated tests / CI checks that assert unauthorized requests to
   object-scoped endpoints return 401/403.
5. Add rate-limiting and anomaly detection on ID-scoped endpoints to
   catch enumeration attempts.

## Disclosure Timeline

- [Date] — Vulnerability discovered
- [Date] — Reported privately to vendor security contact
- [Date] — Vendor acknowledged
- [Date] — Fix deployed / verified
- [Date] — Public disclosure (if applicable, per agreed embargo)

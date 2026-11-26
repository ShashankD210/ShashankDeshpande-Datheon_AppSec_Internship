## What changed

<!-- One or two sentences. -->

## Authorization checklist (required for any route, DAL or schema change)

- [ ] Identity comes from the session only; nothing identity-related is read from the request
- [ ] Data access goes through `lib/dal/*` (no `@/lib/prisma` import in `app/`)
- [ ] Every query on an owned model uses a `scope<Model>()` helper; writes use `updateMany` / `deleteMany`
- [ ] Not-found and not-yours return the same response
- [ ] Responses use an explicit `select` / DTO; no internal fields, keys or ciphertext
- [ ] Input schemas are `.strict()`; field-level permissions are updated in `lib/policy.ts`
- [ ] New or changed route has a sibling `route.test.ts` (401 / other user's id -> 403 / bad id -> 400)
- [ ] New owned model: added to `OWNED_MODELS`, has an RLS policy in `prisma/rls.sql`, and a case in the integration test
- [ ] No secrets, tokens or personal data in code, fixtures or logs

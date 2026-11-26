# Secure public lookup API

Zero-leakage public endpoints (certificate verification, order tracking) with PII masking,
strict security headers and a CI security pipeline.

| Concern | Where |
|---|---|
| Masking (email, phone, name, postcode) | `src/lib/mask.ts` |
| Allow-list serializers (rows are never returned directly) | `src/lib/public-dto.ts` |
| Endpoints | `src/app/api/public/**` |
| Static security headers | `next.config.ts` |
| Nonce-based CSP | `src/proxy.ts` (Next 16; `middleware.ts` on Next 15) |
| OpenAPI contract + PII-name lint rules | `openapi/public-api.yaml`, `.spectral.yaml` |
| CI | `.github/workflows/security.yml`, `scripts/verify-headers.sh`, `.zap/rules.tsv` |

## Run

    npm install && npm run dev
    npm run lint && npm run typecheck && npm test
    npm run build && npm start && ./scripts/verify-headers.sh

## Config

- `RATE_LIMIT_MAX` requests per minute per client (default 30).
- `TRUSTED_PROXY_HOPS` number of reverse proxies you run in front (default 1). Used to pick the
  non-spoofable entry of `X-Forwarded-For`.

## Before production

- Replace `src/lib/repo.ts` with a real data layer; keep seeded fixtures for CI scans.
- Replace the in-memory rate limiter with a shared store (Redis/Upstash).
- `Strict-Transport-Security` includes `preload`; only submit to hstspreload.org if every subdomain is HTTPS.

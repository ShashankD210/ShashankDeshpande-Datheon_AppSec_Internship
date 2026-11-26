#!/usr/bin/env bash
# Deterministic security gate. Fails the build if headers are missing, the CSP nonce
# is not applied to page scripts, or any seeded raw PII appears in a response body.
set -uo pipefail
BASE="${1:-http://localhost:3000}"
fail=0
err() { echo "::error::$*"; fail=1; }
tmp="$(mktemp)"; trap 'rm -f "$tmp"' EXIT

paths=( "/" "/api/public/certificates/CERT-2025-0001" "/api/public/orders/TRK-9F3A2B7C1D" \
        "/api/public/certificates/NOPE" "/does-not-exist" )

for p in "${paths[@]}"; do
  h="$(curl -sS -D - -o /dev/null "$BASE$p")" || { err "request failed: $p"; continue; }
  grep -qiE '^strict-transport-security: .*max-age=[0-9]{8,}' <<<"$h" || err "HSTS missing/weak on $p"
  grep -qiE "^content-security-policy: .*default-src 'self'" <<<"$h"   || err "CSP missing on $p"
  grep -qiE "^content-security-policy: .*frame-ancestors 'none'" <<<"$h" || err "CSP frame-ancestors missing on $p"
  grep -qiE "^content-security-policy: .*object-src 'none'" <<<"$h"    || err "CSP object-src missing on $p"
  grep -qiE '^x-content-type-options: nosniff' <<<"$h"                  || err "X-Content-Type-Options missing on $p"
  grep -qiE '^x-frame-options: (deny|sameorigin)' <<<"$h"               || err "X-Frame-Options missing on $p"
  grep -qiE '^x-powered-by' <<<"$h" && err "X-Powered-By leaked on $p"
  if [[ "$p" == /api/* ]]; then
    grep -qiE '^cache-control: .*no-store' <<<"$h" || err "Cache-Control: no-store missing on $p"
  fi
done

# CSP nonce must be applied to the page's own scripts (breaks silently if the page is prerendered).
hdr="$(curl -sS -D - -o "$tmp" "$BASE/")"
nonce="$(grep -i '^content-security-policy' <<<"$hdr" | grep -o "'nonce-[^']*'" | head -1 | sed "s/'nonce-//;s/'//")"
if [[ -z "$nonce" ]]; then err "no nonce in CSP"
elif ! grep -q "nonce=\"$nonce\"" "$tmp"; then err "page scripts do not carry the CSP nonce"; fi

# Zero-leakage: none of the seeded raw values may appear in any public response.
needles=( "jane.doe@example.com" "john@example.com" "Jane" "Marie" "Doe" "John Smith" "43210" "5550132" \
          "Marine Drive" "X-123-456" "400001" "internalNotes" "nationalId" "VIP" )
for p in "${paths[@]:1:3}"; do
  body="$(curl -sS "$BASE$p")"
  for n in "${needles[@]}"; do
    grep -qF "$n" <<<"$body" && err "PII '$n' leaked from $p"
  done
done

[[ $fail -eq 0 ]] && echo "verify-headers: all checks passed"
exit $fail

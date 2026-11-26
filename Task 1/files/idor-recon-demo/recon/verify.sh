#!/usr/bin/env bash
#
# Automates the black-box recon checks described in the README/report:
#   1. Unauthenticated request for someone else's record
#   2. Authenticated as the WRONG user for that record
#   3. Authenticated as the RIGHT (owning) user
#
# Usage:
#   ./verify.sh http://localhost:3000                                # vulnerable app (no auth needed)
#   ./verify.sh http://localhost:3001 token-101 token-104            # fixed app, v1 (userId)
#   ./verify.sh http://localhost:3001 token-101 token-104 <publicId> # also check v2 (UUID)
#
# To get a real <publicId>, first call (as any authenticated user):
#   curl -H "Authorization: Bearer token-104" \
#     "http://localhost:3001/api/v1/dashboard?userId=104"
# and read the `publicId` field from the response — it's generated
# fresh each time the server starts.
#
# Only point this at systems you own or are explicitly authorized to test.

set -euo pipefail

BASE_URL="${1:-http://localhost:3000}"
WRONG_TOKEN="${2:-}"
RIGHT_TOKEN="${3:-}"
PUBLIC_ID="${4:-}"
TARGET_USER_ID="104"

echo "Target: $BASE_URL"
echo

echo "== 1) No auth material at all =="
curl -s -o /tmp/resp1.json -w "HTTP %{http_code}\n" \
  "$BASE_URL/api/v1/dashboard?userId=$TARGET_USER_ID"
cat /tmp/resp1.json; echo
echo

if [ -n "$WRONG_TOKEN" ]; then
  echo "== 2) Authenticated as a DIFFERENT user =="
  curl -s -o /tmp/resp2.json -w "HTTP %{http_code}\n" \
    -H "Authorization: Bearer $WRONG_TOKEN" \
    "$BASE_URL/api/v1/dashboard?userId=$TARGET_USER_ID"
  cat /tmp/resp2.json; echo
  echo
fi

if [ -n "$RIGHT_TOKEN" ]; then
  echo "== 3) Authenticated as the record's OWNER =="
  curl -s -o /tmp/resp3.json -w "HTTP %{http_code}\n" \
    -H "Authorization: Bearer $RIGHT_TOKEN" \
    "$BASE_URL/api/v1/dashboard?userId=$TARGET_USER_ID"
  cat /tmp/resp3.json; echo
  echo
fi

if [ -n "$PUBLIC_ID" ]; then
  echo "== 4) Same checks against /api/v2 (UUID-keyed route) =="
  echo "-- no token --"
  curl -s -o /tmp/resp4.json -w "HTTP %{http_code}\n" \
    "$BASE_URL/api/v2/dashboard?publicId=$PUBLIC_ID"
  cat /tmp/resp4.json; echo
  if [ -n "$WRONG_TOKEN" ]; then
    echo "-- wrong owner --"
    curl -s -o /tmp/resp5.json -w "HTTP %{http_code}\n" \
      -H "Authorization: Bearer $WRONG_TOKEN" \
      "$BASE_URL/api/v2/dashboard?publicId=$PUBLIC_ID"
    cat /tmp/resp5.json; echo
  fi
  if [ -n "$RIGHT_TOKEN" ]; then
    echo "-- correct owner --"
    curl -s -o /tmp/resp6.json -w "HTTP %{http_code}\n" \
      -H "Authorization: Bearer $RIGHT_TOKEN" \
      "$BASE_URL/api/v2/dashboard?publicId=$PUBLIC_ID"
    cat /tmp/resp6.json; echo
  fi
fi

echo
echo "Interpretation:"
echo "  - Step 1 returning 200 with personal data = IDOR confirmed (no auth enforced)."
echo "  - Step 1 returning 401/403 = endpoint correctly rejects unauthenticated calls."
echo "  - Step 2 returning 200 = broken object-level authorization (any valid login works)."
echo "  - Step 2 returning 403 and Step 3 returning 200 = fix is working as intended."

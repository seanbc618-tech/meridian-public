#!/usr/bin/env bash
# Zero-dependency public fleet SHA-256 auditor for any Meridian portal.
# Uses only curl, jq, and shasum/sha256sum. Strictly read-only (orders_submitted=false).
set -euo pipefail

BASE_URL="${1:-https://515858.xyz}"
BASE_URL="${BASE_URL%/}"

sha256_str() {
  if command -v shasum >/dev/null 2>&1; then
    printf '%s' "$1" | shasum -a 256 | awk '{print $1}'
  else
    printf '%s' "$1" | sha256sum | awk '{print $1}'
  fi
}

FLEET_JSON="$(curl -fsSL -H 'Accept: application/json' "${BASE_URL}/api/v1/public/fleet")"
ORDERS="$(printf '%s' "$FLEET_JSON" | jq -r '.orders_submitted')"
[ "$ORDERS" = "false" ] || { echo "FAIL: fleet orders_submitted != false" >&2; exit 1; }

SLUGS="$(printf '%s' "$FLEET_JSON" | jq -r '.streams[].slug')"
[ -n "$SLUGS" ] || { echo "FAIL: empty fleet streams" >&2; exit 1; }

PASS=0
TOTAL=0
for slug in $SLUGS; do
  TOTAL=$((TOTAL + 1))
  PROOF="$(curl -fsSL -H 'Accept: application/json' "${BASE_URL}/proof?product=${slug}")"
  P_ORDERS="$(printf '%s' "$PROOF" | jq -r '.orders_submitted')"
  P_INV="$(printf '%s' "$PROOF" | jq -r '.invariant_ok')"
  RUN_ID="$(printf '%s' "$PROOF" | jq -r '.run_id')"
  DECLARED="$(printf '%s' "$PROOF" | jq -r '.composite_proof_sha256 | ascii_downcase')"
  S_SHA="$(printf '%s' "$PROOF" | jq -r '.files[] | select(.name=="state.json") | .sha256 | ascii_downcase')"
  E_SHA="$(printf '%s' "$PROOF" | jq -r '.files[] | select(.name=="events.jsonl") | .sha256 | ascii_downcase')"
  N_SHA="$(printf '%s' "$PROOF" | jq -r '.files[] | select(.name=="snapshots.jsonl") | .sha256 | ascii_downcase')"
  CANONICAL="${RUN_ID}|${S_SHA}|${E_SHA}|${N_SHA}|false"
  COMPUTED="$(sha256_str "$CANONICAL")"
  if [ "$P_ORDERS" = "false" ] && [ "$P_INV" = "true" ] && [ "$DECLARED" = "$COMPUTED" ]; then
    PASS=$((PASS + 1))
    printf '[PASS] %-20s run_id=%-28s sha256=%s\n' "$slug" "$RUN_ID" "${COMPUTED:0:16}"
  else
    printf '[FAIL] %-20s declared=%s computed=%s\n' "$slug" "$DECLARED" "$COMPUTED" >&2
    exit 1
  fi
done

printf 'FLEET AUDIT PASSED: %d/%d streams verified against %s (orders_submitted=false)\n' "$PASS" "$TOTAL" "$BASE_URL"

#!/usr/bin/env bash
# Zero-dependency public fleet SHA-256 auditor for any Meridian portal.
# Uses only python3 standard library (no jq or third-party packages required).
# Strictly read-only (orders_submitted=false).
set -euo pipefail

BASE_URL="${1:-https://515858.xyz}"
BASE_URL="${BASE_URL%/}"

python3 - "$BASE_URL" <<'PY'
import hashlib, json, sys, urllib.parse, urllib.request

base = sys.argv[1]
headers = {
    "Accept": "application/json",
    "User-Agent": "meridian-public-verifier/1.0",
}

def fetch_json(url: str):
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=15) as resp:
        return json.loads(resp.read().decode("utf-8"))

fleet = fetch_json(f"{base}/api/v1/public/fleet")
if fleet.get("orders_submitted") is not False:
    sys.exit("FAIL: fleet orders_submitted != false")
streams = fleet.get("streams") or []
if not streams:
    sys.exit("FAIL: empty fleet streams")

passed = 0
for row in streams:
    slug = row["slug"]
    proof = fetch_json(f"{base}/proof?product={urllib.parse.quote(slug)}")
    if proof.get("orders_submitted") is not False:
        sys.exit(f"FAIL [{slug}]: orders_submitted != false")
    if proof.get("invariant_ok") is not True:
        sys.exit(f"FAIL [{slug}]: invariant_ok != true")
    run_id = proof["run_id"]
    declared = proof["composite_proof_sha256"].lower()
    files = {f["name"]: f["sha256"].lower() for f in proof["files"]}
    canonical = f"{run_id}|{files['state.json']}|{files['events.jsonl']}|{files['snapshots.jsonl']}|false"
    computed = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    if declared != computed:
        sys.exit(f"FAIL [{slug}]: declared={declared} computed={computed}")
    passed += 1
    print(f"[PASS] {slug:<20} run_id={run_id:<28} sha256={computed[:16]}")

print(f"FLEET AUDIT PASSED: {passed}/{len(streams)} streams verified against {base} (orders_submitted=false)")
PY

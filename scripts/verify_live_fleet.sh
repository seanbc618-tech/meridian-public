#!/usr/bin/env bash
# Zero-dependency public fleet SHA-256 auditor for any Meridian portal.
# Uses only python3 standard library (no jq or third-party packages required).
# Strictly read-only (orders_submitted=false).
set -euo pipefail

BASE_URL="${1:-https://515858.xyz}"
BASE_URL="${BASE_URL%/}"

python3 - "$BASE_URL" <<'PY'
import hashlib, json, sys, urllib.error, urllib.parse, urllib.request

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

alpha = fetch_json(f"{base}/api/v1/public/alpha/shadow")
if alpha.get("orders_submitted") is not False or alpha.get("redacted") is not True:
    sys.exit("FAIL [alpha/shadow]: expected orders_submitted=false and redacted=true")
if alpha.get("verified") is not True or alpha.get("orders_submitted_all_false") is not True:
    sys.exit(f"FAIL [alpha/shadow]: integrity check failed (state={alpha.get('state')})")
if alpha.get("configured") is True:
    chain = str(alpha.get("final_chain_hash") or "").lower()
    if len(chain) != 64 or any(c not in "0123456789abcdef" for c in chain):
        sys.exit(f"FAIL [alpha/shadow]: invalid 64-hex final_chain_hash: {chain!r}")
    curve = alpha.get("equity_curve") or []
    allowed_keys = {"elapsed_hours", "realized_net_usd", "mtm_net_usd", "drawdown_pct"}
    if not isinstance(curve, list) or any(not isinstance(pt, dict) or set(pt.keys()) != allowed_keys for pt in curve):
        sys.exit("FAIL [alpha/shadow]: unexpected equity_curve point schema")
    rh = alpha.get("rolling_health")
    if rh is not None:
        allowed_rh = {"alert_level", "window_exits", "window_win_rate_pct", "edge_retention_ratio"}
        if not isinstance(rh, dict) or set(rh.keys()) != allowed_rh:
            sys.exit(f"FAIL [alpha/shadow]: unexpected rolling_health schema: {rh!r}")
    pooled = alpha.get("runs_pooled", 1)
    if not isinstance(pooled, int) or pooled < 1:
        sys.exit(f"FAIL [alpha/shadow]: invalid runs_pooled: {pooled!r}")
    print(f"[PASS] {'alpha/shadow':<20} state={alpha.get('state'):<28} chain={chain[:16]} curve={len(curve)}pts runs={pooled}")
else:
    print(f"[PASS] {'alpha/shadow':<20} state={alpha.get('state'):<28} (standby)")

badge_req = urllib.request.Request(f"{base}/alpha-badge.svg", headers={"Accept": "image/svg+xml", "User-Agent": headers["User-Agent"]})
with urllib.request.urlopen(badge_req, timeout=15) as resp:
    svg = resp.read().decode("utf-8")
if not svg.lstrip().startswith("<svg") or "</svg>" not in svg:
    sys.exit("FAIL [alpha-badge.svg]: invalid SVG payload")
print(f"[PASS] {'alpha-badge.svg':<20} svg_bytes={len(svg)}")

card_req = urllib.request.Request(f"{base}/share-card.svg?lang=en", headers={"Accept": "image/svg+xml", "User-Agent": headers["User-Agent"]})
with urllib.request.urlopen(card_req, timeout=15) as resp:
    card_etag = resp.headers.get("ETag")
    card_svg = resp.read().decode("utf-8")
if not card_svg.lstrip().startswith("<svg") or "</svg>" not in card_svg or not card_etag:
    sys.exit("FAIL [share-card.svg]: invalid SVG payload or missing ETag")
if "orders_submitted=false" not in card_svg:
    sys.exit("FAIL [share-card.svg]: missing orders_submitted=false badge")
cond_req = urllib.request.Request(f"{base}/share-card.svg?lang=en", headers={"Accept": "image/svg+xml", "User-Agent": headers["User-Agent"], "If-None-Match": card_etag})
try:
    with urllib.request.urlopen(cond_req, timeout=15) as resp:
        sys.exit(f"FAIL [share-card.svg]: expected 304 Not Modified, got {resp.status}")
except urllib.error.HTTPError as e:
    if e.code != 304:
        sys.exit(f"FAIL [share-card.svg]: expected 304 Not Modified, got {e.code}")
print(f"[PASS] {'share-card.svg':<20} svg_bytes={len(card_svg)} etag_304=ok")

tearsheet_req = urllib.request.Request(f"{base}/alpha-tearsheet?lang=en", headers={"Accept": "text/html", "User-Agent": headers["User-Agent"]})
with urllib.request.urlopen(tearsheet_req, timeout=15) as resp:
    ts_html = resp.read().decode("utf-8")
if "<html" not in ts_html.lower() or "orders_submitted" not in ts_html.lower():
    sys.exit("FAIL [alpha-tearsheet]: missing expected redacted tearsheet content")
print(f"[PASS] {'alpha-tearsheet':<20} html_bytes={len(ts_html)}")

guide_req = urllib.request.Request(f"{base}/guide?lang=en", headers={"Accept": "text/html", "User-Agent": headers["User-Agent"]})
with urllib.request.urlopen(guide_req, timeout=15) as resp:
    guide_html = resp.read().decode("utf-8")
if "<html" not in guide_html.lower() or "orders_submitted" not in guide_html.lower():
    sys.exit("FAIL [guide]: missing expected beginner guide content")
print(f"[PASS] {'guide':<20} html_bytes={len(guide_html)}")

openapi = fetch_json(f"{base}/openapi.json")
paths = openapi.get("paths") or {}
if len(paths) < 55 or "/share-card.svg" not in paths:
    sys.exit(f"FAIL [openapi.json]: expected >=55 paths including /share-card.svg, got {len(paths)}")
print(f"[PASS] {'openapi.json':<20} paths={len(paths)}")

waitlist = fetch_json(f"{base}/api/v1/public/enterprise/waitlist/status")
if waitlist.get("orders_submitted") is not False or waitlist.get("seat_cap") != 5:
    sys.exit("FAIL [enterprise/waitlist]: unexpected seat_cap or orders_submitted")
if not isinstance(waitlist.get("seats_remaining"), int) or not (0 <= waitlist["seats_remaining"] <= 5):
    sys.exit("FAIL [enterprise/waitlist]: invalid seats_remaining")
print(f"[PASS] {'enterprise/waitlist':<20} seats_remaining={waitlist['seats_remaining']}/{waitlist['seat_cap']}")

print(f"FLEET AUDIT PASSED: {passed}/{len(streams)} streams + redacted alpha shadow/share-card/tearsheet/guide/openapi/waitlist verified against {base} (orders_submitted=false)")
PY

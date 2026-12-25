#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "1/4 Checking zero external Rust dependencies..."
python3 - <<'PY'
import pathlib, re
lock = pathlib.Path("Cargo.lock").read_text()
pkgs = re.findall(r'name\s*=\s*"([^"]+)"', lock)
assert pkgs == ["meridian-verify"], f"Unexpected dependencies in Cargo.lock: {pkgs}"
print("  PASS: Cargo.lock contains only", pkgs)
PY

echo "2/4 Running cargo clippy & cargo test..."
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

echo "3/4 Checking shell & inline browser JS syntax..."
bash -n scripts/verify_live_fleet.sh
bash -n scripts/check_public_guardrails.sh
if command -v node >/dev/null 2>&1; then
  node -e '
    const fs = require("fs");
    for (const f of ["portal-demo/verify.html", "portal-demo/index.html"]) {
      const html = fs.readFileSync(f, "utf8");
      const m = html.match(/<script>([\s\S]*?)<\/script>/);
      if (m) new Function(m[1]);
      console.log("  PASS: JS syntax OK ->", f);
    }
  '
fi

echo "4/4 Running Zero-CDN & Non-Custodial static gate..."
python3 - <<'PY'
import pathlib, re
forbidden = re.compile(
    r'(cdn\.jsdelivr\.net|unpkg\.com|cdnjs\.cloudflare\.com|fonts\.googleapis\.com|'
    r'orders_submitted"\s*:\s*true)',
    re.IGNORECASE,
)
hits = []
for p in pathlib.Path(".").rglob("*"):
    if ".git" in p.parts or "target" in p.parts or p.name == "check_public_guardrails.sh" or not p.is_file():
        continue
    try:
        txt = p.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        continue
    for i, line in enumerate(txt.splitlines(), 1):
        if forbidden.search(line):
            hits.append(f"{p}:{i}: {line.strip()[:100]}")
assert not hits, "Policy violation(s) found:\n" + "\n".join(hits)
print("  PASS: 0 Zero-CDN / Non-Custodial violations")
PY

echo "ALL MERIDIAN-PUBLIC GUARDRAILS PASSED"

# Engineering Redlines & CI Guardrails

Every change in Meridian is validated against five automated gates:

1. **500-Line Ceiling**: No non-test production source file (`.rs`, `.js`, `.html`, `.css`) may exceed 500 lines.
2. **Zero Warnings**: `cargo clippy --workspace --all-targets -- -D warnings`.
3. **Full Test Suite**: Deterministic accounting conservation, invariant, parity, and HTTP API end-to-end tests.
4. **JavaScript Syntax Check**: Concatenated zero-CDN portal scripts validated with `node --check`.
5. **Security & Escaping**: All untrusted labels pass through HTML/JS escaping; symlinks are rejected in audit verification.

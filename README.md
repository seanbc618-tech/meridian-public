# Meridian Public · Cryptographic Audit Kit & Investor Portal Design

[![Rust](https://img.shields.io/badge/Rust-Zero--Dependency-111317?style=flat-square)](#)
[![License: MIT](https://img.shields.io/badge/License-MIT-058374?style=flat-square)](LICENSE)
[![Meridian Live Proof](https://515858.xyz/badge.svg)](https://515858.xyz/proof)

English | [简体中文](README.zh-CN.md)

**Meridian** is a market-neutral, non-custodial cross-market analytics and transparent verification platform.

This public repository publishes the open, auditable components of Meridian—**excluding proprietary trading strategies, signal engines, and live venue parameters**:

| Component | Path | Description |
|---|---|---|
| **Offline Proof Verifier** | `crates/meridian-verify` | Zero-dependency Rust CLI & library implementing FIPS-180-4 SHA-256 and RFC-2104 HMAC to independently verify Meridian `composite_proof_sha256` track-record bundles offline. |
| **Audit & Realism Spec** | `docs/PROOF_SPEC.md` | Exact byte-level commitment format and execution haircut stress-test methodology. |
| **Architecture & Guardrails** | `docs/ARCHITECTURE.md`, `docs/CI_GUARDRAILS.md` | Non-custodial read-only platform architecture and 500-line/file CI quality standards. |
| **Investor Portal Showcase** | `portal-demo/index.html` | Zero-CDN, bilingual (ZH/EN) investor landing page design system using synthetic demonstration data. |
| **Offline WebCrypto Verifier** | `portal-demo/verify.html` | Single-file, zero-CDN browser verifier using native `crypto.subtle` SHA-256 to audit `/proof` JSON or raw bundle files offline. |
| **Live Fleet Auditor Script** | `scripts/verify_live_fleet.sh` | Zero-dependency shell/Python stdlib auditor that independently verifies every published stream on `/api/v1/public/fleet` and `/proof?product=<slug>`. |
| **Public Guardrails Gate** | `scripts/check_public_guardrails.sh` | One-command verifier for zero external dependencies, Clippy `-D warnings`, unit tests, JS syntax, OPSEC, and zero-CDN compliance. |

## Quick Start: Verify an Audit Bundle Offline

```bash
cargo test --workspace
cargo run -p meridian-verify -- /path/to/run_dir --expected-composite <64-char-sha256>
cargo run -p meridian-verify -- --proof-json /path/to/proof.json
cargo run -p meridian-verify -- --dd-pack /path/to/investor_dd_room
cargo run -p meridian-verify -- --batch /path/to/proof_a.json /path/to/run_b_dir
bash scripts/verify_live_fleet.sh https://515858.xyz
```

Or open `portal-demo/verify.html` directly in your browser to verify any `/proof` JSON or raw `state.json` / `events.jsonl` / `snapshots.jsonl` bundle locally without trusting any backend.

## Live Showcase

- Public investor portal & audit endpoints: **https://515858.xyz**
  - `/proof` — SHA-256 cryptographic commitment JSON (RFC-9110 `ETag` / `304`)
  - `/realism` — Execution realism & haircut stress audit JSON
  - `/compare` — Side-by-side redacted A/B comparison with paired Student-t overlap significance
  - `/tearsheet` — Bilingual printable institutional tearsheet
  - `/badge.svg` — Live verified proof & uptime SVG badge
  - `/api/v1/public/fleet` — Redacted multi-stream fleet health & SHA-256 status JSON (`ETag` / `304`)
  - `/openapi.json` — OpenAPI 3.1 machine-readable API specification (36 routes)

> **Note:** All public reporting endpoints are strictly read-only (`orders_submitted: false`). Historical or simulated telemetry does not guarantee future returns.

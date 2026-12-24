# Meridian Public · Cryptographic Audit Kit & Investor Portal Design

[![Rust](https://img.shields.io/badge/Rust-Zero--Dependency-111317?style=flat-square)](#)
[![License: MIT](https://img.shields.io/badge/License-MIT-058374?style=flat-square)](LICENSE)

English | [简体中文](README.zh-CN.md)

**Meridian** is a market-neutral, non-custodial cross-market analytics and transparent verification platform.

This public repository publishes the open, auditable components of Meridian—**excluding proprietary trading strategies, signal engines, and live venue parameters**:

| Component | Path | Description |
|---|---|---|
| **Offline Proof Verifier** | `crates/meridian-verify` | Zero-dependency Rust CLI & library implementing FIPS-180-4 SHA-256 and RFC-2104 HMAC to independently verify Meridian `composite_proof_sha256` track-record bundles offline. |
| **Audit & Realism Spec** | `docs/PROOF_SPEC.md` | Exact byte-level commitment format and execution haircut stress-test methodology. |
| **Architecture & Guardrails** | `docs/ARCHITECTURE.md`, `docs/CI_GUARDRAILS.md` | Non-custodial read-only platform architecture and 500-line/file CI quality standards. |
| **Investor Portal Showcase** | `portal-demo/index.html` | Zero-CDN, bilingual (ZH/EN) investor landing page design system using synthetic demonstration data. |

## Quick Start: Verify an Audit Bundle Offline

```bash
cargo test --workspace
cargo run -p meridian-verify -- /path/to/run_dir --expected-composite <64-char-sha256>
```

## Live Showcase

- Public investor portal & audit endpoints: **https://515858.xyz**
  - `/proof` — SHA-256 cryptographic commitment JSON
  - `/realism` — Execution realism & haircut stress audit JSON
  - `/tearsheet` — Bilingual printable institutional tearsheet

> **Note:** All public reporting endpoints are strictly read-only (`orders_submitted: false`). Historical or simulated telemetry does not guarantee future returns.

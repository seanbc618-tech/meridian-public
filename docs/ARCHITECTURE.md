# Meridian Public Architecture Overview

Meridian is a non-custodial, market-neutral cross-venue analytics, audit, and investor reporting platform built in Rust.

> **Disclosure:** This public repository contains Meridian's open-source cryptographic verification tooling, investor portal design system, and audit methodology specifications. Proprietary strategy engines, routing heuristics, and production venue configurations remain private.

## Core Design Principles

1. **Zero Custody & Strict Separation**
   - Public reporting and audit servers run strictly read-only (`orders_submitted: false`).
   - User capital remains in self-controlled wallets, native on-chain vault contracts, or individual exchange accounts.
2. **Cryptographic Auditability**
   - Every simulation checkpoint commits `state.json`, `events.jsonl`, and `snapshots.jsonl` into a deterministic composite SHA-256 fingerprint verifiable offline via `meridian-verify`.
3. **Zero-CDN, Single-Binary Reliability**
   - The web portal embeds all HTML, CSS, SVG charts, and vanilla JS directly inside the Rust binary with strict HTML/JS escaping and zero third-party script dependencies.
4. **Hard Engineering Guardrails**
   - Every production source file is capped at **<= 500 lines**.
   - Zero compiler/clippy warnings (`cargo clippy --workspace --all-targets -- -D warnings`).

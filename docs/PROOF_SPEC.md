# Meridian Track-Record Proof & Stress-Test Specification

## 1. Composite SHA-256 Commitment

For any committed paper-run directory `<run_id>`, Meridian computes streaming FIPS-180-4 SHA-256 digests over the exact raw bytes of:

1. `state.json`
2. `events.jsonl`
3. `snapshots.jsonl`
4. `stop_summary.json` (optional; present once a run completes)

The canonical commitment string is:

```text
<run_id>|<sha256(state.json)>|<sha256(events.jsonl)>|<sha256(snapshots.jsonl)>|false
```

Its SHA-256 digest is published as `composite_proof_sha256` on `/api/v1/public/proof` (alias `/proof`) and printed inside `/api/v1/public/tearsheet` (alias `/tearsheet`). Any external party with the archive can reproduce the exact digest offline using `crates/meridian-verify`.

## 2. Execution Realism Haircut Methodology

To prevent short-window paper artifacts from misleading investors, Meridian publishes an execution realism stress matrix (`/api/v1/public/realism`, alias `/realism`) alongside raw observed performance:

- **Adjusted Net PnL** = `Observed Net PnL - Haircut`
- **Haircut** = `max(Basis Realized Alpha, 0) * (1 - capture * p) + Exit Notional * extra_slip_bps / 10000`
  - `p` is the measured post-fee persistence fraction at `+1 poll` (defaults to `0` if unmeasured).
  - Stress tiers evaluate `0 bps` (Observed), `+5 bps` (Realistic Institutional), `+10 bps` (Liquidity Stress), and `+20 bps` (Adverse Tail).
- **Concentration Audit**: Both asset share (35% guideline) and single-venue gross exposure share (40% guideline on deployed notional) are reported with standard `0..10000` HHI.

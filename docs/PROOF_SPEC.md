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

## 3. Overlap-Window Statistical A/B Inference (`/compare`)

To eliminate regime-mismatch bias when comparing two live streams that started at different timestamps, `/compare?a=<slug>&b=<slug>` computes an exact overlapping-window comparison and performs a paired two-sided Student-t test on hourly equity-delta differences ($d_i = \Delta B_i - \Delta A_i$):

- Outputs: `paired_hours`, `mean_hourly_diff_usd`, `std_hourly_diff_usd`, `t_stat`, `approx_p_value` (regularized incomplete beta $I_x(\nu/2, 1/2)$), and 95% confidence interval (`ci95_low_usd`, `ci95_high_usd`).
- Anti-noise sample gate: any window with `paired_hours < 24` is unconditionally classified as `insufficient_sample`. Only windows with $\ge 24$ paired hours and $p < 0.05$ emit `significant_a` or `significant_b`; otherwise `inconclusive`.

## 4. RFC-9110 Conditional Caching & Zero-Trust CLI Verification

All public read-only audit endpoints emit strong SHA-256 `ETag` validators and honor `If-None-Match` (including proxy-weakened `W/"..."` tags) with bodyless `HTTP 304 Not Modified` responses while preserving strict CSP and security headers.

You can verify live `/proof` integrity from any Unix shell without installing Meridian:

```bash
curl -sS 'https://515858.xyz/proof' | jq -rej 'def hash($n): [.files[] | select(.name==$n) | .sha256] | select(length==1) | .[0] | select(test("^[a-f0-9]{64}$")); select(.orders_submitted==false and .invariant_ok==true and (.run_id|type=="string" and length>0)) | hash("state.json") as $s | hash("events.jsonl") as $e | hash("snapshots.jsonl") as $p | (.composite_proof_sha256 | select(test("^[a-f0-9]{64}$"))), "\n", ([.run_id,$s,$e,$p,false] | join("|"))' | (IFS= read -r expected && actual=$(shasum -a 256) && test "${actual%% *}" = "$expected" && echo VERIFIED)
```

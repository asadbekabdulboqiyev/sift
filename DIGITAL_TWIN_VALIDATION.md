# SIFT — Digital Twin Validation

> **Status:** Verified audit (Agent 4, read-only) · 2026-12-08
> **Commands:** `go test ./internal/twin/...` PASS (0.33s, 52 tests, 79.2% cover) · `go vet ./internal/twin/...` PASS
> **Warning:** Coverage ≠ accuracy. 12/52 tests are manifest gates; most others are synthetic invariants. **No empirical accuracy number exists in this repo.**

## 1. What the twin actually is

Not ML/regression (zero hits in `internal/twin`). One-parameter M/M/1 queueing extrapolation:

- **Fit** (`model.go:435-610`): aggregate p50/p95/p99 only; `queueScale=p50/ln2`, `ρref=1−queueScale/p99` clamped `[0.10,0.98]`, `capacity=rps/ρref`. Uncertainty = hand heuristic (±2–60%, code: *"not a confidence interval"* `model.go:1145-1149`). Sustainable = capacity × penalty ladder (`:958-980`). ConfidenceV2 = weighted heuristic (`:718-913`), gate ≥100 req & ≥10s.
- **Simulate** (`simulate.go:411-563`): seeded PCG Monte Carlo; fixed jitters (latency σ=5%, error σ=15%, unrelated to n); latency amp `(1−ρref)/(1−ρ)` capped 20×, **all percentiles scaled equally** (shape invariant); error overload penalty is an admitted assumption (`:27-31`); open-loop assumes achieved=target even at ρ≫1.
- **No** traffic mix, think time, endpoint mix, or CPU/mem/conn term. `resource-degradation` preset sets `ResourceHint` that nothing reads — numerically just 0.8× capacity.
- Separate shipped forecast: `internal/report/breaking.go` (`Forecast`).

## 2. Critical findings

### 🔴 C1 — Two forecasts disagree >10× on identical input
`twin` (p50/ln2 as mean sojourn) vs `breaking.go` (p50 as service time, `u0=1−4.605·p50/p99`). Repo synthetic point (1000 rps, p50=15ms, p99=60ms): twin **1,564 rps** vs breaking **20,000 rps**. At least one anchoring is wrong; no test decides. `breaking_battery_test.go` checks only invariants.

### 🔴 C2 — `INSUFFICIENT_DATA` does not stop simulation
`SustainableRPS` correctly withheld (`model.go:945-949`) but legacy `Curve.CapacityRPS` still populated and `Simulate` never checks `Capacity.Status`/`ConfidenceV2.Sufficient`. Browserload (`twin_integration.go:96-120`) bypasses `Fit`: assumed ρ=0.70, capacity low=point=high, yet simulates normally.

### 🟠 C3 — Thin extrapolation guards
No OOD/distance flag (10⁶ rps targets accepted), no CI widening with distance, `iterations=1` allowed, heuristic interval mislabeled `Level:0.95` (`model.go:1000`) while method disclaims CI status. Wilson CIs = MC binomial noise only.

### 🟠 C4 — Multi-point validation data unused
Staircase stages ignored by `Fit` (only RPS-CV penalty); `breaking.go:341-471` extracts per-stage points and lets measured crash override — twin doesn't use it.

## 3. Validation machinery vs reality

Implemented: `ComparePredictionToActual`, `BacktestErrors` (MAPE/RMSE/MAE, drift MAPE>30%), manifest/leakage checks, CLI `simulate validate|backtest --strict-*`, honest initial `BacktestStatus: NOT_RUN`.

Gaps: **no empirical dataset** (`testdata/` has only `quick-test.json`, unread by twin tests); in-sample tautology (at fitted load amp=1 by construction); gates weak (OK unless ≥2/3 errors >40%; all-zero comparison returns OK — pinned by test); backtest pairs caller-supplied; validation opt-in, dashboard doesn't gate on `BacktestStatus` and overclaims *"quantified uncertainty and confidence intervals"* (`insights_twin.go:196`).

## 4. Claim status

| Claim | Status |
|---|---|
| Deterministic seeded MC; reproduces fitted point (in-sample) | **Verified** |
| Measured staircase crash (breaking) | **Verified** (narrow) |
| Wilson arithmetic; Compare/Backtest arithmetic | **Partial** |
| Capacity point estimate; sustainable capacity; extrapolated latency; overload error rate | **Experimental** (single-point heuristic, uncalibrated) |
| Confidence calibration; "95%" interval coverage; causal bottleneck (resources) | **Missing** |

## 5. Hardening plan (acceptance-tested)

**P0:** (1) Unify twin vs breaking anchoring — grid property test, ratio <1.2× or explicit disagreement flag. (2) Gate `Simulate` on sufficiency (`INSUFFICIENT_DATA` → structured refusal, no risk level). (3) Extrapolation tiers/OOD in `Summary`, jitter widens with distance, opt-in beyond 2× observed. (4) Remove `Level:0.95` heuristic label. (5) Held-out staircase harness in `testdata/twin/` (≥3 shapes, ≥30 points, fit-low/predict-high, pre-registered MAPE/coverage/Brier thresholds). (6) Multi-point fit from stages vs single-point comparison.

**P1:** bootstrap percentile uncertainty (replace fixed 5%/15%); backtest OK requires n≥5; zero-value → `INSUFFICIENT_DATA`; CLI rejects same-hash/load-mismatch; fit error-vs-ρ from stages; make resource degradation real or remove claim.

**P2:** dashboard/CLI show OOD ratio + `BacktestStatus` (incl. NOT_RUN) next to every prediction; fix "confidence intervals" copy.

## 6. Verdict

Machinery honest in places (`NOT_RUN`, `MODEL_ESTIMATE` labels) but **accuracy is unmeasured**. No capacity number from either forecast should be quoted externally until C1 is resolved and harness (5) passes.

## Resolution update — Phase B (2026-12-08, verified)

- **C1 unified:** `report/breaking.go` now anchors exactly like the twin (`queueScale=p50/ln2`, `u0=1-queueScale/p99`; curve `queueScale/(1-rho)`). Synthetic point: twin 1,564 rps vs breaking crash ≈1,548 rps (was ~19,300). Gate: `TestForecastAnchorsLikeTwin`; battery floor updated to the unified model. `report`+`twin`+`baseline`+`dashboard` PASS.
- **C2 gated:** `Simulate` refuses models with `Capacity.Status=INSUFFICIENT_DATA` or `ConfidenceV2.Sufficient=false` with an explicit insufficient-data error. Tests: `simulate_gate_test.go` (refuse-capacity, refuse-confidence, sufficient-control). Known remaining gap: browserload-constructed models (no Capacity/ConfidenceV2) still simulate — flagged in roadmap.
- **C3 label fixed:** heuristic sustainable interval no longer claims `Level: 0.95`; method states it is not a calibrated confidence interval until harness (5) measures coverage.

## Held-out harness v1 (2026-12-08, synthetic ground truth)

`internal/twin/heldout_harness_test.go` fits on the lowest stage of an
analytically generated M/M/1 system (mu=1000 req/s, exponential sojourn
percentiles computed independently of twin formulas) and predicts held-out
higher stages. Measured characterization (pinned by test):

| Fit point | Fitted capacity | True mu | Ratio | Held-out p99 error |
|---|---:|---:|---:|---:|
| lambda=400 | 503.8 rps | 1000 | **0.504** | @700: **814%**, @850: 357%, @950: 52% |
| lambda=850 | 1052.4 rps | 1000 | **1.052** | @950: 35% |

Root cause quantified: under exact exponential percentiles rawRef is
1−1/ln100 ≈ 0.783 at ANY load, so single-point capacity ≈ 1.28×observed
rps regardless of true mu. The estimator is only accurate when fitted
near saturation. **No external accuracy claim is supported** — real
staged reports (multiple systems/shapes) plus the multi-point fit (using
staircase stages the way `breaking.go` already parses them) remain the
required next step before any capacity number is quoted.

## Multi-point fit (2026-12-08, verified on harness)

`twin.FitStaged` (wired into CLI `simulate fit` and dashboard twin fit)
uses staircase stages via `report.StagePoints`: per-stage service-rate
estimates `mu_i = lambda_i + ln2/p50_i` (M/M/1), capacity = median(mu_i),
baseline from the highest usable stage, crash/unknown stages excluded,
single-point `Fit` fallback when <2 usable stages. Harness result on the
same analytic ground truth: **capacity ratio 1.000** (vs 0.504
single-point@400) and **p99@950 error 2%** (vs 814% headline single-point
error @700).

**Empirical run (2026-12-08, real measured stages):** bounded-pool HTTP
server (4 workers × 20ms sleep, theoretical mu=200 rps) under
`sift run --find-limit`: stages saturated at ~170–174 rps with p50
60→117→238ms (10/20/40 users), crash at 80 users (accept-backlog
collapse, excluded from fit). `simulate fit` (staged) recovered
**capacity 179.5 rps [174.7, 180.9]** — within ~5% of achieved saturation.
The run also exposed (and fixed) a staged-path bug: crash-inflated
aggregate RPS (7554) broke the capacity-assessment interval and silently
forced single-point fallback; observed-RPS now comes from the top usable
stage and the fallback no longer inherits staged assumptions via the
shared ModelInfo pointer.

**Empirical run #2 (2026-12-08, second shape + guardproxy fix):** bounded-pool
HTTP server (2 workers × 50ms sleep, theoretical mu=40 rps) under
`sift run --steps 5,10,20,40,80 --step-duration 4`: every stage saturated at
~39 rps with p50 105→256→512→1023→2048ms; the 80-user stage is a measured
latency crash (0% errors), excluded from the fit. Staged fit recovered
**capacity 41.0 rps [39.7, 45.6]** (2.6% above theoretical 40; interval
contains it), sustainable 37.7 rps [35.0, 41.0]. The first attempt at this
run stopped at the 80-user stage with 130,111 guard-proxy 5xx in 4s against
a curl-healthy server: root cause was the guard proxy's conservative
64-socket default (`defaultMaxConn`) sitting under the engine transport's
256-connection budget, so the tool measured its own safety proxy. Fixed by
plumbing the transport budget into the guard
(`guardproxy.WrapTransportWithMaxConns`, engine `newTransportWithControl`);
the rerun above is post-fix (0 errors, all five stages usable as
measurements). Caveat stands: two local synthetic bounded-pool shapes
(4×20ms/mu=200, 2×50ms/mu=40) are not multi-system validation; no external
accuracy claim is supported yet.

## Capacity range coverage (2026-12-10, measured)

The multi-point capacity range had never been coverage-checked. The new
`TestStagedCapacityIntervalCoverage` generates the analytic M/M/1 staircase
(mu=1000, stages at 300/500/700/850 rps) with independent per-second
multiplicative noise on the measured percentiles, and counts how often the
reported `[CapacityLowRPS, CapacityHighRPS]` contains mu (200 trials per noise
level):

| Stage p50 noise | Coverage, bare range (before) | Coverage, extended range (now) | Mean width (now) |
|---|---:|---:|---:|
| 2% | 0.5% | 92.0% | 0.9% of mu |
| 5% | 0.5% | 92.0% | 2.3% of mu |
| 10% | 0.5% | 91.5% | 4.5% of mu |

Two defects were found and fixed:

- **The stage p50 was the stage's worst second, not its central value.** The
  maximum is biased upward by noise, which biases the implied service rate
  low. It is the right number for crash verdicts, not for capacity:
  `StagePoint` now also carries `p50_median_ms` and the staged fit uses it.
  The exact analytic harness is unchanged (median == max without noise).
- **The range was the bare spread of the stage estimates.** It is now extended
  by the asymptotic standard error of the median (`1.253*sd/sqrt(n)`, z=1.96).

Honest status: about 92% empirical coverage on synthetic ground truth - not a
calibrated 95% interval - and still no multi-system real-world validation. The
bare spread must never be presented as a confidence interval.

## Resolution update — evidence gates and extrapolation (2026-12-11, verified)

- **Backtest verdicts are strict now.** `ValidationStatus` returns OK only with
  at least 5 paired samples, an available MAPE and no drift. All-zero actuals
  leave MAPE unknowable and are INSUFFICIENT_DATA (they used to read OK because
  the MAPE was simply 0), a zero-value comparison is not OK, and one metric over
  40% error is already a warning (it used to take two). Each rule is pinned by
  a test, and the previously pinned weak expectations were deliberately
  updated.
- **Extrapolation is labeled.** Every simulation reports `extrapolation_ratio`
  (offered load / fitted load), a tier (`interpolated` at or below 1x,
  `extrapolated` up to 2x, `out-of-distribution` beyond), widens its per-draw
  jitter with distance (capped 4x) and adds a warning note when OOD; the CLI
  prints the tier. Beyond 2x the M/M/1 shape is an assumption, not a fit — this
  is a label, not a calibrated error model.
- **The capacity range uses a small-sample quantile.** The median's standard
  error is itself estimated from a handful of stages, so the normal 1.96
  under-covers. With the Student-t quantile (3.182 at 4 stages) the measured
  coverage on the analytic harness is 98.5% (was 92.0/92.0/91.5%) with mean
  width 1.3/3.3/6.6% of mu at 2/5/10% stage noise - still inside the 8% width
  bound and now conservative rather than optimistic. It remains an
  approximate interval, not a calibrated 95% one.
- **Resource hints are real.** The `resource-degradation` preset used to set a
  hint map nothing read. Degraded CPU/memory now scale effective capacity
  (x0.8/x0.9) and elevated/high network latency inflates the baseline
  (x1.2/x1.5); the result notes state that these are assumptions, not
  measurements.

## Empirical run #3 — a real Node/V8 server (2026-12-11, measured)

The first staged run on a real runtime rather than a purpose-built bounded
pool: a Node.js HTTP server (one event loop, CPU-bound handler), driven with
`sift run --steps ... --step-duration 4`. The run exposed a sampler bug: the
per-second ticker raced the run end, the last held second was missing, and the
staged fit silently fell back to single-point. Fixed (the elapsed time now
decides the final complete second; snapshot is ordered by second), and the
numbers below are post-fix.

Two staircases on the same server:

| Staircase | Staged capacity | Independent reference | Ratio |
|---|---:|---:|---:|
| low load: 1,2,4,8 users | 4189 rps | 1-user keep-alive round trip 2658 rps (a lower bound: it includes client overhead) | 1.58x |
| saturating: 8,16,32,64 users | 3366 rps [3203, 3575] | achieved saturation throughput 3260.75 rps | **+3.2%**, interval contains it |

Reading: the estimator is biased high when the stages never approach
saturation (the documented limitation, now quantified on a real server), and
within ~3% once they do. The 1-user reference sits below the saturating fit
because one outstanding request pays per-request client overhead and the event
loop batches better under load; it is a lower bound, not ground truth.

Honest status: one more local shape on a real runtime, still a synthetic
workload on one machine. It does not establish multi-system accuracy.

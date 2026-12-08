# SIFT — Engineering Roadmap (from 2026-12-08 autonomous audit)

> **Ledger state:** Audit phase ✅ complete (6 divisions; Performance+QA executed by coordinator after agent usage limits). Fix phase in progress. No code was changed during audit except docs listed in CHANGELOG.

## Completed

- [x] Full repo audit: ARCHITECTURE_AUDIT · PERFORMANCE_AUDIT · SECURITY_AUDIT · DIGITAL_TWIN_VALIDATION · EVIDENCE_VERIFICATION · QA_REPORT · COMPETITIVE_ANALYSIS
- [x] Baseline: `go vet` clean; 62 pkgs ok parallel, all sequential reruns pass (bind-flake class documented)
- [x] P1 scoring root cause identified exactly (`pentest.go:333`, `scoring.go:73-86`)

## Phase A — P1 fixes (this session, test-verified)

- [x] `pentestScore`: integer truncation → rounding (parity-preserving at coverage=100); regression tests (`pentest_score_rounding_test.go`, full `dashboard`+`report` PASS)
- [x] `bench-compare.sh`: fix Gatling/Locust `http://` scheme bugs + stale version; `bash -n` clean
- [x] CHANGELOG entry with evidence

## Phase B — P1/P2 hardening (next, each with acceptance test)

1. [x] **urlcheck SSRF (P2):** dial-time resolved-IP guard (`ssrfSafeDialContext`), redirects covered. Verified: loopback target sees 0 requests, metadata/localhost refused; full urlcheck suite PASS.
2. [x] **Evidence defaults (P1-A/B):** `attest.VerifyStrict` (fail-closed), standalone python fails UNPINNED by default, `VerifyBundlePinned` refuses TOFU, `Status.Pinned`/`"pinned"` JSON. Verified: strict + python + pinned tests PASS, prior parity intact.
3. [x] **Twin unification (C1):** breaking anchored identically to twin (`p50/ln2`). Verified: synthetic crash ≈1,548 vs twin 1,564 rps (<1.2×); `TestForecastAnchorsLikeTwin`.
4. [x] **Simulate gating (C2) + C3 label:** insufficient capacity/confidence refused; heuristic interval no longer claims 0.95. Verified: `simulate_gate_test.go`. Remaining gap: browserload-built models lack Capacity/ConfidenceV2 — construct explicit insufficient markers next.
5. [x] **Bench harness rewrite:** fresh server/rep, cooldown, median-of-reps, native parsers, manifest. Verified vs k6 end-to-end (rep spread <1%, docs/BENCHMARKS.md). wrk2/Gatling/Locust legs implemented but unverified (binaries absent) — re-verify when installed.

## Phase C — Structural (ARCHITECTURE_AUDIT P0→P2)

- P0: golden vectors per canonicalizer; proto round-trip completeness CI test; `api` internal-type leak fix; import-DAG ratchet; README 67× corruption repair; COVERAGE regen.
- P1: `internal/contracts`; `internal/trustkernel`; `app` services (single pentest/scan orchestration); Finding adapters.
- P2: split god packages (`cmd/sift`, `dashboard`, `scanner` root); control-plane decision (wire `store` or experimental); rename `internal/pentest`→`attackgraph`.

## Phase D — Validation data

- Held-out twin harness (`testdata/twin/`, fit-low/predict-high, pre-registered thresholds).
- RFC6962 external test vectors in CI.
- Owner-authorized HTTPS load test on own infrastructure to close historical P0. **Blocker: authorized target required from project owner.**

## Blockers / owner decisions needed

1. Authorized HTTPS test endpoint (owner infra only) — external public testing is out of scope by policy.
2. Control-plane fate: wire `store/tenant/rbac/oidc` into dashboard auth, or mark experimental (Phase C/P2).
3. Push/release: no push performed this session; owner approval required.

## Session ledger

- Completed: audits + 7 artifacts; Phase A fixes; Phase B items 1–5; Phase C P0: proto completeness (W4), api leak (W3), golden-vector rigs incl. RFC6962 external vectors (W7/P2-F), import-DAG ratchet, README corruption repair (W10); Phase C P1 partial: trustkernel + bounty/translog migration, Finding adapters phase 1 (W2); security leftovers P1 (score floor+label+coherence), P3 (CVE relabel), P5 (permission scoping), P6 (history redaction), P7 (SIFT_ALLOW log), P8 (dashboard verifier wiring); P2-E pinned; COVERAGE regen (78.1%); twin held-out harness v1 (synthetic ground truth, bias quantified)
- In progress: none this session — remaining by design/decision: app pentest/scan services + god-package splits (W6/W1, multi-session refactors), contracts extraction with caller migration, real staged-report twin validation (multi-point fit shipped; empirical reports still needed), store/postgres integration tests, P2-C/P2-D/P2-G evidence items (migration/feature decisions), owner-blocked HTTPS P0 + push/release approval
- Blocked: historical-P0 public HTTPS repro (needs authorized target); bench cross-tool numbers (needs harness Phase B.5)
- Failed verification: none suppressed — parallel flakes documented with sequential evidence

# SIFT — QA Report

> **Status:** Coordinator-executed (QA agent hit usage limit) · 2026-12-08 · `main@f737f1d` + audit docs
> **Method:** `go vet ./...`, full `go test ./... -count=1` (parallel, default `-p`), then sequential rerun of every failing package. Raw log retained in session temp (`sift-fulltest.log`).

## 1. Baseline results

| Run | Result |
|---|---|
| `go vet ./...` | ✅ exit 0, no output |
| `go test ./...` (parallel) | **62 packages ok, 11 FAIL** — see §2 |
| Sequential rerun of all 11 FAIL packages | ✅ **10/11 PASS immediately**; `internal/audit360` flaked once, PASS on rerun (18.1s) |
| `go test ./internal/engine/` alone | ok 9.0–9.2s |
| `go test ./internal/scanner/...` | all 11 subpackages PASS |
| `go test ./internal/twin/...` | PASS 79.2% cover (accuracy unmeasured — DIGITAL_TWIN_VALIDATION.md) |
| `go test` evidence/translog/attest/cert subsets | all PASS, Python verifier parity genuinely ran (no skip) |

Full parallel run wall characteristics: `internal/urlcheck` 54.3s is the slowest package; total suite dominated by loopback servers.

## 2. Parallel-run failures = resource flakes (root cause)

55 occurrences of `can't assign requested address` in parallel log. Failing packages: `api`, `cmd/sift`, `cmd/sift-worker`, `examples/demo_store`, `internal/audit360`, `internal/authz`, `internal/demostore`, `internal/dist/coordinator`, `internal/engine`, `internal/github`, `internal/guardproxy`.

All create loopback listeners (`127.0.0.1:0`). Under packages-parallel execution on macOS, ephemeral port/TIME_WAIT pressure makes `listen tcp 127.0.0.1:0: bind: can't assign requested address` — tests fail at setup, not assertions. Sequential (`-p 1` equivalent) reruns pass. **This is the same contamination class as the historical P1 benchmark issue: parallel QA activity.**

One genuine flake remains: `internal/audit360` failed once sequentially under prior load, passed twice after. Track as flaky-under-load; needs `-count=10` stress + bind-retry hardening decision.

Also observed in parallel log: `TestRunIterationWithoutCOIsUnchanged` latency assert (27.5ms vs <25ms) — load-sensitive threshold, same class.

## 3. Coverage / test inventory

- 801 Go files, 450 test files, 75 packages; only `internal/store` + `examples/perfect_demo_site` have zero tests.
- Test-dense: `dashboard` (61 test files, test LOC > impl LOC), `engine` (48).
- Thin: `internal/store` interface (0 tests — conformance suite needed, ARCHITECTURE_AUDIT W8); `internal/postgres` store 19.4% package-local cover.
- `docs/COVERAGE.md` numbers stale (memstore listed 0%, measured 100%) — regenerate.

## 4. CI gates present

`.github/workflows`: `ci.yml` (build/vet/test + benchstat gate with 10µs noise floor), `codeql.yml`, `security.yml` (gosec ratchet + gitleaks), `docker.yml`, `proto-check.yml`, `release.yml`. `Makefile`: `verify` = build+vet+gofmt+tests+linux build+gosec. This session did not run CI remotely (no push authorized).

## 5. Verified defects carried from division audits

| # | Defect | Status |
|---|---|---|
| P1 | Risk-score truncation/info-loss (`0/100·F·HIGH RISK`) | 🔴 Fixing this session: rounding; parity-preserving (see SECURITY_AUDIT §2) |
| P2 | `urlcheck` blind SSRF | 🔴 Open — fix designed, needs DialControl integration + tests (next phase) |
| P1 | `bench-compare.sh` parsing/scheme/cooldown flaws | 🔴 Open — scheme fixes this session; full rewrite next |
| HIGH | Twin vs breaking forecast >10× disagreement | 🔴 Open — unify model (DIGITAL_TWIN_VALIDATION C1) |
| P1 | Evidence library fail-open default; TOFU "verified" | 🔴 Open — VerifyStrict + TOFU label (EVIDENCE_VERIFICATION) |
| — | Parallel-suite bind flakes (11 pkgs) | 🟡 Operational: run `-p 1` locally; CI should note macOS loopback limits |

## 6. Acceptance criteria for fix phase

Every code change ships with: targeted package test PASS (sequential), `go vet` clean, and no new parallel-only regressions beyond the known bind-flake class. Claims without rerun evidence are marked unverified.

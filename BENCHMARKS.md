# SIFT — Benchmarks (root index)

> Canonical measured numbers live in [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md). This file is the audit trail required by the 2026-12-08 mission.

## Current state (verified 2026-12-08)

- `docs/BENCHMARKS.md`: loopback-only v0.19.0 runs (demo-store `/health`), honest methodology, exact repro commands. **No cross-tool claim is made there. ✅**
- `scripts/bench.sh`: SIFT-only sweep, sound fresh-report-per-level design.
- `scripts/bench-compare.sh`: **rewritten 2026-12-08** — fresh server per rep, cooldowns, median-of-reps, native parsers (Sift JSON, k6 summary-export), run manifest. Verified vs k6 and wrk on this machine (see `docs/BENCHMARKS.md`: Sift 104,294 / k6 97,794 / wrk 125,902 median req/s across runs, loopback trivial endpoint — smoke evidence, not superiority claims). Locust leg verified (CSV parser confirmed); Gatling leg implemented but unverified (no installable binary obtained). Evening re-runs showed Go-client degradation on this loaded host (documented there); re-measure on a quiet host before quoting comparatively.
- CI benchstat gate (>10µs noise floor, `c208070`): ✅ present.

## Rules until harness rewrite

1. Quote only `docs/BENCHMARKS.md` rows, with loopback qualifier.
2. Never quote `bench-compare.sh` output.
3. Any future cross-tool number requires: fresh server per tool, cooldown, median-of-≥3, native per-tool parsing, raw artifacts committed, hardware/commit recorded.

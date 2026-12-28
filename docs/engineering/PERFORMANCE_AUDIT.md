# SIFT — Performance Audit

> **Status:** Coordinator audit (Performance agent hit usage limit; role executed sequentially per mission §2) · 2026-12-08
> **Evidence:** `go test ./internal/engine/ -count=1` **ok 9.0s/9.2s** · `go test ./internal/http3/...` **ok 5.6s** · parallel full-suite engine FAIL = bind exhaustion (see QA_REPORT), sequential PASS.

## 1. Transport / connection management (P0 investigation)

**Verdict: current `main` transport sizing is correct; historical P0 HTTPS timeout is NOT reproducible in local tests. No evidence it still exists; also no evidence about the original public endpoint (external testing without authorization is out of scope).**

| Aspect | Code | Assessment |
|---|---|---|
| Pool sizing | `engine/client.go:349-363` `newTransportWithControl`: `MaxConnsPerHost = clamp(users,256,100_000)`, `MaxIdleConnsPerHost=same`, `MaxIdleConns=4×` | ✅ Correct; base default `MaxIdleConnsPerHost=1` (`:125`) always overridden here |
| Prewarm | `engine.go:379-382` per-client `MaxConnsPerHost=1` | ✅ Intentional: one conn per prewarmed client, separate transport each |
| TLS | `client.go:130-137`: MinVersion TLS1.2, session cache, `TLSHandshakeTimeout 10s`, dial 10s | ✅ Reasonable; 10s handshake fixed (profile timeout does not extend it — note only) |
| HTTP/2 | `ForceAttemptHTTP2=true` (`:123`); uTLS fingerprint pins h1 (`:161-162`, documented trade-off) | ✅ Documented |
| Timeouts | `http.Client.Timeout = profile.Timeout` (`engine.go:291`), per-step timeout (`stepflow.go:139`), run ctx timeout (`engine.go:439`), per-request ctx (`:928`) | ✅ Propagation present |
| Guard proxy | Controlled paths via loopback guardproxy CONNECT (`client.go:139-152,211-285`) | ✅ Every request re-authorized; added latency is the safety cost |
| Protocols | HTTP/WS (`ws_client.go`), gRPC (`grpc_client.go`), HTTP/3 (`internal/http3`, QUIC socket release fixed in `b0e5d7d`), TCP raw | ✅ Present, tests pass sequentially |

Connection-reuse risk today is **operational, not code**: under `go test ./... -p` (parallel packages) loopback bind exhaustion (`can't assign requested address`, 55 occurrences) fails engine/guardproxy/github tests. Sequential runs pass. Distinguish: OS ephemeral-port/TIME_WAIT pressure from implementation defects — here it is test-parallelism pressure.

## 2. Scheduling / stats

Pacing via token bucket; closed-loop ≤ hardware (BENCHMARKS A: 300 rps → 330 achieved). Open-loop gap honestly reported (C: 745/1000 with 50 users = user-count ceiling). Saturation (B: 5000 offered → collapse) correctly reported CRITICAL with error breakdown. Latency percentiles from `metrics.Telemetry`; no fabrication found in bench path.

## 3. Benchmark integrity (P1) 🔴

`docs/BENCHMARKS.md` itself is honest: loopback-only, same-machine, no cross-tool claims, exact repro commands. **But `scripts/bench-compare.sh` is not trustworthy:**

1. **Crude grep parsing** (`:85-86`): reqs/errors extracted by regex from free-text output — format differs per tool (k6/locust JSON/text), silently yields 0/wrong numbers.
2. **No cooldown / fresh server per tool**: sequential runs against one long-lived demo server — thermal + server-state contamination (the exact historical P1).
3. **No repetitions/median**: single sample per tool, no variance.
4. **Scheme bugs**: Gatling `baseUrl("$DEMO_ADDR")` and Locust `host="$DEMO_ADDR"` lack `http://` (`:163,185`) — those legs cannot work as written.
5. **Stale version**: builds `0.18.1` (`:43`) while VERSION=0.19.0; `BIN=bin/Sift` capital-S path fragility.
6. wrk fallback silently substitutes wrk for wrk2 (different rate model).

`scripts/bench.sh` (SIFT-only sweep) is sounder (fresh report per level) but has no cross-tool use.

**Fix plan:** rewrite harness — fresh server per tool, ≥2s cooldown, 3 reps median, per-tool native parsers (k6 JSON summary, locust stats CSV), pin/record hardware+Go version+commit, publish raw outputs. Until then: **no SIFT-vs-k6/etc claim is verified.**

**Resolution (2026-12-08):** harness rewritten per fix plan and verified end-to-end vs k6 (fresh server/rep, cooldown, median, native parsers, manifest) — see `docs/BENCHMARKS.md` smoke numbers. Live debugging found three further traps, all fixed: Sift `--duration` rejects `3s` suffixes; k6 summary-export inverts Rate passes/fails (use `value`); Sift counts non-2xx as errors while k6 doesn't (default target is now `/health`). wrk2/Gatling/Locust legs remain unverified (binaries absent on the audit machine).

## 4. Competitor position (verified-only)

| Tool class | SIFT status |
|---|---|
| k6/JMeter/Locust/Gatling/Vegeta throughput | ❌ Unverified — no controlled cross-tool run exists |
| HTTP/WS/gRPC/TCP/UDP/H3 coverage | ✅ Verified present (sequential tests pass) |
| CI regression gate (benchstat, >10µs floor per `c208070`) | ✅ Verified in CI config/history |

## 4b. Micro-optimization measurements (2026-12-08)

Baseline (`-benchmem`, this host): `ExtractJSONPath` 1150ns/28allocs,
`RenderWithPlaceholder` 122ns, `RenderNoPlaceholder` 5.7ns/0alloc,
`HistogramAdd` 9.2ns/0alloc, `StepStatsRecord` 21ns/0alloc. Two
alternative JSON-path implementations were measured and **rejected**:
RawMessage level-descent (1611ns/29allocs) and streaming token walk
(2737ns/80allocs) both lose to the single generic decode on typical
small bodies; a split-path cache was within noise (1135 vs 1150ns).
The generic decode + scalar fast path stands. Per-request context
allocation was already avoided upstream (`engine.go` httpExchange
fast path), and QUIC socket release already landed (`b0e5d7d`). The
remaining gap to wrk-class C tools (~20% in loopback smoke) is
Go-stdlib + guardproxy-CONNECT overhead per new connection, amortized
by pooling — Sift already edges out k6 (the reference Go tool) in the
recorded smoke runs. No further micro-optimization is justified by
measurement at this time.

## 5. Remaining P0/P1 actions

1. Owner-authorized HTTPS endpoint test (own infrastructure only) to close historical P0 with evidence — **blocker: needs authorized target**, not done here.
2. Rewrite `bench-compare.sh` per §3; fix scheme bugs immediately (shipped in this session's fix phase).
3. Run full-suite sequentially (`-p 1`) in CI docs to avoid bind-exhaustion flakes; investigate audit360 flake under load.

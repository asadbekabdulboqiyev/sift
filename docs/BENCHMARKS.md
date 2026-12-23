# Benchmarks

Measured numbers for Sift's load engine, with the methodology stated plainly
so nobody mistakes a loopback run for a lab result.

## What this is — and is not

- **Loopback only.** Client and target ran on the same machine (an Apple
  silicon laptop, macOS), so results measure Sift's client overhead plus the
  demo server sharing one CPU. They say nothing about over-the-network
  performance.
- **Not independent.** Loopback cross-tool smokes (k6/wrk/Locust) are
  recorded below with their methodology; they are client-overhead
  comparisons on a shared CPU, not independent lab results. These numbers
  exist to catch regressions and to make capability claims checkable, not
  to win a shootout.
- Reproduce any row with the exact command shown; `sift run` writes a full
  JSON report you can re-derive the statistics from.

## 2026-12-08 — v0.19.0, demo-store target (`http://127.0.0.1:8090/health`)

| Run | Mode | Offered load | Achieved | Errors | p50 | p99 | Verdict |
|---|---|---|---|---|---|---|---|
| A | closed-loop, `--rps 300 --users 30` | 300 req/s paced, 10s | **330 req/s** (3.3k req) | 0.00% | 1.14 ms | 9.67 ms | HEALTHY |
| C | open-loop, `--target-rps 1000 --users 50` | 1000 req/s target, 10s | **745 req/s** (7.4k req) | 0.00% | 0.87 ms | 10.12 ms | HEALTHY |
| B | open-loop, `--target-rps 5000 --users 100` | 5000 req/s target, 10s | 3.7k attempts/s (37.3k req) | 94.97% | — | — (max 2.84 s) | CRITICAL |

Commands:

```bash
sift demo-store -addr 127.0.0.1:8090 &
sift run --url http://127.0.0.1:8090/health --duration 10 --rps 300 --users 30 --allow-private
sift run --url http://127.0.0.1:8090/health --duration 10 --target-rps 1000 --users 50 --allow-private
sift run --url http://127.0.0.1:8090/health --duration 10 --target-rps 5000 --users 100 --allow-private
```

## 2026-12-22 - 1-hour soak with live profiles (roadmap 6.1)

`bin/Sift run --url http://127.0.0.1:8894/health --users 200 --duration 3600
--profile soak --pprof 127.0.0.1:6062`, demo server on loopback, macOS arm64.

| | 20 minutes | **1 hour** |
|---|---|---|
| Requests | 155.1 million | **441.4 million** |
| Throughput | 129.3k req/s | 122.6k req/s |
| Errors | 0 (0.00%) | **0 (0.00%)** |
| Live heap at the end | 7.7 MB | **9.2 MB** |
| Goroutines at the end | 212 | 212 |
| RSS, last ten samples | within 3 MB | **77.2-77.3 MB** |

The heap and goroutine profiles (taken from the live process through the new
`--pprof` endpoint), the CLI reports and the summaries are committed under
`docs/proofs/soak-20261222/`. RSS is flat and the live heap does not grow with
request count.

## 2026-12-23 - separated Docker harness (target and runner in their own containers)

The reproducible harness was finally exercised on a real Docker daemon
(Docker Desktop, macOS arm64). Target and load generator run in separate
containers with separate budgets, so the two cannot starve each other:

```bash
DURATION=30 USERS=50 docker compose -f deploy/docker-compose.bench.yml \
  up --abort-on-container-exit --exit-code-from runner runner
```

Target: `examples/demo_server.go` on `/health` (2 CPU, 1 GB). Runner: `sift run`
(2 CPU, 1 GB). Result: **6.6M requests, 0 errors, 219.1k req/s, p50 197 µs,
p95 513 µs, p99 703 µs, max 6.15 ms** (HEALTHY). The raw report is written to
`deploy/reports/` on the host.

Honest notes: these are single-run numbers on one laptop with a desktop Docker
VM, so they are machine- and daemon-dependent - the point of the run is that
the harness works end to end and the runner is no longer blocked by the
authorization gate on its own bridge network (`--allow-private`, which the
compose file now passes). The loopback table in the README remains the
cross-tool comparison; this run says nothing about over-the-network load.

## Reading the results honestly

- **Pacing accuracy (A):** the paced mode held its 300 req/s cap (330
  achieved including ramp-up) with zero errors and sub-10ms p99 against a
  trivial in-process health endpoint. That is the regime closed-loop pacing
  is designed for.
- **Open-loop attainment gap (C):** with 50 users the engine sustained
  745 of the 1000 req/s target with zero errors. The gap is a user-count /
  per-connection ceiling on this machine, not dropped load: open-loop mode
  reports what was actually sent, never a padded number.
- **Saturation point (B):** at a 5000 req/s offer the co-located demo store
  collapsed (85% connection errors, then 5xx). On a shared laptop loopback
  this measures the *server* as much as the client — Sift correctly reports
  CRITICAL with the failure breakdown instead of smoothing it over. Use
  `--find-limit` to locate a target's breaking point systematically.

## Cross-tool smoke comparison — 2026-12-08 (rewritten harness)

`scripts/bench-compare.sh` was rewritten for measurement integrity
(fresh demo server per repetition, 2s cooldowns, median of reps, native
per-tool parsers, run manifest). First verified run, same machine:

- Manifest: `Darwin 27.2.0 arm64`, `go1.26.11`, Sift `0.19.0`, commit
  `f9332d9` (+ subsequent uncommitted audit changes), 20 users, 3s runs,
  2 reps, target `http://127.0.0.1:8899/health` (trivial 200 endpoint;
  client and server share one CPU — loopback smoke, not a lab result).

| Tool | Median req/s | Errors (last rep) | Reps |
|---|---|---|---|
| Sift | 104,294 | 0 | 104,539 / 105,103 req/s raw |
| k6 | 97,794 | 0 | 97,458 / 98,130 req/s |

Reading honestly: on a trivial loopback endpoint both clients are
bounded by the shared CPU/server, and these two numbers say nothing
about over-the-network behaviour or superiority. They prove the harness
parses both tools natively and reproducibly (rep spread <1%). Two parser
traps found live and fixed: k6 `--summary-export` inverts Rate
passes/fails (the reliable field is `value`), and Sift's `--duration`
takes bare integer seconds.

**wrk leg verified 2026-12-08** (wrk 4.2.0 via Homebrew, same harness):
median 125,902 req/s, 0 errors (reps 167,913 / 83,891 — high variance on
this loaded host). **Locust leg verified 2026-12-08** (locust 2.48.0,
CSV Aggregated-row parser confirmed against raw CSV: 9,376 reqs, 0
failures in a 3s/20-user smoke; Python client ceiling dominates).
Gatling leg remains **unverified** (no installable binary obtained on
this host: no Homebrew formula; Maven/GitHub bundle URLs 404).

**Environmental caveat (2026-12-08 evening):** later harness runs the
same day showed the Go clients (Sift, k6) collapsing to ~250–4,200 req/s
with ~100% connection errors while wrk and a python client against the
identical server stayed clean (python burst: 200/200 in 0.03s). The same
Sift code had measured 104k req/s hours earlier, and the engine test
suite passes unaffected, so this is recorded as host-environment
degradation (suspected endpoint-security filtering of rebuilt binaries
and/or accumulated loopback port pressure after a day of loopback
testing), not a Sift regression. Re-run on a quiet host before quoting
any of these numbers comparatively.

## 100-user re-check + guard keep-alive fix — 2026-12-08 (later)

The evening caveat above was half-wrong, and the correction matters: the
Sift-side collapse reproduced deterministically at 100 users (median
272 req/s, 100% connection errors) while k6/wrk stayed clean on the same
fresh servers. Root cause was in Sift, not the host: the authorization
guard proxy forwarded each plain-HTTP request on brand-new TCP
connections in both directions (it answered `Connection: close` after
every response), so a closed-loop run churned two ephemeral ports per
request until the loopback port space itself became the ceiling. k6/wrk
reuse sockets; Sift-through-the-guard did not.

Fix: the guard now holds one upstream socket per client connection and
reuses it while requests keep targeting the authority that socket was
authorized and dialed for (any authority change re-authorizes and
redials; reuse never re-resolves DNS). Post-fix, same harness, same
settings (100 users, 5s, 3 reps, fresh demo server per rep, median):

| Tool | Median req/s | Errors |
|---|---|---|
| Sift | 32,378 | 0 |
| k6 | 93,764 | 0 |
| wrk2 | 193,806 | 0 |
| Locust | 3,911 | 0 |

Reading honestly (this run predates the direct-transport fix below,
which superseded it): on a trivial loopback endpoint Sift sat ~2.9×
behind k6 and ~6× behind wrk2 (both median-of-3, host load above core
count during the runs), and ~8× ahead of Locust. The remaining gap is
the safety architecture's price — every request additionally traverses
the loopback guard hop plus full telemetry — and on any real network
(ms-scale RTT, non-trivial responses) that fixed per-request overhead
shrinks relative to the wire time. No superiority is claimed; the
claim that survives is narrower and important: Sift no longer collapses
under its own connection churn, and its numbers are now in the same
order of magnitude as the Go-based giant instead of three orders below.

## 2026-12-09 - direct controlled transport (100-user re-run)

The controlled stdlib transport no longer routes every request through the
loopback guard proxy: with no proxy in the path, the dialer's `Control`
hook runs on the destination socket itself (after the OS resolver), which is
the same post-resolution authorization check. The guard proxy remains for
uTLS CONNECT and WebSocket/browser dialers, where a proxy is structurally
required.

Same harness shape as the 100-user re-check above (demo-store `/health`,
100 users, 5s, 3 reps, shared CPU):

| Tool | Median req/s | Errors |
|---|---|---|
| Sift (direct controlled transport) | 110,000 | 0 |
| Sift (guard-proxy transport, earlier same day) | 32,378 | 0 |
| k6 (earlier cross-tool run) | 93,764 | 0 |
| wrk2 (earlier cross-tool run) | 193,806 | 0 |
| Locust (earlier cross-tool run) | 3,911 | 0 |

Reps: 110.1k / 110.0k / 109.0k req/s, 0 errors each. Reading honestly: these
cross-tool rows come from different moments on a busy laptop, so only the
direction is quoted - Sift is now in k6's range (ahead here) and still behind
wrk2, and ahead of Locust. No over-the-network or lab claim is made.

## 2026-12-09 - full harness run (median of 3, fresh server per rep)

`scripts/bench-compare.sh` with `BENCH_USERS=100 BENCH_SECONDS=5 BENCH_REPS=3`,
demo-store `/health`, loopback, commit `b1e9070`:

| Tool | Median req/s | Errors |
|---|---|---|
| wrk2 | 194,155 | 0 |
| Sift | 118,487 | 0 |
| k6 | 100,014 | 0 |
| Locust | 3,917 | 0 |

Each tool ran against a fresh server with a cooldown between reps, parsed
natively (Sift JSON, k6 summary export, Locust CSV, wrk text). Read honestly:
the client and target share this machine, pacing differs by tool culture, and
this is a consumer laptop - quote direction only. Sift is ~1.6x behind wrk2 (a
minimal C client), ~18% ahead of k6, and ~30x ahead of Locust.

## 2026-12-20 - full harness run on the v2.3.0 line (median of 3, fresh server per rep)

`scripts/bench-compare.sh` with `BENCH_USERS=100 BENCH_SECONDS=5 BENCH_REPS=3`,
demo-store `/health`, loopback, Apple M2, go1.26.12, Sift
`2.3.0-sovereign-shield`, commit `9561db5` (six tools; ab has no duration
mode, so it ran a fixed 200,000 requests with keep-alive):

| Tool | Median req/s | Errors |
|---|---|---|
| wrk2 | 184,730 | 0 |
| Sift | 161,120 | 0 |
| hey | 135,959 | 0 |
| ab (ApacheBench) | 135,721 | 0 |
| k6 | 103,820 | 0 |
| Locust | 3,961 | 0 |

Same caveats as every entry here (shared machine, per-tool pacing): quote
direction only. Sift is ~15% behind wrk2 and ahead of every other tool. The
preceding run on the same machine measured 159,831 req/s, so the number is
reproducible. Go hot-path microbenchmarks from the same machine:
ShieldHotPath 65,798 ns/op (143 allocs), EngineHotPathAlloc 40,449 ns/op (78
allocs), HistogramAdd 8.64 ns/op (0 allocs), StepStatsRecord 13.08 ns/op (0
allocs), BankDLPScan 119 MB/s.

### 2026-12-20 - from the net/http ceiling to the fast path

Starting point on this machine: Sift at ~108k req/s. What was measured, in
order:

- GC tuning for load runs (kept): 116,501 req/s at GOGC=100 vs 121,757 at
  GOGC=400 vs 125,388 with GC off (median of 3, 100 users).
- One fewer read syscall per response when Content-Length is satisfied
  (kept, within run noise).
- Transport knobs (raw net/http A/B): `DisableCompression` -2.8% (rejected:
  real clients send Accept-Encoding), read/write buffer sizes and the
  HTTP/2 attempt: no change.
- `http.Client.Timeout` removal: -3% and 10 fewer allocs (rejected: it
  weakens the stalled-target protection).
- GOMAXPROCS 4/6/8: 110k / 119k / 121k - the default is best.
- Concurrency 100/200/400/800 users: ~121k plateau - per-request cost, not
  a concurrency limit.

That was the ceiling of net/http: 150k+ needs a different client. So
`internal/fastclient` was written (stdlib only): pooled keep-alive
connections, a request serialized into a reused buffer, a response header
arena and body buffer reused per worker. One exchange: **20 allocations
instead of 78, 1.46x faster** (25.9us vs 37.9us, like-for-like benchmark).
The engine uses it for bodyless plaintext requests only when no proxy
applies and no OAuth2/user-agent override is configured; everything else
stays on net/http, and both paths share the post-response bookkeeping.

Result: **108,679 -> 161,120 req/s (+48%)** on the same harness, with 0
errors, and no change to what is measured (the target still sees the same
requests).

HTTPS uses the same fast path when no TLS fingerprint is configured (a
fingerprint is a different ClientHello than crypto/tls produces, so it stays
on net/http). Like-for-like against one TLS server (GET plus full body, 2 s
bench, Apple M2): fastclient **27,625 ns/op, 18 allocs/op** vs net/http
**43,423 ns/op, 76 allocs/op** (~1.57x). The published harness number above is
the plaintext run; this TLS figure is a client-side microbenchmark, not a
harness table.

## 2026-12-12 — vpmp/v1 JavaScript verifier at scale

CPU-bound, not network-bound: no server is involved, so loopback caveats do
not apply. Fixtures are real signed bundles produced by the package's own
producer with fixed keys and records (`web/verifier/gen-scale.go`, 4 workers),
verified by `web/verifier/verify-cli.mjs`. Reproduce with:

```bash
bash scripts/verify-scale.sh            # sizes 1000 10000 100000
```

Machine: Apple silicon laptop, macOS, Node v26.7.0, Go 1.26.12. Wall time
includes ~40 ms of Node startup.

| Records | Genuine bundle | One corrupted worker root (every-leaf sweep) |
|---:|---:|---:|
| 1,000 | 0.108 s | — |
| 10,000 | 0.212 s | — |
| 100,000 | **1.262 s** | **1.820 s** |

Before the Merkle levels were shared (`8b4b07d`), the same 100,000-record
bundle took **94.77 s**, and the corrupted-root case was effectively
unbounded (O(n²): 10¹⁰ hashes at that size, i.e. hours). At 2,000 records the
old code took 1.58 s genuine / 1.95 s corrupted versus 0.11 s / 0.10 s now.

Honest notes:

- The verifier uses a pure-JavaScript SHA-256 so it runs identically in any
  browser with no dependencies. The Go verifier is faster per hash; the
  numbers above are about the JS implementation staying *usable*, not about
  beating Go.
- The 100,000-record case checks 256 sampled inclusion proofs per worker plus
  the full root recomputation; the corrupted-root case sweeps all 25,000
  leaves of the affected worker.
- These are single-run wall times on one machine. Treat them as an order of
  magnitude and a regression tripwire, not a lab result.

## Pending

- Cross-tool runs with wrk2/Gatling/Locust installed; over-the-network
  runs (separate client/server machines) with the same profiles.
- CI regression budgets: the `bench` job already fails on >10% median
  regressions against stored baselines for the ops layer.

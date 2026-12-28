# Soak with profiles - 2026-12-22

Runtime validation evidence for roadmap 6.1: two soaks at 200 users with the
`--pprof` endpoint that `Sift run` serves, so the heap and goroutine profiles
are taken from the live process instead of guessed.

## Runs

```
bin/Sift run --url http://127.0.0.1:PORT/health --users 200 --duration N \
  --profile soak --pprof 127.0.0.1:PORT --name soak-pprof
```

| | `soak-20m/` | `soak-1h/` |
|---|---|---|
| Duration | 20m0.001s (requested 1200 s) | **1h0m0.002s (requested 3600 s)** |
| Requests | 155.1 million | **441.4 million** |
| Throughput | 129.3k req/s | 122.6k req/s |
| Errors | **0 (0.00%)** | **0 (0.00%)** |
| Verdict | HEALTHY | HEALTHY |
| Latency | avg 1.55ms, p95 4.58ms, p99 8.95ms | see `report.txt` |

## Heap at the end of the run (in use)

| | `soak-20m/` | `soak-1h/` |
|---|---|---|
| Live heap | 7.7 MB | 9.2 MB |
| Largest nodes | runtime buckets 3.1 MB, dashboard JS 0.9 MB, metrics 0.65 MB | runtime buckets 2.1 MB, `fastclient.readHeader` 1.5 MB, metrics 1.3 MB |

Nothing grows with request count: an hour at 122k req/s holds a single-digit
MB live heap.

## Goroutines at the end of the run

212 in both runs: ~165 in `IO wait` (keep-alive connections), ~36 runnable,
5 in `select`, 2 in `chan receive`, 1 running. No goroutine is blocked on a
lock or on a channel that should have been closed. Details in each
`goroutine-summary.txt`.

## RSS

| | `soak-20m/` | `soak-1h/` |
|---|---|---|
| Samples | 60 | 180 |
| Median | 76.8 MB | 77.2 MB |
| Mean, first half | 74.9 MB | 79.2 MB |
| Mean, second half | 78.3 MB | 75.7 MB |
| Last ten samples | within 3 MB | 77.2-77.3 MB |

The 1-hour curve is flat (the second half is *lower* than the first, and the
last ten samples differ by ~0.1 MB). The 20-minute linear fit is positive only
because it still contains the warmup ramp.

## Files

Per run: `report.txt` (the CLI report), `heap.prof` (`go tool pprof -top
-inuse_space <binary> heap.prof`) and `goroutine-summary.txt`. The raw
goroutine dumps and the report JSON are not committed.

## What this proves and what it does not

Proves: at 200 users the generator runs for a full hour with zero errors, a
flat live heap and a flat goroutine count on this macOS arm64 host.
Does not prove: anything about a different workload mix, a slower target, or
a Linux host (the runner-side eBPF proof is separate in `docs/proofs/`).

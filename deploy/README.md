# Docker benchmark setup

`docker-compose.bench.yml` runs the demo target server and the Sift load
generator in **two separate containers** with separate CPU and memory budgets.
That removes the two biggest objections to the loopback numbers in
`docs/BENCHMARKS.md`: the runner and the target no longer compete for the same
scheduler slice, and the traffic crosses a real network hop (the compose
bridge), not just a loopback socket.

## Run it

```bash
# from the repository root
mkdir -p deploy/reports
docker compose -f deploy/docker-compose.bench.yml up

# a heavier run
USERS=200 DURATION=120 TARGET_CPUS=2 RUNNER_CPUS=2 \
  docker compose -f deploy/docker-compose.bench.yml up

# clean up
docker compose -f deploy/docker-compose.bench.yml down -v
```

The JSON and text reports are written to `deploy/reports/`.

## What the knobs mean

| Variable | Default | Purpose |
|---|---|---|
| `USERS` | 100 | Virtual users for the run |
| `DURATION` | 60 | Seconds |
| `TARGET_CPUS` | 2.0 | CPU budget of the system under test |
| `RUNNER_CPUS` | 2.0 | CPU budget of the load generator |
| `TARGET_MEM` | 1g | Memory cap for the target |
| `RUNNER_MEM` | 1g | Memory cap for the runner |
| `GO_IMAGE` | golang:1.26 | Toolchain image (the module pins 1.26.12) |
| `EXTRA_ARGS` | empty | Extra `sift run` flags, e.g. `--expect-p99-ms 200` |

## Honest reading

This isolates CPU and memory and adds a real network hop, so the numbers are
far more comparable between machines than a single-process loopback run - but
both containers still share one physical host, one kernel and one disk. Quote
results as "container-isolated, same host", never as lab or production
capacity. For capacity claims use `sift simulate` on a real report, and read
`docs/BENCHMARKS.md` for the methodology.

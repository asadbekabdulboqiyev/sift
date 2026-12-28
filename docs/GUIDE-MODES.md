# Simulation, host X-Ray and distributed mode

The capacity digital twin, host observability and the master/worker fleet.

> Moved out of the repository README on 2026-12-22 without changes to the
> content, so the README can stay a short landing page. Links were rewritten
> only to keep resolving from this location.

## Capacity Digital Twin (`simulate`)

`sift simulate` builds an evidence-based capacity model from a completed Sift run report and answers what-if questions **without touching the target service**.

![Insights — Digital Twin](images/02-insights-1.png)

### Commands
- `fit` — fit a model from a report JSON
- `run` — simulate one scenario/preset (`best`, `likely`, `worst`, or custom inputs)
- `compare` — compare presets side by side

### Examples
```bash
# Fit model from a completed run report
sift simulate fit --report reports/run.json --out reports/twin

# Run a scenario
sift simulate run --model reports/twin/twin-model.json --scenario likely --rps 500

# Compare presets
sift simulate compare --model reports/twin/twin-model.json --out reports/twin/compare
```

### Notes
- Requires usable, positive latency percentile evidence in the source report.
- Outputs are **model-based estimates with uncertainty/confidence bounds**, not guarantees.
- Optional breach-probability gates can be used for planning/CI-style decisions.

---

## Host X-Ray (`xray`)

`sift xray` provides opt-in, aggregate-only host/runtime observability to correlate external Sift signals with host evidence.

![Insights — Host X-Ray](images/02-insights-2.png)

### Commands
- `capabilities` — show available evidence sources and platform capability facts
- `collect` — sample metrics to JSONL (**requires `--allow`**)
- `report` — correlate samples with external signals and generate Markdown report

### Examples
```bash
sift xray capabilities
sift xray collect --allow --interval 2s --duration 30s --out reports/xray.jsonl
sift xray report --input reports/xray.jsonl --signals signals.json --window 5s --out reports/xray-report.md
```

### Safety/Scope Notes
- Opt-in only (`collect` refuses without `--allow`)
- cgo-free; no eBPF programs loaded; no privilege escalation requested
- Aggregate counters/runtime metrics only (no process command lines, payloads, secrets)
- Correlations are **indicators for investigation, not causal findings**

---

## Distributed Mode (Master/Worker)

Sift supports distributed load generation using a master/worker model over gRPC.

### Basic Example

```bash
# Start workers
sift worker -listen :50052 -id worker-a
sift worker -listen :50052 -id worker-b

# Start master (static fleet)
sift master -workers host-a:50052,host-b:50052 -url https://api.example.com -users 3000 -duration 60
```

### Deployment Options
- **Manual / bare metal / VMs:** run binaries directly or via systemd
- **Docker / Docker Compose:** sample compose in `deploy/docker-compose.yml`
- **Kubernetes / Helm:** assets in `deploy/charts/sift`, `deploy/crds`, `deploy/operator`
- **Fleet scripts:** `scripts/deploy-fleet.sh`, `deploy/fleet/*`

### Important
- Open required ports securely (gRPC/control/metrics as applicable)
- Use tokens/TLS and approved network policies where supported
- Tune OS limits (`nofile`, networking) for high connection counts

See `docs/DISTRIBUTED.md`, `docs/DEPLOY-REMOTE.md`, `docs/K8S.md`, and `docs/DEPLOYMENT-HARDENING.md`.

---

# Quick Start

The complete quick-start walkthrough from the repository README.

> Moved out of the repository README on 2026-12-22 without changes to the
> content, so the README can stay a short landing page. Links were rewritten
> only to keep resolving from this location.

## Quick Start

```bash
# Interactive launcher (from source repository)
./start.sh

# CLI
sift
sift run --url http://127.0.0.1:8080/health --users 100 --duration 30
sift dashboard
```

Local demo target:
```bash
# Terminal 1: demo server
go run ./examples/demo_server.go

# Terminal 2: run a test
sift run --url http://localhost:8080/health --users 200 --duration 30
```

Web dashboard mode:
```bash
sift run --url http://localhost:8080/health --users 50 --duration 60 --mode dashboard -listen 127.0.0.1:8888
# Open http://127.0.0.1:8888
```

New workflows (also available in Insights dashboard section):
```bash
# Digital twin (from a completed report)
sift simulate fit --report reports/run.json --out reports/twin
sift simulate run --model reports/twin/twin-model.json --scenario likely

# Opt-in host x-ray
sift xray capabilities
sift xray collect --allow --interval 2s --duration 30s --out reports/xray.jsonl
```

---

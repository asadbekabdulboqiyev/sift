# Sift

[![Go 1.26+](https://img.shields.io/badge/Go-1.26+-00ADD8?logo=go&logoColor=white)](https://go.dev/dl/)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey.svg)]()
[![Version](https://img.shields.io/badge/Version-1.0.2-green.svg)](https://github.com/asadbekabdulboqiyev/sift/releases/tag/v1.0.2)

**Fast, single-binary load testing + API security scanning for developers.**

Sift gives you a 10-second path from "I have an API" to real numbers: generate a scenario, run load, scan endpoints, and export CI-friendly results (JSON/SARIF). It runs locally, in Docker, and in CI with zero runtime dependencies.

> **Authorized testing only.** Use Sift only on systems you own or have explicit written permission to test.

## Why developers use Sift

- **Zero-friction onboarding:** `sift init` auto-detects OpenAPI/Swagger or project type and generates a ready-to-run `sift.yaml`.
- **Real speed:** built for high-throughput local load tests (161k+ req/s median in the same-host benchmark on Apple M2).
- **Dev + AppSec in one CLI:** load (`run`), replay, scan/pentest, and verifiable run artifacts.
- **CI-native output:** clean terminal tables, `--format json`, and `--format sarif` for GitHub Code Scanning.

## Capabilities & Current Boundaries

**What Sift Does Today (Verified):**
- Zero-config `sift init` (OpenAPI/Swagger and project auto-detection) to generate a ready-to-run scenario.
- High-throughput HTTP/WebSocket/gRPC/TCP/UDP load generation (161k+ req/s same-host loopback benchmark) with SLA gates.
- API security scanning (headers, TLS, BOLA/IDOR checks, DLP, GraphQL/SOAP and more) with copy-pasteable remediation snippets and SARIF 2.1.0 export.
- Cryptographic evidence sealing (`ss-cert`, Ed25519 / PQC), offline verification (`sift verify` and browser Trust Portal), and cryptographic regression diffing (`sift diff`).

**Current Boundaries & Honest Limitations:**
- Public external targets are intentionally capped (`<= 50 users`, `<= 100 RPS`, `<= 60s`) and require self-serve domain ownership proof (`/.well-known/sift-verify.txt` or DNS TXT). Unlimited throughput is intended for localhost/RFC1918 targets.
- Deep multi-role stateful attack chains, headless browser visual PoCs, and board-grade 6-section CISO PDF reporting are out of scope for Sift CLI and belong to **AEGIS-CORE**.
- Compliance mappings (`CBU-UZ`, `PCI-DSS`, `OWASP API Top 10`, `DORA`, `ISO 27001`) provide machine-readable technical evidence, not formal regulatory certification.
- Independent third-party cryptographic audit of `ss-cert/v7-pqc` is prepared (`docs/AUDIT-SCOPE.md`) and scheduled.

## Install (1 command)

```bash
go install github.com/asadbekabdulboqiyev/sift/cmd/sift@latest
```

> macOS note (downloaded release binaries): if Gatekeeper quarantines the binary, run `xattr -d com.apple.quarantine ./sift` once, then run it normally.

Or build from source:

```bash
git clone https://github.com/asadbekabdulboqiyev/sift.git
cd sift
go build -o sift ./cmd/sift
```

## 10-second quick start

```bash
# 1) Generate a scenario (auto-detects OpenAPI/spec/project)
sift init

# 2) Run load test
sift run -c sift.yaml
```

Example `sift init` output:

```text
Sift init
  ✓ Detected OpenAPI spec (openapi.yaml)
  ✓ Endpoints added to scenario: 12
  ✓ Wrote sift.yaml

Next:
  Run load test:     sift run -c sift.yaml
  Quick local scan:  sift scan --url http://127.0.0.1:8080
```

## Common commands

```bash
# Quick load test (no config file)
sift run --url http://127.0.0.1:8080/health --users 100 --duration 30 \
  --expect-p99-ms 200 --expect-error-rate 1

# Auto-generate a run from OpenAPI
sift run --openapi ./openapi.yaml --url https://api.example.com --users 10 --duration 15

# Security scan (SARIF for GitHub Security tab)
sift scan -target example.com -all --format sarif --sarif-out sift-scan.sarif

# Compare two certificates (regression delta)
sift diff old-cert.json new-cert.json --fail-on-regression

# Safe OpenAPI endpoint discovery (non-destructive)
sift pentest --openapi ./openapi.yaml --target https://api.example.com
```

## Ready-to-run presets

```bash
sift run -c examples/presets/api-baseline.yaml
sift run -c examples/presets/auth-jwt-hardening.yaml
sift run -c examples/presets/fintech-idempotency.yaml
```

## Offline demo (no internet)

```bash
sift demo
# or choose output file
sift demo --out demo-cert.json
```

Runs a local ephemeral target, executes a 3-second load test, performs basic security checks, prints remediation snippets, and seals an `ss-cert` you can verify offline.

## Local Dashboard (UI)

```bash
sift ui          # open local CISO console
sift dashboard   # start dashboard server
sift serve       # alias for dashboard
```

Runs locally on `127.0.0.1` and provides live run/scan monitoring, findings with remediation snippets, and certificate verification/inspection.

## GitHub Actions (SARIF)

```yaml
name: Sift Scan
on: [pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
      contents: read
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with:
          go-version: '1.26'
      - run: go install github.com/asadbekabdulboqiyev/sift/cmd/sift@latest
      - run: sift scan -target https://api.example.com -all --format sarif --sarif-out sift-scan.sarif
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: sift-scan.sarif
```

## Local speed, safe defaults

- **Local/private targets are unrestricted for DX:** `127.0.0.1`, `localhost`, RFC1918 addresses.
- **Public external targets:** Sift enforces safe open-core caps and requires self-serve domain verification before active scans.
- **Every run is reproducible:** results can be sealed and verified offline with `sift verify` / certificate tooling.

## Evidence & verification (built-in)

Sift can seal run results into signed artifacts (`ss-cert`) and verify them offline (Go CLI / Python / browser Trust Portal). This is automatic/optional for normal dev workflows — you don’t need to manage crypto to run tests.

```bash
# Verify an evidence/certificate bundle offline
sift verify ./reports/<artifact>.json
```

## Sift (open-core) vs AEGIS-CORE

| Need | Sift (Apache-2.0) | AEGIS-CORE |
|---|---|---|
| Local load testing / CI scans | ✅ Full DX | ✅ |
| SARIF/JSON reports, CLI-first workflows | ✅ | ✅ |
| Public-target open-core safety caps + self-serve verification | ✅ | ✅ (higher limits) |
| Multi-tenant RBAC / SSO / org governance | — | ✅ |
| Stateful multi-role BOLA/race suites, browser automation | — | ✅ |
| Enterprise reporting / CISO PDF & large-scale distributed ops | — | ✅ |

## Docs

- [Quick start](docs/QUICKSTART.md)
- [Operations / install options](docs/GUIDE-OPS.md#installation)
- [Benchmarks](docs/BENCHMARKS.md)
- [Overview](docs/OVERVIEW.md)
- [Compliance notes](docs/COMPLIANCE.md)

## License

Apache-2.0. See [LICENSE](LICENSE).

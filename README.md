<div align="center">

# Sift

**One binary to load-test, security-scan, and cryptographically prove your API — before CI or prod does.**

> *Note: Sift is an API load-testing, security-scanning, and cryptographic attestation CLI—unrelated to the grep alternative [svent/sift](https://github.com/svent/sift).*

[![Release](https://img.shields.io/badge/Version-1.0.3-green.svg)](https://github.com/asadbekabdulboqiyev/sift/releases/tag/v1.0.3)
[![Go](https://img.shields.io/badge/Go-1.26+-00ADD8?logo=go&logoColor=white)](https://go.dev/dl/)
[![License](https://img.shields.io/github/license/asadbekabdulboqiyev/sift)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey.svg)](https://github.com/asadbekabdulboqiyev/sift/releases/tag/v1.0.3)
[![CI](https://github.com/asadbekabdulboqiyev/sift/actions/workflows/ci.yml/badge.svg)](https://github.com/asadbekabdulboqiyev/sift/actions/workflows/ci.yml)

<p>
  <a href="#install">Install</a> •
  <a href="#quick-start">Quick Start</a> •
  <a href="#benchmarks">Benchmarks</a> •
  <a href="#security--compliance">Security &amp; Compliance</a> •
  <a href="#local-ui">Local UI</a> •
  <a href="#architecture">Architecture</a>
</p>

![Sift Terminal Demo](docs/assets/demo.gif)

![Sift Local CISO Dashboard](docs/assets/dashboard.png)

</div>

---

## Why Sift?

Most teams stitch together a load tool, an API scanner, and a reporting script. Sift gives developers one local-first CLI for the full loop: **generate a scenario, stress the target, scan it, seal the result, diff regressions, and export to CI**.

| Capability | Sift | k6 | Vegeta | OWASP ZAP / Nuclei |
|---|:---:|:---:|:---:|:---:|
| Single binary (zero runtime deps) | ✅ | ⚠️ (single binary, JS runtime model) | ✅ | ⚠️ (Nuclei single binary; ZAP needs JVM/UI stack) |
| Multi-protocol load (HTTP/gRPC/WS/TCP/UDP) | ✅ | ⚠️ (mainly HTTP/WS/gRPC) | ❌ (HTTP-focused) | ❌ |
| API security / DAST checks | ✅ | ❌ | ❌ | ✅ |
| SARIF CI export | ✅ | ❌ (not native security SARIF workflow) | ❌ | ⚠️ (Nuclei supports SARIF; ZAP workflows vary) |
| Cryptographic proof (`ss-cert`), offline verify + diff | ✅ | ❌ | ❌ | ❌ |
| Local web UI (`sift ui`) | ✅ | ❌ | ❌ | ⚠️ (ZAP has UI; Nuclei is CLI-first) |

**Best fit:** dev/CI API gates where you want speed + security hygiene + verifiable evidence in one tool.  
**Not a replacement for:** deep browser-driven DAST/manual pentest (Burp/ZAP) or large distributed load platforms (k6 Cloud/Gatling enterprise workflows).

### Open-core, honest scope
- **Sift (this repo):** local-first CLI/dashboard for load checks, lightweight security checks, signed evidence, and diff.
- **Out of scope here:** heavy autonomous pentest, AI triage/remediation, multi-tenant cloud/SaaS, enterprise SSO/RBAC orchestration. (Advanced capabilities belong in separate commercial products.)

## Install

### Pre-built binaries (recommended)

Download the latest release assets for Linux, macOS, or Windows:

- **Releases:** https://github.com/asadbekabdulboqiyev/sift/releases/latest
- **v1.0.3:** https://github.com/asadbekabdulboqiyev/sift/releases/tag/v1.0.3

```bash
# macOS (Apple Silicon) example
curl -L https://github.com/asadbekabdulboqiyev/sift/releases/download/v1.0.3/Sift_1.0.3_darwin_arm64.tar.gz | tar -xz
chmod +x Sift

# macOS Gatekeeper (downloaded binaries only): run before moving to /usr/local/bin
xattr -d com.apple.quarantine ./Sift
sudo mv Sift /usr/local/bin/sift
```

```powershell
# Windows (PowerShell) example: download the zip from Releases, then:
Expand-Archive .\Sift_1.0.3_windows_amd64.zip -DestinationPath .\sift
.\sift\Sift.exe --help
```

> Archive naming follows GoReleaser: `Sift_<version>_<os>_<arch>.tar.gz` (`.zip` for Windows).

### Go install

```bash
go install github.com/asadbekabdulboqiyev/sift/cmd/sift@latest
```

### Docker

```bash
# Build locally
docker build -t sift:local .

# Run CLI
docker run --rm sift:local --help

# Run local dashboard (loopback publish + token)
docker run --rm -p 127.0.0.1:8888:8888 sift:local \
  run --url https://example.com --users 10 --duration 10 \
  --mode dashboard --listen 0.0.0.0:8888 \
  --dashboard-auth-token "$(openssl rand -hex 24)"
```

### Build from source

```bash
git clone https://github.com/asadbekabdulboqiyev/sift.git
cd sift
go build -o sift ./cmd/sift
./sift --help
```

## Quick Start

### 1) Fastest way: zero-internet demo (10 seconds)

```bash
sift demo
```

What it does (locally, no internet): spins up an ephemeral target, runs a 3-second load test, performs basic security checks, prints remediation snippets, seals an `ss-cert`, and verifies/prints the artifact path.

```text
Sift demo (offline)
  Target: http://127.0.0.1:51325
  Mode:   local ephemeral target (no internet)

1) Load test (3s)
  Requests: 1455  |  2xx: 1445  |  errors: 10
  Avg: 20ms  |  P95: 24ms  |  RPS: 484.9

2) Security checks
  [1] Missing security headers (MEDIUM)
      Fix: Set baseline headers: HSTS, Content-Security-Policy, X-Content-Type-Options: nosniff, X-Frame-Options: DENY, Referrer-Policy: no-referrer
  [2] Potential BOLA/IDOR: object access not ownership-checked (HIGH)
      Fix: Enforce object ownership server-side: ... WHERE id=$1 AND owner_id=$auth_user_id ...

3) Sealing ss-cert
  Certificate: demo-cert.json
  SHA256: ...
Verify: sift verify demo-cert.json
```

### 2) Real workflow: init -> run

```bash
# Generate a ready-to-run scenario (auto-detects OpenAPI/Swagger/project)
sift init

# Run load test
sift run -c sift.yaml
```

### 3) Security scan + CI output

```bash
# Local/authorized target scan with SARIF for GitHub Security tab
sift scan -target http://127.0.0.1:8080 --all --format sarif --sarif-out sift-scan.sarif

# Compare two certs (fail CI on regression)
sift diff --fail-on-regression old-cert.json new-cert.json
```

## Full Usage Guide

### 1) Offline demo (safest first run)
```bash
sift demo
sift verify demo-cert.json
```

### 2) Create scenario and run load test
```bash
# Auto-generate sift.yaml (OpenAPI/Swagger auto-detect when available)
sift init
sift init --force   # overwrite existing sift.yaml

# Run
sift run -c sift.yaml

# Quick run without config
sift run --url http://127.0.0.1:8080 --users 20 --duration 30
```

### 3) Security scan (passive vs active)
```bash
# Passive (safe; works on external targets, no confirmation prompt)
sift scan -target https://example.com --passive

# Active scan (external targets require explicit operator confirmation)
sift scan -target https://your-domain.com --all --yes
```

For external active scans/load tests, Sift asks for explicit operator authorization confirmation (`[y/N]` prompt). For CI/non-interactive runs use `--yes`, `--accept-terms`, or `SIFT_ACCEPT_TERMS=1`. Local/private targets (`localhost`/RFC1918) and passive scans do not require confirmation.

### 4) Dashboard
```bash
sift dashboard
# or
sift serve
```
Open `http://127.0.0.1:8888`.


### 6) Diff / CI regression gate
```bash
sift diff --fail-on-regression old-cert.json new-cert.json
```

GitHub Actions SARIF upload: see section below (`CI/CD`).

### 7) Verify signed evidence
```bash
sift verify report.json
```

## Benchmarks

Sift is built for high-throughput local load generation. The project benchmark claim is **161k+ req/s median** (same-host loopback benchmark, Apple M2; see benchmark docs for methodology/context).

- **Benchmark notes:** [docs/BENCHMARKS.md](docs/BENCHMARKS.md)
- **Capacity/claim context:** [docs/SCENARIO-CAPACITY-CLAIM.md](docs/SCENARIO-CAPACITY-CLAIM.md)

Reproduce locally (safe, localhost target):

```bash
# 1) Start a local target (your app or a simple local server)
# 2) Run a quick local benchmark-style load
sift run --url http://127.0.0.1:8080/health --users 100 --duration 30

# Optional: use the repo benchmark scripts (advanced)
./scripts/bench.sh
```

> Benchmark numbers depend on hardware, OS, runtime limits, target behavior, and network path. Treat published numbers as reproducible claims, not guarantees.

## Race Condition Testing (`sift race`)

Sift includes an HTTP/2 single-packet last-byte race engine for TOCTOU / double-spend checks.

```bash
# Local/authorized target: 20 concurrent streams, last END_STREAM frames flushed in one write
sift race --url http://127.0.0.1:8080/redeem \
  --method POST \
  --data '{"coupon":"ONCE"}' \
  --streams 20 \
  --json race.json --sarif race.sarif

# External target requires explicit operator authorization
sift race --url https://api.example.com/transfer --method POST --data @body.json --streams 20 --yes
```

- **HTTP/2 last-byte sync:** headers/body are primed per stream, final `DATA` (`END_STREAM`) frames are flushed together (single write, `TCP_NODELAY`).
- **Fallback:** barrier-synchronized HTTP/1.1 mode when `h2` is not negotiated.
- **Safety gate:** localhost/RFC1918 free; external targets require `--yes` / `SIFT_ACCEPT_TERMS=1` (or interactive confirmation); metadata/link-local targets blocked.
- **Output:** terminal verdict, JSON (`--json`), SARIF 2.1.0 (`--sarif`), and ss-cert attestation envelope (`--cert`).
- **Verdicts:** `CONFIRMED_RACE`, `LIKELY_CONTENTION`, `SAFE_SERIALIZED` with microsecond spread.

## Security & Compliance

### Responsible by default

Sift is designed for **authorized testing**.

- **Local/private targets (`localhost`/RFC1918) & passive scans:** unrestricted, no confirmation prompt required.
- **External active scans & load tests:** require explicit operator authorization confirmation (`--yes`, `--accept-terms`, `SIFT_ACCEPT_TERMS=1`, or interactive `[y/N]` prompt). The run records `operator_authorized: true` in report/certificate metadata.
- **SSRF / cloud metadata protection:** internal metadata endpoints (e.g. `169.254.169.254`) remain strictly blocked.

This keeps local/dev workflows smooth while making operator responsibility explicit for external active testing.

### Cryptographic evidence (`ss-cert`)

Sift can seal run/assessment results into signed certificates and verify them offline:

```bash
sift demo --out demo-cert.json
sift verify demo-cert.json
sift diff --fail-on-regression old-cert.json new-cert.json
```

- **Signed evidence:** Ed25519 signatures (PQC/hybrid paths are present in the codebase; see crypto docs).
- **Offline verification:** `sift verify` (and Trust Portal artifacts in `docs/verify/`).
- **Regression gate:** `sift diff --fail-on-regression`.

### Compliance mappings (evidence, not certification)

Sift provides machine-readable compliance mappings/evidence for:

- OWASP API Top 10
- PCI-DSS
- DORA
- ISO 27001

See: [docs/COMPLIANCE.md](docs/COMPLIANCE.md), [docs/COMPLIANCE-CROSSWALK.md](docs/COMPLIANCE-CROSSWALK.md), [docs/OWASP-API-TOP10-MAPPING.md](docs/OWASP-API-TOP10-MAPPING.md), [docs/PCI-DSS-4.0-MAPPING.md](docs/PCI-DSS-4.0-MAPPING.md), [docs/DORA-MAPPING.md](docs/DORA-MAPPING.md), [docs/ISO27001-MAPPING.md](docs/ISO27001-MAPPING.md).

> These mappings provide technical evidence/reporting support, not formal regulatory certification.

## Local UI

```bash
sift ui          # open local CISO console
sift dashboard   # start dashboard server
sift serve       # alias for dashboard
```

Local dashboard includes live run/scan visibility, findings, remediation snippets, and certificate verification/inspection workflows.

## CI/CD (GitHub Actions + SARIF)

```yaml
name: Sift Security Scan
on: [pull_request]

jobs:
  sift-scan:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
      contents: read
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with:
          go-version: '1.26'
      - name: Install Sift
        run: go install github.com/asadbekabdulboqiyev/sift/cmd/sift@latest
      - name: Scan (SARIF)
        run: sift scan -target https://api.example.com -all --format sarif --sarif-out sift-scan.sarif
      - name: Upload SARIF
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: sift-scan.sarif
```

## Architecture

```mermaid
flowchart LR
    A[Developer / CI] --> B[sift CLI]
    B --> C[init / demo / run / scan]
    C --> D[Engine + Scanners]
    D --> E[Reports: JSON / SARIF / Terminal]
    D --> F[ss-cert sealed artifact]
    F --> G[sift verify / diff]
    B --> H[sift ui / dashboard]
```

Useful entry points:
- [docs/CLI-CHEATSHEET.md](docs/CLI-CHEATSHEET.md)
- [docs/QUICKSTART.md](docs/QUICKSTART.md)
- [docs/GUIDE-OPS.md](docs/GUIDE-OPS.md)
- [docs/GUIDE-EVIDENCE.md](docs/GUIDE-EVIDENCE.md)
- [docs/CI-REGRESSION-GATE.md](docs/CI-REGRESSION-GATE.md)
- [docs/CASE-STUDIES.md](docs/CASE-STUDIES.md)
- [docs/AUTHORIZED-REAL-TARGET-CASE-STUDY.md](docs/AUTHORIZED-REAL-TARGET-CASE-STUDY.md)
- [docs/PROOF-RUN-2026-12-29.md](docs/PROOF-RUN-2026-12-29.md)
- [docs/LAUNCH-KIT.md](docs/LAUNCH-KIT.md)

## Open Core vs Enterprise

Sift is Apache-2.0 open-core. AEGIS-CORE is a separate enterprise product direction.

| Capability | Sift (Open-Core) | AEGIS-CORE (Enterprise) |
|---|:---:|:---:|
| Local/CI load + scan + SARIF | ✅ | ✅ |
| `sift init` / `sift demo` / `sift diff` | ✅ | ✅ |
| Signed evidence + offline verify (`ss-cert`) | ✅ | ✅ |
| Public-target safety caps + ownership proof | ✅ | ✅ (policy-driven) |
| Unlimited external throughput / org governance | ❌ | ✅ |
| Deep multi-role stateful attack chains | ❌ | ✅ |
| Headless browser visual PoCs / advanced reporting packs | ❌ | ✅ |

## Contributing

Contributions are welcome — especially reproducible benchmarks, scanner accuracy improvements, docs fixes, and CI integrations.

- Open an issue: https://github.com/asadbekabdulboqiyev/sift/issues
- Read: [CONTRIBUTING.md](CONTRIBUTING.md)
- Security: [SECURITY.md](SECURITY.md)

If Sift saves you time in CI or local testing, a ⭐ helps the project reach more developers.

## Terms of Use (Authorized Use Only)

**Use Sift only on systems you own or have explicit written permission to test.**

By using Sift, you accept full responsibility for your actions, targets, traffic, and legal compliance. Unauthorized scanning/testing is illegal and prohibited.

- Full terms: [TERMS-OF-USE.md](TERMS-OF-USE.md)
- Responsible use: [RESPONSIBLE-USE.md](RESPONSIBLE-USE.md)
- Legal disclaimer: [LEGAL-DISCLAIMER.md](LEGAL-DISCLAIMER.md)
- Sift is technical tooling only (no legal/compliance guarantee).
- Maintainers/contributors are not responsible for misuse or unauthorized use.
- Powerful runs require explicit confirmation (`--yes` / `--accept-terms` / `SIFT_ACCEPT_TERMS=1` or UI confirmation).

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

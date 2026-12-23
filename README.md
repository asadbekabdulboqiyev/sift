# Sift

[![Go 1.26+](https://img.shields.io/badge/Go-1.26+-00ADD8?logo=go&logoColor=white)](https://go.dev/dl/)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey.svg)]()
[![Version](https://img.shields.io/badge/Version-3.0.1-sovereign-apex-green.svg)](https://github.com/asadbekabdulboqiyev/sift/releases/tag/v3.0.1-sovereign-apex)

**Verifiable load & security evidence for systems you own.**

Sift is a self-hostable Go toolkit that measures a system under load, probes it like an adversary, and seals every result into evidence a third party can verify offline - on air-gapped networks, with no SaaS dependency.

> **Authorized testing only.** Use Sift only against systems you own or have explicit written permission to test. Unauthorized load generation, scanning, or exploitation attempts may be illegal and harmful.

![Sift Dashboard - Overview](docs/images/01-overview-run-console.png)

---

## The problem

To prove a system is both fast and safe you end up with a load tool, a scanner, a fuzzer and a spreadsheet - and the result is still not evidence: nobody can show what was measured, on which target, with which authority, or that the numbers were not edited afterwards. Sift collapses that into one flow, **measure -> attack -> judge -> seal -> verify**, and produces an artifact a third party can check offline.

## Who Sift helps, and which side it is on

Sift is on the **defenders' and auditors' side**. It is used by the people who
operate a system to measure it, and by the people who must later trust the
numbers. It is dual-use software (see [docs/LEGAL-DUAL-USE.md](docs/LEGAL-DUAL-USE.md)):
it is built and documented for authorized targets only, and it cannot prove
authorization by itself - that is the operator's legal responsibility. What it
does do is make every outbound action pass one authorization gate: the target
must be in scope, private addresses need an authorization entry (or an explicit
`--allow-private`), and the decision is written to the audit trail.

The evidence flow has four roles:

| Role | Who | What they do |
|---|---|---|
| Operator | engineer / tester | runs `run`, `scan`, `audit`, `pentest` against an authorized target |
| Issuer | the signing key | seals the result into an `ss-cert` certificate (Ed25519) |
| Officer | quorum member | signs off a release when M-of-N quorum is configured (Shamir break-glass stays with the institution) |
| Verifier | auditor, regulator, customer | checks the artifact offline with the Go CLI, Python or the Trust Portal - no account, no SaaS |

### Access roles

The dashboard ships a minimal RBAC that is **deny-by-default** and only active
when RBAC is enabled together with OIDC authentication:

| Role | Built-in permissions |
|---|---|
| `admin` | everything (`tests:run`, `tests:view`, `admin:access`, `audit:read`) |
| `engineer` | `tests:run`, `tests:view` |
| `viewer` | `tests:view` |

A role's permissions are its explicit configuration entry, or these defaults
for the three built-in names. Role names come from configuration
(`--dashboard-auth-rbac subject:role`) or from an explicit OIDC claim map
(`--dashboard-auth-oidc-role-map claim=value`); a claim value is never a role
by itself, and a mapping to `admin` is refused. The dashboard also has two
workspace postures - **The Institution** and **The Operator** - which change
what is shown, not what is enforced: every security gate stays armed in both.
The Trust Portal has no accounts at all: it verifies locally in the browser
and uploads nothing.

## Quickstart (30 seconds)

```bash
# One binary, every command: run, replay, scan, dashboard, master, worker.
go install github.com/asadbekabdulboqiyev/sift/cmd/sift@latest

# Terminal 1 - a local demo target
go run ./examples/demo_server.go

# Terminal 2 - a load test with an SLA gate (exit code 2 when it fails)
sift run --url http://127.0.0.1:8080/health --users 100 --duration 30 \
  --expect-p99-ms 200 --expect-error-rate 1

# Or watch it live in the web dashboard instead of the terminal report
sift run --url http://127.0.0.1:8080/health --users 50 --duration 60 \
  --mode dashboard --listen 127.0.0.1:8888
```

From a checkout, `./scripts/install-local.sh` (or `make install`) also builds the standalone `sift-replay`, `sift-scan`, `sift-dashboard`, `sift-master` and `sift-worker` binaries; release archives ship them too, so existing scripts and Dockerfiles keep working either way.

Try the demos: `make demo-industrial` (offline: `sift doctor` -> sealed adversary report -> `ss-cert/v6` PDF/JSON/W3C VC/X.509 bundle + a tampered copy the verifier refuses), `make demo-verified` (seal, verify, tamper, restore) and `make demo-sla` (SLA gate on/off).

One SLA-gated flow: `./scripts/one-flow.sh --url http://127.0.0.1:8090/health --p99-ms 2000 --error-pct 5` (the sealed bundle is the evidence; it ends with the SLA verdict, the measured p99 and the error rate).

More: [full quick start](docs/QUICKSTART.md) - [every install option](docs/GUIDE-OPS.md#installation).

## Core features

- **Load & performance** - multi-protocol engine (HTTP/HTTPS, WebSocket, gRPC, TCP, UDP) with `steady`, `soak`, `linear-ramp`, `spike`, `wave`, `constant-rps` and `step` profiles, YAML scenarios, SLA/regression gates and a measured **161,120 req/s** loopback median on an M2 laptop.
- **Banking & adversary security** - non-destructive MITRE ATT&CK emulation, dual-session BOLA/IDOR, business-logic and ISO 8583 fuzzing, SOAP/WSDL checks, attack-surface drift scheduling, 360 degree audits and a one-command pentest.
- **Inline API protection** - `sift shield`, a reverse-proxy gateway that blocks race-spend bursts, injection and parameter tampering in real time, can run as a shadow mirror or a decoy honeypot, seals signed forensic receipts and feeds the hash-chained audit trail.
- **Zero-config audit autopilot** - `sift audit https://bank.example` runs read-only BAS, BOLA/business-logic probes and a bounded load check, then writes a complete `ss-cert/v6` bundle with no complex flags.
- **Institutional evidence** - VPMP v1 bundles, `ss-cert/v6` certificates (PDF PKCS#7, W3C VC 2.0, X.509) and an RFC 6962 transparency log with revocation and issuer statements, verified independently by Go, Python and the browser Trust Portal.
- **Sovereign & HA operations** - M-of-N quorum, Shamir break-glass, air-gap dial guard, mlock, Vault/KMS/HSM signers, PostgreSQL + S3 HA storage, a distributed kill switch, LDAP/SAML SSO, SIEM, SMTP/HMAC alerting and `sift doctor`.
- **Fleet & dashboard** - distributed master/worker load generation, a real-time web dashboard, and Prometheus/OpenTelemetry endpoints.

## Architecture

```
                    ┌──────────────────────────────────────────────┐
  scenario YAML ───►│ engine: pooled transports, per-user sessions │──► target
  or --url flags    │ every dial under the guard + emergency latch │    (authorized)
                    └───────────────────────┬──────────────────────┘
                                            │ measurements
                                            ▼
                              telemetry ──► assessment (scores, findings)
                                            │
                                            ▼
                     certificate layer: Ed25519-signed ss-cert/v6
                        │ JSON · A4 PKCS#7 PDF · W3C VC 2.0 · X.509
                        ▼
                 RFC 6962 transparency log (optional anchor)
                        │
                        ▼
     independent verifiers, recompute every claim from the artifact alone:
        Go CLI · Python (evidence bundles) · browser Trust Portal
```

The CLI and the dashboard are two front ends over the same APIs; enterprise state (quorum, trust, the shared emergency latch, HA storage) lives in the Sift home directory or PostgreSQL.

## Quality status

- **Lint:** 0 issues from `golangci-lint run ./...`; the whole repository is linted on every CI run.
- **Coverage:** 79.0% overall, 80.2% excluding generated `.pb.go` files; CI floor is 75%.
- **Vulnerabilities:** 0 from `govulncheck` in reachable code.
- **CI:** 16 jobs, all actions SHA-pinned, with a single `ci-ok` aggregate.
- **Fuzzing:** 25 coverage-guided targets over every parser that reads untrusted bytes.
- **Independent verifiers:** Go, Python and JavaScript check the same evidence; CI fails when their verdicts disagree.

## Benchmarks

Loopback smoke on an Apple M2 (client and target share the machine - direction, not lab results), 100 users, 5 s, demo `/health`, median of 3:

| Tool | Median req/s | Errors |
|---|---|---|
| wrk2 | 184,730 | 0 |
| **Sift** | **161,120** | 0 |
| hey | 135,959 | 0 |
| ab (ApacheBench) | 135,721 | 0 |
| k6 | 103,820 | 0 |
| Locust | 3,961 | 0 |

A reproducible Docker-based harness separates the target and the runner: [deploy/docker-compose.bench.yml](deploy/README.md). Methodology and history: [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

## Requirements

- Linux, macOS or Windows; Go 1.26.12+ only for source builds.
- Raised file-descriptor limits for high-concurrency tests (`ulimit -n`).
- Explicit authorization for every target. Optional feature dependencies (Docker, kubectl/Helm, Node.js, Chrome/Chromium) are listed in [docs/GUIDE-OPS.md](docs/GUIDE-OPS.md#system-requirements).

## Documentation

- [docs/INDEX.md](docs/INDEX.md) - the full documentation map, one line per document.
- [docs/OVERVIEW.md](docs/OVERVIEW.md) - capabilities, comparison with paid alternatives, benchmarks.
- [docs/GUIDE-CLI.md](docs/GUIDE-CLI.md) - every command and flag group.
- [docs/GUIDE-DASHBOARD.md](docs/GUIDE-DASHBOARD.md) - the web dashboard.
- [docs/GUIDE-MODES.md](docs/GUIDE-MODES.md) - digital twin, host x-ray, distributed mode.
- [docs/GUIDE-EVIDENCE.md](docs/GUIDE-EVIDENCE.md) - certificates, baselines, VPMP, the Go library.
- [docs/GUIDE-OPS.md](docs/GUIDE-OPS.md) - install, configure, deploy, build, troubleshoot.
- [docs/BENCHMARKS.md](docs/BENCHMARKS.md) · [docs/SECURITY-AUDIT.md](docs/SECURITY-AUDIT.md) · [docs/ROADMAP-100.md](docs/ROADMAP-100.md) · [docs/COMPLIANCE-MATRIX.md](docs/COMPLIANCE-MATRIX.md)

## Security Policy

- Use Sift only for authorized testing and approved environments.
- Review `SECURITY.md` for vulnerability reporting guidance.
- Follow responsible disclosure and legal/organizational policies.

## Contributing

Contributions are welcome. Please read:
- `CONTRIBUTING.md`
- `MAINTAINERS.md`
- Relevant docs/tests for the area you are changing

Before submitting changes, run applicable build/test/lint checks.

## License and Maintainers

- **License:** Apache-2.0 (`LICENSE`)
- **Additional licensing information:** `LICENSING.md`
- **Third-party notices:** `NOTICE`
- **Maintainers:** `MAINTAINERS.md`

Sift is built for teams that need **performance testing, security assessment, and verifiable evidence** in one consistent, scriptable, and self-hostable workflow.

> Not related to Stratus Security's Sift.

## Contributing & roadmap

- [CONTRIBUTING.md](CONTRIBUTING.md) and [MAINTAINERS.md](MAINTAINERS.md).
- [90-day roadmap](docs/ROADMAP-90D.md) (derived focus list with acceptance checks, not a dated commitment) and [full roadmap](docs/ROADMAP.md).
- Release tags follow SemVer (`vMAJOR.MINOR.PATCH`); descriptive suffixes on older tags (for example `v3.0.1-sovereign-apex`) are historical and are not reused for new releases.

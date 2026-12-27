# Sift

[![Go 1.26+](https://img.shields.io/badge/Go-1.26+-00ADD8?logo=go&logoColor=white)](https://go.dev/dl/)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey.svg)]()
[![Version](https://img.shields.io/badge/Version-3.0.1--sovereign--apex-green.svg)](https://github.com/asadbekabdulboqiyev/sift/releases/tag/v3.0.1-sovereign-apex)

**Verifiable load & security evidence for systems you own.**

Sift is a self-hostable Go toolkit that measures a system under load, probes it like an adversary, and seals every result into evidence a third party can verify offline - on air-gapped networks, with no SaaS dependency.

> **Authorized testing only.** Use Sift only against systems you own or have explicit written permission to test. Unauthorized load generation, scanning, or exploitation attempts may be illegal and harmful.

![Sift Dashboard - Overview](docs/images/01-overview-run-console.png)

---

## What Sift is

Most testing stacks end at a number in a terminal: a throughput figure, a scanner
list, a spreadsheet. None of it is evidence - nobody can show what was measured,
on which target, with which authority, or that the numbers were not edited
afterwards. Sift closes that gap. Every command writes the same
cryptographically sealed artifact, and anyone can recompute every claim from the
artifact alone.

One flow: **measure -> attack -> judge -> seal -> verify**.

| You need | Sift gives you |
|---|---|
| Throughput and latency under load | HTTP/HTTPS, WebSocket, gRPC, TCP and UDP engines with `steady`, `soak`, `linear-ramp`, `spike`, `wave`, `constant-rps` and `step` profiles, YAML scenarios and SLA gates |
| To know how it fails under pressure | Bounded load checks, AIMD+binary-search breaking-point convergence (±2%% threshold) and capacity estimates inside the same certificate |
| Security findings, not guesses | Non-destructive MITRE ATT&CK emulation, BOLA/IDOR, business-logic and ISO 8583 fuzzing, GraphQL abuse, DLP, SOAP/WSDL, cookie/SSRF surface discovery with baseline response-fingerprinting (status + entropy + structural diff) to suppress noisy false positives |
| Regulatory evidence | Signed matrices for PCI-DSS, CBU-UZ, DORA, SWIFT CSP, OWASP API Top 10 and ISO 27001 - control status, evidence and proving tests |
| Protection while you test | `sift shield`, an inline reverse-proxy gateway that blocks race-spend bursts, injection and parameter tampering in real time, can run as a shadow mirror or a decoy honeypot, seals signed forensic receipts and feeds the hash-chained audit trail |
| A fleet, not a laptop | Distributed master/worker load generation, a real-time web dashboard, and Prometheus/OpenTelemetry endpoints |
| Proof nobody can quietly edit | Ed25519-sealed certificates (JSON, PKCS#7 PDF, W3C VC 2.0, X.509) verified independently by Go, Python and the browser Trust Portal |

## Quickstart (30 seconds)

```bash
# 1) Scan and emit SARIF (shows in GitHub Security tab)
sift scan -target example.com -all --format sarif --sarif-out sift-scan.sarif

# 2) Zero-config OpenAPI quick run (no YAML authoring)
sift run --openapi ./openapi.yaml --url https://api.example.com --users 5 --duration 15

# 3) Safe OpenAPI endpoint discovery (no active exploitation; offensive suite in AEGIS-CORE)
sift pentest --openapi ./openapi.yaml --target https://api.example.com
```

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

## Authorization Tickets & Free Tiers

Sift is open-core and safe-by-default. Active external testing is gated by an encrypted, offline-verifiable ticket; local/passive/offline workflows stay free.

### Free (no ticket)
- `localhost` / `127.0.0.1` / `::1` targets — always free.
- Offline commands — always free: `verify`, `sbom`, `certificate`, `id`, Trust Portal.
- External `--passive` scans — free (read-only TLS/HTTP header checks, no active probing/load):

```bash
sift scan --target example.com --passive
```

### Requires encrypted ticket (external active runs)
Active commands against external targets (`run`, `audit`, `pentest`, active `scan`) require a valid `SIFT-TKT.v1` ticket:

```bash
# show your stable machine fingerprint (for node-locked tickets)
sift id

# inspect a ticket without consuming a use
sift ticket inspect --ticket SIFT-TKT.v1...

# run an authorized external active scan
sift scan --target https://target.example --ticket SIFT-TKT.v1...
# or: export SIFT_TICKET=SIFT-TKT.v1...
```

Tickets are Ed25519-signed and AES-256-GCM encrypted. Sift verifies the signature, decrypts the payload, checks expiry/target/machine binding, and tracks local uses in `~/.sift/ticket-ledger.json` (default 2 uses). When a ticket is invalid/expired/exhausted/mismatched, Sift fails closed.

### Request a ticket
1. Run `sift id` and copy your `MACH-...` value (only if node-locking is requested).
2. Send the target domain/scope, requested duration, and your `sift id` to Telegram: [@asadbekabdulboqiyev](https://t.me/asadbekabdulboqiyev).
3. You receive a `SIFT-TKT.v1...` token.

> Legal note: a ticket is a **technical rate/scope control** and does **not** replace written legal authorization from the target owner. See [DISCLAIMER.md](DISCLAIMER.md).

## Evidence you can verify

- **`ss-cert/v6` certificates** - the default artifact. The signed payload carries
  the assessment, the envelope identity and the institutional block (X.500 identity,
  assurance grade, regulatory matrix, Merkle commitment, quorum sign-offs).
- **Four renderings of the same signed facts** - JSON, an A4 PDF with a PKCS#7
  signature, a W3C VC 2.0 credential and an X.509 export.
- **VPMP v1 evidence bundles** - portable bundles for the standalone verifiers
  (Go, Python and the JavaScript module the Trust Portal runs).
- **RFC 6962 transparency log** - optional anchoring with inclusion proofs, witness
  cosignatures, revocation statements and an issuer key chain.
- **Three independent verifiers** - Go CLI, Python (evidence bundles) and the
  browser Trust Portal (`docs/verify/index.html`, zero backend, Web Crypto only).
  CI fails when their verdicts disagree.
- **Offline by construction** - verification needs no network and no account; pin
  an issuer once with `sift trust add --key <issuer.pub>` and every later check is
  identity, not just internal consistency.

## Who Sift helps, and which side it is on

Sift is on the **defenders' and auditors' side**. It is used by the people who
operate a system to measure it, and by the people who must later trust the
numbers. It is dual-use software (see [docs/LEGAL-DUAL-USE.md](docs/LEGAL-DUAL-USE.md)):
it is built and documented for authorized targets only, and it cannot prove
authorization by itself - that is the operator's legal responsibility. What it
does do is make every outbound action pass one authorization gate: the target
must be in scope, private addresses need an authorization entry (or an explicit
`--allow-private`), and the decision is written to the audit trail.

The evidence flow has three roles in Sift open-core:

| Role | Who | What they do |
|---|---|---|
| Operator | engineer / tester | runs `run`, `scan`, `audit`, `pentest` against an authorized target (single-operator local workflow) |
| Issuer | the signing key | seals the result into an `ss-cert` certificate (Ed25519/PQC) |
| Verifier | auditor, regulator, customer | checks the artifact offline with the Go CLI, Python or the Trust Portal - no account, no SaaS |

### Access model

Sift dashboard is **single-operator** and local-first: Run Console, Live Telemetry/Overview, and Certificate/Evidence Viewer. Optional local auth supports bearer token / API-key hash + origin allowlist for the control API. 

*Multi-user RBAC, OIDC/SSO, M-of-N Quorum, and Enterprise Admin Governance are exclusive to AEGIS-CORE Enterprise.* The Trust Portal has no accounts at all: it verifies locally in the browser and uploads nothing.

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

## Compliance matrices

`Sift audit <url> --compliance-profile <id>[,<id>...]` attaches one or more
signed matrices to the certificate: `pci-dss`, `cbu-uz`, `dora`, `swift-csp`,
`owasp-api-top10`, `iso27001`. `--tls` adds the transport stage (protocol, cipher,
certificate chain and expiry), and `--evidence-index <path>` writes the
machine-readable control -> status -> evidence -> proving-test index.
`Sift pentest --compliance-profile` renders the same registry into the pentest
report.

These mappings are Sift's conservative reading of public requirements, not a
certification and not a QSA opinion; statuses stay `NOT_TESTED` unless a stage
actually measured them. Details: [docs/COMPLIANCE.md](docs/COMPLIANCE.md).

## Post-quantum sealing, ZK proofs and SBOM attestation

Three optional layers sit on top of the existing evidence formats. Each one is
verified offline and fails closed.

- **Hybrid post-quantum seal (`ss-cert/v7-pqc`).** `--pqc` adds an Ed25519 +
  ML-DSA-65 (FIPS 204) + SLH-DSA (FIPS 205) signature over the same canonical v7
  header, domain-separated from the Ed25519 one. Verification succeeds only
  when every component verifies, so breaking a single scheme does not break the
  evidence.

  ```bash
  Sift certificate redact --in cert.json --disclose grade --out proof.json --pqc
  Sift certificate proof.json --allow-unpinned    # verify offline
  ```

  `Sift run --pqc` seals the measured numbers of a load run next to its report,
  and `Sift audit <url> --pqc` seals the audit certificate's claims.

- **Redacted ZK-audit proofs (`ss-cert/v7-zk`).** `--zk-redact
  name=op:bound[,...]` attaches a Fiat-Shamir NIZK over P-256 Pedersen
  commitments, bound to the v7 root: the verifier learns that a bound held
  (for example `risk_score < 40` and `sla:critical <= 0`), never the value, the
  target address or a finding detail.

  ```bash
  Sift audit https://api.example.com --zk-redact risk_score=lt:40,sla:critical=le:0
  ```

- **Signed CycloneDX SBOM.** `Sift sbom --pqc` writes a deterministic
  CycloneDX 1.5 document from `go.mod`/`go.sum` and a hybrid PQC attestation of
  its digest.

  ```bash
  Sift sbom --path . --out sbom.cdx.json --pqc
  Sift sbom --verify sbom.cdx.json --attestation sbom.cdx.json.attestation.json
  ```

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

A reproducible Docker-based harness separates the target and the runner:
[deploy/docker-compose.bench.yml](deploy/README.md) (target and runner each get
their own CPU/memory budget, so a saturated target cannot starve the load
generator). Methodology and history: [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

## Quality status

- **Lint:** 0 issues from `golangci-lint run ./...`; the whole repository is linted on every CI run.
- **Coverage:** 79.0% overall, 80.2% excluding generated `.pb.go` files; CI floor is 75%.
- **Vulnerabilities:** 0 from `govulncheck` in reachable code.
- **CI:** 16 jobs, all actions SHA-pinned, with a single `ci-ok` aggregate.
- **Fuzzing:** 25 coverage-guided targets over every parser that reads untrusted bytes.
- **Independent verifiers:** Go, Python and JavaScript check the same evidence; CI fails when their verdicts disagree.
- **Reproducible builds:** `bash scripts/repro-build.sh` builds twice and compares; releases ship signed SPDX and CycloneDX SBOMs.

## Operations

Sift is built to run where the evidence matters: Docker and Kubernetes (Helm
charts, CRDs, an operator, HPA), PostgreSQL + S3 for HA storage, Vault/KMS/HSM
signers, LDAP/SAML SSO, SIEM export, SMTP/HMAC alerting, a distributed kill
switch, air-gap dial guard and `sift doctor` for a health check. Deployment
guides: [docs/GUIDE-OPS.md](docs/GUIDE-OPS.md), [docs/K8S.md](docs/K8S.md),
[docs/DEPLOY-REMOTE.md](docs/DEPLOY-REMOTE.md).

## Requirements

- Linux, macOS or Windows; Go 1.26.12+ only for source builds.
- Raised file-descriptor limits for high-concurrency tests (`ulimit -n`).
- Explicit authorization for every target. Optional feature dependencies (Docker, kubectl/Helm, Node.js, Chrome/Chromium) are listed in [docs/GUIDE-OPS.md](docs/GUIDE-OPS.md#system-requirements).

## Honest limits

Sift states what it has not proven, in the product and here:

- Loopback benchmark numbers measure client overhead on a shared CPU; they are
  not over-the-network lab results.
- Compliance mappings are Sift's reading of the requirements. They are not a
  certification, and no QSA or regulator has reviewed them.
- The independent audit of the `ss-cert/v7` proofs and the `fastclient` crypto
  is prepared but **not yet performed**: [docs/AUDIT-SCOPE.md](docs/AUDIT-SCOPE.md).
- The browser Trust Portal verifies the embedded certificate; it does not
  re-check the printed page text of a PDF, and it does not re-render the v6 page
  (the stored body is cryptographically bound to the signed document hash
  instead). The Go verifier covers the full PDF.

## Documentation

- [docs/INDEX.md](docs/INDEX.md) - the full documentation map, one line per document.
- [docs/OVERVIEW.md](docs/OVERVIEW.md) - capabilities, comparison with paid alternatives, benchmarks.
- [docs/GUIDE-CLI.md](docs/GUIDE-CLI.md) - every command and flag group.
- [docs/GUIDE-DASHBOARD.md](docs/GUIDE-DASHBOARD.md) - the web dashboard.
- [docs/GUIDE-MODES.md](docs/GUIDE-MODES.md) - digital twin, host x-ray, distributed mode.
- [docs/GUIDE-EVIDENCE.md](docs/GUIDE-EVIDENCE.md) - certificates, baselines, VPMP, the Go library.
- [docs/GUIDE-OPS.md](docs/GUIDE-OPS.md) - install, configure, deploy, build, troubleshoot.
- [docs/BENCHMARKS.md](docs/BENCHMARKS.md) · [docs/SECURITY-AUDIT.md](docs/SECURITY-AUDIT.md) · [docs/ROADMAP-100.md](docs/ROADMAP-100.md) · [docs/COMPLIANCE-MATRIX.md](docs/COMPLIANCE-MATRIX.md)

## Enterprise Edition (`AEGIS-CORE`)

Sift is the open, Apache-2.0 edge of the platform. The innovation layers ship
here; the defense, kernel and cluster modules live in the commercial
**AEGIS-CORE** Enterprise/Defense platform.

| Capability | Sift (Apache-2.0, this repo) | AEGIS-CORE (commercial) |
|---|---|---|
| SARIF 2.1.0 export + GitHub Action gate (Security tab / PR summary) | Yes - `sift scan/audit --format sarif` + `.github/actions/sift-gate` | Yes |
| Zero-config OpenAPI 3.x/Swagger quick-run (`run`/`pentest`) | Yes - `--openapi spec.yaml` (safe discovery/schema/load prep only) | Yes (stateful multi-role BOLA/BFLA/auth-flow/race suite) |
| Offline Trust Portal (GitHub Pages, WebCrypto, no backend) | Yes - `docs/verify/` with 1-click valid/tampered demo | Yes |
| Hybrid post-quantum seal: `Ed25519 + ML-DSA-65 + SLH-DSA` | Yes - `--pqc` (`ss-cert/v7-pqc`) | Yes |
| Redacted ZK-audit proofs: P-256 Pedersen commitments + NIZK | Yes - `--zk-redact` (`ss-cert/v7-zk`) | Yes |
| PQC-signed CycloneDX 1.5 SBOM | Yes - `sift sbom --pqc` | Yes |
| Headless browser CDP PoCs / visual proof | - | Yes |
| eBPF/AF_XDP kernel bypass + Active Shield | - | Yes |
| Multi-tenant RBAC / enterprise governance / `.aegispack` | - | Yes |
| 6-section CISO PDF / institutional assurance report | - | Yes |
| M-of-N quorum orchestration | Open sign-off baseline (`sift quorum`) | Hardened orchestration |
| Distributed Swarm control plane | Open master/worker mode | Yes |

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

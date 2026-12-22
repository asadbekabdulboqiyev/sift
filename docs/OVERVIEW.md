# Overview

What Sift is, what it can do, how it scores today and how it compares.

> Moved out of the repository README on 2026-12-22 without changes to the
> content, so the README can stay a short landing page. Links were rewritten
> only to keep resolving from this location.

## Overview

**Sift** is the **v3.0.1-sovereign-apex Banking & Sovereign Security Assurance Platform**: a self-hostable Go toolkit that measures a system under load, attacks it like an adversary, and seals every result into evidence a third party can verify offline.

It is built for bank security teams, SOC analysts, QA engineers and auditors who must prove *what was measured, on which target, with which authority, and that nobody edited it afterwards* - on air-gapped networks, with no SaaS dependency.

The platform in one line: **measure -> attack -> judge -> seal -> verify**, across four pillars:

- **Load & performance** - multi-protocol high-throughput engine (HTTP/HTTPS, WebSocket, gRPC, TCP, UDP) with profiles, YAML scenarios, SLA/regression gates and a measured 161,120 req/s loopback median on an M2 laptop.
- **Banking & adversary security** - non-destructive MITRE ATT&CK emulation, BOLA/IDOR, business-logic and ISO 8583 fuzzing, SOAP/WSDL checks, attack-surface drift scheduling, 360 degree audits and a one-command pentest.
- **Inline API protection & deception** - `sift shield`, a reverse-proxy gateway that blocks synchronized race-spend bursts, injection and parameter tampering (SQLi, SSTI, XXE, path traversal, JWT `alg:none`, mass assignment) in real time, can run as a zero-risk shadow mirror or absorb attackers into a stateless decoy honeypot (`--gluttony`), seals signed forensic receipts, records every event in the hash-chained audit trail and dispatches it to SIEM.
- **Zero-config audit autopilot** - `sift audit https://bank.example` runs read-only BAS, BOLA/business-logic probes and a bounded load check under the circuit breaker, then writes a complete `ss-cert/v6` bundle (JSON + A4 PKCS#7 PDF + W3C VC) with no complex flags.
- **Institutional evidence** - VPMP v1 bundles, `ss-cert/v6` certificates (PDF PKCS#7, W3C VC 2.0, X.509), a transparency log with revocation and issuer statements, verified independently by Go, Python and the browser Trust Portal.
- **Sovereign & HA operations** - M-of-N quorum, Shamir break-glass, air-gap dial guard, mlock, Vault/KMS/HSM signers, PostgreSQL + S3 HA storage, a distributed kill switch, LDAP/SAML SSO, SIEM, SMTP/HMAC alerting and `sift doctor`.

**Architecture at a glance.** One scenario flows through the engine (pooled transports, per-user sessions and pre-warmed connections, every dial under the guard's authorization and emergency latch); measurements become telemetry and, optionally, Merkle-locked VPMP samples; the assessment layer turns them into scores and findings; the certificate layer signs the result with Ed25519 (`ss-cert/v6`) and can anchor it in an RFC 6962 transparency log; independent verifiers (Go CLI, Python standalone, browser Trust Portal) recompute every claim from the artifact alone. The CLI and the dashboard are two front ends over the same APIs, and enterprise state (quorum, trust, the shared emergency latch, HA storage) lives in the Sift home directory or PostgreSQL.

## Key Capabilities

### Sift v3.0.1-sovereign-apex

#### 1. Unified high-throughput engine
- **Zero-allocation hot path:** tiered `sync.Pool` response buffers, recycled request header maps, pooled metric samples and pooled buffer wrappers keep steady-state GC pressure flat at 100k+ RPS.
- **161,120 req/s** median loopback (100 users, 5 s, demo `/health`, Apple M2; wrk2 184,730, hey 135,959, ab 135,721, k6 103,820, Locust 3,961 in the same smoke - see [Benchmarks](#benchmarks-same-host-loopback)).
- mTLS client certificates (PEM/PKCS#12) and a single-flight OAuth2 token lifecycle that refreshes on 401 and persists rotated refresh tokens.
- Profiles `steady`, `soak`, `linear-ramp`, `spike`, `wave`, `constant-rps`, `step`; YAML `race_burst` double-spend testing; `--find-limit` capacity scans.
- **Sub-100 ms target auto-abort:** the sliding-window circuit breaker trips on error rate or p99 and refuses every new dial (`--auto-abort-5xx-pct`, `--auto-abort-p99-ms`).

#### 2. Banking & adversary security engines
- `sift simulate-attack`: bounded, non-destructive **MITRE ATT&CK Safe-Hacker BAS** emulation with a sealed Ed25519 report (personas, BOLA pivot with two sessions, optional SIEM dispatch).
- **Dual-session BOLA/IDOR** differential scanner, **financial business-logic** fuzzer, **ISO 8583** binary fuzzer, **SOAP/WSDL** checks and the continuous attack-surface **Drift** scheduler.
- `sift pentest` one-command assessment, the 360 degree audit War Room, and individual scope-gated scanners (`fuzz`, `dirbust`, `jwt`, `graphql`, `websocket`, `crawl`, `subdomain`, `portscan`, `sslscan`).

#### 3. Institutional certificates (`ss-cert/v6`) & 3-way verification
- Native **PDF PKCS#7 `/ByteRange` detached signatures** (`openssl cms -verify`), **W3C Verifiable Credentials 2.0** (`eddsa-jcs-2022`), **X.509 PEM** export (Sift OID `1.3.6.1.4.1.99999.1`) and JSON/HTML.
- **Three independent verifiers:** Go CLI, browser Trust Portal and the Python standalone verifier; CI fails when their verdicts disagree.
- RFC 6962 transparency log with witness cosigning, signed revocation and issuer key rotation; `ss-cert/v1`-`v5` keep verifying.

#### 4. Sovereign & HA enterprise controls
- **M-of-N cryptographic quorum** and **GF(256) Shamir break-glass** recovery.
- `mlock` memory hardening, strict `--air-gapped` dial guard, HashiCorp Vault / AWS KMS / PKCS#11 HSM signers.
- **PostgreSQL + S3/MinIO HA storage**, **distributed multi-node kill-switch sync** (an EMERGENCY STOP on one dashboard/master replica stops every replica through shared database state), LDAP/SAML 2.0 SSO.
- Async SIEM (CEF/syslog), **HMAC-SHA256 signed webhooks / RFC 5321 SMTP alerting**, and **`sift doctor`** pre-flight diagnostics (fd limits, mlock, key permissions, trust store, clock/NTP skew, Vault/PostgreSQL/S3/SIEM reachability).

#### 5. Inline API protection gateway (`sift shield`)
- Place it in front of a bank API and it inspects every request: `sift shield --listen 127.0.0.1:8443 --upstream http://127.0.0.1:8080 [--mode inline|mirror] [--gluttony]`.
- **Race-spend / double-spend guard:** a sliding-window burst guard keyed by client, method and path blocks synchronized parallel spends on transfer/payment paths (`429`), and the key map is bounded so a spoofed flood cannot grow it.
- **Injection & tampering filter (7 policies):** SQLi, SSTI, XXE, path traversal, forged `alg:none` JWTs and unauthorized mass-assignment fields (`isAdmin`, `role`, `balance`) are refused before they reach the upstream.
- **Shadow mirror (`--mode mirror`):** a zero-risk tap that answers `202 Accepted` immediately and inspects on a bounded worker pool - the upstream is never dialed. Detected attackers are banned in a bounded LRU and a signed forensic receipt is sealed (hash-chained, Ed25519, bounded ring of 4096).
- **Stateless deception honeypot (`--gluttony`):** instead of a `403/429`, detected attackers receive a deterministic decoy banking response (masked account, synthetic transaction id) with an `X-Sift-Gluttony-Receipt` header - the attacker wastes time on a fake environment while nothing reaches the upstream. No sleep tarpits, no open sockets.
- **Immutable audit & SIEM:** every event carries an `X-Sift-Shield-Id`, is appended to the hash-chained audit trail and is emitted to the configured SIEM sink. Credentials, query strings and bodies are never recorded.
- **Telemetry:** the gateway publishes its counters and the CISO console serves them at `/api/shield/status` (`requests_inspected`, `threats_blocked`, `race_bursts_blocked`, `attacks_swallowed`, `upstream_protected_pct`, `active_policies`, `mode`).

#### 6. Zero-config audit autopilot (`sift audit`)
- `sift audit https://bank.example [--authorized TICKET-1] [--out-dir ./audit-out]` runs, in order: read-only BAS verification, BOLA/business-logic probes, and a bounded load check under the circuit breaker.
- Authorization is the same gate as every other assessment (the ticket names an approved entry; loopback needs one too).
- It writes a complete bundle into the out directory: the signed `ss-cert/v6` JSON, the A4 PKCS#7 PDF and the W3C Verifiable Credential. Verify the JSON offline with `sift certificate <file>`.
- `--compliance-profile cbu-uz,pci-dss,dora,swift-csp,owasp-api-top10,iso27001` (comma-separated) maps the findings onto regulatory control ids (PCI-DSS v4.0 requirements; O'RQ-547 articles plus the CBU sector cardholder rules) and signs the matrix into the certificate: a control is PASS only when its audit stage ran clean, FAIL when a finding matches, NOT_TESTED otherwise.
- `sift audit show|verify` still reads and checks the hash-chained decision trail.

#### 7. Modern left-rail CISO console
- **Tactical Obsidian Dark** and **Swiss-Banking Light** themes with strict token parity: 240 px collapsible navigation rail, sticky command bar with live AIR-GAP/SIGNER/QUORUM/CIRCUIT posture, executive overview, scanner and War Room panels, certificates, governance and admin views.

#### Also on board
- Replay (PCAP/HAR), capacity digital twin (`simulate`), host X-Ray (`xray`), distributed `master`/`worker`, Docker/Compose/Kubernetes/Helm/systemd assets, a Go API and CI-first automation.

---

## Quality status (current)

- **Lint:** 0 issues from `golangci-lint run ./...`; CI lints the whole repository on every run with no `only-new-issues` ratchet.
- **Coverage:** 79.0% overall, 80.2% excluding generated `.pb.go` files (measured 2026-12-11); CI floor is 75%.
- **Vulnerabilities:** 0 from `govulncheck` in reachable code.
- **CI:** 16 jobs, including full-repo lint, the coverage gate, fuzzing, the Go/JavaScript verifier parity, the container scans and a single `ci-ok` aggregate; every action is SHA-pinned. The olympiad demo and the certificate/evidence flows are CI jobs too, so they cannot rot silently.
- **Fuzzing:** 25 coverage-guided targets in CI over every parser that reads untrusted bytes: HTTP streams and HAR, JWT/Set-Cookie/CSP, certificates (JSON, markers, PDF), pentest reports, policy and authorization rules, URL look-alikes and confusables, OIDC tokens, template YAML and its DSL, the evidence bundle and its samples sidecar, the twin fitter, and the transparency log (inclusion/consistency proofs, tree-head signatures, the on-disk log parser).
- **Independent verifiers:** the same evidence is checked by three implementations that share no code - Go, Python for evidence bundles, JavaScript for certificates - and CI fails when their verdicts disagree.
- **Modules:** `go mod tidy` reports no changes.

---

## Benchmarks (same-host, loopback)

Measured with `scripts/bench-compare.sh` (fresh demo server per repetition, cooldown between reps, median of 3, native per-tool parsing), 100 virtual users for 5 seconds against demo-store `/health` (ab runs a fixed 200,000 requests with keep-alive: it has no duration mode), on an Apple M2 (Darwin arm64, go1.26.12), Sift `3.0.1-sovereign-apex`, commit `9561db5`, 2026-12-20. Client and target share the machine, so read these as direction, not lab results:

| Tool | Median req/s | Errors |
|---|---|---|
| wrk2 | 184,730 | 0 |
| **Sift** | **161,120** | 0 |
| hey | 135,959 | 0 |
| ab (ApacheBench) | 135,721 | 0 |
| k6 | 103,820 | 0 |
| Locust | 3,961 | 0 |

In this loopback smoke Sift is ~15% behind wrk2 (a minimal C client) and ahead of every other tool: ~18% ahead of hey, ~19% ahead of ab, ~55% ahead of k6 and ~41x ahead of Locust. Every tool reported 0 errors. The number is reproducible: the preceding run on the same machine measured 159,831 req/s. See `docs/BENCHMARKS.md` for the optimisation history (GC tuning plus the stdlib-only HTTP/1.1 fast path).

![bench-compare.sh: the real run, verbatim](images/benchmarks-230.png)

Go hot-path microbenchmarks from the same machine (`go test -bench ... -benchmem`):

| Benchmark | ns/op | B/op | allocs/op |
|---|---|---|---|
| ShieldHotPath | 65,798 | 19,177 | 143 |
| EngineHotPathAlloc | 40,449 | 6,846 | 78 |
| HistogramAdd | 8.64 | 0 | 0 |
| StepStatsRecord | 13.08 | 0 | 0 |
| BankDLPScan | 1,196,134 (119 MB/s) | 374,721 | 2,428 |

Methodology and history: `docs/BENCHMARKS.md`.

---

## Comparison with Paid Alternatives

Sift is an open-core, self-hostable toolkit that combines load testing, replay, scanning, verifiable evidence, and planning/triage workflows. Paid/commercial products may provide managed infrastructure, enterprise governance, vendor support, and broader hosted ecosystems. Features and pricing vary by vendor and plan.

| Area | Sift (this project) | Typical paid alternatives (examples) | Practical difference |
|---|---|---|---|
| **Licensing / cost** | Apache-2.0 core in this repository; optional commercial tier for specific enterprise capabilities | Commercial licenses / SaaS subscriptions (e.g. Grafana Cloud k6, BlazeMeter, Tricentis NeoLoad, OpenText LoadRunner, Gatling Enterprise, Burp Suite Professional/Enterprise, Invicti, Acunetix, Qualys WAS) | Sift can be self-hosted for core workflows without per-seat SaaS pricing; paid tools may include managed services/support. |
| **Load testing** | Multi-protocol load generation, profiles, scenarios, SLA/regression gates, local/CI/self-managed distributed runs | Managed global load generation, hosted analytics, collaboration features (vendor-dependent) | Paid SaaS can simplify very large geographically distributed tests; Sift offers strong control and local/CI integration. |
| **Replay** | Built-in PCAP/HAR replay with pacing, filters, validation | Often part of broader APM/performance platforms or separate tooling | Sift includes replay as a first-class CLI workflow. |
| **Security scanning** | Integrated scan/pentest/scanner commands with authorization and audit controls | Commercial DAST platforms with larger managed vuln intelligence, enterprise workflows, vendor SLAs/support | Sift is strong for integrated engineering workflows; commercial platforms may offer broader managed coverage/governance. |
| **Evidence & verification** | VPMP v1 attestations with Merkle-locked samples, offline replay (independent Go, Python and JavaScript verifiers), a transparency log with witness cosigning, signed certificates with revocation/issuer checks | Not always a primary feature in load-testing products; audit features vary in security products | Sift emphasizes reproducible, tamper-evident run/evidence workflows, and a third party can verify a result without trusting the operator. |
| **Planning/observability insights** | Digital twin what-if simulation and opt-in host correlation helpers | Capacity planning/observability often provided by separate APM/SRE platforms | Sift provides lightweight, report/evidence-oriented analysis close to test workflows. |
| **Operations** | Self-hosted dashboard, metrics endpoints, deploy assets (Docker/K8s/systemd) | Hosted dashboards, team management, SSO/RBAC/governance (plan-dependent) | Paid platforms may reduce ops overhead; Sift provides operator control and portability. |
| **Extensibility** | Open codebase (core), Go API, YAML scenarios, scripts | Vendor SDKs/plugins/integrations vary | Sift is customizable in-repo; paid ecosystems vary in openness and flexibility. |

> **Note:** This is a high-level comparison. Evaluate against your exact requirements (scale, compliance, integrations, support, and budget).

---

# Sift v2.3.0-sovereign-shield

[![Go 1.26+](https://img.shields.io/badge/Go-1.26+-00ADD8?logo=go&logoColor=white)](https://go.dev/dl/)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey.svg)]()
[![Version](https://img.shields.io/badge/Version-2.3.0-sovereign-shield-green.svg)](https://github.com/asadbekabdulboqiyev/sift/releases/tag/v2.3.0-sovereign-shield)

**Verifiable load & security evidence for systems you own.**

> **Authorized testing only.** Use Sift only against systems you own or have explicit written permission to test. Unauthorized load generation, scanning, or exploitation attempts may be illegal and harmful.

![Sift Dashboard — Overview](docs/images/01-overview-run-console.png)

---

## Start here

Sift runs load and security checks against systems you own, then seals the results into an offline-verifiable evidence bundle.
Install all six binaries from a checkout: `./scripts/install-local.sh` (or `make install`). A single `go install .../cmd/sift@latest` installs only `run`; `replay`, `scan`, `dashboard`, `master` and `worker` are separate executables (other options in [Installation](#installation)).
Try the local demos: `make demo-industrial` (one offline command: `sift doctor` -> sealed adversary report -> `ss-cert/v6` PDF/JSON/W3C VC/X.509 bundle + a tampered copy the verifier refuses -> verified load evidence; artefacts land in `demo-artifacts/`), `make demo-verified` (seal, verify, tamper, restore) and `make demo-sla` (SLA gate on/off).
One SLA-gated flow: `./scripts/one-flow.sh --url http://127.0.0.1:8090/health --p99-ms 2000 --error-pct 5` (the sealed bundle is the evidence; it ends with `SLA: HA/YO'Q`, the measured p99 and the error rate).
New here? The [Documentation map](#documentation-map) gives one line per document.

## Table of Contents

- [Start here](#start-here)
- [Overview](#overview)
- [Key Capabilities](#key-capabilities)
- [What's Included in 2.0.0 (sovereign)](#whats-included-in-200-sovereign)
- [What's Included in 1.2.1 (hardened)](#whats-included-in-121-hardened)
- [What's Included in 1.2.0 (banking-suite)](#whats-included-in-120-banking-suite)
- [What's Included in 1.1.0 (institutional)](#whats-included-in-110-institutional)
- [What's Included in 1.0.0 (industrial)](#whats-included-in-100-industrial)
- [What's Included in 0.20.2](#whats-included-in-0202)
- [What's Included on the one-flow branch (unreleased)](#whats-included-on-the-one-flow-branch-unreleased)
- [What's Included in 0.20.1](#whats-included-in-0201)
- [What's Included in 0.19.0](#whats-included-in-0190)
- [What's Included in 0.18.7](#whats-included-in-0187)
- [What's Included in 0.18.4](#whats-included-in-0184)
- [Comparison with Paid Alternatives](#comparison-with-paid-alternatives)
- [System Requirements](#system-requirements)
- [Installation](#installation)
  - [macOS](#macos)
  - [Linux](#linux)
  - [Windows](#windows)
  - [Install from Source](#install-from-source)
  - [Install with Go](#install-with-go)
  - [Release Binaries and Verification](#release-binaries-and-verification)
  - [Docker](#docker)
  - [Docker Compose (Fleet/Dashboard)](#docker-compose-fleetdashboard)
  - [Kubernetes / Helm](#kubernetes--helm)
  - [systemd (Distributed Worker)](#systemd-distributed-worker)
  - [Package Manifests](#package-manifests)
  - [Verify Installation and Update on macOS](#verify-installation-and-update-on-macos)
- [Quick Start](#quick-start)
- [Interactive Mode](#interactive-mode)
- [Command Reference](#command-reference)
  - [Core Commands](#core-commands)
  - [Individual Security Scanners](#individual-security-scanners)
  - [Trust, Authorization, and Evidence Commands](#trust-authorization-and-evidence-commands)
  - [Other Commands](#other-commands)
- [Load Testing (`run`)](#load-testing-run)
- [YAML/JSON Scenarios](#yamljson-scenarios)
- [Replay (`replay`)](#replay-replay)
- [Scan (`scan`) and Pentest (`pentest`)](#scan-scan-and-pentest-pentest)
- [Web Dashboard](#web-dashboard)
- [Capacity Digital Twin (`simulate`)](#capacity-digital-twin-simulate)
- [Host X-Ray (`xray`)](#host-x-ray-xray)
- [Distributed Mode (Master/Worker)](#distributed-mode-masterworker)
- [Authorization, Audit, Certificates, and Admin Controls](#authorization-audit-certificates-and-admin-controls)
- [Signed Baselines & Drift Gate (`baseline`)](#signed-baselines--drift-gate-baseline)
- [Verifiable Evidence (VPMP v1)](#verifiable-evidence-vpmp-v1)
- [Go Library API](#go-library-api)
- [Reports, Artifacts, SLA Gates, and Exit Codes](#reports-artifacts-sla-gates-and-exit-codes)
- [Configuration and Environment Variables](#configuration-and-environment-variables)
- [Deployment and Infrastructure Hardening](#deployment-and-infrastructure-hardening)
- [Project Structure](#project-structure)
- [Documentation](#documentation)
  - [Documentation map](#documentation-map)
- [Build, Test, and Development](#build-test-and-development)
- [Troubleshooting](#troubleshooting)
- [Security Policy](#security-policy)
- [Contributing](#contributing)
- [License and Maintainers](#license-and-maintainers)

---

## Overview

**Sift** is the **v2.3.0-sovereign-shield Banking & Sovereign Security Assurance Platform**: a self-hostable Go toolkit that measures a system under load, attacks it like an adversary, and seals every result into evidence a third party can verify offline.

It is built for bank security teams, SOC analysts, QA engineers and auditors who must prove *what was measured, on which target, with which authority, and that nobody edited it afterwards* - on air-gapped networks, with no SaaS dependency.

The platform in one line: **measure -> attack -> judge -> seal -> verify**, across four pillars:

- **Load & performance** - multi-protocol high-throughput engine (HTTP/HTTPS, WebSocket, gRPC, TCP, UDP) with profiles, YAML scenarios, SLA/regression gates and a measured 118,487 req/s loopback median on an M2 laptop.
- **Banking & adversary security** - non-destructive MITRE ATT&CK emulation, BOLA/IDOR, business-logic and ISO 8583 fuzzing, SOAP/WSDL checks, attack-surface drift scheduling, 360 degree audits and a one-command pentest.
- **Inline API protection & deception** - `sift shield`, a reverse-proxy gateway that blocks synchronized race-spend bursts, injection and parameter tampering (SQLi, SSTI, XXE, path traversal, JWT `alg:none`, mass assignment) in real time, can run as a zero-risk shadow mirror or absorb attackers into a stateless decoy honeypot (`--gluttony`), seals signed forensic receipts, records every event in the hash-chained audit trail and dispatches it to SIEM.
- **Zero-config audit autopilot** - `sift audit https://bank.example` runs read-only BAS, BOLA/business-logic probes and a bounded load check under the circuit breaker, then writes a complete `ss-cert/v6` bundle (JSON + A4 PKCS#7 PDF + W3C VC) with no complex flags.
- **Institutional evidence** - VPMP v1 bundles, `ss-cert/v6` certificates (PDF PKCS#7, W3C VC 2.0, X.509), a transparency log with revocation and issuer statements, verified independently by Go, Python and the browser Trust Portal.
- **Sovereign & HA operations** - M-of-N quorum, Shamir break-glass, air-gap dial guard, mlock, Vault/KMS/HSM signers, PostgreSQL + S3 HA storage, a distributed kill switch, LDAP/SAML SSO, SIEM, SMTP/HMAC alerting and `sift doctor`.

**Architecture at a glance.** One scenario flows through the engine (pooled transports, per-user sessions and pre-warmed connections, every dial under the guard's authorization and emergency latch); measurements become telemetry and, optionally, Merkle-locked VPMP samples; the assessment layer turns them into scores and findings; the certificate layer signs the result with Ed25519 (`ss-cert/v6`) and can anchor it in an RFC 6962 transparency log; independent verifiers (Go CLI, Python standalone, browser Trust Portal) recompute every claim from the artifact alone. The CLI and the dashboard are two front ends over the same APIs, and enterprise state (quorum, trust, the shared emergency latch, HA storage) lives in the Sift home directory or PostgreSQL.

## Key Capabilities

### Sift v2.3.0-sovereign-shield

#### 1. Unified high-throughput engine
- **Zero-allocation hot path:** tiered `sync.Pool` response buffers, recycled request header maps, pooled metric samples and pooled buffer wrappers keep steady-state GC pressure flat at 100k+ RPS.
- **118,487 req/s** median loopback (100 users, 5 s, demo `/health`, Apple M2; wrk2 194,155, k6 100,014, Locust 3,917 in the same smoke - see [Benchmarks](#benchmarks-same-host-loopback)).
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

Measured with `scripts/bench-compare.sh` (fresh demo server per repetition, cooldown between reps, median of 3, native per-tool parsing), 100 virtual users for 5 seconds against demo-store `/health`, on an Apple M2 laptop. Client and target share the machine, so read these as direction, not lab results:

| Tool | Median req/s | Errors |
|---|---|---|
| wrk2 | 194,155 | 0 |
| **Sift** | **118,487** | 0 |
| k6 | 100,014 | 0 |
| Locust | 3,917 | 0 |

In this loopback smoke Sift is ~1.6x behind wrk2 (a minimal C client), ~18% ahead of k6 and ~30x ahead of Locust. Methodology and history: `docs/BENCHMARKS.md`.

---

## What's Included in 2.0.0 (sovereign)

**The sovereign release: from findings to protection and fixes.** Three
architectural capabilities, all pure Go stdlib and existing `internal/`
packages, no new external modules:

- **Automated virtual-patch & multi-language remediation engine
  (`internal/remediate`).** Every Sift finding class - BOLA/IDOR,
  double-spend race, GraphQL batching, PCI-DSS PAN/PINFL, JWT/FAPI,
  SQLi/SSTI/XXE, SOAP and missing security headers - maps to instant virtual
  patches (**Sift Shield policy**, **Nginx `location`/header rule**, **Envoy
  RBAC/rate-limit filter**) and to secure code patches in **Go**, **Java
  (Spring Boot)**, **Node.js (Express)** and **Python (FastAPI)**. It is
  integrated into the pentest and audit reports (JSON plus an HTML drawer),
  the `sift remediate <report.json> [--lang ...]` command, and the
  `ss-cert/v6` PDF Findings Annex (a concise remediation line per finding,
  never truncated).
- **WebSocket banking security & CSWSH fuzzer (`internal/scanner/wssec`).**
  A pure-stdlib RFC 6455 scanner: forged cross-origin `Origin` handshakes
  (CSWSH) with and without token binding, unauthenticated and privileged
  frame subscriptions, frame injection, and a bounded message-burst
  rate-limit probe. Wired into `sift pentest --test-ws` and `sift audit`;
  hostile server frames (masked, reserved opcodes, oversized control frames,
  truncated frames, invalid UTF-8) are handled without a panic.
- **Interactive live bank topology & attack kill-chain graph.** A pure-SVG
  diagram in the institutional CISO console connects External/Mirrored
  traffic to the Gluttony Shield gateway and the five bank microservices plus
  the WebSocket stream. Node health (PASS / WARN / CRITICAL / SHIELDED) comes
  from `/api/fleet/status`, `/api/shield/status` and the sealed BAS
  kill-chain; clicking a node opens an inspector with its evidence, the
  auto-generated virtual patch and code remediation tabs
  (Go | Java | Node | Python | Nginx) served by `GET /api/remediate`.

## What's Included in 1.2.1 (hardened)

**Zero feature creep, hardening only.** v1.2.1 keeps every 1.2.0 capability and
closes the gaps around them:

- **Distinct role workspaces:** The Institution and The Operator are now real
  layouts, not just colour tokens. The institutional seat keeps the Bank Fleet
  matrix, the shield/quorum governance cards and the `ss-cert/v6` certificate
  controls; the operator seat hides those governance cards and promotes the
  direct high-throughput load and security runner (target URL, concurrency and
  duration controls, live RPS/p50/p95/p99, copy-ready CLI preview and direct
  JSON/HTML report export).
- **Sampled response DLP in `sift run`:** `--test-dlp` inspects a bounded 8KB
  sample of one in every hundred responses (deterministic modulo sampling), so
  the `sync.Pool` hot path keeps its allocation profile and throughput; a leak
  becomes a failing SLA entry with masked evidence only
  (`4111 **** **** 1111`). Off on raw benchmarks, on for banking dashboard runs
  and `sift audit`.
- **Hostile-input hardening:** new `-race` suites across the GraphQL, DLP,
  FAPI/JWT, shield, adversary and fleet engines cover malformed UTF-8, nested
  JSON bombs, truncated JWTs, adversarial Luhn data, concurrent audit
  cancellation and rapid EMERGENCY STOP/Reset toggling under load.

## What's Included in 1.2.0 (banking-suite)

**Every modern financial attack vector, one suite.** The banking-suite release
adds three engines and a fleet console on top of v1.1.0:

- **GraphQL banking API attack engine** (`internal/scanner/graphql`): bounded,
  read-only probes for alias/batching overloading (the OTP brute-force
  primitive), schema introspection with exposed banking mutations, and
  query-depth limits. Wired into `sift pentest --test-banking-suite` and the
  `sift audit <url>` autopilot.
- **PCI-DSS banking DLP** (`internal/scanner/bankdlp`): Luhn-validated PAN
  detection (Visa, Mastercard, Uzcard `8600`, Humo `9860`) with masked-number
  exclusion, labeled CVV and track data, Uzbek PINFL (JShShIR) and mod-97
  IBANs. Every finding maps to `PCI-DSS v4.0 Req 3.4`/`3.2` and `O'RQ-547`, and
  only a masked form is ever reported - raw digits stay in memory. Enforced in
  the shield's response path and the audit autopilot.
- **FAPI & JWT auditor** (`internal/scanner/fapi`): alg:none acceptance, `kid`
  traversal/SQLi, `jku`/`x5u` key spoofing, expired-token acceptance, a
  weak-HMAC-secret dictionary (with re-signed admin/expired forgeries), PKCE
  `S256` enforcement and DPoP / `Idempotency-Key` advertisement.
- **Bank Microservice Fleet matrix** in the CISO Overview: five services
  (Auth & OAuth2 Gateway, Card Processing ISO-8583, Mobile GraphQL API,
  Transfers & Payments, Open Banking FAPI) with per-service assurance grade,
  shield policy status, DLP status and one-click **Audit Entire Bank Fleet**
  (`GET /api/fleet/status`, `POST /api/fleet/audit`, registry in
  `$SIFT_HOME/fleet.json`).
- **Shield policy set 8:** GraphQL alias-burst refusal (`429`) and response DLP
  redaction (`X-Sift-DLP`, `dlp_redactions`, audit + SIEM with kinds only).

## What's Included in 1.1.0 (institutional)

**Inline protection, institutional evidence and the CISO console.** The
institutional release turns Sift from a pre-deployment verifier into a runtime
guard as well, and rebuilds the console around the institutional operator:

- **Inline API protection gateway (`sift shield`)**: a reverse proxy in front
  of a bank API that refuses synchronized race-spend bursts (`429`), blocks
  SQLi, SSTI, XXE, path traversal, forged `alg:none` JWTs and mass assignment
  (`403`), records every event in the hash-chained audit trail and dispatches
  it to the configured SIEM sink.
- **Deception modes**: `--mode mirror` (a zero-risk shadow tap that answers
  `202` and never dials the upstream) and `--gluttony` (a stateless decoy
  honeypot), with bounded LRU bans, Ed25519-signed forensic receipts and a
  7-policy inspection set.
- **Zero-config audit autopilot (`sift audit <url>`)**: read-only BAS,
  BOLA/business-logic probes and a bounded load check under the circuit
  breaker, emitted as a complete `ss-cert/v6` bundle (JSON + A4 PKCS#7 PDF +
  W3C VC) under the same authorization gate as every assessment.
- **Workspace role cards**: *The Institution* (Institutional Banking) and
  *The Operator* (Standalone Engineering) as collectible vertical cards, opened
  with the top-left trigger, `Alt+M` or on first launch; the choice persists
  `ss_mode`/`ss_vibe` and shifts the console accent tokens. The posture only
  changes what is shown - every security gate stays armed in both.
- **Institutional CISO Overview**: assurance, verification, inline gateway and
  governance posture cards, one inline assessment bar and a structured audit
  stream fed by the certificate history, the shield counters, the circuit
  state and live BAS stages, with one-click `ss-cert/v6` PDF generation.
- **`ss-cert/v6` PDF rebuilt**: one authoritative header, the full regulatory
  compliance matrix with coloured PASS/FAIL/NOT_TESTED cells, the complete
  cryptographic provenance / PKCS#7 seal with a centred QR caption, and
  word-wrapped cells - no truncated strings, no border overflow, balanced A4
  pages.

The per-change list is in [CHANGELOG.md](CHANGELOG.md) and the signed release
is [v2.3.0-sovereign-shield](https://github.com/asadbekabdulboqiyev/sift/releases/tag/v2.3.0-sovereign-shield).

## What's Included in 1.0.0 (industrial)

**Banking application security & assurance packages**

- **BOLA/IDOR differential scanner** (`internal/scanner/bola`): replays one
  user's API requests as a second user and unauthenticated, comparing status,
  structural JSON shape and sensitive-field leakage; flags Broken Function
  Level Authorization on admin-shaped functions. Zero-false-positive rules:
  a 401/403 for the second user is never a finding.
- **Financial business-logic fuzzer** (`internal/scanner/bizlogic`): hostile
  amount/currency mutations (negative, sub-cent, integer overflow, currency
  mismatch), multi-step YAML payment flows with step-skipping and state-replay
  checks, and OTP evasion via forwarding-header spoofing and parameter
  pollution. A mutation counts only when the server accepts it (2xx plus a
  success marker or an echoed amount).
- **Attack-surface drift** (`internal/drift`): compares a signed baseline with
  a fresh scan (endpoints, ports, TLS ciphers, findings, CVEs), ranks TLS
  downgrades, emits deterministic alerts through pluggable emitters (SIEM or
  ticketing bridges), and provides a persistent interval scheduler core
  (`Engine.Tick`) for a dashboard or master loop.
- **Institutional certificates** (`ss-cert/v6`, the default): the signed
  payload adds an X.500 issuer DN, an RFC 4122 serial, the subject URI with
  resolved IP and TLS fingerprint, a validity window, the assessment mode, an
  assurance grade, the regulatory compliance matrix (ISO/IEC 27001:2022,
  PCI-DSS v4.0, OWASP ASVS 4.0, Data Localization O'RQ-547), quorum officer
  sign-offs and an RFC 6962-style Merkle root. `sift certificate export`
  emits a W3C Verifiable Credential 2.0 (`--format w3c-vc`) or an RFC 5280
  X.509 attestation under OID 1.3.6.1.4.1.99999.1 (`--format x509-pem`), and
  v6 PDFs carry a real PKCS#7 / CMS detached signature over their
  `/ByteRange` (verifiable with `openssl cms -verify -binary`). The browser
  Trust Portal and `verify/standalone/sift_verify.py --certificate` verify v6
  too; `--v5`/`--v4` still issue the legacy formats.
- **Banking HTTP transport** (`internal/httpclient`): mutual TLS client
  certificates (PEM or PKCS#12) and OAuth2/OIDC access tokens that refresh on
  401 with rotated refresh-token persistence and single-flight refresh under
  concurrency. Wired into `sift run` and `sift pentest` (`--mtls-*`,
  `--oauth2-*`) through one transport factory, so the load engine, its
  pre-warm ring, per-user sessions, the pentest probe/crawler/banking probes
  and the scanner clients all carry the same TLS material; the token refresh
  shares the guarded dialer (air-gap + circuit breaker) of every other
  request, and secrets are redacted from the audit trail and CLI summaries.
- **Egress guard rails** (`internal/guard`): air-gapped mode denies external
  egress at dial time (private ranges only, every block audited to
  `airgap-audit.jsonl`), and a sliding-window circuit breaker trips on the
  target's error rate or p99 latency so a failing target aborts the run.
- **Quorum approvals**: the adversary engine refuses state-changing canaries
  on a production target without a quorum approval, and
  `sift quorum split-recovery|recover` provides Shamir break-glass recovery.
- **Zero-allocation hot path** (`internal/engine`): tiered `sync.Pool` buffers
  plus pooled request headers, metric samples and buffer wrappers;
  `BenchmarkEngineHotPathAlloc` and a bounded-allocation test pin it.
- **Distributed kill switch** (`internal/guard`, `internal/latchsync`,
  `internal/storage`): the emergency latch is shared through PostgreSQL
  (`-enterprise-dsn` / `$SIFT_DATABASE_URL`) so one replica's EMERGENCY STOP
  stops all of them, while dials keep reading one atomic.
- **Signed alerting** (`internal/alerting`, `internal/alertwire`): RFC 5321
  SMTP (STARTTLS/implicit TLS) and HMAC-SHA256 webhooks for latch, quorum and
  drift events, configured from the environment.
- **`sift doctor`**: pre-flight diagnostics for bank deployments (fd limits,
  mlock, key permissions, trust store, clock/NTP skew, and Vault/PostgreSQL/
  S3/SIEM reachability with `--enterprise`).

**Also in this line (v0.22.0-sovereign)**

- **Adversary emulation**: `sift simulate-attack --target <url> --authorized <ticket>`
  runs a bounded, non-destructive MITRE ATT&CK kill chain (strict same-host
  containment, read-only by default, sealed Ed25519 report, optional SIEM
  dispatch).
- **YAML race_burst step**: `sift run --config` scenarios can fire a
  synchronized transfer burst (`type: race_burst`, `race_concurrency`,
  `race_idempotency_key`); a confirmed double-spend fails the step and feeds
  the SLA gate.
- ISO 8583 message engine: `sift iso8583 decode|fuzz`.
- SOAP/WSDL checks and the synchronized race-spend detector:
  `sift pentest --soap-wsdl <file> --test-race-spend --race-url <url>`.
- `sift quorum split-recovery|recover` (Shamir break-glass) and
  `make repro` (bit-for-bit reproducible builds with in-toto provenance).

Hybrid post-quantum signatures (ML-DSA-65) are **not** implemented: this
environment has no FIPS 204 implementation, and nothing claims them at runtime.
The drift scheduler's periodic loop is not wired into a long-running binary
yet: the scheduler core (`Engine.Tick`) and the alert emitter adapter exist,
and a deployment supplies the loop.

## What's Included in 0.20.2

**Trust Portal: the browser verifier reaches verifier-grade completeness**

- **Byte-exact HTML renderer in the browser verifier:** the JavaScript certificate verifier now re-renders the signed certificate page character for character (CSS taken verbatim from the Go renderer, Go's HTML-escaping semantics, identical field encoding), so the signed document body hashes identically in both implementations. The last documented Go⇄JS divergence is closed: a findings-reordered certificate is rejected by both verifiers, and `scripts/fuzz-cert-render.mjs` compares 150 random certificates per seed against the Go renderer.
- **Faithful QR encoder:** the verification QR is a complete port of `internal/sealqr` (all eight masks with the reference lost-point scoring, format/version bits, RS interleaving, data placement). `scripts/qr-matrix-compare.mjs` proves every module matrix matches Go and decodes each code back with jsQR, so the printed QR is proven scannable.
- **Timestamp and duration parsing match Go exactly:** a differential comparison against `time.Parse`/`ParseDuration` fixed leap-second acceptance, lowercase `t`/`z`, whitespace trimming, years below 100, comma fractions, 1-digit hours and duration overflow.
- **A whole certificate over multi-part QR:** a 101 KB certificate reassembles from fifty QR codes, and a collected-parts tray shows each partial group with a reset action.
- **No more misleading states:** a mid-chain issuer statement renders `INCOMPLETE CHAIN` and offers no pin; a rejected file no longer leaves the previous `VERIFIED` verdict standing; `#det=` deep links work from any origin; a single QR part is size-capped at 64 KiB.
- **Browser verifier hardening:** a Content-Security-Policy and `Referrer-Policy: no-referrer` are shipped with the page, and the seal's displayed values are checked exactly like the Go verifier does.
- **Installable and offline:** the Trust Portal ships a manifest and service worker, and a fully offline reload still verifies certificates (asserted in the browser test).
- **Accessibility:** axe-core (WCAG 2.0/2.1 AA) reports zero violations in Chromium and WebKit; the interface is keyboard-navigable with a skip link and visible focus.
- **Cross-browser proof:** every certificate scenario passes in Chromium, Firefox and WebKit (Safari's engine).
- **Reproducible build:** two builds of the page hash identically.
- **Benchmark report:** `web/trust-portal/BENCHMARK.md` records every comparison against the reference implementations (JSON encoding, HTML renderer, QR encoder, RFC 6962, Ed25519 edge cases, Go↔JS parity, the Go certificate tests, browsers, accessibility, offline).
- **Signed release with SBOMs:** v0.20.2 publishes per-archive SPDX SBOMs and cosign-signed bundles for checksums and every SBOM (produced locally by `scripts/release-local.sh` while the GitHub Actions billing issue blocks the CI release pipeline).
- **Trust Portal threat model:** `web/trust-portal/THREAT_MODEL.md` documents assets, trust boundaries, attack vectors (T1–T10) and residual risks (R1–R5).

## What's Included on the `one-flow` branch (unreleased)

Work merged after 0.20.2, keeping every older format verifiable:

- **`ss-cert/v5` certificates:** the display fields a reader sees (the verification URL and the organization) are signed, the seal template is bound by hash, and an embedded certificate is bound separately; `ss-cert/v1`-`v4` certificates verify forever.
- **Revocation stays outside the signed document:** the revocation status block renders outside the seal and is excluded from the document hash in both the Go and the JavaScript verifiers, so a revoked copy still verifies as the document that was signed; the revocation itself is authenticated by its attached proof or the status list, never by the page hash. `sift certificate revoke` no longer rewrites the stored page.
- **Signature-free verification QR:** the seal's QR carries the document digest and the issuer key id (40 bytes); the signature stays in the seal, so the code no longer depends on the image it attests.
- **`vpmp/v2` target witness:** the target signs each epoch's nonce and its arrival count, the verifier bounds the samples by those signed counts, and `--target-key` pins the witness key (without a pin the witness is reported as unpinned, never as an independent party).
- **Issuer statements v2:** each signed field is length-prefixed; `v1` statements keep verifying.
- **Pinned bundle verification:** `sift verify --expect-key <hex>` fails unless the bundle is signed by that key.
- **`scripts/one-flow.sh`:** one command for an SLA-gated run whose final evidence is the sealed bundle, pinned to the saved key; the pentest is opt-in (`--pentest --authorized <ticket>`), and no certificate is issued because `ss-cert` cannot bind a load bundle. `scripts/one-flow-test.sh` covers both the pass and the fail path.
- **Trust Portal:** a plain visit keeps the idle verdict (a URL without a payload is not an error), the sample certificate verifies in the browser, and simulating one tampered byte flips it to INVALID.

## What's Included in 0.20.1

**Thirteen intrusive probe families, active re-verification, and full Nuclei-template workflows**

- **Intrusive probe suite grew from 6 to 13 families:** SSTI, command injection, XXE, LDAP, XPath, NoSQL and host-header injection join CRLF, boolean/time SQLi, path traversal, SSRF and write methods. Every family is opt-in, bounded by one whole-scan budget, and reports `confirmed`/`high`/`heuristic` confidence instead of overclaiming.
- **Findings are re-verified, not just reported:** the verifier replays SSTI/command-injection URLs with an independent random pair (two evaluated pairs = `confirmed`) and replays LDAP/XPath/NoSQL payloads against a benign control (payload-only error = `probable`).
- **Nuclei-template parity kept measurable:** 12,216 of 12,230 `http/` templates load on the current corpus; `batteringram` payloads, xpath matchers/extractors, DNS/TCP/SSL protocols are supported, and a directory loads best-effort with each unsupported file reported instead of aborting the run.
- **Templates panel in the dashboard:** run one YAML template from the Security view and issue an `ss-cert/v3` certificate that covers **those findings only** (`profile: templates`), with JSON/HTML/PDF downloads.
- **Attestation deepened:** `ss-cert/v3` evidence tuples, structured signed confidence, signed revocation statements (a revoked certificate reports `REVOKED` offline and in the dashboard), issuer key statements with validity windows enforced at signing time, and RFC 6962 transparency-log inclusion/consistency/witness/bundle verification.
- **Dashboard reliability:** a per-action 403 (for example a loopback scan refused by policy) no longer locks the whole UI, and a fast templates run keeps a monotonic duration on Windows.
- **Performance:** the guard-proxy hop left the controlled stdlib transport (the dialer's Control hook checks the destination socket itself), measured 32.4k -> ~110-118k req/s on the same loopback smoke.
- **Security gate tightened:** the gosec baseline was regenerated with the pinned v2.29.0, leaving zero frozen findings, so any new error-level finding fails CI immediately.

## What's Included in 0.19.0

**Live Cyber-Audit War Room, attack-surface risk scoring, and capacity-limit scans**

- **Live Cyber-Audit War Room:** a running 360° audit streams fine-grained `weakness`, `load` and `seal` events (SSE with sequence-based replay, plus a polling fallback) into one live dashboard view: a growing attack graph, a breaking-point meter, and the real three-step seal (Ed25519 signature, STL Merkle anchor, witness cosignature) performed before the run is announced complete.
- **Attack Surface Graph v2:** every path carries a 0-10 priority score and confidence, MITRE ATT&CK + OWASP + CWE mapping, and `replayable`/`state_changing` PoC flags; the graph is schema-versioned (`sift.attack-surface/v1`) with metrics, stronger secret redaction, impact filtering, chain-aware search and JSON export.
- **`--find-limit` capacity scan:** one flag turns a run into a doubling staircase that stops at the first crash stage, so the capacity limit is found without computing a plan by hand; `--stop-on-crash` applies the early stop to manual step plans.
- **HTTP/3 (QUIC) detection:** an opt-in passive capability probe (`sift pentest --passive --http3`) that runs the Alt-Svc check and a real QUIC handshake entirely through the Guard's dial-time authorization, rate limit and accounting.
- **Durable 360° jobs:** terminal jobs persist under `$SIFT_HOME/audit360/jobs` and survive dashboard restarts (interrupted runs are restored as failed, honestly); the dashboard JavaScript gained a node-based unit battery wired into `go test`.

![Live Cyber-Audit War Room, sealed](docs/images/12-warroom-sealed.png)

## What's Included in 0.18.7

**Verifiable trust end to end: transparency log, revocation and issuer identity**

- **Transparency log (`sift translog`):** an RFC 6962 Merkle log with Ed25519 signed tree heads, inclusion and consistency proofs, a persistent hash-chained store, and witness cosigning that refuses rollback, same-size forks and changed log keys.
- **Portable proof bundles:** `sift translog bundle|verify-bundle` prove an artifact is logged without access to the log. Bundles are embedded in certificates and 360° reports, so each artifact carries its own proof.
- **Lifecycle anchoring:** `sift certificate` and `sift audit360 verify` anchor at issuance and check inclusion at verification (`--transparency`, `--require-transparency`, `--witness`, `--log-key`, `--witness-key`).
- **Revocation:** signed revocation statements (`sift certificate revoke`, `sift translog revoke`) with embedded proofs; a revoked artifact reports `REVOKED` (exit 1) in the CLI, the dashboard and the browser verifier.
- **Issuer statements and key rotation:** `sift issuer init|rotate|verify|show` publish a signed, chained key set with per-key status (active / superseded / compromised) and validity windows.
- **Trust store follows statements:** `sift trust add --statement` pins an issuer once, `sift trust sync` follows later rotations, and keys are accepted only inside their window: a retired key explains signatures made before retirement, a compromised or expired one never.
- **Automatic breaking-point forecast:** every completed run carries a `breaking_point` block (safe limit, crash point, headroom, bottleneck signal, projected curve), shown as a card with an SVG load-to-crash curve.
- **Dashboard:** trust-store, issuer-lifecycle and unified certificate timeline panels, plus `/api/trust` and `/api/timeline`; supplementary panels are collapsed under "Additional information".
- **Printed provenance:** certificate HTML/PDF and 360° reports show the signer key, issuer sequence/status/window, transparency leaf and Merkle root, witness status, revocation state and offline verification commands.
- **Browser verifier** on `/verify`: an independent JavaScript implementation of the canonicalisation, Merkle path and Ed25519 checks, exercised by the test suite under node.
- **OpenTelemetry** spans across the engine, dashboard and CLI.

## What's Included in 0.18.6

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

## System Requirements

### Runtime / Usage
- **Supported OS (source/binaries):** Linux, macOS, Windows (per project tooling and release targets)
- **Go (for source builds / `go install`):** Go **1.26.12+** (the module pins the patch: older 1.26 patches carry reachable stdlib advisories)
- **Network testing permissions:** Explicit authorization for target systems
- **File descriptor limits:** High-concurrency tests may require raising OS limits (e.g. `ulimit -n` on Unix-like systems)

### Optional Dependencies (feature-specific)
- **Node.js:** For verifier tooling/scripts in `web/verifier` and related checks (if you use those workflows)
- **Docker / Docker Compose:** For containerized runs and compose-based deployments
- **kubectl / Helm / Kubernetes cluster:** For Kubernetes/Helm deployments
- **Chrome/Chromium:** For browser-based pentest/crawl/auth features (`--use-browser`, browser auth flows)
- **Caddy/nginx/ingress controller/cert-manager:** For TLS termination and hardened external exposure (deployment-dependent)

---

## Installation

Sift can be installed in multiple ways depending on your environment and operational needs.

### macOS

#### Option A: Build from source (recommended for latest local state)
```bash
git clone https://github.com/asadbekabdulboqiyev/sift.git
cd sift
./scripts/install-local.sh 0.20.2
# or: make install
```
This builds all binaries, installs them to `$(go env GOBIN)` (or `$SIFT_INSTALL_DIR`), and performs macOS signing/launch checks.

#### Option B: Go install
```bash
for pkg in sift sift-replay sift-scan sift-dashboard sift-master sift-worker; do
  go install "github.com/asadbekabdulboqiyev/sift/cmd/${pkg}@latest"
done
export PATH="$PATH:$(go env GOPATH)/bin"
sift version
```
`replay`, `scan`, `dashboard`, `master` and `worker` are separate binaries; install all six.

#### Option C: Release installer script (review before running)
```bash
curl -fsSL -o install.sh https://raw.githubusercontent.com/asadbekabdulboqiyev/sift/v0.20.2/scripts/install.sh
less install.sh
./install.sh v0.20.2
```
Notes:
- The script downloads release archives, verifies checksums (and can verify signatures if `cosign` is installed), installs binaries, and performs macOS signature/launch validation.
- Use `SIFT_INSTALL_DIR` to control install location.

#### Option D: Build all binaries manually
```bash
git clone https://github.com/asadbekabdulboqiyev/sift.git
cd sift
./scripts/build-all.sh 0.20.2
# binaries in ./bin
```

### Linux

#### Option A: Build from source
```bash
git clone https://github.com/asadbekabdulboqiyev/sift.git
cd sift
./scripts/install-local.sh 0.20.2
# or: make build && copy ./bin/* to a PATH directory
```

#### Option B: Go install
```bash
for pkg in sift sift-replay sift-scan sift-dashboard sift-master sift-worker; do
  go install "github.com/asadbekabdulboqiyev/sift/cmd/${pkg}@latest"
done
export PATH="$PATH:$(go env GOPATH)/bin"
```
All six binaries are required for the `replay`, `scan`, `dashboard`, `master` and `worker` commands.

#### Option C: Release installer script
```bash
curl -fsSL -o install.sh https://raw.githubusercontent.com/asadbekabdulboqiyev/sift/v0.20.2/scripts/install.sh
less install.sh
./install.sh v0.20.2
```

#### Option D: Release archives (manual)
1. Download the appropriate archive for your OS/architecture from [GitHub Releases](https://github.com/asadbekabdulboqiyev/sift/releases).
2. Verify checksums (`checksums.txt`) and signatures if provided (`cosign`).
3. Extract the archive and place binaries in a directory on your `PATH` (e.g. `/usr/local/bin` or `~/.local/bin`).

### Windows

#### Option A: Go install
```powershell
foreach ($pkg in @('sift','sift-replay','sift-scan','sift-dashboard','sift-master','sift-worker')) {
  go install "github.com/asadbekabdulboqiyev/sift/cmd/$pkg@latest"
}
# Ensure %GOPATH%\bin or Go bin path is in PATH
sift version
```
Install all six binaries: `replay`, `scan`, `dashboard`, `master` and `worker` are separate executables.

#### Option B: Release archives (manual)
1. Download the Windows archive for your architecture from [GitHub Releases](https://github.com/asadbekabdulboqiyev/sift/releases).
2. Verify checksums/signatures if available.
3. Extract (ZIP) and add the extracted directory to your `PATH`.
4. Run `sift.exe version` (or `sift version` if extension resolution is configured).

#### Option C: Build from source
```powershell
git clone https://github.com/asadbekabdulboqiyev/sift.git
cd sift
go build ./cmd/sift
# Build additional binaries as needed (sift-dashboard, sift-master, etc.)
```

### Install from Source

```bash
git clone https://github.com/asadbekabdulboqiyev/sift.git
cd sift

# Build all binaries for current platform
./scripts/build-all.sh 0.20.2
# or
make build

# Optional: install locally (with macOS signing/launch checks on Darwin)
./scripts/install-local.sh 0.20.2
```

Produced binaries (local build): `Sift`, `Sift-dashboard`, `Sift-master`, `Sift-worker`, `Sift-replay`, `Sift-scan` (canonical names). Build/install scripts also create lowercase aliases: `sift`, `sift-dashboard`, `sift-master`, `sift-worker`, `sift-replay`, `sift-scan` for cross-platform CLI usage.

### Install with Go

```bash
for pkg in sift sift-replay sift-scan sift-dashboard sift-master sift-worker; do
  go install "github.com/asadbekabdulboqiyev/sift/cmd/${pkg}@latest"
done
export PATH="$PATH:$(go env GOPATH)/bin"
```

Alternatively, `./scripts/install.sh --go` installs the same six binaries from the module proxy. `go install .../cmd/sift@latest` alone is not enough: `replay`, `scan`, `dashboard`, `master` and `worker` are separate executables dispatched as siblings of `sift`.

### Release Binaries and Verification

Release packaging is configured in `.goreleaser.yaml` and may include:
- Platform archives for multiple binaries and OS/arch targets
- `checksums.txt` (SHA-256)
- SBOM artifacts and signatures (when release pipeline runs with configured tooling)

General verification workflow:
```bash
# Example (adjust artifact names)
sha256sum -c checksums.txt --ignore-missing

# If cosign signatures/certificates are present
cosign verify-blob \
  --certificate <artifact>.pem \
  --signature <artifact>.sig \
  <artifact>
```

Always download from the official repository release page and verify integrity before installation.

### Docker

#### Build images from source
```bash
# Main/all-in-one image (per Dockerfile)
docker build -t sift:0.20.2 .

# Distributed images
docker build -f Dockerfile.master -t sift-master:0.20.2 .
docker build -f Dockerfile.worker -t sift-worker:0.20.2 .
```

#### Run examples
```bash
# CLI help
docker run --rm sift:0.20.2 --help

# Dashboard (bind to localhost on host)
docker run --rm -p 127.0.0.1:8888:8888 sift:0.20.2 dashboard -listen 0.0.0.0:8888 --insecure
```

> Container defaults, entrypoints, and exposed ports may differ by image. Review the corresponding `Dockerfile`/compose configuration before production use.

### Docker Compose (Fleet/Dashboard)

A sample compose file is provided at `deploy/docker-compose.yml`.

```bash
docker compose -f deploy/docker-compose.yml build
docker compose -f deploy/docker-compose.yml up -d
```

A hardened overlay is also provided for TLS-terminating reverse-proxy exposure patterns:
```bash
# Public-style secure overlay (configure domain/TLS first)
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.secure.yml up -d

# Local validation overlay (no public DNS/ACME)
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.secure.yml -f deploy/docker-compose.secure.local.yml up -d
```

Important notes:
- Review networking, auth, token, and security settings before use.
- Secure overlays require proxy/TLS configuration (see `deploy/reverse-proxy/` and `docs/DEPLOYMENT-HARDENING.md`).
- Some master/worker healthcheck/flag behaviors depend on binary capabilities; validate against your built image/version.

### Kubernetes / Helm

Kubernetes assets are provided under `deploy/`:
- Helm chart: `deploy/charts/sift/`
- Ingress template: `deploy/charts/sift/templates/ingress.yaml` (`ingress.*` values)
- CRD/operator assets: `deploy/crds/`, `deploy/operator/`
- HPA example: `deploy/hpa/worker-hpa.yaml`

Typical workflow (adapt to your cluster and image registry):
```bash
# Example Helm install (local chart)
helm upgrade --install sift deploy/charts/sift \
  --namespace sift --create-namespace
```

Before deploying:
- Review chart values (`deploy/charts/sift/values.yaml`)
- Configure images, resources, security context, networking, and ingress/TLS as needed
- Validate RBAC/CRD/operator requirements for your environment
- Consult `docs/K8S.md`, `docs/DISTRIBUTED.md`, and `docs/DEPLOYMENT-HARDENING.md`

### systemd (Distributed Worker)

A systemd unit and env template are provided for worker nodes:
- `deploy/systemd/sift-worker.service`
- `deploy/systemd/worker.env.example`

High-level setup:
```bash
# Install binary (example path used by unit)
sudo install -m 0755 ./bin/Sift-worker /usr/local/bin/Sift-worker

# Create config directory and env file
sudo mkdir -p /etc/Sift /var/lib/Sift
sudo cp deploy/systemd/worker.env.example /etc/Sift/worker.env
sudoedit /etc/Sift/worker.env

# Install and start service
sudo cp deploy/systemd/sift-worker.service /etc/systemd/system/sift-worker.service
sudo systemctl daemon-reload
sudo systemctl enable --now sift-worker
sudo systemctl status sift-worker
```

Review and harden user/group creation, file permissions, `NOFILE` limits, and network exposure according to your environment.

### Package Manifests

Repository includes packaging manifests/templates under `packaging/`:
- Homebrew formula: `packaging/homebrew/sift.rb`
- Scoop manifest: `packaging/scoop/Sift.json`
- WinGet manifests: `packaging/winget/Sift.yaml`, `packaging/winget/Sift.installer.yaml`

These files are useful for packaging/distribution workflows, but availability in upstream package registries may depend on publication status. Check the repository/release documentation for current distribution channels.

### Verify Installation and Update on macOS

If you do not see new commands (`simulate`, `xray`) or new dashboard views (**Insights**, **Report**), verify the installed binary and running process:

```bash
# 1) Confirm which binary and version you are running
which -a sift
sift version
sift --help | rg "simulate|xray"

# 2) Rebuild and install latest local build (from repo root)
cd /path/to/sift
git pull
./scripts/build-all.sh 0.20.2
SIFT_INSTALL_DIR="$HOME/.local/bin" ./scripts/install-local.sh 0.20.2
./scripts/install-local.sh 0.20.2

# 3) Verify again
sift version
```

If the dashboard UI looks outdated:
```bash
# Restart dashboard with the updated binary
pkill -f "sift dashboard" || true
pkill -f "Sift-dashboard" || true
sift dashboard -listen 127.0.0.1:8888
# or: Sift-dashboard -listen 127.0.0.1:8888
```
Then open `http://127.0.0.1:8888` and **hard refresh** (`Cmd+Shift+R`) to clear cached UI assets.

---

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

## Interactive Mode

Run `sift` without arguments in a terminal to open the interactive menu:

1. **CLI** — Guided/run load test and view report in terminal
2. **WEB** — Open real-time dashboard in browser
3. **AUTH** — Certificate, authorization, audit, and verification workflows
4. **TOOLS** — GitOps reporting
0. **Quit**

Notes:
- **WEB** mode opens the dashboard immediately using default or previously saved settings.
- **TOOLS** options may require external services/credentials (e.g. a GitHub token).

---

## Command Reference

```bash
sift <command> [flags]
sift --help
sift <command> --help
```

### Core Commands

| Command | Description |
|---|---|
| `run` | Load testing (HTTP/gRPC/WebSocket/TCP/UDP via config/scenario support) |
| `replay` | Replay captured traffic from PCAP/HAR |
| `scan` | TLS/WAF/HTTP/security scanning |
| `pentest` | One-command professional security assessment workflow |
| `dashboard` | Real-time web dashboard |
| `master` | Distributed coordinator |
| `worker` | Distributed worker node |
| `simulate` | Capacity digital-twin / what-if simulation from Sift reports (**estimates**) |
| `xray` | Opt-in host observability snapshots and correlation (aggregate, no eBPF loading) |
| `doctor` | Pre-flight deployment diagnostics: fd limits, mlock, key permissions, trust store, clock/NTP skew and `--enterprise` service reachability (Vault, PostgreSQL, S3/MinIO, SIEM); `--json` for automation |

### Individual Security Scanners

| Command | Description |
|---|---|
| `fuzz` | HTTP fuzzing (scope-gated) |
| `dirbust` | Directory/file brute forcing (scope-gated) |
| `jwt` | Offline JWT weakness analysis |
| `graphql` | GraphQL introspection/security checks |
| `websocket` | WebSocket security checks |
| `crawl` | Site crawling and endpoint/form discovery |
| `subdomain` | Passive subdomain enumeration |
| `portscan` | TCP port/service scanning |
| `sslscan` | TLS certificate/configuration analysis |

> Scanner commands share common gate/output flags (command-dependent), such as authorization/policy/audit flags, allowlists, dry-run, rate/budget controls, and JSON output options.

### Trust, Authorization, and Evidence Commands

| Command | Description |
|---|---|
| `authorize` | Manage target authorization policy/approvals |
| `audit` | Show or verify authorization audit trail |
| `keygen` | Generate coordinator/operator key material (Ed25519 PEM) |
| `verify` | Verify VPMP evidence bundles |
| `baseline` | Signed golden-run baselines + CI drift gate (`save`/`check`/`list`/`verify`) |
| `certificate` | Issue/verify signed assessment certificates (`ss-cert/v6`; export `w3c-vc`/`x509-pem`) |
| `quorum` | M-of-N cryptographic approval: `request`/`approve`/`status`/`list`, `split-recovery`/`recover` break-glass |
| `issuer` | Issuer key statements: `init`/`rotate`/`verify`/`show` |
| `translog` | RFC 6962 transparency log: `append`/`sth`/`prove`/`verify`/`anchor`/`witness`/... |

### Other Commands

| Command | Description |
|---|---|
| `admin` | Local admin controls (code/status/unlock/lock, depending on configuration) |
| `healthcheck` | Probe a URL for health (container HEALTHCHECK) |
| `simulate-attack` | Bounded, non-destructive adversary emulation (sealed report) |
| `iso8583` | ISO 8583 card-switch message engine: `decode`/`fuzz` |
| `intel` | Import signed offline intelligence bundles |
| `help` | Show help |
| `version` | Show version |

---

## Load Testing (`run`)

### Examples

```bash
# Basic HTTP load test
sift run --url https://api.example.com --users 100 --duration 60

# Constant RPS mode
sift run --url https://api.example.com --profile constant-rps --target-rps 1000 --duration 30

# Ramp-up with SLA gate
sift run --url https://api.example.com --profile linear-ramp --users 1000 --ramp-up 30 --duration 90 \
  --expect-p99-ms 200 --expect-error-rate 1

# Staircase: climb the load and find the breaking point (--steps implies --profile step)
sift run --url https://api.example.com --steps 5,10,20,40 --step-duration 10

# Capacity scan: start at 10 users, double each stage and stop when the site breaks
sift run --url https://api.example.com --find-limit --users 10 --step-duration 10

# Same early stop for a hand-written staircase plan
sift run --url https://api.example.com --steps 5,10,20,40 --step-duration 10 --stop-on-crash

# Baseline comparison (regression gate)
sift run --url https://api.example.com --users 50 --duration 30 \
  --compare reports/baseline.json --regress-pct 20

# Run using a scenario file
sift run --config examples/login-flow.yaml

# Dashboard-backed run
sift run --url https://api.example.com --users 50 --duration 60 --mode dashboard -listen 127.0.0.1:8888
```

### Capacity scan (`--find-limit`)

`sift run --url ... --find-limit` turns a run into a staircase that starts at
`--users` and doubles the user count (8 stages by default, `--stages N` to
change it, capped at the user maximum) and stops after the first stage that
crosses a crash threshold
(p99 > 2000 ms or > 5% errors). Every stage prints its own p99 and error rate
with a `safe` / `warning` / `crash` verdict, and the report's Breaking Point
card carries a one-sentence verdict, e.g. *"Measured: breaks at stage 4 (16
users); safe up to 4."* The dashboard exposes the same scan as a single
**Find limit automatically** checkbox on the `step` profile; `--stop-on-crash`
adds the early stop to a hand-written `--steps` plan.

### Common `run` Flags (high-level)

- **Target/config:** `--url`, `--config`, `--name`
- **Load shape:** `--users`, `--duration`, `--ramp-up`, `--profile`, `--target-rps`, `--spike-users`, `--spike-warmup`, `--spike-hold`, `--wave-period`, `--steps`, `--step-duration`, `--find-limit`, `--stages`, `--stop-on-crash`
- **Request:** `--method`, `--data`, `--header "Key=Value"` (repeatable), `--timeout`, `--keep-alive`
- **Accuracy/quality:** `--coordinated-omission`
- **Gates:** `--expect-p99-ms`, `--expect-error-rate`, `--expect-min-rps`, `--compare`, `--regress-pct`
- **Output:** `--report-dir`, `--timeline`, `--quiet`
- **Mode/UI:** `--mode cli|dashboard`, `-listen` / dashboard listen flags as supported

> Use `sift --help` and `sift run --help` for the authoritative, version-specific flag list.

---

## YAML/JSON Scenarios

Sift supports scenario-based execution for repeatable multi-step workflows and complex load shapes.

### Example Scenario

```yaml
name: login-flow
base_url: http://localhost:8080

variables:
  username: user1
  password: pass1

load_profile:
  type: linear-ramp
  users: 100
  duration: 60
  ramp_up: 20
  timeout: 10

steps:
  - name: login
    method: POST
    url: /api/login
    headers:
      Content-Type: application/json
    body: '{"username":"{{username}}","password":"{{password}}"}'
    extract:
      - name: token
        from: json
        path: data.token
    assertions:
      - type: status
        value: "200"
      - type: json_path
        value: data.token

  - name: profile
    method: GET
    url: /api/profile
    headers:
      Authorization: "Bearer {{token}}"

sla:
  max_p99_ms: 300
  max_error_rate_pct: 1
```

### Scenario Features (typical)
- Multi-step request chains per virtual user
- Variable substitution (`{{...}}`)
- Response extraction for later steps
- Assertions (`status`, `json_path`, `regex`, depending on step/context)
- Profile/SLA configuration
- Protocol-specific steps (e.g. HTTP, WebSocket, gRPC, TCP, UDP) depending on scenario schema

See `examples/` for real scenario files (`basic-get.yaml`, `login-flow.yaml`, `spike.yaml`, `grpc-test.yaml`, `websocket-test.yaml`, etc.).

---

## Replay (`replay`)

Replay captured traffic (PCAP/HAR) to reproduce realistic request patterns.

```bash
# Replay HAR at 10x speed
sift replay -input traffic.har -rate 10x

# Replay PCAP with higher concurrency and method filter
sift replay -input capture.pcap -rate 50x -concurrency 50 -methods GET

# Replay against a different target with validation
sift replay -input traffic.har -base-url https://staging.example.com -validate -assert-status 200
```

Common capabilities/flags (see `sift --help`): input file, rate, concurrency, filters, base URL override, assertions/validation, TLS options, output/report options.

---

## Scan (`scan`) and Pentest (`pentest`)

### `scan`
```bash
sift scan -target example.com -all
sift scan -target example.com -tls
sift scan -target example.com -all -json scan.json
```

`scan` focuses on TLS/WAF/HTTP/security-header analysis and fingerprinting-oriented checks.

### `pentest`
```bash
sift pentest --target https://example.com
sift pentest --target https://example.com --depth 3 --format all --verbose
sift pentest --target https://example.com --dry-run
```

`pentest` provides a broader multi-phase workflow (discovery, auth/crawl options, deep checks, enrichment/mapping, and reporting) with a **full per-weakness breakdown**: every discovered issue (headers/TLS/CORS, passive/intrusive/deep/sensitive-file, CVE/NVD, OWASP and other checks) is listed individually with severity, evidence, impact, remediation, and location/parameter/CWE/source/confidence as available across CLI, dashboard, certificates, and all report formats (JSON/HTML/Markdown/professional). Depth, output format, scope, and authenticated/browser options are command-specific; consult `sift pentest --help`.

> **Important:** Always run scans/pentests only with proper authorization and within approved scope.

![Dashboard Security Scanners](docs/images/04-security-1.png)

---

## Web Dashboard

### Institutional CISO console (v2.3.0-sovereign-shield)

The dashboard is the operator console of the platform: a left navigation rail (240 px, collapsible to 64 px), a sticky command bar with the workspace role trigger, the live posture (AIR-GAP, SIGNER, QUORUM, CIRCUIT), the workspace pill, a Dark/Light segmented switch and the EMERGENCY STOP, and a 1440 px workspace grid of KPI cards, split forms and live telemetry.

The workspace role switcher opens from the top-left trigger, with `Alt+M`, or on first launch: two collectible vertical cards (300x440, double-hairline frame, corner indices, inline engraved SVG portraits) present the two postures - **The Institution** (Institutional Banking, Obsidian Navy + Sovereign Gold) and **The Operator** (Standalone Engineering, Carbon Graphite + Cyan-Emerald). Selecting one persists `ss_mode`/`ss_vibe` and shifts the console accent tokens with a 200 ms transition; it also switches the workspace itself - the institutional seat keeps the fleet/governance/certificate cards, the operator seat hides them and moves the direct load runner to the top with its CLI preview and JSON/HTML report export - while every security gate stays armed in both. The Institutional CISO Overview leads with four posture cards (assurance grade, verification suite, inline gateway & circuit, governance & compliance), one inline assessment bar and a monospace audit stream fed by the certificate history, the shield counters and the live BAS stages. The shell keeps every existing panel and binding; the look is Tactical Obsidian Dark or Swiss-Banking Light. The institutional seat also carries the interactive Bank Service Topology & Attack Graph: a pure-SVG kill-chain map whose nodes are coloured from the fleet, shield and BAS feeds, and whose inspector drawer shows the auto-generated virtual patch with Go/Java/Node/Python/Nginx remediation tabs.

Sift 360° — 1-Click Security & Capacity Audit
The dashboard features **Sift 360° — 1-Click Full Audit** with a large target URL input (any `http(s)` target) and mode selection:
- **Passive** — non-intrusive checks only (no active load/breaking-point test); safe for passive assessment, capacity reported as skipped/not measured.
- **Standard** — requires explicit authorization confirmation and may run an active load/breaking-point test.

On start, an animated 4-stage progress tracker runs: **1. Scanning Security → 2. Testing Load Limit → 3. Calculating Resilience → 4. Sealing VPMP Certificate** (load stage is skipped in Passive). The Executive Audit Scorecard shows evidence-based split scores (including coverage), a resilience gauge (Green/Yellow/Red), breaking point/capacity in plain language (when measured), and **every detected weakness as an individual detailed finding** with source, evidence, business impact, and fix instructions, plus **prioritized recommended action notes** (included in sealed reports), **Download Signed JSON/HTML/PDF**, **Print / Export Verified Report**, and a verifiable VPMP badge/QR preview.

Quick actions: **Use VoltStore demo** (`http://127.0.0.1:8090`) and **Test 100-point demo site** (`http://127.0.0.1:8095`) to prefill/run a standard authorized audit against the local 100-point example target (start it first; see `examples/perfect_demo_site/`). Visual step-by-step guide (real screenshots): `http://127.0.0.1:8095/guide`.

Live progress: SSE (`/api/audit-360/stream?job_id=`) with polling fallback (`/api/audit-360/status?job_id=`). Safety/no-fabrication: cross-origin state-changing requests rejected, Standard requires authorization, unavailable metrics explicitly labeled. If a target refuses load traffic, capacity is reported as not measurable (see below).

#### Verifying a sealed 360° report

A downloaded report is sealed with Ed25519 over a SHA-256 digest of a canonical payload (`sift.audit360/v2`); the certificate id is the first 16 bytes of that digest. The dashboard seals every run with a persistent identity at `$SIFT_HOME/audit360-key.pem` (created on first use, mode `0600`), so all reports from one install name the same key.

```bash
# Intact? Recomputes the digest and checks the signature from the report alone.
sift audit360 verify report.json

# Intact and attributable? Also requires the signer to be the key you trust.
sift audit360 verify report.json --key <signer-pubkey-hex>

sift audit360 verify report.json --json     # machine-readable verdict
sift audit360 verify report.json --quiet    # exit code only
```

Any edit to a score, a finding, a note or the timestamp changes the payload and fails the check (exit `1`). The signer public key travels **inside** the signed payload, so without `--key` the answer is "this file is intact" — not "this came from Sift". Pin the key out of band to get attribution; the CLI prints that caveat instead of implying more than it proved. Reports sealed by earlier releases (per-run keys) still verify, because the payload and signature format are unchanged.

Start the dashboard:
```bash
sift dashboard
# default: http://127.0.0.1:8888
```

#### Auditing a target that refuses the audit traffic
If the target answers the load generator with `403`/`401`/`407`/`429` for the majority of requests, the ramp measured an access gate, not service capacity. Sift 360° says so explicitly: the scorecard reports *"Capacity not measurable: target refused load (HTTP 403)"*, no breaking point or throughput figure is claimed, and the report includes a medium finding naming the status code with remediation. The JSON report exposes `capacity_blocked`, `blocked_status` and `blocked_share_pct` for automation.

The bundled demo store launched from the dashboard runs with VeriGate protection ON, so it is deliberately in this category. To measure real capacity against it, run the store without protection and audit it again:

```bash
```

Run a test and control/view it in dashboard mode:
```bash
sift run --url https://api.example.com --users 50 --duration 60 --mode dashboard -listen 127.0.0.1:8888
```

### Overview / Run Console
![Dashboard Overview and Run Console](docs/images/01-overview-run-console.png)

### Report View
![Dashboard Report View](docs/images/03-report.png)

### Insights (5th section — New Features)
![Dashboard Insights — Correlation and Analysis](docs/images/02-insights-2.png)

### Security Scanners
![Dashboard Security Scanners](docs/images/04-security-1.png)
![Dashboard Security Scanner Results](docs/images/04-security-2.png)

### Certificate / Attestation
![Dashboard Certificate and Attestation](docs/images/05-certificate.png)

### Admin
![Dashboard Admin](docs/images/06-admin.png)

### Capabilities
- Live telemetry: RPS, latency percentiles, status/error trends
- Run control and history
- **Report** view: latest completed run rendered inline (dashboard history)
- **Insights** view:
  - Digital Twin: load latest run data, fit model, run/simulate scenarios
  - X-Ray: capability detection and correlation helpers
- Scanner/security panels (OWASP, pentest, crawl, fuzz, subdomains, ports, TLS, JWT, GraphQL, WebSocket, etc.) with **toggle-button options** (e.g. Passive/Intrusive/Dry run) instead of checklists
- Refined UI interactions/animations (tooltips, running indicators) and improved **Certificate** tab/button styling
- Operational endpoints: `/healthz`, `/readyz`, `/metrics`
- Attestation/evidence views and bundle download/verification (where available)

### UI Tips
- After upgrading binaries, restart the dashboard process and hard refresh the browser (`Cmd+Shift+R` on macOS).
- Common shortcuts: **Report** (`4`), **Insights** (`5`, 5th section — new features) in the dashboard UI.

### Dashboard authentication

Both dashboard entry points take bearer tokens, SHA-256 API-key hashes, allowed
origins (CSRF), OIDC issuer/client pairs, RBAC role assignments and per-IP rate
limits. The standalone `sift dashboard` binary uses `-auth-*` flags;
`sift run --mode dashboard` uses `--dashboard-auth-*`. OIDC and RBAC are off by
default.

```bash
# OIDC + RBAC from the run command (RBAC needs --dashboard-auth-oidc):
sift run --url https://api.example.com --users 50 --duration 60 \
  --mode dashboard -listen 127.0.0.1:8888 \
  --dashboard-auth-oidc 'https://issuer.example.com:8443:client-id' \
  --dashboard-auth-rbac 'alice@example.com:admin' \
  --dashboard-auth-rbac-enabled

# The same controls on the standalone binary:
sift dashboard -listen 0.0.0.0:8888 \
  -auth-oidc 'https://issuer.example.com:8443:client-id' \
  -auth-rbac 'alice@example.com:admin' -auth-rbac-enabled \
  -auth-origin https://team.example.com
```

The `issuer:client_id` value splits on the last colon, so an issuer URL with a
port works. Repeat `--dashboard-auth-oidc` / `--dashboard-auth-rbac` for
multiple entries (the last valid OIDC pair wins). Rate limiting uses
`--dashboard-auth-rate-limit`, `--dashboard-auth-rate-burst` and
`--dashboard-auth-trust-proxy`; the last one is only for use behind a trusted
proxy. See `sift run --help` and `sift dashboard --help` for the full list.

OIDC claim values are **not** treated as role names. A signed token carrying
`{"role":"admin"}` cannot grant admin by itself. To let an identity-provider
claim select a local role, map the claim value explicitly with
`--dashboard-auth-oidc-role-map claim=value` (or `-auth-oidc-role-map` on the
standalone binary), repeatable:

```bash
  --dashboard-auth-oidc-role-map 'analyst=viewer' \
  --dashboard-auth-oidc-role-map 'ops=operator'
```

An empty map ignores every claim-derived role (fail closed); unmapped claim
values are ignored; and mapping any claim value to the built-in `admin` role is
rejected. Subject-to-role assignments via `--dashboard-auth-rbac` remain the
operator-controlled way to grant a specific user a role.

Migration note for existing OIDC deployments: before this change a signed
claim such as `{"role":"admin"}` was used directly as a role name. Raw claim
values are now ignored. Operators who relied on that behavior must add an
explicit claim-to-role map (`oidc_role_map` in the JSON config, or the flags
above) or their OIDC users will lose those roles. A role name other than
`admin` can be mapped; mapping to `admin` is refused by design.

VeriGate pass cookies are now `Secure` by default. Plain-HTTP deployments
(including local demos) must opt out explicitly with `SecureCookies: &false`.
The standalone demo does this already. Deployments behind a TLS-terminating
proxy should leave the default intact: the old code keyed `Secure` off
`r.TLS`, which silently dropped the attribute even on HTTPS client traffic.

### Security Notes
- Binding beyond loopback requires explicit credentials: `-auth-token` / `-auth-api-key` on `sift dashboard`, or `--dashboard-auth-token` / `--dashboard-auth-api-key` on `sift run --mode dashboard`. To acknowledge an unauthenticated non-loopback bind (demo only), pass `--insecure` to `sift dashboard` or `--dashboard-insecure` to `sift run --mode dashboard`.
- Review `sift dashboard --help` and deployment settings before exposing the dashboard on a network.
- Insights and control endpoints include request validation/size limits and origin/method checks where applicable; still deploy behind proper auth/network controls.

---

## Capacity Digital Twin (`simulate`)

`sift simulate` builds an evidence-based capacity model from a completed Sift run report and answers what-if questions **without touching the target service**.

![Insights — Digital Twin](docs/images/02-insights-1.png)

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

![Insights — Host X-Ray](docs/images/02-insights-2.png)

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

## Authorization, Audit, Certificates, and Admin Controls

Sift includes controls for approved testing workflows and traceability.

![Dashboard Certificate and Attestation](docs/images/05-certificate.png)

### Authorization and Audit
```bash
# Record an authorization
sift authorize add --pattern example.com --approver ciso@corp --ticket SEC-77 --until 2026-12-01T00:00:00Z --reason "approved test"

# Use authorization ticket
sift run --url https://example.com --users 100 --duration 30 --authorized SEC-77
sift pentest --target https://example.com --authorized SEC-77

# Audit trail
sift audit show --limit 20
sift audit verify
```

### Certificates and Keys
```bash
sift keygen --help
sift certificate --help
sift verify --help
```

### Local Admin Controls
```bash
sift admin --help
```
Use for local admin-related workflows (e.g. status/code/unlock/lock behavior, as implemented by the command).

See `docs/AUTHORIZATION.md` for policy details.

---

## Signed Baselines & Drift Gate (`baseline`)

Sift produces a lot of evidence, but a single run cannot answer "is this result good?". `baseline` turns a golden run into an Ed25519-signed, tamper-evident reference and compares every later run against it — a decision layer for CI.

```bash
# 1. Capture a golden run, signed with your operator key (created on first use)
sift run --url https://api.example.com --users 100 --duration 60 --name golden
sift baseline save --name golden --report reports/golden_*.json

# 2. Gate a later run (exit 0 PASS/WARN, exit 1 FAIL, exit 2 error)
sift baseline check --report reports/candidate_*.json --name golden
# Strict mode: warnings also fail the gate
sift baseline check --report reports/candidate_*.json --name golden --strict

# Inspect and verify integrity
sift baseline list
sift baseline verify --name golden
```

The check enforces hard limits on p95/p99 latency, error-rate increase, RPS drop and request-count drop. Any positive regression in a compared metric — including p50/avg, even when `report.Compare` grades it A — produces an advisory WARN; it never overrides a hard limit, but `--strict` turns WARN into FAIL. Latency, error-rate and RPS limits are configurable with `--max-p95-pct`, `--max-p99-pct`, `--max-error-pct` and `--min-rps-pct`; request-drop (20%) and severity limits keep their defaults. Use `--strict` to make warnings fail CI, and pass `--key <pem>` to pin the trusted signer — without a pin the gate warns because any self-signed baseline would otherwise be trusted. Limits must be finite non-negative numbers: `NaN`/`Inf` are rejected so a CI value cannot silently disable the gate. A modified baseline fails closed: the signature is verified before any comparison, so a tampered golden run can never silently approve a regression. Baselines are stored atomically with `0600` permissions; names are restricted to safe path characters.

`baseline` reuses the existing `report.Compare` engine and the `attest` Ed25519 key utilities — it adds no parallel comparison or signing implementation. Full guide: [`docs/BASELINE.md`](docs/BASELINE.md).

---

## Verifiable Evidence (VPMP v1)

Sift can emit cryptographically verifiable evidence bundles for runs.
`vpmp/v1` bundles verify forever; `vpmp/v2` adds a signed target witness (per-epoch nonce and arrival count) that the verifier bounds the samples by.

![Dashboard Certificate and Attestation](docs/images/05-certificate.png)

### Example Workflow
```bash
# Generate key material
sift keygen --out operator.key

# Run with bundle emission
sift run --url http://localhost:8080/health --profile steady --target-rps 100 --users 20 --duration 30 \
  --coordinated-omission --emit-bundle run.bundle.json --bundle-key operator.key

# Verify bundle
sift verify --bundle run.bundle.json --samples run.bundle.json.samples.jsonl
```

### Verification Options
- **CLI:** `sift verify`
- **Pin the signer:** `sift verify --bundle … --expect-key <hex>` (a wrong key fails)
- **Dashboard:** bundle metadata/download/verification workflows (where available)
- **Independent browser verifier:** `docs/VERIFIER.html` (offline-capable asset)
- **Node-based verifier tooling:** `web/verifier/verify-cli.mjs` and related scripts (if Node.js is installed)

References: `docs/VPMP-RFC.md`, `docs/EXPLAINER.md`, `docs/VERIFIER.html`.

---

## VeriGate and Demo Store

Sift includes a bundled demo application (**VoltStore**) and **VeriGate** protection features for demonstration and testing.

The demo lives in `examples/demo_store` (it is not a production `sift`
subcommand):

```bash
make demo-store            # run it
make demo-store-protect    # run it with VeriGate protection ON
```

VeriGate demonstrates protective controls such as:
- Rate limiting
- Proof-of-work challenge flows
- IP blocking / enforcement behavior (implementation-dependent)

### 100-Point Demo Site (local, authorized audit target)

A minimal, clean example target for Sift 360° audits is included at `examples/perfect_demo_site/`.

```bash
go run ./examples/perfect_demo_site -addr 127.0.0.1:8095
```

- Serves recommended security headers and simple endpoints (`/`, `/health`, `/guide`)
- Designed for authorized local/controlled verification (no fabricated behavior)
- Dashboard shortcut: **Test 100-point demo site** (prefills `http://127.0.0.1:8095` and runs a standard authorized audit when the target is running)
- **Visual guide (real screenshots, ego-browser):** [http://127.0.0.1:8095/guide](http://127.0.0.1:8095/guide) — step-by-step flow and exact where/what to change for a legitimate 100/100 result
- Text guide: `examples/perfect_demo_site/GUIDE.md` (English) — achieving and interpreting a full 100/100 Sift 360° result with measured evidence

Useful references:
- `docs/VERIGATE.md`
- `examples/demo_store/`
- `examples/perfect_demo_site/`
- `make demo-store`, `make demo-store-protect`, `make demo-sla` (from source repo)

---

## Go Library API

Sift exposes a public Go API for embedding runs in Go programs.

```go
package main

import (
	"context"
	"log"
	"time"

	"github.com/asadbekabdulboqiyev/sift/api"
)

func main() {
	res, err := api.Run(context.Background(), api.Config{
		URL:      "http://localhost:8080/health",
		Users:    100,
		Duration: 30 * time.Second,
		Profile:  "steady",
	})
	if err != nil {
		log.Fatal(err)
	}

	log.Printf("RPS=%.2f P99=%s Errors=%.2f%%", res.RPS, res.P99, res.ErrorRatePct)
}
```

Refer to the `api` package for supported config/result fields and behavior.

---

## Reports, Artifacts, SLA Gates, and Exit Codes

### Reports and Artifacts
![Dashboard Report View](docs/images/03-report.png)

- CLI run reports (terminal)
- JSON/TXT report files (commonly under `reports/`)
- Optional timeline CSV and debug/capture artifacts (feature/flag dependent)
- Scan/pentest exports in supported formats (command/flag dependent)
- Evidence bundles and sidecars (VPMP workflows)
- Twin model/simulation outputs (`reports/twin/` by default)
- X-Ray sample/report artifacts

### SLA and Regression Gates
- SLA thresholds (examples): `--expect-p99-ms`, `--expect-error-rate`, `--expect-min-rps`
- Baseline comparison: `--compare <baseline.json>` with `--regress-pct`
- Scenario-level SLA settings are supported in scenario configs
- `simulate run/compare` supports breach-probability gating for planning workflows (see command help)

### Exit Codes (common)
- `0` — Success
- `1` — Runtime/setup/configuration error
- `2` — SLA or regression gate failure (command-dependent)
- Other command-specific non-zero codes may apply (e.g. authorization/policy denial, simulation breach gate, bounty verification states)

Always check command help/output for exact behavior in your workflow.

---

## Configuration and Environment Variables

Sift is primarily CLI/config-file driven. Some scripts and deployment assets also use environment variables.

### Common Examples

| Variable | Used by | Purpose |
|---|---|---|
| `SIFT_INSTALL_DIR` | `scripts/install.sh`, `scripts/install-local.sh` | Override installation directory |
| `VERSION` | build/release scripts, Make targets | Set build/version string |
| `RELEASE` / `DIST_DIR` | `scripts/build-all.sh` | Control release/cross-build output behavior |
| `SIFT_TOKEN` | `deploy/docker-compose.yml` | Shared control-plane secret; Compose maps it to `SIFT_MASTER_TOKEN` and `SIFT_WORKER_TOKEN`. Leave it empty only on an isolated host — empty disables auth. |
| `SIFT_MASTER_TOKEN` / `SIFT_WORKER_TOKEN` | master/worker binaries, generated deploy compose | Preferred secret source for the master and workers. Prefer env over `-token`, which is visible in the process list. |
| `URL`, `USERS`, `DURATION` | `./start.sh` (convenience launcher) | Quick local launcher overrides |

### Notes
- Command-line flags take precedence in most CLI workflows.
- Deployment manifests (compose/helm/systemd) may define additional variables or config files (e.g. `worker.env`).
- Review scripts/manifests before use in production-like environments.

---

## Deployment and Infrastructure Hardening

Sift is self-hosted; operators are responsible for secure deployment, network exposure, TLS termination, and compliance controls.

### Provided Assets
- **Reverse-proxy/TLS configs:** `deploy/reverse-proxy/Caddyfile`, `deploy/reverse-proxy/Caddyfile.local`, `deploy/reverse-proxy/nginx.conf`
- **Secure Compose overlays:** `deploy/docker-compose.secure.yml`, `deploy/docker-compose.secure.local.yml`
- **Kubernetes ingress template:** `deploy/charts/sift/templates/ingress.yaml` with `ingress.*` values in `deploy/charts/sift/values.yaml`
- **Guide:** `docs/DEPLOYMENT-HARDENING.md`

### Hardening Guidance (high level)
- Terminate TLS at a trusted reverse proxy/ingress/load balancer; enforce HTTPS
- Keep dashboard/master/worker/data services on private networks where possible
- Protect control surfaces with strong auth, origin controls, IP allowlists/VPN, and least-privilege networking
- Harden containers/services (non-root, read-only FS where possible, dropped capabilities, resource limits, probes)
- Harden databases (TLS, private access, least-privilege roles, secret rotation, backups/PITR)
- Run authorized re-scans/validation after deployment changes

See `docs/DEPLOYMENT-HARDENING.md` for detailed checklists and examples.

---

## Project Structure

```text
.
├── api/                  # Public Go API
├── cmd/                  # CLI entrypoints and binaries
│   ├── sift/
│   ├── sift-dashboard/
│   ├── sift-master/
│   ├── sift-worker/
│   ├── sift-replay/
│   └── sift-scan/
├── internal/             # Core implementation packages
├── examples/             # Scenarios and demo applications
├── docs/                 # Documentation
├── web/                  # Web/verifier assets
├── website/              # Website/static materials
├── deploy/               # Docker Compose, Helm chart, reverse proxy, systemd, operator/CRD assets
├── migrations/           # PostgreSQL schema migrations (enterprise storage)
├── packaging/            # Homebrew/Scoop/WinGet manifests
├── scripts/              # Build/install/deploy/helper scripts
├── Dockerfile*           # Container build definitions
├── Makefile              # Build/test/dev targets
└── .goreleaser.yaml      # Release packaging/signing/SBOM configuration
```

---

## Documentation

### Documentation map

- [Enterprise overview](docs/ENTERPRISE.md) - planning draft for an enterprise/support tier; no certification claims.
- [Testing](docs/TESTING.md) - test tiers, commands, and build tags.
- [Coverage](docs/COVERAGE.md) - measured coverage, CI floor, and local coverage commands.
- [Lint debt triage](docs/LINT-DEBT-TRIAGE.md) - phase-by-phase lint backlog; final state is 0 issues with full-repo lint in CI.
- [Security audit](docs/SECURITY-AUDIT-2026-11-20.md) - dated security review findings and verification status.
- [90-day roadmap](docs/ROADMAP-90D.md) - current focus areas and acceptance checks.
- [Invention disclosure](docs/INVENTION.md) - technical disclosure and vpmp/v1 claim boundaries.
- [Legal and dual-use](docs/LEGAL-DUAL-USE.md) - authorized-use boundaries and dual-use considerations.
- [One-pager](docs/ONE-PAGER.md) - short product summary and honest status.
- [Pitch](docs/PITCH.md) - 12-slide deck, competition, and claims register.
- [Valuation](docs/VALUATION.md) - dated internal valuation model and market anchors (estimates).
- [White-label](docs/WHITE-LABEL.md) - branding and artifact-rename steps.
- [Demo script](docs/DEMO.md) - two-minute live demo runbook and talking points.
- [Release notes v1.0.0](docs/RELEASE_NOTES_v1.0.0.md) - what shipped in v1.0.0-industrial, the gate proofs and a deployment quickstart.

### Core Docs
- `docs/AUTHORIZATION.md` — Authorization and audit model
- `docs/DISTRIBUTED.md` — Distributed architecture and usage
- `docs/DEPLOY-REMOTE.md` — Remote deployment guidance
- `docs/DEPLOYMENT-HARDENING.md` — TLS/proxy/CDN, DB, deployment, and re-scan hardening guidance
- `docs/K8S.md` — Kubernetes deployment guidance
- `docs/OWASP-SCANNER.md` — Scanner behavior and coverage notes
- `docs/VERIGATE.md` — VeriGate/demo behavior
- `docs/VPMP-RFC.md` — VPMP evidence format/specification
- `docs/EXPLAINER.md`, `docs/EXPLAINER.html` — Conceptual explanation
- `docs/VERIFIER.html` — Independent browser-based verifier

### Additional Docs
- `docs/COMPLIANCE.md`, `docs/SECRETS-OBSERVABILITY.md`, `docs/POWER-FEATURES.md`, `docs/STUDY-GUIDE.md`, `docs/ROADMAP.md`, and others in `docs/`
- `examples/perfect_demo_site/GUIDE.md` — English text guide for preparing and interpreting a full 100/100 Sift 360° audit with measured evidence (authorized use)
- `examples/perfect_demo_site/guide.html` (`/guide`, visual guide with real screenshots) — step-by-step audit flow and exact where/what configuration/code changes to make

### Repository Policies
- `SECURITY.md` — Security reporting and policy
- `CONTRIBUTING.md` — Contribution process
- `MAINTAINERS.md` — Maintainers
- `LICENSING.md`, `LICENSE`, `NOTICE` — Licensing and attributions

---

## Build, Test, and Development

### Build
```bash
make build
./scripts/build-all.sh 0.20.2
```

### Test and Validation
```bash
go build ./...
go test ./...
make test
make vet
make lint
make verify
```

`make verify` (when available in your checkout/toolchain) runs the full local gate (build/vet/format/tests/Linux build/security checks as configured).

### Local Run from Source
```bash
go run ./cmd/sift --help
go run ./examples/demo_server.go
```

### Useful Targets
```bash
make help
make version
make demo-verified
make verifier
```

> Some targets/scripts require additional tools (e.g. Node.js, `gosec`, Docker). See the `Makefile` and `scripts/` for details.

---

## Troubleshooting

### `sift: command not found`
- Ensure the install directory is on your `PATH` (e.g. `$(go env GOPATH)/bin` or `$SIFT_INSTALL_DIR`).
- Re-run installation or verify binary names/locations.

### Latest version or new features not visible (macOS/CLI/dashboard)
- Check installed binaries and version: `which -a sift && sift version`.
- Rebuild/reinstall: `./scripts/build-all.sh 0.20.2 && ./scripts/install-local.sh 0.20.2`.
- If another copy is earlier in `PATH` (e.g. `~/go/bin` vs `~/.local/bin`), update/remove the stale one or adjust `PATH`.
- For dashboard UI, restart the dashboard process and hard refresh the browser (`Cmd+Shift+R`).
- Confirm the running dashboard serves latest APIs: `curl -sS http://127.0.0.1:8888/api/version`.

### macOS reports “killed” / code signature issues
- Use `./scripts/install-local.sh` or `make sign` (source repo) to re-sign installed binaries.
- Avoid copying binaries in ways that break executable validation; prefer the provided install scripts.

### Dashboard not reachable
- Confirm listen address/port (`-listen` / flags, default `127.0.0.1:8888`).
- If binding to non-loopback addresses, ensure required auth flags or explicit insecure mode are set as intended.
- Check firewall/container/proxy port mappings.

### Digital Twin fit fails (latency percentiles / unusable data)
- `simulate fit` (and dashboard Twin "Load latest run") requires a report with usable, positive latency percentile evidence (`p50/p95/p99`).
- Runs with no measurable successful latency samples or incompatible/old report data cannot be modeled; use a completed run report with valid latency statistics.
- Current Sift versions record request timing even for failed attempts; if a target is unreachable, latency may still be present but error rate will be high and the run may not be suitable for capacity modeling.

### High load tests produce errors or instability
- Increase OS file descriptor limits (`ulimit -n`).
- Reduce concurrency/rate or increase target capacity.
- Use warmup/pre-warm options and validate target/network constraints.

### Scan/pentest blocked by policy
- Register/verify authorization (`sift authorize`, `sift audit`) and pass the correct ticket/flags.
- Check allowlists/scope/rate/budget/dry-run settings.

### Distributed workers do not connect
- Verify master/worker addresses, ports, and firewall rules.
- Check tokens/TLS settings and advertised addresses.
- Review `docs/DISTRIBUTED.md` and deployment manifests.

---

## Security Policy

- Use Sift only for authorized testing and approved environments.
- Review `SECURITY.md` for vulnerability reporting guidance.
- Follow responsible disclosure and legal/organizational policies.

---

## Contributing

Contributions are welcome. Please read:
- `CONTRIBUTING.md`
- `MAINTAINERS.md`
- Relevant docs/tests for the area you are changing

Before submitting changes, run applicable build/test/lint checks.

---

## License and Maintainers

- **License:** Apache-2.0 (`LICENSE`)
- **Additional licensing information:** `LICENSING.md`
- **Third-party notices:** `NOTICE`
- **Maintainers:** `MAINTAINERS.md`

---

Sift is built for teams that need **performance testing, security assessment, and verifiable evidence** in one consistent, scriptable, and self-hostable workflow.

> Not related to Stratus Security's Sift.

---

## Contributing & roadmap

- [CONTRIBUTING.md](CONTRIBUTING.md) and [MAINTAINERS.md](MAINTAINERS.md).
- [90-day roadmap](docs/ROADMAP-90D.md) (derived focus list with acceptance checks, not a dated commitment) and [full roadmap](docs/ROADMAP.md).

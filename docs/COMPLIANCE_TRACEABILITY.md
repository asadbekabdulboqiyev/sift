# Regulatory traceability matrix

An auditor-ready map from each control objective of **ISO/IEC 27001:2022**,
**PCI DSS v4.0**, **OWASP ASVS 4.0**, **SOC 2 Type II** (2017 Trust Services
Criteria).
to the exact Sift packages that implement it and the automated tests that
enforce it.

**This is a self-assessment, not an audit or a certification.** No assessor,
QSA or auditor has reviewed these mappings. It is designed so that one can: every
row names a verifiable artifact (a package, a test file, a gate command), and a
reviewer can re-run the whole matrix locally.

## How to read the matrix

- **Implementation** names the package(s) that carry the control.
- **Automated evidence** names the test file(s). Every listed Go test runs under
  `go test -race ./...` (the repository's default gate), unless marked
  `(offline)`, which means it is part of `make verifier` (Node/Python).
- **Status** uses the same vocabulary as `docs/COMPLIANCE-MATRIX.md`:
  `Implemented` (code + automated test), `Partial` (code exists, a deployment
  step or external validation is still required), `Inherited` (the deployment
  provides it), `Not assessed` (out of scope of this software).
- Requirement references are at control-family level, not clause-by-clause
  legal advice; a deploying organization maps them with its own assessor.

## Control index (cross-framework)

| # | Control objective | Implementation | Automated evidence | ISO 27001:2022 | PCI DSS v4.0 | ASVS 4.0 | SOC 2 TSC | Status |
|---|---|---|---|---|---|---|---|---|
| 1 | Authentication of API and console users | `internal/dashboard`, `internal/oidc`, `internal/saml`, `internal/ldap` | `internal/dashboard/*_test.go`, `internal/ldap/ldap_test.go`, `internal/oidc/fuzz_test.go` | A.5.17, A.8.5 | 8.2, 8.3, 8.4 | V2, V3 | CC6.1 | Implemented |
| 2 | Certificate / mTLS client authentication | `internal/httpclient`, `internal/attest` | `internal/httpclient/*_test.go`, `internal/attest/signer_test.go` | A.8.5, A.8.24 | 4.2, 8.3 | V9.1 | CC6.7 | Implemented |
| 3 | Least privilege and role mapping | `internal/rbac`, `internal/tenant` | `internal/rbac/*_test.go`, `internal/tenant/*_test.go` | A.5.15, A.8.2 | 7.2, 7.3 | V4 | CC6.3 | Implemented |
| 4 | Tenant isolation on every data path | `internal/tenant`, `internal/storage` | `internal/storage/filestore_test.go`, `internal/storage/postgres_test.go` (tenant cases) | A.8.3 | 7.2 | V4.1, V4.2 | CC6.1, CC6.6 | Implemented |
| 5 | Cryptographic key management without raw keys on the host | `internal/attest`, `internal/secrets` | `internal/attest/signer_test.go`, `internal/secrets/*_test.go` | A.8.24 | 3.5, 3.6, 3.7 | V6 | CC6.1 | Implemented (Vault/KMS mock-tested) |
| 6 | Signed, tamper-evident evidence | `internal/attest`, `internal/certificate`, `internal/translog` | `internal/attest/fuzz_test.go`, `internal/certificate/battery_test.go`, `internal/translog/fuzz_test.go` | A.8.15 | 10.3, 11.3 | V7.1 | CC7.2, PI1.1 | Implemented |
| 7 | Independent verification of evidence | `verify/standalone`, `web/verifier`, `internal/certificate` | `internal/attest/python_verify_test.go` (offline), `scripts/verify-cert-parity.sh` (offline) | A.5.35 | 10.3 | V1, V7 | CC7.2, PI1.3 | Implemented |
| 8 | Certificate correctness at institutional scale | `internal/certificate` | `internal/certificate/pdf_v6_stress_test.go`, `internal/certificate/pdf_v6_layout_test.go`, `internal/certificate/fuzz_targets_test.go` | A.8.9, A.8.15 | 10.3 | V7 | PI1.1, PI1.2 | Implemented |
| 9 | Audit logging (who did what) | `internal/authz`, `internal/storage` | `internal/authz/*_test.go`, `internal/storage/filestore_test.go` | A.8.15 | 10.2, 10.3 | V7.1 | CC7.2, CC7.3 | Implemented |
| 10 | Log integrity and SIEM forwarding | `internal/siem`, `internal/authz` | `internal/siem/sink_test.go`, `internal/siem/spool_chaos_test.go`, `internal/siem/cef_test.go`, `internal/siem/syslog_test.go` | A.8.15, A.8.16 | 10.4, 10.5 | V7 | CC7.2, CC7.3 | Implemented |
| 11 | Durable event delivery across a SIEM outage | `internal/siem` | `internal/siem/spool_chaos_test.go` | A.8.14, A.8.15 | 10.4, 10.5 | V7.1 | A1.2, CC7.3 | Implemented |
| 12 | Secrets never logged or embedded | `internal/secrets`, `internal/ticketing`, `internal/certificate` | `internal/shield/hostile_test.go`, `internal/certificate/battery_test.go` | A.8.12, A.8.24 | 3.4, 3.5 | V6, V8 | CC6.1, P4.1 | Partial (Go strings cannot be wiped) |
| 13 | Sensitive-data detection and masking (PAN, PINFL, CVV, track, IBAN) | `internal/scanner/bankdlp`, `internal/shield` | `internal/scanner/bankdlp/corpus_test.go`, `internal/shield/hostile_test.go` | A.8.11, A.8.12 | 3.3, 3.4, 3.5, 12.5.2 | V8.2 | P3.1, P4.1 | Implemented |
| 14 | Data localization / no unsolicited egress | `internal/guardproxy`, `internal/authz`, `internal/urlcheck` | `internal/guard/*_test.go`, `internal/authz/*_test.go` | A.8.20, A.8.23 | 1.3, 12.5.2 | V12.6 | CC6.6, C1.1 | Implemented |
| 15 | SSRF / rebinding / dial-time authorization | `internal/authz`, `internal/dashboard` (host gate), `internal/httpclient` | `internal/authz/*_test.go`, `internal/dashboard/hostgate_test.go` | A.8.20, A.8.23 | 6.2.4, 6.4.1 | V5, V12.6 | CC6.6 | Implemented |
| 16 | Input validation and injection defence (HTTP, GraphQL, JWT, WS, SOAP, ISO 8583, LDAP) | `internal/scanner`, `internal/shield`, `internal/ldap`, `internal/protocols/iso8583` | `internal/scanner/soap/fuzz_test.go`, `internal/scanner/graphql/fuzz_test.go`, `internal/scanner/fapi/fuzz_test.go`, `internal/scanner/wssec/fuzz_test.go`, `internal/ldap/fuzz_test.go`, `internal/protocols/iso8583/fuzz_test.go`, `internal/shield/shield_test.go` | A.8.28 | 6.2.4 | V1, V5 | CC6.8, CC7.1 | Implemented |
| 17 | Parser memory safety on hostile bytes | `internal/certificate`, `internal/ldap`, `internal/protocols/iso8583`, `internal/scanner/{soap,graphql,fapi,wssec}` | the `Fuzz*` targets above and `internal/certificate/fuzz_targets_test.go` | A.8.28 | 6.2.4 | V1.1, V12.1 | CC7.1 | Implemented |
| 18 | Web application firewall / API gateway protection | `internal/shield` | `internal/shield/shield_test.go`, `internal/shield/hostile_test.go` | A.8.20, A.8.23 | 6.4.2 | V5.1 | CC6.6 | Implemented |
| 19 | Rate limiting and anti-automation | `internal/shield` (burst window), `internal/engine` (token bucket) | `internal/shield/shield_test.go`, `internal/engine/token_bucket_test.go` | A.8.20 | 6.4.2, 11.4 | V5.2 | CC6.6 | Implemented |
| 20 | Bounded resources under flood (no memory/goroutine growth) | `internal/shield` | `internal/shield/flood_test.go` | A.8.6, A.8.14 | 6.4.2 | V5.1 | A1.1, CC7.4 | Implemented |
| 21 | Slowloris / stalled-upstream resistance | `internal/shield` (`NewHTTPServer`, `HardenedTransport`) | `internal/shield/flood_test.go` (`TestSlowlorisHeaderTimeout`, `TestStalledUpstreamTimesOut`) | A.8.6 | 6.4.2 | V5.1 | A1.1 | Implemented |
| 22 | Emergency stop / fail-safe under load | `internal/guard`, `internal/latchsync` | `internal/guard/latch_chaos_test.go`, `internal/guard/circuit_test.go`, `internal/latchsync/latchsync_test.go` | A.5.24-A.5.26, A.8.14 | 12.10 | V11 | CC7.3, CC7.4 | Implemented |
| 23 | Distributed HA latch propagation | `internal/guard`, `internal/latchsync`, `internal/storage` | `internal/guard/latch_chaos_test.go` (`TestLatchMultiReplicaPropagationUnderLoad`) | A.8.14 | 12.10 | V11 | A1.2, CC7.4 | Implemented |
| 24 | Adversary emulation containment (no destructive mutations, no scope escape) | `internal/adversary` | `internal/adversary/chaos_test.go`, `internal/adversary/hostile_test.go` | A.8.29 | 11.3, 11.4 | V12.6 | CC4.1 | Implemented |
| 25 | Deterministic, reproducible security testing | `internal/adversary`, `internal/engine`, `scripts/repro-build.sh` | `internal/adversary/chaos_test.go` (`TestChaosKillChainDeterministic`), `repro-build` gate | A.8.32 | 6.2.3 | V14.2 | CC8.1 | Implemented |
| 26 | Load and performance testing with race detection | `internal/engine`, `internal/metrics` | `internal/engine/hotpath_bench_test.go`, `internal/metrics/benchmark_test.go` | A.8.29 | 11.4 | V14.2 | CC4.1 | Implemented |
| 27 | Storage durability and recovery after a backend disconnect | `internal/storage` | `internal/storage/s3_chaos_test.go`, `internal/storage/postgres_test.go` | A.8.14 | 10.5 | V7.1 | A1.2, A1.3 | Implemented (PostgreSQL cases require a live server) |
| 28 | Reproducible builds and pinned toolchain | `internal/version`, `internal/dist`, `go.mod` | `internal/version/*_test.go`, `make verify`, `repro-build` | A.8.32 | 6.2.3 | V14.2 | CC8.1 | Implemented |
| 29 | Architecture dependency ratchet (no unsafe layering drift) | `internal/archguard` | `internal/archguard/*_test.go` | A.8.28 | 6.2.4 | V14.1 | CC8.1 | Implemented |
| 30 | Certificate transparency and Merkle proofs | `internal/translog`, `internal/transparency` | `internal/translog/fuzz_test.go`, `*_test.go` | A.8.15 | 10.3 | V7.1 | PI1.1 | Implemented |
| 31 | Revocation and issuer key rotation | `internal/revocation`, `internal/issuer` | `internal/certificate/trust_test.go`, `scripts/verify-cert-parity.sh` | A.8.24 | 3.6 | V6.2 | CC6.1 | Implemented |
| 32 | Signed release distribution | `internal/dist`, `packaging`, `scripts` | `repro-build` gate, `make release` | A.8.31, A.8.32 | 6.2.3 | V14.2 | CC8.1 | Implemented |
| 33 | Incident detection and alerting | `internal/alerting`, `internal/health`, `internal/honesty`, `internal/siem` | `internal/alerting/*_test.go`, `internal/health/*_test.go`, `internal/siem/sink_test.go` | A.5.24-A.5.26 | 12.10 | V7 | CC7.2, CC7.3 | Partial (no incident playbooks) |
| 34 | Forensic receipts without secrets | `internal/shield`, `internal/attest` | `internal/shield/shield_test.go` (`TestReceiptRedactionNoSecrets`), `internal/shield/hostile_test.go` | A.8.15 | 10.3, 10.5 | V7.1 | CC7.2 | Implemented |
| 35 | Abuse of deception (honeypot) safely | `internal/shield` (`--gluttony`) | `internal/shield/flood_test.go` (`TestGluttonyFloodReceiptsBounded`), `internal/shield/shield_test.go` | A.8.20 | 6.4.2 | V5.1 | CC6.6 | Implemented |
| 36 | Data retention and deletion | `internal/storage` (`ArtifactBlobStore.Delete`) | `internal/storage/filestore_test.go` | A.8.10 | 3.2, 10.5 | V8.3 | P4.2 | Not assessed (no retention policy in code) |
| 37 | Encryption at rest | deployment (PostgreSQL/S3) | `internal/storage/postgres.go`, `internal/storage/s3.go` | A.8.24 | 3.5 | V6.1 | CC6.1 | Inherited (deployment responsibility) |
| 38 | Legal / dual-use authorization | `internal/legal`, `cmd/sift` | `internal/legal/*_test.go`, `cmd/sift/*_test.go` | A.5.10, A.5.31 | 12.5.2 | V12.6 | CC1.1, C1.1 | Implemented |
| 39 | Dependency vulnerability handling | `go.mod` pinning, `archguard` | `make verify`, `go vet ./...` | A.8.8 | 6.3, 11.2 | V14.2 | CC7.1 | Partial (no automated tracker sync) |
| 40 | Physical / environmental security | out of scope | - | A.7 | 9 | - | - | Not assessed |
| 41 | Malware protection | out of scope (no executable payload handling) | - | A.8.7 | 5 | V10 | - | Not assessed |
| 42 | Backup and disaster recovery | `internal/storage` + deployment | `internal/storage/filestore_test.go` | A.8.13 | 12.10 | V11 | A1.3 | Partial (deployment owns backups) |


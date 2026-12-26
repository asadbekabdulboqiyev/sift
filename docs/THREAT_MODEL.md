# Threat model - Sift platform

System-level threat model for the Sift CLI, dashboard, shield gateway, SaaS
control plane and the signed-evidence chain. It complements
`web/trust-portal/THREAT_MODEL.md`, which covers only the offline certificate
verifier page. This is a self-assessment; no external assessor has reviewed it.

Last updated for the static-analysis triage (`docs/SECURITY-AUDIT.md`,
`docs/CRYPTO-REVIEW.md`).

## Assets

| Asset | Where it lives | Goal |
|---|---|---|
| Customer private keys / signing keys | `SIFT_HOME` (0600), Vault Transit | Confidentiality, integrity |
| License documents | `SIFT_HOME/license/sift.lic` | Authenticity (Ed25519) |
| Signed certificates, attestations, audit trail | `SIFT_HOME`, transparency log | Integrity, non-repudiation |
| Dashboard/API credentials | bearer tokens, API-key hashes, OIDC/SSO | Confidentiality |
| Tenant data | PostgreSQL/S3, tenant-scoped rows | Isolation, confidentiality |
| Forensic receipts | shield admin API | Integrity (hash chain, signature) |
| Target under test | operator-authorized URL | Availability, no side effects |

## Actors and trust boundaries

| Actor | Trusted for | Not trusted for |
|---|---|---|
| Operator | authorizing scans, holding keys | nothing beyond the signed evidence |
| Dashboard user | operator role (Sift single-operator; multi-user RBAC in AEGIS-CORE) | other tenants' data |
| Target under test | nothing | any input: responses, headers, TLS, certificates |
| Network attacker | nothing | can reach exposed ports |
| License issuer | signing licenses | no runtime access |
| Deploying bank | infrastructure, retention policy | the software's cryptographic claims |

Every boundary crossing (network in, file in, evidence out) is validated:
`internal/authz` for dials, the dashboard auth middleware for API calls,
`internal/certificate` canonical re-encoding for evidence.

## Threats and mitigations

| # | Threat | Mitigation | Evidence |
|---|---|---|---|
| 1 | SSRF / scanning the operator's private network | authorization gate per target, dial-time control, host gate on the dashboard | `internal/authz`, `internal/urlcheck`, `internal/dashboard/hostgate.go` |
| 2 | Secrets leak into evidence or logs | zero-secret support bundle, DLP masking, no secrets in certificates | `internal/support`, `internal/scanner/bankdlp`, `support_test.go` |
| 3 | Forged or edited evidence | Ed25519 signatures over canonical encodings, byte-for-byte re-encode checks, Merkle domain separation | `docs/CRYPTO-REVIEW.md` |
| 4 | Log history rewrite | RFC 6962 transparency log with signed tree heads, inclusion and consistency proofs, witnesses | `internal/translog` |
| 5 | Tenant cross-read | tenant-scoped stores, access gate, quota | `internal/saas`, `internal/storage` |
| 6 | License bypass | offline Ed25519 license verification, pinned keys, dashboard Enterprise gate | `internal/license`, `internal/dashboard/routes.go` |
| 7 | Kernel datapath abuse | authenticated XDP admin API, blocklist/token bucket, constant-time token compare | `internal/shield`, `internal/shield/admin.go` |
| 8 | Dashboard takeover | bearer/API-key/mTLS/OIDC/SSO auth, constant-time compares, CSRF origin policy, rate limits | `internal/dashboard/auth.go` |
| 9 | Supply-chain compromise | pinned modules and toolchain, reproducible build, arch guard | `go.mod`, `scripts/repro-build.sh`, `internal/archguard` |
| 10 | Malicious certificate/bundle input | strict parsers with fuzz targets, depth and index bounds | `internal/certificate`, `internal/attest`, `internal/translog` |
| 11 | Denial of service against the tools | bounded proofs, request caps, hardened servers | proof bounds in `docs/CRYPTO-REVIEW.md`, `internal/shield` |

## Residual risks

| Risk | Why it is open | Owner |
|---|---|---|
| eBPF probes unproven on a real kernel | no Linux host in the build environment; the harness exists (`scripts/verify-ebpf-linux.sh`) | roadmap 1.2-1.4 |
| No independent audit / certification | self-assessed mappings only | roadmap 2.5 + an assessor |
| Go cannot wipe secrets from memory | language limit; process isolation and short-lived keys mitigate | deployment |
| Windows file permissions | 0600 is POSIX-only; Windows uses ACLs | deployment |
| Semgrep Pro (cross-file taint) and CodeQL were not run | no Pro license; CodeQL CLI not installed here | roadmap 2.2 |
| Postgres/S3/MinIO in the bundled compose are plaintext on a private network | demo topology, not a production DSN | deployment (use `sslmode=verify-full`) |

## What the 2026-12-21 static analysis changed

- No exploitable vulnerability was found: all 65 Semgrep findings are triaged
  in `docs/SECURITY-AUDIT.md` as false positives, style, test fixtures or
  bounded accepted risks.
- The bundled compose now documents that a production PostgreSQL DSN must use
  `sslmode=verify-full`.
- The Windows build was fixed (`SIGUSR1` does not exist there); this is
  portability, not a security change.
- No mitigation was removed and no new attack surface was added.

# Compliance matrix

A self-assessment mapping Sift's controls to PCI DSS v4.0, ISO/IEC
27001:2022 and OWASP ASVS 4.0.

**This is not an audit or a certification.** The mappings were written by the
project itself; no assessor, QSA or auditor has reviewed them. Requirement
references are at control-family level. Statuses:

- **Implemented** — code exists and is covered by tests in this repository.
- **Partial** — code exists but a deployment step or an external validation is
  still required.
- **Not assessed** — out of scope of this software, or not yet evaluated.

## Controls

| # | Control | Sift implementation | Evidence | PCI DSS v4.0 | ISO 27001:2022 | OWASP ASVS 4.0 | Status |
|---|---|---|---|---|---|---|---|
| 1 | Key management without raw keys on the host | `attest.Signer`/`KeyResolver`: local PEM, Vault Transit, AWS KMS, PKCS#11 (`-tags pkcs11`) | `internal/attest/signer*.go`, mock-server tests | 3.6, 3.7 | A.8.24 | V6 | Implemented (Vault/KMS mock-tested) |
| 2 | Evidence integrity (tamper-evident results) | VPMP bundle: Ed25519 manifest + Merkle-locked samples; one changed byte fails | `sift verify`, `make demo-verified` (PASS/FAIL/PASS) | 10.3, 11.3 | A.8.15 | V7.1 | Implemented |
| 3 | Third-party verification without trusting the operator | Offline verifiers (Go, JS, Python) sharing no code | `make verifier`, `web/verifier/vpmp.test.mjs` | 10.3 | A.5.35 | V1, V7 | Implemented |
| 4 | Strong authentication | Bearer tokens, hashed API keys, mTLS, OIDC, LDAP/AD, SAML 2.0 SP | `internal/dashboard/auth*.go`, `internal/ldap`, `internal/saml` | 8.3, 8.4, 8.5 | A.5.17, A.8.5 | V2, V3 | Implemented (SAML not IdP-interop tested) |
| 5 | Least privilege and role mapping | RBAC roles; external claim/group maps can never grant built-in admin | `internal/rbac`, `internal/dashboard/auth*.go` | 7.2, 7.3 | A.5.15, A.8.2 | V4 | Implemented |
| 6 | Tenant / workspace isolation | Tenant in verified-token claim, context, and the first SQL predicate of every query | `internal/tenant`, `internal/dashboard/auth.go`, `internal/storage/postgres.go` | 7.2 | A.8.3 | V4.1, V4.2 | Implemented |
| 7 | Audit logging (who did what) | Hash-chained authorization trail; immutable append-only store | `internal/authz/audit.go`, `internal/storage/filestore.go` (`authz.Log`), `storage/postgres.go` | 10.2, 10.3 | A.8.15 | V7.1 | Implemented |
| 8 | Log integrity and SIEM forwarding | Chained hashes; CEF, RFC 5424 syslog over TCP/TLS, webhook JSON, durable retries/spool | `internal/siem/{cef,syslog,dispatch,sink}.go` | 10.4, 10.5 | A.8.15, A.8.16 | V7 | Implemented |
| 9 | Secrets handling | `vault://` refs resolved in memory; buffers zeroed; tokens never logged; PoC redaction | `internal/secrets/ref.go`, `internal/ticketing/ticketing.go` | 3.5, 8.3 | A.8.12 | V6, V8 | Partial (Go strings cannot be wiped) |
| 10 | Cryptography in transit | TLS 1.2 minimum on every new HTTP client; HTTPS-only remote endpoints | `internal/attest/signer.go`, `internal/secrets/ref.go` | 4.2.1 | A.8.20, A.8.24 | V9.1 | Implemented |
| 11 | Secure defaults / SSRF / network exposure | Loopback-only binds, host gate (DNS rebinding), dial control per approved target, SSRF-aware URL checker | `internal/dashboard/hostgate.go`, `internal/authz/dial.go`, `internal/urlcheck` | 6.4 | A.8.20, A.8.23 | V5, V12 | Implemented |
| 12 | Secure development lifecycle | Pinned toolchain, gofmt/vet/gosec ratchet, race tests, fuzzing, architecture ratchet | `make verify`, `archguard`, `*_fuzz_test.go`, `-race` | 6.2, 6.3 | A.8.25, A.8.28, A.8.31 | V14 | Implemented |
| 13 | Security testing (load + pentest) | Multi-protocol load tester, pentest engine, 360° audit with risk score | `Sift run`, `Sift pentest`, `Sift audit360` | 11.3, 11.4 | A.8.29 | V14.2 | Implemented |
| 14 | Vulnerability handling | govulncheck-aware dependency pinning; severity-ordered findings; Jira/GitLab export | `go.mod` comment, `internal/ticketing` | 6.3, 11.2 | A.8.8 | V14.2 | Partial (no automated tracker sync) |
| 15 | Change management and reproducibility | Deterministic tests, golden files, migrations versioned by file | `internal/archguard/testdata`, `migrations/` | 6.2.3 | A.8.32 | V1 | Implemented |
| 16 | Data at rest | PostgreSQL / S3 rely on the deployment's disk and bucket encryption | `internal/storage` | 3.5 | A.8.24 | V6 | Not assessed (deployment responsibility) |
| 17 | Data retention and deletion | No retention policy is enforced by the code | `ArtifactBlobStore.Delete` only | 3.2, 10.5 | A.8.10 | V8 | Not assessed |
| 18 | Incident response workflow | SIEM events + ticket export exist; no playbooks | `internal/siem`, `internal/ticketing` | 12.10 | A.5.24-A.5.26 | — | Partial |
| 19 | Physical and environmental security | Out of scope of this software | — | 9 | A.7 | — | Not assessed |
| 20 | Malware protection | Out of scope (no executable payload handling) | — | 5 | A.8.7 | V10 | Not assessed |

## How a deployment closes the gaps

1. Enable TLS termination, disk/bucket encryption and a retention policy on
   PostgreSQL, MinIO and the filesystem (`deploy/docker-compose.enterprise.yml`
   documents the knobs; the defaults are dev templates).
2. Run Vault in HA mode with auto-unseal and point `SIFT_SIGNER` at Transit;
   run KMS in a dedicated account.
3. Feed the SIEM dispatcher into the SOC platform and keep the spool volume
   monitored.
4. Have an external assessor review this matrix before any compliance claim:
   the statuses above are the project's own, not an auditor's.

## Scope notes

- PCI DSS applies to organizations that store, process or transmit cardholder
  data. Sift itself does not process cardholder data; it is a testing and
  evidence tool that can support a requirement's evidence.
- ISO 27001 certification is of a management system, not of a product.
- OWASP ASVS is an application-level verification standard; chapter references
  are indicative.

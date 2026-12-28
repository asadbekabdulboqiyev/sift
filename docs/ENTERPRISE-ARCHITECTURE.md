# Enterprise architecture

This document describes the enterprise layer Sift gained on top of its core
(load testing, scanning, VPMP evidence, ss-cert certificates): where keys live,
where artifacts live, how tenants are isolated, how identity providers plug in,
and what a deployment has to configure. Every statement here maps to code in
this repository; where something is not validated, it says so.

## 1. Layers

```
                 ┌──────────────────────────── identity ───────────────────────────┐
 browser/CLI ──▶ │ dashboard/auth.go  bearer · API key · mTLS · OIDC · LDAP · SAML │
                 │ dashboard/auth_sso.go   sessions, pending SAML requests         │
                 └───────────────┬─────────────────────────────────────────────────┘
                                 │ tenant.WithContext(tenant claim)
                 ┌───────────────▼──────────────── storage ────────────────────────┐
                 │ internal/storage  Store{ AuditJobs, Reports, AuthzAudits,       │
                 │                         TransLogs } + ArtifactBlobStore        │
                 │   FileStore (default layout)   PostgresStore (pgx/v5)           │
                 │   LocalBlobStore               S3BlobStore (S3/MinIO)           │
                 └───────────────┬─────────────────────────────────────────────────┘
                                 │
   ┌─────────────── signing ─────▼──────┐   ┌────────────── SIEM ─────────────────┐
   │ internal/attest  Signer,          │   │ internal/siem  webhook Sink (JSON),  │
   │  KeyResolver: LocalPEM, Vault     │   │  CEF, RFC 5424 syslog (TCP/TLS),     │
   │  Transit, AWS KMS, PKCS#11 (tag)   │   │  Dispatcher fan-out                 │
   └───────────────────────────────────┘   └─────────────────────────────────────┘
   ┌─────────────── secrets ────────────┐   ┌────────────── ticketing ────────────┐
   │ internal/secrets  vault:// refs   │   │ internal/ticketing  Jira, GitLab    │
   └───────────────────────────────────┘   └─────────────────────────────────────┘
```

## 2. Key management (`internal/attest`)

`Signer` is the one signing surface:

```go
type Signer interface {
    Sign(ctx context.Context, digest []byte) ([]byte, error)
    PublicKey() crypto.PublicKey
    KeyID() string
}
type KeyResolver interface { Resolve(ctx context.Context, ref string) (Signer, error) }
```

`Sign` receives the SHA-256 digest of the payload. `KeyID` is the lowercase
Ed25519 public key hex (the convention of the whole protocol) or
`sha256:<hex>` of the PKIX encoding for other key types.

A key reference (`--signer`, `SIFT_SIGNER`) selects the backend:

| Ref | Backend | Notes |
|---|---|---|
| `/path/key.pem` or `file:///path/key.pem` | `LocalPEMSigner` | default, backward compatible |
| `vault://<mount>/<key>` | `VaultSigner` (Transit) | `VAULT_ADDR`, `VAULT_TOKEN` or `VAULT_TOKEN_FILE`, `VAULT_NAMESPACE` |
| `awskms://<key-id>?region=<r>&alg=<a>` | `AWSKMSSigner` | SigV4 via `internal/awsv4`; `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN` |
| `pkcs11://...` | `PKCS11HSMSession` | only with `-tags pkcs11`; a deployment registers an `HSMSessionFactory` |

Fail-closed rules: an unknown scheme is an error (never a fallback to a local
file), a non-2xx response from Vault/KMS is an error, and tokens are never part
of an error message. Resolving a remote signer primes its public key, so a
resolved signer is immediately usable.

Where it is wired:

- `internal/audit360.SealWithSigner` seals a 360° report through a Signer;
  `audit360.NewManagerWithSigner` makes the dashboard and jobs use it.
  The dashboard reads `SIFT_SIGNER` (`internal/dashboard/audit360.go`); a broken
  reference gets an always-failing signer, so the report records the error
  instead of silently downgrading to a local key.
- `internal/certificate.IssueV5WithSigner` / `SignV5WithSigner` issue ss-cert/v5
  through a Signer (`sift certificate --signer <ref> --v5`).
- `sift keygen --signer <ref>` prints the resolved key id instead of generating
  a local key.

The ss-cert and audit360/v1 report formats are Ed25519-only by design (the
verifier parses a 32-byte Ed25519 key), so a non-Ed25519 KMS key is refused for
those formats rather than producing evidence that cannot be checked.

## 3. Credential injection (`internal/secrets`)

Scenario values may reference secrets instead of embedding them:

```yaml
steps:
  - url: https://api.example.com/login
    headers:
      Authorization: "Bearer ${vault://secret/data/loadtest#token}"
```

`config.ResolveScenarioSecrets` walks the scenario once, right before the run
(`sift run --config`), and resolves `vault://<mount>/<path>#<field>` (KV v2) and
`env://NAME` through `secrets.RefResolver`. Nothing is written to disk. Every
[]byte buffer the resolver owns is overwritten with zeroes after use
(`secrets.Zero`). Honest limit: Go strings are immutable, so a value that ends
up in a string (a header, a URL) lives until the run ends; a guaranteed wipe
requires the consumer to keep it as []byte.

## 4. Storage (`internal/storage`)

One `Store` composes four tenant-scoped stores:

| Store | Content |
|---|---|
| `AuditJobStore` | 360° audit jobs and state |
| `ReportStore` | run reports, baselines, certificates (immutable) |
| `AuthzAuditStore` | append-only hash-chained authorization/admin trail |
| `TransLogStore` | RFC 6962 Merkle leaves, roots, signed tree heads |

Every method takes a `TenantID`; an empty tenant is `ErrTenantRequired`, never a
wildcard. `ArtifactBlobStore` stores large artifacts (PCAP/HAR, PDF
certificates, VPMP bundles) on the local filesystem or S3/MinIO.

`FileStore` keeps the documented on-disk layout (see the package comment in
`internal/storage/filestore.go`): one directory per tenant, atomic writes
(temp + fsync + rename), `authz.Log` for the audit chain (the exact format the
CLI already writes), and a compact Merkle state (peaks of the binary
decomposition, O(log n) append, verified against RFC 6962 roots in tests).

`PostgresStore` implements the same contracts with pgx/v5: parameterized SQL,
`tenant_id` as the first predicate of every query, a transaction-scoped
advisory lock for the audit chain, and `SELECT ... FOR UPDATE` on the log row
for Merkle appends.

Migrations live in `migrations/001_init_enterprise.up.sql` and
`.down.sql`; `storage.Migrate` applies every `*.up.sql` in order (idempotent
DDL). The `down` file is for an explicit rollback and is never automatic.

## 5. Multi-tenancy

- `internal/tenant` carries the workspace in the request context and
  `tenant.Require` rejects a handler that finds none.
- `internal/dashboard/auth.go` derives it only from a verified token claim
  (`AuthConfig.TenantClaim`, default `tenant`), never from a header, and
  `RequireTenant` rejects unscoped principals with 403.
- SQL scoping is enforced in `internal/store/postgres` and
  `internal/storage/postgres.go` by `tenant_id` predicates.

The repository has no `internal/guard` package; the authorization guard is
`internal/authz` (policy, dial control, hash-chained audit) plus
`internal/guardproxy`. Tenant scoping of that trail is by per-tenant directory
(FileStore) or `tenant_id` column (PostgresStore).

## 6. Identity

Existing: static bearer tokens, hashed API keys, mTLS client certificates and
OIDC ID tokens (`internal/oidc`).

Added:

- **LDAP / Active Directory** (`internal/ldap`): a dependency-free LDAPv3
  client (BER) that binds a service account, searches the user, rebinds as the
  user to prove the password, and maps groups to roles (`RoleMap`). `ldaps://`
  and StartTLS are supported; an empty password is rejected before any bind
  (LDAP would treat it as an anonymous bind).
- **SAML 2.0 SP** (`internal/saml`): SP metadata, Redirect-binding
  AuthnRequests, and signed Response/Assertion processing with
  exc-c14n, RSA/ECDSA verification, audience/recipient/InResponseTo/time
  checks and anti-wrapping rules. The canonicalizer is compare-tested against
  libxml2 and the verifier against a fixture signed by libxml2 + openssl.
- **Sessions** (`internal/dashboard/auth_sso.go`): LDAP/SAML logins mint
  short-lived bearer sessions (stored as SHA-256 hashes), which the existing
  middleware accepts. Endpoints: `POST /api/auth/ldap`,
  `GET /api/auth/saml/start`, `GET /api/auth/saml/metadata`,
  `POST /api/auth/saml/acs`. Responses carry a token in JSON, never a cookie,
  so there is no CSRF surface.

Deployment environment: `SIFT_LDAP_*`, `SIFT_SAML_*`, `SIFT_SESSION_TTL`
(see `ApplySSOFromEnv` in `internal/dashboard/auth_sso.go`).

## 7. SIEM streaming (`internal/siem`)

- Webhook JSON: the durable `Sink` (bounded queue, retries with backoff,
  disk spool).
- `CEF(Event)`: Common Event Format line with header/extension escaping and a
  deterministic extension order.
- `RFC5424(Event, opts)` and `SyslogSink`: RFC 5424 over TCP or TLS with
  octet-counted framing, reconnects, retries and counters.
- `Dispatcher`: fan-out to several sinks, per-sink errors joined, one broken
  destination never stops the others.

## 8. Ticketing (`internal/ticketing`)

`Jira` (REST v3) and `GitLab` (Issues API) connectors implement `Connector`
(`Create`, `Status`), so a closed ticket can trigger a re-verification run.
`Export` filters by severity and aggregates errors. Proof-of-concept text is
sanitized before it leaves the process (authorization headers, cookies, bearer
tokens, passwords, JWTs, AWS key ids and private keys are redacted, and the
text is capped at 8 KiB).

## 9. Observability

`internal/metrics/exporter` renders run telemetry already. `Registry` adds
process-level families with deterministic exposition:

| Metric | Collector |
|---|---|
| `sift_kms_sign_seconds`, `sift_kms_sign_total` | `prom.InstrumentSigner` |
| `sift_db_pool_{total,idle,acquired,max}_conns` | `prom.RegisterPoolMetrics` |
| `sift_siem_queue_depth` | `prom.RegisterSIEMQueueDepth` |
| `sift_active_scans` | `prom.RegisterActiveScans` (wired in `cmd/sift-dashboard`) |

`prom.Combine` merges the run telemetry and the registry on the dashboard's
`/metrics` endpoint. Collectors for components a process does not run are not
registered (no fake zero series).

## 10. Deployment

- `deploy/docker-compose.enterprise.yml`: PostgreSQL, MinIO, Vault (dev mode)
  plus the dashboard, with loopback-only ports and health checks.
- `deploy/charts/sift/`: `enterprise.{postgres,minio,vault}` values enable
  optional StatefulSets/Deployment and Services
  (`templates/enterprise-deps.yaml`). Secrets are referenced, never rendered.

## 11. Known limits (not validated here)

- The Vault Transit and AWS KMS clients are tested against mock servers, not
  live services.
- The SAML verifier is tested against a libxml2/openssl-signed fixture, not a
  live IdP; artifact binding, encrypted assertions and SLO are not implemented.
- The Helm templates were checked by rendering the Go templates with sample
  values and parsing the result as YAML; `helm template` itself was not run
  (helm is not installed in this environment).
- The PostgreSQL store is tested against a live PostgreSQL when one is
  reachable, and skipped otherwise.
- The Windows/Linux demo binaries are cross-built, not executed on those
  systems.

## 12. Multi-party quorum (`internal/quorum`)

High-impact actions can require M-of-N approval from security officers:

| Action | Constant | Enforced by |
|---|---|---|
| Production-tagged load/intrusive run | `pentest.production` | `sift run --environment production`, `sift pentest --environment production` |
| Issuer-key revocation | `issuer.revoke` | `sift certificate revoke`, `sift issuer rotate --compromise`, dashboard `/api/certificate/revoke` |

- Officer registry: JSON `{"threshold": 2, "officers": [{"id": "alice", "public_key": "<ed25519 hex>"}]}`
  at `$SIFT_QUORUM_OFFICERS` (default `<SIFT_HOME>/quorum-officers.json`).
- Requests live in `$SIFT_QUORUM_DIR` (default `<SIFT_HOME>/quorum`) as one
  JSON document per request, tenant-scoped.
- An approval is the officer's Ed25519 signature over `Request.Digest()`
  (id, tenant, action, resource, threshold, sorted officer set, expiry). The
  service verifies it against the registered key; duplicates and unknown
  officers are refused. `Require` re-verifies every signature at the
  enforcement point, because the request file is on disk.
- CLI: `sift quorum request|approve|status|list`; the dashboard exposes
  `/api/quorum/{list,status,request,approve}`. The dashboard never signs:
  approvals arrive as pre-made signatures (an HSM can hold the key).
- Backward compatibility: `certificate revoke` and `issuer rotate --compromise`
  only require quorum when a registry is configured. A `production`-tagged
  run always requires one: without a registry it refuses to start.

## 13. Air-gapped mode and offline intel (`internal/guard`, `internal/intel`)

- `--air-gapped` (run, pentest, scanners) or `SIFT_AIR_GAPPED=true` (all
  commands) installs a dial-level control: only loopback, RFC1918 and IPv6 ULA
  peers are reachable. Public, link-local (metadata), CGNAT, multicast and
  unspecified addresses are refused before the socket connects. The process
  resolver is replaced with one whose DNS dials go through the same control,
  and the default HTTP transport gets the guarded dialer, so modules that
  never see an explicit dialer (NVD, RDAP, OIDC discovery, http.DefaultClient)
  are covered.
- Every refusal appends a JSON line to `<SIFT_HOME>/airgap-audit.jsonl`; the
  dial is refused even if the audit write fails.
- `sift intel import --bundle <file.tar.zst> --key <pub>` verifies a detached
  Ed25519 signature over the archive, then a signed manifest (`manifest.json`
  with SHA-256 and size per file) over every extracted entry. Path traversal,
  links/devices, unlisted files, size bombs and hash mismatches are refused.
  `--nvd-cache` seeds an NVD cache directory from the bundle's `nvd/` entries,
  and `templates/` entries are usable directly with `--templates`.

## 14. Post-quantum readiness

Hybrid `Ed25519 + ML-DSA-65` is **not implemented**. This environment is
offline and contains no FIPS 204 implementation: Go 1.26's standard library
ships `crypto/mlkem` (ML-KEM) but no `crypto/mldsa`; the cached
`cloudflare/circl@v1.3.8` Dilithium3 is not FIPS 204 and its `go-ristretto`
dependency is not in the module cache; no JavaScript or Python ML-DSA library
is installed for the verifiers. Writing a home-grown lattice signature from
scratch would not be a credible cryptographic implementation, so none was
written.

What already fails closed: `sift intel import` refuses a bundle that carries
an `mldsa65` signature instead of silently checking only Ed25519. When a
FIPS 204 implementation becomes available, `HybridSigner` can follow the
existing `attest.Signer` abstraction, and the verifiers (Go, JS, Python) must
learn the second signature before any bundle carries one.

## 15. Executive interface and attestation documents

Dashboard (`internal/dashboard`):

- Theme: Tactical Obsidian dark (default) and Swiss-Banking light, switched by
  the header toggle and persisted in `localStorage["sift.theme"]`. Fonts are
  local-first stacks (`IBM Plex Sans`/`Inter`, `IBM Plex Mono`/`JetBrains
  Mono`) with tabular numerals on live metrics; no network fonts, so it works
  air-gapped.
- `GET /api/posture` reports what this process actually runs: posture
  (`ENTERPRISE`, `AIR-GAPPED` or `STANDALONE`), the signature suite (always
  `Ed25519`: hybrid PQ is not implemented and is never claimed), the
  `SIFT_SIGNER` scheme (`LOCAL`/`VAULT`/`AWS KMS`/`PKCS#11 HSM`), the quorum
  registry (threshold, officers, pending requests), the verified session
  workspace and whether a SIEM dispatcher is wired. The posture strip and the
  CISO Executive Overview consume it; unknown values render as `—`.
- Demo shortcuts moved into a collapsible "Sandbox & Validation Targets"
  drawer, so the hero and the executive panel stay about production actions.

Attestation documents (`internal/audit360`):

- HTML and PDF now carry an institutional double-line (guilloche-inspired)
  frame, the "CRYPTOGRAPHIC SECURITY & RESILIENCE ATTESTATION" header, a
  compliance-mapping strip (VPMP v2 always; ISO/IEC 27001 and PCI-DSS tags
  state when no framework assessment is attached), the classical Ed25519
  signature with the post-quantum ML-DSA-65 row explicitly marked absent, the
  SHA-256 of the canonical sealed payload, and quorum sign-off ids when they
  are recorded as "quorum approval: <id>" notes.
- The `ss-cert/v1..v5` certificate renderers are deliberately frozen: they are
  re-rendered to verify already-issued certificates, so a visual redesign
  there would invalidate every existing certificate. The Go/JS byte-exact
  parity fuzz (`scripts/fuzz-cert-render.mjs`) therefore still passes with
  zero divergence; a new CA-grade signed certificate would be a new
  `ss-cert` version.

## 16. Sovereign tier additions (v0.22.0)

Core-banking testing (`internal/protocols/iso8583`, `internal/scanner/soap`,
`internal/scanner/racespend`):

- ISO 8583: pure-Go MTI/bitmap (primary, secondary, tertiary) message engine
  with a configurable field spec, ASCII/binary/BCD codecs, fixed/LLVAR/LLLVAR
  lengths, strict rejection of truncated or inconsistent messages and a native
  fuzz target. Exposed as `sift iso8583 decode|fuzz`; the engine has no ISO
  8583 transport, so it is not a `run` step.
- SOAP/WSDL: bounded WSDL 1.1 parser (DOCTYPE rejected, depth and token
  limits), SOAP 1.1/1.2 envelope builder, and XXE, XML-injection and
  auth-bypass checks with an injectable HTTP seam. Wired into `sift pentest`
  with `--soap-wsdl` (plus `--soap-operation`, `--soap-auth-*`).
- Race-spend: barrier-synchronized concurrent transfer burst over pre-warmed
  connections, with double-spend, overdraft and missing-idempotency detection,
  timing-skew statistics and sanitized PoC excerpts. Wired into `sift pentest`
  with `--test-race-spend` (plus `--race-*` request flags).

Sovereign hardening:

- `internal/memguard`: mlock (Linux/macOS) and VirtualLock (Windows) for
  secret buffers, deterministic zeroization, best-effort by default with a
  `Require` policy for deployments that must not run unlocked.
- `internal/quorum/shamir` + `sift quorum split-recovery|recover`: Shamir
  M-of-N over GF(256) with the AES polynomial; shares are self-describing
  JSON envelopes and recovery refuses mixed splits and insufficient shares.
- Reproducible builds: `scripts/repro-build.sh` proves two builds are
  bit-for-bit identical (`-trimpath -buildvcs=false -ldflags "-s -w -buildid="`),
  `make repro` runs it, and `scripts/build-all.sh` emits an unsigned in-toto
  SLSA provenance v0.2 statement (`provenance.intoto.json`). This is a local
  statement, not SLSA Build L4: L4 requires an isolated build service that
  signs the attestation.

Post-quantum status is unchanged (see section 14): this environment has no
FIPS 204 ML-DSA implementation, so hybrid Ed25519+ML-DSA-65 is not implemented
and is never claimed by `/api/posture` or the attestation documents.

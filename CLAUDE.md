# CLAUDE.md - AI handoff map for Sift

Self-hostable Go toolkit that measures a system under load, probes it like an
adversary, and seals every result into evidence a third party can verify
offline. Module: `github.com/asadbekabdulboqiyev/sift`. Apache-2.0.
Authorized testing only. English-only content.

## Build, test, verify

```bash
go build ./...                       # everything compiles
go vet ./...                         # static checks
gofmt -l .                           # must print nothing
golangci-lint run                    # 0-issue policy; any finding fails CI
go test ./...                        # unit tests
go test -p 1 -race ./...              # race detector; -p 1 avoids ephemeral-port exhaustion on macOS
go test -race -tags=integration ./... # heavy load/protocol/E2E tests
go test ./internal/archguard/        # import-DAG ratchet (regenerate golden only for intentional edges)
node --test web/verifier/vpmp.test.mjs web/trust-portal/portal.test.mjs
make verify                          # full local gate: build, vet, gofmt, tests, linux build, gosec
```

Go version is pinned in `go.mod` (patch level matters: older patches carry
reachable stdlib advisories). Do not add a dependency without `go mod tidy`.
Commit only English text; secrets never enter the tree (gitleaks runs in CI).

## Layout

Root: `api/` stable Go library API · `cmd/` binaries · `docs/` documentation and
generated verifiers · `deploy/` compose, Helm chart, fleet scripts · `examples/`
demo targets · `internal/` the product · `migrations/` SQL · `observability/`
Grafana · `packaging/` installers · `scripts/` dev/CI shell · `templates/`
scanner templates · `testdata/` · `verify/` independent verifiers · `web/`
Trust Portal and verifier JS sources · `website/` static sites.

## Binaries (`cmd/`)

- `sift` - the CLI: every command, dispatched in `main.go`.
- `sift-dashboard` - standalone web dashboard.
- `sift-master`, `sift-worker` - distributed load generation.
- `sift-replay` - standalone traffic replay.
- `sift-scan` - standalone TLS/WAF/HTTP deep scanner.

## Package map (`internal/`, one line each)

Core measurement:
- `engine` - load generator: pooled transports, per-user sessions, profiles.
- `report` - run reports (JSON/TXT/CSV/PDF), baseline comparison, scoring.
- `metrics` - latency metrics · `metrics/exporter` - Prometheus exposition.
- `twin` - capacity digital twin ("what happens at load X").
- `baseline` - signed performance baselines and drift checks.
- `browserload` - browser-driven load via chromedp.
- `fastclient` - minimal HTTP/1.1 plaintext client.
- `fingerprint` - TLS ClientHello masquerade.
- `http3` - HTTP/3 (QUIC) probing · `httpclient` - shared client setup.
- `replay` - HAR/PCAP capture replay.
- `evidence` - connects a live run to the attestation layer.
- `audit360` - sealed 360-degree audit report.

Security scanning:
- `scanner` - probe core and guard; subpackages: `core` primitives, `http`,
  `security` headers, `tls`, `waf`, `owasp`, `graphql`, `fapi`, `soap`,
  `templates` YAML detection, `bankdlp` card/PII detection, `bizlogic`,
  `bola`, `racespend`, `wssec`, `crawl`, `auth`, `browser`.
- `pentest` - autonomous attack-surface discovery.
- `adversary` - bounded MITRE ATT&CK emulation.
- `shield` - inline reverse-proxy protection gateway.
- `verigate` - WAF-style middleware used by the demo store.
- `guardproxy` - authorization-aware loopback forward proxy.
- `guard` - air-gap enforcement for every socket.
- `gate` - the single authorization decision point for outbound traffic.
- `authz` - policy evaluation plus the hash-chained audit log.
- `auditdb` - Postgres-backed audit-log store.
- `adminlock` - local admin code and temporary bypass.
- `rbac` - role helpers · `oidc`, `saml`, `ldap` - identity providers.
- `memguard` - pinned, wiped secret buffers · `secrets` - env-referenced values.
- `hostxray` - opt-in host observability agent · `xray` - kernel/host correlation.
- `drift` - attack-surface drift between a signed baseline and a fresh scan.

Evidence and cryptography:
- `attest` - ss-cert canonical JSON, Merkle trees, v6/v7 proofs, the v7-pqc and
  v7-zk extensions, keypairs and signers (file/HSM/Vault/KMS/PKCS#11).
- `trustkernel` - canonical JSON encoding and RFC 6962 Merkle hash primitives.
- `certificate` - issue/verify ss-cert v1-v6: JSON, A4 PDF, HTML, W3C VC, X.509.
- `translog` - RFC 6962 transparency log · `transparency` - wires artifacts to it.
- `revocation` - signed revocation statements · `issuer` - signed IssuerStatements.
- `quorum` - M-of-N approval · `quorum/shamir` - break-glass secret sharing.
- `crypto/pqc` - hybrid Ed25519 + ML-DSA-65 + SLH-DSA signatures (`ss-cert/v7-pqc`).
- `crypto/zkp` - P-256 Pedersen commitments and NIZK proofs (`ss-cert/v7-zk`).
- `sbom` - CycloneDX 1.5 SBOM + PQC attestation.
- `sealqr` - seal QR codes · `compliance` - regulatory control mappings.
- `legal` - license-artifact consistency check.

Platform and operations:
- `app` - shared application services · `dashboard` - web dashboard.
- `dist/coordinator`, `dist/proto` - distributed master/worker control plane.
- `storage` - enterprise persistence · `store` (+ `memstore`, `postgres`) -
  control-plane store interfaces and implementations.
- `saas` (+ `billing`) - multi-tenant control plane · `tenant` - tenancy helpers.
- `opsserver` - operations endpoints · `health`, `probe` - liveness/readiness.
- `otel` - OpenTelemetry tracing · `alerting`, `alertwire`, `siem` - notifications.
- `latchsync` - shared enterprise emergency latch.
- `config` - configuration loading · `cliux` - CLI ergonomics · `version` - build metadata.
- `fsutil`, `shared` - durable atomic file publication.
- `support` - support bundles · `license` - licensing · `ticketing` - Jira/GitLab export.
- `github` - GitHub API helpers · `awsv4` - AWS Signature V4.
- `subcmd/{dashboardcmd,mastercmd,replaycmd,scancmd,workercmd}` - standalone
  binary entry points.
- `demostore` - supervises the bundled demo target.
- `protocols/iso8583` - ISO 8583 · `logicfuzz` - fintech invariant mutators.
- `remediate` - remediation snippets · `intel` - signed offline intel bundles.
- `bankfleet` - bank microservice fleet model · `autopilot` - closed defense loop.
- `honesty` - claims-vs-reality checks · `finding` - canonical finding model.
- `archguard` - architecture ratchet tests (import DAG, docs links, Go pins).

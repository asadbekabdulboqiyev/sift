# Changelog

All notable changes to Sift are documented here. This file follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) style and semantic
versioning. Entries are taken from git tags and commit history; nothing here is
a promise of future work.

## [Unreleased]

### Added

- **Hybrid post-quantum sealing, redacted ZK-audit proofs and signed SBOM
  attestation** (`internal/crypto/pqc`, `internal/crypto/zkp`, `internal/sbom`,
  `internal/attest/v7ext.go`): `Sift run --pqc`, `Sift audit --pqc` and
  `Sift certificate redact --pqc` seal an `ss-cert/v7-pqc` proof with an
  Ed25519 + ML-DSA-65 (FIPS 204) + SLH-DSA (FIPS 205) hybrid signature over the
  same canonical v7 header; `--zk-redact name=op:bound,...` attaches a
  Fiat-Shamir NIZK over P-256 Pedersen commitments bound to that root, proving
  compliance bounds without revealing values, addresses or finding details
  (`ss-cert/v7-zk`); `Sift sbom [--pqc]` emits a deterministic CycloneDX 1.5
  SBOM plus a hybrid PQC attestation of its digest, and
  `Sift sbom --verify` re-checks it. All three layers verify offline and fail
  closed.

- **`sift pentest --compliance-profile`** (`cmd/sift/cmd_pentest_compliance.go`):
  the pentest report can now carry the same shared-registry matrix as the
  audit (`internal/compliance`, same profile ids and rows), built from its
  findings and the stages the run actually executed. The legacy
  `pentest --compliance` frameworks are untouched for backward compatibility.

- **`sift audit --tls`** (`cmd/sift/cmd_audit_tls.go`): an opt-in TLS stage
  that probes the target's protocol version, cipher suite, certificate chain
  and expiry and records each issue as a finding (`TLS-*` ids, CWE-295/298/
  326/327), so the compliance matrices can measure the cryptography rows
  instead of reporting them NOT_TESTED. Off by default: an existing audit
  invocation produces the same signed output.

- **CycloneDX SBOM on releases** (`.goreleaser.yaml`, `scripts/release-local.sh`):
  releases now attach a CycloneDX document next to the SPDX ones, signed with
  the same cosign key as every other SBOM - the remaining half of roadmap 5.3.
  In CI it is one document for the source archive rather than one per archive:
  doubling the per-archive SBOM/signature uploads is what used to trip
  GitHub's secondary rate limit (see the note in `.goreleaser.yaml`); the
  local fallback script converts and signs CycloneDX for every archive.

- **Global compliance profiles** (`internal/compliance`): the registry is now
  data-driven - each framework is an embedded YAML file under
  `internal/compliance/profiles/` instead of Go literals, so adding a standard
  is a reviewed data change. `pci-dss` and `cbu-uz` are unchanged
  (their generated mapping documents differ only in the test-name column).
  Four new profiles: `dora` (EU 2022/2554), `swift-csp` (SWIFT CSCF),
  `owasp-api-top10` (2023) and `iso27001` (ISO/IEC 27001:2022 Annex A).
  `Sift audit --compliance-profile` accepts a comma-separated list
  (`pci-dss,dora,owasp-api-top10`) and signs every requested matrix into one
  ss-cert/v6 certificate; rows keep their own framework name. Statuses stay
  conservative: PASS only when the evidencing audit stage ran clean, FAIL on a
  matching finding, NOT_TESTED otherwise. Per-profile mapping documents and
  the generated `docs/COMPLIANCE-CROSSWALK.md` are drift-checked against the
  registry.

- **`--pprof` on `Sift run`** (`cmd/sift`): serves the standard Go profiles
  (heap, goroutine, CPU, trace) on a loopback address for exactly as long as
  the run, so a long soak can be profiled from the live process. A
  non-loopback address is refused and a foreign Host header is rejected (DNS
  rebinding); it never fails a run. Profiled evidence is committed under
  `docs/proofs/soak-20261222/`: one hour at 200 users, 441.4M requests,
  122.6k req/s, 0 errors, a flat RSS curve, a 9.2 MB live heap and 212
  goroutines at the end - no growth with request count.

- **eBPF kernel verification workflow** (`.github/workflows/ebpf-verify.yml`):
  a Linux runner loads both BPF objects into a real kernel, triggers the IAST
  probes and exercises the XDP program, then uploads the JSON proof and the
  rebuilt objects. The verified proof is committed at
  `docs/proofs/ebpf-verification-proof.json`.

- **Generated regulator mapping documents**
  (`docs/PCI-DSS-4.0-MAPPING.md`, `docs/CBU-UZ-MAPPING.md`): every control of
  each compliance profile with its evidence matchers and the tests that prove
  the mapping, rendered from `internal/compliance` by
  `scripts/compliance-docs-tool.go`. `TestMappingDocsAreCurrent` fails when
  the document drifts from the code.

### Changed

- **English-only product content**: the knowledge base site
  (`website/kb`) drops its Uzbek locale (the language switcher, the `uz`
  strings in `content.js` and the i18n layer in `kb.js`), `scripts/one-flow.sh`
  drops `--lang uz` / `SIFT_LANG`, and `scripts/ego-audit.mjs` is fully
  English. The self-contained demo script and brief are renamed to
  `scripts/offline-demo.sh` and `docs/OFFLINE-DEMO-BRIEF.md`, and the CI job
  is `Offline demo`.

### Fixed

- **Shellcheck findings across `scripts/` and `deploy/`**: `grep -q` in a
  pipefail pipeline (a match could fail the pipeline through SIGPIPE), `local
  a="$1" b="...$a"` assignments that read the previous value of `a`, unquoted
  `cd`, `ls` output parsing, `cp -r`, and a checksums loop that could read the
  file it was rewriting. All are behavior-preserving except the two that were
  real bugs: the `local` assignments and the checksums self-read.

- **`scanner.ScanSSL` dialed a URL target verbatim** (`internal/scanner/
  sslscan.go`): `AllowInsecureSSLForTarget` documents that it accepts a URL or
  host[:port], but the scan itself only normalized the opt-out key, so
  `ScanSSL("https://host:port")` tried to look up `https://host:port` as a
  hostname. The scan now uses the same `normalizeSSLTarget` as the opt-out
  (`TestSSLScanAcceptsAURLTarget`).
- **The Trust Portal now verifies current Sift evidence end to end**
  (`web/trust-portal`, deployed at `docs/verify/index.html`): sealed PDFs were
  rejected ("no VPMP attestation") because the extractor only knew VPMP
  bundles - it now reads the ss-cert `/SiftEvidence` envelope, and the
  verdict states that the printed page text is not re-checked in the browser
  (the Go verifier does that). ss-cert/v7 selective-disclosure proofs are
  accepted on the file and paste paths, and v6 certificates get the same
  seal-template and embedded-certificate checks as v5, matching Go's
  `verifyV6`. The service worker now serves the shell network-first, so a
  deploy is visible on the next visit instead of showing yesterday's verifier.
- **The XDP blocklist compared the source address in the wrong byte order**
  (`internal/xray/ebpf/bpf/xdp_shield.c`): userspace keys the map with a
  big-endian integer while the kernel read the raw header field, which is
  little-endian on every deployed architecture, so a pinned block could never
  match. Found by the first real-kernel harness run and fixed with
  `NTOHL`/`NTOHS` (no-ops on big-endian hosts).
- **CodeQL triage fixes** (`translog`, `shared`, `dashboard`, `cmd`): tree
  indices are bounds-checked in int64 before narrowing (a 32-bit platform
  could truncate them and panic), untrusted text is escaped with
  `shared.LogSafe` before it reaches a terminal or a log line, and two
  redundant statements were removed. The full 57-finding triage is in
  `docs/SECURITY-AUDIT.md`; no finding was exploitable.
- **A crafted `/ByteRange` no longer panics the PDF signature check**
  (`internal/certificate`): the bounds check summed two file-controlled ints,
  which could overflow and let an impossible range reach `make()`. The check
  is now overflow-safe (`TestVerifyPDFSignatureRejectsOverflowingByteRange`).
- **The seal QR is never promised without being printed**
  (`internal/certificate`): the v6 threshold for the full QR payload used to
  be 280 bytes while the encoder's real capacity is 213, so a certificate with
  a mid-length target printed "SCAN TO VERIFY" over an empty square. The v6
  payload now keeps the full form only while it fits, and the caption is drawn
  only together with the QR. The legacy renderer's payload stays frozen
  because old printed copies re-render through it.
- **Invalid UTF-8 in a signed string no longer blocks the printable PDF**
  (`internal/certificate`): issuance normalizes every signed value to valid
  UTF-8 before the serial, the Merkle root or the document hash are derived
  from it. JSON writes a raw byte as the `\ufffd` escape but reads it back as
  the literal replacement rune, so the certificate embedded in its own page
  never matched the in-memory one and `RenderPDF` refused to export it. For
  valid input the signed bytes are unchanged.
- **The counts strip never draws past its cell** (`internal/certificate`): an
  out-of-range count shrinks the number instead of crossing the frame.
- **`Sift certificate --out` is honored for every format** (`cmd/sift`): the
  verified certificate is written as `json`, `html`, `pdf` or `all`. It used
  to write only a PDF, and nothing at all for a printed PDF input, so
  `--format html --out cert` exited 0 without a file. Re-issuing from a PDF
  copies the verified file byte for byte, preserving its PKCS#7 signature.
- **The v6 annex continuation line is kept when the sheet is nearly full**
  (`internal/certificate`): if the findings annex cannot start on the back
  sheet, the line that says how many findings are kept in the signed JSON is
  still drawn when it fits, instead of being skipped together with the
  heading. The complete list is always in the signed certificate.

## [3.0.1-sovereign-apex] - 2026-12-22

### Changed

- **The ss-cert/v6 sheet is exactly one duplex sheet and English-only**
  (`internal/certificate`): the front is the attestation and the back is the
  assessment record, the cryptographic seal and as much of the findings annex
  as fits - the rest is summarized on the sheet and kept in full in the signed
  JSON. Non-Latin text is display-normalized: Cyrillic (Russian and Uzbek) is
  transliterated to Latin and any rune the sheet cannot draw becomes `?`, in
  both the PDF and the HTML. The signed payload keeps the original bytes.
  Also fixes a nil-`Institutional` panic in the v6 renderer.

## [3.0.0-sovereign-apex] - 2026-12-21

### Added

- **Per-package Go coverage ratchet** (`coverage-thresholds.json`,
  `scripts/go-coverage-ratchet.sh`, `make go-coverage`): ten security-critical
  packages (trustkernel, translog, attest, support, compliance, license,
  shield, authz, secrets, saas) have a floor locked just below today's
  measured statement coverage, so new code cannot land there untested. A
  tracked package missing from the profile fails too, and the ratchet's own
  logic has a synthetic self-test (`make go-coverage-test`).
- **System threat model** (`docs/THREAT_MODEL.md`): assets, actors and trust
  boundaries across the CLI, dashboard, shield, SaaS plane and evidence chain;
  11 threats with their mitigation and code reference; the residual-risk table
  (eBPF runtime proof, external audit, Go memory wiping, Windows ACLs, the
  Semgrep Pro/CodeQL gaps); and what the 2026-12-21 analysis changed.
- **Cryptographic review checklist** (`docs/CRYPTO-REVIEW.md`): canonical
  encodings, constant-time comparisons, Merkle domain separation, proof depth
  bounds and key handling, each with the code reference and verdict. No
  exploitable gap found; the open items (independent audit, memory
  zeroization, Windows ACLs) are listed as residuals.
- **Windows portability of the run kill switch** (`cmd/sift`): `SIGUSR1` does
  not exist on Windows, which broke `GOOS=windows go build ./...`. The signal
  is now platform-specific (`signal_unix.go` / `signal_other.go`): Unix keeps
  the SIGUSR1 emergency stop, other platforms skip that goroutine and keep
  Ctrl+C plus the dashboard emergency-stop API. linux, darwin and windows all
  build and vet clean.
- **Static-analysis triage** (`docs/SECURITY-AUDIT.md`): the full Semgrep run
  (p/security-audit, p/secrets, p/golang, Trail of Bits and dgryski Go rules;
  important-only mode) reported 65 unique findings and every one is triaged
  there - 0 exploitable vulnerabilities, the rest false positives, style or
  bounded accepted risks. The bundled compose now states that a production
  PostgreSQL DSN must use `sslmode=verify-full`.
- **Shield receipts feed the autopilot virtual patch** (`internal/shield`,
  `cmd/sift`): `GET /api/shield/receipts` exposes the sealed forensic receipts
  (authenticated like the ban endpoint, newest first, bounded), and the
  autopilot no longer needs the attacker address on the finding - it correlates
  the finding's path with the receipts and bans every distinct client seen
  there (bounded at 8). A finding that already carries a client is unchanged,
  and no match stays a recorded error, never a silent success.
- **Enterprise license enforcement in the dashboard API** (`internal/dashboard`,
  `cmd/sift`): the quorum, translog and shield API families answer
  `403 {"code":"license_required","feature":...,"error":...}` unless the active
  license unlocks the feature. The gate is injected by the host binary, so the
  dashboard package stays license-agnostic and an unlicensed deployment keeps
  every core route.
- **`sift audit --compliance-profile cbu-uz|pci-dss`** (`internal/compliance`):
  the audit's findings are mapped onto regulatory control ids (PCI-DSS v4.0
  requirement numbers; O'RQ-547 articles plus the CBU sector cardholder rules)
  and the matrix is attached to the signed ss-cert/v6 certificate. A control
  is PASS only when the audit stage that evidences it ran with no matching
  finding, FAIL when a finding matches, NOT_TESTED otherwise - absence of
  evidence is never upgraded to a pass.
- **eBPF kernel sensor for deep X-Ray** (`internal/xray/ebpf`, Linux +
  `ebpf` build tag): a pluggable `ProbeCollector` fed by tracepoint probes -
  TCP connect latency/retransmissions with the downstream port (e.g.
  PostgreSQL :5432), per-PID read/write/futex latency, and the IAST signals
  (unexpected `execve` of shells/downloaders, `openat` of `/etc/shadow`,
  `.env`, SSH/cloud keys). The ring-buffer records decode in pure Go
  (`DecodeEvent`), the correlation engine attributes each bottleneck to a
  PID, process, probe and port, and the verdict, CLI report and dashboard
  card show `EBPF: ACTIVE` or an explicit `EBPF: FALLBACK` with the reason.
  Everything falls back cleanly on unprivileged Linux, macOS and Windows.
  The probes are in `bpf/xray.c` and are compiled once on a Linux build host
  by `scripts/build-ebpf.sh` (no kernel headers or libbpf needed; the target
  host never compiles anything): `sift run --xray-deep --ebpf-object
  xray.o`. Adds `github.com/cilium/ebpf` for loading.

- **Pluggable billing webhooks** (`internal/saas/billing`): a Provider
  interface (verify the signature, decode into one normalized Event) with
  Stripe and Lemon Squeezy adapters for `/api/webhooks/billing/global`
  (HMAC-SHA256, Stripe timestamp tolerance, constant-time compare) and
  Payme (JSON-RPC over Basic merchant auth) and Paylov (HMAC-signed
  callback) for `/api/webhooks/billing/uz`. A Processor applies confirmed
  payments idempotently: the `(provider, event_id)` log makes a retried
  delivery a no-op, payment events upgrade the tenant `plan_tier`,
  cancellation/refund downgrade it to free, and the plan update is applied
  before the event is recorded so a crash replays rather than loses it.
- **"Verified by Sift" trust badge** (`internal/saas/badge.go`): a
  dependency-free SVG renderer and the `GET /api/badge/<domain>.svg`
  handler, showing the domain's verified resilience score and max tested
  RPS (`Sift Verified | 98/100 | 150k RPS`) with cache headers, ETag/304,
  nosniff and a restrictive CSP. A missing or expired badge renders grey
  `Unverified` - never a stale green one. `domain_badges` and
  `billing_events` are added by `migrations/004_billing_badges`.

- **SaaS multi-tenant control plane, part A** (`internal/saas` +
  `migrations/003_saas_tenancy`): PostgreSQL migrations for the tenant
  schema (plan tiers on `tenants`, hashed `api_keys`, `verified_domains`,
  `scan_jobs`, `subscriptions`, monthly `usage_counters`), repository
  interfaces with an in-memory and a pgx/v5 backend, a deterministic quota
  enforcer (free: 3 passive scans/month and 50 RPS; pro: 20 active
  audits/month and 25k RPS; scale/enterprise: unlimited at 150k/500k RPS),
  and an admission gate that requires the dc6cb43 domain-ownership proof
  before intrusive scans or active load above 50 RPS in `--saas-mode`.
- **Offline Enterprise license manager** (`internal/license` +
  `Sift license`): Ed25519-signed `sift.lic` documents verified entirely
  offline against a pinned vendor key, with feature unlocking
  (`iso8583`, `shield`, `quorum`, `cbu-uz`, `sso`, `translog`),
  `Sift license status|activate|verify`, and an Enterprise gate on the
  `iso8583`, `shield` and `quorum` commands.

- **Stateful fintech logic fuzzer** (`internal/logicfuzz` + `Sift fuzz-logic`):
  an OpenAPI 3.0 / Swagger 2 parser (JSON and YAML, local `$ref`
  resolution) builds a deterministic auth -> setup -> financial sequence -
  setup operations are topologically ordered so a creator runs before
  anything that binds its created id - and path parameters bind to values
  captured from earlier responses. The runner executes the sequence over one
  session and attacks the financial action with the invariant mutators:
  arithmetic boundaries (negative, zero, sub-cent, int64 overflow),
  concurrent idempotency-key replay, cross-account body pollution and
  state-machine skipping. Every request goes through the standard scanner
  guard (scope, rate, budget, intrusive, dry-run), findings are standard
  `internal/finding` records with source `logicfuzz`, and `--output-json`
  feeds the same audit/report pipeline as the other scanners.
- **Deep X-Ray during load tests** (`internal/xray` + `Sift run --xray-deep`):
  Linux `/proc` collectors for TCP retransmits, listen overflows/drops,
  somaxconn, iowait, context switches and file-descriptor usage (Darwin and
  Windows report the platform explicitly instead of inventing numbers), fed
  per second into the Pearson/Spearman correlation engine. The plain-language
  root-cause verdict is attached to the report as `xray_deep`, rendered in
  the CLI report and in the dashboard's report view.

- **Deterministic AST/rule remediation engine** (`internal/remediate`):
  `Rule` values rewrite source text with no model, network or randomness.
  Go rules work on the real AST (`go/parser` + `go/format`): SQL string
  concatenation and `fmt.Sprintf` become parameterized queries, weak
  `tls.Config` literals get `MinVersion: tls.VersionTLS12` and verification
  back on, receiver map writes in methods that never take the struct's mutex
  get `Lock`/`defer Unlock`, and `HandleFunc` handlers that set no header get
  nosniff/DENY/CSP. Structured rules cover Nginx (`ssl_protocols`, missing
  headers), Caddy (missing header block), Express (`cors()`/wildcard origin,
  missing header middleware) and Python (insecure Django cookie/HSTS
  settings, wildcard CORS, missing FastAPI header middleware). A unit test
  asserts every rule is idempotent on its own output.
- **Unified diff, closed-loop proof and PR client**: a self-contained Myers
  line diff renders standard `git apply`-able patches; the verification
  runner re-runs the rules that fired against the patched files, re-parses
  every patched Go file, optionally runs an operator command in a sandbox
  copy, and signs the verdict as a `sift-fix-proof/v1` Ed25519 proof; the
  GitHub/GitLab client (net/http only) pushes a branch and opens the pull
  request from `GITHUB_TOKEN`/`GITLAB_TOKEN`.
- **`Sift fix --repo <path> --report <audit.json> [--apply] [--create-pr]`**:
  selects the rules from the report's findings through the existing
  remediation classifier, writes `remediation.patch` and
  `remediation.proof.json`, refuses to apply or push an unverified patch, and
  never merges.

- **ss-cert/v7 selective-disclosure attestation** (`internal/attest/v7.go`):
  a canonical Merkle tree over audit claims (findings, SLA metrics,
  compliance controls) with salted SHA-256 leaves, so a blinded leaf reveals
  nothing about the endpoint path or stack trace behind it. The Ed25519-signed
  header covers a fixed byte string (root, grade, leaf count, issuer,
  timestamp) instead of JSON, and every disclosure is checked against the
  signed root with an exact proof depth derived from the signed leaf count.
- **`Sift certificate redact --in <report.json> --disclose grade,sla,compliance
  --out <proof.json>`**: builds the claim list from a certificate, a pentest
  report or a claims document, always discloses the grade, and refuses to
  write a bundle that does not verify. `Sift certificate <proof.json>` now
  detects and verifies v7 proofs offline, with the same trust-anchor policy as
  v6 certificates.
- **Three-way v7 verifier parity**: the standalone Python verifier
  (`verify/standalone/sift_verify.py --redacted`) and the browser/Node
  verifier (`web/verifier/vpmp.mjs`, inlined into `docs/VERIFIER.html`)
  re-implement the format independently, and `scripts/verify-cert-parity.sh`
  now proves Go, Python and JavaScript agree on a genuine proof and on
  tampered root, grade, signature, claim, proof and float variants.

## [2.3.0-sovereign-shield] - 2026-12-20

The shield release. Five gaps from the adversarial audit are closed:
HTTPS/WebSocket upstreams, active ban dispatch in mirror mode, live bank
fleet probes, the self-verifying evidence bundle and the expiry watchdog.

### Added

- **`internal/fastclient`**: a stdlib-only HTTP/1.1 client transport for
  plaintext requests - pooled keep-alive connections, reused request and
  response buffers, 20 allocations per exchange instead of net/http's 78
  (1.46x faster in a like-for-like benchmark). The engine uses it for
  requests when no proxy applies and no OAuth2 or user-agent override is
  configured; https is covered when the engine's own TLS policy can be
  reused (no TLS fingerprint, ALPN pinned to HTTP/1.1). HTTP/2/3, proxies,
  redirects and upgrades stay on net/http. Bounded parser, no redirect
  following, no caller-supplied Content-Length/Transfer-Encoding. The
  loopback benchmark went from 108,679 to 161,120 req/s.

### Changed

- Load runs execute with `GOGC=400` (restored afterwards; an explicit
  `GOGC`/`GOMEMLIMIT` is never overridden) - less collector work while the
  generator allocates, ~+5% loopback throughput in an A/B. Response bodies
  stop at their declared Content-Length, saving one read syscall per
  request.
- `scripts/bench-compare.sh` also drives hey and ApacheBench, and the
  README numbers are a fresh run of all six tools.

### Fixed

- One certificate, one grade: the registry, the dashboard verify panel and
  the Trust Portal facts showed the raw report grade while the printed
  sheet, `sift verify` and the institutional card showed the signed
  assurance grade (a certificate could read "A" in one place and "D" in
  another). Every surface now uses the institutional grade for v6, with
  the report grade shown beside it when they differ.
- "View certificate" on the Certificate page now follows the certificate
  just issued from the latest-pentest card instead of reloading the older
  id remembered in `last-pentest.json`.
- The ss-cert/v6 printed certificate is A4 landscape, the same sheet as
  its HTML renderer (it was portrait and half empty - neither a proper
  landscape nor a proper portrait page). The severity legend no longer
  collides with the assurance-score label, and content flows across pages
  instead of being pushed by a forced break.

### Added

- **HTTPS upstreams and WebSocket passthrough in `sift shield`**: `--upstream`
  accepts `https://` with `--upstream-ca` (a PEM bundle for private bank CAs,
  appended to the system roots) and the explicit
  `--upstream-insecure-skip-verify` lab opt-out; TLS 1.2 is the floor. RFC
  6455 upgrades (`Connection: Upgrade` + `Upgrade: websocket`) are tunneled
  after a CSWSH Origin check (a browser Origin must name the request host or
  the upstream host; a missing Origin is a non-browser client and is
  allowed) and the existing burst window (`<path>:websocket`), so a
  cross-site or flooding handshake is refused before the upstream is
  dialed.
- **Active ban dispatch in mirror mode**: `sift shield --mode mirror
  --ban-webhook URL` posts a signed `BLOCK_CLIENT` enforcement payload
  (`version`, `action`, `client`, `rule`, `ttl_seconds`, `receipt_id`,
  `issued_at`, `X-Sift-Signature` Ed25519 over the exact body) for every
  newly banned client, so Nginx/Envoy/WAF can enforce the block at the edge.
  The same ban is enqueued to `internal/alerting` (new `shield` kind,
  critical severity) for the SOC; delivery is asynchronous and bounded, a
  dead webhook never slows the 202.
- **Live fleet posture probes**: `GET /api/fleet/status` and
  `POST /api/fleet/audit` now run bounded, parallel, read-only probes over
  the configured fleet endpoints and record HTTP status, TLS version and
  cipher, security headers (HSTS only over TLS), the shield header and DLP
  results per service. The matrix hydrates grades from persisted history
  (certificate store + `$SIFT_HOME/fleet-audit.json`, written atomically by
  every audit), so a restarted console keeps its evidence and a never-audited
  service shows live probe evidence instead of a dead `-` (an unreachable
  service still shows `-`: nothing is fabricated).
- **Self-verifying evidence bundle**: the CLI
  (`sift certificate export <cert> --format bundle --out evidence.zip`) and
  the dashboard download now produce the same zip with exactly `cert.pdf`,
  `cert.json`, `cert-vc.json`, `cert-x509.pem`, `trust-anchor.pub`,
  `crl-snapshot.json`, `VERIFY_INSTRUCTIONS.txt` and an executable
  `verify.sh` (one command, offline, needs only the Sift CLI).
- **Expiry watchdog**: `EXPIRING SOON` (`<= 7 days`) and `REVOKED` badges in
  `sift verify` (a `lifecycle` line), the CISO certificate registry
  (`expiring_soon` status) and the `/verify` Trust Portal. The badge is a
  warning, never a verdict change: the seal check still decides validity.

## [2.2.0-complete] - 2026-12-20

The zero-loose-ends release. No new experimental features: every remaining
half-wired path in the certificate subsystem, the standalone Python verifier,
the open-loop load engine and the interactive launcher is finished.

### Added

- **Python verifies ss-cert/v6**: `verify/standalone/sift_verify.py` now
  checks the Go-canonical v6 payload, the Ed25519 seal, the stored document
  hash, the envelope identity, the institutional block (including the
  validity window, reported but never a hard failure - matching Go and JS),
  the Merkle root and dual-officer co-signatures. Go, the JS Trust Portal and
  Python now agree on every stress fixture (including co-signed and tampered
  variants).
- **Co-Signing Officer Attestations in the A4 PDF**: an ss-cert/v6 sheet with
  co-signatures prints a table (officer, full key fingerprint, timestamp,
  VERIFIED/UNVERIFIED) inside the frame with zero truncation, and the
  PKCS#7 /ByteRange seal still verifies.
- **`--crl` revocation-list checks**: `sift verify <cert> --crl <list>` and
  `sift certificate verify --crl` (alias of --status-list) report REVOKED and
  exit 1 when the certificate id appears in an issuer-signed status list; the
  JS Trust Portal verifies the same list (`--status-list`).
- **Guided menu options execute**: option 5 now reaches the doctor (it had no
  dispatch case), and every option prompts for its inputs and runs the
  command. The shield option passes a correct argv.

### Changed

- `--arrival-rate` is proven to compose with `--test-dlp` and the
  `--auto-abort-5xx-pct` circuit breaker (tests at the flag and engine level).

## [2.1.0-apex-gold] - 2026-12-20

The ergonomics and core-engine upgrade. Backward compatible: every existing
flag, ss-cert/v1..v6 format and API contract is unchanged.

### Added

- **`sift ui [--port] [--mode banking|standalone] [--open]`** starts the CISO
  Web Console and can open the default browser at the chosen workspace.
- **`sift verify <file>`** auto-detects an ss-cert certificate JSON, a printed
  certificate PDF, a W3C Verifiable Credential, an X.509 PEM attestation or a
  hash-chained audit log and prints a VALID / INVALID / TAMPERED summary with
  serial, grade, signer and compliance status. `--bundle` keeps its exact
  behavior.
- **Guided five-option menu** on a bare `sift`: zero-config audit, CISO
  console, Gluttony Shield, universal verify, pre-flight doctor (the
  load-test CLI stays reachable by typing `cli`).
- **Open-loop arrival-rate scheduler (`sift run --arrival-rate <rps>`):** a
  fixed arrival schedule independent of responses, with coordinated-omission
  correction on by definition.
- **Tail percentiles and jitter:** p90, p99.9 and Jitter (latency standard
  deviation) in the CLI report, the JSON report and dashboard telemetry,
  alongside p50/p95/p99/max.
- **Autonomous surface discovery** in `sift pentest` and `sift audit`: probes
  `/.well-known/openid-configuration`, `/openapi.json`, `/swagger.json`,
  `/v3/api-docs`, `/sitemap.xml` and `/robots.txt` within strict same-host
  bounds, feeds the routes into the GraphQL/DLP/deep scans, audits
  `Set-Cookie` flags and probes URL-bearing parameters with a non-routable
  SSRF canary.
- **Dual-officer co-signing:** `sift certificate cosign <cert.json> --key
  <officer.pem> --officer <name>` appends a second officer's Ed25519 approval,
  verified by the Go verifier and the JS Trust Portal; the primary seal and
  signed payload are untouched.
- **Pure-vector severity bar and assurance gauge** in the ss-cert/v6 A4 sheet,
  deterministic and inside the page frame.
- **UI quick-fill preset chips** in both workspaces and a one-click
  **Download Evidence Bundle (.zip)** (PDF + JSON + W3C VC + X.509 PEM)
  beside the ss-cert/v6 PDF action.

### Fixed

- The Go verifier now checks the institutional Merkle root against the
  attested evidence, matching the JS verifier (the stress fixtures exposed
  the divergence in the previous cycle).

## [2.0.0-sovereign-gold] - 2026-12-20

The gold release: the ten-cycle hardening program on top of
2.0.0-sovereign. No new product features - precision, throughput,
resilience, fuzzing and traceability only.

### Hardened

- **Scanner precision (cycle 1).** bola ignores public/static endpoints and
  requires the A-visible-to-B-but-not-unauthenticated differential; bankdlp
  requires Luhn plus a brand-valid BIN/length or card context and rejects
  identifier-labelled, UUID-fragment and glued digit runs, with real
  calendar dates for PINFL; graphql confirms introspection metadata and
  separate alias results; fapi only accepts forged tokens that return a real
  resource body; wssec separates public FX broadcasts from CSWSH leakage;
  bizlogic rejects 2xx rejection bodies and requires state deltas.
- **Throughput and zero-copy (cycle 2).** Pooled engine requests with a
  bounded URL cache, zero-copy shield/DLP inspection, and cache-line-sharded
  metrics counters. Measured: bankdlp 106.6 -> 117.7 MB/s with 84% fewer
  allocations, shield 55.5 KB -> 18.6 KB per request, metric recording
  126 -> 64 ns under 256 workers.
- **Shield flood hardening (cycle 3).** O(1) mirror load shedding with
  `mirror_shed`, hard caps on the ban LRU and burst tracker (4096 entries,
  deterministic FIFO eviction), hardened server/transport timeouts,
  concurrent-safe Close, and a flood/chaos test suite.
- **Parser fuzzing (cycles 4 and 8).** Native fuzz targets with hostile seed
  corpora for iso8583, SOAP/WSDL, GraphQL responses, JWT segments, RFC 6455
  frames, certificate JSON/PDF `/ByteRange` and LDAP BER; short fuzz
  campaigns ran clean.
- **Cryptographic edge cases (cycle 4/9).** The v6 sheet is stressed with
  160 findings, long Unicode/URL strings, expired and future windows and a
  rotated-key chain. The stress fixtures exposed a real Go/JS divergence:
  the JS verifier checked the institutional Merkle root against the attested
  evidence while Go did not. Go now performs the same check, and the
  Go/JS/Python boundaries are gated in `scripts/verify-cert-parity.sh`.
- **HA chaos (cycles 5 and 6).** SIEM disk-spool replay across mid-run and
  mid-replay disconnects, shared-latch outage/propagation/coalescing tests,
  S3 disconnect-and-recover storage tests, and adversary containment
  (cyclic links, redirect loops, cancellation storms, determinism, no
  destructive mutations).
- **Traceability (cycle 9).** `docs/COMPLIANCE_TRACEABILITY.md` maps ISO/IEC
  27001:2022, PCI DSS v4.0, OWASP ASVS 4.0, SOC 2 Type II and O'RQ-547
  controls to packages and automated tests.
- **UI micro-polish (cycles 7 and 10).** Full Playwright matrix re-run:
  both roles x both themes x two viewports, including the topology
  inspector, role picker, emergency stop/reset and the /verify portal.

### Changed

- Version `2.0.0-sovereign-gold` across `VERSION`, the README badge, the
  winget manifests, the coordinator and the demo script.

## [2.0.0-sovereign] - 2026-12-20

The sovereign release: Sift now turns every finding into protection and a fix.
Three architectural capabilities, built from the Go stdlib and existing
internal packages - no new external modules.

### Added

- **Automated virtual-patch & multi-language remediation engine
  (`internal/remediate`).** Eight finding classes (BOLA/IDOR, double-spend
  race, GraphQL batching, PCI-DSS PAN/PINFL, JWT/FAPI, SQLi/SSTI/XXE, SOAP,
  missing security headers) each map to three instant virtual patches (Sift
  Shield policy, Nginx location/header rule, Envoy RBAC/rate-limit filter) and
  four secure code patches (Go, Java Spring Boot, Node.js Express, Python
  FastAPI). Exposed as `sift remediate <report.json> [--lang ...]`, embedded in
  the pentest report JSON and rendered as an HTML drawer, carried by the audit
  certificate JSON (`remediation_summary` per finding) and printed in the
  `ss-cert/v6` PDF Findings Annex. The summary is generated at seal time and is
  part of the signed payload; certificates sealed before the field existed
  render and verify byte-identically.
- **WebSocket banking security & CSWSH fuzzer (`internal/scanner/wssec`).**
  Pure-stdlib RFC 6455 handshake and frame codec: forged cross-origin Origin
  handshake detection (CSWSH, with and without auth), unauthenticated and
  privileged frame subscriptions, frame injection, and a bounded burst
  rate-limit probe. Every frame and payload is bounded, evidence is redacted,
  and hostile server frames (masked, reserved opcode, oversized control frame,
  truncated, invalid UTF-8, oversized payload) close with a protocol error
  instead of panicking. Wired into `sift pentest --test-ws` and the
  `sift audit` banking stage.
- **Interactive bank topology & attack kill-chain graph (dashboard).** A
  pure-SVG graph of External/Mirrored traffic -> Gluttony Shield gateway ->
  the five bank microservices + WebSocket stream, coloured from
  `/api/fleet/status`, `/api/shield/status` and the sealed BAS report. The node
  inspector shows evidence, the auto-generated virtual patch (Shield/Envoy)
  and code remediation tabs (Go/Java/Node/Python/Nginx) from the new
  `GET /api/remediate` endpoint.

### Changed

- Version `2.0.0-sovereign` across `VERSION`, the README badge, the winget
  manifests, the coordinator and the demo script.

## [1.2.1-hardened] - 2026-12-20

The hardening release: the two role seats are now distinct workspaces, `sift
run` gains sampled response DLP, and every banking engine has hostile-input
coverage. No new product features.

### Added

- **Distinct Institution/Operator workspaces (dashboard).** `ss_mode` now
  switches the operational layout, not only the colour tokens:
  - **The Institution** keeps the Bank Fleet matrix, the CISO executive
    overview (quorum approvals, sealed certificates), the Gluttony Shield /
    circuit card and the `ss-cert/v6` PKCS#7 certificate controls.
  - **The Operator** hides those institutional governance cards and promotes
    the direct high-throughput load and security runner to the top of the
    workspace, with target URL, concurrency (`Users`) and duration controls,
    live RPS/p50/p95/p99 telemetry, a copy-ready CLI command preview and direct
    JSON/HTML export of the latest completed run.
- **Sampled response DLP in `sift run` (`--test-dlp`).** The engine hands a
  bounded 8KB prefix of one in every hundred response bodies (deterministic
  modulo schedule) to `bankdlp.Watch`, so unsampled responses pay one atomic
  increment and the `sync.Pool` hot path stays allocation-free. A leak appends
  a failing SLA entry (`DLP cardholder/PII leak`) - the existing SLA gate then
  exits 2 - with masked evidence only. Off by default on raw CLI benchmarks;
  on for banking dashboard runs and enabled in the `sift audit` load stage.
- **Hostile-input and chaos suites (`-race`)** for the GraphQL, DLP, FAPI/JWT,
  shield, adversary and bank fleet engines: malformed UTF-8, deeply nested
  JSON bombs, truncated/invalid JWTs, adversarial Luhn data and masked-number
  exclusion, concurrent fleet audits cancelled mid-flight and rapid
  EMERGENCY STOP/Reset toggling under active load.

### Changed

- Version `1.2.1-hardened` across `VERSION`, the README badge, the winget
  manifests, the coordinator and the demo script.

## [1.2.0-banking-suite] - 2026-12-20

The banking-suite release: the GraphQL attack engine, PCI-DSS data-loss
prevention for cardholder and national-PII data, the FAPI/JWT auditor and the
multi-service Bank Fleet posture matrix in the CISO console.

### Added

- **GraphQL banking API attack engine (`internal/scanner/graphql`).** Wired into
  `sift pentest --test-banking-suite` and the `sift audit <url>` autopilot:
  - **Alias/batching overloading:** a bounded probe of 20 aliases shows whether
    one HTTP request executes many operations - the primitive that brute-forces
    2FA/OTP codes past an HTTP-level rate limit. The probe uses `__typename`,
    never an OTP mutation.
  - **Introspection and sensitive-field exposure:** detects `__schema` leaks and
    names exposed banking mutations (`transfer`, `withdraw`, `cardPin`,
    `balance`, `verifyOtp`, ...).
  - **Bounded depth probe:** nests introspection fields only up to a configured
    cap (default 6) and reports whether the endpoint accepted it, never
    crashing the upstream.
- **PCI-DSS banking DLP (`internal/scanner/bankdlp`).** Luhn-validated PAN
  detection (Visa, Mastercard, Uzcard `8600`, Humo `9860`), masked-number
  exclusion, labeled CVV and magnetic-track detection, Uzbek PINFL (JShShIR)
  with a structural date check, and mod-97 IBAN detection. Every finding carries
  its compliance reference (`PCI-DSS v4.0 Req 3.4`/`3.2`, `O'RQ-547`) and only a
  masked display form: the raw digits never enter a report, a log or an audit
  entry. Wired into `sift pentest --test-banking-suite`, the audit autopilot and
  the shield's response path (redacted before the body leaves the gateway).
- **FAPI & JWT auditor (`internal/scanner/fapi`).** JWT attack suite: alg:none
  acceptance, `kid` path-traversal/SQLi injection, `jku`/`x5u` external key
  spoofing, expired-token acceptance and a built-in weak-HMAC-secret dictionary
  (with re-signed expired/admin forgeries when a secret is recovered). FAPI
  controls: PKCE `S256` enforcement and `plain` rejection on the authorization
  endpoint, plus DPoP / `Idempotency-Key` advertisement on mutation endpoints.
  Wired into `sift pentest --test-banking-suite --fapi-token ...`.
- **Bank Microservice Fleet matrix (`internal/bankfleet`, `GET /api/fleet/status`,
  `POST /api/fleet/audit`).** The CISO Overview gains a five-service registry
  (Auth & OAuth2 Gateway, Card Processing ISO-8583, Mobile GraphQL API,
  Transfers & Payments, Open Banking FAPI) with per-service assurance grade
  (A-F), shield policy status, DLP status and one-click **Audit Entire Bank
  Fleet**. The audit is read-only: one GET per configured service
  (`$SIFT_HOME/fleet.json`), scanned by the DLP engine. Unknown values render as
  "-", never as a pass.
- **Shield policy set is now 8:** the GraphQL alias-burst rule refuses a request
  carrying 15+ aliases of the same field with `429`, and response DLP redacts
  cardholder/PII values before the body leaves the gateway (`X-Sift-DLP`,
  `dlp_redactions` counter, audit entry and SIEM event with the kinds only).

## [1.1.0-institutional] - 2026-12-19

The institutional release: Sift now protects a running API as well as verifying
it before deployment, and the console is rebuilt as a quiet CISO overview.

### Added

- **Inline API Protection Gateway (`sift shield`, `internal/shield`).** A
  reverse-proxy gateway placed in front of sensitive APIs:
  `sift shield --listen 127.0.0.1:8443 --upstream http://127.0.0.1:8080`.
  - **Race-spend / double-spend guard:** a sliding-window burst guard keyed by
    client, method and path refuses synchronized parallel spends on
    transfer/payment paths with `429`; the key map is pruned and capped so a
    spoofed flood cannot grow it without bound.
  - **Injection & parameter tampering filter:** SQLi, SSTI, path traversal
    (including encoded forms), forged `alg:none` JWTs and top-level
    mass-assignment fields (`isAdmin`, `role`, `balance`) are refused with
    `403` before reaching the upstream. Benign lookalikes (an amount, an
    apostrophe in a name) are not blocked.
  - **Immutable audit & SIEM:** every block carries an `X-Sift-Shield-Id`,
    is appended to the hash-chained audit trail (`sift audit`) and is emitted
    to the configured SIEM sink. Query strings, headers and bodies are never
    recorded.
  - **Telemetry:** the gateway publishes its counters to
    `$SIFT_HOME/shield-status.json`; the dashboard serves them at
    `GET /api/shield/status` (`requests_inspected`, `threats_blocked`,
    `race_bursts_blocked`, `active_policies`).
- **Gluttony deception shield (`sift shield --mode mirror|--gluttony`).**
  - **Shadow mirror (`--mode mirror`):** answers `202 Accepted` immediately
    and inspects mirrored traffic on a bounded worker pool; the upstream is
    never dialed. Detected attackers are banned in a bounded LRU (capacity +
    TTL) and a signed forensic receipt is sealed.
  - **Stateless deception honeypot (`--gluttony`):** detected attackers get a
    deterministic decoy banking response (masked account, synthetic
    transaction id) with an `X-Sift-Gluttony-Receipt` header instead of an
    error - no upstream contact, no sleep tarpits, no held sockets.
  - **Forensic receipts:** `sift.shield.receipt/v1`, hash-chained and
    Ed25519-signed when a key is configured, kept in a bounded ring of 4096.
    They carry the rule, method, sanitized path, client and an irreversible
    payload digest - never headers, query strings, bodies or tokens.
  - **XXE detection** joins the policy set (now 7), and the status snapshot
    gained `mode`, `attacks_swallowed` and `upstream_protected_pct`.
- **Zero-config audit autopilot (`sift audit <url>`).** Read-only BAS +
  BOLA/business-logic probes + a bounded load check under the circuit
  breaker, gated by the same authorization policy, emitting an `ss-cert/v6`
  bundle (JSON + A4 PKCS#7 PDF + W3C VC) into `--out-dir` (default
  `./audit-out`). `sift audit show|verify` still reads the decision trail.
- **Workspace role cards (dual-vibe switcher).** The mode switch is now a
  pair of collectible vertical cards (300x440, double-hairline border, corner
  indices, inline monochrome engraved SVG portraits, no external images):
  *The Institution* (Institutional Banking - Obsidian Navy with Sovereign
  Gold/Platinum) and *The Operator* (Standalone Engineering - Carbon Graphite
  with Cyan-Emerald). Open with the top-left trigger, `Alt+M`, or on first
  launch; the choice persists `ss_mode`/`ss_vibe` and shifts the console accent
  tokens with a 200 ms transition. The posture only changes what is shown -
  every security gate stays armed in both.
- **Operating mode selector:** `sift-dashboard -mode banking|standalone`
  (banking default) and `sift run --dashboard --dashboard-mode`; a persisted
  segmented switch in the command bar only changes what the page shows - every
  security gate stays armed in both postures.
- **Institutional CISO Overview:** four posture cards (assurance grade,
  verification suite, inline gateway & circuit, governance & compliance), one
  inline assessment bar (`Full 360° Assurance` / `Read-Only BAS Verification` /
  `Banking API & Race Audit`) and a structured audit stream fed by the
  certificate history, the shield counters, the circuit state and live BAS
  stages, with one-click `Generate ss-cert/v6 PDF` and `Verify Certificate`.

### Changed

- Dashboard adversary jobs: `POST /api/adversary/start` and
  `GET /api/adversary/status` expose the read-only BAS engine to the console
  (state-changing probes always disabled, pentest authorization gate, guarded
  transport, shared circuit latch).
- Header and sidebar polish: the Connected indicator lives in the sidebar
  footer, the rail header no longer clips the version, and the active stage
  chip meets WCAG AA in the light theme.

## [1.0.0-industrial] - 2026-12-19

The first industrial release: one platform for measuring a bank's systems,
attacking them like an adversary and sealing every result as evidence a third
party can verify offline. Everything below is in the repository; every older
format keeps verifying.

### Added

- **Institutional certificates (`ss-cert/v6`, the default).** The signed
  payload adds an X.500 issuer DN, an RFC 4122 serial, the subject URI with
  resolved IP and TLS fingerprint, a validity window, the assessment mode, an
  assurance grade, the regulatory compliance matrix (ISO/IEC 27001:2022,
  PCI-DSS v4.0, OWASP ASVS 4.0, Data Localization O'RQ-547), quorum officer
  sign-offs and an RFC 6962-style Merkle root. PDFs carry a native PKCS#7 /
  CMS detached signature over their `/ByteRange` (`openssl cms -verify`);
  `sift certificate export` emits a W3C Verifiable Credential 2.0
  (`eddsa-jcs-2022`) or an RFC 5280 X.509 attestation. The browser Trust
  Portal and the Python standalone verifier verify v6 too.
- **Banking security packages.** A BOLA/IDOR differential scanner (second
  user + unauthenticated replay, fail-closed on 401/403), a financial
  business-logic fuzzer (hostile amount/currency mutations, multi-step payment
  flows, OTP evasion), attack-surface drift with a scheduler core, and a
  banking HTTP transport (mTLS, single-flight OAuth2 refresh, redacted
  secrets).
- **Adversary emulation:** `sift simulate-attack` runs a bounded,
  non-destructive MITRE ATT&CK kill chain with strict same-host containment
  and a sealed report; `sift run --config` gained the YAML `race_burst`
  double-spend step; `sift iso8583 decode|fuzz`, SOAP/WSDL checks and the
  synchronized race-spend detector landed with it.
- **Quorum and break-glass:** M-of-N Ed25519 approvals over a request digest,
  enforced for production-tagged load/pentest runs and issuer revocation, plus
  GF(256) Shamir `split-recovery`/`recover`.
- **Sovereign controls:** air-gapped dial guard (every block audited),
  sliding-window circuit breaker with emergency latch, `mlock` hardening,
  Vault / AWS KMS / PKCS#11 HSM signers, PostgreSQL + S3/MinIO HA storage,
  LDAP/SAML 2.0 SSO, async SIEM (CEF/syslog), RFC 5321 SMTP and HMAC-SHA256
  webhook alerting, and `sift doctor` pre-flight diagnostics (fd limits,
  mlock, key permissions, trust store, clock/NTP skew, `--enterprise` service
  reachability, `--json`).
- **Distributed kill switch:** the emergency latch is mirrored through
  PostgreSQL (`-enterprise-dsn` / `$SIFT_DATABASE_URL`) and polled by every
  `sift-dashboard` / `sift-master` replica; an EMERGENCY STOP on one replica
  stops all of them while dials keep reading a single atomic.
- **Zero-allocation hot path:** tiered `sync.Pool` response buffers plus
  pooled request header maps, metric samples and buffer wrappers;
  `BenchmarkEngineHotPathAlloc` and a bounded-allocation test pin the budget.
- **Institutional CISO console:** the dashboard was rebuilt as a left-rail
  enterprise console (240 px rail, sticky command bar with live posture, KPI
  row, split forms/telemetry) in Tactical Obsidian Dark and Swiss-Banking
  Light with strict token parity, keeping every existing panel, ID and API.
- **Reproducible builds:** `make repro` / `scripts/repro-build.sh` prove two
  builds are bit-for-bit identical; in-toto provenance tooling shipped.
- **Trust Portal:** a zero-backend browser verifier with a faithful QR encoder,
  byte-exact HTML renderer, multi-part QR reassembly, offline service worker,
  WCAG AA accessibility, English/Uzbek UI and a threat model;
  `docs/VERIFIER.html` remains the single-file variant.

### Changed

- The Node-based JavaScript battery of the dashboard is wired into `go test`,
  so UI regressions fail the Go gate.
- gosec baseline regenerated with zero frozen findings: any new error-level
  finding fails CI immediately.
- The release line moved from `v0.20.2` to `v1.0.0-industrial`; `ss-cert/v1`
  through `v5`, `vpmp/v1` bundles and every older artifact still verify.

### Fixed

- See `## [Unreleased]` below for the fixes that landed after the tagged
  history and remain part of this line: the PDF decompression-bomb budget, the
  O(n^2) JavaScript Merkle verification, the crawl panel ReferenceError, the
  certificate panel crash on valid responses without `document_sha`, and the
  tracing middleware's missing `Flush`/`Hijack` forwarding.

### Verification

- `go build ./...`, `go vet ./...`, `go test -race ./...` (95 packages),
  `golangci-lint run ./...` (0 issues), `make verify`, `make verifier`,
  `make secrets` and `bash scripts/repro-build.sh` (bit-for-bit identical) all
  exit 0 on the release commit.

## [Unreleased]

### Changed

- **Unsupported Nuclei protocol blocks now fail with an actionable reason**: a document using `file:`, `javascript:`, `code:`, `headless:`, `workflows:`, `cloud:`, `network:` or `websocket:` used to fail with the strict decoder's misleading "field author not found in type templates.Info" (a metadata error for a protocol problem). The parser now names the block and what it would need, DAST/fuzzing http blocks say they need a fuzzing engine, and a real compatibility-layer error is no longer discarded in favor of the strict one. Re-measured on the local checkout: 12,811/14,655 parse (87.4%) and every remaining failure is an unsupported family or a malformed document - plain `http/` is 99.9% (12,216/12,230) and tcp/ssl/dns are 100%; two mixed http+fuzzing templates now fail loudly instead of silently dropping their fuzzing requests.

### Fixed

- **PDF attestation extraction could be made to inflate without bound**: a dropped PDF is attacker-supplied input and a FlateDecode stream can expand a few kilobytes into gigabytes. Stream inflation now runs under a total-byte and stream-count budget (128 MiB / 1024 streams by default) and stops reading as soon as the budget is crossed, so searching a hostile certificate cannot exhaust the page's memory; covered by a decompression-bomb test. A committed scale check (`scripts/verify-scale.sh`) also measures the JS verifier on real signed 1k/10k/100k bundles and keeps the numbers in `docs/BENCHMARKS.md`.

- **The JavaScript verifier rebuilt the Merkle tree for every proof**: `merkleProof` recomputed all levels once per audit path, so the sampled proof check cost O(n) per sample and the full failing sweep was O(n^2). Measured on a real signed 100,000-record bundle: verification took 94.77 s; it now takes 1.24 s because the levels are built once and shared. A corrupted worker root (which forces the every-leaf sweep) was effectively unbounded at that size and now completes in 1.84 s; a 4,000-leaf regression test bounds it. The sampled-proof width also stopped shrinking with run size, since a proof is O(log n) now. The Go verifier already shared its levels in `verifyAllProofs`; this closes the gap between the two implementations.

- **Every completed crawl failed while rendering its panel**: `crawlRender` wrote to `crawlGate`, but the element variable is `_crawlGate`, so the ReferenceError skipped the gate line, the notes and the completion toast and the run surfaced as an error. Found by the new scanner-panel battery, which now drives all nine renderers with hostile payloads (no throw, no `innerHTML`, payload shown literally).

- **The certificate verify panel crashed on a VALID response without `document_sha`**: the fact line dereferenced an undefined `obj`, so the exception was caught by the generic handler and shown as "Could not reach the dashboard API". It now uses the response's own assessment fallback and renders an em dash when neither is present. Covered by a battery that also pins the upload Content-Type decision (PDF/HTML/JSON, unsupported sends nothing) and the VALID/REVOKED/INVALID/transport branches; the bug was re-introduced to prove the battery catches it.

- **The tracing middleware no longer hides the writer beneath it**: `statusRecorder` now forwards `Flush` (SSE/streaming would otherwise buffer), `Hijack` (a WebSocket upgrade behind `Middleware` would fail) and `Unwrap` (for `http.ResponseController`). Its tests also cover the embedding seam (`NewWithExporter`, `Tracer`), the 200 path (no error event) and invalid env booleans: `internal/otel` coverage 74.3% -> 91.0%.

### Added

- **The Trust Portal verifies signed audit certificates, not only load-test bundles**: `web/trust-portal/certificate.mjs` is an independent JavaScript implementation of the `ss-cert/v2/v3` certificate (Go struct order, omitempty rules, byte-wise ordering and HTML escaping reproduced exactly; Ed25519 signature, document SHA-256, assessment consistency, envelope identity and seal values). Go and JS agree byte for byte on the canonical payload (2,186 bytes) and case by case on a genuine certificate plus five tampered ones. Attached `sift-revocation/v1` statements are checked too (signature, binding to the certificate id and payload, issuer key): a valid revocation overrides the seal and shows REVOKED, an invalid one is displayed but never obeyed. The transparency-log bundle that proves publication is not ported and is reported unverified when present. The page accepts certificates by drag-and-drop or from a demo button, and the headless-browser smoke covers both.

- **The Trust Portal became an audit workstation**: besides the single-certificate verdict, the page now verifies a batch of dropped files (one row per certificate, click to inspect), diffs two bundles field by field when exactly two are dropped (JSON path, reference value, candidate value, plus both canonical digests), and manages the trust registry in place - shipped issuers, session pins, pins explicitly remembered on the device, import/export of `sift-trust/v1` documents, and removal. It also copies a self-contained proof link (`#vpmp=`), decodes QR codes from dropped images (BarcodeDetector, jsQR fallback), accepts files dropped anywhere or pasted, explains each failed check in plain language, and guards files over 64 MiB. The interface gained a skip link, roving-tabindex tabs with arrow-key navigation, `aria-busy` during verification, and a test that every static string exists in both English and Uzbek.

- **The Trust Portal**: a zero-backend, static verifier page for VPMP v1 certificates (`web/trust-portal/`, deployed at `docs/verify/index.html`). It reuses `web/verifier/vpmp.mjs` unchanged and verifies entirely in the browser via Web Crypto, so it works offline. Three input modes: QR/link payloads (`#vpmp=`, `?bundle=`, or a detached `?digest=&sig=&issuer=`) with a camera scanner (`BarcodeDetector`, jsQR fallback), drag-and-drop of `.json` bundles, `.html` certificates and `.pdf` files (the embedded attestation is extracted locally, inflating FlateDecode streams with the browser's own `DecompressionStream`), and a one-click demo with a real signed sample plus a "modify 1 byte" tamper toggle. The fail-closed verdict distinguishes VERIFIED (pinned issuer), VALID (unpinned issuer) and INVALID with the exact failed check; the proof inspector shows the canonical digest, the Ed25519 key fingerprint, the per-worker Merkle roots/tree sizes and verified inclusion-proof count, honestly reports witness cosignatures as N/A for `vpmp/v1`, and the interface switches between English and Uzbek. A Node smoke test asserts valid → VERIFIED, 1-character change → TAMPERED and URL-hash auto-verification, and `build.mjs --check` keeps the shipped page identical to the tested sources. Live at <https://asadbekabdulboqiyev.github.io/verify/> (published from the public user-site repository, because Pages on a private repository needs a paid GitHub plan).

- **The certificate carries measured capacity**: when a load run against the same host measured a breaking point, the pentest certificate includes it in the signed assessment - safe limit, crash point in req/s, users at crash, whether it was measured or extrapolated, and the run's verdict - and prints it in the certificate HTML and both PDF renderings. The numbers are copied verbatim from the run's breaking-point block (never estimated), and the block is part of the signed payload: editing it after issuance fails verification. With no matching run there is no block at all; the existing capacity note already says a pentest alone does not measure capacity.

- **Crawl results are filterable, with statuses and a hidden-path classification**: each discovered endpoint now carries the HTTP status the crawler actually received when it fetched that URL itself (0 = discovered but never fetched: forms, or past the page cap) and a `hidden` flag for paths attackers look for rather than ones an operator links to (VCS metadata, dotenv files, admin/debug consoles, backups, leftover exports). The dashboard table shows a status pill and a hidden tag with All / 200 only / Hidden / Forms / With params filters that re-render from the last result (no new requests are made), and the CLI prints the status and the hidden marker. The crawler panel moved to its own bundle part (`app-10a-crawl.js`) to stay under the 900-line ceiling.

- **A battery for the attestation card**: the trust display is pinned both ways. The empty state stays hidden, the fingerprint falls back to the public key and then an em dash, and the verify matrix is fail-closed - `valid` with `issuerTrusted` exactly true is a plain pass, while a missing or false signal shows `VALID (UNPINNED)` with the bad class. Invalid and error responses keep their reason, and the download buttons encode the type and toast a failure. Mutation-checked: turning the missing signal into a pass fails it.

- **Tests for the bounty verify JSON helpers**: every `--json` spelling (and the near-misses that must not match), and the error report's contract - a failed verdict with the error text as the only reason, the schema version, an empty (non-null) checks list, and the text not HTML-escaped (it is JSON, not a page).

- **Tests for the issuer statement display and anchoring**: `issuerShow` (single statement, a chain showing its head, the missing flag/file and empty-chain errors) and `anchorStatement`, whose anchored proof is verified against the log's own key (and a tampered statement rejected) rather than just checked for a non-nil bundle; the disabled-log path is covered too.

### Removed

- **`readStatementFile`**: it had no callers (issuer verify reads chains), found by the linter when the new issuer tests were added.

- **Tests for the run flag-to-scenario mapping**: `--pre-warm` reaching `scenario.PreWarm`, `--pre-warm-conns` alone not enabling it, the connection count only applied when pre-warming, and `--no-http2` setting the profile field to false while leaving it nil (enabled) otherwise. All four helpers were at 0% coverage.

- **Tests for the UA / Client-Hint coherence**: `UAFor`, `HeadersFor` and `Resolve` were at 0%. The pair exists so the TLS fingerprint and the HTTP headers tell one story (a WAF cross-checking JA3 against the User-Agent blocks a mismatch), so the tests check the agreement - same browser, same major version, same platform across every profile - rather than exact strings, plus the empty-UA profiles (Default/Golang keep the caller's UA), the unknown-profile fallback, and that Firefox/okhttp send no client hints. `internal/fingerprint` coverage 72.3% -> 84.8%.

- **Tests for the pentest report writer and exit policy**: `pentestExitForReport` is what CI and scripts see, so the precedence is pinned (Critical/High -> 2 even when a write failed, Medium or a failed write -> 1, clean -> 0), and the writer is checked for the files each format produces (`json` only its file, `all` the three standard plus the professional PDF/HTML/Markdown) and for reporting a write into an impossible path while still printing the summary. The file was at 0% coverage; the exit functions are now at 100%.

- **A battery for the attack-surface graph**: the SVG renderer of target-derived pentest data now has a node harness: one node group per node, one edge per existing endpoint pair (an edge to a missing node is dropped), the shared-node `×N` badge, the keyboard contract on weakness nodes, the untruncated label/detail in the `<title>`, no accumulation on re-render, and - the security property - that `innerHTML` is never assigned. Mutation-checked: an `innerHTML` write and a removed endpoint guard both fail it.

- **A battery for onboarding and field hints**: the first-run decision (dismissed, history, run status), the hint formatters, `reducedMotion` degrading to false, and `updateFieldHints` - the staircase fields only for the step profile, the insecure field only for HTTP/3, the number inputs driving the sliders (clamped) while the hint keeps the typed value, and the non-numeric path.

- **A battery for the admin bypass panel**: the bypass disables authorization, so its display must not lie. The node battery pins the ON/OFF text and class, `seconds_left` as authoritative with `expires_at` only a fallback, no NaN countdown for a malformed timestamp, the padded `Xm SSs left` format, exactly one status refetch at expiry (no request storm) and the two-interval lifecycle (started once, both cleared, restartable).

- **A battery for the view shell**: `showView` is the dashboard's router. The node battery pins that an unknown stored or requested view id is ignored, a throwing localStorage degrades quietly, `silent` navigation does not persist, exactly one view and one sidebar link are active, the per-view loaders and admin tracking fire, and the Alt+<n> shortcut plus the secret-hash and five-click admin reveals behave (including the 1.2s click window).

- **A battery for the OWASP scan panel**: the status mapping (`NOT TESTED` and unknown values are `skip`, never a pass), the row shape (four cells, badge class, at most four findings plus a "+N more" row, evidence only for a matching title), textContent-only rendering with a hostile payload, the gate line, and the structural invariant that the findings wrap keeps its children across renders (an earlier bug orphaned the list after the first scan). Mutation-checked: a status mapping that treats unknown as a pass and one `innerHTML` both fail it.

- **A battery for the run actions**: `saveLastConfig` stores only the whitelisted keys (an unknown field never reaches localStorage) and coerces the insecure flag to a boolean; `restoreLastConfig` ignores corrupt JSON, non-objects and wrongly typed or out-of-range values; `clampSlider`, `selectHasOption` and `syncStageChips` are pinned too.

- **A battery for the trust store and lifecycle timeline**: `app-17-trust.js` writes server-derived strings into the DOM with no Go counterpart. The node battery loads the real certificate helpers (with a DOM stub that records every `innerHTML` assignment, which must stay zero), pins the label fallback chain, the fingerprint prefix, the status bits, the `tl-<state>` class and the joined detail line, and repeats the invariants over 100 randomized issuer/stage shapes. Mutation-checked: switching one `textContent` to `innerHTML` fails it.

- **Tests for the audit360 quality gate**: `riskRank` (case, the " risk" suffix, medium/moderate synonyms, unknown values) and the gate itself - pass, pinned key matching and mismatch, min-score, max-risk (below, equal, invalid), a missing report, the usage exit code, the JSON verdict shape and the quiet pass. Previously the whole file was at 0% coverage.

### Added

- **A battery for the state asset**: `pushHist` (the capped ring every live chart reads, over 100 randomized push sequences), `lsGet`/`lsSet` (a throwing localStorage degrades to null / a silent no-op), `scheduleRender` (a burst queues one frame, re-arms, a throwing render is logged not raised) and `refreshHistory` (the locked state is inert and each panel renders exactly once).

### Security

- **The pentest capacity note is escaped before it reaches `innerHTML`**: `pentestRender` interpolated the server's capacity note and evidence level into an HTML string unescaped. The Go server sends a constant note today, so there was no live injection, but the renderer must not depend on that. A node battery loads the real shared `esc` helper and requires a hostile note (both capacity branches, both note fields) and evidence level to be escaped, without double-escaping a plain one; mutation-checked by removing the escape.

### Fixed

- **Two error returns in `cmd/sift-scan` lost their cause**: `fmt.Errorf(..., %v)` around a `strconv.Atoi` error became `%w`, so callers can still match it with `errors.Is`. A one-off `errorlint` pass over the repo found no other production issue worth changing (the remaining findings are protocol-level rejections returning a response instead of an error, bodies closed by helpers, or unused parameters kept for API shape).

- **`refreshHistory` rendered the breaking-point panel twice**: a duplicated `bpRenderLatest('bpOut')` line is gone; the battery fails if it comes back.

- **`urlcheck` was dispatched but not advertised**: it worked as a command but was missing from `knownCommands`, so typo suggestions and the unknown-command listing never showed it. Added, and the help ratchet now also reads `main.go` and requires every dispatched command (and every command-group member) to be listed - the reverse direction, proven to catch the drift.

- **The breaking-point curve could emit invalid SVG**: `bpCurveSVG` used the report's numbers unchecked, so a missing or wrongly typed field (or a non-positive users value) produced `NaN` coordinates. It now filters non-finite curve points and coerces the marker values, found by the battery below.

### Added

- **Every fuzz target now fuzzes in CI**: nine targets existed but only ran their seed corpus in `go test` - including the transparency log's inclusion/consistency verifiers, tree-head signature verification and on-disk log parser, plus the pentest report parser, authorization rule unmarshaler, confusable-character detector and two scanner probes. All nine passed a local smoke fuzz and were added to the CI matrix (16 -> 25 targets); the stale "nine targets" comment now matches.

- **A battery for the breaking-point renderers**: `bpCardHTML` interpolates server-derived strings into HTML and `bpCurveSVG` into SVG attributes with no Go counterpart. The node battery pins `bpEsc`/`bpNum`, proves a hostile payload in every string field leaves the HTML tag structure unchanged, and requires no `NaN`/`Infinity`/`undefined` in the output over 100 randomized cases plus missing/wrongly typed fields. Mutation-checked: dropping the quote escape fails it.

- **A battery for the browser-side Merkle verifier**: `app-16-translog.js` reimplements RFC 6962 inclusion verification on purpose (independence from the Go engine), so nothing pinned it. The new node battery cross-checks it against a separately written recursive reference (MTH/PATH) over 100 randomized (size, index) pairs and requires tampered leaves, roots and proof nodes, truncated or extended proofs and the wrong index to be rejected. It was proven to catch a swapped-hash mutation (96/100 cases failed).

- **A CLI help ratchet**: every command the CLI advertises in `knownCommands` must answer `--help` with exit 0 and some text. It found three real UX defects (below).

- **Two more ratchets against silent documentation rot**: every `examples/*.yaml` scenario is loaded by a test (a schema change that invalidates a guide now fails the suite), and every relative markdown link in the repo must resolve (65 checked; proven to catch a deliberately broken one).

### Fixed

- **Three commands had a broken front door**: `simulate --help` exited 1, `healthcheck --help` exited 2, and `translog` used a raw `os.Exit` (9 call sites), which also killed the in-process test binary. All three now treat `--help` as a request (exit 0), and `translog` exits through the testable `exitProcess` hook like every other command.

### Security

- **hadolint is clean**: the apk package pinning and the deliberate separate version-check layers are now justified inline (`# hadolint ignore=` directly above each), so `hadolint Dockerfile Dockerfile.master Dockerfile.worker` reports nothing.


- **`make secrets` is green again**: gitleaks 8.30.1 flags the dummy JWTs the pentest redaction tests feed to the redactor (an unsigned HS256 header, a `{"sub":"1234"}` payload and a literal test signature). A narrow allowlist now covers exactly that header/payload prefix in those two test files - any other JWT shape there still fails - so both the history and the worktree scan report no leaks.


- **Semgrep's Go audit ruleset is clean**: 12 findings were triaged. One was a real improvement (the TCP template probe's TLS client now states `MinVersion: TLS1.2` explicitly, which is the Go client default). The rest are justified and now carry `nosemgrep` with the reason inline: cookies whose `Secure`/`HttpOnly` follow the request TLS state or Chromium's own cookie store, JA3's specification-mandated MD5 (an identifier, not a security hash), caller-seeded Monte Carlo and retry jitter `math/rand`, a plain JSON tree walk, and a WebSocket upgrade whose `CheckOrigin` is already `sameOrigin`. Re-running `semgrep scan --config p/golang` reports 0 findings.

### Added

- **A real staged-report fixture for the twin**: `testdata/node_staircase.json` is the first staged report in the repo measured on a real server (Node/V8, 8-64 users, recorded 2026-12-11 after the sampler fix). The regression test takes the staged path, requires the capacity estimate within [0.95, 1.2] of the top stage's measured throughput and requires its interval to contain it (measured: 3366 vs 3261 rps, +3.2%, contained).

### Changed

- **The twin's capacity range uses a small-sample t quantile**: the median's standard error is itself estimated from a handful of stages, so 1.96 under-covered. Measured on the analytic harness: coverage 92% -> 98.5% with mean width 1.3/3.3/6.6% of mu (still under the 8% bound), i.e. now conservative instead of optimistic. It remains an approximate interval, not a calibrated 95% one, and the coverage ratchet is raised from 90 to 95.

### Fixed

- **A staircase could lose its final stage to a ticker race**: the per-second sampler raced the run end, so a 16.0s run could end with held seconds 1-15 and a partial record at 17 - the stage analyzer then saw stage 4 as never held and the twin fell back to a single-point fit. On the done signal the sampler now records the complete second the elapsed time proves is missing (the elapsed time decides, not the tick), and the snapshot is ordered by second because the sampler and the final partial record append concurrently. Found by an empirical Node/V8 staircase run: the staged fit now takes the 4-stage path.

### Added

- **The twin labels extrapolation**: every simulation reports `extrapolation_ratio` (offered load / fitted load), a tier (`interpolated` <=1x, `extrapolated` <=2x, `out-of-distribution` >2x), widens its jitter with distance and warns when out of distribution; the CLI and the Markdown artifact print the tier. Beyond 2x the M/M/1 shape is an assumption, not a fit, and the result says so instead of looking like an ordinary estimate.
- **Resource hints actually change the twin**: the `resource-degradation` preset used to set a hint map nothing read. Degraded CPU/memory now scale effective capacity and elevated network latency inflates the baseline, and the notes state these are assumptions, not measurements.

### Fixed

- **Twin backtest verdicts were too generous**: `OK` was returned for a 3-sample backtest, for all-zero actuals (MAPE unknowable but read as 0) and for a zero-value comparison; one metric over 40% error was also averaged away as OK. `OK` now needs >=5 samples, an available MAPE and no drift, and any metric over 40% is a warning. The tests that pinned the weaker semantics were deliberately updated with the reason.


- **The DSL modulo panicked on a fractional divisor**: `%` checked whether the float divisor was zero, then computed `int64(left) % int64(right)` - so `10 % 0.5` passed the check and panicked with `integer divide by zero` (found by the new `FuzzEvalDSL` target on CI). The divisor is now the truncated integer that is actually used. The DSL also gained its first direct unit tests (arithmetic and precedence, comparisons, boolean logic, environment variables, functions, and error cases), since only template-level tests covered it before.

### Security

- **A ratchet keeps the Go pin consistent**: an archguard test compares the patch-level `go` directive in go.mod with every `golang:X.Y.Z` builder image in the three Dockerfiles, so the mismatch that turned the Docker and Trivy jobs red is a local test failure now (proven by temporarily reverting one pin).
- **The container builders match the Go pin**: the Dockerfiles pinned `golang:1.26.11`, so with `GOTOOLCHAIN=local` every image build failed once go.mod required 1.26.12 (`go.mod requires go >= 1.26.12`), and the Trivy scans failed with it. All three Dockerfiles now pin `golang:1.26.12` (alpine and debian, digest-pinned) and the comments in go.mod, the workflows and PROTO.md agree on one version.


- **Zero reachable vulnerabilities again**: `govulncheck` flagged 5 stdlib advisories in Go 1.26.11 (net/http, mime/multipart, x/net IDNA) and 2 in golang.org/x/net v0.62.0. The module now pins Go 1.26.12 and x/net v0.64.0 (with the x/sync, x/sys, x/text versions they require); `govulncheck ./...` reports 0 affecting our code, and the CI govulncheck job that had been red goes green.

### Added

- **The offline demo runs in CI**: `scripts/offline-demo.sh` (seal -> verify -> tamper one byte -> verifier refuses -> restore, plus the URL-safety check) is the live pitch, and nothing kept it from rotting. A new `Offline demo` job runs it on every push and feeds `ci-ok`. Verified locally first: exit 0, the honest bundle passed with 16 checks and the tampered one was refused with 3 of 15 checks failed.

### Changed

- **The twin fitter is fuzzed**: a report is operator-supplied JSON, so `FuzzFit` feeds arbitrary durations, counts, percentiles and RPS (including NaN, Inf and negatives) to `Fit` and asserts that an accepted model passes `Validate` and survives `Simulate`. 60s locally (2.5M execs) found nothing; it joins the CI matrix.
- **The OIDC token parser is fuzzed**: an id_token arrives from the identity provider over the network, so `FuzzTokenParsing` feeds arbitrary strings to `parseJWT` and to the claim helpers that consume its output (audience, numeric claims) plus the JWK big-integer decoder. 60s locally (6.2M execs) found nothing; it joins the CI matrix.
- **The PDF certificate verifier is fuzzed**: `FuzzVerifyPDF` feeds arbitrary documents through the marker path, the PDF evidence parser and the page-digest comparison (the extractor had its own target; this covers everything downstream). 60s locally (7.6M execs) found nothing; it joins the CI matrix.
- **The template parser and DSL evaluator are fuzzed**: templates are loaded from operator-supplied files (often a downloaded corpus), so `FuzzParseTemplate` feeds arbitrary documents to `Parse` and asserts that whatever it accepts already satisfies `Validate`, and `FuzzEvalDSL` feeds arbitrary expressions to the lexer/parser/evaluator against a fixed response. 60s each locally (277k and 417k execs) found nothing; both are CI matrix jobs.
- **Both halves of an evidence pack are fuzzed**: the bundle verifier and the samples loader (the JSONL sidecar) are trust boundaries that consume documents from parties we do not trust. `FuzzVerifyBundle` parses arbitrary bytes and runs every verification entry point (Verify, VerifyStrict, VerifyWith), `FuzzLoadSamples` feeds arbitrary sidecar bytes to the loader and VerifyReader; both assert a malformed document is an error, never a panic or a false valid. Seeded with a real two-worker bundle/records plus hostile shapes; 90s + 60s locally (4.1M + 2.4M execs) found nothing, and both are CI matrix jobs next to the certificate verifier. The certificate verifier (7.5M execs) and the four translog targets (30s each) were also run clean. the trust boundary of the invention consumes documents from parties we do not trust, yet it had no fuzz target. `FuzzVerifyBundle` parses arbitrary bytes and runs every verification entry point (Verify, VerifyStrict, VerifyWith), asserting a malformed document is an error, never a panic or a false valid. Seeded with a real two-worker bundle plus hostile shapes; 90 s locally (4.1M execs) found nothing, and the target is now a CI matrix job next to the certificate verifier. The certificate verifier (7.5M execs) and the four translog targets (30 s each) were also run clean.

### Changed

- **Render battery for the status-code panel**: a node battery loads the real render asset into a stubbed DOM and pins that an empty map renders a note (not an empty panel), every key gets one row in the panel's own order, each bar is the key's share of the total with agreeing count/percent text, the colour class follows the status bucket, a zero total renders 0% instead of NaN, and a second render replaces the first. Runs in `go test` (skips without node).

### Changed

- **Certificate QR payload battery**: the certificate asset now has a node battery (stubbed DOM, real file) pinning the scanned-certificate contract: no certificate gives no payload, every certificate id round-trips exactly through the verifier URL over 100 randomized ids (separators, spaces, unicode), the no-id form carries the document hash and version, and an over-long payload degrades to the compact form instead of an unscannable QR.

### Fixed

- **A zero-length measured run no longer produces an unusable certificate report**: a run that finishes inside one clock tick (observed on the Windows CI runner) measured exactly zero, and the certificate parsers rightly reject zero as an unpopulated report. Templates and pentest runs now report the smallest positive bound (one nanosecond) instead of zero, with a unit test pinning the rule; this is a floor below clock resolution, not a fabricated measurement (a real run provably takes at least one tick).

### Added

- **Configurable find-limit stages**: `--find-limit` always generated 8 doubling stages; `sift run --stages N` and the dashboard's Stages control now choose the count (default 8, unchanged). In the dashboard the count is a checklist of chips (4/6/8/10/12) that lift when selected, plus a free number input; the value is remembered with the last run config. Verified in the browser: clicking 4 sets the field and the chip state, typing 7 clears the checklist; tests pin the CLI usage error for `--stages 0`, the server honouring 1/3/5/12 and falling back to 8, and the config round-trip.

### Changed

- **The Templates panel JS is a separate, tested bundle part**: the gallery and YAML file-loading logic moved from `app-08-scan-panels.js` into `app-08b-templates.js`, and a node battery loads the real asset into a stubbed DOM to pin the catalog shape (id line, no tabs, requests block), verbatim example loading over 100 randomized orders, the unknown-key no-op, file read success/failure and the pick-button contract. It runs in `go test` (skips without node), next to the war-room battery.

### Fixed

- **`scan` probed `http://http/` for URL targets**: `sift scan --target http://host:port/` treated the whole URL as the host and ignored its port, so the HTTP fingerprint, WAF and security-header phases dialed the wrong address; the scanner core omitted the port for every HTTP phase in the same way (a 360° audit of `127.0.0.1:18091` therefore saw no header findings). Both now split the target properly, honour the URL scheme, and the header results appear (verified: Security Headers 52/100 with HSTS reported, and the 360° report lists the header findings).
- **360° findings are merged by weakness family**: the same missing header was listed up to three times (per-header details, the missing-header list and the derived vulnerability list); the richest row is kept and the dropped titles become evidence aliases (verified: HSTS 3 rows -> 1).
- **The HTML certificate keeps the signature context at the top**: a compact strip under the masthead shows signed-at, issuer, target and the Ed25519 note, while the full signature stays in the seal. It carries only pre-signing values, so the bound document hash is unchanged (all certificate tests pass).

- **Replay latency assertions compare real durations**: each sample was truncated to whole milliseconds, so a 1.9ms response passed a 1ms limit. The comparison now uses the full duration; a regression test pins the sub-millisecond case.

- **The mini load test's `latency_p99_ms` is a real p99**: the field carried the mean latency, and the mean was computed after truncating the summed duration to whole milliseconds (a sub-millisecond average read as 0). It is now the nearest-rank p99 of the per-request samples, with the exact mean in the new `latency_avg_ms`, and both are printed.

- **Distributed reports no longer lose sub-millisecond latency**: the coordinator wire format carried latency as int64 milliseconds, so a loopback run (p50 in tens of microseconds) showed avg/p50/p95/p99 as exactly 0 while only max survived. The proto gained additive nanosecond mirror fields (consumers prefer them, older peers still supply milliseconds), and the live aggregator no longer treats the weighted average as milliseconds. Verified with a master+worker run: 79.5K requests, p50 316µs / p99 903µs (was 0s).

- **Reachable XPath vulnerability removed**: `govulncheck` flagged GO-2026-4526 in `github.com/antchfx/xpath@v1.3.5`, reachable through the template engine's XPath extractor. Upgraded to v1.3.6 (fixed upstream); the scan now reports 0 vulnerabilities affecting our code. One unreachable advisory remains in `golang.org/x/crypto/openpgp` (not called by Sift).

- **Duplicate findings are merged across scanner families**: a missing HSTS header was counted twice (deep scanner and OWASP checker, different ids), so one issue inflated the total. Findings now group by location and weakness family - the taxonomy the attack graph already uses - the richest one keeps its fields, and the dropped ids become `also reported as <id>` evidence aliases. The deep-scan section is labelled as partial; the executive summary is the authoritative de-duplicated count (verified: 10 -> 8 on the demo store).
- **The demo target ships with the release**: `demo-store` is built into the main archive, and `scripts/demo-verified.sh` starts it itself when a loopback target is not running (then stops it on exit), so the demo works from a release download without a pre-running server.
- **`Sift scan` in a package without a checkout says what is wrong**: it now reports that the separate `sift-scan` binary was not found next to the executable instead of failing with `go.mod file not found`.

- **Multi-point capacity range calibrated by measurement**: the staged fit's `[low, high]` range contained the true service rate in only 0.5% of noisy analytic-harness trials, and the stage p50 it used was the stage's worst second (upward-biased by noise, biasing capacity low). `StagePoint` now carries `p50_median_ms` for capacity (crash verdicts keep the worst p99), and the range is extended by the asymptotic standard error of the median. Measured coverage is now ~92% with a 0.9-4.5%-of-mu width, pinned by a new coverage test with a 90% floor; it is an approximate interval, not a calibrated 95% one.

## [0.20.0] - 2026-12-10

### Fixed

- **`batteringram` payload mode**: Nuclei's fourth attack mode was rejected as unsupported, so every template using it was unparseable (for example `http/misconfiguration/default-spx-key.yaml`). It now assigns the same payload value to every position, with the longest list setting the round count and shorter lists keeping their last value.

- **Template directories load best-effort**: one unsupported template in the public nuclei corpus aborted the whole run. Unparseable files are now reported as skipped (path and reason) while every supported template still runs; a single named file stays strict, duplicate ids stay fatal, a directory where nothing parses is an error, and the JSON result carries the skipped count. Verified against `nuclei-templates/http/misconfiguration`: 984 templates loaded, 2 skipped, 1728 probes planned, exit 0 (was: abort on the first bad file).

- **Token battery no longer asserts uniqueness on 1-byte tokens**: `TestTokenHelpersBattery` compared two `GenerateToken(1)` draws, which collide with probability 1/256 and failed CI intermittently. Uniqueness is now required only from 8 bytes up; length and encoding are still checked for every size.
- **URL check can no longer be used as an SSRF proxy**: the safety checker fetched any user-supplied URL server-side, including cloud-metadata (`169.254.169.254`) and private addresses (detected only after the fact, for scoring). Requests now dial through a guard that resolves the host and refuses loopback/private/link-local/CGNAT targets at dial time — DNS-rebinding-safe and covering every redirect hop. (Audit P2; existing loopback test fixtures use a test-only opt-in.)
- **Standalone verifier fails closed on unpinned issuers**: `sift_verify.py` reported a fresh-key forged bundle as valid when no key was pinned. It now fails `issuer-trust` by default; `--require-anchor` restates the default. Library consumers get the same guarantee via the new `attest.VerifyStrict`.
- **Twin and breaking-point forecasts now anchor identically**: the breaking-point forecast treated p50 as service time and disagreed with the digital twin by >10x on identical input (20,000 vs 1,564 rps). Both now use `queueScale = p50/ln2`, `u0 = 1 - queueScale/p99`; simulations on insufficient-evidence models are refused instead of producing ordinary-looking predictions, and the heuristic sustainable interval no longer claims a calibrated 95% level.
- **Pentest score no longer truncates**: `pentestScore` used integer division (`coverage*factor/100`), silently dropping up to a full point and collapsing any product below 100 to 0. It now rounds to nearest; at complete coverage the result is identical to the CLI's `100-penalty`, so dashboard/CLI parity is preserved. Regression-tested in `pentest_score_rounding_test.go`. (Part of the 2026-12-08 autonomous audit; the wider `0/100 · F · HIGH RISK` grade/verdict semantics redesign remains tracked in `SECURITY_AUDIT.md`.)
- **Cross-tool bench harness scheme bugs**: Gatling `baseUrl` and Locust `host` in `scripts/bench-compare.sh` lacked the `http://` scheme and could never reach the target; the build version was a stale hardcoded `0.18.1` and is now read from `VERSION`. Full harness integrity rewrite (fresh server per tool, cooldown, median-of-3, native parsers) is tracked in `PERFORMANCE_AUDIT.md` §3 — no cross-tool numbers should be quoted from the old harness.

### Added

- **Templates are usable without writing YAML**: the dashboard's Nuclei panel gained a short how-to, a picker of six ready examples (CSP/HSTS/health/security.txt/admin/banner) and "Load YAML file...", which reads any template from the local nuclei-templates corpus in the browser (FileReader; nothing is uploaded). Verified in the dashboard: an example loaded, an uploaded file replaced the editor, and the uploaded template matched the demo store.

- **The Templates panel ships a working example**: the YAML editor is pre-filled with a runnable Content-Security-Policy check instead of an empty box, and a hint says where to get more (the projectdiscovery/nuclei-templates corpus or Sift's bundled `templates/`). Verified in the dashboard: the example matched the demo store as a LOW finding.

- **The POST form carrier is reachable**: `AllowPost` existed and was tested but no command ever set it, so the CRLF form-body probe could never run. `pentest --allow-post`, `sift-scan --allow-post` and the dashboard `allowPost` request field now turn it on (off by default, independent of the family preset).

- **Opt-in certificate freshness check**: `sift certificate <file> --require-valid` fails INVALID when the certificate is outside its signed validity period (the period string is parsed from hours/days/weeks/months/years). It stays opt-in on purpose: a certificate is evidence that must remain verifiable, and the enforced lifecycle is revocation plus the issuer key's validity window. Unparsable periods or `signed_at` fail closed.

- **Signed confidence in templates certificates**: a templates finding whose confidence only lived in the `confidence=<label>;` evidence prefix now carries it as the certificate's structured `confidence` field, so the grade sits inside the signed payload instead of prose.

- **Templates panel in the dashboard**: the Nuclei-template runner (already an API at `/api/templates/run`) now has a UI in the Security view: target, ticket, YAML editor, findings. Its run response is itself a templates report, so one button issues an `ss-cert/v3` certificate that covers **these findings only** (the assessment profile is `templates`), with JSON/HTML/PDF downloads from the same panel. Verified end-to-end in a browser: template matched, certificate `ss-cert-f8b89c6d9fc6baa5` issued with exactly the one finding and profile `templates`.

- **Error-based findings are replayed too**: LDAP/XPath/NoSQL findings (CWE-90/643/943) are re-verified by replaying the recorded payload URL and requiring the family's error text to reappear while a benign value in the same query pair does not (the needle lists are shared with the probes, so verifier and detector cannot drift).

- **Host-header injection probe**: a new opt-in intrusive family (`--enable host-header-injection`, reported as `INJ-HOST`) sends two requests with independent forged, non-resolving `Host` values and reports only when both are reflected into a URL - a `Location` header (`high`) or an absolute link in the body (`medium`). A bare echo of the host is ignored, and reflection is labelled `heuristic`. The fetch helper gained per-request overrides (content type, Host) instead of a bare content-type argument.

- **Arithmetic findings are actively re-verified**: the false-positive verifier replays SSTI/command-injection URLs and re-computes an independent random pair in the same carrier (every other query byte preserved), so an evaluated product is `confirmed`, a cached or echoed one is downgraded to `probable`, and findings without an expression keep the recorded-signature heuristic.

- **NoSQL-injection probe**: a new opt-in intrusive family (`--enable nosql-injection`, reported as `INJ-NOSQL`) appends operator and string-breaking payloads to at most two parameters and reports only NoSQL driver error text that neither the untouched baseline nor a benign same-shape control produces. `heuristic`, sharing the LDAP/XPath error engine (CWE-943).

- **XPath-injection probe**: a new opt-in intrusive family (`--enable xpath-injection`, reported as `INJ-XPATH`) appends expression-breaking payloads to at most two parameters and reports only XPath error text that neither the untouched baseline nor a benign same-shape control produces. `heuristic`, like the LDAP probe; the two share one control-vetoed error-based engine.

- **LDAP-injection probe**: a new opt-in intrusive family (`--enable ldap-injection`, reported as `INJ-LDAP`) appends filter-breaking payloads (`*)(uid=*`, `*)(objectClass=*`, `|(uid=*`) to at most two parameters and reports only LDAP error text that neither the untouched baseline nor a benign same-shape control produces. Every finding is `heuristic`: an error is a signal, not proof of a query.
- **XXE probe**: a new opt-in intrusive family (`--enable xxe`, reported as `INJ-XXE`) posts XML documents whose external entity points at a well-known local file (`/etc/passwd`, `c:/windows/win.ini`). Each signature is preceded by a nonexistent-file canary of the same shape; a signature that the canary also produces suppresses it, and the response body never reaches the finding. The probe sends POST requests with `Content-Type: application/xml` independently of the form-body carrier.
- **Command-injection probe**: a new opt-in intrusive family (`--enable command-injection`, reported as `INJ-CMDI`) injects shell arithmetic in four syntaxes (`; echo $((a*b)) ;`, a pipe, `&&`, and a subshell form) that only computes and prints a random product — nothing is read, written or contacted. A finding requires the product as a standalone number, absent from the untouched baseline, reproduced by a second independent pair, and **not** produced by the same operands in a non-shell control (`echo ((a*b))`, which a shell prints literally), so an application-side calculator is vetoed.
- **SSTI probe**: a new opt-in intrusive family (`--enable ssti`, reported as `INJ-SSTI`) sends arithmetic expressions with random operands in four template syntaxes (`{{...}}`, `${...}`, `<%= ... %>`, `#{...}`) and reports only when the target evaluates them: the random product must appear in the response as a standalone number, the untouched baseline must not contain it, and a second independently randomized pair must also be evaluated. A reflected payload or an accidental digit collision cannot satisfy all three, so no finding is claimed without real evaluation.
- **Autonomous engineering audit (2026-12-08)**: `ARCHITECTURE_AUDIT.md`, `PERFORMANCE_AUDIT.md`, `SECURITY_AUDIT.md`, `DIGITAL_TWIN_VALIDATION.md`, `EVIDENCE_VERIFICATION.md`, `QA_REPORT.md`, `COMPETITIVE_ANALYSIS.md`, `ENGINEERING_ROADMAP.md`, root `BENCHMARKS.md`. Baseline: `go vet` clean; full suite 62 packages ok in parallel with loopback bind flakes, all sequential reruns pass.
- **Pinned transparency verification**: `translog.VerifyBundlePinned` refuses trust-on-first-use log/witness keys, and certificate transparency verdicts now carry a `pinned` flag so self-consistent bundles are never presented as anchored trust. New `attest.VerifyStrict` makes the issuer anchor mandatory for acceptance decisions.
- **Distributed scenarios no longer drop step control flow**: the coordinator proto Step lacked `think_time`, `skip_on_error`, `on_error`, `retries`, `retry_backoff`, `stop_on_status`, `condition`, nested `steps`, and `grpc_stream`, so fleet workers executed a different scenario than the operator wrote. All fields are now on the wire (additive proto3), converters are recursive, and a reflection-based completeness ratchet fails CI if a future `config.Step` field ships without a wire counterpart.
- **Public API no longer leaks internal types**: `api.Config.SLA` and `api.Result.SLAResults` named `internal/` types external modules cannot import — and `Config.SLA` was never wired into the scenario at all. Both now use api-local `SLA`/`SLAResult` types, and thresholds actually evaluate.
- **Browserload twin fits are marked insufficient-evidence**: fits built on an assumed utilisation (default 0.70) with no ramp test now carry explicit `INSUFFICIENT_DATA` capacity/confidence, so simulation refuses them instead of forecasting from assumptions.
- **Benchmark harness rewritten for integrity**: fresh demo server per repetition, cooldowns, median-of-reps, native per-tool parsers, and a run manifest. Verified end-to-end against k6 (loopback smoke numbers in `docs/BENCHMARKS.md`); three live traps fixed along the way (Sift integer `--duration`, k6 summary-export inverted Rate passes/fails, non-2xx error-semantics divergence).
- **README corruption repaired**: 67 injected `Sift v0.19.0` fragments (from two blind version-bump replacements) broke sentences, code spans and paths throughout. All are removed; legitimate version mentions (title, badges, changelog sections) are preserved, and CLI invocations are back to lowercase `sift …`.
- **Signed-encoding golden rigs**: frozen-byte pins now cover certificate v1/v2 payloads, baseline envelopes, bounty canonical JSON and urlcheck verdicts (joining the existing attest goldens), plus RFC 6962 leaf/root/inclusion vectors computed with an independent python-hashlib oracle. Encoding drift now fails CI instead of silently invalidating issued artifacts.
- **Import-DAG ratchet**: `internal/archguard` pins the module's internal import edges; adding an edge without regenerating the snapshot (and explaining it) fails tests, so god packages cannot quietly regrow.
- **Trust primitives consolidated**: new leaf package `internal/trustkernel` owns the canonical-JSON encoding and RFC 6962 Merkle primitives formerly reimplemented per package. `bounty` and `translog` now delegate to it with byte-identical output (all golden and RFC6962 vector tests pass unchanged); `translog.Hash` is a type alias of `trustkernel.Hash`.
- **Finding adapters (phase 1)**: `scanner/core.Vuln`, `report.PentestFinding` and `pentest.Finding` gained one-way `Canonical()` conversions into the shared `finding.Finding` model, joining the existing certificate/audit360 adapters. Dropped-field semantics are documented per type; reverse conversion and caller migration remain future phases.
- **Finding convergence (phase 2)**: `scanner.Vulnerability` gained `Canonical()`, and the dashboard pentest converter plus the CLI pentest converter now build their carried fields from the canonical model (confidence still lifted from the Evidence prefix; description keeps its historical source). Behavior unchanged — dashboard and CLI suites pass.
- **Permission checks now scope by resource**: `PermissionSet.Check` previously granted any resource under an operation whenever the org matched (wildcard loop ignored the requested resource). It now requires operation + resource (exact or `*`) + org to all match, with symmetric global/org semantics. Regression-tested.
- **URL-check history redacts credentials**: userinfo, sensitive query values (tokens, API keys, secrets, sessions…) and fragments are stripped before the URL is persisted to the history JSONL; unparseable input is replaced wholesale instead of being stored raw.
- **Environment allow-rules are audit-logged**: every `SIFT_ALLOW` rule injected via `AddEnvRules` is now logged at startup (pattern, approver, source, expiry), covering the gate, dashboard and scanner entry points.
- **Dashboard pentest findings are re-verified**: passive/intrusive findings now go through the same dial-controlled verifier as the CLI deep scan — titles carry `[VERIFIED]`/`[PROBABLE]`/`[UNVERIFIED]` badges, and the reported confidence is the verifier's verdict rather than the scanner's own grade. Dry runs skip re-verification (nothing is sent).
- **CVE score label disambiguated**: the CVE text report now prints `CVE burden: N/100 (Grade: X; higher is worse)` instead of `Risk:`, which collided with the opposite-direction pentest score label. JSON keys unchanged.
- **Score floor + label (audit P1 resolved)**: tested runs never score a literal 0 (saturated penalties floor at 1, centralized in `report.ScoreForFindings` across CLI/dashboard/scanner), and the user-facing label is now `Security score` to match the higher-is-better scale. JSON `risk_score` unchanged. An exhaustive coherence test pins score/grade/verdict semantics, including the deliberate severity-keyed verdict. The vulnerability scanner's private weights (20/12/5/2/1) are unified onto the same definition (info findings no longer deduct).
- **Digital-twin held-out harness**: analytic M/M/1 ground-truth stages now measure the single-point estimator (fit@400 → capacity 0.50×mu, p99 error 814%@700; fit@850 → 1.05×mu, 35%@950), quantifying why multi-point fitting is required before any capacity claim. See `DIGITAL_TWIN_VALIDATION.md`.
- **Multi-point twin fit**: `twin.FitStaged` estimates the service rate per staircase stage (`mu_i = lambda_i + ln2/p50_i`) and takes the median — on the harness ground truth it recovers mu exactly (1.000×) with p99@950 error 2%, where the single-point fit was 0.50×mu / 814% off. Wired into CLI `simulate fit` and the dashboard twin fit, with single-point fallback for non-staircase reports. Also validated empirically against a bounded-pool test server under `--find-limit` (fitted 179.5 rps vs ~172–200 rps achieved saturation); that run caught and fixed a fallback bug where crash-inflated aggregate RPS silently rejected the staged candidate.
- **Coverage baseline refreshed (2026-12-08)**: aggregate 78.1% locally (`-coverpkg=./...`, `-p 1`); previously-stale `memstore`/`tenant`/`auditdb` rows corrected to 100% and `version` to 78.9%. `store/postgres` measures 84.7% against live PostgreSQL 16 (19.4% is its self-skip state without a server).
- **Shared scanner-family service**: new `internal/app.RunFamilies` owns passive+intrusive execution (construction, ordering, annotation, error reporting). Both dashboard pentest surfaces (War Room core and OWASP handler) and the CLI pentest `extraProbes` step now call it instead of carrying three near-identical loops; behavior preserved (full dashboard and CLI suites unchanged). OWASP checker wiring is likewise centralized in `app.NewBoundOWASPChecker` (dashboard handlers + audit360 lightweight stage).
- **YAML detection templates (`sift templates`)**: Nuclei-style operator templates (id/info/requests with status/word/regex matchers, negative and and/or conditions, regex extractors with {{var}} request chaining) evaluated through the same authorization gate as every other probe — scope, rate/budget, dial-time class check and dry-run all apply. Ships with a bundled starter corpus (`templates/`: missing HSTS/CSP, Server disclosure, Swagger exposure, .git/HEAD, directory listing), runs inside `sift pentest --templates`, and via the dashboard `POST /api/templates/run` endpoint (OpPentest ticket required, decision audit-logged). Closes the "no template engine" competitive gap (COMPETITIVE_ANALYSIS); library breadth and version-range matching remain future work.
- **Transparency-log entry times are now authenticated**: new log entries are format v2 whose chain hash covers the entry timestamp (previously unauthenticated — rewriting `time` was undetectable). Legacy v1 entries still verify with the original hash; mixed logs load per-entry and unknown versions fail closed. Tamper and legacy-compat tests pin both paths.
- **Detection templates speak DNS, TCP and SSL too**: `sift templates` requests can carry `protocol: dns` (A/AAAA/CNAME/MX/NS/TXT/SRV/PTR through the system resolver), `protocol: tcp` (text/hex inputs with per-step read sizes and named parts, `tls://` hosts, matchers over the raw response) and `protocol: ssl` (handshake and certificate metadata as JSON plus flat DSL variables such as `expired`, `subject_cn`, `not_after`, with optional pinned TLS versions). Nuclei `dns:`, `tcp:` and `ssl:` blocks lower onto the same model. Every lookup and connection still passes the authorization guard (`AuthorizeDNS`/`AuthorizeTCP`), TCP/SSL dialers re-check the resolved peer through `DialControl`, and dry runs send nothing.
- **Nuclei template corpus coverage**: 99.8% of a real http checkout (11,631/11,656), 100% dns (31/31), 99.6% network (284/285) and 100% ssl (38/38) now parse. xpath extractors and matchers use `github.com/antchfx/htmlquery` (expressions are compiled at load time, so a bad XPath fails loudly). HTTP parity gained named response parts (`location`, `content_type_2`, `server`, extractor variables), matcher-less setup requests, `kval` extractors, `@`-directive raw requests, `part: response`, and the full RFC 7230 method space (compat templates only; the native format stays strict so typos cannot silently neuter a check). What remains is malformed corpus files and templates with no http block at all, which fail loudly.
- **Template engine hot path optimized**: the combined response haystack is now computed once per response instead of once per matcher, and case-insensitive word matchers share one lowercased view per response. New benchmarks (`internal/scanner/templates/bench_test.go`) pin the gains: word matcher 45µs → 34µs and 139 KB → 60 B per call, regex matcher 11.1µs → 0.56µs and 139 KB → 64 B, three case-insensitive matchers 221µs → 90µs.
- **ss-cert/v3 certificates**: findings now carry the full evidence tuple (URL, category, parameter, CWE, confidence, impact, remediation, PoC, references) and canonicalize in a total order, so equivalent finding sets sign identical bytes. v1 and v2 keep verifying byte-for-byte (the new fields are omitempty), and `SignV2` refuses v3-only finding data so an older verifier is never handed a certificate it would reject as "signature invalid".
- **Template results are certifiable**: `sift templates --json` records `started_at`/`duration`, and `sift certificate` recognizes a templates result, grades it with the shared scoring ladder, and issues a v3 certificate with `profile: templates` (OWASP shown as not assessed instead of a misleading 0/10).
- **Deeper TLS diagnostics**: SSL scans now verify the presented chain against the system roots for the scanned host and report self-signed/CA leaves, hostname mismatches, weak certificate signatures and RSA keys, near-expiry, expired intermediates and insecure cipher suites; results carry `chain_length` and `days_left`. The dashboard's SSL analyzer also offers an optional deep probe that enumerates which TLS versions the target accepts (`protocols` in the response), flagging accepted TLS 1.0/1.1, with every extra connection going through the same authorization gate.

- **The guard hop left the hot path**: the controlled stdlib transport dials the destination directly instead of through the loopback guard proxy. With no proxy, the dialer's Control hook runs on the destination socket after resolution, so the authorization check is the same; the proxy remains where it is structurally required (uTLS CONNECT, WebSocket/browser). Measured on demo-store `/health`, 100 users/5s/3 reps: median 110.0k req/s (was 32.4k through the proxy), 0 errors.

## [0.19.0] - 2026-12-07

### Changed

- **Dashboard JavaScript has a unit harness**: a node-based battery loads the real war-room asset into a stubbed DOM and pins 100 randomized cases (weakness dedupe across transports, sequence tracking, attack-graph ordering, the 60-point load ring and breaking point, seal step transitions). It is wired into `go test` as `TestWarRoomJSBattery` and skips cleanly when node is not installed.
- **Knowledge Base moved to `https://siftcybersecurity.netlify.app`**: it is the new default for finding `remediation_url` deep links (still overridable with `SIFT_KB_URL`), and the KB portal sitemap points at the same host.

### Fixed

- **Worker status heartbeats are now fully attested (v2)**: the heartbeat signature previously covered only (worker_id, healthy, active_runs) — the SystemMetrics (CPU/memory/goroutines) were tamperable in transit and a captured heartbeat could be replayed forever to keep a dead worker looking alive. The v2 statement binds a timestamp and a digest of the metrics submessage, and the master enforces a freshness window plus strictly-newer monotonicity per worker. Proto field 6 (timestamp) is additive on the wire.
- **Pentest jobs survive dashboard restarts**: live pentest jobs are now persisted per-job under `$SIFT_HOME/pentest/jobs` (running snapshot at creation, terminal snapshot at finish, capped at 20 like 360° history). A job interrupted by a restart restores as honestly failed with the reason instead of vanishing, and the War Room stops polling cleanly when a job id is truly unknown (404) instead of retrying forever.
- **Pentest scans no longer drag or hang silently**: the dashboard pentest default rate rose from the scanner-wide 10/s to the pentest cap of 50/s, OWASP progress is now reported per category (A01…A10) instead of one static "probing" line for the whole phase, and an unreachable target fails fast through a reachability preflight — honest NOT TESTED everywhere — instead of paying a dial/probe timeout per check for minutes.
- **Dashboard WebSocket reconnects no longer spam error toasts**: the client toasted "WebSocket error" on every failed attempt at a fixed 2-second cadence forever. Reconnects now use exponential backoff with jitter (1s doubling to a 30s cap), the error handler stays silent (the close handler owns the one-per-episode "connection lost" notice), the success toast fires once per session, and retries pause while the tab is hidden or the page is unloading.
- **Histogram minimum was lost after a zero sample**: a zero (negative) latency reset the tracked minimum, so a later, larger sample could be reported as the minimum even though a smaller positive latency had been observed. Zero samples are now ignored for the minimum without clobbering it (landed together with `68d6174`).
- **Binary responses no longer leak secrets**: `sanitizeResponse` checked for a NUL byte *after* stripping control bytes, so a binary body was treated as text and any secret inside it survived into the PoC. Binary is now detected on the raw bytes and the body is replaced by an omission note.
- **The synthetic final timeline sample no longer invents a stage**: the engine records one last sample when a run ends, with its second rounded up. A staircase that stopped at the end of stage 4 could therefore report a stage 5 built from a fraction of a second (usually 100% errors). That sample is now marked `partial` and ignored when deciding whether a stage was held to completion.
- **Partial staircase stages are not reported**: a stage whose hold was cut short by the timeline ending is skipped instead of being reported with one second of data (and a following stage with zero requests). Only fully held stages get a verdict.

### Added

- **Dashboard HTTP/3 runs**: the load-test form gained a Protocol choice (HTTP/TCP or HTTP/3 QUIC) with a Skip-TLS-verify option for self-signed lab targets, persisted with the last-run config. Both dashboard binaries plumb it into the engine step type; the server still enforces https for HTTP/3.
- **HTTP/3 (QUIC) load generation**: engine steps of `type: http3` (or `sift run --http3`) now load-test over QUIC/UDP through `internal/http3.LoadTransport` — every dial passes the same checked-DNS + socket-hook authorization as the H3 probe, with quic-go connection pooling, per-user cookie jars, assertions and capture shared with the HTTP path. Requires an https target; `--insecure-skip-verify` (profile `insecure_skip_verify`) relaxes certificate verification for self-signed lab targets across engine transports.
- **IP-logger detection in URL Safety**: known IP-logging/grabber services (iplogger.org/.com, grabify.link, blasze, 2no.co, yip.su, Grabify masking domains and more), logger-keyword lookalike domains, IP-logger tool pages, and links that redirect to a logger now score RISKY with an explicit explanation instead of SAFE with 0 — opening them silently hands your IP address and device details to the sender.
- **Pentest War Room**: pentest scans now run as live jobs (`POST /api/pentest/start`, `GET /api/pentest/status?after=<seq>`) instead of one silent synchronous request. The dashboard streams stage events (OWASP probing per target, each passive check family by name via a new `PassiveOptions.OnCheck` hook, intrusive families, attack-surface assembly) and finding events as they are discovered into a live panel with progress, stage chips and a findings feed; the final result renders through the existing report view. The synchronous `/api/pentest/scan` endpoint is unchanged.
- **HTTP/3 (QUIC) detection in the scanner**: the `internal/http3` probe was implemented but never called from a scan path. It now runs as an opt-in passive check (`PassiveOptions.HTTP3`, off by default; enabled with `sift pentest --passive --http3`, the dashboard pentest/OWASP `http3` API field, or `sift-scan -passive -http3`) for HTTPS targets, and only through `ProbeWithGate`: the Guard's socket-level authorization hook is applied to the Alt-Svc TCP dial and to every resolved UDP answer, the exact root URL it fetches passes `Guard.Check` (so path-scoped allowlists apply), and the probe draws the Guard's rate limit, request budget and accounting with the scanner User-Agent. It is skipped with a probe note when an egress proxy is configured, and a dial refused by the gate is reported as a note, not as a target finding. A successful QUIC handshake is reported as an informational capability note; Alt-Svc advertising h3 that the handshake does not answer is a low-severity mismatch. Full H3 load generation remains a roadmap item.
- **360° job history survives restarts**: terminal 360° jobs are written as one private (0600, atomic) JSON file each under `$SIFT_HOME/audit360/jobs`, capped at the newest 20, and reloaded at startup. A job that was running when the dashboard died is restored as failed with an explicit reason instead of pretending to continue. Evicted jobs are removed from disk too.
- **Live event replay for the War Room**: live events now carry a sequence, the SSE stream writes it as the frame `id`, and both `Last-Event-ID` and `?after=` replay what a reconnecting client missed (300-event ring per job). The polling fallback asks for `?after=` and resumes the feed instead of leaving the War Room empty, and the UI dedupes weaknesses by path index across both transports.
- **Live Cyber-Audit War Room**: the 360° audit SSE stream now carries fine-grained `weakness` (each discovered path with severity, score and ATT&CK/OWASP tags), `load` (RPS, p99 and error rate as the ramp climbs) and `seal` events (Ed25519 signature, STL Merkle anchor with the leaf index, witness cosignature), and the dashboard renders them in one live view with a growing attack graph, a breaking-point meter against the 2000 ms / 5% thresholds, an animated three-step seal and a one-click Inspect / Verify Certificate button. The Merkle and witness steps are performed for real before the run is announced complete; when transparency is disabled the stream says `skipped` instead of pretending.
- **Attack Surface Graph v2**: each path now carries a 0-10 priority `score`, a `confidence` (high/medium/low), its CWE, OWASP Top 10 category and MITRE ATT&CK tactic/technique, and the PoC is flagged `replayable` and `state_changing`. The graph is versioned (`schema: sift.attack-surface/v1`) with `metrics` (entries, weaknesses, vectors, impacts, max/avg score), redacts vendor credential headers and hard-coded secrets (JWTs, AWS keys, private keys, URL userinfo), and the dashboard inspector adds impact filtering, chain-aware search with a match count, score/ATT&CK chips, a state-changing warning, path navigation and JSON export.
- **`--find-limit` capacity scan**: one flag (`sift run --url ... --find-limit`) or one dashboard checkbox turns a run into a doubling staircase starting at `--users` (8 stages, capped at the user maximum) and stops after the first stage that crosses a crash threshold, so the limit is found without computing a plan by hand. Each stage prints its own p99 and error rate with a safe/warning/crash verdict, and the Breaking Point card now always shows a one-sentence plain-language verdict (measured or extrapolated). `--stop-on-crash` applies the early stop to a manual `--steps` plan.
- **Attack Surface Graph & Safe PoC Inspector**: a new `internal/pentest` engine groups a security run's findings into `Entry Point → Weakness → Exploit Vector → Business Impact` paths, with a sanitized Safe PoC (HTTP request, observed response snippet, reproducible curl) per path. The pentest, OWASP and 360° results carry `attack_surface`, and the dashboard renders an interactive SVG graph: clicking a weakness opens the PoC drawer with a one-click "Copy cURL PoC". Credential, cookie and token values are redacted; when no raw exchange was captured the request is reconstructed from the finding's location and the PoC says so. The graph supports severity filters, search, pan/zoom, chain focus highlighting, SVG export and an accessible PoC drawer (Escape closes it); a 200-path graph renders in ~8 ms.
- **Staircase capacity test**: the new `step` load profile (`sift run --steps 5,10,20,40 --step-duration 10`) climbs the user count stage by stage and holds each stage long enough to measure it. The report gains `breaking_point.stages` (users, req/s, p99, error rate and a safe/warning/crash verdict per stage), and a stage that crossed a crash threshold replaces the extrapolated crash point with the measured one. The dashboard offers the `step` profile with a plan and stage-length field and shows the stage table in the Breaking Point card; the CLI prints the same table.

## [0.18.7] - 2026-12-06

Minor release: verifiable trust end to end. Certificates and 360° reports can now be anchored in a transparency log, proven offline, revoked, and explained by a rotating issuer identity, in the CLI, the dashboard and the printed documents.

### Added

- **Transparency log (`translog`)**: an RFC 6962 Merkle log with Ed25519 signed tree heads, inclusion and consistency proofs, a persistent hash-chained JSONL store with cross-process locking and crash-tail repair, and witness cosigning that refuses rollback, same-size forks and changed keys.
- **Portable proof bundles**: `translog bundle|verify-bundle` prove an artifact is logged with no access to the log; bundles are embedded in certificates and 360° reports, so each artifact carries its own proof.
- **Lifecycle anchoring**: `certificate` and `audit360 verify` anchor at issuance and check inclusion at verification (`--transparency`, `--require-transparency`, `--witness`), with `--log-key`/`--witness-key` pins.
- **Revocation**: signed revocation statements (`certificate revoke`, `translog revoke`), embedded proofs, a `REVOKED` verdict (exit 1), and browser-side checking.
- **Issuer statements and rotation**: `issuer init|rotate|verify|show`, chained statements with key status (active / superseded / compromised) and validity windows, plus `--issuer-statement`/`--issuer-key` on certificate and audit360 verification.
- **Trust store follows statements**: `trust add --statement`, `trust sync`, and time-aware acceptance so a rotation is followed automatically while a retired, expired or compromised key is refused. Rollbacks and forks are rejected.
- **Dashboard**: trust store, issuer lifecycle and a unified certificate timeline (`Issued → STL anchored → Witness cosigned → Trust verified → Active/Revoked`) panels; `/api/trust`, `/api/timeline` and issuer publish/rotate endpoints.
- **Automatic breaking-point forecast**: every completed run carries a `breaking_point` block (safe limit, crash point, headroom, bottleneck signal, projected curve) rendered as a card with an SVG load-to-crash curve.
- **Printed provenance**: certificate HTML/PDF and 360° reports show signer key, issuer sequence/status/window, STL leaf and Merkle root, witness status, revocation state and offline verification commands.
- **OpenTelemetry** spans across engine, dashboard and CLI.
- **UZ/EN language switch** on the dashboard and `/verify` (display text only; signed documents stay English).
- **Browser verifier** on `/verify`: an independent JavaScript implementation of the canonicalization, Merkle path and Ed25519 checks, run under node in the test suite.

### Changed

- The manual Digital Twin fit/simulate forms in Insights were replaced by the automatic forecast.
- Supplementary certificate trust panels are collapsed under "Additional information".

### Fixed

- Certificate hash chain: the previous hash was recorded after signing; issuance now signs under the store lock.
- `Certificate.MarshalJSON` dropped fields not in its whitelist.
- Two Merkle-path bugs in the browser verifier (missing shift after a left-branch step, wrong node at the end).
- Dashboard UI logic: duplicate quote-unsafe `esc()`, unescaped error rows, WebSocket reconnect leaks, null-unsafe input reads, untyped submit buttons, certificate tab accessibility.

## [0.18.4] - 2026-12-04

Patch release fixing PDF layout overlaps in 360° audit and pentest certificates.

### Fixed

- **360° audit PDF**: fixed hero title/subtitle and summary-card label/value spacing so text no longer overlaps in generated reports.
- **Pentest certificate PDF**: fixed verdict/meta column layout so long verdict text no longer overlaps the target metadata block.
- **Rendered artifacts**: regenerated desktop 360° audit HTML/PDF and pentest certificate PDF from the fixed renderer.

## [0.18.3] - 2026-12-03

Patch release focused on dashboard accuracy, twin/report format compatibility, and clearer API errors.

### Fixed

- **360 audit (unassessable targets)**: when a target is unreachable/unassessable (no observable security/load evidence), the report now returns `overall: 0` and risk `Unassessable` instead of a misleading score (e.g. 66). Dashboard UI renders Unassessable distinctly.
- **Certificate PDF**: fixed grade label overlapping the grade letter in styled pentest certificate PDFs.
- **Digital Twin / Insights**: twin **fit** and **compare** now accept dashboard **Run History** report JSON (converting `result.*_latency` ms and history timing into `report.Report` format). Pasting a `sift.twin/*` model JSON into the fit report field now returns a clear, actionable error.
- **Dashboard API validation**: invalid or unresolvable scan targets return HTTP **400** with a clear message (e.g. DNS/parse failures) instead of generic 500 “authorization policy error”; policy/load/authz failures still return appropriate server/forbidden responses.
- **Certificate dashboard tabs**: Verify/History tabs were not visible after clicking because the `hidden` class overrode the active panel; tab switching now correctly toggles panel visibility.

## [0.18.2] - 2026-12-03

Patch release focused on dashboard/360/pentest reliability and certificate PDF parity.

### Fixed

- **360 audit PDF**: replaced plain-text PDF with styled A4 layout matching the HTML report (hero, meta, score bars, capacity, findings, seal, notes).
- **Pentest certificate PDF**: replaced plain-text PDF with styled A4 design matching HTML (masthead, grade/verdict, severity counts, details, findings, compliance, cryptographic seal).
- **Certificate PDF verification**: accept styled and legacy simple-text layouts for backward compatibility; fixed WinAnsi octal escape decoding in styled digest extraction (smart quotes/dash/euro no longer break digest verification).
- **Dashboard downloads/flows**: hardened certificate and attestation download/verify flows (fetch+blob, JSON/content-type checks, same-origin/method guards, no auto-download), fixed 360 download/start/status/stream JSON error handling and 360 client-side fallback behavior.
- **Internal error leaks**: dashboard 500 responses now return generic messages instead of leaking `err.Error()` in audit360/pentest/scanner/insights policy and manifest paths.

### Added

- `sift baseline`: Ed25519-signed golden-run baselines with a CI drift gate. Save a signed reference run, then check later reports against hard p95/p99/error-rate/RPS/request limits plus an advisory `report.Compare` grade (any regression warns; `--strict` makes warnings fail; exit 0 PASS/WARN, 1 FAIL, 2 error). Signer pinning (`--key`) and finite-limit validation prevent silent gate bypass; tampered baselines fail closed before comparison. Reuses `report.Compare` and the `attest` key utilities.

### Changed

- Cleared the lint backlog: `golangci-lint run ./...` reports **0 issues**. The
  count went 738 -> 510 -> 145 -> 0 across three phases;
  `docs/LINT-DEBT-TRIAGE.md` records the phases, fixes and justified suppressions.
- CI now lints the whole repository on every run. The `only-new-issues` ratchet
  and its `pull-requests: read` permission were removed from
  `.github/workflows/ci.yml`; the workflow has 15 jobs, gated by a single
  `ci-ok` aggregate that fails if any required job does not succeed.
  `security.yml` and `codeql.yml` gained matching `security-ok` and
  `codeql-ok` aggregates, so branch protection can require one named check
  per workflow.
- Every GitHub Action across all workflows is pinned to a 40-character commit
  SHA with an exact semver comment (verified against the upstream tags);
  Node is pinned to 26.13.1. The `bench` job now runs
  eight samples and fails when any package sec/op median regresses more than
  10% against the previous successful baseline. Fuzz targets run for 180s
  with a stable cache key, and bench/fuzz/docker no longer wait serially on
  `test`. Dockerfiles set `GOTOOLCHAIN=local`, use exact `1.26.11` builder
  images and pin all base images by digest.
- Aggregate test coverage is **76.2%** overall and **78.0%** excluding generated
  `.pb.go` files. The CI coverage gate floor is now 75% (was 70%), and
  `go mod tidy` reports no changes.
- `govulncheck` reports **0 vulnerabilities** in reachable code; the one
  remaining advisory is in a module that is not called by the build.

### Security

- The `load-run` endpoint now goes through the full authorization policy
  (`OpLoadTest`) instead of a partial check, with a named authorization ticket
  and an audit entry.
- Loopback, private, CGNAT, multicast and reserved destinations are rejected.
  Reserved-IP classification was corrected for documentation, benchmarking and
  future-use blocks that Go reports as global-unicast.
- OIDC claim values are no longer used directly as role names. A signed token
  carrying `{"role":"admin"}` cannot grant admin; claim values must be mapped
  to local roles with an operator-managed `oidc_role_map` (or the
  `-auth-oidc-role-map` / `--dashboard-auth-oidc-role-map` flags). The map is
  fail closed: unmapped claims are ignored and mapping to the built-in `admin`
  role is refused. Deployments that relied on raw claim role names must add the
  map or their OIDC users lose those roles.
- VeriGate pass cookies are now `Secure` by default. Plain-HTTP deployments
  must opt out explicitly with `SecureCookies: &false`; the standalone demo
  does so. The previous behavior silently omitted `Secure` behind a
  TLS-terminating proxy.

### Performance

- CVE signatures are compiled once and cached (including invalid patterns),
  cutting a full-signature scan from ~214 us to ~72 us and allocations from
  339 KB / 2,776 allocs to 14 KB / 217 allocs per call.
- Port and directory scans now take the concurrency semaphore before spawning
  a goroutine, removing tens of thousands of blocked goroutines on large ranges
  (cancelled 65k-port scan: 2.58 ms -> 1.8 us).
- Directory title extraction scans bytes in one case-insensitive pass instead
  of lowercasing the whole document twice (5.5 ms -> 59 us on a 4 MB body).
- Live telemetry totals (`TotalRequests`, `TotalErrors`, `RPS`) are O(1) atomic
  reads instead of locking and summing all steps (11.4 us -> 0.3 us).
- JSON path extraction uses direct scalar formatting (1.17 us -> 1.12 us).
- Known limit: scanning a ~1 MB response body through all 94 CVE signatures
  still takes ~1 s of regex work; this is bounded linear matching, not
  catastrophic backtracking, but large bodies remain the dominant CVE cost.

## [v0.18.1] - 2026-11-20

Repository-quality, release-hardening and security patch. Authentication and
certificate-verification defaults changed in this release; those changes are
user-visible and are called out under Security and Changed below.

### Security

- RBAC now evaluates every authenticated request (including GET), path-first
  and fail-closed; admin/audit endpoints require the matching permission.
- Socket-level `authz.DialControl` is installed on CLI and dashboard run paths,
  with proxy destinations rechecked via `authz.CheckDialTarget` to close the
  DNS-rebinding SSRF path.
- Default CSRF same-origin enforcement and a 20 RPS / burst 40 rate limit;
  redirects are pinned to the initial host **and** scheme (no https→http
  downgrade). HTTP read/write/header timeouts added.
- Certificate/attestation trust: reject unsigned v1 envelope fields, derive
  `CertificateID` from signed fields only, expose `issuerTrust` in the attest
  result, and add `VerifyChain` for multi-certificate paths (CWE-347/345).
- HTTP/3 probes verify TLS certificates by default (opt-in bypass only,
  CWE-295); raw IdP token error bodies are redacted (CWE-532).
- Invalid `--target` ports now fail at parse time with exit 2; unknown
  fingerprint profiles no longer panic in `NewDialer`.
- Dashboard authentication (F-01): `sift run --mode dashboard` now accepts
  `--dashboard-auth-oidc`, `--dashboard-auth-rbac` and
  `--dashboard-auth-rbac-enabled`, matching the standalone `sift-dashboard`
  flags. OIDC `issuer:client_id` pairs split on the last colon, so an issuer URL
  with a port works. OIDC and RBAC remain off by default.
- Trust anchor policy (F-02): `sift verify` and `sift certificate` now require a
  trust anchor by default; an unpinned signer is INVALID (exit 1) unless
  `--allow-unpinned` is passed. Conflicting `--require-anchor` /
  `--allow-unpinned` combinations are rejected as usage errors instead of being
  silently weakened.

### Fixed

- Unify the report grade ladder behind `report.GradeForScore` across CLI,
  dashboard, OWASP and vuln scanner; split the inverse CVE scale into
  `SeverityGrade` and rename its JSON key to `cve_risk_score` so the two
  opposing `risk_score` meanings no longer collide.
- Repair CLI subcommand dispatch (lowercase `sift-<name>` paths, idempotent
  prefix handling) and fix broken commands and examples in the docs.
- Preserve error chains with `%w` across scenario parsing, Guard scope checks
  and assertion errors; honour context cancellation in `Guard.Check`.
- `LoadSignals` now distinguishes an absent `signals` key from a present but
  empty one, so the documented single-object JSON shape loads correctly.

### Changed

- Breaking (F-02): `sift verify` / `sift certificate` without an enrolled trust
  store now exit 1 instead of reporting a successful `IssuerUnpinned` verdict.
  The old behavior is available only through the explicit `--allow-unpinned`
  opt-out; self-signed fixtures in `scripts/demo-verified.sh` and
  `scripts/verify-html-parity.sh` pass it deliberately.
- Dashboard OIDC/RBAC can now be configured from `sift run --mode dashboard`
  with `--dashboard-auth-oidc`, `--dashboard-auth-rbac` and
  `--dashboard-auth-rbac-enabled` (previously only `sift-dashboard` exposed
  them).
- Centralize atomic file publication in `internal/shared/atomicfile.Write`
  across 14 writers, preserving each site's durability level, and delegate
  duplicated finding/risk, OWASP, severity and loopback rules to `internal/shared`.
- Decompose high-complexity CLI commands and dashboard routing, and split the
  1518-line `insights.go` into domain files — behaviour-preserving extractions.
- Split protobuf generation into a pinned, byte-reproducible toolchain with a
  CI drift check; drop 13 dead helpers and no-op/import-pin code.
- CI: add `-count=1` (and `-race`) to test jobs so cached results cannot mask
  stale tests; raise the in-workflow coverage gate floor from 45% to 70%; single
  Go version source; repair GoReleaser 422 asset handling and sign/verify
  checksums in the same run. No Codecov upload step is configured.
- Document lint-gating decisions, real DCO 1.1, and honest security/commercial
  claims. At release time 739 pre-existing issues were retained under the
  `only-new-issues` ratchet; that ratchet has since been removed (see
  [Unreleased]). Bus factor of 1 is stated explicitly - still an open risk.

### Added / Coverage

- 68 deterministic tests for hostxray, evidence and dist/coordinator paths.
  Measured coverage: `internal/hostxray` 37.4%→84.1%, `internal/evidence`
  43.2%→90.7%, `internal/dist/coordinator` 57.0%→80.0%.
- Version consistency gate keeps tag, `VERSION` file and source literal aligned;
  README badge, install commands and winget manifests follow the release tag.

Source: derived from `git log v0.18.0..HEAD` (16 DCO-signed commits) and local
verification on 2026-11-20. Remote-only outcomes (CI status, in-workflow
coverage gate, cosign same-run verification) are confirmed on the tagged run.

## [v0.18.0] - 2026-11-19

### Added

- Canonical `internal/finding` model with certificate and audit360 adapters and
  a `verified` / `heuristic` / `unchecked` confidence enum. Legacy finding JSON
  is unchanged.
- Separate fast and heavy test tiers; slow integration tests no longer run in
  the default fast tier.

### Changed

- `vuln_scanner.go` split from 1468 to 305 lines and `dashboard/server.go` from
  1441 to 429 lines, along existing package boundaries with no behavior change.
- Contributor documentation: good-first issues, an ownership map in
  `MAINTAINERS.md`, and a 90-day roadmap. This is documentation only; no second
  maintainer has been appointed and the bus factor is still 1.

### Fixed

- Pentest-to-finding conversion is now idempotent.
- Per-scan TLS opt-out is recorded on the top-level scan result.
- Reliability fixes from this cycle: audit360 stops sending traffic after run
  cancellation, the raw UDP socket is closed after exchange, passive subdomain
  sources are bounded by a timeout context, and the fuzz producer stops on
  context cancellation.
- No legacy load-burst references remain; the gitleaks allowlist matches the
  literal test token only.

### Verified

- `gofmt`, build, `go vet`, fast (64 packages) and integration (64 packages)
  tiers, race tests, and gitleaks (0 leaks).

## [v0.17.0] - 2026-11-18

- Verifiable certificates: pinned trust anchors (`Sift trust ...`), sealed PDFs
  carrying the signed certificate and a SHA-256 digest of the text drawn on
  their pages (`sift-cert-pdf/v1`), and A4 print output.
- Fixed blank certificate PDFs (wrong PDF object names), verdict colors derived
  from a spaced class name, and a nil dereference when printing from an
  assessment alone.
- Added `verify/standalone/sift_verify.py` (standard library only) with golden
  canonical vectors so the Go and Python digests cannot drift silently.

## [v0.16.6] - 2026-11-17

- Patch release. See the tag and the commit history for the exact change set.

## [v0.16.0] - 2026-11-15

- Sift 360-degree 1-click security and capacity audit (tag subject).

## [v0.15.2] - 2026-11-14

- Patch release. See the tag and the commit history for the exact change set.

## [v0.15.0] - 2026-11-13

- Feature release. See the tag and the commit history for the exact change set.

## [v0.14.14] - 2026-11-13

- Completed the rename from the previous project name.

## [v0.14.0] - 2026-09-23

- Feature release. See the tag and the commit history for the exact change set.

## Earlier releases

Tags back to `v0.9.0` are present in the repository. For exact per-commit
detail, use `git log <older-tag>..<newer-tag>` and the tag annotations; this
file does not reconstruct entries that are not recorded there.

Source: `git tag` and `git log` read on 2026-11-19. The v0.18.0 and v0.17.0
entries follow their tag annotations; earlier sections quote only tag subjects
or state that the detail lives in git history.

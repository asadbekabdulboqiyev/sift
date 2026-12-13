# Security Guide

This document describes the security posture of **Sift**, a Go load
testing / network simulator. It covers the threat model, the controls already
in place, findings from the security audit, and recommendations for safe use.

> This file is maintained as part of a security audit. Version it together with
> the code; treat every security-relevant change as an update to this document.
>
> Scope: this is a point-in-time **internal** review, not a third-party
> penetration test, a certification, or a production-readiness guarantee. No
> `production-ready` claim is made for Sift.
>
> This guide was refreshed with the v0.18.1 security changes: dashboard
> OIDC/RBAC, default CSRF and rate limiting, dial-time authorization, and
> trust-anchor defaults. `CHANGELOG.md` (v0.18.1) has the release summary.

---

## 1. Project description & security objective

`Sift` generates high volumes of concurrent HTTP requests against a
target server to measure breaking points, latency distribution, and error
behavior. It is controlled entirely by an operator through CLI flags or a
YAML/JSON scenario file, and runs on the operator's own machine.

**Security objective:** run heavy load generation without exposing the operator
or third parties to harm. Concretely:

- bound resource consumption of the test machine and the target;
- never leak secrets configured in scenario files into output;
- never send traffic the operator did not intend (only allow-listed same-host
  redirects);
- use secure transport (TLS >= 1.2) with certificate verification as the
  default; any bypass must be an explicit, documented operator opt-in;
- protect generated report files from other local users.

---

## 2. Trust model & threat model

**Trusted input:** the CLI, the scenario file, and environment variables are
provided by the operator who owns/authorizes the target system. They are
trusted **by design**. Sift is a local-first, single-operator tool: it has no
remote input surface. Multi-tenancy is not part of the shipped product; the
`internal/tenant/` package is unused scaffolding and planned work, not an active
control plane.

**Trusted components:** Go standard library, `gopkg.in/yaml.v3`.

### Attack vectors considered

| # | Vector | Description | Relevant component |
|---|--------|-------------|--------------------|
| 1 | **SSRF** | A scenario or a malicious redirect could make the tool fetch internal/cloud-metadata/private resources. Since the operator controls config, the main residual risk is *unattended CI* or *third-party-supplied scenario files* that point at unexpected hosts. | `internal/engine/client.go` |
| 2 | **Resource exhaustion (self-DoS)** | Absurd `users`, `duration`, `timeout`, or `rps` values could exhaust sockets, memory, or CPU on the test machine. | `internal/config/scenario.go`, `internal/engine/engine.go` |
| 3 | **Path traversal** | A scenario `name` with `../`, `/`, NUL, etc. could escape the report directory or overwrite arbitrary files. | `internal/report/report.go` |
| 4 | **Secret leakage** | Tokens, passwords, headers, and request bodies may exist in scenario files; they must never appear in reports. Reports contain only metric aggregates. The engine has an optional in-memory `ResponseCapture` hook (bounded entries, bodies capped at 2KB) that records *response* data only -- request headers/bodies (credentials) are never captured. It is disabled by default and has no CLI flag or on-disk capture file; avoid embedding secrets in URLs because the full request URL is retained per captured entry. | `internal/report/report.go`, `internal/engine/engine.go`, `internal/engine/capture.go` |
| 5 | **Transport downgrade / MITM** | Redirect to a plaintext or different host, or disabling certificate verification, would weaken TLS protection. | `internal/engine/client.go` |
| 6 | **Denial of service (target side)** | The tool is, by definition, a load generator. Misuse against third-party systems is illegal (DDoS) and is mitigated by operator warnings, not technical controls. | `cmd/sift/main.go` |
| 7 | **Malicious config parsing** | `yaml.v3` alias/entity expansion ("billion laughs", alias bombs) on untrusted scenario files. | `internal/config/scenario.go` |

---

## 3. Existing security controls (verified)

Verified against the codebase during the audit:

- **TLS floor and verification:** all production transports set an explicit
  `MinVersion: tls.VersionTLS12` floor, and certificate verification is the
  default policy. Version-probe configurations intentionally set lower minimums
  (down to TLS 1.0) to detect legacy protocol support; those are scanners, not
  production transports.
  `InsecureSkipVerify` is not a global default: its intentional uses are
  explicit operator opt-ins - the worker/master `--tls-skip` flag, replay
  skip-verify, scanner and TLS-lab opt-out flags, and coordinator TLS options
  for self-signed demo fleets. Those modes are for authorized targets only.
  HTTP/3 probes also verify certificates by default (`internal/http3/h3.go`);
  bypass is an explicit `ProbeWithOptions` opt-in for lab targets.
  (`internal/engine/client.go`, `cmd/sift-worker/main.go`,
  `cmd/sift-master/main.go`, `internal/replay/types.go`,
  `internal/scanner/core/transport.go`, `internal/dist/coordinator/tls.go`,
  `internal/http3/h3.go`)
- **Connection bounds:** `MaxConnsPerHost`, `MaxIdleConnsPerHost` clamped to
  `[256, 100000]`; `DisableKeepAlives` configurable.
  (`internal/engine/client.go`)
- **Redirect policy:** at most **10** hops; redirects that change either the
  **host** or the **scheme** are rejected (`http.ErrUseLastResponse`), so an
  https -> http downgrade on the same host cannot send cookies and auth headers in
  cleartext. This closes the SSRF/transport-downgrade redirect path.
  (`internal/engine/client.go`)
- **Concurrency cap:** `users` and `spike_users` are capped at **100,000**.
  (`internal/config/scenario.go`)
- **Duration/timeout caps (added in this audit):** profile `duration` <= **7 days**;
  profile and per-step `timeout` <= **5 minutes**; spike `warmup+hold` <= **7 days**.
  (`internal/config/scenario.go`)
- **Response body cap:** responses are read through `io.LimitReader(..., 8 MiB)`.
  (`internal/engine/engine.go`)
- **Per-request timeout:** default 5 s; applied to the whole request lifecycle.
  (`internal/engine/client.go`, `internal/engine/engine.go`)
- **Report file permissions:** report files are created with mode **0600**;
  directories with **0750**. (`internal/report/report.go`)
- **Filename sanitization:** scenario names are sanitized (`..`, `/`, `\`, `:`,
  NUL, control chars, etc. removed), truncated to 64 chars, so a malicious name
  cannot escape the report directory. Verified by tests.
  (`internal/report/report.go`)
- **No secrets in reports:** reports contain only metric aggregates -- step name,
  request/error counts, status-code and error-class distributions, latency
  percentiles (min/avg/max/p50/p95/p99). Scenario `variables`, request headers,
  bodies, and extracted values (e.g. auth tokens) are **never** serialized.
  (`internal/report/report.go`, `internal/metrics/metrics.go`)
- **Operator guardrails:** a legal (DDoS) warning is printed on every run, and a
  warning is shown when the open-file limit (`ulimit -n`) is too low for the
  planned concurrency. (`cmd/sift/main.go`)
- **Graceful shutdown:** `SIGINT`/`SIGTERM` drain in-flight requests; a second
  signal exits immediately. (`cmd/sift/main.go`)
- **Dashboard authentication (v0.18.1):** both entry points accept bearer
  tokens, SHA-256 API-key hashes, allowed origins, OIDC issuer/client pairs,
  RBAC role assignments and per-IP rate limits. `sift dashboard` uses
  `-auth-*` flags; `sift run --mode dashboard` uses `--dashboard-auth-*`.
  RBAC is path-first and fail-closed on every authenticated request, including
  GET, with admin/audit endpoints requiring the matching permission. OIDC and
  RBAC are off by default.
  (`cmd/sift-dashboard/main.go`, `cmd/sift/cmd_run_options.go`,
  `internal/dashboard/auth.go`)
- **CSRF and rate limiting (v0.18.1):** same-origin enforcement is on by default
  for state-changing requests; the dashboard control API rate limit defaults to
  **20 RPS / burst 40** per client IP when no value is supplied.
  `--dashboard-auth-trust-proxy` (`-auth-trust-proxy` on `sift-dashboard`) is
  needed to honor forwarded IP headers and must only be used behind a trusted
  proxy. (`internal/dashboard/auth.go`, `internal/dashboard/security.go`)
- **Dial-time authorization (v0.18.1):** socket-level `authz.DialControl` is
  installed on CLI and dashboard run paths; proxy destinations are rechecked
  via `authz.CheckDialTarget`, closing the DNS-rebinding SSRF path.
  (`internal/authz`, `internal/engine/client.go`)
- **Trust anchors (v0.18.1):** `sift verify` and `sift certificate` require a
  trust anchor by default; an unpinned signer is INVALID (exit 1) unless
  `--allow-unpinned` is given. Unsigned v1 envelope fields are rejected,
  `CertificateID` is derived from signed fields only, `issuerTrust` is exposed
  in the attest result, and `VerifyChain` supports multi-certificate paths.
  (`cmd/sift/cmd_verify.go`, `cmd/sift/cmd_certificate.go`,
  `internal/certificate`, `internal/attest`)

---

## 4. Audit findings

Findings from the review, ordered by risk.

### 4.1 Fixed during this audit

- **[Medium] Unbounded `duration` / `timeout` (resource exhaustion).**
  Only `users` was capped; a typo like `duration: 999999999` would run an
  effectively endless test, and `timeout` of hours would pin worker goroutines
  open. **Fixed** by adding hard caps in `scenario.go`:
  `maxDuration = 7 days`, `maxTimeout = 5 minutes` (profile level and per-step
  `timeout`), spike `warmup+hold` total <= 7 days. Out-of-range values now fail
  fast with a descriptive error instead of misbehaving.
- **[Low] `.env` / `*.env` not ignored by git.** A scenario or helper script
  with credentials could have been committed accidentally. **Fixed** -- added
  `*.env` / `.env` to `.gitignore` (and to `.dockerignore`, so secrets cannot
  leak into a Docker build context).
- **[Info] `dist/` build output not git-ignored.** Added `dist/` to
  `.gitignore` so cross-compiled release binaries are not committed.

### 4.2 Confirmed safe (no change needed)

- Cross-host and cross-scheme redirects are blocked (SSRF redirect chains and
  https -> http downgrades covered; see section 3).
- TLS >= 1.2 enforced; verification is the default policy, including the
  HTTP/3 probes. All skip-verify paths are explicit opt-ins (see section 3).
- Filename sanitization prevents path traversal from scenario `name`.
- Reports never contain variables/headers/bodies/tokens.
- `maxUsers` concurrency cap present.
- 8 MiB response body cap present.
- Report files written 0600.
- Secret-keyword scan of the Go sources found **only test/demo** references
  (`password`, `token`, etc.) -- no hardcoded API keys, no secrets in the
  repository.

### 4.3 Accepted residual risks (documented, not "fixed" by design)

- **[Info] Private/local targets intentionally allowed.** `Sift` is
  built to test the operator's own servers, including `http://localhost`,
  `127.0.0.1`, and other private addresses (the included demo server listens on
  `127.0.0.1:8080`). Blocking private IP by default would break the primary use
  case, so the default behavior is unchanged and this is documented. Do **not**
  run this tool from an environment where untrusted scenario files are
  accepted.
- **[Info] Network reachability is the operator's responsibility.** The tool
  will send traffic wherever the scenario points. There is no allowlist for the
  *initial* target (only redirects are restricted). Keep the tool confined to
  the network where the target lives.
- **[Info] Proxy environment variables.** `http.Transport` honors
  `HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY`. Confirm your proxy configuration before
  running tests that involve sensitive data.
- **[Info] `report-dir` is arbitrary by design.** The `--report-dir` flag
  accepts any path (tests write into it intentionally). This is operator-
  controlled; files inside are still created 0600.

### 4.4 Certificate and Trust Portal residuals (audit 2026-12-13)

Found by the full audit (security review, code review, QA). The High finding
(a demo issuer key that is derivable from the source) is fixed: the portal
renders that issuer as DEMO, never VERIFIED. The rest need a protocol version
or a product decision, so they are documented here instead of half-fixed.

- **[Medium] The seal block is outside the signed document hash.** The hash
  excludes `<div class="seal">` by construction (it carries the signature and
  id, which exist only after signing), and verification requires the signed
  values to be present in it but does not forbid extra content. A modified
  copy can therefore change the seal's QR or add text while the certificate
  still verifies. Exact-equality checking would reject old documents whenever
  the renderer changes, so this waits for a v5 with a signed seal digest.
- **[Medium] Revocation proofs are optional and unsigned.** A revoked
  certificate becomes valid again if the `revocation` field is removed; an
  offline verifier cannot fetch a live revocation list. Short-lived
  certificates or a mandatory signed status would close it.
- **[Medium] `verify_url` and `organization` are not signed** and are dropped
  by `MarshalJSON`. The QR can point somewhere the signer did not sign. Sign
  them in a v5, or remove them and display only signed fields.
- **[Low] Issuer statement signed bytes concatenate free text** with newline
  and pipe delimiters. The signing key is part of the same bytes, so no
  privilege escalation was found; a length-prefixed statement v2 is the fix.
- **[Low] An empty `html` body is accepted** for certificates that were
  signed that way; verification does not require a document.
- **[Low] The seal provenance renders the REVOKED badge as text** in v3 and
  v4. Cosmetic, and the v3 renderer is frozen because its CSS sits inside
  signed documents.
- **[Info] The old encrypted release key remains in git history.** The key
  was rotated on 2026-12-13; the owner declined a history rewrite.

---

## 5. Safe usage recommendations

1. **Only test systems you own or have explicit written permission to test.**
   Unsanctioned load floods against third parties are illegal (DDoS).
2. **Do not commit scenario files containing real credentials.** Consider
   per-secret references and keep real tokens/passwords out of the repository.
   `.env`-style files are git-ignored; treat scenario YAML the same way.
3. **Review scenario files before use**, and prefer running in CI only against
   dedicated test environments, not production.
4. **Pin limits in every profile** (`duration`, `timeout`, `rps`) -- the tool now
   rejects unreasonable values, but explicit small values avoid accidents.
5. **Raise `ulimit -n`** before large concurrency runs (e.g. `ulimit -n 65535`);
   the tool warns when the limit looks too low.
6. **If you must inject secrets at runtime** (tokens returned by the target):
   they live only in memory (`vars` extraction) and never reach reports. Do not
   enable verbose logging of request content in wrappers around this tool.
7. **Treat reports as potentially sensitive** -- they are written 0600, but the
   directory itself is 0750. Keep the reports directory private if the target
   URL reveals internal hostnames.
8. **Air-gapped CI or restricted network:** run from a host with network access
   limited to the target, so a malicious redirect already can't reach internal
   services even if a future regression disables the redirect guard.

---

## 6. YAML parser security (`gopkg.in/yaml.v3`)

Scenario files are parsed with `gopkg.in/yaml.v3 v3.0.1`.

- `yaml.v3 v3.0.1` includes a **built-in alias-ratio guard**: documents whose
  alias expansion is excessive are rejected during `Unmarshal` with an
  `excessive aliasing` error. This is a library default, not a control
  configured by Sift; Sift does not override it.
- Scenario files are an **explicitly trusted input** (they are written by the
  operator running the tool), so alias bombs are unlikely in practice. Do not
  load scenario files from untrusted sources (e.g. URLs, user uploads, or
  shared parsing services); if you must, pre-validate or sandbox the parsing
  step, and do not expose scenario parsing as a remotely reachable service.
- Scenario files are also size-bounded: reads are capped at **8 MiB**, which
  bounds the raw input the parser must process. The alias-ratio guard is the
  parser-level defense; if unauthenticated input ever becomes a use case, add
  an explicit node-depth limit as defense in depth.

---

## 7. Reporting a vulnerability and disclosure process

If you find a security issue in this repository, report it privately to the
maintainer at **asadbeksoon0421@icloud.com** *before* publishing details. This
single address handles security reports, general, legal, and enterprise/sales
inquiries.

Include in your report:

- a description of the issue and its impact;
- the affected component and version (`./bin/Sift --version`);
- a minimal reproduction (scenario file or command line) if possible.

Do not include real credentials in the report.

### What to expect

- **Response within 48 hours:** you will receive an initial acknowledgment
  confirming that your report was received.
- **Triage:** the maintainer will confirm the finding, assess severity and
  impact, and let you know whether it is accepted or needs more information.
- **Fix:** for accepted issues, a remediation plan and target timeline will be
  shared, followed by a fix and, where applicable, a released patch.
- **Coordinated disclosure:** the fix and any public advisory will be timed with
  you. Please allow a reasonable embargo (commonly up to 90 days, adjusted for
  severity and fix status) and do not disclose publicly before coordination.
  Researchers may be credited after remediation if desired.
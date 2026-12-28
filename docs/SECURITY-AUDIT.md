# Security audit log

Static-analysis triage for the bank-deployment review. This file records what
ran, where the raw output lives, and the verdict for every reported finding.
It is a triage record, not a certification: no external assessor has reviewed
it.

## Run 2026-12-21 - Semgrep (roadmap 2.1)

| | |
|---|---|
| Tool | Semgrep 1.176.0 (OSS engine), `--metrics=off` |
| Target | the whole repository at `30d7cb1` + roadmap work in progress |
| Mode | important-only (`--severity WARNING/ERROR`, then the metadata filter: category=security, confidence>=MEDIUM, impact>=MEDIUM) |
| Rulesets | `p/security-audit`, `p/secrets`, `p/golang`, [trailofbits/semgrep-rules](https://github.com/trailofbits/semgrep-rules), [dgryski/semgrep-go](https://github.com/dgryski/semgrep-go) |
| Scans | 5 succeeded, 0 failed, 0 skipped, none partial |
| Raw findings | 101 |
| After the important-only filter | **65 unique findings** (merged SARIF) |
| Exploitable vulnerabilities | **0** |

Reproduce with the `tob-semgrep` skill workflow:

```bash
OUT=/tmp/sift-semgrep && mkdir -p "$OUT"
cat > "$OUT/rulesets.json" <<'JSON'
{
  "baseline": ["p/security-audit", "p/secrets"],
  "go": ["p/golang"],
  "third_party": ["https://github.com/trailofbits/semgrep-rules", "https://github.com/dgryski/semgrep-go"]
}
JSON
bash <skill-dir>/scripts/run-scans.sh --target "$PWD" --output-dir "$OUT" \
  --mode important-only --rulesets "$OUT/rulesets.json"
# then the scan-modes post-filter and merge_sarif.py --important
```

## Verdict summary

| Verdict | Findings |
|---|---|
| Test fixture (deliberately vulnerable input) | 1 |
| False positive after code review | 15 |
| Style / low, no security impact (documented) | 31 |
| Accepted risk (documented, environment-bound) | 18 |

Every finding is listed below. "False positive" means the rule matched but the
code does something else than the rule assumes; "accepted" means the pattern is
real but the exposure is bounded and explained.

## Triage

### go.lang.security.audit.crypto.math_random.math-random-used (2)

`math/rand` is not a crypto source. Both uses are non-security:

- `cmd/sift/cmd_iso8583.go:19` - test-input mutation, already annotated
  `// #nosec G404 -- test-input mutation, not security.`
- `internal/metrics/histogram.go:6` - `math/rand/v2` picks a shard index
  (`rand.Uint32() & (histShards-1)`); it never generates a token, id or key.

**Verdict: false positive.**

### go.lang.security.audit.crypto.use_of_weak_crypto.use-of-sha1 (1)

- `internal/scanner/wssec/conn.go:35` - SHA-1 is the WebSocket handshake
  `Sec-WebSocket-Accept` computation, mandated by RFC 6455. It is a protocol
  compatibility check, not a security primitive; annotated `#nosec G401`.

**Verdict: false positive.**

### dgryski/leaky-time-after (7)

`time.After` inside a loop used to keep every timer alive until it fired. Since
Go 1.23 an unreachable timer is collected, and this module pins Go 1.26
(`go 1.26.12`). Each site is a bounded `select` timeout with no accumulation:

`cmd/sift-worker/main.go:333`, `cmd/sift/cmd_watchdog.go:126`,
`internal/audit360/orchestrator_load.go:241`, `internal/demostore/demostore.go:237`,
`internal/engine/token_bucket.go:104`, `internal/scanner/guard.go:536`,
`internal/siem/webhook.go:255`.

**Verdict: false positive on this toolchain.**

### dgryski/marshal-json-pointer-receiver (1)

- `internal/certificate/certificate.go:976` - `MarshalJSON` has a pointer
  receiver. Reviewed every caller (`CertificateHash`, `HTML`, the dashboard
  certificate store): all pass `*Certificate`, and `CertificateHash` hashes
  exactly this output, so the receiver is part of the signed format. A value
  receiver would copy the certificate and silently change nothing else; the
  pointer is intentional.

**Verdict: reviewed, intentional.**

### dgryski/odd-comparison-subtract-* (3)

- `internal/sealqr/sealqr.go:94` `p.len()-e.len() < 0`
- `internal/sealqr/sealqr.go:209` and `:216` `bchDigit(x)-bchDigit(y) >= 0`

QR polynomial degrees are single-digit ints; the subtraction cannot overflow.
The form is stylistic, the behavior equals `p.len() < e.len()`.

**Verdict: style only.**

### dgryski/os-error-is-not-exist (23)

`os.IsNotExist` does not unwrap wrapped errors; `errors.Is(err, fs.ErrNotExist)`
does. Every call site was reviewed: the error comes straight from `os.Stat`,
`os.Open` or a function that returns it unchanged (`authz.ReadAll`), so the
current checks behave correctly. `cmd/sift/cmd_trust.go:241` documents exactly
this. Recommended future cleanup, not a defect:

`cmd/sift/cmd_authz.go:433`, `cmd/sift/cmd_certificate.go:266`,
`cmd/sift/cmd_doctor.go:154`, `:246`, `cmd/sift/cmd_trust.go:488`,
`internal/authz/audit.go:255`, `internal/authz/policy.go:487`,
`internal/bankfleet/bankfleet.go:76`, `internal/dashboard/certificate_store.go:89`,
`:250`, `:481`, `internal/dashboard/evidence_gate.go:570`, `:619`,
`internal/dashboard/issuer.go:37`, `internal/dashboard/pentest_certificate.go:720`,
`internal/dashboard/support.go:134`, `internal/license/license.go:386`,
`internal/report/report.go:527`, `internal/translog/log.go:158`, `:173`, `:305`,
`:499`, `internal/translog/witness.go:102`.

**Verdict: style / low, no security impact.**

### dgryski/read-io-eof (1)

- `cmd/sift/doctor_ntp.go:157` - a UDP NTP read; `io.EOF` is not a meaningful
  state for it, and every error is wrapped and returned.

**Verdict: false positive.**

### dgryski/use-strings-join-path (5)

- `cmd/sift-scan/main.go:405`, `internal/remediate/pr.go:249`, `:348`,
  `internal/secrets/ref.go:188`, `internal/storage/s3.go:100`

These build URL/object keys from escaped segments; `filepath.Join` would be
wrong on Windows and would drop the escaping. The code already uses
`strings.Join(parts, "/")`.

**Verdict: style only, current form is correct.**

### trailofbits/generic.container-privileged (2)

- `docs/EBPF-TESTBED.md:36`, `scripts/verify-ebpf-linux.sh:16` - the eBPF
  verifier harness must run privileged: it needs `bpf(2)` and XDP attach. It is
  a testbed script, never part of a production container.

**Verdict: accepted, documented.**

### trailofbits/generic.curl-unencrypted-url (4)

- `scripts/bench-compare.sh:94`, `scripts/bench.sh:38`, `scripts/judge-demo.sh:66`,
  `:70` - plain HTTP health polls against loopback demo servers.

**Verdict: accepted, loopback only.**

### trailofbits/generic.postgres-insecure-sslmode (1)

- `deploy/docker-compose.enterprise.yml:147` -
  `sslmode=disable` in the bundled compose, where PostgreSQL is a sibling
  container on a private compose network. A bank deployment that points the DSN
  at a remote database must use `sslmode=verify-full`; the compose now says so
  inline.

**Verdict: accepted for the bundled demo, production guidance added.**

### trailofbits/generic.wget-unencrypted-url (9)

All are container health checks against `127.0.0.1` (or comments explaining
that distroless has no wget):

`Dockerfile:166`, `Dockerfile.master:73` (comment), `Dockerfile.worker:81`
(comment), `cmd/sift/cmd_healthcheck.go:10` (comment),
`deploy/docker-compose.enterprise.yml:162`, `deploy/docker-compose.secure.local.yml:12`,
`deploy/docker-compose.secure.yml:63`, `deploy/docker-compose.yml:182`,
`internal/probe/probe.go:4` (comment).

**Verdict: accepted, loopback only.**

### trailofbits/go.invalid-usage-of-modified-variable (3)

- `internal/dashboard/handlers_attestation.go:73` - `samples, loadStats, err =`
  and `err` is checked immediately.
- `internal/scanner/websocket.go:73` - `conn, resp, err :=` and `resp` is used
  only after a nil check in the error branch.
- `internal/transparency/transparency.go:185` - on error the handler returns a
  `Status` built from the partially filled `st` on purpose (anchored/index
  survive the failure); the error is returned too.

**Verdict: false positive after review.**

### trailofbits/go.string-to-int-signedness-cast (1)

- `internal/attest/stats.go:137` - `parseBucketUpperNS` parses with
  `strconv.ParseInt(_, 10, 64)`, rejects negatives and non-canonical decimals,
  and validates `uint64(v)+1` is a power of two. There is no narrowing cast; the
  `uint64(v)` is after the `v >= 0` check.

**Verdict: false positive.**

### typescript.react.security.react-insecure-request (1)

- `internal/dashboard/assets/app-15-audit360.js:547` - a `no-cors` health poll
  of the local demo store (`http://127.0.0.1:8095/health`); no credentials or
  data cross the wire.

**Verdict: accepted, loopback only.**

### generic.nginx.security.insecure-ssl-version (1)

- `internal/remediate/testdata/repo/nginx.conf:3` - deliberately weak input for
  the remediation engine's tests.

**Verdict: test fixture.**

## Run 2026-12-22 - CodeQL (roadmap 2.2)

| | |
|---|---|
| Tool | CodeQL CLI 2.27.7, `codeql/go-queries` 1.6.16 |
| Target | the whole Go module at `7ed46f7` |
| Mode | `database create --language=go --build-mode=manual --command="go build ./..."` |
| Queries | `security-and-quality` |
| Raw findings | 57 (15 distinct rules) |
| Fixed | 20 (16 log-injection sites, 2 integer conversions, 1 dead assignment, 1 redundant condition) |
| Accepted / false positive | 37 |
| Exploitable | 0 |

Reproduce:

```bash
brew install codeql
codeql pack download codeql/go-queries
codeql database create /tmp/codeql-db --language=go --build-mode=manual --command="go build ./..." --overwrite
codeql database analyze /tmp/codeql-db codeql/go-queries:codeql-suites/go-security-and-quality.qls \
  --format=sarif-latest --output=/tmp/codeql.sarif --threads=4
```

### Verdicts

| Rule | # | Verdict |
|---|---|---|
| go/log-injection | 16 | **Fixed**: untrusted values pass through `shared.LogSafe` (control characters escaped) at every site - CLI output of crawled/scanner data and dashboard logs of request paths, errors and certificate ids. |
| go/incorrect-integer-conversion | 8 | **Fixed**: `int(index)`/`int(oldSize)` compared against a slice length can truncate on a 32-bit platform and let a huge value reach the slice; both bounds checks now compare in int64 first (`internal/translog`). |
| go/useless-assignment-to-local | 1 | **Fixed**: a dead `tr = &http.Transport{}` before the fail-closed return (`cmd/sift/cmd_pentest.go`). |
| go/comparison-of-identical-expressions | 1 | **Fixed**: `dqStatus == DataQualityOK` was always true in its branch (the only other writer is the mutually exclusive `errPct >= 5` branch); simplified (`internal/twin/model_fit.go`). |
| go/request-forgery | 6 | By design: this is a scanner that sends requests to the operator-supplied, explicitly authorized target. Redirects and dials are constrained by `internal/authz` and the per-target dial control. |
| go/insecure-tls | 3 | By design: probing a target's TLS versions is the product. The insecure versions are what is being detected, not the client's own transport. |
| go/disabled-certificate-check | 3 | By design: scanning arbitrary customer certificates requires accepting them; no secret or trust decision rides on the target's certificate. |
| go/xml/xpath-injection | 3 | By design: the template engine evaluates operator-authored templates (XPath is part of the template language), not untrusted third-party input. |
| go/uncontrolled-allocation-size | 9 | Accepted: each allocation is bounded by a configured budget (crawl batch), a clamped model input (`internal/twin`) or the size of the input already held in memory. No attacker-chosen unbounded size. |
| go/allocation-size-overflow | 2 | Accepted: reaching an int overflow needs an input near the address-space limit, which cannot be read into memory; the added constant is small. |
| go/weak-sensitive-data-hashing | 1 | False positive: `saas.HashAPIKey` hashes a 256-bit random API key (SHA-256 is correct for high-entropy secrets), not a password. |
| go/cookie-secure-not-set | 1 | False positive: `Secure` defaults to true and is set; CodeQL does not follow the pointer option (`internal/verigate`). |
| go/incomplete-url-scheme-check | 1 | False positive: any non-matching scheme (`data:`, `vbscript:`) produces a URL whose host fails `sameHost`, so it is rejected anyway (`internal/adversary`). |
| go/path-injection | 1 | False positive: tenant and id are strictly validated (`[A-Za-z0-9._-]{1,128}`, `.`/`..` rejected) before the join (`internal/quorum`). |
| go/reflected-xss | 1 | False positive: the sink is `statusRecorder.Write`, a pass-through wrapper in `internal/otel`; it does not create markup. |

## What this run does not cover

- No Semgrep Pro license here: the OSS engine cannot track data flow across
  files, so cross-file taint is not covered by this run.
- Dynamic behavior, the eBPF probes on a real kernel, and deployment
  configuration are outside a static scan; see `docs/THREAT_MODEL.md` and
  `docs/EBPF-TESTBED.md`.
- An independent audit is still required for bank certification (roadmap 2.5).

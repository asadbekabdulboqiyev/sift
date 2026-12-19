# Sift v1.0.0-industrial - Release Notes

**Release date:** 2026-12-19
**Tag:** `v1.0.0-industrial`
**License:** Apache-2.0 (core)

---

## Executive summary

`v1.0.0-industrial` is the first release of Sift as a complete **Banking &
Sovereign Security Assurance Platform**. One self-hostable Go toolkit now
covers the whole assurance loop - **measure -> attack -> judge -> seal ->
verify** - with no SaaS dependency, so it works on an air-gapped bank network.

What the release delivers:

1. **Unified high-throughput engine** with a zero-allocation `sync.Pool` hot
   path (118,487 req/s median loopback on an M2 laptop), mTLS + single-flight
   OAuth2, YAML `race_burst` double-spend testing and a sub-100 ms auto-abort
   circuit breaker.
2. **Banking & adversary security engines:** non-destructive MITRE ATT&CK
   Safe-Hacker BAS (`sift simulate-attack`), dual-session BOLA/IDOR, financial
   business-logic fuzzing, ISO 8583 fuzzing, SOAP/WSDL checks and the
   attack-surface drift scheduler.
3. **Institutional certificates (`ss-cert/v6`) with 3-way verification:**
   native PDF PKCS#7 `/ByteRange` signatures (`openssl cms -verify`), W3C
   Verifiable Credentials 2.0 (`eddsa-jcs-2022`), X.509 PEM export, and agreed
   verdicts from the Go CLI, the browser Trust Portal and the Python
   standalone verifier.
4. **Sovereign & HA enterprise controls:** M-of-N quorum, GF(256) Shamir
   break-glass, `mlock`, strict `--air-gapped` dial guard, Vault/AWS
   KMS/PKCS#11 HSM signers, PostgreSQL + S3/MinIO storage, a distributed
   multi-node kill switch, LDAP/SAML 2.0 SSO, async SIEM, HMAC-SHA256 /
   RFC 5321 SMTP alerting and `sift doctor` pre-flight diagnostics.
5. **Modern left-rail CISO console** in Tactical Obsidian Dark and
   Swiss-Banking Light.

Every older format keeps verifying: `ss-cert/v1`-`v5` certificates,
`vpmp/v1` evidence bundles and old transparency-log artifacts are still
accepted by the same verifiers.

---

## Milestones since v0.20.2

- `ss-cert/v5`: signed display fields, bound seal template, revocation kept
  outside the sealed document, signature-free verification QR.
- `vpmp/v2` target witness: the target signs each epoch's nonce and arrival
  count, and the verifier bounds samples by those signed counts.
- Issuer statements v2, pinned bundle verification (`--expect-key`),
  `scripts/one-flow.sh`, and a fully offline Trust Portal with WCAG AA
  accessibility.
- Banking packages (BOLA/IDOR, business logic, drift), adversary emulation,
  ISO 8583, SOAP/WSDL, race-spend, `race_burst`, quorum + Shamir break-glass,
  mTLS/OAuth2 transport, air-gap guard and circuit breaker.
- `ss-cert/v6`, W3C VC 2.0 and X.509 export, PKCS#7-signed A4 PDFs.
- The institutional CISO console (left-rail layout, both themes).
- Zero-allocation hot path, distributed kill-switch sync, SMTP/HMAC
  alerting, `sift doctor`, and bit-for-bit reproducible builds.

---

## Verification gate proofs

All gates ran on the release commit and exited 0:

| Gate | Result |
|---|---|
| `go build ./...` | OK |
| `go vet ./...` | OK |
| `go test -race ./...` | **95 packages** `ok`, no failures |
| `golangci-lint run ./...` | **0 issues** |
| `make verify` | OK (includes the gosec ratchet: no new error-level findings) |
| `make verifier` | OK (Go/JavaScript certificate parity, fuzz render parity) |
| `make secrets` | OK (gitleaks: no leaks in history or worktree) |
| `bash scripts/repro-build.sh` | OK - **bit-for-bit identical** (the gate prints the shared SHA-256; it changes with every commit by design) |

The import-edge architecture ratchet (`internal/archguard`) was updated for
the new enterprise packages and passes.

---

## Deployment quickstart

```bash
# 1. Build all binaries from a checkout.
./scripts/install-local.sh        # or: make build   (bin/)

# 2. Pre-flight the host before a production deployment.
sift doctor                      # local checks: fd limit, mlock, keys, trust store, clock
sift doctor --enterprise         # + Vault / PostgreSQL / S3 / SIEM reachability
sift doctor --enterprise --json  # machine-readable for CI

# 3. Start the console (loopback by default).
sift dashboard                   # http://127.0.0.1:8888

# 4. HA replicas: share the emergency latch through PostgreSQL.
export SIFT_DATABASE_URL='postgres://sift@db.bank.internal:5432/sift'
sift-dashboard -listen 0.0.0.0:8888 -auth-token "$TOKEN" \
               -enterprise-dsn "$SIFT_DATABASE_URL"

# 5. SOC alerting: internal SMTP relay and/or signed webhook.
export SIFT_SMTP_ADDR='relay.bank.internal:587'
export SIFT_SMTP_FROM='sift@bank.internal'
export SIFT_ALERT_TO='soc@bank.internal,ciso@bank.internal'
export SIFT_ALERT_WEBHOOK_URL='https://soc.bank.internal/hooks/sift'
export SIFT_ALERT_WEBHOOK_SECRET='<shared HMAC key>'

# 6. Air-gapped deployments.
export SIFT_AIR_GAPPED=1

# 7. The whole industrial demo, offline, in one command.
make demo-industrial             # artefacts in ./demo-artifacts/
```

Signed webhook contract: `X-Sift-Timestamp` plus
`X-Sift-Signature: sha256=<hex HMAC-SHA256(secret, timestamp + "." + body)>`.

---

## Known limitations

- Hybrid post-quantum signatures (ML-DSA-65) are not implemented; nothing
  claims them at runtime.
- The drift scheduler's periodic loop is not wired into a long-running binary;
  the scheduler core and the alert emitter adapter are provided for a
  deployment to drive.
- The bundled demo store runs with VeriGate protection enabled, so capacity
  audits against it report "capacity not measurable" by design.

# Sift v2.0.0-sovereign-gold - Release Notes

**Release date:** 2026-12-20
**Tag:** `v2.0.0-sovereign-gold`
**License:** Apache-2.0 (core)

---

## Executive summary

`v2.0.0-sovereign-gold` is the hardened gold release of the Sift Banking &
Sovereign Security Assurance Platform. It carries no new product features: it
is the result of a ten-cycle hardening program on top of `v2.0.0-sovereign` -
scanner precision, throughput, flood resilience, parser fuzzing, cryptographic
edge cases, HA chaos, compliance traceability and UI sign-off.

Everything remains self-hostable and air-gap friendly: pure Go standard
library plus the repository's own packages, with no new external modules.

## What the hardening program delivered

### Precision and correctness

- **Zero false-positive scanner tuning** across `bola`, `bankdlp`,
  `graphql`, `fapi`, `wssec` and `bizlogic`, proven by a 134-case benign vs
  malicious corpus. BOLA now requires the differential "A's object visible to
  B while unauthenticated differs"; DLP requires a brand-valid BIN and length
  (or card context) on top of Luhn and rejects identifier-labelled and
  UUID-fragment runs; forged JWTs count only when a real resource body comes
  back; public FX broadcasts are no longer CSWSH leakage.
- **The Merkle-root verification gap.** Stress fixtures exposed that the
  JavaScript verifier recomputed the institutional Merkle root from the
  attested evidence while the Go verifier did not. Go now performs the same
  check, so the two implementations agree on every stress certificate.

### Throughput and memory

- Pooled engine request state, bounded URL caching, zero-copy shield/DLP
  inspection and cache-line-sharded metrics counters.
- Measured on darwin/arm64: DLP scan 106.6 -> 117.7 MB/s with 84% fewer
  allocations; shield 55.5 KB -> 18.6 KB per request; metrics recording
  126 -> 64 ns under 256 workers (-49%).

### Resilience

- **Shield**: O(1) mirror load shedding (`mirror_shed`), hard caps on the ban
  LRU and race-burst tracker (4096 entries, deterministic FIFO), hardened
  server/transport timeouts, concurrent-safe shutdown under flood.
- **SIEM**: disk spool replay survives mid-run and mid-replay disconnects with
  exactly-once delivery; corrupt spool lines are preserved, never dropped.
- **Guard**: the distributed emergency latch survives backend outages,
  propagates cross-replica stops under read load, coalesces flapping writes
  and shuts down without goroutine leaks.
- **Storage**: a failed S3 upload never exposes a partial object; recovery
  uploads exact bytes.
- **Adversary emulation**: containment under cyclic link traps and redirect
  loops, deterministic kill chains, zero mutating requests, zero leaked
  goroutines after cancellation storms.

### Verification and traceability

- Native Go fuzz targets with hostile seed corpora across iso8583, SOAP,
  GraphQL, JWT, RFC 6455 frames, certificate PDF/`ByteRange` and LDAP BER;
  every target ran a live fuzz campaign clean.
- `docs/COMPLIANCE_TRACEABILITY.md` maps every ISO/IEC 27001:2022,
  PCI DSS v4.0, OWASP ASVS 4.0, SOC 2 Type II and O'RQ-547 control objective
  to the implementing package and the automated `-race` test that enforces
  it, with an explicit gap register.
- Extended Go/JS certificate parity, including 150+ finding stress
  certificates, expired/future windows, key rotation and a deliberately
  inconsistent Merkle root; the Python standalone verifier is proven to fail
  closed on certificate input (it speaks the evidence-bundle format).

### UI

- Full Playwright matrix re-run on the institutional console and the
  operator workspace: both roles x both themes (Tactical Obsidian Dark,
  Swiss-Banking Light) x 1440x900 and 1280x800, including the topology
  inspector, the role picker, emergency stop/reset and the `/verify` trust
  portal. Result: 0 overlaps, 0 console errors, 0 horizontal overflow,
  WCAG AA contrast.

## Verification

All eight release gates pass from a clean tree:

```bash
go build ./...
go vet ./...
go test -race ./...
golangci-lint run ./...
make verify
make verifier
make secrets
bash scripts/repro-build.sh
```

Reproducible build: `repro-build: OK - bit-for-bit identical`.

## Upgrade notes

- The version string is `2.0.0-sovereign-gold`.
- Certificates sealed before this release verify unchanged: the new checks
  only apply to fields that were already part of the signed payload, and old
  v6 certificates without an institutional Merkle root are unaffected.
- No configuration or CLI changes.

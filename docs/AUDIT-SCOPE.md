# Sift - Independent Audit Scope (roadmap 2.5)

**Status:** scope package prepared; the audit itself is an external engagement
and **has not been performed**. Roadmap 2.5 stays open until a signed report
is checked in under `docs/`.

## Why this exists

Roadmap 2.5 asks for an independent auditor for the `ss-cert/v7`
selective-disclosure proofs and the `fastclient` crypto. Sift can prepare
everything on its side - the scope, the file list, the claims to check and the
acceptance criteria - but it cannot audit itself, and this document makes no
claim that it has.

## In scope

### 1. ss-cert/v7 selective disclosure (`internal/attest/v7.go`)

- The leaf commitment construction and the Merkle inclusion proofs.
- That a disclosure verifies only against the signed root, and that a
  disclosed value cannot be swapped for another while still verifying.
- That grade and other protected claims cannot be hidden or downgraded.
- Cross-implementation agreement: Go (`internal/attest/v7.go`), Python
  (`web/verifier/` evidence bundle path) and JavaScript
  (`web/verifier/vpmp.mjs`, `verifyRedactedProof`).

### 2. fastclient (`internal/fastclient/`)

- The hand-written HTTP/1.1 exchange and connection reuse
  (`internal/engine/fast_exchange.go`).
- Deadline handling, dead-connection detection (`deadconn_unix.go`,
  `deadconn_windows.go`) and error paths.
- That it never bypasses the dial guard or the TLS verification.

### 3. Adjacent primitives the two depend on

- `internal/attest/merkle.go`, `commit.go`, `trust.go`, `witness.go`,
  `keys.go` and the signer backends (`signer.go`, `signer_vault.go`,
  `signer_awskms.go`).
- The canonical JSON encoders (`internal/certificate`, `web/verifier/vpmp.mjs`)
  because a proof is only as strong as the bytes it commits to.

## Out of scope

- The load engine's performance numbers (covered by `docs/BENCHMARKS.md`).
- Scanner detection logic (covered by the OWASP/compliance mappings and the
  functional test suite).
- Deployment infrastructure; this is a code and protocol audit.

## What Sift already provides to the auditor

- Reproducible builds: `bash scripts/repro-build.sh` produces a bit-for-bit
  identical binary; release SBOMs (SPDX + CycloneDX) are signed with cosign.
- Cross-implementation tests that must agree: Go, Python and JavaScript
  verifiers (CI fails when their verdicts disagree).
- Fuzzing targets over every parser that reads untrusted bytes (25 targets).
- The documented threat model and design notes: `docs/CRYPTO-REVIEW.md`,
  `docs/COMPLIANCE_TRACEABILITY.md`, `docs/SECURITY-AUDIT.md`.
- Zero reachable `govulncheck` findings as of the last CI run.

## Deliverable and acceptance

The auditor produces a **signed report** (PDF or Markdown with a detached
signature, or a signed git tag) that:

1. names the commit audited,
2. lists every checked claim as PASS / FAIL / NOT CHECKED with evidence,
3. states any finding with severity and a reproduction path.

Roadmap 2.5 is closed only when that report is committed to `docs/` and every
FAIL is either fixed or explicitly accepted in it by the maintainers.

## How to engage

Contact the maintainer (`MAINTAINERS.md`) with a quote and a proposed
timeline. Real-world engagements for cryptographic protocol review
specialists are the expected route; Sift does not bundle an auditor.

# Sift at "Ixtirochilikka qadam" (A Step to Invention)

## One line

**A load-test report is a promise; Sift turns it into a receipt a judge can
check offline.**

## The problem (why it matters)

Performance numbers decide real money and real risk: capacity purchases, SLA
acceptance, vendor payment, regulatory and insurance evidence. Yet a load-test
report is still accepted **on faith**:

- nobody can check that the raw samples are intact,
- nobody can tell who produced it,
- a fabricated test looks exactly like a real one,
- and ordinary measurement quietly flatters the system: when the server
  saturates, the generator stops sending, so the *slowest* requests are never
  counted (**coordinated omission**).

The person who has to trust the number carries all the risk and holds none of
the proof.

## The invention

Sift treats a performance result as **cryptographic evidence**, not a summary:

1. **A verifiable bundle (`vpmp/v1`).** Per-request samples are Merkle-locked;
   the root, the aggregates and the configuration are sealed with Ed25519. A
   verifier **replays every check from scratch** — signatures, Merkle proofs,
   aggregates, percentiles, confidence interval — trusting neither the tool nor
   the operator.
2. **A trust model, not just a signature.** A bundle carries the key that signed
   it, so a valid signature alone only proves *self-consistency*. Verification
   therefore requires a **pinned issuer (trust anchor)** by default. This
   distinction — "the file is intact" vs "and it came from who I trust" — is the
   part most tools skip.
3. **Honest measurement.** Coordinated-omission correction and explicit
   confidence/capacity assessments that say when the evidence is insufficient
   instead of inventing a number.
4. **Same evidence discipline across tools.** Signed certificates, sealed 360°
   audit reports, a capacity Digital Twin, and an advisory URL-safety check
   share the same "prove it, don't promise it" stance.

## Live demo (2 minutes, offline)

```bash
./scripts/olympiad-demo.sh
```

It starts its own local target and shows:

- **seal → verify → tamper one byte → verifier refuses → restore → verify again**
  (the core invention, end to end);
- **URL safety**: a benign link (`SAFE`), a look-alike login page (`RISKY`,
  risk 100), a typosquat (`CAUTION`), and a Cyrillic homograph (`RISKY`, 92).

The URL check runs with `--offline` in this demo, so nothing touches
third-party systems; everything runs on the presenter's machine.

## Evidence it is real

- `go build ./...` clean; the whole test suite passes; `go test -race ./...`
  is clean across 77 packages.
- `golangci-lint ./...` reports 0 issues.
- The verifiers are fuzzed on hostile input in CI: certificate JSON,
  PDF/HTML markers and the PDF verifier, policy files, the evidence bundle,
  its samples sidecar, template YAML and the DSL, OIDC tokens.
- The demo in this brief is itself a CI job, so it cannot rot before the
  olympiad.
- The demo above is a live run, not a video.

## Honest limits

- The verification proves the **bytes are unchanged and the signer is who you
  pinned**; it does not prove the target was fast or that a finding is valid.
- Capacity numbers from the Digital Twin are **estimates**, labelled as such.
- The URL check is **advisory heuristics**, never a guarantee a link is safe.

## Why this is an invention, not a wrapper

Most load testers answer "how fast is it?". Sift answers **"can you prove it,
to someone who does not trust you?"** — and builds the answer (Merkle-locked
samples, offline replay, a trust-anchor model, coordinated-omission correction)
into one verifiable artifact.

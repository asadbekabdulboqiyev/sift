# Trust portal roadmap

The portal verifies, entirely offline: VPMP load-test bundles, `ss-cert/v2/v3`
audit certificates, attached revocations, and `sift-issuer/v1` statements and
chains. Everything below is the remaining work, with the exact Go source and
the verification method for each item. Each item must land with a Go⇄JS parity
case before it is claimed in the UI.

## 1. Trust policy: `Trusted` and `PinTrust`

- Go: `internal/issuer/issuer.go` (`Trusted`, `PinTrust`, and the `attest`
  trust-store helpers they use).
- What it decides: whether a chain's first statement is *yours* by comparing
  its digest or a key against an out-of-band pin, then folding the chain's key
  history into a `sift-trust/v1` store entry. `VerifyChain` proves a chain is
  internally consistent; this layer establishes identity.
- Port into `web/trust-portal/issuer.mjs`, keeping the rule that a
  compromised key is never trusted and that a pin is exact equality.
- Fixtures: extend `web/trust-portal/cert-tools.go` with `pin` cases (matching
  digest, matching key, non-matching pin, compromised key). Extend
  `scripts/verify-cert-parity.sh` with the same assertion pattern as the
  chain cases: both verifiers must agree on the verdict for every fixture.

## 2. Transparency-log proofs

- Go: `internal/translog` (the `Bundle` type used by `issuer.Proof` and
  `revocation.Proof`).
- What it proves: that a statement was *published* in an append-only log, not
  just minted, and that it was not backdated. The portal currently reports an
  attached bundle as `unverified (not ported)` in both proof checkers -
  never as verified.
- Port the RFC 6962 inclusion (and, if the Go bundle carries it, consistency)
  verification into JavaScript, reusing the Merkle helpers that
  `web/verifier/vpmp.mjs` already has, plus the log/witness key checks.
- Fixtures: generate a logged statement with a local log in `cert-tools.go`;
  parity must cover a genuine bundle, a wrong leaf, a wrong root and a
  truncated proof.

## 3. Issuer chain UI

- Show the statement history: sequence, issued_at, signer, and every key with
  its status and validity window, plus whether the signer was usable when the
  next statement was issued.
- Display `KeyUsableAt` for a user-chosen instant so an auditor can ask "was
  this key trusted when the certificate was signed?".
- The chain verdict must stay separate from the trust pin: a valid chain is
  not a trusted chain until the first statement is pinned.

## Where to continue

- Verifier sources: `web/trust-portal/{certificate,revocation,issuer}.mjs`.
- Parity drivers: `web/trust-portal/cert-tools.go` (Go) and
  `web/trust-portal/cert-verify-cli.mjs` (JS), compared by
  `scripts/verify-cert-parity.sh`.
- Gates: `make verifier` (tests, coverage ratchet, both parity checks) and
  `make verify` (the full Go gate). `node web/trust-portal/browser-smoke.mjs`
  drives the built page in headless Chrome.

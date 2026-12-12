# Trust portal roadmap

Status: all three items below are delivered and Go⇄JS parity-tested
(2026-12-12). The verifier sources are `web/trust-portal/{certificate,
revocation,translog,issuer}.mjs`; parity drivers are `cert-tools.go`,
`cert-verify-cli.mjs` and `scripts/verify-cert-parity.sh`.

## 1. Trust policy: `Trusted` and `PinTrust` — delivered

`issuer.mjs` ports `Trusted`, `PinTrust` (rollback/fork refusal, lineage
replacement, retirement window), the `sift-trust/v1` entry model and
`LookupAt`'s fail-closed window rules. Fixtures cover digest pin, key pin,
non-matching pins, no pin, a compromised key, the retirement second boundary,
rollback and re-pin.

The UI's pin action (`pinChain`) writes a whole verified chain into the session
or device registry and never treats "no pin" as trusted: Go's `Trusted`
returns true with no configured pin, `pinDecision` does not. Both behaviours
are asserted.

## 2. Transparency-log proofs — delivered

`translog.mjs` implements the RFC 6962 primitives from `trustkernel`
(leaf/node/root, inclusion, consistency), the `sift-translog-bundle/v1`
verifier (`VerifyBundle` semantics, anchor match, head signature, witness
cosignature, pinned-key refusal), and the tree-head/cosignature formats.
Attached bundles on issuer and revocation proofs are now verified in both
checkers, and the Proof pipeline shows the leaf index, tree size, signed root,
signature/witness status and the leaf-to-root Merkle path.

Fixtures: a real log with two decoy entries around the issuer and revocation
statements, a signed head, a witness cosignature, genuine bundles for both,
and tampered copies (wrong leaf, wrong root, truncated path, bad head
signature, bad witness) plus consistency proofs.

## 3. Issuer chain UI — delivered

Dropping an issuer statement, a chain, or a statement+bundle proof renders the
statement history (sequence, issued_at, signer), every head key with its status
and validity window, a user-chosen instant evaluated with `KeyUsableAt`, and
the pin decision kept separate from the chain verdict. Certificates get an
expandable Issuer & key inspector showing the key fingerprint, Ed25519, the
trust source (shipped/session/device/none), the pinned statement and whether
the key was usable at `signed_at`.

## Known limits (stated, not hidden)

- Log and witness identity keys cannot be pinned from the UI yet: bundles are
  verified against the head's own key (trust on first use) and the card says
  so. Inclusion is always verified against the signed root.
- A single mid-chain statement can be validated but its history cannot be
  verified without the earlier statements; the UI says that instead of
  claiming the chain was checked.

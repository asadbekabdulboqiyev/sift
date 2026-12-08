# SIFT — Evidence & Cryptographic Verification

> **Status:** Verified audit (Agent 5, read-only) · 2026-12-08
> **Verdict:** Crypto core is correct and test-covered. **No P0.** Risks are in trust defaults and timestamp trust, not algorithms.
> `~/.Sift` private keys were NOT read/printed.

## 1. Tests run (real output)

```
go test ./internal/evidence/... ./internal/transparency/... ./internal/translog/... ./internal/certificate/... ok (0.43s/0.30s/2.28s/0.69s)
go test ./internal/attest/... ./internal/issuer/... ./internal/revocation/... ./internal/sealqr/... ./internal/verigate/... ok
go test ./internal/attest/ -run 'Hostile|Tamper|Forge|Reject|Python|Merkle|Proof|Signature|Digest' -v → PASS
go test ./internal/translog/ -run 'Tamper|Forge|Witness|Merkle|Inclusion|Consistency|Proof|Cosign|Fork|Rollback' -v → PASS
```
`TestStandalonePythonVerifier*` did NOT skip — Go ↔ independent Python verifier genuinely compared.

## 2. Verified / Partial / Missing

| Component | Status | Evidence |
|---|---|---|
| Bundle Ed25519 (over digest), worker commit | ✅ Verified | `attest/bundle.go:510-575`, `commit.go:176-224` |
| SHA-256 canonical integrity, floats banned | ✅ Verified | `attest/canonical.go`; Python `parse_json` rejects floats |
| attest Merkle (index-bound leaf, knockout) | ✅ Verified | `attest/merkle.go:20-127`, `verify.go:1043-1092` |
| RFC6962 leaf/node + MTH, inclusion proof | ✅ Verified (inspection) | `translog/merkle.go:30-76,93-114` |
| Consistency proof | ⚠️ Partial | `VerifyConsistency(0,n)` trivial-true (`merkle.go:141-159`) |
| RFC6962 official test vectors | ❌ Missing | self-consistent tests only; manual inspection matches RFC (§2.1) |
| Transparency bundle, tree-head pin, witness anti-fork | ✅ Verified | `translog/bundle.go:79-129`, `log.go:48-72`, `witness.go` |
| Log tamper detection at load | ✅ Verified | `translog/log.go:200-225` |
| Trust store fail-closed (when configured), issuer chain, revocation | ✅ Verified | `attest/trust.go:257-318`, `issuer.go:165-218`, `revocation.go:106-167` |
| Certificate v1/v2 signature + doc SHA | ✅ Verified | `certificate.go:239-560` |
| Offline verifier network-free | ✅ Verified | `verify/standalone/sift_verify.py:57-198` (no network imports) |
| Key file perms 0600 | ✅ Verified | `attest/keys.go:133-142` etc. |
| Key at-rest encryption | ⚠️ Partial | unencrypted PKCS#8; encrypted PEM rejected by design |
| Library trust default fail-closed | ❌ Missing → **P1-A** | `attest/verify.go:110-142,482-505` |
| Transparency pin default | ❌ Missing → **P1-B** | `translog/bundle.go:105-124` |
| Log entry time authenticated | ❌ Missing → P2-D | `log.go:92-99` vs `chainHash log.go:314-323` |

## 3. Findings

**P1-A — Library/standalone fail-open:** `RequireTrustAnchor` defaults false (`verify.go:110-142`); without store, issuer check skipped and `Valid` stays true. Python verifier: UNPINNED → skip, `valid=True` (`sift_verify.py:546-573`). A forged pack with a fresh key verifies as VALID. _Mitigation present:_ Sift CLI defaults `--require-anchor` ON (`cmd_verify.go:14-17`) — CLI safe, library API not. *Fix:* `VerifyStrict` wrapper / safe default; standalone default require-anchor or nonzero exit on UNPINNED.

**P1-B — TOFU transparency shown as verified:** without `--log-key`/`--witness-key`, self-signed tree head accepted and `cmd_certificate.go:679-701` still returns `Anchored=true, Verified=true`. Owner can fabricate own "log". *Fix:* distinct `TOFU/UNVERIFIED` status; require log key by default.

**P2-C — Backdating:** trust window evaluated at self-declared `created_at` (`verify.go:519-523`); superseded key owner can backdate past retirement. (Compromised keys rejected regardless — good.) *Fix:* trusted timestamp (RFC3161/log head) or strict retirement cut-off.

**P2-D:** `entry.Time` not in `chainHash` → log timestamps unauthenticated. **P2-E:** `VerifyConsistency(0,n)` trivial-true must not be treated as evidence. **P2-F:** no RFC6962 external vectors in CI. **P2-G:** unencrypted private keys (0600 only) — document + optional passphrase.

## 4. Tamper evidence (all PASS)

One-byte change → Merkle root mismatch; index-binding (CVE-2012-2459 class); per-leaf proofs; wrong index/leaf rejected; forged issuer rejected; pinned issuer still catches tampering; empty trust store rejects all; commit field tamper/wrong key; tree-head tamper; log tamper; inclusion/consistency; witness fork/rollback refusal; cosign tamper; fuzz inclusion/consistency; Go↔Python clean+tamper+anchor parity.

## 5. `docs/VPMP-RFC.md` vs code

Ed25519 ✅ · SHA-256 canonical ✅ · CLI fail-closed ✅ / library ⚠️ · replay resistance ❌ (no nonce/TSA — must be stated as offline-model limit) · append-only log ✅ (except entry.Time).

## 6. Scope notes

`sealqr` = QR/RS encoding, not a signature primitive. `verigate` = PoW anti-bot, outside evidence chain. `cmd/sift-replay/gate.go` = authorization gate, not bundle verifier.

## 7. Priority fixes

1. P1-A fail-open defaults (library + standalone). 2. P1-B TOFU labeling + require log key. 3. P2-C trusted time. 4. P2-D chainHash time. 5. P2-F RFC6962 vectors in CI. 6. P2-G key encryption warning/option.

## Resolution update — Phase B (2026-12-08, verified)

- **P1-A fixed (additive, non-breaking):** `attest.VerifyStrict(b, samples, store)` — anchor mandatory, nil store fails closed. Standalone `sift_verify.py` now fails UNPINNED by default (integrity ≠ trust; `--require-anchor` restates the default). Tests: `TestVerifyStrict*` (3) + `TestStandalonePythonVerifierUnpinnedFailsByDefault`; all prior parity tests still PASS.
- **P1-B fixed (additive):** `translog.VerifyBundlePinned` refuses TOFU log/witness keys; `transparency.Status.Pinned` + certificate JSON `pinned` field distinguish self-consistent from caller-pinned verification. Tests: `TestVerifyBundlePinned*` (2); `attest/translog/transparency/certificate/cmd-sift` suites PASS.
- Still open: P2-C trusted time, P2-D `entry.Time` in chainHash, P2-G key encryption support.
- **P2-E pinned:** `VerifyConsistency(0,n)` vacuous-truth semantics are documented in code and now pinned by test (`consistency_empty_test.go`) so any future hardening is a deliberate, visible decision.
- **P2-D disposition (deferred with rationale):** adding `time` to `chainHash` changes the on-disk chain format; existing logs (`~/.Sift/translog`) would fail verification unless a versioned migration dual-verifies old+new chains. That migration needs its own design + fixtures — not folded into a drive-by change. Leaf-internal anchor time remains authenticated.
- **P2-G partial:** `sift keygen` already prints `private key mode 0600, unencrypted` at creation; passphrase-at-rest support remains a feature decision (documented tradeoff for offline use).
- **P2-F closed:** RFC6962 leaf/root/inclusion vectors computed with an independent python-hashlib implementation now pin `translog` (`rfc6962_vectors_test.go`) — implementation matches the oracle on all vectors, including path ordering for the 2-of-5 leaf. Golden pins also added for certificate v1/v2, baseline, bounty and urlcheck signed encodings (audit W7), so silent encoding drift now fails CI.

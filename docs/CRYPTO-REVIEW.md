# Cryptographic review checklist

Manual review of the cryptographic surfaces, following roadmap item 2.3:
canonical encodings, constant-time comparisons, Merkle domain separation,
proof depth bounds and key handling. It records what was checked, where, and
the verdict. Like `docs/SECURITY-AUDIT.md` it is a self-review, not an
independent audit (that is roadmap 2.5).

## 1. Canonical encodings

| Check | Evidence | Verdict |
|---|---|---|
| The signed certificate payload is deterministic | `canonical()` in `internal/certificate/certificate.go` sorts findings, compliance rows and covered families before `json.Marshal`; struct field order is fixed by the type, never a map | OK |
| v3+ canonical form keeps total ordering | `canonicalV3Assessment` (same file) - documented ordering, tested by `internal/certificate/battery_test.go` | OK |
| Attestation commits sort object keys | `canonicalCommitValue` in `internal/attest/commit.go`; the v7 bundle validators reject non-canonical input | OK |
| Re-encoding catches tampering | the verifier re-encodes the signed payload and compares it byte-for-byte with what the signature covered: `certificate_verify.go:185`, `v6.go:452` | OK |
| Cross-language agreement | Go/Python/JS verifiers are pinned by `make verifier` (`scripts/verify-cert-parity.sh`), including institutional-scale stress fixtures | OK |
| Floats | the only floats in the payload are the capacity metrics (`max_safe_rps`, `crash_rps`). Go's JSON float formatting is deterministic; the Python/JS verifiers declare the same schema and the parity fixtures carry `1234.5` | OK, parity-tested |

## 2. Constant-time comparisons

| Check | Evidence | Verdict |
|---|---|---|
| Dashboard bearer/API-key/mTLS checks | `internal/dashboard/auth.go:442`, `:453`, `:470` - `subtle.ConstantTimeCompare`, accumulated with `match \|=` so every candidate is compared and no early exit reveals which one matched | OK |
| Shield admin token | `internal/shield/admin.go` - `subtle.ConstantTimeCompare` | OK |
| MAC/signature comparisons | 14 `hmac.Equal` / `subtle.ConstantTimeCompare` call sites across `internal/`; Ed25519 verification is constant-time in the standard library | OK |
| Hash equality in the in-memory stores | `internal/store/memstore/memstore.go:198` (`GetByHash`), `internal/saas/memstore.go:160` (conflict check) use string equality | Reviewed, no action: the compared digest is SHA-256 of a caller-chosen key, so an attacker cannot steer it byte by byte; a constant-time compare there is defense in depth only |
| Non-secret byte comparisons | `bytes.Equal` on certificate payloads, DER structure, scanner responses and public certificate fields - all public data, no secret-dependent branch | OK |

## 3. Merkle domain separation

| Check | Evidence | Verdict |
|---|---|---|
| RFC 6962 leaf/node prefixes | `internal/trustkernel/merkle.go`: leaf = SHA-256(0x00 ‖ data), node = SHA-256(0x01 ‖ left ‖ right) | OK |
| Second-preimage between leaf and node | the 0x00/0x01 prefixes make it impossible to pass a node as a leaf; pinned by `TestLeafHashDomainSeparation` and the RFC 6962 vectors (`rfc6962_vectors_test.go`) | OK |
| v7 selective disclosure | each attest claim leaf is salted (32-byte salt per leaf, checked with `parseHexFixed`), so a low-entropy claim cannot be brute-forced from the root | OK |
| Tree shape ambiguity | `TestTreeShapeIsUnambiguous` - the RFC 6962 split rule gives one shape per size | OK |

## 4. Proof depth bounds

| Check | Evidence | Verdict |
|---|---|---|
| Inclusion index/size bounds | `translog.VerifyInclusion` rejects `index < 0`, `size <= 0`, `index >= size`; an over-long proof cannot pass the final root check | OK |
| Consistency bounds and leftover elements | `translog.VerifyConsistency` rejects negative or descending sizes, requires an empty proof for size 0, and rejects unconsumed proof elements (`len(rest) == 0`) | OK |
| v7 disclosure depth | `internal/attest/v7.go:395-425`: the depth must equal `ProofDepth(signed leaf count)` exactly, each index is inside `[0, leafCount)`, duplicate indices are rejected, and every salt/node is a fixed-size hex string | OK |
| No unbounded recursion on attacker input | proof length is checked before walking; tree sizes are bounded by the log/bundle the caller holds | OK |

## 5. Key handling

| Check | Evidence | Verdict |
|---|---|---|
| Private key files are 0600 and durable | `internal/attest/keys.go` - written 0600, file-synced, renamed; `keys_test.go` asserts the mode | OK (POSIX; Windows has no mode bits, documented in the test) |
| Keys never logged or embedded | certificates and bundles carry public keys only; the zero-secret support bundle is tested for it (`internal/support`) | OK |
| HSM/KMS path | `internal/attest/signer_vault.go` - Vault Transit signing, the private key never arrives on the host | OK |
| In-memory lifetime | Go strings/byte slices cannot be wiped reliably; this is a language limit, documented in `docs/COMPLIANCE_TRACEABILITY.md` row 12 | Accepted residual |
| Key rotation / revocation | issuer rotate, certificate status list (CRL-style), translog witness - covered by their own tests | OK |

## Gaps and recommendations

1. No independent cryptographic audit yet - roadmap 2.5; this checklist only
   records the internal review.
2. `store.GetByHash` could use `subtle.ConstantTimeCompare` as defense in
   depth; it is not exploitable as written (the digest is not
   attacker-steerable).
3. Windows file permissions are inherited from the deployment (ACLs); the 0600
   guarantee is POSIX-only.
4. Memory zeroization of long-lived secrets is not guaranteed by Go; deploy
   with process isolation and short-lived keys.

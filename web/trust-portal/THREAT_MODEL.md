# Threat Model — Sift Trust Portal verifier

**Scope:** `web/trust-portal/` — the offline HTML+JS certificate verifier
(ss-cert/v2/v3) hosted at `asadbekabdulboqiyev.github.io/verify/`.

**Trust boundaries:** The page is fully offline after load. No network calls are
made during verification. The only inputs are:

1. **Certificate JSON** — dropped, pasted, QR-scanned, or URL-hash loaded.
2. **Issuer statement / chain JSON** — same intake paths.
3. **Transparency-log bundle JSON** — same intake paths.
4. **Trust store** — persisted in `localStorage` (session/device registry).
5. **QR camera stream** — decoded client-side via jsQR; no frames leave the page.

**Threat model:** The verifier is a *tamper-evidence* tool, not an access
control system. Its job is to answer one question honestly: "was this document
signed by a key I trust, and has any byte changed since signing?" It does not
assert that the target is secure, that the signer is trustworthy in the real
world, or that the assessment was exhaustive.

---

## 1. Assets & trust anchors

| Asset | Where it lives | Protection goal |
|-------|---------------|-----------------|
| Signed certificate JSON | Input only (not stored) | Authenticity + integrity |
| Trust store (pinned keys/digests) | `localStorage` | Confidentiality not required; integrity required |
| Issuer statements & chains | Input only (not stored) | Authenticity + integrity |
| Transparency log proofs | Input only (not stored) | Inclusion + consistency |
| QR-decoded payloads | Memory only (decoded via jsQR) | Integrity of decoded bytes |
| DOM / rendered page | Browser memory | No XSS injection of attacker HTML |

The **root of trust** is the user's own choice to pin a key/digest in the
trust store. `pinDecision` is **fail-closed**: no pin = never trusted, even if
the signature is valid.

---

## 2. Attack vectors considered

| # | Vector | Description | Mitigation |
|---|--------|-------------|------------|
| T1 | **Tampered certificate body** | Attacker changes `risk_score`, findings, or envelope fields after signing | Ed25519 signature over canonical payload; `documentSHA` covers rendered HTML body; seal excluded from hash by construction |
| T2 | **Stolen / compromised signing key** | Attacker signs with a compromised key | Trust store marks keys `compromised`; `LookupAt` never accepts them at any time |
| T3 | **Superseded key used after retirement** | Attacker uses a key whose validity window has ended | `issuerKeyNotAfter` retirement second enforced exclusively; no grace period |
| T4 | **Rollback to older chain state** | Attacker presents an older chain (prefix) as current | `pinTrust` refuses rollback; lineage replacement enforced |
| T5 | **Reordered findings** | Attacker swaps finding order in HTML without changing signed payload | Finding-ID order consistency check compares page body vs signed assessment |
| T6 | **QR payload too large** | Attacker crafts a megabyte part to exhaust memory | `MAX_QR_PART_BYTES = 64 KiB` per part; `MAX_QR_PARTS = 64` total |
| T7 | **XSS via certificate HTML** | Attacker embeds `<script>` in certificate HTML | Certificate HTML is rendered as a data URI / sandboxed display; no `eval` of page content |
| T8 | **Trust store exfiltration** | Attacker reads `localStorage` from a malicious site | Same-origin policy isolates `localStorage`; no cross-site reads |
| T9 | **Transparency log fork** | Attacker presents a valid inclusion proof from a different log | Bundle anchor must match expected kind + ID; pinned log keys refuse other logs |
| T10 | **Mid-chain statement passed as complete** | Attacker shows statement 2 of 3 as if the chain were verified | `INCOMPLETE CHAIN` verdict; no pin offered; explanation rendered |

---

## 3. Security controls (verified)

| Control | Where | Status |
|---------|-------|--------|
| Ed25519 signature over canonical payload | `certificate.mjs` `verifyCertificate` | Implemented |
| Document SHA-256 over rendered body (seal excluded) | `documentSHA`, `stripSeal` | Implemented |
| Fail-closed trust: no pin = INVALID | `pinDecision` in `issuer.mjs` | Implemented |
| Compromised key never trusted | `issuerKeyUsableAt` / `lookupTrustAt` | Implemented |
| Retirement second enforced exclusively | `LookupAt` window rule | Implemented |
| Rollback refusal on `pinTrust` | `pinTrust` in `issuer.mjs` | Implemented |
| Finding-ID order vs signed assessment | `verifyCertificate` consistency check | Implemented |
| Per-part QR size cap (64 KiB) | `parseQrPart` in `core.mjs` | Implemented |
| Total QR parts cap (64) | `joinQrParts` in `core.mjs` | Implemented |
| Mid-chain = INCOMPLETE, no pin offered | `renderIssuerPinRow` in `app.mjs` | Implemented |
| RFC 6962 inclusion + consistency proofs | `translog.mjs` | Implemented |
| Bundle anchor kind + ID verification | `verifyTranslogBundle` | Implemented |
| Witness cosignature verification | `translog.mjs` | Implemented |
| No network during verification | Page logic | Implemented by design |

---

## 4. Residual risks (accepted, documented)

| # | Risk | Rationale |
|---|------|-----------|
| R1 | **Trust store in `localStorage`** | Accessible to any script on the same origin; mitigated by same-origin isolation and no cross-origin embedding |
| R2 | **QR camera input** | jsQR decodes locally; malformed QR data is rejected by the parser before reaching the verifier |
| R3 | **TOFU for transparency log keys** | Log/witness identity keys cannot be pinned from the UI yet; inclusion is verified against the signed root |
| R4 | **No third-party penetration test** | This is an internal threat model, not an external audit |
| R5 | **Single browser engine tested** | Primary testing on Chrome via CDP smoke; Safari/Firefox not yet verified |

---

## 5. Verification gates

- `make verifier` → EXIT=0 (Go unit + integration tests)
- `make verify` → EXIT=0 (Go⇄JS parity: `scripts/verify-cert-parity.sh`)
- `browser-smoke.mjs` → OK (CDP-driven end-to-end scenarios)
- `portal.test.mjs` → 28/28 pass (JS unit tests)
- `verify-cert-parity.sh` → all cases agree between Go and JS verifiers

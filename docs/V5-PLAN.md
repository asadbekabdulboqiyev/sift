# Remaining certificate security work

Status: 2026-12-13. The full audit is complete and every item that can be
closed without changing the signed format is closed. What remains needs a new
signed format (`ss-cert/v5`) or a revocation design. The accepted residuals are
also listed in `SECURITY.md` section 4.4.

## Compatibility rule (non-negotiable)

- `ss-cert/v1`, `v2`, `v3` and `v4` documents must verify forever. v5 is a new
  version; it never changes how an old one verifies.
- The JavaScript port in `web/trust-portal` must mirror every Go behaviour byte
  for byte, proven by `scripts/fuzz-cert-render.mjs` and
  `scripts/verify-cert-parity.sh`.

## Phase 1 - `ss-cert/v5` (closes M-1, M-3, L-5)

1. **Bind the seal (M-1).** The seal is outside the document hash by
   construction, so extra text or a replaced QR still verifies today.
   - At issue: render the page, extract the seal, replace the signature display
     and the embedded certificate data block with fixed placeholders, hash the
     result, and put that hash in the signed envelope as `seal_template_sha256`.
   - At verify: perform the same replacements on the stored seal and compare.
   - Acceptance: changing the QR, the stamp or the provenance text of a v5 seal
     makes verification fail. v3/v4 keep their current lenient check.
2. **Sign the display fields (M-3).** `verify_url` and `organization` are not in
   the signed payload and are dropped by `MarshalJSON`. Either include them in
   `canonicalV5` (length-prefixed) or remove them and derive the QR from signed
   fields only.
   - Acceptance: changing either field makes the signature fail, and
     `Unmarshal(Marshal(c))` preserves every field.
3. **Reject an empty `html` body for v5 (L-5).**
4. **Tests.** Go unit tests (verify, tamper each field, a payload vector), JS
   port tests, a v5 fixture in `sample/certificates`, parity and fuzz cases, and
   a test that every v1-v4 fixture still passes.

## Phase 2 - Revocation (M-2)

Problem: revocation is an optional, unsigned field. Deleting it revives a
revoked certificate, and an offline verifier cannot fetch a live list.

Options:

- **A. Short-lived certificates** plus a signed status statement inside the
  envelope.
- **B. A signed revocation list** shipped with the certificate bundle, where
  the absence of a proof is reported as "unverified", never as valid.
- **C. Keep the field, but always show the revocation state as unconfirmed**
  when no proof is attached (UI and machine report).

Decision needed: the threat model (who must not be able to revive a revoked
certificate). Acceptance: a revoked certificate can never be shown as valid by
deleting a field.

## Phase 3 - Renderer and hygiene

- **L-1:** the REVOKED badge is double-escaped in the v3/v4 seal provenance.
  v3 is frozen; fix v4 only, or accept and document.
- **CI:** add semgrep and a pre-commit gitleaks hook. The security workflow
  already runs govulncheck, gosec, gitleaks, Trivy and CodeQL.
- **History:** the old encrypted release key stays in git history (it was
  rotated on 2026-12-13). A history rewrite remains an option.

## Sequencing

| Phase | When | Blocker |
|---|---|---|
| 1 | After the offline demo | None; needs a full re-sign of the demo artefacts |
| 2 | After a product decision | Threat model choice (A/B/C) |
| 3 | Opportunistic | None |

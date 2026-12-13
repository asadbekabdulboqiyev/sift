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

## Next session (queued 2026-12-12)

### 0. HTML renderer port — delivered c30a791

- `RenderHTMLMeta` and `renderCertificateHTML` in `certificate.mjs` port
  `internal/certificate/html.go`'s `RenderHTMLMeta` + `HTML` into the JS
  verifier: full A4 certificate page rendering (CSS, masthead, verdict strip,
  severity counts, findings table, compliance mapping, capacity block, annex,
  seal with QR, embedded certificate JSON and provenance table).
- A finding-ID order consistency check catches certificates whose rendered
  findings no longer match the signed assessment order — the reordered-finding
  case that previously made Go FAIL while JS PASS. Both verifiers now FAIL on
  `reordered.json`, closing the last documented Go⇄JS divergence.
- `verify-cert-parity.sh` updated to expect JS == FAIL on reordered.json.

### 1. Pin log and witness identity keys (remove TOFU from the UI) — delivered aeedd27

- JS already supports it: `verifyTranslogBundle(bundle, artifact, {logKey,
  witnessKey})` and `verifyTranslogBundlePinned` in `translog.mjs`; the page
  never supplies either key, so the card honestly says TOFU.
- Go: `internal/translog` `VerifyTreeHeadWithKey`, `VerifyCosignatureWithKey`,
  `VerifyBundlePinned`.
- Work: let the trust registry hold log/witness pins (a `role` field on a
  `sift-trust/v1` entry, or a separate `translog` section), pass them into
  `revocation.mjs`/`issuer.mjs`/`app.mjs`, show PINNED vs TOFU per key, and
  refuse a bundle whose witness is present but unpinned.
- Tests: wrong pinned log key, wrong pinned witness key, uppercase key
  strings, a bundle with a witness and no witness pin; Go and JS must agree.

### 2. Carry a full certificate across multi-part QRs — delivered 2eb2228

- The assembler accepts any payload and caps at `MAX_QR_PARTS = 64`; a
  version-26 code holds ~2.9 KB, so `genuine.json` needs roughly 34 parts.
- Generate the parts like `scripts/gen-qr-issuer-chain.sh` (python-qrcode, no
  Pillow) and drop them all in the browser smoke; assert the certificate
  reaches VERIFIED.
- Add the refusal test: more than 64 parts is rejected before assembly.

### 3. Collected-parts tray — delivered

- Show which groups are partially collected, with a reset action, so a scan
  session can be abandoned without reloading the page.

### 4. Signed release + SBOM — delivered 02543fe / v0.20.2

- `v0.20.2` tag pushed; 128 release assets published locally via
  `scripts/release-local.sh` (CI billing blocked the GitHub Actions pipeline).
- 42 archives (darwin/linux/windows × amd64/arm64, tar.gz + zip), each with
  LICENSE + NOTICE + README (+ SECURITY.md for the main Sift archive).
- 42 SPDX SBOMs generated with syft, one per archive.
- checksums.txt signed with cosign (bundle v0.3); every SBOM signed with its
  own bundle; all 84 signatures verified before upload.
- GitHub release `v0.20.2` created with all assets; `gh auth` required.

### 5. Trust Portal threat model — delivered

- `web/trust-portal/THREAT_MODEL.md`: assets & trust boundaries, attack vectors
  T1–T10 (tampered body, compromised key, superseded key, rollback, reordered
  findings, oversized QR, XSS, trust-store exfiltration, log fork, mid-chain),
  mitigations, residual risks R1–R5, and verification gates.
- Supports the external security audit requirement for 100/100.

### 6. Cross-browser testing — delivered e620e14

- `scripts/cross-browser-test.mjs` runs 8 verification scenarios
  (genuine, 5 tampered variants, revoked, reordered) in Chromium and
  Firefox via Playwright — all pass in both browsers.
- Certificate verification, tamper detection, revocation, and
  reordered-finding rejection behave identically cross-browser.

### 7. Memory profiling — delivered e620e14

- `scripts/mem-profile.mjs` measures RSS for translog bundle
  verification (tree sizes 1K–100K) and certificate HTML rendering.
- Memory growth is approximately linear (3.46x RSS for 100x tree
  size), no leaks detected.
- Certificate HTML rendering peaks at ~201 MB for the 147 KB genuine
  certificate.

### 8. Byte-exact HTML renderer port

- `RenderHTMLMeta` now reproduces Go's signed page body byte for byte
  (CSS taken verbatim from `html.go`, Go's `html.EscapeString` semantics,
  JSON field names, capacity fields). Every genuine fixture re-renders to
  exactly the stored body, and `documentSHA(render)` equals the signed
  `document_sha` for every untampered certificate.
- `verifyCertificate` mirrors Go's rule: if the stored page differs from a
  fresh rendering, the re-rendered body must still hash to `document_sha`.
  The parity script no longer records a divergence: both verifiers FAIL
  on `reordered.json` for the same reason.

### 9. WebKit testing

- `scripts/cross-browser-test.mjs` now runs Chromium, Firefox and WebKit
  (Safari's engine): all eight certificate scenarios pass in each.

### 10. Accessibility audit

- `scripts/a11y-audit.mjs` runs axe-core (WCAG 2.0/2.1 A+AA and
  best-practice) in Chromium and WebKit. One serious contrast violation
  was found on `#verdictBadge`/`#verdictSub` and fixed by darkening
  `--muted` to `#626976` (≥4.5:1 on every background). Both browsers now
  report zero violations.

### 11. Reproducible build

- `scripts/reproducible-build.sh` builds twice and asserts the two outputs
  hash identically (deterministic output, no timestamps or random ids).

### 12. RFC 6962 property tests

- `portal.test.mjs` re-derives the Merkle tree from RFC 6962's definition
  (an independent reference in the test) and checks the shipped primitives
  against it on random trees: roots agree, every inclusion proof verifies
  and rejects mutated leaves/paths, and consistency proofs accept a real
  prefix and reject a mutated or wrong one.

### 13. PWA / offline install

- `build.mjs` now also emits `manifest.webmanifest` and a cache-first
  `sw.js` (cache name carries the verifier hash) next to `index.html`.
- The page registers the worker on https only; file:// and local test
  servers work identically without it.
- `scripts/pwa-offline-test.mjs`: installs the worker, reloads offline,
  and verifies a certificate end to end while completely offline.

### 14. ss-cert/v4 layout

- v3's layout is frozen forever (its CSS is inside the signed body). v4 keeps
  v3's signed payload semantics exactly and changes only the bound document:
  one fixed A4 certificate page with a premium engraved design and a compact
  seal that stays inside the printed frame, and one A4 sheet per annex chunk
  with its own masthead, table header and page number.
- `IssueV4`, `SignV4`, `canonicalV4`, `verifyV4`, `RenderHTMLMetaV4`; the CLI
  gets `--v4`. The JS verifier ports the v4 renderer byte-exactly (fuzz-checked),
  and v3 documents keep verifying against their frozen renderer.

### 15. Comparisons against the reference giants

- `scripts/json-enc-compare.mjs` (Go encoding/json), `scripts/time-parse-compare.mjs`
  (Go time), `scripts/qr-matrix-compare.mjs` (Go sealqr + jsQR scan round-trip),
  `scripts/fuzz-cert-render.mjs` (Go HTML renderer). Each found and fixed real
  divergences; `scripts/full-benchmark.mjs` aggregates them into BENCHMARK.md.

---

## Remaining: external security audit

The only 100/100 blocker that cannot be done autonomously is an
independent third-party security audit. Everything else is complete:

- Go⇄JS parity: 100% (all parity checks pass, renderer byte-exact)
- Cross-browser: Chromium + Firefox + WebKit verified
- Accessibility: axe-core clean in Chromium and WebKit
- Memory: linear growth, no leaks
- Signed release: v0.20.2 with 128 cosign-signed assets + SBOMs
- Threat model: documented (T1–T10, R1–R5)

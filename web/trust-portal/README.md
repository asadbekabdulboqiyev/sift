# Sift Trust Portal

A zero-backend, static cryptographic verifier for **Sift VPMP v1** certificates.
Every check runs in the browser with the Web Crypto API: the Ed25519 signature,
the canonical SHA-256 digest, the per-worker RFC 6962 Merkle commitments and the
trust lookup are all recomputed from the file itself. Nothing is uploaded and
the page makes no network requests, so it works offline and can be hosted on
GitHub Pages or any static CDN.

The deployed page is `docs/verify/index.html` (generated, committed).
`https://<domain>/verify/` serves it directly.

**Live: <https://asadbekabdulboqiyev.github.io/verify/>**

## Layout

| Path | What it is |
|---|---|
| `index.template.html` | the page shell; `build.mjs` fills it in |
| `styles.css` | the whole visual system (no web fonts, no external assets) |
| `core.mjs` | payload parsing, HTML/PDF extraction, trust lookup, verdicts — no DOM |
| `i18n.mjs` | every user-visible string (English only) |
| `app.mjs` | the DOM layer; it renders decisions, it never makes them |
| `build.mjs` | inlines the sources into `docs/verify/index.html` (`--check` guards drift) |
| `portal.test.mjs` | Node smoke tests (valid sample, 1-byte tamper, URL hash auto-verify, extraction) |
| `certificate.mjs` | independent `ss-cert/v2/v3` certificate verifier (Go-compatible canonical payload) |
| `revocation.mjs` | attached revocation statements (signature, binding, issuer) |
| `certificate.test.mjs` | certificate unit tests over real signed fixtures |
| `cert-verify-cli.mjs` | the JS side of the certificate parity check |
| `cert-tools.go` | `//go:build ignore` generator/verifier for the certificate fixtures |
| `sample/certificates/` | genuine and tampered `ss-cert/v3` certificates |
| `coverage.mjs` + `coverage-thresholds.json` | the coverage ratchet |
| `browser-smoke.mjs` | the built page driven in headless Chrome |
| `trust-store.json` | the local issuer registry shipped with the page |
| `sample/` | a real bundle signed by the demo issuer, plus its raw request log |
| `vendor/jsQR.js` | the camera fallback decoder (Apache-2.0, see `jsQR.LICENSE`) |
| `THREAT_MODEL.md` | assets, trust boundaries, attack vectors T1–T10, residual risks |
| `ROADMAP.md` | what was delivered and what remains |
| `BENCHMARK.md` | the generated full-benchmark report (one row per comparison) |

The verifier engine is **not** duplicated here: `build.mjs` inlines
`web/verifier/vpmp.mjs` verbatim, the same module covered by
`web/verifier/vpmp.test.mjs` and by the Go⇄JS parity script.

## Build and test

```sh
node --test web/trust-portal/portal.test.mjs   # smoke tests
node web/trust-portal/build.mjs                # regenerate docs/verify/index.html
node web/trust-portal/build.mjs --check        # fail if the page is stale
make verifier                                 # both verifiers + parity
bash scripts/verify-scale.sh                   # signed 1k/10k/100k bundles, timed
node web/trust-portal/browser-smoke.mjs        # the built page in headless Chrome
node web/trust-portal/coverage.mjs             # coverage ratchet (per-file thresholds)
node scripts/ego-audit.mjs                     # user-view audit of the built page
node scripts/ego-ux-audit.mjs                  # deep UX/UI audit (tabs, inputs, layout, keys)
node scripts/a11y-audit.mjs                    # axe-core WCAG 2.0/2.1 AA, Chromium + WebKit
node scripts/cross-browser-test.mjs            # all certificate scenarios in 3 browser engines
node scripts/pwa-offline-test.mjs              # offline reload and offline verification
bash scripts/reproducible-build.sh             # two builds must hash identically
node scripts/full-benchmark.mjs --full         # every comparison, writes BENCHMARK.md
```

The scale check is the one that keeps the page usable at industrial evidence
sizes: it builds deterministic signed bundles with `web/verifier/gen-scale.go`
and prints the wall time per size. It caught the quadratic Merkle sweep that
made a 100,000-record bundle take 94.77 s (now 1.26 s); the numbers are in
`docs/BENCHMARKS.md`.

## The QR URL format (for the certificate generator)

Every issued certificate should carry:

```
https://<domain>/verify/#vpmp=<base64url_payload>
```

`<base64url_payload>` is the URL-safe base64 (no padding) of UTF-8 JSON, in one
of two shapes:

1. **A bundle container** (recommended; it carries the raw request log too):

   ```json
   { "bundle": { "format": "vpmp/v1", "...": "the signed bundle object" },
     "samples": "{\"bytes\":4096,\"latency_ns\":1200000,...}\n" }
   ```

   `bundle` may also be the bundle text as a string; `samples` may be the JSONL
   text or an array of record objects.

2. **The raw bundle JSON** itself (without the sidecar the verifier can still
   check the signature and the bundle's internal consistency).

The portal also accepts `?bundle=` instead of `#vpmp=` (same payload), and a
detached form `?digest=<sha256-hex>&sig=<ed25519-hex>&issuer=<public-key-hex>`.
The detached form proves the issuer signed that digest; because no bundle is
present it is reported as a weaker verdict and never as VERIFIED.

For a QR code there is also a compact detached form:

```
#det=<256 hex: digest(64) | signature(128) | issuer key(64)>
```

It is exactly the same three values concatenated, 261 bytes in total, so it
fits the 268-byte byte-mode capacity of a version-10 QR code (the largest the
in-repo encoders produce). That is what makes a printed QR able to carry a
*complete* Ed25519 signature: the browser decodes the image, verifies the
signature with Web Crypto and reports SIGNATURE VALID (or SIGNATURE INVALID).
The three-field form cannot fit in a version-10 code together with a real
signature, and a signed certificate or issuer statement cannot fit at all.

### Embedding the attestation in HTML and PDF certificates

The drop zone extracts the bundle from the file, in this order:

- **HTML** — preferred:
  ```html
  <script type="application/vpmp+json" id="vpmp-bundle">{...}</script>
  <script type="application/vpmp-samples+jsonl" id="vpmp-samples">…</script>
  ```
  or comment markers (payload base64url or plain JSON):
  ```html
  <!-- VPMP-BUNDLE-BEGIN --><base64url>…<!-- VPMP-BUNDLE-END -->
  <!-- VPMP-SAMPLES-BEGIN --><base64url>…<!-- VPMP-SAMPLES-END -->
  ```
  As a last resort any JSON object carrying `"format":"vpmp/v1"` is found.
- **PDF** — the same markers may appear uncompressed (metadata, annotations)
  or inside any `FlateDecode` stream: the page inflates streams with the
  browser's own `DecompressionStream` and searches them, so no PDF library is
  needed on either side. Embedding the markers as a PDF annotation or metadata
  string is enough.

## Deployment

The `sift` repository is private, and GitHub Pages on a private repository
needs a paid GitHub plan, so the generated page is published from the public
user-site repository instead:

```sh
node web/trust-portal/build.mjs
cp docs/verify/index.html ~/asadbekabdulboqiyev.github.io/verify/index.html
cp docs/verify/{sw.js,manifest.webmanifest} ~/asadbekabdulboqiyev.github.io/verify/
cd ~/asadbekabdulboqiyev.github.io && git add verify/ && git commit -m "Update the Sift Trust Portal" && git push
```

`sw.js` and `manifest.webmanifest` make the page installable: the service
worker is registered on https only, caches the shell, and a fully offline
reload still verifies certificates (asserted by `scripts/pwa-offline-test.mjs`).
The worker's cache name carries the verifier hash, so a new build replaces the
old cache on activation.

That repository serves `main` at `https://asadbekabdulboqiyev.github.io/`, so
the portal lands at `/verify/`. If the Sift repository ever moves to a plan (or
a visibility) that allows Pages, enabling Pages with `docs/` as the source
publishes the same file at `https://<domain>/sift/verify/` with no code change.
A custom domain only needs to point at the same static file.

## Trust

`trust-store.json` uses the same format as the Go verifier
(`internal/attest/trust.go`):

```json
{ "format": "sift-trust/v1",
  "issuers": [ { "key": "<64 hex>", "label": "Sift Demo Issuer", "added_at": "2026-12-01T00:00:00Z" } ] }
```

A mathematically valid signature from a key outside the registry is shown as
**VALID (UNPINNED ISSUER)** in amber, never as VERIFIED. The page can pin the
current issuer for the session only; that pin is never written to disk. To make
a pin permanent, add the key to `trust-store.json` and rebuild.

## What the demo proves

The sample bundle in `sample/` was produced by Sift's own attestation producer
(`Bundle.Sign` over two workers' Merkle commits) with fixed keys and records,
so it is a real signed artifact, not a hand-written mock. Loading it shows
**VERIFIED (PINNED TRUST)**; flipping the tamper toggle changes exactly one
byte of signed content and the verdict becomes **INVALID**, naming the failed
Ed25519 check.

## Certificate verification (ss-cert)

`certificate.mjs` is an independent JavaScript implementation of Sift's signed
audit certificate: the `ss-cert/v2/v3` canonical payload (Go struct order,
omitempty rules and HTML escaping reproduced exactly), the Ed25519 signature,
the document SHA-256, assessment consistency, envelope identity and the seal's
displayed values. `scripts/verify-cert-parity.sh` proves it agrees with
`internal/certificate`: the canonical payload is byte-identical (2,186 bytes on
the fixture), and Go and JS reach the same verdict on a genuine certificate and
five tampered ones (signature, risk score, envelope, document body, seal).

Attached **revocations** (`sift-revocation/v1`) are verified too: the
statement's Ed25519 signature over its newline-joined signed bytes, its binding
to the certificate id and canonical payload, and the requirement that the
revoking key is the certificate's own issuer key. A valid revocation overrides
the seal (**REVOKED**, red); an invalid or mismatched one is shown but never
obeyed. An attached **transparency-log bundle** is verified too: the anchor
must commit to the exact statement bytes, the RFC 6962 audit path must fold to
the signed root, the tree-head Ed25519 signature is checked, and a witness
cosignature (when present) must cover the same head and verify. The page shows
the Merkle path and states whether the log and witness keys were pinned or read
from the proof itself (trust on first use); inclusion is always checked against
the signed root.

The HTML renderer is ported too, byte-exactly for the signed page body:
`RenderHTMLMeta` reproduces Go's output character for character (CSS taken
verbatim from `html.go`, Go's `html.EscapeString` semantics, the JSON field
names), so `documentSHA(render)` equals the signed `document_sha` for every
untampered fixture. `verifyCertificate` applies Go's rule: when the stored page
differs from a fresh rendering, the re-rendered body must still hash to
`document_sha`. A findings-reordered certificate is rejected by both verifiers
for the same reason, and `scripts/fuzz-cert-render.mjs` compares 150 random
certificates per seed against the Go renderer.

The seal's verification QR is encoded here too, as a faithful port of
`internal/sealqr` (all eight masks with Go's lost-point scoring, format and
version bits, RS block interleaving and data placement). It is not taken on
faith: `scripts/qr-matrix-compare.mjs` compares every module matrix against
the Go encoder on random payloads and then rasterizes each code and decodes it
back with jsQR, so the printed QR is proven scannable. The comparison caught a
real bug (the format bits used the RS table column instead of the EC level).

## Issuer statements, chains and trust policy

`issuer.mjs` is an independent implementation of `sift-issuer/v1`: the exact
newline-joined signed bytes, the Ed25519 signature, the `Validate` consistency
rules, and `KeyUsableAt` (active keys inside their window, superseded keys only
before the statement that retired them, compromised keys never). Chains are
verified append-only: consecutive sequences, each statement linked to its
predecessor's canonical digest, each signed by a key the predecessor had
usable, and key status moving only forward.

The trust policy is ported with Go⇄JS parity from `internal/issuer` and
`internal/attest`:

- `Trusted` and `PinTrust` (with rollback and fork refusal, lineage replacement
  and the superseded-key retirement window);
- `sift-trust/v1` entries keep the statement-derived fields (status, window,
  lineage, sequence, statement), so a pinned key is never silently downgraded
  to an eternal hand pin;
- `LookupAt` fails closed: a compromised key is never accepted, a malformed
  window is a refusal, and a superseded key expires exclusively at its
  retirement second (certificate timestamps are coarser than rotations).

One deliberate difference is documented and tested: Go's `Trusted` returns
true when *no* pin is configured (callers read that as "self-consistent only").
The UI uses `pinDecision`, which requires a real pin, so a valid chain is shown
as `VALID CHAIN · UNPINNED ISSUER CHAIN` until statement 0 is pinned. The chain
verdict and the identity pin are displayed separately.

`translog.mjs` mirrors `internal/translog` and the `trustkernel` RFC 6962
primitives: leaf/node/root hashing, inclusion and consistency proof
verification, tree-head and witness-cosignature signed bytes, and bundle
verification. The VPMP Merkle tree is a different construction (its leaf hash
binds the index), so it is not reused. `scripts/verify-cert-parity.sh` checks a
real log with genuine issuer and revocation bundles, wrong leaf, wrong root,
truncated path, bad head signature, bad witness and consistency proofs; Go and
JS agree on every case.

## Security posture

- **No network access.** The page has no `fetch`/XHR calls and loads no remote
  code or fonts; everything is inlined at build time.
- **Untrusted content never becomes markup.** Bundle content is rendered with
  `textContent`; the only `innerHTML` sink is the verdict seal, built from a
  fixed glyph table.
- **Bounded work on hostile input.** Files are capped at 64 MiB, PDF streams
  are inflated under a byte and stream budget so a decompression bomb stops
  early, the JSON scanner is bounded, and `verifyBundle`'s own sample and size
  limits apply.
- **Trust is never inferred.** A valid signature from a key outside the
  registry is amber `VALID (UNPINNED)`, never green; only exact key equality
  with a registry entry yields `VERIFIED`.
- **Content Security Policy.** The page ships a CSP meta tag (`default-src
  'self'`, `connect-src 'none'`, no remote origins) and
  `Referrer-Policy: no-referrer`. The full threat model is in
  `THREAT_MODEL.md`.
- **Accessibility.** `scripts/a11y-audit.mjs` runs axe-core (WCAG 2.0/2.1 AA
  and best practice) in Chromium and WebKit with zero violations, and the
  interface is keyboard-navigable (roving tabs, a skip link, visible focus).

## Benchmark against the reference implementations

`node scripts/full-benchmark.mjs --full` runs every differential comparison and
gate and writes `BENCHMARK.md`: JSON encoding against Go's `encoding/json`
(68k values), the HTML renderer against `internal/certificate`, QR matrices
against `internal/sealqr`, timestamp/duration parsing against Go's `time`,
RFC 6962 property tests against an in-test reference, Ed25519 edge cases
(malleated S + L, zero key), Go↔JS verdict parity, the Go certificate tests,
the reproducible build, three browser engines, axe-core and the PWA offline
test. Each row is a real run, and several of them found and fixed real
divergences rather than confirming what was already believed.

## Honesty limits

A valid bundle proves the numbers are the measured ones and that nothing
changed after signing. It does not prove the system under test is fast, that the
load profile matches production, or that the issuer is who it claims to be
unless its key is pinned in your trust registry. `vpmp/v1` has no witness
cosignature field, so the portal reports witness status as N/A instead of
inventing one.

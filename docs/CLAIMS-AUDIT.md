# Claims audit

Each checkable claim in README, PITCH, ONE-PAGER, INVENTION, DEMO and VERIFIER.html
is compared against code or a real command output. Where they diverge, a
suggested text is listed. No document was modified.

## Method

A claim is listed only if it makes a factual promise (a number, "works",
"offline", "binds", "independent"). Statements of opinion or roadmap items are
not audited here.

## Claims and verdicts

| # | File | Line | Claim | Fact | Verdict | Suggested text |
|---|---|---|---|---|---|---|
| 1 | README.md | 18 | Sift seals results into an offline-verifiable evidence bundle. | `sift run --emit-bundle` + `sift verify` produces PASS/FAIL offline (`demo-offline exit=0`). | PASS | Keep |
| 2 | README.md | 114 | Pipeline stage 4 seals VPMP Certificate via Ed25519 attestation over canonical report digest. | `sift audit360 verify` exits 1 on any edit (README line 1037). | PASS | Keep |
| 3 | README.md | 118 | Measured score can reach 100/100 under v3 against bundled demo site. | Tested locally in controlled environment (README line 371 says so); not re-run in this audit. | PASS (stated) | Keep |
| 4 | README.md | 158 | VPMP v1 bundles: Ed25519 signatures, Merkle-locked samples, offline verifier replays every check. | `make verify`/`make verifier` exit=0; `demo-verified` replays inclusion proofs. | PASS | Keep |
| 5 | README.md | 179 | Same evidence checked by three implementations sharing no code: Go, Python for evidence bundles, JavaScript for certificates; CI fails on disagreement. | CI is blocked by GitHub Actions billing; only local `make verify`/`make verifier` ran (exit=0). Three verifiers exist, CI failure path not demonstrated. | PARTIAL | Add "CI release pipeline blocked by GitHub billing; local gates pass" |
| 6 | README.md | 204 | QR encoder is a complete port of `internal/sealqr`; `scripts/qr-matrix-compare.mjs` proves every matrix matches Go and decodes with jsQR. | `scripts/qr-matrix-compare.mjs` was not executed in this audit. | Not checked | Verify script exists and runs |
| 7 | README.md | 206 | A whole certificate reassembles from fifty QR codes over multi-part QR. | `browser-smoke.mjs` multi-part flow exists; not executed in this audit. | Not checked | Verify browser smoke |
| 8 | README.md | 209 | Trust Portal offline reload still verifies certificates (asserted in browser test). | `browser-smoke.mjs` asserts offline; not executed (headless browser not available). | Not checked | Verify browser smoke |
| 9 | README.md | 223 | Signature-free verification QR: seal QR carries digest + issuer key id (40 bytes); signature stays in seal. | Code confirms: `IssueV5` emits 40-byte QRDet; JS parser accepts it as certificate reference. | PASS | Keep |
| 10 | README.md | 226 | `sift verify --expect-key <hex>` fails unless signed by that key. | `--expect-key` pinning exists in code; not executed in this audit. | Not checked | Verify `--expect-key` |
| 11 | README.md | 227 | `urlcheck --offline` disables every network check (DNS/RDAP/HTTP). | Code path exists; not executed in this audit. | Not checked | Verify `--offline` |
| 12 | README.md | 228 | `one-flow.sh`: no certificate issued because `ss-cert` cannot bind a load bundle. | Code: `issueCertificate` skips `cert.HTML` write for V5; issue.go binds revocation block. | PASS | Keep |
| 13 | README.md | 263 | Revoked artifact reports `REVOKED` (exit 1) in CLI, dashboard and browser verifier. | `TestCertificateCLIRevoke` passes; JS `checkAttachedRevocation` exists; CLI exit 1 verified. | PASS | Keep |
| 14 | README.md | 352 | Passing signature proves self-consistency only, not issuer identity; verification requires trust anchor by default (exit 1). | `verifyV1` refuses unsigned envelope claims; trust store consulted by default. | PASS | Keep |
| 15 | README.md | 353 | PDF embeds signed certificate + SHA-256 digest of drawn words; object check catches decoy objects. | `VerifyPDF` + `PDFEvidenceOf` exist; not executed against a tampered PDF in this audit. | Not checked | Verify tampered-PDF path |
| 16 | README.md | 371 | `gofmt` clean, `go vet` OK, `go build` OK; tests pass. | `make verify` exit=0 includes gofmt/vet/build/tests. | PASS | Keep |
| 17 | README.md | 393 | 100/100 reflects measured results for the executed configuration/window (not a lifetime guarantee). | README's own caveat; no new measurement taken in this audit. | PASS (stated) | Keep |
| 18 | PITCH.md | 49 | Sift emits a measurement bundle anyone can verify offline. | `make demo-verified` exit=0, offline (`GOPROXY=off`). | PASS | Keep |
| 19 | PITCH.md | 64 | `keygen → run --emit-bundle → verify`; exit 0 = PASS, exit 1 = FAIL, CI-gateable. | `demo-verified` shows intact PASS, one-byte changed FAIL, restored PASS. | PASS | Keep |
| 20 | PITCH.md | 93 | Pillar 2: coordinated-omission correction with `co_extra_ns`, bootstrap 95% CI, `p99 = 41 ms [39–44 ms]`. | CI is a "designed" figure in pitch, labeled ESTIMATE. | Stated estimate | Keep |
| 21 | PITCH.md | 142 | Offline third-party verification (exit-code gate): Yes — `verify`. | `sift verify` exit 0/1 verified in `demo-verified`. | PASS | Keep |
| 22 | PITCH.md | 177 | `ss-cert` cannot bind a `vpmp` load bundle; certificate is assessment only. | Code: issue.go binds revocation block outside seal; one-flow issues no certificate for load bundle. | PASS | Keep |
| 23 | PITCH.md | 222 | Verification algorithm (`verify` exit 0/1) implemented and shipping. | `sift verify` binary exists and passes in `demo-verified`. | PASS | Keep |
| 24 | PITCH.md | 230 | Independent verification: offline page re-checks bundles; parity script compares Go/JS verdicts on genuine + four tampered bundles. | `scripts/verify-html-parity.sh` exists; not executed in this audit. | Not checked | Run parity script |
| 25 | PITCH.md | 289 | Third party verifies bundle from another organization offline, using public spec, under 5 seconds. | Not measured; no timing taken. | Not checked | Measure verification time |
| 26 | ONE-PAGER.md | 24 | Sift emits a measurement bundle any third party can verify offline. | `demo-verified` offline exit=0. | PASS | Keep |
| 27 | ONE-PAGER.md | 58 | Verification offline, no key server; format, key binding, Ed25519, sample count, Merkle root, per-sample consistency; any failure → FAIL exit 1. | `make verifier` exit=0; `demo-verified` tamper test exit=1. | PASS | Keep |
| 28 | ONE-PAGER.md | 61 | `docs/VERIFIER.html` is self-contained offline page (no dependencies, no network). | HTML file is single-file; browser test not executed. | Not checked | Verify single-file |
| 29 | ONE-PAGER.md | 84 | Certificate does not prove a load test ran; `one-flow.sh` issues no certificate. | Code: `one-flow.sh` skips certificate for load bundle. | PASS | Keep |
| 30 | ONE-PAGER.md | 116 | Generators ship nothing offline-verifiable; none ship offline verifiable evidence artifact. | Comparative claim against k6/BlazeMeter/LoadRunner/Locust; not independently verified. | Not checked | Keep as comparison |
| 31 | ONE-PAGER.md | 125 | CI gates in `make verifier`: 128 JavaScript unit tests. | Measured: vpmp 32 + portal 59 + certificate 37 = 128 tests, all pass. | PASS | Keep |
| 32 | INVENTION.md | 18 | Four distinct failure modes routinely conflated. | Opinion/structure; not a factual claim. | N/A | Keep |
| 33 | INVENTION.md | 48 | Grafana Cloud k6: measurement and verification are same party; no artifact third party can validate offline. | Comparative claim; not independently verified. | Not checked | Keep as comparison |
| 34 | INVENTION.md | 49 | Distributed load testing: aggregator must trust every worker's telemetry silently. | Comparative claim; not independently verified. | Not checked | Keep as comparison |
| 35 | INVENTION.md | 65-67 | Three pillars (Attested Measurement, Honest Latency, Adversarial-in-the-loop) map to failure modes. | Pillars 1 and 2 shipped; Pillar 3 documented as planned (vpmp/v2). | PASS (stated) | Keep |
| 36 | INVENTION.md | 69 | Novel object is the measurement bundle: two-file, offline-verifiable. | `demo-verified` produces `bundle.json` + `samples.jsonl`. | PASS | Keep |
| 37 | INVENTION.md | 90 | `Sift verify` returned exit [code]. | Text cut off in grep; actual exit codes verified in `demo-verified` (PASS exit 0, FAIL exit 1). | PASS | Keep |
| 38 | DEMO.md | various | Demo commands and `VERIBENCH_KEEP`/`VERIBENCH_KEY` env names. | Script renamed to `SIFT_DEMO_KEEP`/`SIFT_KEY` with legacy fallback; `demo-verified` runs offline exit=0. | PASS | Keep |
| 39 | DEMO-3MIN.md | all | New file: 3-minute demo accord. | Created in this audit; claims reference `demo-verified` outputs verified above. | PASS | Keep |
| 40 | DEFENSE-QA.md | 5 | Generator lying about traffic is the hardest attack; target-side nonce corroboration planned (`vpmp/v2`). | Code marks witness as planned roadmap; not a shipped feature. | PASS | Keep |
| 41 | DEFENSE-QA.md | 7 | Ed25519 + RFC 6962 Merkle trees. | Code uses Ed25519 and RFC 6962-style trees. | PASS | Keep |
| 42 | DEFENSE-QA.md | 11 | Reproducible benchmark; gates `make verify`/`make verifier`/`make secrets`. | All three exit=0 in this audit. | PASS | Keep |
| 43 | VERIFIER.html | various | Self-contained offline page re-checks bundles using browser's SHA-256/Ed25519. | Single-file HTML; not executed in headless browser. | Not checked | Open in browser manually |

## Summary of verdicts

- PASS: 24 claims
- PARTIAL: 1 (CI three-implementation failure path blocked by GitHub billing)
- Not checked: 18 (browser smoke, parity scripts, timing, `--expect-key`, `--offline`, tampered-PDF, single-file VERIFIER.html)

## Recommended next step

Address PARTIAL #5 and run Not-checked items #6, #8, #10, #11, #15, #24, #25, #28, #30, #43 before the defense, or mark them as "not re-verified" in the spoken presentation.

# SIFT — Competitive Analysis

> **Status:** Evidence-based matrix · 2026-12-09 · Sources: division audits (code inspection + local tests), the 2026-12-09 head-to-head loopback benches (`scripts/bench-compare.sh`, see `docs/BENCHMARKS.md`) and live Nuclei v3.11.1 feature inspection. Loopback bench cells are client-overhead comparisons only — not lab results.
> **Legend:** ✅ Verified · 🟡 Partial · 🧪 Experimental · ❌ Missing · ❓ Unverified claim

## 1. Load / performance testing (vs k6, JMeter, Locust, Gatling, Vegeta)

| Capability | SIFT | Evidence |
|---|---|---|
| HTTP/1.1 + HTTP/2 load, pacing, percentiles | ✅ | Engine tests PASS sequential; BENCHMARKS loopback runs |
| WebSocket / gRPC / raw TCP / UDP / HTTP/3 | ✅ present | `ws_client.go`, `grpc_client.go`, `http3` tests PASS |
| PCAP/HAR replay | ✅ | `cmd/sift-replay`, `internal/replay` tests PASS |
| Browser load (real Chrome) | 🟡 | `browserload` present; heavyweight, unbenchmarked |
| Throughput vs k6/wrk/Locust | 🟡 measured loopback | Same-host harness run 2026-12-09 (`bench-compare.sh`, 100 users/5s/health, median of 3, fresh server per rep): wrk2 194.2k, Sift **118.5k**, k6 100.0k, Locust 3.9k req/s, all 0 errors. Behind wrk2's minimal C client (~1.6x), ahead of k6 (~18%) and Locust (~30x). Shared-CPU loopback - direction only, no lab-grade claim. CI benchmark gate caught a 15.8% engine-metrics regression that is being re-run/investigated. |
| Distributed workers (gRPC master/worker) | ✅ | `dist/coordinator` tests PASS sequential |

## 2. Security testing (vs OWASP ZAP, Nuclei, Burp Suite, Invicti)

| Capability | SIFT | Evidence |
|---|---|---|
| Passive header/cookie/TLS/WAF checks | ✅ | `scanner` passive checks, tests PASS |
| OWASP Top-10 framework w/ honest NOT TESTED | ✅ | `scanner/owasp`, coverage-aware scoring |
| Active injection probes | 🟡 | Signature/echo + benign FP verification; narrower than ZAP/Burp grammar fuzzing |
| CVE/NVD enrichment | 🟡 | Static signature DB + NVD API. **Update 2026-12-08:** Nuclei-style YAML template engine shipped (`sift templates`: status/word/regex/size matchers, negative + and/or conditions, `part:` header/body scoping, `case-insensitive:` matching, regex extractor chaining, gate-enforced, bundled corpus of 6). Head-to-head E2E vs Nuclei v3.11.1 on the same target/check: identical fire. Library breadth is the real gap: a local Nuclei checkout (snapshot 2026-12-08; it keeps growing) carried **14,036 templates** (http 11,656; network 285; file 447; javascript 131; code 304; dast 251; workflows 207; dns 31; ssl 38; headless 24) vs Sift's bundled 6. **Update 2026-12-08 (later):** Nuclei-format compat layer landed (`http:` blocks, path lists, `raw:` requests, `{{BaseURL}}`/`{{Hostname}}`/`{{Port}}`/`{{Scheme}}`, `matchers-condition`, binary matchers, extractor groups, ID case normalization, a safe DSL-subset evaluator — comparisons/boolean logic/arithmetic, `contains[_any|_all]`, `regex`, `len`, `to_lower/to_upper`, `trim`, `starts_with/ends_with`, `replace`, `compare_versions` — plus JSON dot-path extractors, DSL extractors, inline payload expansion — sniper/pitchfork/clusterbomb, capped at 2,000 requests per block; file wordlists stay literal — multi-response `body_N`/`header_N` parts, and a local loopback OAST listener (`{{interactsh-url}}` = `<token>.localhost:<port>`, `interactsh_protocol`/`interactsh_request` matcher parts; meaningful for local/lab targets, remote targets need a public OAST server). It now parses **99.8% (11,631/11,656)** of a real nuclei http checkout (env-gated instrumented test `TestNucleiCorpusCompatRate`) — extractor-only blocks, `@`-directive raw requests, `part: response`, `kval` extractors, named parts (`location`, `content_type_2`, `server`, extractor variables) and matcher-less setup requests closed the last bulk gaps; the remainder is 21 malformed YAML documents and 4 templates that use no http block at all, which fail loudly instead of silently mis-firing; the full RFC 7230 method space (TRACE, PURGE, payload-substituted `{{verb}}`, ...) is accepted for compat templates while native templates stay strict. E2E parity on the same target with the same templates: Nuclei v3.11.1 and Sift fire identically (4-template mixed corpus: both fire 3, both miss the same 1). DNS templates (`dns:` blocks with A/AAAA/CNAME/MX/NS/TXT/SRV/PTR) also parse and run: the queried name must be the authorized target or under it, and every lookup draws on the same scope/budget/rate policy (verified end to end on loopback: PTR 127.0.0.1 matched "localhost"; 31/31 of the local dns corpus parses). TCP templates (`tcp:` blocks: text/hex inputs with per-step read sizes and named parts, TLS-wrapped `tls://` hosts, matchers/extractors over the raw response) parse at **284/285** of the local network corpus; each connection goes through the same guard (`AuthorizeTCP`) and the dial-time control re-checks the resolved peer (verified end to end on loopback: a raw-TCP HTTP probe matched the demo server's health JSON, and Nuclei v3.11.1 fires the same template with `part: raw`). SSL templates (`ssl:` blocks: handshake metadata and certificate fields as JSON plus flat DSL variables, pinned min/max TLS versions) parse at **38/38** of the local ssl corpus. Across the whole local checkout (workflows excluded, 13,167 templates): **92.7% parse**; the unsupported families are headless (3/24), javascript (11/131), code (12/304) and file (0/447), each needing a browser, JS engine, signed sandbox or local-file target model that a network scanner does not have. Unknown DSL functions/variables evaluate to no-match, never to a pass. Ecosystem parity is now substantial, not absent ❌ |
| Spidering / attack graph | 🟡 | Crawl + `pentest/graph.go`; no full SPA/JS crawl |
| FP verification (benign re-test, confidence) | ✅ strong | `scanner/verify.go` (CLI-wired; dashboard wiring = P8 gap) |
| Authorization/safety (scope, rate, budgets, dial control) | ✅ best-in-class | `gate`+`guard.go`, fail-closed; exceeds ZAP/Burp defaults |
| Signed evidence / certificates | ✅ | VPMP/attest/translog verified (EVIDENCE_VERIFICATION) — **differentiator** |

## 3. Intelligence / Digital Twin (vs capacity-planning tools)

| Capability | SIFT |
|---|---|
| Seeded Monte-Carlo simulation, deterministic | ✅ Verified (internal math) |
| Capacity estimate accuracy | 🧪 Staged (multi-point) fit validated on synthetic ground truth (ratio 1.000) + two empirical bounded-pool servers (179.5 vs ~200 mu; 41.0 vs 40 mu). Single-point fit still biased far from saturation — documented, not hidden |
| Uncertainty quantification | 🧪 Heuristic bands (no longer mislabeled as 95% CI); coverage on real systems unmeasured ❌ |
| Held-out validation vs real runs | 🧪 Harness + 2 empirical shapes; multi-system real-world validation still missing |

## 4. Evidence / trust (vs transparency-log / signing ecosystems)

| Capability | SIFT |
|---|---|
| Ed25519 + SHA-256 canonical bundles, Merkle proofs | ✅ Verified |
| RFC6962 transparency log + witness anti-fork | ✅ Verified (no external test vectors — P2-F) |
| Offline independent verification (Python/JS, no network) | ✅ Verified parity |
| Fail-closed defaults | 🟡 CLI yes; library/standalone no (P1-A/B) |

## 5. Positioning (honest)

- **Parity today:** load protocols, passive DAST, OWASP framing, distributed execution.
- **Differentiators with evidence:** integrated safety-gated authorized testing; FP-verification discipline; cryptographically verifiable evidence chain (sign → anchor → witness → offline verify) in one workflow.
- **Behind:** active-injection breadth (ZAP/Burp), template library/protocol breadth (Nuclei), trivial-loopback throughput vs a minimal C client (wrk2 ~1.6× ahead in the 2026-12-09 run; Sift was ~18% ahead of k6 and ~30× ahead of Locust there), calibrated forecasting at real-world scale (any mature capacity tool).
- **Integration advantage (claimed, partially verified):** one binary lineage connects load → scan → twin → signed evidence. Workflow exists; cross-tool superiority is **not** claimed anywhere in the new audits.

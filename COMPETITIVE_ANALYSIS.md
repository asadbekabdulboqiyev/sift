# SIFT — Competitive Analysis

> **Status:** Evidence-based matrix · 2026-12-08 · Sources: division audits (code inspection + local tests). No competitor was benchmarked head-to-head this session — every such cell is **Unverified** by design.
> **Legend:** ✅ Verified · 🟡 Partial · 🧪 Experimental · ❌ Missing · ❓ Unverified claim

## 1. Load / performance testing (vs k6, JMeter, Locust, Gatling, Vegeta)

| Capability | SIFT | Evidence |
|---|---|---|
| HTTP/1.1 + HTTP/2 load, pacing, percentiles | ✅ | Engine tests PASS sequential; BENCHMARKS loopback runs |
| WebSocket / gRPC / raw TCP / UDP / HTTP/3 | ✅ present | `ws_client.go`, `grpc_client.go`, `http3` tests PASS |
| PCAP/HAR replay | ✅ | `cmd/sift-replay`, `internal/replay` tests PASS |
| Browser load (real Chrome) | 🟡 | `browserload` present; heavyweight, unbenchmarked |
| Throughput vs k6/Gatling/etc. | ❓ | `bench-compare.sh` flawed (PERFORMANCE_AUDIT §3); **no claim made** |
| Distributed workers (gRPC master/worker) | ✅ | `dist/coordinator` tests PASS sequential |

## 2. Security testing (vs OWASP ZAP, Nuclei, Burp Suite, Invicti)

| Capability | SIFT | Evidence |
|---|---|---|
| Passive header/cookie/TLS/WAF checks | ✅ | `scanner` passive checks, tests PASS |
| OWASP Top-10 framework w/ honest NOT TESTED | ✅ | `scanner/owasp`, coverage-aware scoring |
| Active injection probes | 🟡 | Signature/echo + benign FP verification; narrower than ZAP/Burp grammar fuzzing |
| CVE/NVD enrichment | 🟡 | Static signature DB + NVD API. **Update 2026-12-08:** Nuclei-style YAML template engine shipped (`sift templates`: status/word/regex matchers, negative + and/or conditions, gate-enforced) — operator templates now cover checks the static DB lacks. Still behind Nuclei's template library breadth and version-range resolver ❌ |
| Spidering / attack graph | 🟡 | Crawl + `pentest/graph.go`; no full SPA/JS crawl |
| FP verification (benign re-test, confidence) | ✅ strong | `scanner/verify.go` (CLI-wired; dashboard wiring = P8 gap) |
| Authorization/safety (scope, rate, budgets, dial control) | ✅ best-in-class | `gate`+`guard.go`, fail-closed; exceeds ZAP/Burp defaults |
| Signed evidence / certificates | ✅ | VPMP/attest/translog verified (EVIDENCE_VERIFICATION) — **differentiator** |

## 3. Intelligence / Digital Twin (vs capacity-planning tools)

| Capability | SIFT |
|---|---|
| Seeded Monte-Carlo simulation, deterministic | ✅ Verified (internal math) |
| Capacity estimate accuracy | 🧪 Experimental — single-point heuristic; twin vs breaking disagree >10× |
| Uncertainty quantification | 🧪 Heuristic bands; mislabeled "95%"; coverage unmeasured ❌ |
| Held-out validation vs real runs | ❌ Missing dataset/harness (plan in DIGITAL_TWIN_VALIDATION) |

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
- **Behind:** active-injection breadth (ZAP/Burp), template CVE coverage (Nuclei), benchmark-proven throughput (k6/Gatling), calibrated forecasting (any mature capacity tool).
- **Integration advantage (claimed, partially verified):** one binary lineage connects load → scan → twin → signed evidence. Workflow exists; cross-tool superiority is **not** claimed anywhere in the new audits.

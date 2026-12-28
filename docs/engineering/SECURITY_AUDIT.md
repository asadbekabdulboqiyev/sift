# SIFT — Security Audit

> **Status:** Verified audit (Agent 3, read-only) · 2026-12-08
> **Baseline:** `go vet ./internal/scanner/...` clean · `go test ./internal/scanner/...` **all PASS**
> **Scope:** `scanner/*`, `pentest`, `authz`, `gate`, `rbac`, `secrets`, `urlcheck`, dashboard surfaces. No external system probed.

## Executive summary

Egress safety layer is genuinely strong (`gate`, `guard.go`, intrusive budget, scope allowlist, SSRF/DNS-rebinding dial controls — fail-closed). Material problems concentrate in **scoring semantics (P1)** and **`urlcheck` blind SSRF (P2)**.

## P1 🔴 — `Risk 0/100 · Grade F · HIGH RISK` exact root cause

Three fields from three inputs, never reconciled:

1. **Coverage** (`dashboard/pentest.go:291-297`): PASS=100, tested-not-passed=50, NOT TESTED=0 per category. 5 FAIL/10 → 50.
2. **Factor** (`pentest.go:324-333`, `report/scoring.go:29-38`): `penalty = 25·crit+15·high+8·med+3·low` capped at 100; `factor = 100−penalty`. **7 HIGH → 105 → cap 100 → factor 0.**
3. **Score** (`pentest.go:333`): `coverage*factor/100` with **integer division** → `50*0/100 = 0`. Any product <100 truncates to 0.
4. **Divergence** (`report/scoring.go`): `GradeForScore(0)→F` (keys on score, `:51-65`) vs `VerdictFor(0,7…)→HIGH RISK` (keys on severity, `:73-86`, deliberate per `:70-72`). CLI prints all three (`cmd_pentest_print.go:472-482`).

CLI path has same F+HIGH via `score=100−penalty` (no coverage multiplier) — proves shared ladder/verdict semantics defect. No test asserts grade↔verdict coherence.

**Fix:** float/round + nonzero floor when `tested>0` (or severity-response curve); make grade/verdict mutually consistent or add `CoverageLimited` qualifier rendering; add coherence regression test.

## P2 🔴 — `urlcheck` blind SSRF (`urlcheck/check.go:476-640`)

Server-side GET to any user URL incl. `169.254.169.254`/private ranges; redirects ≤5 hops (`:461-474`); private-IP detection (`:862`) only **scores after the fact** (`:595`), never blocks. Response leaks private-IP oracle. Partial mitigations: non-loopback-no-auth FATAL (`dash_mode.go:230-256`), sameOrigin, 16KB cap. **Fix:** pre-dial resolve+reject private/loopback/link-local/metadata, `DialControl` like scanner gate, re-validate per redirect.

## P3/P4 🟠 — Confusable scales + truncation

Two inverted 0–100 scales both printed "Risk …/100 (Grade …)": `scanner.CVEReport.RiskScore` higher=worse (`cve.go:33-41`, grade `:440-457`) vs `report` higher=better. JSON keys differ (`cve_risk_score` vs `risk_score`, `core/types.go:15-19`); console text doesn't. Rename CVE metric to "CVE Burden". Integer truncation (`pentest.go:333`) fixed with P1.

## P5–P9 🟡 Low/Info

| # | Finding | Evidence | Fix |
|---|---|---|---|
| P5 | `PermissionSet.Check` ignores `Resource` → cross-resource grant (latent, no prod caller populates set) | `authz/policy.go:195-199` | Compare `Resource=="*"`/equal before multi-tenant ships |
| P6 | Raw URL (may carry `user:pass@`/tokens) persisted to JSONL history (0600 OK) | `insights_urlcheck.go:48,70-73` | Redact userinfo+sensitive query keys |
| P7 | `SIFT_ALLOW` rules `Approver:"environment"` not in argv audit trail | `authz/policy.go:492-509` | Log injected patterns at startup |
| P8 | FP `Verify/Annotate` wired CLI-only, not dashboard pentest | `cmd_pentest_report.go:426,457` | Wire into dashboard or label unverified |
| P9 | NVD enrichment no `DialControl` (fixed host, low risk) | `scanner/nvd.go` | Belt-and-suspenders dial control |

## Capability vs ZAP / Nuclei / Burp (verified-only)

| Capability | SIFT |
|---|---|
| Passive header/cookie/TLS checks | ✅ Verified |
| Active injection (A03 SQLi/XSS) | 🟡 Partial (signature/echo + benign verification) |
| OWASP Top-10 framework + honest NOT TESTED | ✅ Verified |
| Auth/session scanning | ✅ Verified |
| CVE/tech fingerprinting | 🟡 Partial (static DB + NVD; no Nuclei-style templates/range resolver) |
| Template engine | ❌ Missing |
| Spidering/attack graph | 🟡 Partial (crawl+graph; no full SPA crawl) |
| FP verification (benign re-test) | ✅ Verified, strong |
| Safety controls (scope/rate/budget/dry-run) | ✅ Verified, exceeds ZAP/Burp defaults |
| Signed reporting/certificates | ✅ Verified |

**Verdict:** wins on safety + FP discipline; par on passive/auth; behind on active breadth (ZAP/Burp) and template CVE coverage (Nuclei). P1/P2 are semantics/SSRF, not detector quality.

## Fix priority

1. `pentestScore` float/floor + grade↔verdict coherence + regression test (`pentest.go:324-333`, `scoring.go:51-86`) 2. urlcheck SSRF block (`check.go:476-640`) 3. No bare-F + HIGH pairing; coverage-limited qualifier 4. CVE burden rename 5. PermissionSet resource check 6. URL history redaction 7. SIFT_ALLOW startup log 8. Wire verifier into dashboard.

## Evidence

`go vet` exit 0 · `go test ./internal/scanner/...` all PASS (11 pkgs) · no secrets logged/committed · `.env*` git-ignored.

## Resolution update — Phase B (2026-12-08, verified)

- **P2 SSRF fixed:** `urlcheck` now dials through `ssrfSafeDialContext` — resolved addresses are checked at dial time (rebinding-safe; every redirect hop covered), refusing loopback/private/link-local (incl. `169.254.169.254`)/CGNAT/unspecified. Tests: `TestSSRFGuardBlocksLoopbackBeforeDial` (target sees 0 requests), metadata + localhost-name refusals; full `urlcheck` suite PASS (56s, loopback fixtures via test-only opt-in). Remaining: P6 URL-history redaction still open.
- **P1/P4 fixed:** rounding (parity-preserving) plus a tested-evidence floor — a run that tested anything never scores literal 0 (reserved for "nothing tested"), centralized in `report.ScoreForFindings` and applied identically in CLI, dashboard and scanner paths; user-facing label renamed `Risk Score` → `Security score` (JSON `risk_score` unchanged). Exhaustive coherence test (`score_coherence_test.go`) pins the contract, including the deliberate severity-keyed verdict ladder (a lone critical alarms at any grade — hiding it behind the score band would be worse). Known remaining divergence, documented not hidden: scanner weights (20/12/5/2/1) still differ from `report.FindingPenalty` (25/15/8/3/0); unification is a separate product decision. **Update:** weights unified 2026-12-08 — `vuln_scanner` now scores via `report.ScoreForFindings` (info findings no longer deduct); scanner/cmd-sift/sift-scan suites pass unchanged.
- **P5 fixed:** `PermissionSet.Check` now matches all three dimensions (operation, resource exact-or-`*`, org with global-empty semantics) — the wildcard loop previously ignored the requested resource. Tests: `policy_permission_test.go` (cross-resource/org/operation denials, wildcard+global grants).
- **P6 fixed:** URL-check history persists `redactURLForHistory(raw)` — userinfo stripped, sensitive query values (`token`, `api_key`, `secret`, …) replaced with `REDACTED`, fragment dropped, unparseable input replaced wholesale. Note: the browser UI also keeps a localStorage history (user's own browser; server JSONL was the audit finding).
- **P7 fixed:** `AddEnvRules` logs every injected `SIFT_ALLOW` rule at Info level (pattern, approver, source, expiry) — centrally, covering all three call sites (gate, dashboard OWASP, sift-scan). Test captures slog output and pins the record.
- **P3 fixed:** CVE text report now labels the number `CVE burden: N/100 (Grade: X; higher is worse)` instead of `Risk:`, removing the same-label/opposite-meaning collision with the pentest score. JSON keys were already distinct and are unchanged.
- **P8 fixed (scoped):** dashboard pentest now re-verifies passive/intrusive findings through a dial-controlled `scanner.Verifier` (mirroring CLI deep scan): titles carry `[VERIFIED]`/`[PROBABLE]`/`[UNVERIFIED]` badges, evidence gains the verification note, and `pentestToVuln` prefers the verifier verdict over the scanner's prefix confidence. Dry runs skip verification (nothing is sent). OWASP-category rows remain unannotated by design (checker strings, not `Vulnerability` values). Integration test runs a real local scan and asserts every scanner finding is badged.

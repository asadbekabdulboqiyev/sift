# Case Studies (Reproducible, Local)

These case studies are reproducible on a developer machine. They use local targets only (no unauthorized external scanning).

## Case Study 1 — 10-second offline demo (load + scan + signed evidence)

**Goal:** prove the core Sift loop works end-to-end with zero internet.

```bash
sift demo --out demo-cert.json
sift verify demo-cert.json
```

**Observed (example):**
- Local ephemeral target started on `127.0.0.1`
- 3s load test completed (requests, p95, RPS reported)
- Security checks reported:
  - Missing security headers (MEDIUM)
  - Potential BOLA/IDOR object access pattern (HIGH) on demo endpoint
- `ss-cert` sealed and verified as `VALID / SIGNATURE VALID`

**Why this matters:** developers get a fast, local proof of value before wiring CI.

## Case Study 2 — Regression gate with `sift diff`

**Goal:** compare two evidence artifacts and fail CI on regressions.

```bash
sift demo --out baseline.json
sift demo --out current.json
sift diff baseline.json current.json --fail-on-regression
```

**Expected behavior:** if findings/risk/regression conditions are unchanged, diff reports no regression.

**Improvement (v1.0.2+):** localhost ephemeral-port URL differences are normalized for finding comparison, so identical local demo findings are not reported as fake `new/fixed` just because the port changed.

## Case Study 3 — Local scan with actionable remediation

**Goal:** run a quick local security scan and get fix guidance.

```bash
python3 -m http.server 18080 --bind 127.0.0.1
sift scan --target http://127.0.0.1:18080/
```

**Observed (example):**
- Missing `Strict-Transport-Security` reported
- Risk score and remediation text shown
- Exit/report can be used in local CI workflows (JSON/SARIF supported by scan command)

## Case Study 4 — CI security gate (SARIF)

**Goal:** publish Sift findings to GitHub code scanning.

```bash
sift scan -target http://127.0.0.1:8080 --all --format sarif --sarif-out sift-scan.sarif
```

Then upload `sift-scan.sarif` with `github/codeql-action/upload-sarif`.

## Notes on accuracy

- Sift’s scanner findings are automated checks (useful for CI gates), not a replacement for manual pentesting.
- Results should be validated on authorized targets in the correct environment.
- `ss-cert` verifies evidence integrity/signature, not absolute security.

## Case Study 5 — Diff noise reduction (localhost ephemeral ports)

**Problem:** local demo runs use a new ephemeral port each time. Old diff logic compared full URLs, so identical findings looked like fixed+new.

**Now (fixed):** loopback endpoints are compared by logical path+query.

```bash
sift demo --out c1.json
sift demo --out c2.json
sift diff c1.json c2.json
```

**Observed result:** `New: 0 ... Fixed: 0 ... Unchanged: 2` and `REGRESSION: NO` (when findings are identical).

## Case Study 6 — Controlled local target (expected findings)

Run a plain local server with no security headers:

```bash
python3 -m http.server 18080 --bind 127.0.0.1
sift scan --target http://127.0.0.1:18080/
```

**Expected:** scanner reports missing security header(s) (for example `Strict-Transport-Security`) and gives remediation guidance. This is a controlled true-positive check.

## Case Study 8 — Authorized passive scan (real user-owned project)

- Target: `https://zebo-market.pages.dev` (user-owned)
- Passive scan only (no intrusive probes, no load test)
- Result: Risk 45/100, missing security headers/CSP/XFO/Permissions-Policy, permissive CORS noted
- Full report: [CASE-STUDY-ZEBO-MARKET.md](CASE-STUDY-ZEBO-MARKET.md)

## Case Study 7 — Local high-throughput benchmark (controlled)

**Goal:** validate Sift can generate high local load on a fast loopback target.

```bash
# Start a tiny local Go HTTP server on 127.0.0.1:18091
sift run --url http://127.0.0.1:18091/ --users 50 --duration 5
```

**Observed (this machine, local loopback, fast Go target):** ~169k req/s (results vary by machine/OS/target).

**Interpretation:** use this as a reproducible local sanity check, not a universal guarantee. Real API throughput depends on app, DB, network, TLS, and runtime limits.

# Case Study — zebo-market.pages.dev (Authorized Passive Scan)

- Date: 2026-12-29
- Target: `https://zebo-market.pages.dev` (user-owned project)
- Mode: **Passive scan only** (`sift scan -target https://zebo-market.pages.dev -passive -output-json scan.json`)
- Safety: no intrusive probes, no load test; external active testing requires explicit operator authorization confirmation

## Observed results

- Risk score: **45/100**
- Scan duration: ~15.7s
- Guard: `sent=37 refused=0`

### Findings (examples)

- **MEDIUM** Missing `Strict-Transport-Security`
- **MEDIUM** Missing `Content-Security-Policy`
- **MEDIUM** Missing `X-Frame-Options` (clickjacking protection)
- **MEDIUM** Missing `Permissions-Policy`
- **MEDIUM** Permissive CORS (`Access-Control-Allow-Origin: *`)
- **INFO** `Server` header disclosed
- **INFO** No `security.txt` contact point

## Recommended fixes

- Add baseline security headers (HSTS, CSP, X-Content-Type-Options, X-Frame-Options/frame-ancestors, Referrer-Policy, Permissions-Policy).
- Restrict CORS to trusted origins (avoid `*` for authenticated/sensitive flows).
- Remove or minimize `Server` banner.
- Publish `/.well-known/security.txt` with a security contact.

## Notes

- This is an automated passive scan result; validate in deployment context (Cloudflare Pages headers/config).
- Full active/intrusive testing should only be run with explicit authorization/ticket and controlled scope.

## Load test (authorized, capped)

- Date: 2026-12-29
- Authorization: operator confirmed authorized testing scope
- Command:
```bash
sift run --url https://zebo-market.pages.dev --users 5 --duration 10 --target-rps 20
```

### Observed
- Authorization: `ok (class=public, rule=domain-proof)`
- Requests: 150
- Errors: 0 (0.00%)
- Status: 200 = 150
- Throughput: ~15 RPS (paced)
- Latency: avg 481ms, p50 224ms, p95 1.62s, p99 2.31s, max 2.45s
- Verdict: HEALTHY

### Note (bug found & fixed during test)
First attempt exposed an engine fastclient bug: HTTPS URLs without explicit port (e.g. `https://example.com`) could fail dial due missing default `:443`, causing a fast error loop. Fixed in `internal/fastclient` (default port added) and re-run succeeded.

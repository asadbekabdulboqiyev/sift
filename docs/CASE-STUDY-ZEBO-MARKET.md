# Case Study — zebo-market.pages.dev (Authorized Passive Scan)

- Date: 2026-12-29
- Target: `https://zebo-market.pages.dev` (user-owned project)
- Mode: **Passive scan only** (`sift scan -target https://zebo-market.pages.dev -passive -output-json scan.json`)
- Safety: no intrusive probes, no load test; external active testing requires ticket/domain proof by policy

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

# Sift Launch Kit

Short, copy-paste launch material for sharing Sift.

## One-liner

Sift is a single-binary Go CLI that combines API load testing, security scanning (SARIF), and cryptographically signed offline evidence (`ss-cert`) for CI/dev workflows.

## 30-second demo

```bash
go install github.com/asadbekabdulboqiyev/sift/cmd/sift@latest
sift demo
sift verify sift-demo-cert.json
```

## What to show

- `sift demo` (zero-internet, local ephemeral target, load + scan + remediation + signed cert)
- `sift init` -> `sift run -c sift.yaml`
- `sift scan -target ... --format sarif --sarif-out sift-scan.sarif`
- `sift diff old-cert.json new-cert.json --fail-on-regression`
- `sift ui` dashboard screenshot

## Hacker News (Show HN) draft

**Title:** Show HN: Sift – one Go binary for API load tests, security scans, and signed offline evidence

**Text:**
I built Sift, an Apache-2.0 CLI that tries to make API CI gates simpler. Instead of wiring separate tools for load testing, basic DAST checks, and report artifacts, Sift does: `init` (generate scenario), `run` (load), `scan` (headers/TLS/BOLA/IDOR/etc + SARIF), and seals results into an Ed25519-signed `ss-cert` that can be verified offline (`sift verify`) and diffed (`sift diff --fail-on-regression`).

The fastest way to see it is: `sift demo` (runs fully local, no internet). 

External active targets require explicit operator authorization confirmation (`--yes` / `SIFT_ACCEPT_TERMS=1` or interactive prompt). Localhost/RFC1918 and passive scans are unrestricted for dev.

Repo: https://github.com/asadbekabdulboqiyev/sift

## Reddit r/golang / r/devops draft

I built Sift: a single-binary Go CLI for API load testing + security scanning + SARIF + signed offline evidence (`ss-cert`).

Try it in 10 seconds:

```bash
sift demo
sift verify sift-demo-cert.json
```

Would love feedback on the scan checks, SARIF workflow, and the signed certificate/verify UX.

## X / Telegram short post

Sift (Go, Apache-2.0): one CLI for API load tests + security scan + signed offline evidence.

```bash
sift demo
```

- local/CI friendly
- SARIF for GitHub Security
- ss-cert: verify + diff regressions
- public-target safety caps by default

https://github.com/asadbekabdulboqiyev/sift

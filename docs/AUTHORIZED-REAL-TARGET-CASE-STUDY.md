# Authorized Real-Target Case Study (Template)

Use this template only for systems you own or have explicit written permission to test.

## Scope
- Target:
- Owner / authorization ticket:
- Date/time:
- Tester:
- Allowed tests: (load / scan / both)

## Preconditions
- [ ] Written authorization confirmed
- [ ] Scope and rate limits agreed
- [ ] Monitoring/contact channel ready
- [ ] Rollback/stop conditions defined

## Commands run

```bash
sift init --out sift.yaml
sift run -c sift.yaml
sift scan -target https://<authorized-target> --all --format sarif --sarif-out sift-scan.sarif
sift verify <certificate.json>
sift diff <baseline-cert.json> <new-cert.json> --fail-on-regression
```

## Results
- Load: requests, errors, p95/p99, RPS
- Scan: findings by severity, false-positive review notes
- Evidence: certificate path, SHA256, verification result
- Regression: diff summary

## Notes
- What was confirmed
- What was a false positive / needs manual validation
- Remediation actions

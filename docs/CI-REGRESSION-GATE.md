# CI Regression Gate (Reproducible)

This example shows a local, reproducible way to gate API changes with Sift evidence.

## What this proves

- `sift demo` can generate a signed `ss-cert` locally (no internet).
- `sift verify` checks signature/integrity offline.
- `sift diff --fail-on-regression` can be used as a CI gate.

## 1) Create a baseline certificate

```bash
sift demo --out baseline-cert.json
sift verify baseline-cert.json
```

## 2) Create a "new" certificate

```bash
sift demo --out new-cert.json
sift verify new-cert.json
```

## 3) Compare and fail on regression

```bash
sift diff baseline-cert.json new-cert.json --fail-on-regression
```

Notes:
- Demo targets use ephemeral localhost ports, so endpoint-keyed findings may appear as "new/fixed" across different certs. For real regression gating, compare certs generated against the same stable target/environment.
- For real projects, store the baseline cert as a CI artifact or checked-in evidence file (policy-dependent), then compare PR runs against it.

## GitHub Actions pattern

```yaml
- name: Run Sift scan
  run: sift scan -target http://127.0.0.1:8080 --all --format sarif --sarif-out sift-scan.sarif

- name: Diff against baseline cert
  run: sift diff ./evidence/baseline-cert.json ./evidence/new-cert.json --fail-on-regression
```

Use this as a template and adapt paths/targets to your environment.

# Compliance Notes (HIPAA/FedRAMP/GDPR)

## Overview
This document outlines minimal, factual considerations. It does not constitute legal advice.

## HIPAA
- Sift is a test tool; do not run against production PHI-containing systems without explicit authorization
- No PHI is collected by default; logs redact/avoid PII
- Authorization gate + immutable audit trail support access accountability

## FedRAMP
- Air-gapped/local deployment supported (no cloud SaaS)
- Secrets via env/${VAR}; audit trail hash-chained and tamper-evident
- K8s manifests provided for controlled deployment

## GDPR
- No personal data collection by default
- Authorization/audit record minimal fields; data minimization
- Users control config/retention of local artifacts

## Data boundaries
- CLI stores: reports/, ~/.Sift/audit.jsonl, policy files
- Control-plane (Postgres): only metadata (tenants/users/roles/keys/events) — no request bodies with PII

## Global banking & fintech profiles

`Sift audit --compliance-profile <id>[,<id>...]` attaches one or more
regulatory matrices to the signed ss-cert/v6 certificate. Rows carry their
own framework name, so one certificate can cover several standards.

`Sift audit --tls` adds the TLS configuration probe as its own stage: protocol
version, cipher suite, certificate chain and expiry. Its findings carry
CWE-295/298/326/327, so the cryptography rows of the profiles above can become
a measured FAIL instead of NOT_TESTED. The stage is opt-in: an audit without
the flag produces exactly the same signed output as before.

`Sift pentest --compliance-profile <id>[,<id>...]` renders the same registry
matrix into the pentest report, from the findings and the stages that run
actually executed (a stage that did not run stays NOT_TESTED). That report is
not signed; the signed copy of the matrix comes from `Sift audit`. The
historical `pentest --compliance` frameworks (PCI-DSS, SOC 2, ISO 27001) keep
their existing rows unchanged for backward compatibility; new work should use
the registry ids.

| Profile id | Framework | What Sift can evidence |
|---|---|---|
| `pci-dss` | PCI-DSS v4.0 | masking, injection, SSRF, WAF/anti-automation, least privilege, sessions, adversary scanning, pentest |
| `cbu-uz` | O'RQ-547 / CBU-UZ | personal-data access, protection measures, audit trail, cardholder data |
| `dora` | DORA (EU 2022/2554) | ICT asset identification, access control, cryptography, resilience testing programme, vulnerability assessment |
| `swift-csp` | SWIFT CSP CSCF | back-office data flow encryption, security updates, passwords, penetration testing |
| `owasp-api-top10` | OWASP API Top 10 (2023) | BOLA, broken auth, resource consumption, business flows, SSRF, misconfiguration |
| `iso27001` | ISO/IEC 27001:2022 | A.5.15 access control, A.8.8 vulnerabilities, A.8.24 cryptography, A.8.26 app security, A.8.29 testing |

Statuses are conservative: **PASS** only when the audit stage that evidences a
control actually ran and produced no matching finding, **FAIL** when a
matching finding exists, **NOT_TESTED** otherwise (including controls no
scanner can prove, such as governance or physical controls).

- Per-profile documents: `docs/PCI-DSS-4.0-MAPPING.md`, `docs/CBU-UZ-MAPPING.md`,
  `docs/DORA-MAPPING.md`, `docs/SWIFT-CSP-MAPPING.md`,
  `docs/OWASP-API-TOP10-MAPPING.md`, `docs/ISO27001-MAPPING.md`.
- The technical-check to regulation crosswalk: `docs/COMPLIANCE-CROSSWALK.md`.
- The profiles are embedded YAML in `internal/compliance/profiles/`: adding a
  framework is a data change, reviewed like code.
- Boundary: `Sift pentest --compliance` is a separate, report-level mapping
  (`pci-dss`, `soc2`, `iso27001`) rendered into the pentest HTML/JSON report;
  it is not the signed ss-cert/v6 matrix described here.

Example:

```bash
Sift audit https://api.bank.example --compliance-profile pci-dss,dora,owasp-api-top10
```

## Machine-readable evidence index

`Sift certificate <report>.json --v6 --evidence-index index.json` writes a
`sift-evidence-index/v1` JSON next to the certificate: one row per signed
control with its `status`, the `evidence` that produced it (matched findings,
audit stages that ran) and the Go `tests` that prove the mapping. Statuses are
copied from the signed matrix, never upgraded, so a reader sees exactly what
ran. The test half is generated from `internal/compliance`'s test files and
drift-checked: `go run scripts/compliance-docs-tool.go --check` fails when a
test is renamed without regenerating the index.

```bash
# from a pentest or templates report that carries compliance rows
Sift certificate pentest.json --v6 --evidence-index evidence-index.json
```

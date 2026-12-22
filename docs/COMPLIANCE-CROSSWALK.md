# Compliance crosswalk

Generated from `internal/compliance` by `go run scripts/compliance-docs-tool.go`.
Do not edit by hand: the drift test fails when this file no longer matches the code.

Each row is a technical check Sift can emit; the cells are the control ids of
each regulatory profile that map to it (`-` = no control of that profile maps).
A control can be listed under several rows. Per-profile documents:
[cbu-uz](CBU-UZ-MAPPING.md) · [dora](DORA-MAPPING.md) · [iso27001](ISO27001-MAPPING.md) · [owasp-api-top10](OWASP-API-TOP10-MAPPING.md) · [pci-dss](PCI-DSS-4.0-MAPPING.md) · [swift-csp](SWIFT-CSP-MAPPING.md)

## By finding ID family

| Finding ID | cbu-uz | dora | iso27001 | owasp-api-top10 | pci-dss | swift-csp |
|---|---|---|---|---|---|---|
| BOLA- | Art. 15, Art. 16 | Art. 9 access | A.5.15 | API1:2023 | 7.2.1 | - |
| DLP- | Art. 16, CBU cardholder data | - | - | - | 3.4.1 | - |
| GQL- | Art. 16 | - | A.8.26 | - | 6.2.4 | - |
| LOAD- | Art. 16 | - | - | API4:2023 | 6.4.2 | - |
| RACE- | - | - | - | API6:2023 | - | - |
| SURFACE- | Art. 16 | - | - | - | - | - |
| SURFACE-COOKIE- | - | Art. 9 crypto | A.8.5, A.8.9 | API2:2023, API8:2023 | 8.3.6 | 4.1 |
| SURFACE-SSRF- | - | - | - | API7:2023 | 6.4.1 | - |
| WS- | Art. 16 | - | A.8.26 | - | 6.2.4 | - |

## By audit stage

| Audit stage | cbu-uz | dora | iso27001 | owasp-api-top10 | pci-dss | swift-csp |
|---|---|---|---|---|---|---|
| bas | Art. 20-22 | Art. 8, Art. 24, Art. 25 | A.8.8, A.8.29 | - | 11.3.1, 11.4.1 | 2.7A, 7.3A |
| bizlogic | - | - | - | API6:2023 | - | - |
| bola | Art. 15, Art. 16 | Art. 9 access, Art. 24 | A.5.15, A.8.29 | API1:2023 | 7.2.1, 11.4.1 | 7.3A |
| dlp | Art. 16, CBU cardholder data | Art. 24 | A.8.9, A.8.29 | API2:2023, API7:2023 | 3.4.1, 8.3.6, 11.4.1 | 7.3A |
| graphql | Art. 16 | Art. 24 | A.8.26, A.8.29 | API7:2023 | 6.2.4, 6.4.1, 11.4.1 | 7.3A |
| load | - | - | A.8.29 | API4:2023 | 6.4.2 | - |

## By CWE

| CWE | cbu-uz | dora | iso27001 | owasp-api-top10 | pci-dss | swift-csp |
|---|---|---|---|---|---|---|
| CWE-16 | - | - | - | API8:2023 | - | - |
| CWE-74 | Art. 16 | - | A.8.26 | - | 6.2.4 | - |
| CWE-77 | - | - | - | - | 6.2.4 | - |
| CWE-78 | - | - | - | - | 6.2.4 | - |
| CWE-79 | Art. 16 | - | A.8.26 | - | 6.2.4 | - |
| CWE-89 | Art. 16 | - | A.8.26 | - | 6.2.4 | - |
| CWE-94 | Art. 16 | - | A.8.26 | - | 6.2.4 | - |
| CWE-200 | Art. 16 | - | - | - | - | - |
| CWE-269 | Art. 15 | Art. 9 access | A.5.15 | API1:2023 | 7.2.1 | - |
| CWE-284 | Art. 15 | Art. 9 access | A.5.15 | API1:2023 | 7.2.1 | - |
| CWE-285 | - | - | - | API5:2023 | - | - |
| CWE-287 | - | - | A.8.5 | API2:2023 | - | - |
| CWE-295 | - | Art. 9 crypto | A.8.24 | - | - | 2.4A |
| CWE-306 | - | - | A.8.5 | API2:2023 | - | - |
| CWE-307 | - | - | - | - | 6.4.2 | - |
| CWE-319 | Art. 16 | Art. 9 crypto | A.8.24 | - | - | 2.4A |
| CWE-326 | Art. 16 | Art. 9 crypto | A.8.24 | - | - | 2.4A |
| CWE-327 | Art. 16 | Art. 9 crypto | A.8.24 | - | - | 2.4A |
| CWE-346 | Art. 16 | - | - | - | 6.4.1 | - |
| CWE-400 | Art. 16 | - | - | API4:2023 | 6.4.2 | - |
| CWE-502 | Art. 16 | - | A.8.26 | - | 6.2.4 | - |
| CWE-521 | - | - | A.8.5 | API2:2023 | 8.3.6 | 4.1 |
| CWE-611 | Art. 16 | - | A.8.26 | - | 6.2.4 | - |
| CWE-614 | - | - | A.8.5 | API2:2023 | 8.3.6 | 4.1 |
| CWE-639 | Art. 15 | Art. 9 access | A.5.15 | API1:2023 | 7.2.1 | - |
| CWE-693 | - | - | - | API8:2023 | - | - |
| CWE-770 | - | - | - | API4:2023 | - | - |
| CWE-798 | - | - | - | API2:2023 | - | - |
| CWE-862 | - | - | - | API5:2023 | - | - |
| CWE-915 | - | - | - | API3:2023 | - | - |
| CWE-918 | Art. 16 | - | - | API7:2023 | 6.4.1 | - |
| CWE-1004 | Art. 16 | Art. 9 crypto | A.8.5 | API2:2023 | 8.3.6 | 4.1 |

**This is not an audit or a certification.** No assessor, QSA or regulator has
reviewed these mappings; they are the project's own conservative reading of
which control each technical check speaks to.

# PCI-DSS v4.0 mapping

Generated from `internal/compliance` by `go run scripts/compliance-docs-tool.go`.
Do not edit by hand: the drift test fails when this file no longer matches the code.

**This is not an audit or a certification.** No assessor, QSA or regulator has
reviewed these mappings. A control is PASS only when the audit stage that
evidences it actually ran and produced no matching finding; FAIL when a finding
matches; NOT_TESTED otherwise. Nothing is upgraded to a pass on the absence of
evidence, and informational findings never fail a control.

| Requirement | Control | Sift evidence | Test that proves it |
|---|---|---|---|
| 3.4.1 | PAN is masked when displayed | finding ID DLP- · audit stage dlp | TestEvidenceIndexCoversEveryProfile, TestFindingWinsOverCleanStage, TestGlobalProfilesComputeStatuses, TestInfoFindingDoesNotFail, TestMapIsDeterministic, TestMapMany, TestMappingDocsAreCurrent, TestPCIProfileMapsKnownFinding, TestParseList, TestPassOnlyWhenStageRan, TestProfileForFramework, TestProfileForFrameworkResolvesInstitutionalNames, TestProfilesLoad, TestUnknownProfileIsAnError |
| 6.2.4 | Secure coding: injection and deserialization | finding CWE-74, CWE-77, CWE-78, CWE-79, CWE-89, CWE-94, CWE-502, CWE-611 · finding ID GQL-, WS- · audit stage graphql | TestEvidenceIndexCoversEveryProfile, TestFindingWinsOverCleanStage, TestGlobalProfilesComputeStatuses, TestInfoFindingDoesNotFail, TestMapIsDeterministic, TestMapMany, TestMappingDocsAreCurrent, TestPCIProfileMapsKnownFinding, TestParseList, TestPassOnlyWhenStageRan, TestProfileForFramework, TestProfileForFrameworkResolvesInstitutionalNames, TestProfilesLoad, TestUnknownProfileIsAnError |
| 6.4.1 | Public-facing web applications: SSRF and request forgery | finding CWE-346, CWE-918 · finding ID SURFACE-SSRF- · audit stage graphql | TestEvidenceIndexCoversEveryProfile, TestFindingWinsOverCleanStage, TestGlobalProfilesComputeStatuses, TestInfoFindingDoesNotFail, TestMapIsDeterministic, TestMapMany, TestMappingDocsAreCurrent, TestPCIProfileMapsKnownFinding, TestParseList, TestPassOnlyWhenStageRan, TestProfileForFramework, TestProfileForFrameworkResolvesInstitutionalNames, TestProfilesLoad, TestUnknownProfileIsAnError |
| 6.4.2 | Automated technical solution (WAF) and anti-automation | finding CWE-307, CWE-400 · finding ID LOAD- · audit stage load | TestEvidenceIndexCoversEveryProfile, TestFindingWinsOverCleanStage, TestGlobalProfilesComputeStatuses, TestInfoFindingDoesNotFail, TestMapIsDeterministic, TestMapMany, TestMappingDocsAreCurrent, TestPCIProfileMapsKnownFinding, TestParseList, TestPassOnlyWhenStageRan, TestProfileForFramework, TestProfileForFrameworkResolvesInstitutionalNames, TestProfilesLoad, TestUnknownProfileIsAnError |
| 7.2.1 | Least privilege: access control is enforced | finding CWE-269, CWE-284, CWE-639 · finding ID BOLA- · audit stage bola | TestEvidenceIndexCoversEveryProfile, TestFindingWinsOverCleanStage, TestGlobalProfilesComputeStatuses, TestInfoFindingDoesNotFail, TestMapIsDeterministic, TestMapMany, TestMappingDocsAreCurrent, TestPCIProfileMapsKnownFinding, TestParseList, TestPassOnlyWhenStageRan, TestProfileForFramework, TestProfileForFrameworkResolvesInstitutionalNames, TestProfilesLoad, TestUnknownProfileIsAnError |
| 8.3.6 | Authentication: password and session controls | finding CWE-521, CWE-614, CWE-1004 · finding ID SURFACE-COOKIE- · audit stage dlp | TestEvidenceIndexCoversEveryProfile, TestFindingWinsOverCleanStage, TestGlobalProfilesComputeStatuses, TestInfoFindingDoesNotFail, TestMapIsDeterministic, TestMapMany, TestMappingDocsAreCurrent, TestPCIProfileMapsKnownFinding, TestParseList, TestPassOnlyWhenStageRan, TestProfileForFramework, TestProfileForFrameworkResolvesInstitutionalNames, TestProfilesLoad, TestUnknownProfileIsAnError |
| 11.3.1 | Vulnerability scanning from adversary emulation | audit stage bas | TestEvidenceIndexCoversEveryProfile, TestFindingWinsOverCleanStage, TestGlobalProfilesComputeStatuses, TestInfoFindingDoesNotFail, TestMapIsDeterministic, TestMapMany, TestMappingDocsAreCurrent, TestPCIProfileMapsKnownFinding, TestParseList, TestPassOnlyWhenStageRan, TestProfileForFramework, TestProfileForFrameworkResolvesInstitutionalNames, TestProfilesLoad, TestUnknownProfileIsAnError |
| 11.4.1 | Penetration testing of the application | audit stage bas, bola, graphql, dlp | TestEvidenceIndexCoversEveryProfile, TestFindingWinsOverCleanStage, TestGlobalProfilesComputeStatuses, TestInfoFindingDoesNotFail, TestMapIsDeterministic, TestMapMany, TestMappingDocsAreCurrent, TestPCIProfileMapsKnownFinding, TestParseList, TestPassOnlyWhenStageRan, TestProfileForFramework, TestProfileForFrameworkResolvesInstitutionalNames, TestProfilesLoad, TestUnknownProfileIsAnError |

The matrix a regulator reads is the signed `institutional.compliance_matrix`
of an ss-cert/v6 certificate: each row carries its status and the evidence
that produced it (`Sift audit --compliance-profile pci-dss`).

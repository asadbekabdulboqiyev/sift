# ISO/IEC 27001:2022 mapping

Generated from `internal/compliance` by `go run scripts/compliance-docs-tool.go`.
Do not edit by hand: the drift test fails when this file no longer matches the code.

**This is not an audit or a certification.** No assessor, QSA or regulator has
reviewed these mappings. A control is PASS only when the audit stage that
evidences it actually ran and produced no matching finding; FAIL when a finding
matches; NOT_TESTED otherwise. Nothing is upgraded to a pass on the absence of
evidence, and informational findings never fail a control.

| Requirement | Control | Sift evidence | Test that proves it |
|---|---|---|---|
| A.5.15 | Access control | finding CWE-269, CWE-284, CWE-639 · finding ID BOLA- · audit stage bola | TestEvidenceIndexCoversEveryProfile, TestFindingWinsOverCleanStage, TestGlobalProfilesComputeStatuses, TestInfoFindingDoesNotFail, TestMapIsDeterministic, TestMapMany, TestMappingDocsAreCurrent, TestParseList, TestPassOnlyWhenStageRan, TestProfileForFramework, TestProfileForFrameworkResolvesInstitutionalNames, TestProfilesLoad, TestUnknownProfileIsAnError |
| A.8.5 | Secure authentication | finding CWE-287, CWE-306, CWE-521, CWE-614, CWE-1004 · finding ID SURFACE-COOKIE- | TestEvidenceIndexCoversEveryProfile, TestFindingWinsOverCleanStage, TestGlobalProfilesComputeStatuses, TestInfoFindingDoesNotFail, TestMapIsDeterministic, TestMapMany, TestMappingDocsAreCurrent, TestParseList, TestPassOnlyWhenStageRan, TestProfileForFramework, TestProfileForFrameworkResolvesInstitutionalNames, TestProfilesLoad, TestUnknownProfileIsAnError |
| A.8.8 | Management of technical vulnerabilities | audit stage bas | TestEvidenceIndexCoversEveryProfile, TestFindingWinsOverCleanStage, TestGlobalProfilesComputeStatuses, TestInfoFindingDoesNotFail, TestMapIsDeterministic, TestMapMany, TestMappingDocsAreCurrent, TestParseList, TestPassOnlyWhenStageRan, TestProfileForFramework, TestProfileForFrameworkResolvesInstitutionalNames, TestProfilesLoad, TestUnknownProfileIsAnError |
| A.8.9 | Configuration management | finding ID SURFACE-COOKIE- · audit stage dlp | TestEvidenceIndexCoversEveryProfile, TestFindingWinsOverCleanStage, TestGlobalProfilesComputeStatuses, TestInfoFindingDoesNotFail, TestMapIsDeterministic, TestMapMany, TestMappingDocsAreCurrent, TestParseList, TestPassOnlyWhenStageRan, TestProfileForFramework, TestProfileForFrameworkResolvesInstitutionalNames, TestProfilesLoad, TestUnknownProfileIsAnError |
| A.8.24 | Use of cryptography | finding CWE-295, CWE-319, CWE-326, CWE-327 | TestEvidenceIndexCoversEveryProfile, TestFindingWinsOverCleanStage, TestGlobalProfilesComputeStatuses, TestInfoFindingDoesNotFail, TestMapIsDeterministic, TestMapMany, TestMappingDocsAreCurrent, TestParseList, TestPassOnlyWhenStageRan, TestProfileForFramework, TestProfileForFrameworkResolvesInstitutionalNames, TestProfilesLoad, TestUnknownProfileIsAnError |
| A.8.26 | Application security requirements | finding CWE-74, CWE-79, CWE-89, CWE-94, CWE-502, CWE-611 · finding ID GQL-, WS- · audit stage graphql | TestEvidenceIndexCoversEveryProfile, TestFindingWinsOverCleanStage, TestGlobalProfilesComputeStatuses, TestInfoFindingDoesNotFail, TestMapIsDeterministic, TestMapMany, TestMappingDocsAreCurrent, TestParseList, TestPassOnlyWhenStageRan, TestProfileForFramework, TestProfileForFrameworkResolvesInstitutionalNames, TestProfilesLoad, TestUnknownProfileIsAnError |
| A.8.29 | Security testing in development and acceptance | audit stage bas, bola, graphql, dlp, load | TestEvidenceIndexCoversEveryProfile, TestFindingWinsOverCleanStage, TestGlobalProfilesComputeStatuses, TestInfoFindingDoesNotFail, TestMapIsDeterministic, TestMapMany, TestMappingDocsAreCurrent, TestParseList, TestPassOnlyWhenStageRan, TestProfileForFramework, TestProfileForFrameworkResolvesInstitutionalNames, TestProfilesLoad, TestUnknownProfileIsAnError |

The matrix a regulator reads is the signed `institutional.compliance_matrix`
of an ss-cert/v6 certificate: each row carries its status and the evidence
that produced it (`Sift audit --compliance-profile iso27001`).

# O'RQ-547 / CBU-UZ mapping

Generated from `internal/compliance` by `go run scripts/compliance-docs-tool.go`.
Do not edit by hand: the drift test fails when this file no longer matches the code.

**This is not an audit or a certification.** No assessor, QSA or regulator has
reviewed these mappings. A control is PASS only when the audit stage that
evidences it actually ran and produced no matching finding; FAIL when a finding
matches; NOT_TESTED otherwise. Nothing is upgraded to a pass on the absence of
evidence, and informational findings never fail a control.

| Requirement | Control | Sift evidence | Test that proves it |
|---|---|---|---|
| Art. 7-9 | Cross-border transfer and data localization | deployment evidence only - no audit stage can prove it | TestCBUProfileMapsKnownFinding, TestEvidenceIndexCoversEveryProfile, TestFindingWinsOverCleanStage, TestGlobalProfilesComputeStatuses, TestInfoFindingDoesNotFail, TestMapIsDeterministic, TestMapMany, TestMappingDocsAreCurrent, TestParseList, TestPassOnlyWhenStageRan, TestProfileForFramework, TestProfileForFrameworkResolvesInstitutionalNames, TestProfilesLoad, TestUnknownProfileIsAnError |
| Art. 12-13 | Subject rights and retention | deployment evidence only - no audit stage can prove it | TestCBUProfileMapsKnownFinding, TestEvidenceIndexCoversEveryProfile, TestFindingWinsOverCleanStage, TestGlobalProfilesComputeStatuses, TestInfoFindingDoesNotFail, TestMapIsDeterministic, TestMapMany, TestMappingDocsAreCurrent, TestParseList, TestPassOnlyWhenStageRan, TestProfileForFramework, TestProfileForFrameworkResolvesInstitutionalNames, TestProfilesLoad, TestUnknownProfileIsAnError |
| Art. 15 | Identity and access of personal-data system users | finding CWE-269, CWE-284, CWE-639 · finding ID BOLA- · audit stage bola | TestCBUProfileMapsKnownFinding, TestEvidenceIndexCoversEveryProfile, TestFindingWinsOverCleanStage, TestGlobalProfilesComputeStatuses, TestInfoFindingDoesNotFail, TestMapIsDeterministic, TestMapMany, TestMappingDocsAreCurrent, TestParseList, TestPassOnlyWhenStageRan, TestProfileForFramework, TestProfileForFrameworkResolvesInstitutionalNames, TestProfilesLoad, TestUnknownProfileIsAnError |
| Art. 16 | Protection measures: masking, injection, transport, sessions | finding CWE-74, CWE-79, CWE-89, CWE-94, CWE-200, CWE-319, CWE-326, CWE-327, CWE-346, CWE-400, CWE-502, CWE-611, CWE-918, CWE-1004 · finding ID DLP-, GQL-, WS-, BOLA-, SURFACE-, LOAD- · audit stage bola, graphql, dlp | TestCBUProfileMapsKnownFinding, TestEvidenceIndexCoversEveryProfile, TestFindingWinsOverCleanStage, TestGlobalProfilesComputeStatuses, TestInfoFindingDoesNotFail, TestMapIsDeterministic, TestMapMany, TestMappingDocsAreCurrent, TestParseList, TestPassOnlyWhenStageRan, TestProfileForFramework, TestProfileForFrameworkResolvesInstitutionalNames, TestProfilesLoad, TestUnknownProfileIsAnError |
| Art. 20-22 | Audit trail and accountability of processing | audit stage bas | TestCBUProfileMapsKnownFinding, TestEvidenceIndexCoversEveryProfile, TestFindingWinsOverCleanStage, TestGlobalProfilesComputeStatuses, TestInfoFindingDoesNotFail, TestMapIsDeterministic, TestMapMany, TestMappingDocsAreCurrent, TestParseList, TestPassOnlyWhenStageRan, TestProfileForFramework, TestProfileForFrameworkResolvesInstitutionalNames, TestProfilesLoad, TestUnknownProfileIsAnError |
| CBU cardholder data | Cardholder-data protection (sector rules, assessed with PCI DSS) | finding ID DLP- · audit stage dlp | TestCBUProfileMapsKnownFinding, TestEvidenceIndexCoversEveryProfile, TestFindingWinsOverCleanStage, TestGlobalProfilesComputeStatuses, TestInfoFindingDoesNotFail, TestMapIsDeterministic, TestMapMany, TestMappingDocsAreCurrent, TestParseList, TestPassOnlyWhenStageRan, TestProfileForFramework, TestProfileForFrameworkResolvesInstitutionalNames, TestProfilesLoad, TestUnknownProfileIsAnError |

The matrix a regulator reads is the signed `institutional.compliance_matrix`
of an ss-cert/v6 certificate: each row carries its status and the evidence
that produced it (`Sift audit --compliance-profile cbu-uz`).

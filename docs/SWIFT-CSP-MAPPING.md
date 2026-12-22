# SWIFT CSP CSCF mapping

Generated from `internal/compliance` by `go run scripts/compliance-docs-tool.go`.
Do not edit by hand: the drift test fails when this file no longer matches the code.

**This is not an audit or a certification.** No assessor, QSA or regulator has
reviewed these mappings. A control is PASS only when the audit stage that
evidences it actually ran and produced no matching finding; FAIL when a finding
matches; NOT_TESTED otherwise. Nothing is upgraded to a pass on the absence of
evidence, and informational findings never fail a control.

| Requirement | Control | Sift evidence | Test that proves it |
|---|---|---|---|
| 1.1 | SWIFT-related infrastructure segregated from the rest of the network | deployment evidence only - no audit stage can prove it | TestEvidenceIndexCoversEveryProfile, TestFindingWinsOverCleanStage, TestGlobalProfilesComputeStatuses, TestInfoFindingDoesNotFail, TestMapIsDeterministic, TestMapMany, TestMappingDocsAreCurrent, TestParseList, TestPassOnlyWhenStageRan, TestProfileForFramework, TestProfileForFrameworkResolvesInstitutionalNames, TestProfilesLoad, TestUnknownProfileIsAnError |
| 1.2A | Restriction of internet access to the SWIFT infrastructure | deployment evidence only - no audit stage can prove it | TestEvidenceIndexCoversEveryProfile, TestFindingWinsOverCleanStage, TestGlobalProfilesComputeStatuses, TestInfoFindingDoesNotFail, TestMapIsDeterministic, TestMapMany, TestMappingDocsAreCurrent, TestParseList, TestPassOnlyWhenStageRan, TestProfileForFramework, TestProfileForFrameworkResolvesInstitutionalNames, TestProfilesLoad, TestUnknownProfileIsAnError |
| 2.4A | Back-office data flow security (encryption in transit) | finding CWE-295, CWE-319, CWE-326, CWE-327 | TestEvidenceIndexCoversEveryProfile, TestFindingWinsOverCleanStage, TestGlobalProfilesComputeStatuses, TestInfoFindingDoesNotFail, TestMapIsDeterministic, TestMapMany, TestMappingDocsAreCurrent, TestParseList, TestPassOnlyWhenStageRan, TestProfileForFramework, TestProfileForFrameworkResolvesInstitutionalNames, TestProfilesLoad, TestUnknownProfileIsAnError |
| 2.7A | Latest security updates applied to in-scope systems | audit stage bas | TestEvidenceIndexCoversEveryProfile, TestFindingWinsOverCleanStage, TestGlobalProfilesComputeStatuses, TestInfoFindingDoesNotFail, TestMapIsDeterministic, TestMapMany, TestMappingDocsAreCurrent, TestParseList, TestPassOnlyWhenStageRan, TestProfileForFramework, TestProfileForFrameworkResolvesInstitutionalNames, TestProfilesLoad, TestUnknownProfileIsAnError |
| 2.8A | All accounts restricted to trusted signers | deployment evidence only - no audit stage can prove it | TestEvidenceIndexCoversEveryProfile, TestFindingWinsOverCleanStage, TestGlobalProfilesComputeStatuses, TestInfoFindingDoesNotFail, TestMapIsDeterministic, TestMapMany, TestMappingDocsAreCurrent, TestParseList, TestPassOnlyWhenStageRan, TestProfileForFramework, TestProfileForFrameworkResolvesInstitutionalNames, TestProfilesLoad, TestUnknownProfileIsAnError |
| 4.1 | Passwords kept secret and strong | finding CWE-521, CWE-614, CWE-1004 · finding ID SURFACE-COOKIE- | TestEvidenceIndexCoversEveryProfile, TestFindingWinsOverCleanStage, TestGlobalProfilesComputeStatuses, TestInfoFindingDoesNotFail, TestMapIsDeterministic, TestMapMany, TestMappingDocsAreCurrent, TestParseList, TestPassOnlyWhenStageRan, TestProfileForFramework, TestProfileForFrameworkResolvesInstitutionalNames, TestProfilesLoad, TestUnknownProfileIsAnError |
| 4.2 | Multi-factor authentication for interactive access | deployment evidence only - no audit stage can prove it | TestEvidenceIndexCoversEveryProfile, TestFindingWinsOverCleanStage, TestGlobalProfilesComputeStatuses, TestInfoFindingDoesNotFail, TestMapIsDeterministic, TestMapMany, TestMappingDocsAreCurrent, TestParseList, TestPassOnlyWhenStageRan, TestProfileForFramework, TestProfileForFrameworkResolvesInstitutionalNames, TestProfilesLoad, TestUnknownProfileIsAnError |
| 7.3A | Penetration testing of the SWIFT environment | audit stage bas, bola, graphql, dlp | TestEvidenceIndexCoversEveryProfile, TestFindingWinsOverCleanStage, TestGlobalProfilesComputeStatuses, TestInfoFindingDoesNotFail, TestMapIsDeterministic, TestMapMany, TestMappingDocsAreCurrent, TestParseList, TestPassOnlyWhenStageRan, TestProfileForFramework, TestProfileForFrameworkResolvesInstitutionalNames, TestProfilesLoad, TestUnknownProfileIsAnError |

The matrix a regulator reads is the signed `institutional.compliance_matrix`
of an ss-cert/v6 certificate: each row carries its status and the evidence
that produced it (`Sift audit --compliance-profile swift-csp`).

# DORA (EU 2022/2554) mapping

Generated from `internal/compliance` by `go run scripts/compliance-docs-tool.go`.
Do not edit by hand: the drift test fails when this file no longer matches the code.

**This is not an audit or a certification.** No assessor, QSA or regulator has
reviewed these mappings. A control is PASS only when the audit stage that
evidences it actually ran and produced no matching finding; FAIL when a finding
matches; NOT_TESTED otherwise. Nothing is upgraded to a pass on the absence of
evidence, and informational findings never fail a control.

| Requirement | Control | Sift evidence | Test that proves it |
|---|---|---|---|
| Art. 5-6 | ICT risk management governance and framework | deployment evidence only - no audit stage can prove it | TestFindingWinsOverCleanStage, TestGlobalProfilesComputeStatuses, TestInfoFindingDoesNotFail, TestMapIsDeterministic, TestMapMany, TestMappingDocsAreCurrent, TestParseList, TestPassOnlyWhenStageRan, TestProfilesLoad, TestUnknownProfileIsAnError |
| Art. 8 | Identification of ICT assets, dependencies and critical functions | audit stage bas | TestFindingWinsOverCleanStage, TestGlobalProfilesComputeStatuses, TestInfoFindingDoesNotFail, TestMapIsDeterministic, TestMapMany, TestMappingDocsAreCurrent, TestParseList, TestPassOnlyWhenStageRan, TestProfilesLoad, TestUnknownProfileIsAnError |
| Art. 9 crypto | Protection and prevention: cryptography and transport security | finding CWE-295, CWE-319, CWE-326, CWE-327, CWE-1004 · finding ID SURFACE-COOKIE- | TestFindingWinsOverCleanStage, TestGlobalProfilesComputeStatuses, TestInfoFindingDoesNotFail, TestMapIsDeterministic, TestMapMany, TestMappingDocsAreCurrent, TestParseList, TestPassOnlyWhenStageRan, TestProfilesLoad, TestUnknownProfileIsAnError |
| Art. 9 access | Protection and prevention: access control and least privilege | finding CWE-269, CWE-284, CWE-639 · finding ID BOLA- · audit stage bola | TestFindingWinsOverCleanStage, TestGlobalProfilesComputeStatuses, TestInfoFindingDoesNotFail, TestMapIsDeterministic, TestMapMany, TestMappingDocsAreCurrent, TestParseList, TestPassOnlyWhenStageRan, TestProfilesLoad, TestUnknownProfileIsAnError |
| Art. 10 | Detection of anomalous activities and early-warning indicators | deployment evidence only - no audit stage can prove it | TestFindingWinsOverCleanStage, TestGlobalProfilesComputeStatuses, TestInfoFindingDoesNotFail, TestMapIsDeterministic, TestMapMany, TestMappingDocsAreCurrent, TestParseList, TestPassOnlyWhenStageRan, TestProfilesLoad, TestUnknownProfileIsAnError |
| Art. 11-12 | Business continuity, backup, restoration and recovery | deployment evidence only - no audit stage can prove it | TestFindingWinsOverCleanStage, TestGlobalProfilesComputeStatuses, TestInfoFindingDoesNotFail, TestMapIsDeterministic, TestMapMany, TestMappingDocsAreCurrent, TestParseList, TestPassOnlyWhenStageRan, TestProfilesLoad, TestUnknownProfileIsAnError |
| Art. 17-23 | ICT incident management, classification and reporting | deployment evidence only - no audit stage can prove it | TestFindingWinsOverCleanStage, TestGlobalProfilesComputeStatuses, TestInfoFindingDoesNotFail, TestMapIsDeterministic, TestMapMany, TestMappingDocsAreCurrent, TestParseList, TestPassOnlyWhenStageRan, TestProfilesLoad, TestUnknownProfileIsAnError |
| Art. 24 | Digital operational resilience testing programme | audit stage bas, bola, graphql, dlp | TestFindingWinsOverCleanStage, TestGlobalProfilesComputeStatuses, TestInfoFindingDoesNotFail, TestMapIsDeterministic, TestMapMany, TestMappingDocsAreCurrent, TestParseList, TestPassOnlyWhenStageRan, TestProfilesLoad, TestUnknownProfileIsAnError |
| Art. 25 | Testing of ICT tools and systems (vulnerability assessments) | audit stage bas | TestFindingWinsOverCleanStage, TestGlobalProfilesComputeStatuses, TestInfoFindingDoesNotFail, TestMapIsDeterministic, TestMapMany, TestMappingDocsAreCurrent, TestParseList, TestPassOnlyWhenStageRan, TestProfilesLoad, TestUnknownProfileIsAnError |
| Art. 26 | Advanced testing (TLPT) for significant financial entities | deployment evidence only - no audit stage can prove it | TestFindingWinsOverCleanStage, TestGlobalProfilesComputeStatuses, TestInfoFindingDoesNotFail, TestMapIsDeterministic, TestMapMany, TestMappingDocsAreCurrent, TestParseList, TestPassOnlyWhenStageRan, TestProfilesLoad, TestUnknownProfileIsAnError |
| Art. 28-30 | ICT third-party risk management | deployment evidence only - no audit stage can prove it | TestFindingWinsOverCleanStage, TestGlobalProfilesComputeStatuses, TestInfoFindingDoesNotFail, TestMapIsDeterministic, TestMapMany, TestMappingDocsAreCurrent, TestParseList, TestPassOnlyWhenStageRan, TestProfilesLoad, TestUnknownProfileIsAnError |

The matrix a regulator reads is the signed `institutional.compliance_matrix`
of an ss-cert/v6 certificate: each row carries its status and the evidence
that produced it (`Sift audit --compliance-profile dora`).

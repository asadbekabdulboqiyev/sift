# OWASP API Top 10 (2023) mapping

Generated from `internal/compliance` by `go run scripts/compliance-docs-tool.go`.
Do not edit by hand: the drift test fails when this file no longer matches the code.

**This is not an audit or a certification.** No assessor, QSA or regulator has
reviewed these mappings. A control is PASS only when the audit stage that
evidences it actually ran and produced no matching finding; FAIL when a finding
matches; NOT_TESTED otherwise. Nothing is upgraded to a pass on the absence of
evidence, and informational findings never fail a control.

| Requirement | Control | Sift evidence | Test that proves it |
|---|---|---|---|
| API1:2023 | Broken Object Level Authorization | finding CWE-269, CWE-284, CWE-639 · finding ID BOLA- · audit stage bola | TestFindingWinsOverCleanStage, TestGlobalProfilesComputeStatuses, TestInfoFindingDoesNotFail, TestMapIsDeterministic, TestMapMany, TestMappingDocsAreCurrent, TestParseList, TestPassOnlyWhenStageRan, TestProfilesLoad, TestUnknownProfileIsAnError |
| API2:2023 | Broken Authentication | finding CWE-287, CWE-306, CWE-521, CWE-614, CWE-798, CWE-1004 · finding ID SURFACE-COOKIE- · audit stage dlp | TestFindingWinsOverCleanStage, TestGlobalProfilesComputeStatuses, TestInfoFindingDoesNotFail, TestMapIsDeterministic, TestMapMany, TestMappingDocsAreCurrent, TestParseList, TestPassOnlyWhenStageRan, TestProfilesLoad, TestUnknownProfileIsAnError |
| API3:2023 | Broken Object Property Level Authorization | finding CWE-915 | TestFindingWinsOverCleanStage, TestGlobalProfilesComputeStatuses, TestInfoFindingDoesNotFail, TestMapIsDeterministic, TestMapMany, TestMappingDocsAreCurrent, TestParseList, TestPassOnlyWhenStageRan, TestProfilesLoad, TestUnknownProfileIsAnError |
| API4:2023 | Unrestricted Resource Consumption | finding CWE-400, CWE-770 · finding ID LOAD- · audit stage load | TestFindingWinsOverCleanStage, TestGlobalProfilesComputeStatuses, TestInfoFindingDoesNotFail, TestMapIsDeterministic, TestMapMany, TestMappingDocsAreCurrent, TestParseList, TestPassOnlyWhenStageRan, TestProfilesLoad, TestUnknownProfileIsAnError |
| API5:2023 | Broken Function Level Authorization | finding CWE-285, CWE-862 | TestFindingWinsOverCleanStage, TestGlobalProfilesComputeStatuses, TestInfoFindingDoesNotFail, TestMapIsDeterministic, TestMapMany, TestMappingDocsAreCurrent, TestParseList, TestPassOnlyWhenStageRan, TestProfilesLoad, TestUnknownProfileIsAnError |
| API6:2023 | Unrestricted Access to Sensitive Business Flows | finding ID RACE- · audit stage bizlogic | TestFindingWinsOverCleanStage, TestGlobalProfilesComputeStatuses, TestInfoFindingDoesNotFail, TestMapIsDeterministic, TestMapMany, TestMappingDocsAreCurrent, TestParseList, TestPassOnlyWhenStageRan, TestProfilesLoad, TestUnknownProfileIsAnError |
| API7:2023 | Server Side Request Forgery | finding CWE-918 · finding ID SURFACE-SSRF- · audit stage graphql, dlp | TestFindingWinsOverCleanStage, TestGlobalProfilesComputeStatuses, TestInfoFindingDoesNotFail, TestMapIsDeterministic, TestMapMany, TestMappingDocsAreCurrent, TestParseList, TestPassOnlyWhenStageRan, TestProfilesLoad, TestUnknownProfileIsAnError |
| API8:2023 | Security Misconfiguration | finding CWE-16, CWE-693 · finding ID SURFACE-COOKIE- | TestFindingWinsOverCleanStage, TestGlobalProfilesComputeStatuses, TestInfoFindingDoesNotFail, TestMapIsDeterministic, TestMapMany, TestMappingDocsAreCurrent, TestParseList, TestPassOnlyWhenStageRan, TestProfilesLoad, TestUnknownProfileIsAnError |
| API9:2023 | Improper Inventory Management | deployment evidence only - no audit stage can prove it | TestFindingWinsOverCleanStage, TestGlobalProfilesComputeStatuses, TestInfoFindingDoesNotFail, TestMapIsDeterministic, TestMapMany, TestMappingDocsAreCurrent, TestParseList, TestPassOnlyWhenStageRan, TestProfilesLoad, TestUnknownProfileIsAnError |
| API10:2023 | Unsafe Consumption of APIs | deployment evidence only - no audit stage can prove it | TestFindingWinsOverCleanStage, TestGlobalProfilesComputeStatuses, TestInfoFindingDoesNotFail, TestMapIsDeterministic, TestMapMany, TestMappingDocsAreCurrent, TestParseList, TestPassOnlyWhenStageRan, TestProfilesLoad, TestUnknownProfileIsAnError |

The matrix a regulator reads is the signed `institutional.compliance_matrix`
of an ss-cert/v6 certificate: each row carries its status and the evidence
that produced it (`Sift audit --compliance-profile owasp-api-top10`).

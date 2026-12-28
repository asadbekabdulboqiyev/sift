package certificate

// golden_canonical_test.go — frozen signed-payload encodings (audit W7).
// Any change here invalidates previously issued certificates, so an
// accidental encoding drift must fail loudly in CI, not silently in
// production verification. Values were captured from the encoders on
// 2026-12-08 and are the regression oracle going forward.

import "testing"

func goldenAssessment() Assessment {
	return Assessment{
		Tool:        "Sift",
		ToolVersion: "0.19.0",
		Target:      "https://example.test",
		Scope:       "authorized",
		Started:     "2026-01-02T03:04:05Z",
		Ended:       "2026-01-02T03:05:05Z",
		Duration:    "60s",
		RiskScore:   42,
		Grade:       "D",
		Verdict:     "HIGH RISK -- Urgent remediation recommended",
		Counts:      Counts{Critical: 0, High: 1, Medium: 2, Low: 3, Info: 4},
		OWASPPass:   7,
		Findings: []Finding{
			{ID: "F-1", Severity: "high", Title: "Missing HSTS", Evidence: "no header"},
		},
		Compliance:  []ComplianceResult{{Framework: "OWASP", ID: "A05", Title: "Security Misconfiguration", Status: "FAIL"}},
		Covered:     []string{"headers", "tls"},
		DocumentSHA: "abc123",
		Issuer:      "tester",
		SignedAt:    "2026-01-02T03:05:06Z",
	}
}

func TestGoldenCanonicalAssessment(t *testing.T) {
	got, err := canonical(goldenAssessment())
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"tool":"Sift","tool_version":"0.19.0","target":"https://example.test","scope":"authorized","started":"2026-01-02T03:04:05Z","ended":"2026-01-02T03:05:05Z","duration":"60s","risk_score":42,"grade":"D","verdict":"HIGH RISK -- Urgent remediation recommended","counts":{"critical":0,"high":1,"medium":2,"low":3,"info":4},"owasp_pass":7,"findings":[{"id":"F-1","severity":"high","title":"Missing HSTS","evidence":"no header"}],"compliance":[{"framework":"OWASP","id":"A05","title":"Security Misconfiguration","status":"FAIL"}],"covered":["headers","tls"],"document_sha":"abc123","issuer":"tester","signed_at":"2026-01-02T03:05:06Z"}`
	if string(got) != want {
		t.Fatalf("canonical assessment encoding changed.\n got: %s\nwant: %s", got, want)
	}
}

func TestGoldenCanonicalV2(t *testing.T) {
	c := &Certificate{
		Assessment:              goldenAssessment(),
		Version:                 VersionV2,
		SignedAt:                "2026-01-02T03:05:06Z",
		CertificateID:           "cert-1",
		PreviousCertificateHash: "00",
		ExperimentReference:     "run-1",
		ValidityPeriod:          "90 days",
	}
	got, err := canonicalV2(c)
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"version":"ss-cert/v2","signed_at":"2026-01-02T03:05:06Z","validity_period":"90 days","previous_certificate_hash":"00","experiment_reference":"run-1","public_key":"","assessment":{"tool":"Sift","tool_version":"0.19.0","target":"https://example.test","scope":"authorized","started":"2026-01-02T03:04:05Z","ended":"2026-01-02T03:05:05Z","duration":"60s","risk_score":42,"grade":"D","verdict":"HIGH RISK -- Urgent remediation recommended","counts":{"critical":0,"high":1,"medium":2,"low":3,"info":4},"owasp_pass":7,"findings":[{"id":"F-1","severity":"high","title":"Missing HSTS","evidence":"no header"}],"compliance":[{"framework":"OWASP","id":"A05","title":"Security Misconfiguration","status":"FAIL"}],"covered":["headers","tls"],"document_sha":"abc123","issuer":"tester","signed_at":"2026-01-02T03:05:06Z"}}`
	if string(got) != want {
		t.Fatalf("canonicalV2 encoding changed.\n got: %s\nwant: %s", got, want)
	}
	// SignedPayload must equal canonicalV2 for v2 certificates.
	payload, err := SignedPayload(c)
	if err != nil {
		t.Fatal(err)
	}
	if string(payload) != string(got) {
		t.Fatal("SignedPayload(v2) != canonicalV2")
	}
}

func TestGoldenCanonicalV3(t *testing.T) {
	c := &Certificate{
		Assessment:              v3Assessment(),
		Version:                 VersionV3,
		SignedAt:                "2026-01-02T03:05:06Z",
		CertificateID:           "cert-1",
		PreviousCertificateHash: "00",
		ExperimentReference:     "run-1",
		ValidityPeriod:          "90 days",
	}
	got, err := canonicalV3(c)
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"version":"ss-cert/v3","signed_at":"2026-01-02T03:05:06Z","validity_period":"90 days","previous_certificate_hash":"00","experiment_reference":"run-1","public_key":"","assessment":{"tool":"Sift","tool_version":"0.19.0","target":"https://example.test","scope":"authorized","started":"2026-01-02T03:04:05Z","ended":"2026-01-02T03:05:05Z","duration":"60s","risk_score":42,"grade":"D","verdict":"HIGH RISK -- Urgent remediation recommended","counts":{"critical":0,"high":1,"medium":1,"low":0,"info":0},"owasp_pass":7,"findings":[{"id":"TMPL-1","severity":"high","title":"Missing HSTS","evidence":"no header","url":"https://example.test/","category":"template"},{"id":"TMPL-2","severity":"medium","title":"Exposed panel","evidence":"HTTP 200","url":"https://example.test/admin","category":"template","cwe":"CWE-200","confidence":"confirmed","poc":"curl -s https://example.test/admin"}],"compliance":[{"framework":"OWASP","id":"A05","title":"Security Misconfiguration","status":"FAIL"}],"covered":["headers","tls"],"document_sha":"abc123","issuer":"tester","signed_at":"2026-01-02T03:05:06Z"}}`
	if string(got) != want {
		t.Fatalf("canonicalV3 encoding changed.\n got: %s\nwant: %s", got, want)
	}
	if payload, err := SignedPayload(c); err != nil || string(payload) != string(got) {
		t.Fatalf("SignedPayload(v3) != canonicalV3 (err %v)", err)
	}
}

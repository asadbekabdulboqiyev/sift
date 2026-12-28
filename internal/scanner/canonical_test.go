package scanner

import "testing"

func TestVulnerabilityCanonical(t *testing.T) {
	v := Vulnerability{
		ID: "V-1", Title: "SQLi", Severity: "critical", Category: "injection",
		CVSS: 9.8, CWE: "CWE-89", URL: "https://example.test/login",
		Parameter: "id", Evidence: "confidence=high; payload echoed",
		Impact: "data breach", Remediation: "parameterize queries",
		References: []string{"https://owasp.org"}, PoC: "curl ...",
	}
	c := v.Canonical()
	if c.ID != "V-1" || c.Severity != "critical" || c.Title != "SQLi" || c.CWE != "CWE-89" ||
		c.Location != "https://example.test/login" || c.Evidence != "confidence=high; payload echoed" ||
		c.Impact != "data breach" || c.Remediation != "parameterize queries" {
		t.Fatalf("canonical = %+v, carried fields mismatch", c)
	}
	if c.Confidence.String() != "unchecked" {
		t.Fatalf("Confidence = %q, want unchecked (prefix-lifted by converters, not invented here)", c.Confidence.String())
	}
	if c.Description != "" {
		t.Fatalf("Description = %q, want empty (Vulnerability has no Description field)", c.Description)
	}
}

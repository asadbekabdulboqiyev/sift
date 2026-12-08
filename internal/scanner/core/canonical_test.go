package core

import "testing"

func TestVulnCanonical(t *testing.T) {
	v := Vuln{ID: "CVE-1", Severity: "high", Title: "SQLi", Description: "injection", Remediation: "parameterize"}
	c := v.Canonical()
	if c.ID != "CVE-1" || c.Severity != "high" || c.Title != "SQLi" || c.Description != "injection" || c.Remediation != "parameterize" {
		t.Fatalf("canonical = %+v, fields not carried through", c)
	}
	// Fields the legacy shape never had must stay zero, not be invented.
	if c.Confidence.String() != "unchecked" || c.CWE != "" || c.Location != "" || c.Evidence != "" {
		t.Fatalf("canonical invented fields: %+v", c)
	}
}

package certificate

// remediation_test.go - the remediation summary is part of the signed payload
// and the printed annex, but never rewrites an older certificate.

import (
	"strings"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
)

func TestWithRemediationSummaries(t *testing.T) {
	a := Assessment{Findings: []Finding{
		{Title: "BOLA: another user's account is readable"},
		{Title: "GraphQL batching", RemediationSummary: "keep me"},
	}}
	out := WithRemediationSummaries(a)
	if a.Findings[0].RemediationSummary != "" {
		t.Fatal("the caller's assessment was mutated")
	}
	if out.Findings[0].RemediationSummary == "" {
		t.Fatal("an empty summary was not filled")
	}
	if out.Findings[1].RemediationSummary != "keep me" {
		t.Fatalf("an existing summary was rewritten: %q", out.Findings[1].RemediationSummary)
	}
}

func TestIssueV6CarriesRemediationSummary(t *testing.T) {
	a := validAssessment()
	a.Findings = []Finding{
		{ID: "H-1", Severity: "high", Title: "BOLA: another user's account is readable", Evidence: "user A read user B's balance"},
		{ID: "L-1", Severity: "low", Title: "Missing security header: HSTS", Evidence: "no Strict-Transport-Security"},
	}
	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	c, err := IssueV6(kp, a, "", "exp", v6Institutional())
	if err != nil {
		t.Fatalf("IssueV6: %v", err)
	}
	for _, f := range c.Assessment.Findings {
		if strings.TrimSpace(f.RemediationSummary) == "" {
			t.Fatalf("finding %s carries no remediation summary", f.ID)
		}
	}
	if err := Verify(c); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

func TestV6PDFPrintsTheRemediationSummary(t *testing.T) {
	const probe = "RemediationProbe1234"

	with := hostileV6Cert()
	with.Assessment.Findings[0].RemediationSummary = probe
	_, drawn := v6DrawnLines(t, with)
	if !strings.Contains(strings.Join(drawn, "\n"), probe) {
		t.Fatal("the remediation summary is not printed in the annex")
	}

	// A certificate without the field renders no remediation line: that is
	// what keeps pages sealed before the field existed byte-identical.
	without := hostileV6Cert()
	_, before := v6DrawnLines(t, without)
	for _, line := range before {
		if strings.HasPrefix(line, "Remediation: ") {
			t.Fatalf("a certificate without the field printed a remediation line: %q", line)
		}
	}
}

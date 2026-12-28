package main

// audit_grade_test.go - the audit's risk/grade conversion. The certificate
// layer reads Assessment.RiskScore as a RISK value (0 best), so the audit must
// invert the findings-only security score exactly once: a clean run is risk 0
// and grade A+, never "grade F - risk 100/100".

import (
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/certificate"
)

func TestAuditRiskAndGrade(t *testing.T) {
	risk, grade := auditRiskAndGrade(certificate.Counts{})
	if risk != 0 || grade != "A+" {
		t.Fatalf("clean run = risk %d grade %q, want 0 and A+", risk, grade)
	}

	risk, grade = auditRiskAndGrade(certificate.Counts{Critical: 1})
	if risk != 25 { // one critical costs 25 of the security score
		t.Errorf("one critical = risk %d, want 25", risk)
	}
	if grade == "A+" || grade == "A" {
		t.Errorf("a critical finding graded %q", grade)
	}

	risk, grade = auditRiskAndGrade(certificate.Counts{Critical: 4})
	if risk < 75 {
		t.Errorf("four critical = risk %d, want at least 75", risk)
	}
	if grade != "F" {
		t.Errorf("four critical graded %q, want F", grade)
	}
}

func TestAuditRiskIsMonotonic(t *testing.T) {
	prev := -1
	for _, c := range []certificate.Counts{
		{}, {Low: 1}, {Medium: 1}, {High: 1}, {Critical: 1},
		{Critical: 1, High: 2}, {Critical: 4},
	} {
		risk, _ := auditRiskAndGrade(c)
		if risk < prev {
			t.Fatalf("risk dropped from %d to %d as findings grew: %+v", prev, risk, c)
		}
		prev = risk
	}
}

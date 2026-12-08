package app

import (
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/scanner/owasp"
)

func TestCategoryMergerWorstWinsAndAccumulates(t *testing.T) {
	m := NewCategoryMerger([]string{"A01", "A02"})
	var seen []string
	m.OnFinding = func(base, catID string, cat *owasp.OWASPCategory, idx int, text string) {
		seen = append(seen, base+"|"+catID+"|"+text)
	}

	r1 := &owasp.OWASPReport{Categories: map[string]*owasp.OWASPCategory{
		"A01": {Name: "Broken Access Control", Status: "PASS", Findings: []string{"f1"}, Remediation: []string{"r1"}},
		"A02": {Name: "Cryptographic Failures", Status: "WARNING", Findings: []string{"f2"}},
	}}
	r2 := &owasp.OWASPReport{Categories: map[string]*owasp.OWASPCategory{
		"A01": {Name: "Broken Access Control", Status: "FAIL", Findings: []string{"f3"}, Remediation: []string{"r2"}},
		// A02 absent in second report: skipped, prior state kept.
	}}
	m.Add("https://a.test", r1, map[string]int{"A01": 3, "A02": 1})
	m.Add("https://b.test", r2, map[string]int{"A01": 2})

	if m.Statuses["A01"] != "FAIL" {
		t.Errorf("A01 status = %q, want FAIL (worst wins)", m.Statuses["A01"])
	}
	if m.Statuses["A02"] != "WARNING" {
		t.Errorf("A02 status = %q, want WARNING (kept from first base)", m.Statuses["A02"])
	}
	if m.Coverage["A01"] != 5 {
		t.Errorf("A01 coverage = %d, want 5 (summed)", m.Coverage["A01"])
	}
	if len(m.Remediation["A01"]) != 2 {
		t.Errorf("A01 remediation = %v, want 2 entries accumulated", m.Remediation["A01"])
	}
	wantSeen := []string{"https://a.test|A01|f1", "https://a.test|A02|f2", "https://b.test|A01|f3"}
	if len(seen) != len(wantSeen) {
		t.Fatalf("findings seen = %v, want %v", seen, wantSeen)
	}
	for i := range wantSeen {
		if seen[i] != wantSeen[i] {
			t.Errorf("seen[%d] = %q, want %q", i, seen[i], wantSeen[i])
		}
	}
}

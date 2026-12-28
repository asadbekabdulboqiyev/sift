package audit360

import (
	"strings"
	"testing"
)

// TestDedupeFindingsMergesOneWeaknessAcrossSources pins the family-level merge:
// the same missing header used to appear once per reporting path.
func TestDedupeFindingsMergesOneWeaknessAcrossSources(t *testing.T) {
	in := []Finding{
		{Title: "Missing security header: Strict-Transport-Security", Severity: "medium", Source: "security_scan"},
		{Title: "Missing security header: Strict-Transport-Security", Severity: "medium", Source: "security_scan"},
		{Title: "Missing Strict-Transport-Security header", Severity: "medium", Source: "security_scan"},
		{Title: "No WAF Detected", Severity: "info", Source: "security_scan"},
		{Title: "Something else entirely", Severity: "low", Source: "system"},
	}
	got := dedupeFindings(in)
	if len(got) != 3 {
		t.Fatalf("deduped to %d findings, want 3: %+v", len(got), got)
	}
	hsts := 0
	for _, f := range got {
		if strings.Contains(f.Title, "Strict-Transport-Security") {
			hsts++
			if !strings.Contains(f.Evidence, "also reported as:") {
				t.Errorf("merged HSTS finding lost its aliases: %q", f.Evidence)
			}
		}
	}
	if hsts != 1 {
		t.Errorf("HSTS rows = %d, want 1", hsts)
	}
}

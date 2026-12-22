package compliance_test

import (
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/certificate"
	"github.com/asadbekabdulboqiyev/sift/internal/compliance"
)

// TestProfileForFrameworkResolvesInstitutionalNames is the machine check that
// keeps the evidence index's alias map honest: the signed ss-cert/v6 matrix may
// normalize a profile's framework name, so every profile's institutional
// spelling must resolve back to its profile id.
func TestProfileForFrameworkResolvesInstitutionalNames(t *testing.T) {
	for _, id := range compliance.Supported() {
		p, ok := compliance.Lookup(id)
		if !ok {
			t.Fatalf("Lookup(%q) failed", id)
		}
		rows := certificate.CanonicalControls([]certificate.ControlStatus{
			{Framework: p.Name, ID: "1.1", Title: "probe", Status: "NOT_TESTED"},
		})
		if len(rows) != 1 {
			t.Fatalf("CanonicalControls dropped the %s probe row", id)
		}
		got, ok := compliance.ProfileForFramework(rows[0].Framework)
		if !ok || got != id {
			t.Errorf("institutional name %q of %s resolved to %q, %v", rows[0].Framework, id, got, ok)
		}
	}
}

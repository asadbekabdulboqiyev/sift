package compliance

import "testing"

// TestEvidenceIndexCoversEveryProfile pins the generated index: every known
// profile has at least one proving test, lookup is case/space-insensitive, and
// an unknown profile gets nil instead of a made-up list.
func TestEvidenceIndexCoversEveryProfile(t *testing.T) {
	for _, id := range Supported() {
		tests := Tests(id)
		if len(tests) == 0 {
			t.Errorf("profile %s has no proving tests in the evidence index", id)
			continue
		}
		if got := Tests(" " + id + " "); len(got) != len(tests) {
			t.Errorf("Tests(%q) = %v, want the same list as %q", id, got, id)
		}
	}
	if got := Tests("no-such-profile"); got != nil {
		t.Errorf("unknown profile returned %v, want nil", got)
	}
}

// TestProfileForFramework pins exact-name resolution and the miss case.
func TestProfileForFramework(t *testing.T) {
	if id, ok := ProfileForFramework("PCI-DSS v4.0"); !ok || id != "pci-dss" {
		t.Errorf("PCI-DSS v4.0 resolved to %q, %v", id, ok)
	}
	if id, ok := ProfileForFramework("  DORA (EU 2022/2554) "); !ok || id != "dora" {
		t.Errorf("DORA with surrounding spaces resolved to %q, %v", id, ok)
	}
	if id, ok := ProfileForFramework("No Such Framework 9.9"); ok || id != "" {
		t.Errorf("unknown framework resolved to %q, %v", id, ok)
	}
}

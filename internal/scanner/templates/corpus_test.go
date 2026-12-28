package templates

import "testing"

// TestBundledCorpusLoads guards the shipped templates/ corpus: every
// bundled template must parse, validate, and have a unique id — a broken
// corpus file would otherwise only surface when an operator runs it.
func TestBundledCorpusLoads(t *testing.T) {
	tmpls, skipped, err := Load("../../../templates")
	if len(skipped) != 0 {
		t.Fatalf("the shipped corpus must load cleanly, skipped: %v", skipped)
	}
	if err != nil {
		t.Fatal(err)
	}
	if len(tmpls) < 5 {
		t.Fatalf("bundled corpus has %d templates, want at least 5", len(tmpls))
	}
	for _, tmpl := range tmpls {
		if tmpl.ID == "" || tmpl.Info.Name == "" {
			t.Errorf("template %+v missing id/name", tmpl)
		}
	}
}

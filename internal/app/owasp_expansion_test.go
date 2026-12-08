package app

import "testing"

func TestOWASPExpansion(t *testing.T) {
	sev, title, rem := OWASPExpansion("[HIGH] Missing header", []string{" fix a ", "fix b"}, 0)
	if sev != "high" || title != "Missing header" || rem != "fix a" {
		t.Fatalf("got (%q,%q,%q)", sev, title, rem)
	}
	// Index beyond list: single-entry fallback.
	_, _, rem = OWASPExpansion("[LOW] x", []string{"only fix"}, 5)
	if rem != "only fix" {
		t.Fatalf("single-entry fallback rem = %q", rem)
	}
	// Multi-entry list, index beyond: no remediation invented.
	_, _, rem = OWASPExpansion("plain finding", []string{"a", "b"}, 5)
	if rem != "" {
		t.Fatalf("rem = %q, want empty", rem)
	}
	// Unprefixed finding is info-level.
	if sev, _, _ := OWASPExpansion("plain", nil, 0); sev != "info" {
		t.Fatalf("unprefixed sev = %q, want info", sev)
	}
}

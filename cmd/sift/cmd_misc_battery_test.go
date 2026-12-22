package main

// cmd_misc_battery_test.go - pins small pure helpers shared by several
// commands: byte rendering, manifest lookup, branch naming, flag detection and
// header remediation text.

import (
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/intel"
)

// TestPrintableFallsBackToHexOnBinary: text stays text, anything non-printable
// becomes hex, and an empty field is empty.
func TestPrintableFallsBackToHexOnBinary(t *testing.T) {
	cases := map[string]string{
		"hello":    "hello",
		"":         "",
		"a\n":      "610a",
		"\x00":     "00",
		"\x7f":     "7f", // DEL is not printable
		"\xff\x01": "ff01",
	}
	for raw, want := range cases {
		if got := printable([]byte(raw)); got != want {
			t.Errorf("printable(%q) = %q, want %q", raw, got, want)
		}
	}
}

// TestHasPrefixEntryMatchesAnyPath: a prefix matches any manifest entry, and a
// miss is a miss.
func TestHasPrefixEntryMatchesAnyPath(t *testing.T) {
	m := intel.Manifest{Files: []intel.FileEntry{
		{Path: "templates/a.yaml"},
		{Path: "cve/db.json"},
	}}
	if !hasPrefixEntry(m, "templates/") {
		t.Error("templates/ was not found")
	}
	if hasPrefixEntry(m, "templates/a.yaml/extra") {
		t.Error("a longer string matched as a prefix")
	}
	if hasPrefixEntry(m, "rules/") {
		t.Error("rules/ matched nothing but reported a hit")
	}
	if hasPrefixEntry(intel.Manifest{}, "templates/") {
		t.Error("an empty manifest reported a hit")
	}
}

// TestProofBranchSuffixIsStableAndFallsBack: the branch suffix is the patch
// hash prefix, and a missing proof degrades to "review" instead of failing.
func TestProofBranchSuffixIsStableAndFallsBack(t *testing.T) {
	dir := t.TempDir()
	proof := filepath.Join(dir, "proof.json")
	if err := os.WriteFile(proof, []byte(`{"fixes":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(`{"fixes":1}`))
	want := hex.EncodeToString(sum[:4])
	got := proofBranchSuffix(fixOptions{proof: proof})
	if got != want || len(got) != 8 {
		t.Errorf("suffix = %q, want %q", got, want)
	}
	if again := proofBranchSuffix(fixOptions{proof: proof}); again != got {
		t.Errorf("not stable: %q then %q", got, again)
	}

	other := filepath.Join(dir, "other.json")
	if err := os.WriteFile(other, []byte(`{"fixes":2}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if proofBranchSuffix(fixOptions{proof: other}) == got {
		t.Error("different proofs share a suffix")
	}
	if got := proofBranchSuffix(fixOptions{proof: filepath.Join(dir, "absent.json")}); got != "review" {
		t.Errorf("missing proof suffix = %q, want review", got)
	}
}

// TestBrandSuffixOnlyWhenRecognized: an unnamed brand adds nothing, a named
// one is parenthesized verbatim.
func TestBrandSuffixOnlyWhenRecognized(t *testing.T) {
	if got := brandSuffix(""); got != "" {
		t.Errorf("empty brand = %q", got)
	}
	if got := brandSuffix("   "); got != "" {
		t.Errorf("blank brand = %q", got)
	}
	if got := brandSuffix("Uzcard"); got != " (Uzcard)" {
		t.Errorf("brand = %q", got)
	}
}

// TestStrRendersAny: templates call str on strings, nils and numbers.
func TestStrRendersAny(t *testing.T) {
	cases := []struct {
		in   any
		want string
	}{
		{"x", "x"},
		{nil, ""},
		{42, "42"},
		{1.5, "1.5"},
		{[]string{"a", "b"}, "[a b]"},
	}
	for _, c := range cases {
		if got := str(c.in); got != c.want {
			t.Errorf("str(%v) = %q, want %q", c.in, got, c.want)
		}
	}
}

// TestHasCertFlagsDetectsAnyParsedFlag: the guide is printed only when no flag
// was passed, so a single parsed flag must be detected.
func TestHasCertFlagsDetectsAnyParsedFlag(t *testing.T) {
	fs := flag.NewFlagSet("certificate", flag.ContinueOnError)
	fs.Bool("json", false, "")
	if hasCertFlags(fs) {
		t.Error("an empty flag set reports flags")
	}
	if err := fs.Parse([]string{"--json"}); err != nil {
		t.Fatal(err)
	}
	if !hasCertFlags(fs) {
		t.Error("a parsed flag was not detected")
	}
}

// TestHeaderRemediationIsHeaderSpecific: each known header gets its own
// advice (case-insensitively), and an unknown one gets the generic text.
func TestHeaderRemediationIsHeaderSpecific(t *testing.T) {
	if got := headerRemediation("STRICT-TRANSPORT-SECURITY"); !strings.Contains(got, "HSTS") {
		t.Errorf("HSTS advice = %q", got)
	}
	if got := headerRemediation("  referrer-policy "); !strings.Contains(got, "Referrer-Policy") {
		t.Errorf("referrer advice = %q", got)
	}
	if headerRemediation("content-security-policy") == headerRemediation("x-frame-options") {
		t.Error("two different headers share one remediation")
	}
	generic := headerRemediation("x-custom-header")
	if !strings.Contains(generic, "security header") {
		t.Errorf("generic advice = %q", generic)
	}
	if headerRemediation("x-custom-header") != headerRemediation("another-unknown") {
		t.Error("unknown headers should share the generic advice")
	}
}

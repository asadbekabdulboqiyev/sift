package compliance

// battery_test.go - behaviour pinned beyond the core mapping tests: registry
// data quality, evidence rendering, matching normalization and fail-closed
// multi-profile composition.

import (
	"strings"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/certificate"
)

// TestSupportedIsSortedUniqueAndLookupable: the CLI lists Supported() and
// feeds its ids straight back to Lookup, so the list must be sorted, unique
// and every id must resolve (also with case and surrounding spaces).
func TestSupportedIsSortedUniqueAndLookupable(t *testing.T) {
	ids := Supported()
	if len(ids) == 0 {
		t.Fatal("Supported() is empty")
	}
	for i := 1; i < len(ids); i++ {
		if ids[i-1] >= ids[i] {
			t.Fatalf("Supported() is not sorted and unique: %q then %q", ids[i-1], ids[i])
		}
	}
	for _, id := range ids {
		p, ok := Lookup(" " + strings.ToUpper(id) + " ")
		if !ok || p.ID != id {
			t.Errorf("Lookup(%q) = %q, %v; want the %q profile", id, p.ID, ok, id)
		}
	}
}

// TestProfileControlIDsAreUnique: a profile is a table keyed by control id;
// a duplicate id would silently collapse two requirements in the signed
// matrix (and in the generated mapping documents).
func TestProfileControlIDsAreUnique(t *testing.T) {
	for _, id := range Supported() {
		p, _ := Lookup(id)
		seen := map[string]bool{}
		for _, c := range p.Controls {
			if strings.TrimSpace(c.ID) == "" {
				t.Errorf("%s has a control without an id", id)
				continue
			}
			if seen[c.ID] {
				t.Errorf("%s repeats control id %q", id, c.ID)
			}
			seen[c.ID] = true
		}
	}
}

// TestEvidenceIsSortedCappedAndSeverityLabelled: one noisy control must not
// bloat the signed matrix - the evidence lists at most five findings, sorted,
// each with its uppercased severity (UNKNOWN when absent), and a "+N more"
// tail. Informational findings never appear.
func TestEvidenceIsSortedCappedAndSeverityLabelled(t *testing.T) {
	findings := []certificate.Finding{
		{ID: "DLP-007", Severity: "high"},
		{ID: "DLP-001", Severity: "critical"},
		{ID: "DLP-003"}, // no severity
		{ID: "DLP-002", Severity: "info"},
		{ID: "DLP-004", Severity: "medium"},
		{ID: "DLP-005", Severity: "low"},
		{ID: "DLP-006", Severity: "high"},
		{ID: "OTHER-1", Severity: "critical"},
	}
	rows, err := Map("pci-dss", findings, nil)
	if err != nil {
		t.Fatalf("Map: %v", err)
	}
	r := row(t, rows, "3.4.1")
	if r.Status != "FAIL" {
		t.Fatalf("3.4.1 status = %q, want FAIL", r.Status)
	}
	want := "DLP-001 (CRITICAL); DLP-003 (UNKNOWN); DLP-004 (MEDIUM); DLP-005 (LOW); DLP-006 (HIGH); +1 more"
	if r.Evidence != want {
		t.Errorf("evidence = %q\nwant        %q", r.Evidence, want)
	}
}

// TestCWEMatchingNormalizesPrefixBothWays: the registry may write "79" or
// "CWE-79" and the scanner may report either; matching must strip the prefix
// on both sides, and empty metadata must never match.
func TestCWEMatchingNormalizesPrefixBothWays(t *testing.T) {
	cases := []struct {
		want []string
		got  string
		ok   bool
	}{
		{[]string{"79"}, "CWE-79", true},
		{[]string{"CWE-79"}, "79", true},
		{[]string{"cwe-79"}, " cwe-79 ", true},
		{[]string{"79"}, "80", false},
		{[]string{"79"}, "", false},
		{[]string{"79"}, "CWE-", false},
		{nil, "79", false},
	}
	for _, c := range cases {
		if got := matchesCWE(c.want, c.got); got != c.ok {
			t.Errorf("matchesCWE(%v, %q) = %v, want %v", c.want, c.got, got, c.ok)
		}
	}
}

// TestPrefixMatchingIsCaseInsensitiveAndAnchored: a finding-ID prefix matches
// anywhere in the family but only at the start of the id ("GQL-" must not
// match "X-GQL-1"), case-insensitively.
func TestPrefixMatchingIsCaseInsensitiveAndAnchored(t *testing.T) {
	cases := []struct {
		want []string
		id   string
		ok   bool
	}{
		{[]string{"GQL-"}, "gql-001", true},
		{[]string{"gql-"}, "GQL-001", true},
		{[]string{"GQL-"}, "X-GQL-001", false},
		{[]string{"GQL-"}, "GQL", false},
		{[]string{"GQL-"}, "", false},
		{nil, "GQL-001", false},
	}
	for _, c := range cases {
		if got := matchesPrefix(c.want, c.id); got != c.ok {
			t.Errorf("matchesPrefix(%v, %q) = %v, want %v", c.want, c.id, got, c.ok)
		}
	}
}

// TestEmptyFindingMetadataNeverMatches: a finding with no id and no CWE must
// not fail every control - the matrix would turn all red on one blank row.
func TestEmptyFindingMetadataNeverMatches(t *testing.T) {
	rows, err := Map("pci-dss", []certificate.Finding{{ID: "", CWE: ""}}, nil)
	if err != nil {
		t.Fatalf("Map: %v", err)
	}
	for _, r := range rows {
		if r.Status == "FAIL" {
			t.Errorf("%s %s failed on an empty finding", r.Framework, r.ID)
		}
	}
}

// TestMultiStageControlRequiresEveryStage: a control evidenced by several
// stages is PASS only when all of them ran; otherwise NOT_TESTED names
// exactly the missing ones, in the profile's order.
func TestMultiStageControlRequiresEveryStage(t *testing.T) {
	rows, err := Map("pci-dss", nil, []string{"bas"})
	if err != nil {
		t.Fatalf("Map: %v", err)
	}
	r := row(t, rows, "11.4.1")
	if r.Status != "NOT_TESTED" {
		t.Fatalf("11.4.1 status = %q with only bas ran, want NOT_TESTED", r.Status)
	}
	if r.Evidence != "stage(s) did not run: bola, graphql, dlp" {
		t.Errorf("evidence = %q", r.Evidence)
	}
	rows, err = Map("pci-dss", nil, []string{"bas", "bola", "graphql", "dlp"})
	if err != nil {
		t.Fatalf("Map: %v", err)
	}
	r = row(t, rows, "11.4.1")
	if r.Status != "PASS" {
		t.Errorf("11.4.1 status = %q with every stage ran, want PASS", r.Status)
	}
	if r.Evidence != "no finding from stage(s) bas, bola, graphql, dlp" {
		t.Errorf("pass evidence = %q", r.Evidence)
	}
}

// TestStageNamesAreCaseInsensitive: operators and scripts spell stage names
// differently ("BAS", " bas "); the ran-set is normalized on both sides.
func TestStageNamesAreCaseInsensitive(t *testing.T) {
	rows, err := Map("pci-dss", nil, []string{"BAS", " Bola "})
	if err != nil {
		t.Fatalf("Map: %v", err)
	}
	if r := row(t, rows, "11.3.1"); r.Status != "PASS" {
		t.Errorf("11.3.1 status = %q with BAS ran, want PASS", r.Status)
	}
	if r := row(t, rows, "11.4.1"); r.Status != "NOT_TESTED" {
		t.Errorf("11.4.1 status = %q with bas and bola ran, want NOT_TESTED", r.Status)
	}
}

// TestMapManySkipsBlanksAndDuplicatesAndFailsClosed: one profile is mapped
// once whatever its spelling, blanks are skipped, and an unknown id returns
// an error instead of a partial matrix.
func TestMapManySkipsBlanksAndDuplicatesAndFailsClosed(t *testing.T) {
	rows, err := MapMany([]string{"", "PCI-DSS", " pci-dss ", "dora"}, nil, nil)
	if err != nil {
		t.Fatalf("MapMany: %v", err)
	}
	pci, _ := Lookup("pci-dss")
	dora, _ := Lookup("dora")
	if want := len(pci.Controls) + len(dora.Controls); len(rows) != want {
		t.Fatalf("MapMany returned %d rows, want %d (pci once + dora)", len(rows), want)
	}
	rows, err = MapMany([]string{"pci-dss", "nope"}, nil, nil)
	if err == nil || !strings.Contains(err.Error(), `unknown compliance profile "nope"`) {
		t.Fatalf("MapMany with an unknown id = %v, %v; want a named error", rows, err)
	}
	if rows != nil {
		t.Errorf("MapMany returned a partial matrix on error: %d rows", len(rows))
	}
}

// TestRowsKeepProfileNameAndControlOrder: every row carries the profile's
// exact framework name and the YAML control order (the signed matrix is read
// top to bottom), with no status upgraded without evidence.
func TestRowsKeepProfileNameAndControlOrder(t *testing.T) {
	for _, id := range Supported() {
		p, _ := Lookup(id)
		rows, err := Map(id, nil, nil)
		if err != nil {
			t.Fatalf("Map(%q): %v", id, err)
		}
		if len(rows) != len(p.Controls) {
			t.Fatalf("%s: %d rows for %d controls", id, len(rows), len(p.Controls))
		}
		for i, r := range rows {
			c := p.Controls[i]
			if r.ID != c.ID || r.Title != c.Title || r.Framework != p.Name {
				t.Errorf("%s row %d = %+v, want id %q title %q framework %q", id, i, r, c.ID, c.Title, p.Name)
			}
			if r.Status != "NOT_TESTED" {
				t.Errorf("%s %s status = %q with no findings and no stages, want NOT_TESTED", id, r.ID, r.Status)
			}
		}
	}
}

package certificate

// pdf_v6_sheet_test.go - the printed contract of the v6 sheet: exactly one
// duplex sheet (two pages) and English-only visible text.

import (
	"strings"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
)

// TestV6PDFIsAlwaysTwoPages pins the duplex contract: the front is the
// attestation, the back is the record, the seal and whatever annex fits.
func TestV6PDFIsAlwaysTwoPages(t *testing.T) {
	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	stress, err := IssueV6(kp,
		stressAssessment(160, "2026-12-19T15:44:01Z", "2026-12-19T16:46:04.5Z"),
		"", "stress", stressInstitutional("2026-12-19T00:00:00Z", "2027-03-19T00:00:00Z", strings.Repeat("ab", 32)))
	if err != nil {
		t.Fatalf("IssueV6: %v", err)
	}

	cases := map[string]*Certificate{
		"minimal": {
			Version:    VersionV6,
			Assessment: Assessment{Target: "https://bank.example/", SignedAt: "2026-12-21T10:00:00Z"},
		},
		"hostile": hostileV6Cert(),
		"stress":  stress,
	}
	for name, c := range cases {
		p, err := buildStyledCertV6PDF(c, nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := len(p.styledPages); got != v6MaxPages {
			t.Fatalf("%s: %d page(s), want exactly %d for duplex printing", name, got, v6MaxPages)
		}
	}
}

// TestV6PDFPrintsEnglishOnly feeds Cyrillic and CJK through the printable
// fields: the sheet must show Latin transliteration, never the original script
// and never a tofu glyph.
func TestV6PDFPrintsEnglishOnly(t *testing.T) {
	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	a := Assessment{
		Tool: "Sift", ToolVersion: "3.0.0",
		Target: "https://bank.example/Хавфсизлик",
		Scope:  "public", Started: "2026-12-21T10:00:00Z", Ended: "2026-12-21T10:00:01Z", Duration: "1s",
		Grade: "B", Verdict: "MODERATE RISK",
		Counts: Counts{High: 1, Medium: 1},
		Findings: []Finding{
			{ID: "F-1", Severity: "high", Title: "Банк тизимидаги хато 日本語", Evidence: "Қўшимча маълумот ☃"},
			{ID: "F-2", Severity: "medium", Title: "Иккинчи топилма"},
		},
		DocumentSHA: strings.Repeat("ab", 32),
		SignedAt:    "2026-12-21T10:00:01Z",
	}
	c, err := IssueV6(kp, a, "", "english-only", DefaultInstitutional(a, "Sift assessment"))
	if err != nil {
		t.Fatalf("IssueV6: %v", err)
	}

	_, all := v6DrawnLines(t, c)
	// Joined with spaces: a wrapped title continues on the next line.
	joined := strings.Join(all, " ")
	for _, line := range all {
		for _, r := range line {
			if r > 0x7f {
				if _, ok := winAnsi(r); !ok {
					t.Fatalf("non-Latin rune %q survived on the sheet: %q", r, line)
				}
			}
		}
	}
	for _, want := range []string{"Khavfsizlik", "Bank tizimidagi khato", "Qo'shimcha ma'lumot", "Ikkinchi topilma"} {
		if !strings.Contains(joined, want) {
			t.Errorf("transliteration %q missing from the sheet", want)
		}
	}
	if strings.Contains(joined, "日本語") {
		t.Error("CJK text reached the sheet")
	}
}

// TestV6HTMLPrintsEnglishOnly keeps the browser copy in step with the PDF.
func TestV6HTMLPrintsEnglishOnly(t *testing.T) {
	c := hostileV6Cert()
	c.Assessment.Target = "https://bank.example/Хавфсизлик"
	c.Assessment.Findings[0].Title = "Банк тизимидаги хато"

	doc := HTML(c)
	if strings.ContainsRune(doc, 'Х') || strings.ContainsRune(doc, 'а') {
		t.Fatal("Cyrillic reached the v6 HTML")
	}
	if !strings.Contains(doc, "Khavfsizlik") {
		t.Error("the HTML does not carry the transliteration")
	}
}

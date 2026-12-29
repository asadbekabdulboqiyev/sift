package sarifexport

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBuildAndWriteSARIF(t *testing.T) {
	doc := Build("sift-scan", "1.0.0", []Finding{{RuleID: "SIFT.TLS.WEAK", Severity: "high", Title: "Weak TLS", Description: "TLS1.0 enabled", Location: "https://example.com"}})
	if doc.Version != "2.1.0" {
		t.Fatalf("version=%s", doc.Version)
	}
	if len(doc.Runs) != 1 || len(doc.Runs[0].Results) != 1 {
		t.Fatalf("runs=%+v", doc.Runs)
	}
	if doc.Runs[0].Results[0].Level != "error" {
		t.Fatalf("level=%s", doc.Runs[0].Results[0].Level)
	}
	p := filepath.Join(t.TempDir(), "out.sarif")
	if err := WriteFile(p, doc); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	if len(b) == 0 {
		t.Fatal("empty")
	}
}

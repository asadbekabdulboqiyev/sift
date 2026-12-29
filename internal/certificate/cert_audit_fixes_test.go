package certificate

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
)

func TestHeaderGradeEqualsSummaryGrade(t *testing.T) {
	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	a := Assessment{
		Tool: "Sift", ToolVersion: "dev", Target: "https://example.com", Scope: "black-box",
		Started: now.Add(-time.Minute).Format(time.RFC3339), Ended: now.Format(time.RFC3339), Duration: "1m0s",
		RiskScore: 45, Grade: "C+", Verdict: "MEDIUM RISK -- Remediation recommended",
		Counts:   Counts{High: 1, Medium: 1},
		Findings: []Finding{{Severity: "high", Title: "X", Evidence: "e"}, {Severity: "medium", Title: "Y", Evidence: "e2"}},
		Issuer:   "tester", SignedAt: now.Format(time.RFC3339),
	}
	cert, err := IssueV4(kp, a, "", "run-1")
	if err != nil {
		t.Fatal(err)
	}
	// Single source of truth: no C+ drift, grade/verdict aligned.
	if cert.Assessment.Grade != "D" {
		t.Fatalf("assessment grade=%q want D", cert.Assessment.Grade)
	}
	if cert.Assessment.Verdict != "HIGH RISK" {
		t.Fatalf("assessment verdict=%q want HIGH RISK", cert.Assessment.Verdict)
	}
	html := cert.HTML
	if !containsAll(html, "D", "HIGH RISK") {
		t.Fatalf("html missing canonical grade/verdict")
	}
	if containsAny(html, "GRADE C+", "MEDIUM RISK -- Remediation recommended") {
		t.Fatalf("html contains contradictory grade/verdict")
	}
}

func TestCalculateAssuranceGradeDeterministic(t *testing.T) {
	g, r := CalculateAssuranceGrade(0, 1, 1, 0, 55, 70, 50)
	if g != "D" || r != "HIGH RISK" {
		t.Fatalf("got %s/%s", g, r)
	}
	g2, r2 := CalculateAssuranceGrade(1, 0, 0, 0, 20, 0, 0)
	if g2 != "F" || r2 != "CRITICAL RISK" {
		t.Fatalf("critical got %s/%s", g2, r2)
	}
}

func TestVerifySealedCertificateEndToEnd(t *testing.T) {
	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	a := Assessment{
		Tool: "Sift", ToolVersion: "dev", Target: "https://example.com", Scope: "offline demo",
		Started: now.Add(-time.Second).Format(time.RFC3339Nano), Ended: now.Format(time.RFC3339Nano), Duration: "1s",
		RiskScore: 10, Grade: "A", Verdict: "LOW RISK",
		Issuer: "tester", SignedAt: now.Format(time.RFC3339Nano),
	}
	cert, err := IssueV4(kp, a, "", "run-1")
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(cert); err != nil {
		t.Fatalf("verify: %v", err)
	}
	// CLI end-to-end: write file and run `sift verify`.
	dir := t.TempDir()
	path := filepath.Join(dir, "cert.json")
	b, err := json.MarshalIndent(cert, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	b = append(b, '\n')
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "run", "./cmd/sift", "verify", path, "--allow-unpinned")
	cmd.Dir = filepath.Clean("../..")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("sift verify failed: %v\n%s", err, out)
	}
	if !strings.Contains(strings.ToLower(string(out)), "valid") {
		t.Fatalf("verify output missing valid: %s", out)
	}
}

func containsAll(s string, subs ...string) bool {
	for _, sub := range subs {
		if !strings.Contains(s, sub) {
			return false
		}
	}
	return true
}
func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

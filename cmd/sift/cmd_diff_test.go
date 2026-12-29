package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/certificate"
)

func signedCertBytes(t *testing.T, target string, risk int, grade string, findings []certificate.Finding) []byte {
	t.Helper()
	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	counts := certificate.Counts{}
	for _, f := range findings {
		switch f.Severity {
		case "critical":
			counts.Critical++
		case "high":
			counts.High++
		case "medium":
			counts.Medium++
		case "low":
			counts.Low++
		default:
			counts.Info++
		}
	}
	a := certificate.NewFromPentest(target, "full", "Sift", "dev", risk, grade, "VERDICT",
		counts, 8, "2026-01-01T00:00:00Z", "2026-01-01T00:01:00Z", "1m")
	a.Findings = findings
	c, err := certificate.Issue(kp, a, "", "exp-1")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	b, err := c.MarshalJSON()
	if err != nil {
		t.Fatalf("MarshalJSON: %v", err)
	}
	return b
}

func TestLoadAndVerifyCertFile_FailClosedOnTamper(t *testing.T) {
	dir := t.TempDir()
	oldPath := filepath.Join(dir, "old.json")
	newPath := filepath.Join(dir, "new.json")
	if err := os.WriteFile(oldPath, signedCertBytes(t, "https://a.example", 60, "C", nil), 0o644); err != nil {
		t.Fatal(err)
	}
	b := signedCertBytes(t, "https://a.example", 10, "A", nil)
	// Tamper signed payload.
	for i := 0; i < len(b)-10; i++ {
		if b[i] == '1' && b[i+1] == '0' {
			b[i] = '9'
			b[i+1] = '9'
			break
		}
	}
	if err := os.WriteFile(newPath, b, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadAndVerifyCertFile(oldPath); err != nil {
		t.Fatalf("old should verify: %v", err)
	}
	if _, err := loadAndVerifyCertFile(newPath); err == nil {
		t.Fatal("expected tampered cert to fail verification")
	}
}

func TestComputeCertDiff_FindingAndRiskDeltas(t *testing.T) {
	oldCert, err := certificate.VerifyBytes(signedCertBytes(t, "https://a.example", 62, "C", []certificate.Finding{
		{ID: "HDR-001", Severity: "medium", Title: "Missing HSTS", URL: "https://a.example"},
		{ID: "A02-01", Severity: "high", Title: "HTTP no redirect", URL: "https://a.example"},
	}))
	if err != nil {
		t.Fatal(err)
	}
	newCert, err := certificate.VerifyBytes(signedCertBytes(t, "https://a.example", 20, "A", []certificate.Finding{
		{ID: "HDR-001", Severity: "medium", Title: "Missing HSTS", URL: "https://a.example"},
		{ID: "NEW-001", Severity: "critical", Title: "SQLi", URL: "https://a.example/login"},
	}))
	if err != nil {
		t.Fatal(err)
	}
	d := computeCertDiff("old.json", "new.json", oldCert, newCert, 0)
	if d.Assurance.OldRiskScore != 62 || d.Assurance.NewRiskScore != 20 || d.Assurance.RiskDelta != -42 {
		t.Fatalf("unexpected assurance diff: %+v", d.Assurance)
	}
	if len(d.Findings.New) != 1 || d.Findings.New[0].ID != "NEW-001" {
		t.Fatalf("new findings: %+v", d.Findings.New)
	}
	if len(d.Findings.Fixed) != 1 || d.Findings.Fixed[0].ID != "A02-01" {
		t.Fatalf("fixed findings: %+v", d.Findings.Fixed)
	}
	if len(d.Findings.Unchanged) != 1 || d.Findings.Unchanged[0].ID != "HDR-001" {
		t.Fatalf("unchanged findings: %+v", d.Findings.Unchanged)
	}
	if d.Findings.NewCriticalHigh != 1 {
		t.Fatalf("new critical/high=%d", d.Findings.NewCriticalHigh)
	}
	if !d.Regression.HasRegression {
		t.Fatalf("expected regression due to new critical finding")
	}
}

func TestEvaluateRegression_Threshold(t *testing.T) {
	d := certDiff{}
	pct := 12.0
	d.Performance.LatencyP99MS = metricDelta{Available: true, DeltaPct: &pct}
	r := evaluateRegression(d, 10)
	if !r.HasRegression {
		t.Fatal("expected p99 regression")
	}
	r2 := evaluateRegression(d, 15)
	if r2.HasRegression {
		t.Fatal("should not regress above threshold")
	}
}

func TestComputeCertDiff_NormalizesLoopbackEphemeralPorts(t *testing.T) {
	oldCert, err := certificate.VerifyBytes(signedCertBytes(t, "http://127.0.0.1:1111", 40, "B", []certificate.Finding{
		{ID: "HDR-001", Severity: "medium", Title: "Missing security headers", URL: "http://127.0.0.1:1111/api/users?id=1"},
	}))
	if err != nil {
		t.Fatal(err)
	}
	newCert, err := certificate.VerifyBytes(signedCertBytes(t, "http://127.0.0.1:2222", 40, "B", []certificate.Finding{
		{ID: "HDR-001", Severity: "medium", Title: "Missing security headers", URL: "http://127.0.0.1:2222/api/users?id=1"},
	}))
	if err != nil {
		t.Fatal(err)
	}
	d := computeCertDiff("old.json", "new.json", oldCert, newCert, 0)
	if len(d.Findings.New) != 0 || len(d.Findings.Fixed) != 0 || len(d.Findings.Unchanged) != 1 {
		t.Fatalf("expected unchanged finding after loopback normalization, got new=%d fixed=%d unchanged=%d", len(d.Findings.New), len(d.Findings.Fixed), len(d.Findings.Unchanged))
	}
}

func TestComputeCertDiff_NormalizesDefaultPorts(t *testing.T) {
	oldCert, err := certificate.VerifyBytes(signedCertBytes(t, "https://a.example", 40, "B", []certificate.Finding{
		{ID: "HDR-001", Severity: "medium", Title: "Missing security headers", URL: "https://a.example:443/"},
	}))
	if err != nil {
		t.Fatal(err)
	}
	newCert, err := certificate.VerifyBytes(signedCertBytes(t, "https://a.example", 40, "B", []certificate.Finding{
		{ID: "HDR-001", Severity: "medium", Title: "Missing security headers", URL: "https://a.example/"},
	}))
	if err != nil {
		t.Fatal(err)
	}
	d := computeCertDiff("old.json", "new.json", oldCert, newCert, 0)
	if len(d.Findings.New) != 0 || len(d.Findings.Fixed) != 0 || len(d.Findings.Unchanged) != 1 {
		t.Fatalf("expected unchanged finding after default-port normalization, got new=%d fixed=%d unchanged=%d", len(d.Findings.New), len(d.Findings.Fixed), len(d.Findings.Unchanged))
	}
}

func TestComputeCertDiff_NormalizesQueryOrder(t *testing.T) {
	oldCert, err := certificate.VerifyBytes(signedCertBytes(t, "https://a.example", 40, "B", []certificate.Finding{
		{ID: "HDR-001", Severity: "medium", Title: "Missing security headers", URL: "https://a.example/api?b=2&a=1"},
	}))
	if err != nil {
		t.Fatal(err)
	}
	newCert, err := certificate.VerifyBytes(signedCertBytes(t, "https://a.example", 40, "B", []certificate.Finding{
		{ID: "HDR-001", Severity: "medium", Title: "Missing security headers", URL: "https://a.example/api?a=1&b=2"},
	}))
	if err != nil {
		t.Fatal(err)
	}
	d := computeCertDiff("old.json", "new.json", oldCert, newCert, 0)
	if len(d.Findings.New) != 0 || len(d.Findings.Fixed) != 0 || len(d.Findings.Unchanged) != 1 {
		t.Fatalf("expected unchanged finding after query normalization, got new=%d fixed=%d unchanged=%d", len(d.Findings.New), len(d.Findings.Fixed), len(d.Findings.Unchanged))
	}
}

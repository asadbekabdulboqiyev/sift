package main

// cmd_certificate_templates_test.go proves a `sift templates --json` result can
// be certified like a pentest report: the CLI detects the shape, the shared
// scoring ladder grades it, and the issued ss-cert/v3 certificate carries the
// template evidence tuple and verifies.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/certificate"
)

func TestCertificateCLIIssuesFromTemplatesReport(t *testing.T) {
	t.Setenv("SIFT_HOME", t.TempDir())
	dir := t.TempDir()

	report := []byte(`{
		"target": "http://127.0.0.1:8120",
		"templates": 2,
		"found": 1,
		"findings": [
			{"id": "t-high", "severity": "high", "title": "Exposed admin", "category": "template",
			 "url": "http://127.0.0.1:8120/admin", "cwe": "CWE-200", "confidence": "confirmed",
			 "evidence": "HTTP 200", "remediation": "restrict access",
			 "poc": "curl -s http://127.0.0.1:8120/admin"}
		],
		"started_at": "2026-12-08T17:00:00Z",
		"duration": 1500000000
	}`)
	reportPath := filepath.Join(dir, "templates.json")
	if err := os.WriteFile(reportPath, report, 0o644); err != nil {
		t.Fatalf("write report: %v", err)
	}
	out := filepath.Join(dir, "cert")

	res := runCommandFn(t, cmdCertificate, "certificate", "--out", out, reportPath)
	if res.code != 0 {
		t.Fatalf("issue exit = %d, stdout = %s, stderr = %s", res.code, res.stdout, res.stderr)
	}
	if !strings.Contains(res.stdout, "Certificate issued") {
		t.Errorf("issue output = %q", res.stdout)
	}
	// One high finding: the ladder must not report a clean run.
	if strings.Contains(res.stdout, "CLEAN") {
		t.Errorf("one high finding reported as CLEAN: %q", res.stdout)
	}

	certPath := out + ".json"
	data, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("read certificate: %v", err)
	}
	var c certificate.Certificate
	if err := json.Unmarshal(data, &c); err != nil {
		t.Fatalf("decode certificate: %v", err)
	}
	if c.Version != certificate.VersionV6 {
		t.Errorf("version = %q, want %q", c.Version, certificate.VersionV6)
	}
	if c.Assessment.Profile != "templates" {
		t.Errorf("profile = %q, want templates", c.Assessment.Profile)
	}
	if len(c.Assessment.Findings) != 1 {
		t.Fatalf("findings = %d", len(c.Assessment.Findings))
	}
	f := c.Assessment.Findings[0]
	if f.URL == "" || f.CWE != "CWE-200" || f.PoC == "" || f.Remediation == "" {
		t.Errorf("v3 evidence tuple lost: %+v", f)
	}

	res = runCommandFn(t, cmdCertificate, "certificate", certPath, "--allow-unpinned")
	if res.code != 0 {
		t.Fatalf("verify exit = %d, stdout = %s, stderr = %s", res.code, res.stdout, res.stderr)
	}
	if !strings.Contains(res.stdout, "VALID") {
		t.Errorf("verify output = %q", res.stdout)
	}
}

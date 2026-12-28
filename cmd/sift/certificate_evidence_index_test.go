package main

// certificate_evidence_index_test.go — the --evidence-index sidecar of
// `Sift certificate --v6` (roadmap 4.3): a machine-readable projection of the
// signed compliance matrix that pairs every control with its proving tests.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeEvidenceTestReport(t *testing.T, dir string) string {
	t.Helper()
	report := []byte(`{
		"target": "https://example.com",
		"started_at": "2026-11-07T08:00:00Z",
		"duration": 60000000000,
		"risk_score": 12,
		"grade": "B",
		"verdict": "PASS",
		"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0,
		"owasp_pass": 0
	}`)
	path := filepath.Join(dir, "pentest.json")
	if err := os.WriteFile(path, report, 0o644); err != nil {
		t.Fatalf("write report: %v", err)
	}
	return path
}

func TestCertificateCLIEvidenceIndex(t *testing.T) {
	home := t.TempDir()
	t.Setenv("SIFT_HOME", home)
	dir := t.TempDir()
	reportPath := writeEvidenceTestReport(t, dir)
	out := filepath.Join(dir, "cert")
	indexPath := filepath.Join(dir, "evidence-index.json")

	res := runCommandFn(t, cmdCertificate, "certificate", "--out", out, "--v6", "--evidence-index", indexPath, reportPath)
	if res.code != 0 {
		t.Fatalf("issue exit = %d, stdout = %s, stderr = %s", res.code, res.stdout, res.stderr)
	}

	raw, err := os.ReadFile(indexPath)
	if err != nil {
		t.Fatalf("read evidence index: %v", err)
	}
	var doc struct {
		Schema        string `json:"schema"`
		CertificateID string `json:"certificate_id"`
		Target        string `json:"target"`
		Controls      []struct {
			Framework string   `json:"framework"`
			ID        string   `json:"id"`
			Status    string   `json:"status"`
			Evidence  string   `json:"evidence"`
			Tests     []string `json:"tests"`
		} `json:"controls"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("evidence index is not valid JSON: %v", err)
	}
	if doc.Schema != "sift-evidence-index/v1" {
		t.Errorf("schema = %q", doc.Schema)
	}
	if doc.Target != "https://example.com" {
		t.Errorf("target = %q", doc.Target)
	}
	if doc.CertificateID == "" {
		t.Error("certificate_id is empty")
	}

	// The id must be the one the signed certificate carries, not a fresh one.
	certRaw, err := os.ReadFile(out + ".json")
	if err != nil {
		t.Fatalf("read certificate: %v", err)
	}
	var cert struct {
		CertificateID string `json:"certificate_id"`
	}
	if err := json.Unmarshal(certRaw, &cert); err != nil {
		t.Fatalf("certificate is not valid JSON: %v", err)
	}
	if doc.CertificateID != cert.CertificateID {
		t.Errorf("index certificate_id %q != signed %q", doc.CertificateID, cert.CertificateID)
	}

	if len(doc.Controls) < 5 {
		t.Fatalf("only %d controls in the index; the v6 baseline alone is 5", len(doc.Controls))
	}
	valid := map[string]bool{"PASS": true, "FAIL": true, "NOT_TESTED": true}
	sawCBU, sawPCI := false, false
	for _, r := range doc.Controls {
		if !valid[r.Status] {
			t.Errorf("control %s %s has status %q", r.Framework, r.ID, r.Status)
		}
		switch r.Framework {
		case "Data Localization O'RQ-547":
			sawCBU = true
			if len(r.Tests) == 0 {
				t.Errorf("the canonicalized O'RQ-547 row has no tests: %+v", r)
			}
		case "PCI-DSS v4.0":
			if r.ID == "6.2.4" {
				sawPCI = true
				if len(r.Tests) == 0 {
					t.Errorf("the PCI-DSS 6.2.4 row has no tests")
				}
				if r.Status != "NOT_TESTED" {
					t.Errorf("an unmeasured baseline row must stay NOT_TESTED, got %q", r.Status)
				}
			}
		}
	}
	if !sawCBU {
		t.Error("the canonicalized O'RQ-547 row is missing from the index")
	}
	if !sawPCI {
		t.Error("the PCI-DSS 6.2.4 baseline row is missing from the index")
	}
}

// The index is a v6 projection: asking for it with a v5 layout must fail
// before anything is signed.
func TestCertificateCLIEvidenceIndexRejectsV5(t *testing.T) {
	home := t.TempDir()
	t.Setenv("SIFT_HOME", home)
	dir := t.TempDir()
	reportPath := writeEvidenceTestReport(t, dir)

	res := runCommandFn(t, cmdCertificate, "certificate", "--out", filepath.Join(dir, "cert"), "--v5", "--evidence-index", filepath.Join(dir, "idx.json"), reportPath)
	if res.code == 0 {
		t.Fatalf("v5 + --evidence-index succeeded: %s", res.stdout)
	}
	if !strings.Contains(res.stderr, "evidence-index") && !strings.Contains(res.stdout, "evidence-index") {
		t.Errorf("error does not mention --evidence-index: stderr=%q stdout=%q", res.stderr, res.stdout)
	}
}

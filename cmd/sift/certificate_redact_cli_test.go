package main

// certificate_redact_cli_test.go - the ss-cert/v7 CLI path: claim extraction
// from a report, the redact/verify round trip through the real dispatch, and
// the strict JSON rules shared with the Python and JavaScript verifiers.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
)

func TestClaimsFromReportCertificate(t *testing.T) {
	raw := []byte(`{
	  "assessment": {
	    "target": "https://bank.uz",
	    "grade": "B",
	    "risk_score": 42,
	    "verdict": "ACTION REQUIRED",
	    "counts": {"critical": 0, "high": 2, "medium": 1, "low": 0, "info": 3},
	    "owasp_pass": 4,
	    "findings": [
	      {"id": "F-1", "severity": "high", "title": "SQL injection", "url": "https://bank.uz/api/x"},
	      {"id": "F-2", "severity": "critical", "title": "Auth bypass", "cwe": "CWE-287"}
	    ],
	    "compliance": [{"framework": "PCI-DSS v4.0", "id": "6.2.4", "status": "FAIL"}],
	    "capacity": {"source": "staircase", "measured": true, "max_safe_rps": 450.5, "crash_rps": 700}
	  },
	  "institutional": {
	    "assurance_grade": "B",
	    "mode": "load+pentest",
	    "subject_uri": "https://bank.uz",
	    "merkle_root": "deadbeef",
	    "compliance_matrix": [{"framework": "ISO/IEC 27001:2022", "id": "A.8.26", "status": "PASS"}],
	    "quorum_signoffs": [{"officer": "A. Karimov", "key_id": "abc123", "signed_at": "2026-12-21T00:00:00Z"}]
	  }
	}`)
	claims, err := claimsFromReport(raw)
	if err != nil {
		t.Fatalf("claimsFromReport: %v", err)
	}
	byName := map[string][]string{}
	for _, c := range claims {
		byName[c.Name] = append(byName[c.Name], c.Value)
	}
	for _, want := range []string{
		"grade", "risk_score", "verdict", "target",
		"sla:critical", "sla:high", "sla:max_safe_rps", "sla:crash_rps",
		"finding:high:F-1", "finding:critical:F-2",
		"compliance:PCI-DSS v4.0:6.2.4", "compliance:ISO/IEC 27001:2022:A.8.26",
		"evidence:merkle_root", "signoff:A. Karimov", "mode",
	} {
		if len(byName[want]) == 0 {
			t.Errorf("missing claim %q (have %v)", want, keys(byName))
		}
	}
	// The grade is deduplicated: assessment and institutional agree on B.
	if got := byName["grade"]; len(got) != 1 || got[0] != "B" {
		t.Errorf("grade claims = %v, want exactly [B]", got)
	}
	if got := byName["sla:max_safe_rps"]; len(got) != 1 || got[0] != "450.5" {
		t.Errorf("max_safe_rps = %v, want [450.5]", got)
	}
}

func keys(m map[string][]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestClaimsFromReportDirectClaims(t *testing.T) {
	claims, err := claimsFromReport([]byte(`{"claims":[{"name":"grade","value":"A"},{"name":"sla:p99_ms","value":"184"}]}`))
	if err != nil {
		t.Fatalf("claimsFromReport: %v", err)
	}
	if len(claims) != 2 {
		t.Fatalf("claims = %v", claims)
	}
}

func TestClaimsFromReportErrors(t *testing.T) {
	if _, err := claimsFromReport([]byte(`{}`)); err == nil || !strings.Contains(err.Error(), "no claims") {
		t.Errorf("empty report: %v", err)
	}
	if _, err := claimsFromReport([]byte(`{"claims":[{"name":"sla:p99_ms","value":"1"}]}`)); err == nil || !strings.Contains(err.Error(), "no grade") {
		t.Errorf("no grade: %v", err)
	}
	if _, err := claimsFromReport([]byte(`{"claims":[{"name":"grade","value":"A"},{"name":"grade","value":"F"}]}`)); err == nil || !strings.Contains(err.Error(), "ambiguous grade") {
		t.Errorf("ambiguous grade: %v", err)
	}
	if _, err := claimsFromReport([]byte(`not json`)); err == nil {
		t.Error("invalid JSON accepted")
	}
}

func TestRejectNonIntegerNumbers(t *testing.T) {
	for _, ok := range []string{
		`{"a":1,"b":[2,3],"c":{"d":-4},"e":"1.5 is a string"}`,
		`{"format":"ss-cert/v7"}`,
	} {
		if err := rejectNonIntegerNumbers([]byte(ok)); err != nil {
			t.Errorf("rejected valid document %s: %v", ok, err)
		}
	}
	for _, bad := range []string{
		`{"a":1.5}`,
		`{"a":1e3}`,
		`[0.0]`,
		`{"format":"ss-cert/v7"} trailing`,
	} {
		if err := rejectNonIntegerNumbers([]byte(bad)); err == nil {
			t.Errorf("accepted non-integer document %s", bad)
		}
	}
}

func TestCertificateRedactAndVerifyCLI(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("SIFT_HOME", filepath.Join(dir, "home")) // isolate the trust store

	claimsPath := filepath.Join(dir, "claims.json")
	claims := `{"claims":[
	  {"name":"grade","value":"A"},
	  {"name":"sla:p99_ms","value":"184"},
	  {"name":"compliance:pci-dss:3.4.1","value":"PASS"},
	  {"name":"finding:high:sqli","value":"https://bank.uz/api?q=1 OR 1=1"}
	]}`
	if err := os.WriteFile(claimsPath, []byte(claims), 0o644); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "key.pem")
	outPath := filepath.Join(dir, "proof.json")

	res := runCLIInProcess(t, "certificate", "redact", "--in", claimsPath, "--disclose", "grade,sla",
		"--out", outPath, "--key", keyPath, "--created-at", "2026-12-21T00:00:00Z")
	if res.code != 0 {
		t.Fatalf("redact exit %d\nstdout: %s\nstderr: %s", res.code, res.stdout, res.stderr)
	}
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "bank.uz") || strings.Contains(string(raw), "OR 1=1") {
		t.Fatal("the blinded finding leaked into the proof")
	}
	var bundle attest.RedactedBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		t.Fatal(err)
	}
	if err := attest.VerifyRedacted(&bundle); err != nil {
		t.Fatalf("written bundle does not verify: %v", err)
	}

	// Verify offline through the dispatch, unpinned (no trust store exists).
	res = runCLIInProcess(t, "certificate", outPath, "--allow-unpinned")
	if res.code != 0 || !strings.Contains(res.stdout, "VALID ss-cert/v7") {
		t.Fatalf("verify exit %d\nstdout: %s\nstderr: %s", res.code, res.stdout, res.stderr)
	}

	// A tampered disclosed claim is rejected.
	bundle.Disclosed[1].Value = "999"
	tampered, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	tamperedPath := filepath.Join(dir, "tampered.json")
	if err := os.WriteFile(tamperedPath, tampered, 0o644); err != nil {
		t.Fatal(err)
	}
	res = runCLIInProcess(t, "certificate", tamperedPath, "--allow-unpinned")
	if res.code != 1 || !strings.Contains(res.stderr, "INVALID") {
		t.Fatalf("tampered verify exit %d\nstdout: %s\nstderr: %s", res.code, res.stdout, res.stderr)
	}

	// --json is a machine-readable verdict on both paths.
	res = runCLIInProcess(t, "certificate", outPath, "--allow-unpinned", "--json")
	var report redactedVerifyJSON
	if err := json.Unmarshal([]byte(res.stdout), &report); err != nil || !report.Valid {
		t.Fatalf("json verify: err %v, report %+v", err, report)
	}
}

func TestCertificateRedactRejectsFloat(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("SIFT_HOME", filepath.Join(dir, "home"))
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`{"format":"ss-cert/v7","root":"x","leaf_count":1.5}`), 0o644); err != nil {
		t.Fatal(err)
	}
	res := runCLIInProcess(t, "certificate", bad, "--allow-unpinned")
	if res.code != 1 || !strings.Contains(res.stderr, "non-integer number") {
		t.Fatalf("float verify exit %d\nstdout: %s\nstderr: %s", res.code, res.stdout, res.stderr)
	}
}

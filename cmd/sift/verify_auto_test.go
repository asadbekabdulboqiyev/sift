package main

// verify_auto_test.go - `sift verify <file>` auto-detection across the five
// formats, and the `sift ui` flag validation.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/certificate"
)

// autoCert issues a genuine certificate and returns it with its keypair.
func autoCert(t *testing.T) (*certificate.Certificate, *attest.Keypair) {
	t.Helper()
	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	a := certificate.NewFromPentest("https://example.com", "full scope", "QA Lead", "0.16.6", 12, "B", "PASS",
		certificate.Counts{}, 10, "2026-12-12T08:00:00Z", "2026-12-12T08:01:00Z", "1m0s")
	c, err := certificate.Issue(kp, a, strings.Repeat("0", 64), "")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	return c, kp
}

func writeTemp(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestVerifyAutoDetectsCertificateJSON(t *testing.T) {
	c, _ := autoCert(t)
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	path := writeTemp(t, "cert.json", raw)
	res := driveCommand(t, "", cmdVerify, "verify", path)
	if res.code != 0 {
		t.Fatalf("exit = %d (stderr %s)", res.code, res.stderr)
	}
	for _, want := range []string{"VALID", "ss-cert", "serial", "grade", "signer"} {
		if !strings.Contains(res.stdout, want) {
			t.Errorf("stdout missing %q: %s", want, res.stdout)
		}
	}
}

func TestVerifyAutoDetectsTamperedCertificate(t *testing.T) {
	c, _ := autoCert(t)
	c.Assessment.RiskScore = 1 // no longer matches the signature
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	path := writeTemp(t, "tampered.json", raw)
	res := driveCommand(t, "", cmdVerify, "verify", path)
	if res.code != 1 {
		t.Fatalf("exit = %d, want 1", res.code)
	}
	if !strings.Contains(res.stdout, "INVALID / TAMPERED") {
		t.Fatalf("stdout = %s", res.stdout)
	}
}

func TestVerifyAutoDetectsX509PEM(t *testing.T) {
	c, _ := autoCert(t)
	pemBytes, err := certificate.ExportX509PEM(c)
	if err != nil {
		t.Fatalf("ExportX509PEM: %v", err)
	}
	path := writeTemp(t, "cert.pem", pemBytes)
	res := driveCommand(t, "", cmdVerify, "verify", path)
	if res.code != 0 {
		t.Fatalf("exit = %d (stdout %s stderr %s)", res.code, res.stdout, res.stderr)
	}
	if !strings.Contains(res.stdout, "X.509") || !strings.Contains(res.stdout, "VALID") {
		t.Fatalf("stdout = %s", res.stdout)
	}
}

func TestVerifyAutoDetectsAuditLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	lg, err := authz.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err := lg.Append(authz.Entry{Actor: "tester", Action: "verify", Allowed: true}); err != nil {
			t.Fatal(err)
		}
	}
	if err := lg.Close(); err != nil {
		t.Fatal(err)
	}
	res := driveCommand(t, "", cmdVerify, "verify", path)
	if res.code != 0 {
		t.Fatalf("exit = %d (stdout %s)", res.code, res.stdout)
	}
	if !strings.Contains(res.stdout, "audit log") || !strings.Contains(res.stdout, "VALID") {
		t.Fatalf("stdout = %s", res.stdout)
	}

	// Tamper one line: the chain must break.
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(raw), `"actor":"tester"`, `"actor":"mallory"`, 1)
	if tampered == string(raw) {
		t.Fatal("fixture did not contain the expected actor")
	}
	badPath := writeTemp(t, "audit-bad.jsonl", []byte(tampered))
	res = driveCommand(t, "", cmdVerify, "verify", badPath)
	if res.code != 1 || !strings.Contains(res.stdout, "INVALID / TAMPERED") {
		t.Fatalf("exit = %d stdout = %s", res.code, res.stdout)
	}
}

func TestVerifyAutoDetectsW3CVC(t *testing.T) {
	c, kp := autoCert(t)
	vc, err := certificate.ExportW3CVC(c, kp)
	if err != nil {
		t.Fatalf("ExportW3CVC: %v", err)
	}
	raw, err := json.Marshal(vc)
	if err != nil {
		t.Fatal(err)
	}
	path := writeTemp(t, "vc.json", raw)
	res := driveCommand(t, "", cmdVerify, "verify", path)
	if res.code != 0 {
		t.Fatalf("exit = %d (stdout %s)", res.code, res.stdout)
	}
	if !strings.Contains(res.stdout, "Verifiable Credential") || !strings.Contains(res.stdout, "VALID") {
		t.Fatalf("stdout = %s", res.stdout)
	}

	// Tamper the proof.
	vc.Proof.ProofValue = "z" + strings.Repeat("1", len(vc.Proof.ProofValue)-1)
	raw, _ = json.Marshal(vc)
	badPath := writeTemp(t, "vc-bad.json", raw)
	res = driveCommand(t, "", cmdVerify, "verify", badPath)
	if res.code != 1 || !strings.Contains(res.stdout, "INVALID / TAMPERED") {
		t.Fatalf("exit = %d stdout = %s", res.code, res.stdout)
	}
}

func TestVerifyAutoDetectsUnknownFile(t *testing.T) {
	path := writeTemp(t, "notes.bin", []byte("just some bytes that are not a document"))
	res := driveCommand(t, "", cmdVerify, "verify", path)
	if res.code != 1 || !strings.Contains(res.stdout, "unknown") {
		t.Fatalf("exit = %d stdout = %s", res.code, res.stdout)
	}
}

func TestUIRejectsBadMode(t *testing.T) {
	res := driveCommand(t, "", cmdUI, "ui", "--mode", "nope")
	if res.code != 1 {
		t.Fatalf("exit = %d, want 1", res.code)
	}
	if !strings.Contains(res.stderr, "banking or standalone") {
		t.Fatalf("stderr = %s", res.stderr)
	}
}

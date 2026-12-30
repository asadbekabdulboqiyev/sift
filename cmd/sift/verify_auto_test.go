package main

// verify_auto_test.go - `sift verify <file>` auto-detection across the five
// formats, and the `sift ui` flag validation.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/certificate"
	"github.com/asadbekabdulboqiyev/sift/internal/revocation"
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
	res := driveCommand(t, "", cmdVerify, "verify", "--allow-unpinned", path)
	if res.code != 0 {
		t.Fatalf("exit = %d (stderr %s stdout %s)", res.code, res.stderr, res.stdout)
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

// TestVerifyAutoDetectsCRL proves `sift verify <cert> --crl <list>` reports
// REVOKED for a listed certificate and accepts an unlisted one.
func TestVerifyAutoDetectsCRL(t *testing.T) {
	c, kp := autoCert(t)
	certPath := writeTemp(t, "cert.json", mustJSON(t, c))
	mkList := func(ids []string) string {
		t.Helper()
		list, err := revocation.SignStatusList(kp, ids, time.Date(2026, 12, 20, 18, 0, 0, 0, time.UTC))
		if err != nil {
			t.Fatal(err)
		}
		return writeTemp(t, "crl.json", mustJSON(t, list))
	}

	revoked := mkList([]string{c.CertificateID})
	res := driveCommand(t, "", cmdVerify, "verify", certPath, "--crl", revoked)
	if res.code != 1 {
		t.Fatalf("revoked certificate exit = %d, want 1 (stdout %s)", res.code, res.stdout)
	}
	if !strings.Contains(res.stdout, "REVOKED") {
		t.Fatalf("stdout = %s", res.stdout)
	}

	active := mkList([]string{"ss-cert-not-this-one"})
	res = driveCommand(t, "", cmdVerify, "verify", "--allow-unpinned", certPath, "--crl", active)
	if res.code != 0 {
		t.Fatalf("active certificate exit = %d, want 0 (stdout %s)", res.code, res.stdout)
	}
	if !strings.Contains(res.stdout, "not revoked") {
		t.Fatalf("stdout = %s", res.stdout)
	}

	// An unverifiable list fails closed.
	raw := []byte(`{"version":"sift-status/v1","issuer_key":"00","issued_at":"2026-12-20T18:00:00Z","revoked":[],"signature":"00"}`)
	badPath := writeTemp(t, "crl-bad.json", raw)
	res = driveCommand(t, "", cmdVerify, "verify", certPath, "--crl", badPath)
	if res.code != 1 || !strings.Contains(res.stdout, "CRL unverified") {
		t.Fatalf("bad CRL exit = %d stdout = %s", res.code, res.stdout)
	}
}

// mustJSON marshals v or fails.
func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// TestVerifyLifecycleBadge proves the verify summary surfaces the expiry
// watchdog: a certificate 6 days into a 7-day validity is EXPIRING SOON,
// while a comfortable validity stays quiet (VALID is the default, unprinted).
func TestVerifyLifecycleBadge(t *testing.T) {
	c, _ := autoCert(t)
	c.Institutional = nil
	c.ValidityPeriod = "7 days"
	c.Assessment.SignedAt = time.Now().Add(-6 * 24 * time.Hour).UTC().Format(time.RFC3339)
	s := certSummary("cert.json", "ss-cert", c, nil, "", false)
	if !strings.Contains(s.lifecycle, "EXPIRING SOON") {
		t.Fatalf("lifecycle = %q, want EXPIRING SOON", s.lifecycle)
	}
	c.ValidityPeriod = "90 days"
	if s := certSummary("cert.json", "ss-cert", c, nil, "", false); s.lifecycle != "" {
		t.Fatalf("lifecycle = %q, want no badge for a valid certificate", s.lifecycle)
	}
}

// TestUIDashboardArgvKeepsListenFlag pins the `sift ui --port` dispatch: the
// sub-binary receives the flag, not a bare address.
func TestUIDashboardArgvKeepsListenFlag(t *testing.T) {
	argv := uiDashboardArgv("127.0.0.1:18899")
	args := argv[2:]
	want := []string{"--listen", "127.0.0.1:18899"}
	if len(args) != len(want) {
		t.Fatalf("dashboard args = %v, want %v", args, want)
	}
	for i := range want {
		if args[i] != want[i] {
			t.Fatalf("dashboard args = %v, want %v", args, want)
		}
	}
}

// TestVerifyAutoRoutesVPMPBundle: the documented vpmp/v1 discriminator is the
// "format" member, so a bundle without the older manifest/schema_version keys
// must still reach the bundle verifier instead of "shape not recognized".
func TestVerifyAutoRoutesVPMPBundle(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "web", "trust-portal", "sample", "sift-demo-certificate.json"))
	if err != nil {
		t.Fatal(err)
	}
	path := writeTemp(t, "bundle.json", raw)
	res := driveCommand(t, "", cmdVerify, "verify", path)
	out := res.stdout + res.stderr
	if strings.Contains(out, "no certificate, credential or evidence bundle shape was recognized") {
		t.Fatalf("a vpmp/v1 bundle was not routed to the bundle verifier: %s", out)
	}
	// The bundle verifier runs (and fails closed: the demo issuer is not in
	// this test's trust store). Either its trust message or its format line
	// proves the routing; the auto-detect summary never mentions a trust anchor.
	if !strings.Contains(out, "trust anchor") && !strings.Contains(out, "vpmp/v1") {
		t.Fatalf("the bundle verifier did not run: stdout=%q stderr=%q code=%d", res.stdout, res.stderr, res.code)
	}
}

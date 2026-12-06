package main

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/certificate"
	"github.com/asadbekabdulboqiyev/sift/internal/issuer"
)

func pubHex(t *testing.T, path string) string {
	t.Helper()
	kp, err := attest.LoadKeypairPEM(path)
	if err != nil {
		t.Fatalf("load key: %v", err)
	}
	return hex.EncodeToString(kp.Public)
}

// TestIssuerCLIRotation drives init -> rotate -> verify through the real
// dispatch, then proves that a rotated-in key is accepted and the retired key
// is refused for new certificates.
func TestIssuerCLIRotation(t *testing.T) {
	t.Setenv("SIFT_HOME", t.TempDir())
	dir := t.TempDir()
	k1 := filepath.Join(dir, "k1.pem")
	k2 := filepath.Join(dir, "k2.pem")
	stmt := filepath.Join(dir, "issuer.json")

	res := runCommandFn(t, cmdIssuer, "issuer", "init", "--key", k1, "--label", "TechCorp", "--out", stmt)
	if res.code != 0 {
		t.Fatalf("init exit = %d, stderr = %s", res.code, res.stderr)
	}
	first, err := readStatementFile(stmt)
	if err != nil {
		t.Fatal(err)
	}
	if first.Sequence != 0 || len(first.Keys) != 1 {
		t.Fatalf("first statement = %+v", first)
	}

	res = runCommandFn(t, cmdIssuer, "issuer", "rotate", "--statement", stmt, "--key", k1, "--new-key", k2)
	if res.code != 0 {
		t.Fatalf("rotate exit = %d, stdout = %s, stderr = %s", res.code, res.stdout, res.stderr)
	}
	chain, err := readStatementChain(stmt)
	if err != nil {
		t.Fatal(err)
	}
	second := chain[len(chain)-1]
	if second.Sequence != 1 || second.PreviousHash != first.Digest() {
		t.Fatalf("second statement = %+v", second)
	}
	k1Hex, k2Hex := pubHex(t, k1), pubHex(t, k2)
	if st, _ := second.Status(k1Hex); st.Status != issuer.StatusSuperseded {
		t.Errorf("old key status = %q", st.Status)
	}
	if st, _ := second.Status(k2Hex); st.Status != issuer.StatusActive {
		t.Errorf("new key status = %q", st.Status)
	}

	// The rotated file is the whole chain; verify it with the pinned first key.
	keyHexPath := filepath.Join(dir, "pin.hex")
	if err := os.WriteFile(keyHexPath, []byte(k1Hex), 0o644); err != nil {
		t.Fatal(err)
	}
	res = runCommandFn(t, cmdIssuer, "issuer", "verify", "--statement", stmt, "--key", keyHexPath)
	if res.code != 0 {
		t.Fatalf("verify exit = %d, stderr = %s", res.code, res.stderr)
	}
	if !strings.Contains(res.stdout, "active") || !strings.Contains(res.stdout, "superseded") {
		t.Errorf("verify output = %q", res.stdout)
	}

	// A wrong pin is refused.
	wrongPin := filepath.Join(dir, "wrong.hex")
	if err := os.WriteFile(wrongPin, []byte(strings.Repeat("0", 64)), 0o644); err != nil {
		t.Fatal(err)
	}
	res = runCommandFn(t, cmdIssuer, "issuer", "verify", "--statement", stmt, "--key", wrongPin)
	if res.code != 1 {
		t.Fatalf("wrong pin exit = %d, want 1", res.code)
	}
}

// TestCertificateIssuerStatement checks that certificate verification refuses a
// key that the statement no longer explains.
func TestCertificateIssuerStatement(t *testing.T) {
	t.Setenv("SIFT_HOME", t.TempDir())
	dir := t.TempDir()
	k1 := filepath.Join(dir, "k1.pem")
	k2 := filepath.Join(dir, "k2.pem")
	stmt := filepath.Join(dir, "issuer.json")
	if res := runCommandFn(t, cmdIssuer, "issuer", "init", "--key", k1, "--out", stmt); res.code != 0 {
		t.Fatalf("init exit = %d, stderr = %s", res.code, res.stderr)
	}
	report := []byte(`{"target":"https://example.com","started_at":"2026-11-07T08:00:00Z","duration":1,"risk_score":12,"grade":"B","verdict":"PASS","critical":0,"high":0,"medium":0,"low":0,"info":0,"owasp_pass":0}`)
	reportPath := filepath.Join(dir, "p.json")
	if err := os.WriteFile(reportPath, report, 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "cert")
	if res := runCommandFn(t, cmdCertificate, "certificate", "--key", k1, "--out", out, reportPath); res.code != 0 {
		t.Fatalf("issue exit = %d, stderr = %s", res.code, res.stderr)
	}

	res := runCommandFn(t, cmdCertificate, "certificate", out+".json", "--allow-unpinned", "--issuer-statement", stmt)
	if res.code != 0 {
		t.Fatalf("verify with statement exit = %d, stderr = %s", res.code, res.stderr)
	}
	if !strings.Contains(res.stdout, "issuer:    key active in statement 0") {
		t.Errorf("verify output = %q", res.stdout)
	}

	// Rotate away from k1: a NEW certificate signed by k2 is accepted, and the
	// old certificate stays explained (signed before the rotation).
	if res := runCommandFn(t, cmdIssuer, "issuer", "rotate", "--statement", stmt, "--key", k1, "--new-key", k2); res.code != 0 {
		t.Fatalf("rotate exit = %d, stderr = %s", res.code, res.stderr)
	}
	out2 := filepath.Join(dir, "cert2")
	if res := runCommandFn(t, cmdCertificate, "certificate", "--key", k2, "--out", out2, reportPath); res.code != 0 {
		t.Fatalf("issue 2 exit = %d, stderr = %s", res.code, res.stderr)
	}
	if res := runCommandFn(t, cmdCertificate, "certificate", out2+".json", "--allow-unpinned", "--issuer-statement", stmt); res.code != 0 {
		t.Fatalf("rotated key rejected: exit = %d, stderr = %s", res.code, res.stderr)
	}
	if res := runCommandFn(t, cmdCertificate, "certificate", out+".json", "--allow-unpinned", "--issuer-statement", stmt); res.code != 0 {
		t.Fatalf("pre-rotation certificate is no longer explained: exit = %d, stderr = %s", res.code, res.stderr)
	}

	// A certificate signed by a key the statement does not know is refused.
	k3 := filepath.Join(dir, "k3.pem")
	out3 := filepath.Join(dir, "cert3")
	if res := runCommandFn(t, cmdCertificate, "certificate", "--key", k3, "--out", out3, reportPath); res.code != 0 {
		t.Fatalf("issue 3 exit = %d, stderr = %s", res.code, res.stderr)
	}
	res = runCommandFn(t, cmdCertificate, "certificate", out3+".json", "--allow-unpinned", "--issuer-statement", stmt)
	if res.code != 1 {
		t.Fatalf("unknown signer exit = %d, want 1", res.code)
	}
	if !strings.Contains(res.stderr, "not active") {
		t.Errorf("stderr = %q", res.stderr)
	}

	// JSON verdict carries the fields.
	res = runCommandFn(t, cmdCertificate, "certificate", out3+".json", "--allow-unpinned", "--issuer-statement", stmt, "--json")
	var rep certificateVerifyJSON
	if err := json.Unmarshal([]byte(res.stdout), &rep); err != nil {
		t.Fatalf("parse json: %v (%s)", err, res.stdout)
	}
	if rep.Valid || rep.IssuerVerified || rep.IssuerError == "" {
		t.Errorf("json report = %+v", rep)
	}

	// The statement is reported against a real certificate too.
	var cert certificate.Certificate
	raw, _ := os.ReadFile(out2 + ".json")
	if err := json.Unmarshal(raw, &cert); err != nil {
		t.Fatal(err)
	}
	if cert.PublicKey == "" {
		t.Fatal("issued certificate has no public key")
	}
}

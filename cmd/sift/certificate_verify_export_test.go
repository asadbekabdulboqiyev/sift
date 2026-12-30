package main

// certificate_verify_export_test.go - the CLI must verify the formats it
// exports (W3C VC, X.509 carrier) and the PDF signature it embeds, and reject
// a single edited byte in every one of them.

import (
	"archive/zip"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/certificate"
)

// issueTestCertificate issues a v6 certificate from a minimal pentest report
// and returns the certificate path (without extension).
func issueTestCertificate(t *testing.T, dir string) string {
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
	reportPath := filepath.Join(dir, "pentest.json")
	if err := os.WriteFile(reportPath, report, 0o644); err != nil {
		t.Fatalf("write report: %v", err)
	}
	out := filepath.Join(dir, "cert")
	res := runCommandFn(t, cmdCertificate, "certificate", "--out", out, reportPath)
	if res.code != 0 {
		t.Fatalf("issue exit = %d, stdout = %s, stderr = %s", res.code, res.stdout, res.stderr)
	}
	return out
}

func TestCertificateVerifyExportsTamper(t *testing.T) {
	t.Setenv("SIFT_HOME", t.TempDir())
	dir := t.TempDir()
	certPath := issueTestCertificate(t, dir) + ".json"

	vcPath := filepath.Join(dir, "cert-vc.json")
	if res := runCommandFn(t, cmdCertificate, "certificate", "export", certPath, "--format", "w3c-vc", "--out", vcPath); res.code != 0 {
		t.Fatalf("export vc exit = %d, stderr = %s", res.code, res.stderr)
	}
	x509Path := filepath.Join(dir, "cert-x509.pem")
	if res := runCommandFn(t, cmdCertificate, "certificate", "export", certPath, "--format", "x509-pem", "--out", x509Path); res.code != 0 {
		t.Fatalf("export x509 exit = %d, stderr = %s", res.code, res.stderr)
	}

	// Both exports verify when they are intact.
	if res := runCommandFn(t, cmdCertificate, "certificate", vcPath, "--allow-unpinned"); res.code != 0 || !strings.Contains(res.stdout, "VALID") {
		t.Fatalf("VC verify exit = %d, stdout = %s, stderr = %s", res.code, res.stdout, res.stderr)
	}
	if res := runCommandFn(t, cmdCertificate, "certificate", x509Path, "--allow-unpinned"); res.code != 0 || !strings.Contains(res.stdout, "VALID") {
		t.Fatalf("X.509 verify exit = %d, stdout = %s, stderr = %s", res.code, res.stdout, res.stderr)
	}

	// One edited byte inside the credential breaks its proof.
	vcRaw, err := os.ReadFile(vcPath)
	if err != nil {
		t.Fatal(err)
	}
	needle := []byte(`"PASS"`)
	idx := bytes.Index(vcRaw, needle)
	repl := byte('F')
	if idx < 0 {
		needle = []byte(`"LOW RISK"`)
		idx = bytes.Index(vcRaw, needle)
		repl = byte('X')
	}
	if idx < 0 {
		needle = []byte(`RISK`)
		idx = bytes.Index(vcRaw, needle)
		repl = byte('X')
	}
	if idx < 0 {
		t.Fatal("verdict not found in the credential")
	}
	vcRaw[idx+1] = repl
	if err := os.WriteFile(vcPath, vcRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	if res := runCommandFn(t, cmdCertificate, "certificate", vcPath, "--allow-unpinned"); res.code != 1 || !strings.Contains(res.stderr, "INVALID") {
		t.Fatalf("tampered VC exit = %d, stdout = %s, stderr = %s", res.code, res.stdout, res.stderr)
	}

	// One edited base64 byte breaks the carrier's signature.
	pemRaw, err := os.ReadFile(x509Path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(pemRaw), "\n")
	for i, line := range lines {
		if len(line) > 40 && !strings.HasPrefix(line, "-----") {
			b := []byte(line)
			if b[10] == 'A' {
				b[10] = 'B'
			} else {
				b[10] = 'A'
			}
			lines[i] = string(b)
			break
		}
	}
	if err := os.WriteFile(x509Path, []byte(strings.Join(lines, "\n")), 0o644); err != nil {
		t.Fatal(err)
	}
	if res := runCommandFn(t, cmdCertificate, "certificate", x509Path, "--allow-unpinned"); res.code != 1 || !strings.Contains(res.stderr, "INVALID") {
		t.Fatalf("tampered X.509 exit = %d, stdout = %s, stderr = %s", res.code, res.stdout, res.stderr)
	}
}

// A PDF that carries a signature dictionary must fail when the CMS blob is
// edited, even though /Contents lies outside the signed /ByteRange.
func TestCertificateVerifyPDFSignatureTamper(t *testing.T) {
	t.Setenv("SIFT_HOME", t.TempDir())
	dir := t.TempDir()
	base := issueTestCertificate(t, dir)
	pdfPath := base + ".pdf"
	pdf, err := os.ReadFile(pdfPath)
	if err != nil {
		t.Fatalf("read issued PDF: %v", err)
	}
	if res := runCommandFn(t, cmdCertificate, "certificate", pdfPath, "--allow-unpinned"); res.code != 0 || !strings.Contains(res.stdout, "VALID") {
		t.Fatalf("PDF verify exit = %d, stdout = %s, stderr = %s", res.code, res.stdout, res.stderr)
	}

	marker := []byte("/Contents <")
	idx := bytes.Index(pdf, marker)
	if idx < 0 {
		t.Fatal("the issued PDF carries no signature")
	}
	tampered := append([]byte{}, pdf...)
	p := idx + len(marker) + 10
	if tampered[p] == 'A' {
		tampered[p] = 'B'
	} else {
		tampered[p] = 'A'
	}
	badPath := filepath.Join(dir, "tampered.pdf")
	if err := os.WriteFile(badPath, tampered, 0o644); err != nil {
		t.Fatal(err)
	}
	if res := runCommandFn(t, cmdCertificate, "certificate", badPath, "--allow-unpinned"); res.code != 1 || !strings.Contains(res.stderr, "PDF signature") {
		t.Fatalf("tampered PDF exit = %d, stdout = %s, stderr = %s", res.code, res.stdout, res.stderr)
	}
}

// TestCertificateExportEvidenceBundle proves the CLI writes the same
// self-verifying zip as the dashboard, with every member the contract names.
func TestCertificateExportEvidenceBundle(t *testing.T) {
	t.Setenv("SIFT_HOME", t.TempDir())
	dir := t.TempDir()
	certPath := issueTestCertificate(t, dir) + ".json"
	out := filepath.Join(dir, "evidence.zip")
	if res := runCommandFn(t, cmdCertificate, "certificate", "export", certPath, "--format", "bundle", "--out", out); res.code != 0 {
		t.Fatalf("export bundle exit = %d, stderr = %s", res.code, res.stderr)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatalf("bundle is not a zip: %v", err)
	}
	files := map[string][]byte{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatal(err)
		}
		files[f.Name] = b
	}
	for _, name := range certificate.EvidenceMemberNames() {
		if len(files[name]) == 0 {
			t.Fatalf("bundle is missing %s (has %d members)", name, len(files))
		}
	}
	if _, err := certificate.VerifyBytes(files["cert.json"]); err != nil {
		t.Fatalf("bundled certificate does not verify: %v", err)
	}

	// Binary output to a terminal would corrupt it: --out is required.
	if res := runCommandFn(t, cmdCertificate, "certificate", "export", certPath, "--format", "bundle"); res.code == 0 {
		t.Fatal("--format bundle without --out was accepted")
	}
}

// TestEvidenceBundleVerifyScriptCommandsSucceed runs the exact commands
// verify.sh prints against a freshly exported bundle: the script is the
// product, so a single failing line would make the "self-verifying" claim
// false.
func TestEvidenceBundleVerifyScriptCommandsSucceed(t *testing.T) {
	t.Setenv("SIFT_HOME", t.TempDir())
	dir := t.TempDir()
	certPath := issueTestCertificate(t, dir) + ".json"
	out := filepath.Join(dir, "evidence.zip")
	if res := runCommandFn(t, cmdCertificate, "certificate", "export", certPath, "--format", "bundle", "--out", out); res.code != 0 {
		t.Fatalf("export bundle exit = %d, stderr = %s", res.code, res.stderr)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, f.Name), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"cert.json", "cert-vc.json", "cert-x509.pem", "cert.pdf"} {
		res := runCommandFn(t, cmdVerify, "verify", "--allow-unpinned", filepath.Join(dir, name))
		if res.code != 0 {
			t.Fatalf("verify.sh's `sift verify %s` failed: exit=%d stdout=%q stderr=%q", name, res.code, res.stdout, res.stderr)
		}
		if !strings.Contains(res.stdout, "VALID") {
			t.Fatalf("`sift verify %s` did not report VALID: %q", name, res.stdout)
		}
	}
}

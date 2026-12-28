package main

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/translog"
)

func TestCertificateCLIExplain(t *testing.T) {
	res := runCommandFn(t, cmdCertificate, "certificate", "--explain")
	if res.code != 0 {
		t.Fatalf("certificate --explain exit = %d, stderr = %s", res.code, res.stderr)
	}
	if !strings.Contains(res.stdout, "signed proof of a security assessment") {
		t.Errorf("guide output = %q", res.stdout)
	}
}

func TestCertificateCLIMissingFileFails(t *testing.T) {
	res := runCommandFn(t, cmdCertificate, "certificate", "/tmp/Sift-definitely-missing-"+strings.ReplaceAll(t.Name(), "/", "-")+".json")
	if res.code != 1 {
		t.Fatalf("missing file exit = %d, stderr = %s", res.code, res.stderr)
	}
	if !strings.Contains(res.stderr, "file not found") {
		t.Errorf("stderr = %q", res.stderr)
	}
}

func TestCertificateCLIIssueThenVerifyRoundTrip(t *testing.T) {
	home := t.TempDir()
	t.Setenv("SIFT_HOME", home)
	dir := t.TempDir()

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
	if !strings.Contains(res.stdout, "Certificate issued") {
		t.Errorf("issue output = %q", res.stdout)
	}

	certPath := out + ".json"
	// F-02: no issuer is pinned in this throwaway home, so the legacy
	// self-consistency check needs the explicit opt-out.
	res = runCommandFn(t, cmdCertificate, "certificate", certPath, "--allow-unpinned")
	if res.code != 0 {
		t.Fatalf("verify exit = %d, stdout = %s, stderr = %s", res.code, res.stdout, res.stderr)
	}
	if !strings.Contains(res.stdout, "VALID") {
		t.Errorf("verify output = %q", res.stdout)
	}
}

// An attestation bundle is verifiable evidence, just not a certificate. Pointing
// the operator at the wrong command is worse than saying nothing, so pin the
// exact invocation the CLI prints: `verify` requires --bundle.
func TestCertificateCLIAttestationBundleHint(t *testing.T) {
	dir := t.TempDir()
	bundle := filepath.Join(dir, "bundle.json")
	if err := os.WriteFile(bundle, []byte(`{"format":"vpmp/v1","workers":[],"aggregate":{},"signature":{"alg":"ed25519"}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	res := runCommandFn(t, cmdCertificate, "certificate", bundle)
	if res.code != 1 {
		t.Fatalf("exit = %d, want 1; stdout = %s", res.code, res.stdout)
	}
	if !strings.Contains(res.stderr, "attestation bundle") {
		t.Errorf("stderr should name the file as an attestation bundle: %q", res.stderr)
	}
	if want := "verify --bundle " + bundle; !strings.Contains(res.stderr, want) {
		t.Errorf("stderr should suggest %q; got %q", want, res.stderr)
	}
}

// TestCertificateCLITransparencyLifecycle proves the full loop: issuance
// anchors the certificate (and witnesses the head), verification checks the
// inclusion proof, and --require-transparency rejects an unanchored one.
func TestCertificateCLITransparencyLifecycle(t *testing.T) {
	home := t.TempDir()
	t.Setenv("SIFT_HOME", home)
	dir := t.TempDir()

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
	bundlePath := filepath.Join(dir, "cert.bundle.json")
	res := runCommandFn(t, cmdCertificate, "certificate", "--out", out, "--transparency", "--witness", "--bundle-out", bundlePath, reportPath)
	if res.code != 0 {
		t.Fatalf("issue exit = %d, stdout = %s, stderr = %s", res.code, res.stdout, res.stderr)
	}
	if !strings.Contains(res.stdout, "anchored") || !strings.Contains(res.stdout, "witness cosigned") {
		t.Errorf("issue output lacks transparency status: %q", res.stdout)
	}
	certPath := out + ".json"

	res = runCommandFn(t, cmdCertificate, "certificate", certPath, "--allow-unpinned", "--require-transparency")
	if res.code != 0 {
		t.Fatalf("verify exit = %d, stdout = %s, stderr = %s", res.code, res.stdout, res.stderr)
	}
	if !strings.Contains(res.stdout, "LOGGED") || !strings.Contains(res.stdout, "inclusion verified") {
		t.Errorf("verify output lacks the inclusion verdict: %q", res.stdout)
	}

	// Machine-readable report carries the same verdict.
	res = runCommandFn(t, cmdCertificate, "certificate", certPath, "--allow-unpinned", "--require-transparency", "--json")
	if res.code != 0 {
		t.Fatalf("json verify exit = %d, stderr = %s", res.code, res.stderr)
	}
	var rep certificateVerifyJSON
	if err := json.Unmarshal([]byte(res.stdout), &rep); err != nil {
		t.Fatalf("parse json report: %v (%s)", err, res.stdout)
	}
	if !rep.Valid || rep.Transparency == nil || !rep.Transparency.Verified || !rep.Transparency.Anchored {
		t.Errorf("json report = %+v (transparency %+v)", rep, rep.Transparency)
	}

	// The proof is embedded in the certificate itself: the single file
	// verifies on a machine with no log and no side bundle.
	rawCert, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rawCert), `"transparency"`) {
		t.Fatal("issued certificate does not embed the transparency proof")
	}
	offline := t.TempDir()
	t.Setenv("SIFT_HOME", offline)
	res = runCommandFn(t, cmdCertificate, "certificate", certPath, "--allow-unpinned", "--require-transparency")
	if res.code != 0 {
		t.Fatalf("embedded-proof verify exit = %d, stdout = %s, stderr = %s", res.code, res.stdout, res.stderr)
	}
	if !strings.Contains(res.stdout, "LOGGED") || !strings.Contains(res.stdout, "inclusion verified") {
		t.Errorf("embedded verify output = %q", res.stdout)
	}
	// The printed copy carries the same proof and verifies the same way.
	res = runCommandFn(t, cmdCertificate, "certificate", out+".pdf", "--allow-unpinned", "--require-transparency")
	if res.code != 0 {
		t.Fatalf("PDF embedded-proof verify exit = %d, stdout = %s, stderr = %s", res.code, res.stdout, res.stderr)
	}
	if !strings.Contains(res.stdout, "LOGGED") {
		t.Errorf("PDF verify output = %q", res.stdout)
	}

	// The HTML form verifies the same way (it embeds the signed JSON).
	res = runCommandFn(t, cmdCertificate, "certificate", out+".html", "--allow-unpinned", "--require-transparency")
	if res.code != 0 {
		t.Fatalf("HTML embedded-proof verify exit = %d, stdout = %s, stderr = %s", res.code, res.stdout, res.stderr)
	}
	if !strings.Contains(res.stdout, "LOGGED") {
		t.Errorf("HTML verify output = %q", res.stdout)
	}

	// Pinning the real log key still verifies; a wrong pin is refused.
	l, err := translog.Open(home)
	if err != nil {
		t.Fatal(err)
	}
	pinPath := filepath.Join(dir, "logkey.hex")
	if err := os.WriteFile(pinPath, []byte(hex.EncodeToString(l.PublicKey())), 0o644); err != nil {
		t.Fatal(err)
	}
	res = runCommandFn(t, cmdCertificate, "certificate", certPath, "--allow-unpinned", "--require-transparency", "--log-key", pinPath)
	if res.code != 0 {
		t.Fatalf("pinned log key verify exit = %d, stderr = %s", res.code, res.stderr)
	}
	badPin := filepath.Join(dir, "badkey.hex")
	if err := os.WriteFile(badPin, []byte(strings.Repeat("0", 64)), 0o644); err != nil {
		t.Fatal(err)
	}
	res = runCommandFn(t, cmdCertificate, "certificate", certPath, "--allow-unpinned", "--require-transparency", "--log-key", badPin)
	if res.code != 1 {
		t.Fatalf("wrong pinned log key exit = %d, want 1", res.code)
	}

	// A side bundle still works too.
	res = runCommandFn(t, cmdCertificate, "certificate", certPath, "--allow-unpinned", "--bundle", bundlePath, "--require-transparency")
	if res.code != 0 {
		t.Fatalf("offline bundle verify exit = %d, stderr = %s", res.code, res.stderr)
	}
	// A certificate with no embedded proof in that home has no log, so the
	// required policy fails.
	unanchored := filepath.Join(dir, "unanchored")
	if res := runCommandFn(t, cmdCertificate, "certificate", "--out", unanchored, reportPath); res.code != 0 {
		t.Fatalf("unanchored issue exit = %d, stderr = %s", res.code, res.stderr)
	}
	res = runCommandFn(t, cmdCertificate, "certificate", unanchored+".json", "--allow-unpinned", "--require-transparency")
	if res.code != 1 {
		t.Fatalf("no-log required verify exit = %d, want 1", res.code)
	}
	t.Setenv("SIFT_HOME", home)

	// A certificate issued without anchoring must fail the required policy.
	// It must be a DIFFERENT signed payload than the anchored one above:
	// certificate IDs (and the anchored payload hash) are deterministic in
	// signer key + SignedAt + target, so re-issuing the same report within
	// the same second reproduces the anchored payload exactly — and the
	// plain cert would then legitimately verify as logged.
	plainReport := strings.Replace(string(report), "2026-11-07T08:00:00Z", "2026-11-07T08:01:00Z", 1)
	plainReportPath := filepath.Join(dir, "pentest-plain.json")
	if err := os.WriteFile(plainReportPath, []byte(plainReport), 0o644); err != nil {
		t.Fatal(err)
	}
	plain := filepath.Join(dir, "plain")
	if res := runCommandFn(t, cmdCertificate, "certificate", "--out", plain, plainReportPath); res.code != 0 {
		t.Fatalf("plain issue exit = %d, stderr = %s", res.code, res.stderr)
	}
	res = runCommandFn(t, cmdCertificate, "certificate", plain+".json", "--allow-unpinned", "--require-transparency")
	if res.code != 1 {
		t.Fatalf("unanchored verify exit = %d, want 1 (stdout=%s)", res.code, res.stdout)
	}
	if !strings.Contains(res.stderr, "not anchored") {
		t.Errorf("stderr = %q", res.stderr)
	}

	// Without the requirement it still verifies, and says it is not logged.
	res = runCommandFn(t, cmdCertificate, "certificate", plain+".json", "--allow-unpinned")
	if res.code != 0 {
		t.Fatalf("optional verify exit = %d, stderr = %s", res.code, res.stderr)
	}
	if !strings.Contains(res.stdout, "not anchored") {
		t.Errorf("optional verify output = %q", res.stdout)
	}
}

// TestCertificateCLIRevoke proves the revocation loop: an issuer-signed
// statement is embedded in the certificate, and verification reports REVOKED.
func TestCertificateCLIRevoke(t *testing.T) {
	home := t.TempDir()
	t.Setenv("SIFT_HOME", home)
	dir := t.TempDir()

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
		t.Fatal(err)
	}
	out := filepath.Join(dir, "cert")
	if res := runCommandFn(t, cmdCertificate, "certificate", "--out", out, "--transparency", reportPath); res.code != 0 {
		t.Fatalf("issue exit = %d, stderr = %s", res.code, res.stderr)
	}

	revokedPath := filepath.Join(dir, "revoked.json")
	res := runCommandFn(t, cmdCertificate, "certificate", "revoke", out+".json", "--reason", "key compromise", "--transparency", "--out", revokedPath)
	if res.code != 0 {
		t.Fatalf("revoke exit = %d, stdout = %s, stderr = %s", res.code, res.stdout, res.stderr)
	}
	if !strings.Contains(res.stdout, "logged: true") {
		t.Errorf("revocation was not anchored: %q", res.stdout)
	}

	// The revoked copy fails with REVOKED, in human and JSON form.
	res = runCommandFn(t, cmdCertificate, "certificate", revokedPath, "--allow-unpinned")
	if res.code != 1 {
		t.Fatalf("revoked verify exit = %d, want 1 (stderr=%s)", res.code, res.stderr)
	}
	if !strings.Contains(res.stderr, "REVOKED") || !strings.Contains(res.stderr, "key compromise") {
		t.Errorf("revoked output = %q", res.stderr)
	}
	res = runCommandFn(t, cmdCertificate, "certificate", revokedPath, "--allow-unpinned", "--json")
	if res.code != 1 {
		t.Fatalf("revoked json exit = %d, want 1", res.code)
	}
	var rep certificateVerifyJSON
	if err := json.Unmarshal([]byte(res.stdout), &rep); err != nil {
		t.Fatalf("parse json: %v (%s)", err, res.stdout)
	}
	if !rep.Revoked || rep.Valid {
		t.Errorf("json report = %+v", rep)
	}

	// The original (unrevoked) file still verifies.
	if res := runCommandFn(t, cmdCertificate, "certificate", out+".json", "--allow-unpinned"); res.code != 0 {
		t.Fatalf("original verify exit = %d, stderr = %s", res.code, res.stderr)
	}

	// A revocation signed by a different key is ignored with a warning.
	otherKey := filepath.Join(dir, "other.pem")
	if _, _, err := attest.LoadOrCreateKeypairPEM(otherKey); err != nil {
		t.Fatal(err)
	}
	res = runCommandFn(t, cmdCertificate, "certificate", "revoke", out+".json", "--key", otherKey, "--out", filepath.Join(dir, "bad.json"))
	if res.code == 0 {
		t.Fatal("revoke with the wrong key succeeded")
	}
}

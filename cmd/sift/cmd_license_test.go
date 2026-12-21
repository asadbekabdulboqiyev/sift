package main

// cmd_license_test.go - the offline license CLI and the Enterprise gate.
//
// Every test runs in its own SIFT_HOME with a freshly generated key, so the
// developer's real license can never leak into a verdict.

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/license"
)

// makeTestLicense returns a signed license document and its public key hex.
func makeTestLicense(t *testing.T, features ...license.Feature) (raw []byte, pubHex string) {
	t.Helper()
	if len(features) == 0 {
		features = license.AllFeatures
	}
	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, len(features))
	for i, f := range features {
		names[i] = string(f)
	}
	l := &license.License{
		Format:    license.Format,
		LicenseID: "TEST-LICENSE",
		Tenant:    "Sift Test Bank",
		Plan:      "enterprise",
		Features:  names,
		IssuedAt:  "2026-01-01T00:00:00Z",
		NotAfter:  "2036-01-01T00:00:00Z",
		MaxRPS:    500_000,
		PublicKey: hex.EncodeToString(kp.Public),
	}
	l.Signature = hex.EncodeToString(ed25519.Sign(kp.Private, license.Message(l)))
	raw, err = json.Marshal(l)
	if err != nil {
		t.Fatal(err)
	}
	return raw, hex.EncodeToString(kp.Public)
}

// clearLicenseEnv removes any ambient license so a test starts from Community.
func clearLicenseEnv(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("SIFT_HOME", home)
	t.Setenv("SIFT_LICENSE", "")
	t.Setenv("SIFT_LICENSE_KEY", "")
	t.Setenv("SIFT_LICENSE_PUBKEY", "")
	return home
}

// installEnterpriseLicense writes a valid license into the current SIFT_HOME
// and pins its key, so gated commands run in tests.
func installEnterpriseLicense(t *testing.T, features ...license.Feature) {
	t.Helper()
	if os.Getenv("SIFT_HOME") == "" {
		t.Setenv("SIFT_HOME", t.TempDir())
	}
	raw, pubHex := makeTestLicense(t, features...)
	if err := os.MkdirAll(license.DefaultDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(license.DefaultPath(), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SIFT_LICENSE", "")
	t.Setenv("SIFT_LICENSE_KEY", "")
	t.Setenv("SIFT_LICENSE_PUBKEY", pubHex)
}

func TestLicenseCLIStatusCommunity(t *testing.T) {
	clearLicenseEnv(t)
	res := runCLIInProcess(t, "license", "status")
	if res.code != 0 {
		t.Fatalf("exit %d: %s", res.code, res.stderr)
	}
	if !strings.Contains(res.stdout, "Community edition") {
		t.Fatalf("stdout = %q", res.stdout)
	}
}

func TestLicenseCLIActivateVerifyStatus(t *testing.T) {
	clearLicenseEnv(t)
	raw, pubHex := makeTestLicense(t, license.FeatureShield, license.FeatureISO8583)
	t.Setenv("SIFT_LICENSE_PUBKEY", pubHex)
	src := filepath.Join(t.TempDir(), "sift.lic")
	if err := os.WriteFile(src, raw, 0o644); err != nil {
		t.Fatal(err)
	}

	res := runCLIInProcess(t, "license", "verify", src)
	if res.code != 0 || !strings.Contains(res.stdout, "Enterprise") {
		t.Fatalf("verify exit %d\nstdout: %s\nstderr: %s", res.code, res.stdout, res.stderr)
	}

	res = runCLIInProcess(t, "license", "activate", src)
	if res.code != 0 || !strings.Contains(res.stdout, "activated") {
		t.Fatalf("activate exit %d\nstdout: %s\nstderr: %s", res.code, res.stdout, res.stderr)
	}
	if _, err := os.Stat(license.DefaultPath()); err != nil {
		t.Fatalf("active license missing: %v", err)
	}

	res = runCLIInProcess(t, "license", "status", "--json")
	if res.code != 0 {
		t.Fatalf("status exit %d: %s", res.code, res.stderr)
	}
	var st license.Status
	if err := json.Unmarshal([]byte(res.stdout), &st); err != nil {
		t.Fatalf("json: %v (%s)", err, res.stdout)
	}
	if !st.Valid || st.Tenant != "Sift Test Bank" || !st.Enabled(license.FeatureShield) || st.Enabled(license.FeatureQuorum) {
		t.Fatalf("status = %+v", st)
	}
}

func TestLicenseCLIRejectsTamperedAndUntrusted(t *testing.T) {
	clearLicenseEnv(t)
	raw, pubHex := makeTestLicense(t)
	// Tampered: flip a byte of the tenant name.
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	doc["tenant"] = "Attacker Bank"
	tampered, _ := json.Marshal(doc)
	path := filepath.Join(t.TempDir(), "tampered.lic")
	if err := os.WriteFile(path, tampered, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SIFT_LICENSE_PUBKEY", pubHex)
	res := runCLIInProcess(t, "license", "verify", path)
	if res.code != 1 || !strings.Contains(res.stdout, "INVALID") {
		t.Fatalf("tampered verify exit %d\nstdout: %s", res.code, res.stdout)
	}
	// Untrusted: a valid document, but no pinned key.
	t.Setenv("SIFT_LICENSE_PUBKEY", "")
	good := filepath.Join(t.TempDir(), "good.lic")
	if err := os.WriteFile(good, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	res = runCLIInProcess(t, "license", "verify", good)
	if res.code != 1 || !strings.Contains(res.stdout, "INVALID") {
		t.Fatalf("untrusted verify exit %d\nstdout: %s", res.code, res.stdout)
	}
}

func TestEnterpriseGate(t *testing.T) {
	clearLicenseEnv(t)
	wire := "3032303040000000000000001034313131313131313131313131313131"
	res := runCLIInProcess(t, "iso8583", "decode", "--hex", wire, "--json")
	if res.code != 1 || !strings.Contains(res.stderr, "Enterprise feature") {
		t.Fatalf("unlicensed iso8583 exit %d\nstdout: %s\nstderr: %s", res.code, res.stdout, res.stderr)
	}
	if !strings.Contains(res.stderr, "Sift license activate") {
		t.Fatalf("the refusal does not explain the fix: %s", res.stderr)
	}

	installEnterpriseLicense(t, license.FeatureISO8583)
	res = runCLIInProcess(t, "iso8583", "decode", "--hex", wire, "--json")
	if res.code != 0 {
		t.Fatalf("licensed iso8583 exit %d: %s", res.code, res.stderr)
	}
	// A license that unlocks one feature does not unlock another.
	res = runCLIInProcess(t, "quorum", "status", "--id", "none")
	if res.code != 1 || !strings.Contains(res.stderr, "Enterprise feature") {
		t.Fatalf("quorum was not gated: exit %d, stderr %s", res.code, res.stderr)
	}
}

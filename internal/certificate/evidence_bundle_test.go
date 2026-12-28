package certificate

// evidence_bundle_test.go - the self-verifying bundle and the lifecycle
// badges (EXPIRING SOON <= 7 days, REVOKED).

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/revocation"
)

func bundleCert(t *testing.T) Certificate {
	t.Helper()
	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	a := NewFromPentest("https://bank.example", "full scope", "QA Lead", "0.16.6", 12, "B", "PASS",
		Counts{}, 10, "2026-12-12T08:00:00Z", "2026-12-12T08:01:00Z", "1m0s")
	c, err := Issue(kp, a, "", "")
	if err != nil {
		t.Fatal(err)
	}
	return *c
}

func TestLifecycleBadges(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	c := bundleCert(t)
	c.Institutional = nil
	c.Assessment.SignedAt = now.Add(-10 * 24 * time.Hour).Format(time.RFC3339)

	c.ValidityPeriod = "90 days"
	if lc := c.LifecycleAt(now); lc.Badge != LifecycleValid || lc.DaysLeft != 80 {
		t.Fatalf("90 days from 10 days ago = %+v, want VALID with 80 days left", lc)
	}
	c.ValidityPeriod = "13 days" // 3 days left
	if lc := c.LifecycleAt(now); lc.Badge != LifecycleExpiringSoon || lc.DaysLeft != 3 {
		t.Fatalf("3 days left = %+v, want EXPIRING SOON with 3 days", lc)
	}
	c.ValidityPeriod = "17 days" // exactly 7 days left: the window edge
	if lc := c.LifecycleAt(now); lc.Badge != LifecycleExpiringSoon || lc.DaysLeft != 7 {
		t.Fatalf("7 days left = %+v, want EXPIRING SOON", lc)
	}
	c.ValidityPeriod = "1 day"
	if lc := c.LifecycleAt(now); lc.Badge != LifecycleExpired {
		t.Fatalf("past the period = %+v, want EXPIRED", lc)
	}
	// A revocation always wins over the date.
	c.ValidityPeriod = "90 days"
	c.Revocation = &revocation.Proof{}
	if lc := c.LifecycleAt(now); lc.Badge != LifecycleRevoked || !lc.Revoked {
		t.Fatalf("revoked = %+v, want REVOKED", lc)
	}
	// The institutional window (ss-cert/v6) is the stronger evidence.
	c.Revocation = nil
	c.Institutional = &Institutional{NotAfter: now.Add(48 * time.Hour).Format(time.RFC3339)}
	if lc := c.LifecycleAt(now); lc.Badge != LifecycleExpiringSoon || lc.DaysLeft != 2 {
		t.Fatalf("institutional 2 days left = %+v, want EXPIRING SOON with 2 days", lc)
	}
	// Unparsable evidence never invents an expiry.
	c.Institutional = nil
	c.ValidityPeriod = "whenever"
	if lc := c.LifecycleAt(now); lc.Badge != LifecycleValid || lc.ExpiresAt != "" {
		t.Fatalf("unparsable period = %+v, want VALID without an expiry", lc)
	}
}

func TestBuildEvidenceBundleMembers(t *testing.T) {
	c := bundleCert(t)
	raw, err := BuildEvidenceBundle(EvidenceBundleInput{
		Certificate: &c,
		PDF:         []byte("%PDF-1.4 test sheet"),
		VCJSON:      []byte(`{"type":["VerifiableCredential"]}`),
		X509PEM:     []byte("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"),
	})
	if err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{}
	modes := map[string]os.FileMode{}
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
		modes[f.Name] = f.Mode()
	}
	want := EvidenceMemberNames()
	if len(files) != len(want) {
		t.Fatalf("members = %v, want %v", files, want)
	}
	for _, name := range want {
		if len(files[name]) == 0 {
			t.Fatalf("missing member %s", name)
		}
	}
	if modes["verify.sh"]&0o111 == 0 {
		t.Fatalf("verify.sh mode = %v, want executable", modes["verify.sh"])
	}

	var got Certificate
	if err := json.Unmarshal(files["cert.json"], &got); err != nil || got.CertificateID != c.CertificateID {
		t.Fatalf("cert.json = %v %s", err, files["cert.json"])
	}
	anchor, _ := pem.Decode(files["trust-anchor.pub"])
	if anchor == nil {
		t.Fatal("trust-anchor.pub is not PEM")
	}
	pk, err := x509.ParsePKIXPublicKey(anchor.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(pk.(ed25519.PublicKey)) != strings.ToLower(c.PublicKey) {
		t.Fatal("trust-anchor.pub is not the issuer key")
	}
	var snap CRLSnapshot
	if err := json.Unmarshal(files["crl-snapshot.json"], &snap); err != nil {
		t.Fatalf("crl-snapshot.json: %v", err)
	}
	if snap.CertificateID != c.CertificateID || snap.Status == "" || len(snap.Entries) != 1 {
		t.Fatalf("snapshot = %+v", snap)
	}
	if !strings.Contains(string(files["VERIFY_INSTRUCTIONS.txt"]), "sift verify cert.json") {
		t.Fatal("instructions lack the manual command")
	}
	if !strings.Contains(string(files["verify.sh"]), "sift verify cert.pdf") {
		t.Fatal("verify.sh does not verify the PDF seal")
	}

	// Fail closed on incomplete input.
	if _, err := BuildEvidenceBundle(EvidenceBundleInput{Certificate: &c}); err == nil {
		t.Fatal("a bundle without the PDF/VC/X.509 was accepted")
	}
	if _, err := BuildEvidenceBundle(EvidenceBundleInput{}); err == nil {
		t.Fatal("a bundle without a certificate was accepted")
	}
}

// TestDisplayGradePrefersTheInstitutionalGrade pins the one-grade rule every
// console surface follows: v6 shows the signed assurance grade, not the raw
// report grade.
func TestDisplayGradePrefersTheInstitutionalGrade(t *testing.T) {
	c := bundleCert(t)
	want := c.Assessment.Grade
	if got := c.DisplayGrade(); got != want {
		t.Fatalf("v3 DisplayGrade = %q, want the assessment grade %q", got, want)
	}
	c.Institutional = &Institutional{AssuranceGrade: "D"}
	if got := c.DisplayGrade(); got != "D" {
		t.Fatalf("v6 DisplayGrade = %q, want the institutional grade D", got)
	}
	c.Institutional.AssuranceGrade = " "
	if got := c.DisplayGrade(); got != want {
		t.Fatalf("empty institutional grade: DisplayGrade = %q, want %q", got, want)
	}
}

package main

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/certificate"
	"github.com/asadbekabdulboqiyev/sift/internal/revocation"
)

// TestCheckCertificateStatusList pins the offline status-list check: a valid
// list signed by the certificate's issuer answers membership, a list from
// another key is refused, and a tampered or unreadable file is an error, never
// a silent "not revoked".
func TestCheckCertificateStatusList(t *testing.T) {
	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	list, err := revocation.SignStatusList(kp, []string{"ss-cert-listed", "ss-cert-other"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name string, v any) string {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	listPath := write("list.json", list)

	cert := &certificate.Certificate{CertificateID: "ss-cert-listed", PublicKey: hex.EncodeToString(kp.Public)}
	if v := checkCertificateStatusList(cert, listPath); v.Error != "" || !v.Revoked || v.StatusListIssuedAt == "" {
		t.Fatalf("listed certificate: %+v, want revoked with a timestamp", v)
	}

	cert.CertificateID = "ss-cert-clean"
	if v := checkCertificateStatusList(cert, listPath); v.Error != "" || v.Revoked {
		t.Fatalf("unlisted certificate: %+v, want not revoked", v)
	}

	other, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	cert.PublicKey = hex.EncodeToString(other.Public)
	if v := checkCertificateStatusList(cert, listPath); v.Error == "" {
		t.Fatal("a list signed by another key was accepted")
	}

	cert.PublicKey = hex.EncodeToString(kp.Public)
	tampered := list
	tampered.Revoked = append([]string(nil), list.Revoked...)
	tampered.Revoked = append(tampered.Revoked, "ss-cert-injected")
	if v := checkCertificateStatusList(cert, write("tampered.json", tampered)); v.Error == "" {
		t.Fatal("a tampered list was accepted")
	}

	garbage := filepath.Join(dir, "garbage.json")
	if err := os.WriteFile(garbage, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if v := checkCertificateStatusList(cert, garbage); v.Error == "" {
		t.Fatal("an unreadable list was accepted")
	}
	if v := checkCertificateStatusList(cert, filepath.Join(dir, "missing.json")); v.Error == "" {
		t.Fatal("a missing list was accepted")
	}
}

package sbom

// sbom_test.go - the CycloneDX generator and the PQC-sealed attestation.
// Ported from the aegis-core supplychain tests, minus the binary-forensics
// cases that stay exclusive to AEGIS-CORE.

import (
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/crypto/pqc"
)

func sbomFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	gomod := "module example.test/demo\n\ngo 1.26\n"
	gosum := "github.com/acme/alpha v1.0.0 h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n" +
		"github.com/acme/alpha v1.0.0/go.mod h1:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n" +
		"github.com/acme/beta v2.1.0 h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte(gomod), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "go.sum"), []byte(gosum), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestGenerateDeterministic(t *testing.T) {
	root := sbomFixture(t)
	at := time.Date(2026, 12, 23, 18, 0, 0, 0, time.UTC)
	a, err := Generate(root, at)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Generate(root, at)
	if err != nil {
		t.Fatal(err)
	}
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	if string(ja) != string(jb) {
		t.Fatal("the SBOM is not deterministic")
	}
	if a.BOMFormat != "CycloneDX" || a.SpecVersion != "1.5" || a.Metadata.Component.Name != "example.test/demo" {
		t.Fatalf("bom = %+v", a.Metadata)
	}
	if len(a.Components) != 2 {
		t.Fatalf("components = %d, want 2 (the /go.mod duplicate is skipped)", len(a.Components))
	}
	if a.Components[0].Name != "github.com/acme/alpha" || a.Components[0].PURL != "pkg:golang/github.com/acme/alpha@v1.0.0" {
		t.Fatalf("component = %+v", a.Components[0])
	}
	if a.Components[0].Hashes[0].Alg != "SHA-256" || len(a.Components[0].Hashes[0].Content) != 64 {
		t.Fatalf("hashes = %+v", a.Components[0].Hashes)
	}
	if len(a.Dependencies) != 1 || len(a.Dependencies[0].DependsOn) != 2 {
		t.Fatalf("dependencies = %+v", a.Dependencies)
	}
}

func TestGenerateErrors(t *testing.T) {
	if _, err := Generate(t.TempDir(), time.Time{}); err == nil {
		t.Fatal("a missing go.mod must error")
	}
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Generate(root, time.Time{}); err == nil {
		t.Fatal("a missing go.sum must error")
	}
}

func TestSealAndVerify(t *testing.T) {
	bom, err := Generate(sbomFixture(t), time.Unix(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	keys, err := pqc.GenerateKeySet(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer keys.Destroy()
	att, err := Seal(bom, keys, time.Unix(1_800_000_000, 0))
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyAttestation(bom, att, keys.Public()); err != nil {
		t.Fatalf("verify: %v", err)
	}
	// One-byte SBOM edit: the digest refuses it.
	tampered := *bom
	tampered.Components = append([]Component(nil), bom.Components...)
	tampered.Components[0].Version = "9.9.9"
	if err := VerifyAttestation(&tampered, att, keys.Public()); err == nil {
		t.Fatal("a tampered SBOM verified")
	}
	// Another key must not verify.
	other, err := pqc.GenerateKeySet(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Destroy()
	if err := VerifyAttestation(bom, att, other.Public()); err == nil {
		t.Fatal("a foreign key verified the attestation")
	}
	if _, err := Seal(bom, nil, time.Time{}); err == nil {
		t.Fatal("sealing without a key must fail")
	}
	if err := VerifyAttestation(bom, nil, keys.Public()); err == nil {
		t.Fatal("nil attestation must fail")
	}
	if !strings.Contains(att.SignedAt, "T") {
		t.Fatalf("signed_at = %q", att.SignedAt)
	}
}

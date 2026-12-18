package audit360

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
)

func signerFixtureReport() *Audit360Report {
	return &Audit360Report{
		TargetURL:       "https://example.test/app",
		Timestamp:       "2026-01-02T03:04:05Z",
		RiskLevel:       "low",
		ResilienceScore: 82,
		DurationMS:      1200,
		Findings: []Finding{{
			Title:    "Verbose error page",
			Severity: "high",
			Evidence: "HTTP 500 body contained /srv/app/main.go",
		}},
	}
}

// TestSealWithSignerVerifies is the contract for the enterprise path: a report
// sealed through the Signer interface verifies exactly like a locally sealed
// one, and names the same key.
func TestSealWithSignerVerifies(t *testing.T) {
	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	rep := signerFixtureReport()
	certID, sig, pubHex, err := SealWithSigner(context.Background(), rep, attest.KeypairSigner{KP: kp})
	if err != nil {
		t.Fatalf("SealWithSigner: %v", err)
	}
	if certID == "" || sig == "" || pubHex == "" {
		t.Fatal("seal did not populate id, signature and public key")
	}
	if pubHex != attest.PublicKeyHex(kp.Public) {
		t.Fatalf("pubHex = %q, want the signing key", pubHex)
	}
	ok, reason := VerifySeal(rep, rep.VPMPSignature, pubHex)
	if !ok {
		t.Fatalf("VerifySeal: %s", reason)
	}
	check, err := VerifyReport(rep, "")
	if err != nil {
		t.Fatalf("VerifyReport: %v", err)
	}
	if !check.Signed {
		t.Fatal("sealed report reported unsigned")
	}
}

// TestSealWithSignerFailsClosed covers nil inputs, a signer without a key, a
// signing failure and a non-Ed25519 key: no signature is ever fabricated.
func TestSealWithSignerFailsClosed(t *testing.T) {
	if _, _, _, err := SealWithSigner(context.Background(), nil, attest.KeypairSigner{}); err == nil {
		t.Fatal("nil report sealed")
	}
	if _, _, _, err := SealWithSigner(context.Background(), signerFixtureReport(), nil); err == nil {
		t.Fatal("nil signer sealed")
	}
	// A signer with no key exposes no public key.
	if _, _, _, err := SealWithSigner(context.Background(), signerFixtureReport(), attest.KeypairSigner{}); err == nil {
		t.Fatal("keyless signer sealed")
	}
	// A signer that fails must surface the error, not an empty signature.
	boom := errors.New("hsm offline")
	if _, _, _, err := SealWithSigner(context.Background(), signerFixtureReport(), failSigner{err: boom}); err == nil || !errors.Is(err, boom) {
		t.Fatalf("failing signer error = %v, want %v", err, boom)
	}
	// A non-Ed25519 key is refused: the v1 format cannot verify it.
	if _, _, _, err := SealWithSigner(context.Background(), signerFixtureReport(), pubOnlySigner{pub: mustECDSAKey(t)}); err == nil {
		t.Fatal("non-Ed25519 signer sealed a v1 report")
	}
}

// TestManagerWithSignerUsesRemoteIdentity checks the manager wiring: a
// configured Signer takes precedence over the local key path.
func TestManagerWithSignerUsesRemoteIdentity(t *testing.T) {
	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	m := NewManagerWithSigner(attest.KeypairSigner{KP: kp})
	if m.configuredSigner() == nil {
		t.Fatal("configured signer not stored")
	}
	m.SetSigner(nil)
	if m.configuredSigner() != nil {
		t.Fatal("SetSigner(nil) did not clear the signer")
	}
}

type failSigner struct{ err error }

func (f failSigner) Sign(context.Context, []byte) ([]byte, error) { return nil, f.err }
func (f failSigner) PublicKey() crypto.PublicKey {
	return ed25519.PublicKey(make([]byte, ed25519.PublicKeySize))
}
func (f failSigner) KeyID() string { return "fail" }

type pubOnlySigner struct{ pub crypto.PublicKey }

func (p pubOnlySigner) Sign(context.Context, []byte) ([]byte, error) { return []byte{1}, nil }
func (p pubOnlySigner) PublicKey() crypto.PublicKey                  { return p.pub }
func (p pubOnlySigner) KeyID() string                                { return attest.KeyIDFor(p.pub) }

func mustECDSAKey(t *testing.T) crypto.PublicKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return &priv.PublicKey
}

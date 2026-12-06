package revocation

import (
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/translog"
)

func testKey(t *testing.T) *attest.Keypair {
	t.Helper()
	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	return kp
}

func TestSignAndVerify(t *testing.T) {
	kp := testKey(t)
	artifact := []byte(`canonical signed payload`)
	stmt, err := Sign(kp, "certificate", "ss-cert-1", artifact, "key compromise", time.Now())
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if stmt.Version != Version || stmt.ArtifactSHA256 != Digest(artifact) {
		t.Fatalf("statement = %+v", stmt)
	}
	if err := stmt.VerifySignature(); err != nil {
		t.Fatalf("VerifySignature: %v", err)
	}
	if err := stmt.Matches("certificate", "ss-cert-1", artifact); err != nil {
		t.Fatalf("Matches: %v", err)
	}
	p := Proof{Statement: stmt}
	if err := p.Verify("certificate", "ss-cert-1", artifact, kp.Public, nil, nil); err != nil {
		t.Fatalf("Verify: %v", err)
	}

	// Every binding field is enforced.
	if err := p.Verify("certificate", "other", artifact, nil, nil, nil); err == nil {
		t.Error("wrong id accepted")
	}
	if err := p.Verify("certificate", "ss-cert-1", []byte("different"), nil, nil, nil); err == nil {
		t.Error("wrong artifact accepted")
	}
	if err := p.Verify("audit360", "ss-cert-1", artifact, nil, nil, nil); err == nil {
		t.Error("wrong kind accepted")
	}
	other := testKey(t)
	if err := p.Verify("certificate", "ss-cert-1", artifact, other.Public, nil, nil); err == nil {
		t.Error("wrong issuer key accepted")
	}

	// A tampered reason invalidates the signature.
	bad := stmt
	bad.Reason = "not the signed reason"
	if err := bad.VerifySignature(); err == nil {
		t.Error("tampered statement verified")
	}
}

func TestProofWithBundle(t *testing.T) {
	kp := testKey(t)
	l, err := translog.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	artifact := []byte("payload")
	stmt, err := Sign(kp, "certificate", "c1", artifact, "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	idx, _, err := l.Anchor("revocation", "c1", stmt.Marshal())
	if err != nil {
		t.Fatal(err)
	}
	b, err := l.Bundle(idx, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	p := Proof{Statement: stmt, Bundle: &b}
	if !p.Logged() {
		t.Fatal("proof is not marked logged")
	}
	if err := p.Verify("certificate", "c1", artifact, kp.Public, l.PublicKey(), nil); err != nil {
		t.Fatalf("Verify with bundle: %v", err)
	}

	// A bundle for a different anchor does not count as a revocation proof.
	idx2, _, err := l.Anchor("certificate", "c1", artifact)
	if err != nil {
		t.Fatal(err)
	}
	b2, err := l.Bundle(idx2, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	p2 := Proof{Statement: stmt, Bundle: &b2}
	if err := p2.Verify("certificate", "c1", artifact, kp.Public, l.PublicKey(), nil); err == nil {
		t.Error("bundle for a non-revocation anchor accepted")
	}
}

func TestSignRejectsBadInput(t *testing.T) {
	kp := testKey(t)
	if _, err := Sign(nil, "certificate", "c1", []byte("x"), "", time.Now()); err == nil {
		t.Error("nil key accepted")
	}
	if _, err := Sign(kp, "", "c1", []byte("x"), "", time.Now()); err == nil {
		t.Error("empty kind accepted")
	}
	if _, err := Sign(kp, "certificate", "", []byte("x"), "", time.Now()); err == nil {
		t.Error("empty id accepted")
	}
	if _, err := Sign(kp, "certificate", "c1", nil, "", time.Now()); err == nil {
		t.Error("empty artifact accepted")
	}
}

package certificate

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"errors"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
)

// messageSigner is a Signer that behaves like a remote Ed25519 service: it
// signs the raw message with the key it holds and exposes only the public half.
type messageSigner struct{ kp *attest.Keypair }

func (m messageSigner) Sign(_ context.Context, digest []byte) ([]byte, error) {
	return ed25519.Sign(m.kp.Private, digest), nil
}
func (m messageSigner) SignMessage(_ context.Context, msg []byte) ([]byte, error) {
	return ed25519.Sign(m.kp.Private, msg), nil
}
func (m messageSigner) PublicKey() crypto.PublicKey { return m.kp.Public }
func (m messageSigner) KeyID() string               { return attest.PublicKeyHex(m.kp.Public) }

// digestOnlySigner implements Signer but not MessageSigner.
type digestOnlySigner struct{ kp *attest.Keypair }

func (d digestOnlySigner) Sign(_ context.Context, digest []byte) ([]byte, error) {
	return ed25519.Sign(d.kp.Private, digest), nil
}
func (d digestOnlySigner) PublicKey() crypto.PublicKey { return d.kp.Public }
func (d digestOnlySigner) KeyID() string               { return attest.PublicKeyHex(d.kp.Public) }

// TestIssueV5WithSignerMatchesLocal proves the remote path signs exactly the
// bytes the local path signs: same input and key must give the same signature,
// certificate id and QR statement.
func TestIssueV5WithSignerMatchesLocal(t *testing.T) {
	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	// Pin SignedAt: the fixture defaults to time.Now() with second
	// granularity, which would make the two issuances differ across a second
	// boundary under -race.
	a := validAssessment()
	a.SignedAt = "2026-12-18T10:00:00Z"
	local, err := IssueV5Display(kp, a, "", "exp-ref", "https://verify.example/c/1", "Example Org")
	if err != nil {
		t.Fatalf("IssueV5Display: %v", err)
	}
	remote, err := IssueV5WithSigner(context.Background(), messageSigner{kp}, a, "", "exp-ref", "https://verify.example/c/1", "Example Org")
	if err != nil {
		t.Fatalf("IssueV5WithSigner: %v", err)
	}
	if local.Signature != remote.Signature {
		t.Fatal("remote signature differs from the local one for the same key and payload")
	}
	if local.CertificateID != remote.CertificateID {
		t.Fatal("certificate id differs")
	}
	if local.QRDet != remote.QRDet {
		t.Fatal("QR statement differs")
	}
	if local.SealTemplateSHA != remote.SealTemplateSHA {
		t.Fatal("seal template hash differs")
	}
	if err := Verify(remote); err != nil {
		t.Fatalf("Verify(remote): %v", err)
	}
	if remote.HTML != local.HTML {
		t.Fatal("stored page differs between local and remote issuance")
	}
}

// TestIssueV5WithSignerFailsClosed covers nil, digest-only and non-Ed25519
// signers: no certificate is emitted.
func TestIssueV5WithSignerFailsClosed(t *testing.T) {
	if _, err := IssueV5WithSigner(context.Background(), nil, validAssessment(), "", "", "", ""); err == nil {
		t.Fatal("nil signer issued a certificate")
	}
	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := IssueV5WithSigner(context.Background(), digestOnlySigner{kp}, validAssessment(), "", "", "", ""); err == nil {
		t.Fatal("digest-only signer issued an ss-cert certificate")
	}
	// A signer whose key does not match the signature it returns is caught by
	// verification, not silently accepted.
	other, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	liar := lyingSigner{claimed: kp.Public, real: other}
	cert, err := IssueV5WithSigner(context.Background(), liar, validAssessment(), "", "", "", "")
	if err != nil {
		t.Fatalf("IssueV5WithSigner: %v", err)
	}
	if err := Verify(cert); err == nil {
		t.Fatal("certificate signed by a key other than the claimed one verified")
	}
}

// lyingSigner claims one public key but signs with another.
type lyingSigner struct {
	claimed ed25519.PublicKey
	real    *attest.Keypair
}

func (l lyingSigner) Sign(_ context.Context, digest []byte) ([]byte, error) {
	return ed25519.Sign(l.real.Private, digest), nil
}
func (l lyingSigner) SignMessage(_ context.Context, msg []byte) ([]byte, error) {
	return ed25519.Sign(l.real.Private, msg), nil
}
func (l lyingSigner) PublicKey() crypto.PublicKey { return l.claimed }
func (l lyingSigner) KeyID() string               { return attest.PublicKeyHex(l.claimed) }

// SignerErrorSigner returns a signing error and must surface it.
type errorSigner struct{ kp *attest.Keypair }

func (e errorSigner) Sign(context.Context, []byte) ([]byte, error) {
	return nil, errors.New("signer offline")
}
func (e errorSigner) SignMessage(context.Context, []byte) ([]byte, error) {
	return nil, errors.New("signer offline")
}
func (e errorSigner) PublicKey() crypto.PublicKey { return e.kp.Public }
func (e errorSigner) KeyID() string               { return attest.PublicKeyHex(e.kp.Public) }

func TestIssueV5WithSignerPropagatesSignError(t *testing.T) {
	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := IssueV5WithSigner(context.Background(), errorSigner{kp}, validAssessment(), "", "", "", ""); err == nil {
		t.Fatal("signer error was swallowed")
	}
}

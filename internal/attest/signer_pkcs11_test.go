//go:build pkcs11

package attest

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
)

type fakeHSMSession struct {
	pub    ed25519.PublicKey
	priv   ed25519.PrivateKey
	closed bool
	fail   bool
}

func (f *fakeHSMSession) Sign(digest []byte) ([]byte, error) {
	if f.closed {
		return nil, errors.New("closed")
	}
	if f.fail {
		return nil, errors.New("token error")
	}
	return ed25519.Sign(f.priv, digest), nil
}
func (f *fakeHSMSession) PublicKey() crypto.PublicKey { return f.pub }
func (f *fakeHSMSession) KeyID() string               { return PublicKeyHex(f.pub) }
func (f *fakeHSMSession) Close() error                { f.closed = true; return nil }

func newFakeHSM(t *testing.T) *fakeHSMSession {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return &fakeHSMSession{pub: pub, priv: priv}
}

func TestPKCS11SignerLifecycle(t *testing.T) {
	sess := newFakeHSM(t)
	s, err := NewPKCS11HSMSigner(sess)
	if err != nil {
		t.Fatalf("NewPKCS11HSMSigner: %v", err)
	}
	digest := Digest([]byte("hsm payload"))
	sig, err := s.Sign(context.Background(), digest)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if !ed25519.Verify(sess.pub, digest, sig) {
		t.Fatal("HSM signature does not verify")
	}
	if s.KeyID() != PublicKeyHex(sess.pub) {
		t.Fatal("KeyID mismatch")
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if _, err := s.Sign(context.Background(), digest); err == nil {
		t.Fatal("Sign after Close succeeded")
	}
}

func TestPKCS11SignerErrors(t *testing.T) {
	if _, err := NewPKCS11HSMSigner(nil); err == nil {
		t.Fatal("nil session accepted")
	}
	sess := newFakeHSM(t)
	sess.fail = true
	s, err := NewPKCS11HSMSigner(sess)
	if err != nil {
		t.Fatalf("NewPKCS11HSMSigner: %v", err)
	}
	if _, err := s.Sign(context.Background(), Digest([]byte("x"))); err == nil {
		t.Fatal("token error was swallowed")
	}
	if _, err := s.Sign(context.Background(), nil); err == nil {
		t.Fatal("empty digest accepted")
	}
}

func TestPKCS11ResolverUsesRegisteredFactory(t *testing.T) {
	sess := newFakeHSM(t)
	RegisterPKCS11Factory(func(_ context.Context, ref string) (HSMSession, error) {
		if ref != "module.so?token=t" {
			return nil, errors.New("unexpected ref")
		}
		return sess, nil
	})
	defer RegisterPKCS11Factory(nil)

	s, err := DefaultKeyResolver().Resolve(context.Background(), "pkcs11://module.so?token=t")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if s.KeyID() != PublicKeyHex(sess.pub) {
		t.Fatal("resolved signer has the wrong key")
	}

	// Without a factory the resolver fails closed.
	RegisterPKCS11Factory(nil)
	if _, err := DefaultKeyResolver().Resolve(context.Background(), "pkcs11://module.so?token=t"); err == nil {
		t.Fatal("Resolve without a factory succeeded")
	}
}

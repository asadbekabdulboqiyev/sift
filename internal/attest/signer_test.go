package attest

import (
	"context"
	"crypto/ed25519"
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func TestLocalPEMSignerRoundTrip(t *testing.T) {
	kp, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	path := filepath.Join(t.TempDir(), "signer.pem")
	if err := SaveKeypairPEM(kp, path); err != nil {
		t.Fatalf("SaveKeypairPEM: %v", err)
	}

	s := NewLocalPEMSigner(path)
	if got, want := s.KeyID(), PublicKeyHex(kp.Public); got != want {
		t.Fatalf("KeyID = %q, want %q", got, want)
	}
	digest := Digest([]byte("payload"))
	sig, err := s.Sign(context.Background(), digest)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if !ed25519.Verify(kp.Public, digest, sig) {
		t.Fatal("signature does not verify against the PEM public key")
	}
	if _, ok := s.PublicKey().(ed25519.PublicKey); !ok {
		t.Fatalf("PublicKey type = %T, want ed25519.PublicKey", s.PublicKey())
	}
	if _, err := s.Keypair(); err != nil {
		t.Fatalf("Keypair: %v", err)
	}
}

func TestLocalPEMSignerMissingFileFailsClosed(t *testing.T) {
	s := NewLocalPEMSigner(filepath.Join(t.TempDir(), "absent.pem"))
	if _, err := s.Sign(context.Background(), Digest([]byte("x"))); err == nil {
		t.Fatal("Sign on a missing key file returned nil error")
	}
	if s.PublicKey() != nil {
		t.Fatal("PublicKey on a missing key file is not nil")
	}
	if s.KeyID() != "" {
		t.Fatalf("KeyID on a missing key file = %q, want empty", s.KeyID())
	}
}

func TestKeypairSigner(t *testing.T) {
	kp, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	s := KeypairSigner{KP: kp}
	digest := Digest([]byte("hello"))
	sig, err := s.Sign(context.Background(), digest)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if !ed25519.Verify(kp.Public, digest, sig) {
		t.Fatal("signature does not verify")
	}
	if s.KeyID() != PublicKeyHex(kp.Public) {
		t.Fatal("KeyID does not match the public key hex")
	}

	var empty KeypairSigner
	if _, err := empty.Sign(context.Background(), digest); err == nil {
		t.Fatal("empty KeypairSigner signed without a key")
	}
	if empty.PublicKey() != nil || empty.KeyID() != "" {
		t.Fatal("empty KeypairSigner exposes a key")
	}
}

func TestSplitSignerRef(t *testing.T) {
	cases := []struct {
		ref, scheme, rest string
	}{
		{"/tmp/key.pem", SchemeFile, "/tmp/key.pem"},
		{"file:///tmp/key.pem", SchemeFile, "/tmp/key.pem"},
		{"vault://transit/sift", SchemeVault, "transit/sift"},
		{"VAULT://transit/sift", SchemeVault, "transit/sift"},
		{"awskms://alias/sift?region=eu-central-1", SchemeAWSKMS, "alias/sift?region=eu-central-1"},
		{"pkcs11://module.so?token=t", SchemePKCS11, "module.so?token=t"},
	}
	for _, c := range cases {
		scheme, rest := SplitSignerRef(c.ref)
		if scheme != c.scheme || rest != c.rest {
			t.Errorf("SplitSignerRef(%q) = (%q, %q), want (%q, %q)", c.ref, scheme, rest, c.scheme, c.rest)
		}
	}
}

func TestMultiResolverUnknownAndUnbuiltSchemes(t *testing.T) {
	r := DefaultKeyResolver()
	_, err := r.Resolve(context.Background(), "hsmsecret://foo")
	if !errors.Is(err, ErrUnknownSignerScheme) {
		t.Fatalf("unknown scheme error = %v, want ErrUnknownSignerScheme", err)
	}
	// Without the pkcs11 build tag the scheme is known but not compiled in.
	_, err = r.Resolve(context.Background(), "pkcs11://module.so?token=t")
	if !errors.Is(err, ErrPKCS11NotBuilt) {
		t.Fatalf("pkcs11 error = %v, want ErrPKCS11NotBuilt", err)
	}
}

func TestMultiResolverFileScheme(t *testing.T) {
	kp, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	path := filepath.Join(t.TempDir(), "k.pem")
	if err := SaveKeypairPEM(kp, path); err != nil {
		t.Fatalf("SaveKeypairPEM: %v", err)
	}
	s, err := DefaultKeyResolver().Resolve(context.Background(), path)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if s.KeyID() != PublicKeyHex(kp.Public) {
		t.Fatal("resolved signer has the wrong key")
	}
}

func TestResolveSignerEmptyFileRef(t *testing.T) {
	if _, err := ResolveSigner(context.Background(), "file://"); err == nil {
		t.Fatal("empty file ref resolved without error")
	} else if !strings.Contains(err.Error(), "empty key path") {
		t.Fatalf("error = %v, want empty key path", err)
	}
}

func TestKeyIDForNonEd25519(t *testing.T) {
	if got := KeyIDFor(nil); got != "" {
		t.Fatalf("KeyIDFor(nil) = %q, want empty", got)
	}
}

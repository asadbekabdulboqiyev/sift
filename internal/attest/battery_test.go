package attest

// battery_test.go - pins the key-handling contracts the coverage profile
// showed untested: persistent key files, exact decimals, signer laziness and
// the fail-closed signer adapters.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestLoadOrCreateKeypairPEMLifecycle: the key file is created 0600 exactly
// once, reloads as the same identity, and a corrupt file is an error - never a
// silent regeneration that would change the signer.
func TestLoadOrCreateKeypairPEMLifecycle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "signer.pem")

	kp, created, err := LoadOrCreateKeypairPEM(path)
	if err != nil || !created {
		t.Fatalf("first call: created=%v err=%v", created, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		// Windows does not enforce POSIX permission bits the same way.
		_ = info
	} else if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("key file mode = %o, want 0600", perm)
	}

	again, created, err := LoadOrCreateKeypairPEM(path)
	if err != nil || created {
		t.Fatalf("second call: created=%v err=%v", created, err)
	}
	if !again.Public.Equal(kp.Public) {
		t.Error("the second call minted a different key")
	}

	corrupt := []byte("this is not a pem key file")
	if err := os.WriteFile(path, corrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadOrCreateKeypairPEM(path); err == nil {
		t.Error("a corrupt key file was silently replaced")
	}
	if got, _ := os.ReadFile(path); !bytes.Equal(got, corrupt) {
		t.Error("the corrupt key file was overwritten")
	}

	if _, _, err := LoadOrCreateKeypairPEM(t.TempDir()); err == nil {
		t.Error("a directory path was accepted as a key file")
	}
}

// TestNewDecimalMilliScaleMatchesDecimalFromMilli: the alternate constructor is
// the same exact function, including the negative-value refusal.
func TestNewDecimalMilliScaleMatchesDecimalFromMilli(t *testing.T) {
	for _, milli := range []int64{0, 1, 999, 1000, 1234, 1_000_000} {
		want, err := DecimalFromMilli(milli)
		if err != nil {
			t.Fatalf("DecimalFromMilli(%d): %v", milli, err)
		}
		got, err := NewDecimalMilliScale(milli)
		if err != nil || got != want {
			t.Errorf("NewDecimalMilliScale(%d) = %q, %v; want %q", milli, got, err, want)
		}
	}
	if _, err := NewDecimalMilliScale(-1); err == nil {
		t.Error("a negative value was accepted")
	}
}

// TestPublicKeyHexAnyForms: Ed25519 keys render as raw hex whatever their
// pointer form, other keys fall back to the hashed key id, and nil is "".
func TestPublicKeyHexAnyForms(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if got := PublicKeyHexAny(pub); got != PublicKeyHex(pub) {
		t.Errorf("Ed25519 form = %q, want %q", got, PublicKeyHex(pub))
	}
	if got := PublicKeyHexAny(&pub); got != PublicKeyHex(pub) {
		t.Errorf("pointer form = %q", got)
	}
	var nilPtr *ed25519.PublicKey
	if got := PublicKeyHexAny(nilPtr); got != "" {
		t.Errorf("nil pointer = %q, want empty", got)
	}
	if got := PublicKeyHexAny(nil); got != "" {
		t.Errorf("nil key = %q, want empty", got)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if got := PublicKeyHexAny(&ec.PublicKey); !strings.HasPrefix(got, "sha256:") {
		t.Errorf("ECDSA form = %q, want a sha256: key id", got)
	}
}

// TestSignerFromEnvUnsetResolvesAndRejects: an unset variable means "no
// remote signer", a file ref resolves, and an unknown scheme is a named error.
func TestSignerFromEnvUnsetResolvesAndRejects(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIFT_SIGNER", "")
	if s, err := SignerFromEnv(ctx); s != nil || err != nil {
		t.Errorf("unset SIFT_SIGNER = %v, %v; want nil, nil", s, err)
	}

	path := filepath.Join(t.TempDir(), "k.pem")
	kp, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	if err := SaveKeypairPEM(kp, path); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SIFT_SIGNER", "file://"+path)
	s, err := SignerFromEnv(ctx)
	if err != nil || s == nil {
		t.Fatalf("file signer = %v, %v", s, err)
	}
	if s.KeyID() != PublicKeyHex(kp.Public) {
		t.Errorf("KeyID = %q, want the Ed25519 hex", s.KeyID())
	}

	t.Setenv("SIFT_SIGNER", "bogus://wherever")
	if _, err := SignerFromEnv(ctx); !errors.Is(err, ErrUnknownSignerScheme) {
		t.Errorf("unknown scheme error = %v, want ErrUnknownSignerScheme", err)
	}
}

// TestLocalPEMSignerIsLazyAndNeverCreatesAKey: constructing it touches no disk,
// a missing file fails closed (and is not cached forever), and once the file
// exists the same signer loads and signs.
func TestLocalPEMSignerIsLazyAndNeverCreatesAKey(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "signer.pem")
	s := NewLocalPEMSigner(path)

	if s.PublicKey() != nil || s.KeyID() != "" {
		t.Error("a signer over a missing file reported a key")
	}
	if _, err := s.Sign(ctx, []byte("digest")); err == nil {
		t.Error("signing with a missing key file succeeded")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Error("the signer created a key file on its own")
	}

	kp, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	if err := SaveKeypairPEM(kp, path); err != nil {
		t.Fatal(err)
	}
	pub, ok := s.PublicKey().(ed25519.PublicKey)
	if !ok || !pub.Equal(kp.Public) {
		t.Fatalf("signer did not load the key that appeared later: %v", s.PublicKey())
	}
	msg := []byte("message")
	sig, err := s.SignMessage(ctx, msg)
	if err != nil || !VerifySig(pub, msg, sig) {
		t.Errorf("SignMessage = %x, %v (verify failed)", sig, err)
	}
	if got, err := s.Keypair(); err != nil || !got.Public.Equal(kp.Public) {
		t.Errorf("Keypair() = %v, %v", got, err)
	}
}

// TestKeypairSignerAndErrorSigner: the adapters fail closed instead of
// panicking or signing with nothing.
func TestKeypairSignerAndErrorSigner(t *testing.T) {
	ctx := context.Background()
	if _, err := (KeypairSigner{}).Sign(ctx, []byte("d")); err == nil {
		t.Error("a nil keypair signed")
	}
	if (KeypairSigner{}).PublicKey() != nil || (KeypairSigner{}).KeyID() != "" {
		t.Error("a nil keypair exposed a key")
	}

	boom := errors.New("hsm unavailable")
	if _, err := (ErrorSigner{Err: boom}).Sign(ctx, []byte("d")); !errors.Is(err, boom) {
		t.Errorf("ErrorSigner returned %v, want the configured error", err)
	}
	if _, err := (ErrorSigner{}).Sign(ctx, []byte("d")); err == nil {
		t.Error("an empty ErrorSigner signed")
	}
	if (ErrorSigner{}).PublicKey() != nil || (ErrorSigner{}).KeyID() != "" {
		t.Error("an error signer exposed a key")
	}
}

// TestSplitSignerRefDefaultsToFile: a bare path keeps the historical file
// meaning and schemes are case-insensitive.
func TestSplitSignerRefDefaultsToFile(t *testing.T) {
	cases := map[string][2]string{
		"/tmp/key.pem":        {SchemeFile, "/tmp/key.pem"},
		"file:///tmp/key.pem": {SchemeFile, "/tmp/key.pem"},
		"VAULT://secret/x":    {SchemeVault, "secret/x"},
		"vault://":            {SchemeVault, ""},
	}
	for ref, want := range cases {
		scheme, rest := SplitSignerRef(ref)
		if scheme != want[0] || rest != want[1] {
			t.Errorf("SplitSignerRef(%q) = %q, %q; want %q, %q", ref, scheme, rest, want[0], want[1])
		}
	}
}

// Package pqc implements hybrid post-quantum signatures for the
// ss-cert/v7-pqc evidence format.
package pqc

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/slhdsa"
)

// fixedReader returns a deterministic reader that repeats the SHA-256
// expansion of seed. It is used for deterministic key generation and
// signing in tests where the underlying library accepts an io.Reader.
type fixedReader struct {
	seed    []byte
	counter uint64
	buf     []byte
	off     int
}

func newFixedReader(seed string) *fixedReader {
	return &fixedReader{seed: []byte(seed)}
}

func (r *fixedReader) Read(p []byte) (int, error) {
	n := 0
	for n < len(p) {
		if r.off >= len(r.buf) {
			h := sha256.New()
			h.Write(r.seed)
			var c [8]byte
			binary.BigEndian.PutUint64(c[:], r.counter)
			h.Write(c[:])
			r.buf = h.Sum(nil)
			r.counter++
			r.off = 0
		}
		k := copy(p[n:], r.buf[r.off:])
		n += k
		r.off += k
	}
	return n, nil
}

func generateTestKeySet(t *testing.T) *PrivateKeySet {
	t.Helper()
	priv, err := GenerateKeySet(newFixedReader("sift-pqc-test-keygen-v1"))
	if err != nil {
		t.Fatalf("GenerateKeySet: %v", err)
	}
	t.Cleanup(priv.Destroy)
	return priv
}

func TestGenerateSignVerifyRoundTrip(t *testing.T) {
	priv := generateTestKeySet(t)
	pub := priv.Public()

	msg := []byte("evidence payload: commit=abc123 action=deploy")
	sig, err := Sign(newFixedReader("sift-pqc-test-sign-v1"), priv, msg)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := Verify(pub, msg, sig); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

func TestVerifyTamperedComponents(t *testing.T) {
	priv := generateTestKeySet(t)
	pub := priv.Public()
	msg := []byte("tamper-me")
	sig, err := Sign(newFixedReader("sift-pqc-test-sign-v2"), priv, msg)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	tests := []struct {
		name    string
		mutate  func(*Signature)
		wantSub string
	}{
		{
			name: "ed25519",
			mutate: func(s *Signature) {
				s.Ed25519[0] ^= 0xff
			},
			wantSub: "ed25519",
		},
		{
			name: "mldsa65",
			mutate: func(s *Signature) {
				s.MLDSA65[0] ^= 0xff
			},
			wantSub: "ml-dsa-65",
		},
		{
			name: "slhdsa",
			mutate: func(s *Signature) {
				s.SLHDSA[0] ^= 0xff
			},
			wantSub: "slh-dsa",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bad := cloneSignature(sig)
			tt.mutate(bad)
			err := Verify(pub, msg, bad)
			if err == nil {
				t.Fatal("Verify succeeded on tampered signature")
			}
			if !errors.Is(err, ErrVerifyFailed) {
				t.Fatalf("error = %v, want ErrVerifyFailed", err)
			}
			if !strings.Contains(err.Error(), tt.wantSub) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tt.wantSub)
			}
		})
	}
}

func TestVerifyWrongMessageFails(t *testing.T) {
	priv := generateTestKeySet(t)
	pub := priv.Public()
	sig, err := Sign(newFixedReader("sift-pqc-test-sign-v3"), priv, []byte("message-A"))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	err = Verify(pub, []byte("message-B"), sig)
	if err == nil {
		t.Fatal("Verify succeeded on wrong message")
	}
	if !errors.Is(err, ErrVerifyFailed) {
		t.Fatalf("error = %v, want ErrVerifyFailed", err)
	}
}

func TestLegacyV6Verify(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(newFixedReader("sift-v6-legacy"))
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	msg := []byte("legacy v6 payload")
	sig := ed25519.Sign(priv, msg)

	t.Run("valid", func(t *testing.T) {
		if err := VerifyLegacyV6(pub, msg, sig); err != nil {
			t.Fatalf("VerifyLegacyV6: %v", err)
		}
	})

	t.Run("wrong message", func(t *testing.T) {
		err := VerifyLegacyV6(pub, []byte("other"), sig)
		if err == nil || !errors.Is(err, ErrVerifyFailed) {
			t.Fatalf("err = %v, want ErrVerifyFailed", err)
		}
	})

	t.Run("rejects v7 envelope bytes", func(t *testing.T) {
		// A v7 hybrid signature envelope is not a valid Ed25519 signature.
		pqcPriv := generateTestKeySet(t)
		pqcSig, err := Sign(newFixedReader("sift-pqc-test-sign-v4"), pqcPriv, msg)
		if err != nil {
			t.Fatalf("Sign: %v", err)
		}
		env, err := pqcSig.MarshalBinary()
		if err != nil {
			t.Fatalf("MarshalBinary: %v", err)
		}
		err = VerifyLegacyV6(pub, msg, env)
		if err == nil {
			t.Fatal("VerifyLegacyV6 accepted a v7 envelope")
		}
	})

	t.Run("bad key length", func(t *testing.T) {
		err := VerifyLegacyV6([]byte("short"), msg, sig)
		if err == nil || !errors.Is(err, ErrInvalidKey) {
			t.Fatalf("err = %v, want ErrInvalidKey", err)
		}
	})

	t.Run("bad sig length", func(t *testing.T) {
		err := VerifyLegacyV6(pub, msg, []byte("short"))
		if err == nil || !errors.Is(err, ErrVerifyFailed) {
			t.Fatalf("err = %v, want ErrVerifyFailed", err)
		}
	})
}

func TestMalformedEnvelopes(t *testing.T) {
	priv := generateTestKeySet(t)
	pub := priv.Public()
	sig, err := Sign(newFixedReader("sift-pqc-test-sign-v5"), priv, []byte("msg"))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	pubEnv, err := pub.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary pub: %v", err)
	}
	sigEnv, err := sig.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary sig: %v", err)
	}

	oversized := make([]byte, 3+2+4)
	oversized[0] = envelopeVersion
	binary.BigEndian.PutUint16(oversized[1:3], 1)
	binary.BigEndian.PutUint32(oversized[3:7], maxComponentSize+1)

	giantCount := make([]byte, 3)
	giantCount[0] = envelopeVersion
	binary.BigEndian.PutUint16(giantCount[1:3], 99)

	trailingPub := append(append([]byte(nil), pubEnv...), 0x00)
	trailingSig := append(append([]byte(nil), sigEnv...), 0x00)

	truncatedSig := sigEnv[:len(sigEnv)-2]
	truncatedPub := pubEnv[:len(pubEnv)-2]

	wrongVersionSig := append([]byte(nil), sigEnv...)
	wrongVersionSig[0] = 99
	wrongVersionPub := append([]byte(nil), pubEnv...)
	wrongVersionPub[0] = 99

	tests := []struct {
		name      string
		data      []byte
		unmarshal func([]byte) error
	}{
		{name: "sig truncated", data: truncatedSig, unmarshal: func(b []byte) error { var s Signature; return s.UnmarshalBinary(b) }},
		{name: "sig trailing", data: trailingSig, unmarshal: func(b []byte) error { var s Signature; return s.UnmarshalBinary(b) }},
		{name: "sig wrong version", data: wrongVersionSig, unmarshal: func(b []byte) error { var s Signature; return s.UnmarshalBinary(b) }},
		{name: "sig oversized length", data: oversized, unmarshal: func(b []byte) error { var s Signature; return s.UnmarshalBinary(b) }},
		{name: "sig giant count", data: giantCount, unmarshal: func(b []byte) error { var s Signature; return s.UnmarshalBinary(b) }},
		{name: "sig empty", data: nil, unmarshal: func(b []byte) error { var s Signature; return s.UnmarshalBinary(b) }},
		{name: "pub truncated", data: truncatedPub, unmarshal: func(b []byte) error { var p PublicKey; return p.UnmarshalBinary(b) }},
		{name: "pub trailing", data: trailingPub, unmarshal: func(b []byte) error { var p PublicKey; return p.UnmarshalBinary(b) }},
		{name: "pub wrong version", data: wrongVersionPub, unmarshal: func(b []byte) error { var p PublicKey; return p.UnmarshalBinary(b) }},
		{name: "pub oversized length", data: oversized, unmarshal: func(b []byte) error { var p PublicKey; return p.UnmarshalBinary(b) }},
		{name: "pub empty", data: []byte{1}, unmarshal: func(b []byte) error { var p PublicKey; return p.UnmarshalBinary(b) }},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.unmarshal(tt.data)
			if err == nil {
				t.Fatal("UnmarshalBinary succeeded on malformed input")
			}
			if !errors.Is(err, ErrMalformed) && !errors.Is(err, ErrInvalidKey) && !errors.Is(err, ErrVerifyFailed) {
				t.Fatalf("error = %v, want malformed/invalid/verify-failed class", err)
			}
		})
	}
}

func TestEnvelopeRoundTrip(t *testing.T) {
	priv := generateTestKeySet(t)
	pub := priv.Public()
	sig, err := Sign(newFixedReader("sift-pqc-test-sign-v6"), priv, []byte("roundtrip"))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	pubEnv, err := pub.MarshalBinary()
	if err != nil {
		t.Fatalf("pub MarshalBinary: %v", err)
	}
	var pub2 PublicKey
	if err := pub2.UnmarshalBinary(pubEnv); err != nil {
		t.Fatalf("pub UnmarshalBinary: %v", err)
	}
	if !bytes.Equal(pub.Ed25519, pub2.Ed25519) || !bytes.Equal(pub.MLDSA65, pub2.MLDSA65) || !bytes.Equal(pub.SLHDSA, pub2.SLHDSA) {
		t.Fatal("public key roundtrip mismatch")
	}

	sigEnv, err := sig.MarshalBinary()
	if err != nil {
		t.Fatalf("sig MarshalBinary: %v", err)
	}
	var sig2 Signature
	if err := sig2.UnmarshalBinary(sigEnv); err != nil {
		t.Fatalf("sig UnmarshalBinary: %v", err)
	}
	if err := Verify(&pub2, []byte("roundtrip"), &sig2); err != nil {
		t.Fatalf("Verify after roundtrip: %v", err)
	}
}

func TestDeterministicKeygenWithFixedReader(t *testing.T) {
	// Key generation is deterministic with respect to the same reader
	// stream when the underlying libraries read deterministically.
	priv1, err := GenerateKeySet(newFixedReader("deterministic-seed"))
	if err != nil {
		t.Fatalf("GenerateKeySet 1: %v", err)
	}
	defer priv1.Destroy()
	priv2, err := GenerateKeySet(newFixedReader("deterministic-seed"))
	if err != nil {
		t.Fatalf("GenerateKeySet 2: %v", err)
	}
	defer priv2.Destroy()

	pub1 := priv1.Public()
	pub2 := priv2.Public()
	if !bytes.Equal(pub1.Ed25519, pub2.Ed25519) {
		t.Fatal("ed25519 public keys differ for same seed")
	}
	if !bytes.Equal(pub1.MLDSA65, pub2.MLDSA65) {
		t.Fatal("ml-dsa-65 public keys differ for same seed")
	}
	if !bytes.Equal(pub1.SLHDSA, pub2.SLHDSA) {
		t.Fatal("slh-dsa public keys differ for same seed")
	}

	// Ed25519 signing is deterministic; the component must match.
	msg := []byte("deterministic-signing")
	sig1, err := Sign(newFixedReader("deterministic-sign"), priv1, msg)
	if err != nil {
		t.Fatalf("Sign 1: %v", err)
	}
	sig2, err := Sign(newFixedReader("deterministic-sign"), priv1, msg)
	if err != nil {
		t.Fatalf("Sign 2: %v", err)
	}
	if !bytes.Equal(sig1.Ed25519, sig2.Ed25519) {
		t.Fatal("ed25519 signatures differ for same inputs")
	}
	// Both signatures must verify regardless of PQ randomness.
	if err := Verify(pub1, msg, sig1); err != nil {
		t.Fatalf("Verify sig1: %v", err)
	}
	if err := Verify(pub1, msg, sig2); err != nil {
		t.Fatalf("Verify sig2: %v", err)
	}
}

func TestVerifyRejectsInvalidInputs(t *testing.T) {
	priv := generateTestKeySet(t)
	pub := priv.Public()
	sig, err := Sign(newFixedReader("sift-pqc-test-sign-v7"), priv, []byte("msg"))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	t.Run("nil public key", func(t *testing.T) {
		if err := Verify(nil, []byte("msg"), sig); err == nil {
			t.Fatal("expected error")
		}
	})
	t.Run("nil signature", func(t *testing.T) {
		err := Verify(pub, []byte("msg"), nil)
		if err == nil || !errors.Is(err, ErrVerifyFailed) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("bad ed25519 pub length", func(t *testing.T) {
		bad := clonePublicKey(pub)
		bad.Ed25519 = bad.Ed25519[:1]
		if err := Verify(bad, []byte("msg"), sig); err == nil {
			t.Fatal("expected error")
		}
	})
	t.Run("bad mldsa pub length", func(t *testing.T) {
		bad := clonePublicKey(pub)
		bad.MLDSA65 = bad.MLDSA65[:1]
		if err := Verify(bad, []byte("msg"), sig); err == nil {
			t.Fatal("expected error")
		}
	})
	t.Run("bad slhdsa pub length", func(t *testing.T) {
		bad := clonePublicKey(pub)
		bad.SLHDSA = nil
		if err := Verify(bad, []byte("msg"), sig); err == nil {
			t.Fatal("expected error")
		}
	})
}

func TestSignRejectsInvalidPrivateKey(t *testing.T) {
	t.Run("nil", func(t *testing.T) {
		if _, err := Sign(newFixedReader("x"), nil, []byte("msg")); err == nil {
			t.Fatal("expected error")
		}
	})
	t.Run("bad ed25519 length", func(t *testing.T) {
		priv := generateTestKeySet(t)
		priv.ed25519 = priv.ed25519[:1]
		if _, err := Sign(newFixedReader("x"), priv, []byte("msg")); err == nil {
			t.Fatal("expected error")
		}
	})
}

func TestPublicKeyValidationSizes(t *testing.T) {
	priv := generateTestKeySet(t)
	pub := priv.Public()
	if len(pub.Ed25519) != ed25519.PublicKeySize {
		t.Fatalf("ed25519 size = %d", len(pub.Ed25519))
	}
	if len(pub.MLDSA65) != mldsa65.PublicKeySize {
		t.Fatalf("mldsa65 size = %d", len(pub.MLDSA65))
	}
	// SLH-DSA-SHA2-128s public key is 32 bytes, but we don't hardcode
	// beyond checking it is non-empty and matches the library.
	var slhPub slhdsa.PublicKey
	slhPub.ID = slhdsa.SHA2_128s
	if err := slhPub.UnmarshalBinary(pub.SLHDSA); err != nil {
		t.Fatalf("slhdsa public key unmarshal: %v", err)
	}
	if slhPub.ID != slhdsa.SHA2_128s {
		t.Fatalf("slhdsa id = %v, want SHA2_128s", slhPub.ID)
	}
}

func cloneSignature(s *Signature) *Signature {
	return &Signature{
		Ed25519: append([]byte(nil), s.Ed25519...),
		MLDSA65: append([]byte(nil), s.MLDSA65...),
		SLHDSA:  append([]byte(nil), s.SLHDSA...),
	}
}

func clonePublicKey(p *PublicKey) *PublicKey {
	return &PublicKey{
		Ed25519: append(ed25519.PublicKey(nil), p.Ed25519...),
		MLDSA65: append([]byte(nil), p.MLDSA65...),
		SLHDSA:  append([]byte(nil), p.SLHDSA...),
	}
}

// Ensure fixedReader satisfies io.Reader.
var _ io.Reader = (*fixedReader)(nil)

func TestUnmarshalBinaryNoPanicOnRandomInput(t *testing.T) {
	// Fuzz-like deterministic sweep: malformed envelopes must return an
	// error rather than panic or allocate unbounded memory.
	rng := newFixedReader("sift-pqc-malformed-sweep")
	buf := make([]byte, 512)
	for i := 0; i < 200; i++ {
		n := i % len(buf)
		_, _ = rng.Read(buf[:n])
		if n > 0 {
			buf[0] = envelopeVersion
		}
		var pub PublicKey
		_ = pub.UnmarshalBinary(buf[:n])
		var sig Signature
		_ = sig.UnmarshalBinary(buf[:n])
	}
}

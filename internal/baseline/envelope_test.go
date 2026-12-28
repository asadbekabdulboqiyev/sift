package baseline

import (
	"bytes"
	"errors"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
)

func signedEnvelope(t *testing.T) *Envelope {
	t.Helper()
	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	env := &Envelope{Snapshot: FromReport(loadFixture(t))}
	if err := Sign(env, kp); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	return env
}

func TestEnvelopeSignVerifyRoundTrip(t *testing.T) {
	env := signedEnvelope(t)
	if env.Version != EnvelopeVersion {
		t.Fatalf("Version = %d, want %d", env.Version, EnvelopeVersion)
	}
	if err := Verify(env); err != nil {
		t.Fatalf("Verify signed envelope: %v", err)
	}
	if len(env.Signature) != 64 {
		t.Fatalf("signature length = %d, want 64", len(env.Signature))
	}
	if env.PublicKeyHex == "" {
		t.Fatal("PublicKeyHex is empty")
	}
}

func TestCanonicalOmitsSignature(t *testing.T) {
	env := signedEnvelope(t)
	msg, err := Canonical(env)
	if err != nil {
		t.Fatalf("Canonical: %v", err)
	}
	if bytes.Contains(msg, []byte("signature")) {
		t.Errorf("canonical document contains signature field: %s", msg)
	}

	stripped := *env
	stripped.Signature = nil
	again, err := Canonical(&stripped)
	if err != nil {
		t.Fatalf("Canonical(stripped): %v", err)
	}
	if !bytes.Equal(msg, again) {
		t.Error("canonical JSON changed when the signature field was cleared")
	}
}

func TestEnvelopeVerifyDetectsTampering(t *testing.T) {
	tests := []struct {
		name          string
		mutate        func(*Envelope)
		wantMalformed bool
	}{
		{"snapshot name", func(e *Envelope) { e.Snapshot.Name = "quack-test" }, false},
		{"request count", func(e *Envelope) { e.Snapshot.TotalRequests++ }, false},
		{"latency", func(e *Envelope) { e.Snapshot.P95 += 1 }, false},
		{"digest", func(e *Envelope) { e.Snapshot.ReportDigest = "deadbeef" }, true},
		{"public key", func(e *Envelope) { e.PublicKeyHex = "00" + e.PublicKeyHex[2:] }, false},
		{"version", func(e *Envelope) { e.Version++ }, true},
		{"signature byte", func(e *Envelope) { e.Signature[0] ^= 0x01 }, false},
		{"signature removed", func(e *Envelope) { e.Signature = nil }, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env := signedEnvelope(t)
			tc.mutate(env)
			err := Verify(env)
			if err == nil {
				t.Fatal("Verify accepted a tampered envelope")
			}
			want := ErrInvalidSignature
			if tc.wantMalformed {
				want = ErrMalformedBaseline
			}
			if !errors.Is(err, want) {
				t.Errorf("Verify error %v does not wrap %v", err, want)
			}
		})
	}
}

func TestEnvelopeVerifyRejectsNilAndUnsigned(t *testing.T) {
	if err := Verify(nil); err == nil {
		t.Error("Verify(nil) succeeded")
	}
	if _, err := Canonical(nil); err == nil {
		t.Error("Canonical(nil) succeeded")
	}
	env := &Envelope{Snapshot: FromReport(loadFixture(t))}
	if err := Verify(env); err == nil {
		t.Error("Verify accepted an unsigned envelope")
	}
	if err := Sign(env, nil); err == nil {
		t.Error("Sign with a nil keypair succeeded")
	}
}

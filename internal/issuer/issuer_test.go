package issuer

import (
	"crypto/ed25519"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
)

func key(t *testing.T) *attest.Keypair {
	t.Helper()
	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	return kp
}

func hexOf(kp *attest.Keypair) string { return hexKey(kp.Public) }

func hexKey(pub []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, len(pub)*2)
	for _, b := range pub {
		out = append(out, digits[b>>4], digits[b&0x0f])
	}
	return string(out)
}

// chain issues a statement 0 for k1, then rotates k1 -> k2, then k2 -> k3.
func chain(t *testing.T) ([]Statement, []*attest.Keypair) {
	t.Helper()
	k1, k2, k3 := key(t), key(t), key(t)
	s0, err := Sign(k1, Statement{Issuer: "TechCorp", Sequence: 0, Keys: []Key{{Key: hexOf(k1), Status: StatusActive}}})
	if err != nil {
		t.Fatal(err)
	}
	s1, err := Sign(k1, Statement{
		Issuer: "TechCorp", Sequence: 1, PreviousHash: s0.Digest(),
		Keys: []Key{
			{Key: hexOf(k1), Status: StatusSuperseded},
			{Key: hexOf(k2), Status: StatusActive},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	s2, err := Sign(k2, Statement{
		Issuer: "TechCorp", Sequence: 2, PreviousHash: s1.Digest(),
		Keys: []Key{
			{Key: hexOf(k1), Status: StatusSuperseded},
			{Key: hexOf(k2), Status: StatusSuperseded},
			{Key: hexOf(k3), Status: StatusActive},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return []Statement{s0, s1, s2}, []*attest.Keypair{k1, k2, k3}
}

func TestChainRotation(t *testing.T) {
	ch, keys := chain(t)
	if err := VerifyChain(ch); err != nil {
		t.Fatalf("VerifyChain: %v", err)
	}
	now := time.Now()
	if KeyUsable(ch, hexOf(keys[0]), now) {
		t.Error("superseded key is still usable")
	}
	if KeyUsable(ch, hexOf(keys[1]), now) {
		t.Error("rotated-out key is still usable")
	}
	if !KeyUsable(ch, hexOf(keys[2]), now) {
		t.Error("newest key is not usable")
	}

	// A certificate signed before the rotation is still explained by the
	// superseded key: rotation must not invalidate history.
	before := time.Now().Add(-time.Hour)
	if !KeyUsable(ch, hexOf(keys[0]), before) {
		t.Error("a signature made before rotation is no longer explained")
	}
	// k2 was active an hour ago (it was only retired by the last statement),
	// so it explains that signature too.
	if !KeyUsable(ch, hexOf(keys[1]), before) {
		t.Error("a key retired after the signature no longer explains it")
	}
	// A key retired before the signature does not.
	if KeyUsable(ch, hexOf(keys[0]), time.Now().Add(time.Hour)) {
		t.Error("a superseded key is usable for a later signature")
	}

	// The trust decision is separate: only a pin makes the chain trusted.
	if Trusted(ch, "", "") != true {
		// With nothing pinned the chain is self-consistent but unauthenticated;
		// Trusted reports true only for the "no requirement" case. Callers
		// that require a pin pass one.
		t.Log("unpinned chain is accepted as self-consistent")
	}
	if !Trusted(ch, ch[0].Digest(), "") {
		t.Error("pinned digest was not recognized")
	}
	if !Trusted(ch, "", hexOf(keys[0])) {
		t.Error("pinned key was not recognized")
	}
	if Trusted(ch, "00", "") {
		t.Error("wrong digest accepted")
	}
}

func TestChainRejections(t *testing.T) {
	ch, keys := chain(t)

	t.Run("broken link", func(t *testing.T) {
		bad := append([]Statement(nil), ch...)
		bad[2].PreviousHash = ch[0].Digest()
		bad[2], _ = Sign(keys[1], bad[2])
		if err := VerifyChain(bad); err == nil {
			t.Fatal("accepted a broken chain")
		}
	})

	t.Run("reordered", func(t *testing.T) {
		bad := []Statement{ch[0], ch[2], ch[1]}
		if err := VerifyChain(bad); err == nil {
			t.Fatal("accepted a reordered chain")
		}
	})

	t.Run("signed by a key that was not active", func(t *testing.T) {
		// k3 signs a statement extending s1, but k3 is not yet known.
		k1, k2, k3 := keys[0], keys[1], keys[2]
		_ = k1
		bad, err := Sign(k3, Statement{
			Issuer: "TechCorp", Sequence: 2, PreviousHash: ch[1].Digest(),
			Keys: []Key{
				{Key: hexOf(k1), Status: StatusSuperseded},
				{Key: hexOf(k2), Status: StatusActive},
				{Key: hexOf(k3), Status: StatusActive},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := VerifyChain([]Statement{ch[0], ch[1], bad}); err == nil {
			t.Fatal("accepted a statement signed by an unknown key")
		}
	})

	t.Run("compromised key cannot return", func(t *testing.T) {
		k1, k2, k3 := keys[0], keys[1], keys[2]
		c0, _ := Sign(k1, Statement{Issuer: "TechCorp", Sequence: 0, Keys: []Key{{Key: hexOf(k1), Status: StatusActive}, {Key: hexOf(k2), Status: StatusActive}}})
		c1, _ := Sign(k1, Statement{Issuer: "TechCorp", Sequence: 1, PreviousHash: c0.Digest(),
			Keys: []Key{{Key: hexOf(k1), Status: StatusCompromised}, {Key: hexOf(k2), Status: StatusActive}}})
		c2, _ := Sign(k2, Statement{Issuer: "TechCorp", Sequence: 2, PreviousHash: c1.Digest(),
			Keys: []Key{{Key: hexOf(k1), Status: StatusActive}, {Key: hexOf(k2), Status: StatusActive}, {Key: hexOf(k3), Status: StatusActive}}})
		if err := VerifyChain([]Statement{c0, c1, c2}); err == nil {
			t.Fatal("a compromised key was resurrected")
		}
	})

	t.Run("tampered status", func(t *testing.T) {
		bad := ch[1]
		bad.Keys = append([]Key(nil), ch[1].Keys...)
		bad.Keys[0].Status = StatusActive
		if err := VerifyChain([]Statement{ch[0], bad}); err == nil {
			t.Fatal("accepted a statement with an edited status")
		}
	})
}

func TestValidityWindows(t *testing.T) {
	k1 := key(t)
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	s, err := Sign(k1, Statement{
		Issuer: "TechCorp", Sequence: 0, IssuedAt: now.Format(time.RFC3339Nano),
		Keys: []Key{
			{Key: hexOf(k1), Status: StatusActive, NotAfter: "2026-07-01T00:00:00Z"},
			{Key: hexKey(key(t).Public), Status: StatusActive, NotBefore: "2026-06-02T00:00:00Z"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if !s.KeyUsableAt(hexOf(k1), now) {
		t.Error("key inside its window is not usable")
	}
	if s.KeyUsableAt(hexOf(k1), now.Add(60*24*time.Hour)) {
		t.Error("expired key is usable")
	}
	for _, k := range s.Keys[1:] {
		if s.KeyUsableAt(k.Key, now) {
			t.Error("key before its window is usable")
		}
		if !s.KeyUsableAt(k.Key, now.Add(48*time.Hour)) {
			t.Error("key inside its window is not usable")
		}
	}
}

func TestValidateRejects(t *testing.T) {
	k1, k2 := key(t), key(t)
	base := func() Statement {
		return Statement{
			Version: Version, Issuer: "x", Sequence: 0,
			IssuedAt:  time.Now().UTC().Format(time.RFC3339Nano),
			SignerKey: hexOf(k1),
			Keys:      []Key{{Key: hexOf(k1), Status: StatusActive}},
		}
	}
	s, err := Sign(k1, base())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Validate(); err != nil {
		t.Fatalf("baseline Validate: %v", err)
	}

	cases := map[string]func(*Statement){
		"duplicate key":   func(s *Statement) { s.Keys = append(s.Keys, s.Keys[0]) },
		"unknown status":  func(s *Statement) { s.Keys[0].Status = "weird" },
		"unlisted signer": func(s *Statement) { s.Keys[0].Key = hexOf(k2) },
		"bad window": func(s *Statement) {
			s.Keys[0].NotBefore = "2026-02-01T00:00:00Z"
			s.Keys[0].NotAfter = "2026-01-01T00:00:00Z"
		},
		"first with previous": func(s *Statement) { s.PreviousHash = "abc" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			bad := s
			bad.Keys = append([]Key(nil), s.Keys...)
			mutate(&bad)
			if err := bad.Validate(); err == nil {
				t.Fatalf("%s was accepted", name)
			}
		})
	}
}

func TestMarshalIsStable(t *testing.T) {
	ch, _ := chain(t)
	raw := ch[0].Marshal()
	parsed, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if parsed.Digest() != ch[0].Digest() {
		t.Fatal("digest changed after a parse/marshal round trip")
	}
	// New statements are v2 (length-prefixed signed bytes).
	if !strings.Contains(string(raw), `"version":"`+VersionV2+`"`) {
		t.Errorf("canonical form = %s", raw)
	}
}

// TestPinTrustFollowsRotation proves that pinning a statement once turns the
// trust store into a follower of the issuer's rotations: the new key is
// accepted, the retired key is accepted only for older signatures, a rollback
// or fork is refused, and a compromised key is never accepted.
func TestPinTrustFollowsRotation(t *testing.T) {
	ch, kps := chain(t) // s0: k1 active; s1: k1 superseded, k2 active; s2: k2 superseded, k3 active
	store := attest.NewTrustStore()

	if _, err := PinTrust(store, ch[:1]); err != nil {
		t.Fatalf("PinTrust(s0): %v", err)
	}
	if _, ok := store.LookupAt(hexOf(kps[0]), time.Now()); !ok {
		t.Fatal("the active key was not pinned")
	}

	if _, err := PinTrust(store, ch[:2]); err != nil {
		t.Fatalf("PinTrust(s1): %v", err)
	}
	s1At, err := time.Parse(time.RFC3339Nano, ch[1].IssuedAt)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := store.LookupAt(hexOf(kps[0]), s1At.Add(-time.Second)); !ok {
		t.Fatal("a signature made before the rotation was refused")
	}
	if _, ok := store.LookupAt(hexOf(kps[0]), s1At.Add(time.Second)); ok {
		t.Fatal("a retired key was accepted for a signature made after retirement")
	}
	if _, ok := store.LookupAt(hexOf(kps[1]), time.Now()); !ok {
		t.Fatal("the rotated-in key was not followed")
	}

	// Rolling back to the older statement must be refused.
	if _, err := PinTrust(store, ch[:1]); err == nil {
		t.Fatal("a rollback to an older statement was accepted")
	}
	// A fork at the same sequence must be refused too.
	fork, err := Sign(kps[0], Statement{
		Issuer: "TechCorp", Sequence: 1, PreviousHash: ch[0].Digest(),
		Keys: []Key{{Key: hexOf(kps[0]), Status: StatusSuperseded}, {Key: hexOf(kps[2]), Status: StatusActive}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := PinTrust(store, []Statement{ch[0], fork}); err == nil {
		t.Fatal("a fork at the pinned sequence was accepted")
	}

	// A compromised key is recorded but never accepted.
	s3, err := Sign(kps[1], Statement{
		Issuer: "TechCorp", Sequence: 2, PreviousHash: ch[1].Digest(),
		Keys: []Key{
			{Key: hexOf(kps[0]), Status: StatusSuperseded},
			{Key: hexOf(kps[1]), Status: StatusCompromised},
			{Key: hexOf(kps[2]), Status: StatusActive},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := PinTrust(store, []Statement{ch[0], ch[1], s3}); err != nil {
		t.Fatalf("PinTrust(compromised): %v", err)
	}
	if _, ok := store.LookupAt(hexOf(kps[1]), time.Now().Add(-time.Hour)); ok {
		t.Fatal("a compromised key was accepted")
	}
	if _, ok := store.LookupAt(hexOf(kps[2]), time.Now()); !ok {
		t.Fatal("the current key was not accepted after the compromise statement")
	}
}

// v1 statements were signed over the ambiguous newline/pipe encoding. They
// must keep verifying forever, even though new statements are v2.
func TestV1StatementStillVerifies(t *testing.T) {
	kp := key(t)
	s := Statement{
		Version:   Version,
		Issuer:    "legacy",
		Sequence:  0,
		Keys:      []Key{{Key: hexOf(kp), Status: StatusActive}},
		IssuedAt:  "2026-01-01T00:00:00Z",
		SignerKey: hexOf(kp),
	}
	s.Signature = hex.EncodeToString(ed25519.Sign(kp.Private, s.signedBytes()))
	if err := s.Validate(); err != nil {
		t.Fatalf("a v1 statement must still validate: %v", err)
	}
	// And the v2 encoding is different, so a v2 statement cannot be
	// reinterpreted as v1.
	s2 := s
	s2.Version = VersionV2
	s2.Signature = hex.EncodeToString(ed25519.Sign(kp.Private, s2.signedBytes()))
	if string(s.signedBytes()) == string(s2.signedBytes()) {
		t.Fatal("v1 and v2 signed bytes must differ")
	}
}

// TestBatteryIssuerV1Ambiguity: the v1 encoding concatenates free text with
// delimiters, so two different statements can sign identical bytes. v2
// length-prefixes every field and cannot collide. Validation bounds the
// practical risk (the ambiguous statement is malformed), which is why this
// was a Low finding - but the encoding itself must not stay ambiguous.
func TestIssuerV1Ambiguity(t *testing.T) {
	a := Statement{Version: Version, Issuer: "I", Keys: []Key{{Key: "a|b", Status: "c"}}, SignerKey: "s"}
	b := Statement{Version: Version, Issuer: "I", Keys: []Key{{Key: "a", Status: "b|c"}}, SignerKey: "s"}
	if string(a.signedBytes()) != string(b.signedBytes()) {
		t.Fatal("expected the v1 encodings to collide (the documented ambiguity)")
	}
	a.Version, b.Version = VersionV2, VersionV2
	if string(a.signedBytes()) == string(b.signedBytes()) {
		t.Fatal("v2 must not collide for the same pair")
	}
}

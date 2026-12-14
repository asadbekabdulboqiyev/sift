package attest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"strings"
	"testing"
)

func signedWitness(t *testing.T) (Witness, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	w := Witness{
		Key: hex.EncodeToString(pub),
		Epochs: []WitnessEpoch{
			{Epoch: 1, Nonce: "00ff00ff", Count: 3},
			{Epoch: 2, Nonce: "11223344", Count: 0},
		},
	}
	w.Sig = hex.EncodeToString(ed25519.Sign(priv, w.SignedBytes()))
	return w, priv
}

func TestWitnessSignatureVerifies(t *testing.T) {
	w, _ := signedWitness(t)
	if err := w.VerifySig(); err != nil {
		t.Fatalf("genuine witness rejected: %v", err)
	}
}

// An attacker edits the count, the epoch or the nonce: the target's signature
// must fail, because every field is inside the signed bytes.
func TestWitnessSignatureRejectsEdits(t *testing.T) {
	w, _ := signedWitness(t)
	for name, edit := range map[string]func(*Witness){
		"count": func(x *Witness) { x.Epochs[0].Count = 4 },
		"epoch": func(x *Witness) { x.Epochs[1].Epoch = 3 },
		"nonce": func(x *Witness) { x.Epochs[1].Nonce = "deadbeef" },
		"key":   func(x *Witness) { x.Key = strings.Repeat("ab", 32) },
	} {
		bad := w
		bad.Epochs = append([]WitnessEpoch(nil), w.Epochs...)
		edit(&bad)
		if err := bad.VerifySig(); err == nil {
			t.Fatalf("%s edit was accepted", name)
		}
	}
}

// Reordering, duplicate nonces and decreasing epochs are refused before any
// signature check, so an ambiguous list can never be read two ways.
func TestWitnessValidateShape(t *testing.T) {
	w, _ := signedWitness(t)
	cases := map[string]Witness{
		"duplicate nonce": {Key: w.Key, Epochs: []WitnessEpoch{{1, "00ff00ff", 1}, {2, "00ff00ff", 1}}},
		"decreasing":      {Key: w.Key, Epochs: []WitnessEpoch{{2, "00ff00ff", 1}, {1, "11223344", 1}}},
		"no epochs":       {Key: w.Key},
		"short nonce":     {Key: w.Key, Epochs: []WitnessEpoch{{1, "00ff", 1}}},
		"bad key":         {Key: "zz", Epochs: []WitnessEpoch{{1, "00ff00ff", 1}}},
	}
	for name, c := range cases {
		if err := c.Validate(); err == nil {
			t.Fatalf("%s was accepted", name)
		}
	}
}

// A v1 bundle has no witness member and its bytes are unchanged; adding one is
// a real change to the canonical document.
func TestBundleWitnessCanonical(t *testing.T) {
	w, _ := signedWitness(t)
	base := Bundle{}
	plain, err := base.CanonicalUnsigned()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(plain, []byte(`"witness"`)) {
		t.Fatal("a bundle without a witness must not encode one")
	}
	base.Witness = &w
	withWitness, err := base.CanonicalUnsigned()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(withWitness, []byte(`"witness"`)) {
		t.Fatal("the witness was not encoded")
	}
	if bytes.Equal(plain, withWitness) {
		t.Fatal("adding a witness must change the canonical bytes")
	}
}

// The format rules: v1 forbids a witness, v2 requires one.
func TestBundleFormatWitnessRules(t *testing.T) {
	w, _ := signedWitness(t)
	if err := (Bundle{Format: FormatID, Witness: &w}).Validate(); err == nil || !strings.Contains(err.Error(), "cannot carry a target witness") {
		t.Fatalf("v1 with a witness: %v", err)
	}
	err := (&Bundle{Format: FormatIDV2}).Validate()
	if err == nil || !strings.Contains(err.Error(), "must carry the target witness") {
		t.Fatalf("v2 without a witness: %v", err)
	}
	err = (&Bundle{Format: FormatIDV2, Witness: &w}).Validate()
	if err != nil && strings.Contains(err.Error(), "witness") {
		t.Fatalf("v2 with a valid witness rejected on the witness: %v", err)
	}
}

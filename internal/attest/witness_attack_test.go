package attest

// witness_attack_test.go - the attack the witness pin exists to stop.
//
// A witness key is self-asserted: the bundle carries whatever key signed its
// epoch list, and the coordinator signature is the only thing vouching for it.
// An operator who controls the generator can therefore make up a target. The
// pin (VerifyOptions.TargetKey) is what turns "the target says so" into
// "the target I chose says so".

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"strings"
	"testing"
)

func attackerWitness(t *testing.T) *Witness {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	w := Witness{
		Key:    hex.EncodeToString(pub),
		Epochs: []WitnessEpoch{{Epoch: 1, Nonce: "aabbccdd", Count: 8}},
	}
	w.Sig = hex.EncodeToString(ed25519.Sign(priv, w.SignedBytes()))
	return &w
}

func checksByName(v *verifier) map[string]Check {
	out := map[string]Check{}
	for _, c := range v.res.Checks {
		out[c.Name] = c
	}
	return out
}

// The attack: a made-up target signs made-up epochs. Without a pin every
// witness check passes (the finding); the report says "unpinned". With a pin
// for a different key it fails. With a pin for that exact key it passes,
// because the operator chose it.
func TestAttackerWitnessKey(t *testing.T) {
	w := attackerWitness(t)
	b := Bundle{Format: FormatIDV2, Witness: w}
	samples := map[string][]Record{"w1": {{Seq: 1, Worker: "w1", Nonce: "aabbccdd"}}}

	check := func(opts VerifyOptions) (map[string]Check, []string) {
		v := &verifier{opts: opts.withDefaults()}
		v.verifyWitness(b, samples)
		return checksByName(v), v.res.Warnings
	}

	c, warns := check(VerifyOptions{})
	if !c["witness-signature"].OK {
		t.Fatalf("unpinned witness rejected: %+v", c)
	}
	if !strings.Contains(c["witness-signature"].Detail, "unpinned") {
		t.Fatalf("an unpinned witness must say so: %q", c["witness-signature"].Detail)
	}
	found := false
	for _, x := range warns {
		if strings.Contains(x, "unpinned") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected an unpinned warning, got %q", warns)
	}

	// A pin for the target the verifier actually trusts: the attacker fails.
	legit := hex.EncodeToString(make([]byte, 32))
	c, _ = check(VerifyOptions{TargetKey: legit})
	if c["witness-key"].OK {
		t.Fatalf("a witness key different from the pin was accepted: %+v", c)
	}

	// A pin for the attacker's own key passes: pinning is the operator's choice,
	// and the hex is matched case-insensitively.
	c, _ = check(VerifyOptions{TargetKey: strings.ToUpper(w.Key)})
	if !c["witness-signature"].OK {
		t.Fatalf("the pinned key itself was rejected: %+v", c)
	}
	if _, ok := c["witness-key"]; ok {
		t.Fatalf("the matching pin must not fail: %+v", c)
	}
}

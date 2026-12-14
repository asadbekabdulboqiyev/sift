package attest

// witness.go - the target-side corroboration of a vpmp/v2 bundle.
//
// The load generator claims how much traffic it sent. A target that speaks the
// Sift witness protocol answers with a signed list of per-epoch codes and the
// number of requests it actually saw in each epoch. Every sample echoes the
// code of the epoch it belongs to, so a verifier can check two independent
// accounts instead of one self-signed statement:
//
//   - each sample's code must be one the target signed;
//   - the samples attributed to an epoch cannot exceed the count the target
//     signed for it.
//
// That bounds fabricated samples by what the target observed. It is
// corroboration, not proof: a colluding generator and target can fabricate both
// accounts together, and the target key is only as trustworthy as the operator
// who pinned it.

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"strings"
)

// WitnessCovers is the documented subject of the target's signature.
const WitnessCovers = "sift-target-epochs/v1"

// WitnessEpoch is one signed epoch: a random code and the arrivals counted.
type WitnessEpoch struct {
	// Epoch is the epoch number (target-defined, usually seconds since start).
	Epoch int64 `json:"epoch"`
	// Nonce is the lowercase hex code the target issued for this epoch.
	Nonce string `json:"nonce"`
	// Count is how many requests the target observed in this epoch.
	Count uint64 `json:"count"`
}

// Witness is the target's signed account of a run.
type Witness struct {
	// Key is the lowercase hex Ed25519 public key of the target.
	Key string `json:"key"`
	// Epochs is ordered by strictly increasing epoch number.
	Epochs []WitnessEpoch `json:"epochs"`
	// Sig is the lowercase hex signature over SignedBytes.
	Sig string `json:"sig"`
}

// SignedBytes is the exact byte string the target signs. Every field is
// numeric or lowercase hex, so no free text can be read as a delimiter.
func (w Witness) SignedBytes() []byte {
	var b strings.Builder
	b.WriteString(WitnessCovers)
	b.WriteByte('\n')
	b.WriteString(w.Key)
	b.WriteByte('\n')
	for _, e := range w.Epochs {
		fmt.Fprintf(&b, "%d|%s|%d\n", e.Epoch, e.Nonce, e.Count)
	}
	return []byte(b.String())
}

// Validate checks the witness's internal shape (not its signature).
func (w Witness) Validate() error {
	pub, err := hex.DecodeString(w.Key)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("witness: key must be 64 hex characters")
	}
	if len(w.Epochs) == 0 {
		return fmt.Errorf("witness: the target signed no epochs")
	}
	seen := make(map[string]bool, len(w.Epochs))
	last := int64(-1)
	for i, e := range w.Epochs {
		if i > 0 && e.Epoch <= last {
			return fmt.Errorf("witness: epochs must strictly increase (epoch %d after %d)", e.Epoch, last)
		}
		last = e.Epoch
		if !isLowerHex(e.Nonce) || len(e.Nonce) < 8 || len(e.Nonce) > 64 {
			return fmt.Errorf("witness: epoch %d has a malformed nonce", e.Epoch)
		}
		if seen[e.Nonce] {
			return fmt.Errorf("witness: nonce %s appears twice", e.Nonce)
		}
		seen[e.Nonce] = true
	}
	return nil
}

// VerifySig checks the target's signature over the epoch list.
func (w Witness) VerifySig() error {
	if err := w.Validate(); err != nil {
		return err
	}
	pub, _ := hex.DecodeString(w.Key)
	sig, err := hex.DecodeString(w.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("witness: signature must be 128 hex characters")
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), w.SignedBytes(), sig) {
		return fmt.Errorf("witness: the target signature does not verify over the epoch list")
	}
	return nil
}

// NonceCounts maps each signed nonce to its signed arrival count.
func (w Witness) NonceCounts() map[string]uint64 {
	out := make(map[string]uint64, len(w.Epochs))
	for _, e := range w.Epochs {
		out[e.Nonce] = e.Count
	}
	return out
}

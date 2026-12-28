package translog

// Witnessing defends an append-only log against equivocation. A log holds its
// own signing key, so a dishonest operator could sign one history for user A
// and a different one for user B. A witness is an independent key that refuses
// to cosign a tree head unless it is a consistent extension of the last head it
// cosigned. Because consistency proofs cannot exist between forked histories,
// two conflicting heads cannot both carry a witness cosignature.
//
// The witness pins the log's identity on first sight: a head signed by a
// different log key is rejected as a fork, not accepted as a new log.

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
)

// Cosignature is a witness's signed statement about a tree head.
type Cosignature struct {
	TreeSize   int64  `json:"tree_size"`
	RootHash   string `json:"root_hash"`
	Timestamp  string `json:"timestamp"`   // copied from the tree head
	WitnessKey string `json:"witness_key"` // hex Ed25519 public key
	Signature  string `json:"signature"`   // hex Ed25519 over signedBytes
}

func (c Cosignature) signedBytes() []byte {
	return []byte("sift-witness/v1\n" +
		strconv.FormatInt(c.TreeSize, 10) + "\n" +
		c.RootHash + "\n" +
		c.Timestamp + "\n" +
		c.WitnessKey)
}

// VerifyCosignature checks a cosignature against the witness key it names.
func VerifyCosignature(c Cosignature) error {
	pub, err := hex.DecodeString(c.WitnessKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("translog: bad witness key in cosignature")
	}
	return VerifyCosignatureWithKey(c, ed25519.PublicKey(pub))
}

// VerifyCosignatureWithKey checks a cosignature against a pinned witness key.
func VerifyCosignatureWithKey(c Cosignature, pub ed25519.PublicKey) error {
	sig, err := hex.DecodeString(c.Signature)
	if err != nil {
		return fmt.Errorf("translog: bad cosignature encoding: %w", err)
	}
	if !ed25519.Verify(pub, c.signedBytes(), sig) {
		return fmt.Errorf("translog: cosignature does not verify")
	}
	if hex.EncodeToString(pub) != c.WitnessKey {
		return fmt.Errorf("translog: cosignature witness key does not match the pinned key")
	}
	return nil
}

// WitnessState is the last head a witness cosigned.
type WitnessState struct {
	TreeHead    TreeHead    `json:"tree_head"`
	Cosignature Cosignature `json:"cosignature"`
}

// Witness is an independent cosigning identity with persistent state.
type Witness struct {
	keyPath   string
	statePath string

	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

// OpenWitness loads (or creates) a witness key and its state under dir.
func OpenWitness(dir string) (*Witness, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	w := &Witness{
		keyPath:   filepath.Join(dir, "witness-key.pem"),
		statePath: filepath.Join(dir, "witness-state.json"),
	}
	pub, priv, err := loadOrCreateKey(w.keyPath)
	if err != nil {
		return nil, err
	}
	w.pub, w.priv = pub, priv
	return w, nil
}

// PublicKey returns the witness's Ed25519 public key.
func (w *Witness) PublicKey() ed25519.PublicKey { return w.pub }

// State returns the last cosigned head, or false when nothing is cosigned yet.
func (w *Witness) State() (WitnessState, bool, error) {
	b, err := os.ReadFile(w.statePath)
	if os.IsNotExist(err) {
		return WitnessState{}, false, nil
	}
	if err != nil {
		return WitnessState{}, false, err
	}
	var st WitnessState
	if err := json.Unmarshal(b, &st); err != nil {
		return WitnessState{}, false, fmt.Errorf("translog: corrupt witness state: %w", err)
	}
	return st, true, nil
}

// Cosign validates head against the witness's previous state using proof (the
// consistency proof between the previous size and head.TreeSize), then signs
// and persists a cosignature. It refuses rollbacks, forks at the same size, a
// changed log key, and any inconsistent history.
func (w *Witness) Cosign(head TreeHead, proof []Hash) (Cosignature, error) {
	if err := VerifyTreeHead(head); err != nil {
		return Cosignature{}, err
	}
	prev, ok, err := w.State()
	if err != nil {
		return Cosignature{}, err
	}
	if ok {
		old := prev.TreeHead
		if old.PublicKey != head.PublicKey {
			return Cosignature{}, fmt.Errorf("translog: tree head is signed by a different log key (fork)")
		}
		switch {
		case head.TreeSize < old.TreeSize:
			return Cosignature{}, fmt.Errorf("translog: tree head rolled back from %d to %d", old.TreeSize, head.TreeSize)
		case head.TreeSize == old.TreeSize:
			if head.RootHash != old.RootHash {
				return Cosignature{}, fmt.Errorf("translog: split view: two different roots at size %d", head.TreeSize)
			}
			if head.Timestamp == old.Timestamp && head.PublicKey == old.PublicKey {
				return prev.Cosignature, nil
			}
			// Same tree, freshly signed head: re-sign so the cosignature
			// covers this head's timestamp and can travel in a bundle.
		default:
			oldRoot := mustHash(old.RootHash)
			newRoot := mustHash(head.RootHash)
			if !VerifyConsistency(int(old.TreeSize), int(head.TreeSize), oldRoot, newRoot, proof) {
				return Cosignature{}, fmt.Errorf("translog: consistency proof from %d to %d does not verify", old.TreeSize, head.TreeSize)
			}
		}
	}

	c := Cosignature{
		TreeSize:   head.TreeSize,
		RootHash:   head.RootHash,
		Timestamp:  head.Timestamp,
		WitnessKey: hex.EncodeToString(w.pub),
	}
	c.Signature = hex.EncodeToString(ed25519.Sign(w.priv, c.signedBytes()))
	if err := saveWitnessState(w.statePath, WitnessState{TreeHead: head, Cosignature: c}); err != nil {
		return Cosignature{}, err
	}
	return c, nil
}

// saveWitnessState writes the state atomically (temp file + rename) so a crash
// cannot leave a half-written state that would wedge future cosigning.
func saveWitnessState(path string, st WitnessState) error {
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func mustHash(s string) Hash {
	var h Hash
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != HashSize {
		return h
	}
	copy(h[:], b)
	return h
}

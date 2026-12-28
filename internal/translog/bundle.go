package translog

// Bundles make a transparency-log inclusion proof portable. The log itself is
// local, so `verify-anchor` can only answer on the machine that holds it. A
// bundle carries everything a third party needs to check the same claim with
// no log access: the exact anchor record, the leaf's audit path, a signed tree
// head, and (optionally) a witness cosignature over that head. The artifact is
// only trusted if its digest matches the anchor AND the anchor's leaf hashes to
// the signed root.

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"time"
)

// BundleVersion identifies the bundle format.
const BundleVersion = "sift-translog-bundle/v1"

// Bundle is a self-contained proof that an artifact is in a log.
type Bundle struct {
	Version   string       `json:"version"`
	Anchor    Anchor       `json:"anchor"`
	LeafIndex int64        `json:"leaf_index"`
	AuditPath []string     `json:"audit_path"`
	TreeHead  TreeHead     `json:"tree_head"`
	Witness   *Cosignature `json:"witness_cosignature,omitempty"`
}

// Bundle builds an offline-verifiable proof for the anchor at index. head, when
// non-nil, must be a signed head for the current tree; passing the same head to
// the witness lets its cosignature be attached. cosig is attached only when it
// covers head exactly (size, root and timestamp).
func (l *Log) Bundle(index int64, head *TreeHead, cosig *Cosignature) (Bundle, error) {
	l.mu.Lock()
	n := len(l.leaves)
	// Compare in int64: int(index) on a 32-bit platform truncates a large
	// index and could pass this check, then panic on the slice below.
	if index < 0 || index >= int64(n) {
		l.mu.Unlock()
		return Bundle{}, ErrBadIndex
	}
	a, ok := ParseAnchor(l.datas[index])
	if !ok {
		l.mu.Unlock()
		return Bundle{}, fmt.Errorf("translog: entry %d is not an anchor", index)
	}
	path := inclusionPath(int(index), n, l.leaves)
	rootHash := root(l.leaves)
	if head == nil {
		h := SignTreeHead(int64(n), rootHash, l.priv, l.pub, time.Now())
		head = &h
	}
	l.mu.Unlock()

	if head.TreeSize != int64(n) || head.RootHash != hex.EncodeToString(rootHash[:]) {
		return Bundle{}, fmt.Errorf("translog: tree head does not match the current log")
	}

	b := Bundle{
		Version:   BundleVersion,
		Anchor:    a,
		LeafIndex: index,
		TreeHead:  *head,
	}
	for _, h := range path {
		b.AuditPath = append(b.AuditPath, hex.EncodeToString(h[:]))
	}
	if cosig != nil && cosig.TreeSize == head.TreeSize && cosig.RootHash == head.RootHash && cosig.Timestamp == head.Timestamp {
		c := *cosig
		b.Witness = &c
	}
	return b, nil
}

// VerifyBundle checks that b proves artifact is in a log. logKey pins the log's
// signing key (nil trusts the key the head carries); witnessKey pins the
// witness (nil trusts the key the cosignature names). With requireWitness a
// cosignature must be present, so the proof does not rely on one log key alone.
func VerifyBundle(b Bundle, artifact []byte, logKey, witnessKey ed25519.PublicKey, requireWitness bool) error {
	if b.Version != BundleVersion {
		return fmt.Errorf("translog: unsupported bundle version %q", b.Version)
	}
	if !b.Anchor.Matches(artifact) {
		return fmt.Errorf("translog: bundle anchor does not match the artifact")
	}
	if b.LeafIndex < 0 || b.TreeHead.TreeSize <= 0 || b.LeafIndex >= b.TreeHead.TreeSize {
		return fmt.Errorf("translog: bundle leaf index is outside the tree")
	}

	path, err := bundleHashesFromHex(b.AuditPath)
	if err != nil {
		return err
	}
	var rootHash Hash
	rb, err := hex.DecodeString(b.TreeHead.RootHash)
	if err != nil || len(rb) != HashSize {
		return fmt.Errorf("translog: bad root hash in tree head")
	}
	copy(rootHash[:], rb)
	if !VerifyInclusion(int(b.LeafIndex), int(b.TreeHead.TreeSize), LeafHash(b.Anchor.Marshal()), path, rootHash) {
		return fmt.Errorf("translog: inclusion proof does not verify against the signed root")
	}

	if logKey != nil {
		if err := VerifyTreeHeadWithKey(b.TreeHead, logKey); err != nil {
			return err
		}
	} else if err := VerifyTreeHead(b.TreeHead); err != nil {
		return err
	}

	if b.Witness != nil {
		c := *b.Witness
		if c.TreeSize != b.TreeHead.TreeSize || c.RootHash != b.TreeHead.RootHash || c.Timestamp != b.TreeHead.Timestamp {
			return fmt.Errorf("translog: witness cosignature does not cover this tree head")
		}
		if witnessKey != nil {
			if err := VerifyCosignatureWithKey(c, witnessKey); err != nil {
				return err
			}
		} else if err := VerifyCosignature(c); err != nil {
			return err
		}
	} else if requireWitness {
		return fmt.Errorf("translog: bundle has no witness cosignature")
	}
	return nil
}

// VerifyBundlePinned is VerifyBundle with trust-on-first-use refused: the
// log key must be pinned by the caller (a bundle whose tree head was signed
// by whatever key the head itself carries proves only self-consistency),
// and a witness cosignature, when the bundle carries one, must likewise be
// pinned. Acceptance decisions about *where* an artifact was anchored must
// use this entry point; VerifyBundle remains for integrity-only checks
// (audit P1-B, 2026-12-08).
func VerifyBundlePinned(b Bundle, artifact []byte, logKey, witnessKey ed25519.PublicKey) error {
	if logKey == nil {
		return fmt.Errorf("translog: unpinned bundle refused: no log key pinned (TOFU proves only self-consistency)")
	}
	if b.Witness != nil && witnessKey == nil {
		return fmt.Errorf("translog: bundle carries a witness cosignature but no witness key is pinned (TOFU refused)")
	}
	return VerifyBundle(b, artifact, logKey, witnessKey, false)
}

// Witnessed reports whether the bundle carries a witness cosignature.
func (b Bundle) Witnessed() bool { return b.Witness != nil }

func bundleHashesFromHex(in []string) ([]Hash, error) {
	out := make([]Hash, 0, len(in))
	for _, s := range in {
		var h Hash
		b, err := hex.DecodeString(s)
		if err != nil || len(b) != HashSize {
			return nil, fmt.Errorf("translog: malformed hash in audit path")
		}
		copy(h[:], b)
		out = append(out, h)
	}
	return out, nil
}

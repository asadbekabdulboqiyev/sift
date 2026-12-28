package translog

// Anchoring ties the transparency log to the artifacts Sift produces. An
// anchor is a canonical JSON record that commits to the exact bytes of a
// signed artifact (a certificate, an audit report, an evidence bundle) by
// SHA-256, plus what the artifact is. Once anchored, the artifact's presence
// and position in the log can be proven with an inclusion proof against a
// signed tree head, so an issuer cannot later deny having signed it or
// backdate it without breaking the log.

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"
)

// Anchor is one anchored-artifact record stored in the log.
type Anchor struct {
	Kind   string `json:"kind"`   // certificate | audit360 | attest | artifact
	ID     string `json:"id"`     // certificate id, report id, ...
	SHA256 string `json:"sha256"` // hex digest of the exact artifact bytes
	Time   string `json:"time"`   // RFC3339Nano (UTC)
}

// ArtifactDigest returns the hex SHA-256 of artifact.
func ArtifactDigest(artifact []byte) string {
	sum := sha256.Sum256(artifact)
	return hex.EncodeToString(sum[:])
}

// NewAnchor builds an anchor record for artifact.
func NewAnchor(kind, id string, artifact []byte, now time.Time) Anchor {
	if kind == "" {
		kind = "artifact"
	}
	return Anchor{
		Kind:   kind,
		ID:     id,
		SHA256: ArtifactDigest(artifact),
		Time:   now.UTC().Format(time.RFC3339Nano),
	}
}

// Marshal returns the canonical record stored in the log.
func (a Anchor) Marshal() []byte {
	b, _ := json.Marshal(a)
	return b
}

// ParseAnchor decodes a log entry as an anchor. It reports false for any entry
// that is not an anchor record (ordinary evidence entries stay opaque).
func ParseAnchor(data []byte) (Anchor, bool) {
	var a Anchor
	if err := json.Unmarshal(data, &a); err != nil {
		return Anchor{}, false
	}
	if a.SHA256 == "" || len(a.SHA256) != sha256.Size*2 {
		return Anchor{}, false
	}
	return a, true
}

// Matches reports whether the anchor commits to artifact.
func (a Anchor) Matches(artifact []byte) bool {
	return a.SHA256 == ArtifactDigest(artifact)
}

// IndexedAnchor is an anchor with its leaf index in the log.
type IndexedAnchor struct {
	Index  int64  `json:"index"`
	Anchor Anchor `json:"anchor"`
}

// AnchorStatus is the result of checking whether an artifact is logged.
type AnchorStatus struct {
	Anchored bool     `json:"anchored"`
	Index    int64    `json:"index"`
	Anchor   Anchor   `json:"anchor"`
	Proof    Proof    `json:"proof"`
	TreeHead TreeHead `json:"tree_head"`
	Verified bool     `json:"verified"`
}

// Anchor appends an anchor record for artifact and returns its leaf index.
func (l *Log) Anchor(kind, id string, artifact []byte) (int64, Anchor, error) {
	a := NewAnchor(kind, id, artifact, time.Now())
	idx, err := l.Append(a.Marshal())
	if err != nil {
		return 0, Anchor{}, err
	}
	return idx, a, nil
}

// Anchors returns every anchor in the log, oldest first.
func (l *Log) Anchors() []IndexedAnchor {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []IndexedAnchor
	for i, d := range l.datas {
		if a, ok := ParseAnchor(d); ok {
			out = append(out, IndexedAnchor{Index: int64(i), Anchor: a})
		}
	}
	return out
}

// FindAnchors returns the leaf indices anchoring the given digest.
func (l *Log) FindAnchors(digest string) []int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []int64
	for i, d := range l.datas {
		if a, ok := ParseAnchor(d); ok && a.SHA256 == digest {
			out = append(out, int64(i))
		}
	}
	return out
}

// VerifyAnchor looks for the newest anchor of artifact, builds an inclusion
// proof for it and verifies that proof against a freshly signed tree head.
// When pub is non-nil the tree head signature is also checked against that
// pinned key, so a caller who knows the log's key cannot be fooled by a log
// that swapped its own key. An unanchored artifact returns Anchored=false
// with no error.
func (l *Log) VerifyAnchor(artifact []byte, pub ed25519.PublicKey) (AnchorStatus, error) {
	digest := ArtifactDigest(artifact)

	l.mu.Lock()
	idx := -1
	var a Anchor
	for i := len(l.datas) - 1; i >= 0; i-- {
		if x, ok := ParseAnchor(l.datas[i]); ok && x.SHA256 == digest {
			idx, a = i, x
			break
		}
	}
	if idx < 0 {
		l.mu.Unlock()
		return AnchorStatus{}, nil
	}
	n := len(l.leaves)
	path := inclusionPath(idx, n, l.leaves)
	rootHash := root(l.leaves)
	leaf := l.leaves[idx]
	head := SignTreeHead(int64(n), rootHash, l.priv, l.pub, time.Now())
	l.mu.Unlock()

	p := Proof{
		LeafIndex: idx,
		TreeSize:  n,
		LeafHash:  hex.EncodeToString(leaf[:]),
		RootHash:  hex.EncodeToString(rootHash[:]),
	}
	for _, h := range path {
		p.AuditPath = append(p.AuditPath, hex.EncodeToString(h[:]))
	}

	st := AnchorStatus{
		Anchored: true,
		Index:    int64(idx),
		Anchor:   a,
		Proof:    p,
		TreeHead: head,
		Verified: VerifyInclusion(idx, n, leaf, path, rootHash),
	}
	if pub != nil {
		if err := VerifyTreeHeadWithKey(head, pub); err != nil {
			st.Verified = false
			return st, fmt.Errorf("translog: tree head signature: %w", err)
		}
	}
	return st, nil
}

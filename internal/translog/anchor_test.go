package translog

import (
	"crypto/ed25519"
	"encoding/hex"
	"testing"
	"time"
)

func TestArtifactDigestStable(t *testing.T) {
	a := ArtifactDigest([]byte("hello"))
	b := ArtifactDigest([]byte("hello"))
	if a != b || len(a) != 64 {
		t.Fatalf("digest = %q / %q", a, b)
	}
	if a == ArtifactDigest([]byte("hellO")) {
		t.Fatal("digest collided for different bytes")
	}
}

func TestAnchorParseRoundTrip(t *testing.T) {
	a := NewAnchor("certificate", "cert-1", []byte(`{"x":1}`), time.Unix(100, 0))
	got, ok := ParseAnchor(a.Marshal())
	if !ok {
		t.Fatal("anchored record did not parse")
	}
	if got != a {
		t.Fatalf("round trip = %+v, want %+v", got, a)
	}
	if _, ok := ParseAnchor([]byte("not json")); ok {
		t.Fatal("junk parsed as an anchor")
	}
	if _, ok := ParseAnchor([]byte(`{"kind":"x"}`)); ok {
		t.Fatal("record without a digest parsed as an anchor")
	}
}

func TestLogAnchorAndVerify(t *testing.T) {
	dir := t.TempDir()
	l := mustOpen(t, dir)
	// Ordinary evidence first, so the anchor's index is not 0.
	if _, err := l.Append([]byte("plain evidence")); err != nil {
		t.Fatal(err)
	}
	artifact := []byte(`{"certificate":"signed","id":"abc"}`)
	idx, a, err := l.Anchor("certificate", "abc", artifact)
	if err != nil {
		t.Fatalf("anchor: %v", err)
	}
	if idx != 1 {
		t.Fatalf("anchor index = %d, want 1", idx)
	}
	if !a.Matches(artifact) {
		t.Fatal("anchor does not match its artifact")
	}

	st, err := l.VerifyAnchor(artifact, l.PublicKey())
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if !st.Anchored || !st.Verified {
		t.Fatalf("status = %+v", st)
	}
	if st.Index != idx || st.TreeHead.TreeSize != 2 {
		t.Fatalf("index=%d size=%d", st.Index, st.TreeHead.TreeSize)
	}

	// Not anchored: different bytes.
	other, err := l.VerifyAnchor([]byte("different"), l.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if other.Anchored {
		t.Fatal("unrelated artifact reported as anchored")
	}

	// Wrong pinned key: the proof may be valid but the head is not trusted.
	wrong, _, _ := ed25519.GenerateKey(nil)
	st, err = l.VerifyAnchor(artifact, wrong)
	if err == nil {
		t.Fatal("tree head verified against the wrong key")
	}
	if st.Verified {
		t.Fatal("status marked verified with the wrong key")
	}
}

func TestLogAnchorPersists(t *testing.T) {
	dir := t.TempDir()
	l := mustOpen(t, dir)
	artifact := []byte("persisted artifact")
	if _, _, err := l.Anchor("artifact", "p1", artifact); err != nil {
		t.Fatal(err)
	}

	l2 := mustOpen(t, dir)
	anchors := l2.Anchors()
	if len(anchors) != 1 {
		t.Fatalf("anchors = %d, want 1", len(anchors))
	}
	if anchors[0].Anchor.ID != "p1" || anchors[0].Index != 0 {
		t.Fatalf("anchor = %+v", anchors[0])
	}
	if got := l2.FindAnchors(ArtifactDigest(artifact)); len(got) != 1 || got[0] != 0 {
		t.Fatalf("find = %v", got)
	}
	st, err := l2.VerifyAnchor(artifact, l2.PublicKey())
	if err != nil || !st.Verified {
		t.Fatalf("verify after reopen: %+v err=%v", st, err)
	}
}

func TestLogMultipleAnchorsNewestWins(t *testing.T) {
	l := mustOpen(t, t.TempDir())
	artifact := []byte("same artifact")
	if _, _, err := l.Anchor("certificate", "first", artifact); err != nil {
		t.Fatal(err)
	}
	idx, _, err := l.Anchor("audit360", "second", artifact)
	if err != nil {
		t.Fatal(err)
	}
	st, err := l.VerifyAnchor(artifact, nil)
	if err != nil {
		t.Fatal(err)
	}
	if st.Index != idx || st.Anchor.ID != "second" {
		t.Fatalf("newest anchor = %+v (index %d)", st.Anchor, st.Index)
	}
	if got := l.FindAnchors(ArtifactDigest(artifact)); len(got) != 2 {
		t.Fatalf("find = %v, want both indices", got)
	}
	if anchors := l.Anchors(); len(anchors) != 2 || anchors[0].Anchor.ID != "first" {
		t.Fatalf("anchors = %+v", anchors)
	}
}

func TestAnchorLeafHashIsProofLeaf(t *testing.T) {
	l := mustOpen(t, t.TempDir())
	artifact := []byte("leaf binding")
	idx, a, err := l.Anchor("artifact", "x", artifact)
	if err != nil {
		t.Fatal(err)
	}
	st, err := l.VerifyAnchor(artifact, nil)
	if err != nil {
		t.Fatal(err)
	}
	if st.Proof.LeafIndex != int(idx) {
		t.Fatalf("proof index = %d, want %d", st.Proof.LeafIndex, idx)
	}
	want := LeafHash(a.Marshal())
	if st.Proof.LeafHash != hex.EncodeToString(want[:]) {
		t.Fatal("proof leaf hash is not the anchor record's leaf")
	}
}

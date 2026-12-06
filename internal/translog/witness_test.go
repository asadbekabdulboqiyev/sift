package translog

import (
	"encoding/hex"
	"testing"
	"time"
)

func decodeProof(t *testing.T, in []string) []Hash {
	t.Helper()
	out := make([]Hash, 0, len(in))
	for _, s := range in {
		var h Hash
		b, err := hex.DecodeString(s)
		if err != nil || len(b) != HashSize {
			t.Fatalf("bad proof hash %q", s)
		}
		copy(h[:], b)
		out = append(out, h)
	}
	return out
}

func consistencyHashes(t *testing.T, l *Log, oldSize int64) []Hash {
	t.Helper()
	c, err := l.ConsistencyProof(oldSize)
	if err != nil {
		t.Fatalf("consistency proof: %v", err)
	}
	return decodeProof(t, c.Proof)
}

func TestWitnessCosignFlow(t *testing.T) {
	l := mustOpen(t, t.TempDir())
	w, err := OpenWitness(t.TempDir())
	if err != nil {
		t.Fatalf("open witness: %v", err)
	}

	// First sight: no state, no proof needed.
	head := l.TreeHead()
	c, err := w.Cosign(head, nil)
	if err != nil {
		t.Fatalf("first cosign: %v", err)
	}
	if err := VerifyCosignature(c); err != nil {
		t.Fatalf("cosignature does not verify: %v", err)
	}
	if err := VerifyCosignatureWithKey(c, w.PublicKey()); err != nil {
		t.Fatalf("pinned verify: %v", err)
	}

	// Grow the log and cosign the new head with a consistency proof.
	for _, d := range []string{"a", "b", "c"} {
		if _, err := l.Append([]byte(d)); err != nil {
			t.Fatal(err)
		}
	}
	head2 := l.TreeHead()
	c2, err := w.Cosign(head2, consistencyHashes(t, l, head.TreeSize))
	if err != nil {
		t.Fatalf("cosign growth: %v", err)
	}
	if c2.TreeSize != 3 || c2.RootHash != head2.RootHash {
		t.Fatalf("cosignature = %+v", c2)
	}

	// Same head again is idempotent.
	c3, err := w.Cosign(head2, nil)
	if err != nil {
		t.Fatalf("re-cosign: %v", err)
	}
	if c3.Signature != c2.Signature {
		t.Fatal("re-cosigning the same head changed the signature")
	}
}

func TestWitnessRefusesFork(t *testing.T) {
	l := mustOpen(t, t.TempDir())
	w, err := OpenWitness(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Append([]byte("one")); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Cosign(l.TreeHead(), nil); err != nil {
		t.Fatal(err)
	}

	// A second, equally-sized history signed by the SAME log key.
	forkRoot := Hash{0xaa}
	forkHead := SignTreeHead(l.Size(), forkRoot, l.priv, l.pub, time.Now())
	if _, err := w.Cosign(forkHead, nil); err == nil {
		t.Fatal("witness cosigned a split view at the same size")
	}

	// A different log key is a fork too, even with a larger size.
	other := mustOpen(t, t.TempDir())
	for _, d := range []string{"x", "y"} {
		if _, err := other.Append([]byte(d)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := w.Cosign(other.TreeHead(), nil); err == nil {
		t.Fatal("witness accepted a head from a different log key")
	}
}

func TestWitnessRefusesRollbackAndBadProof(t *testing.T) {
	l := mustOpen(t, t.TempDir())
	w, err := OpenWitness(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"1", "2", "3"} {
		if _, err := l.Append([]byte(d)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := w.Cosign(l.TreeHead(), nil); err != nil {
		t.Fatal(err)
	}

	// Rollback to a smaller, honestly signed head.
	small := SignTreeHead(1, root(l.leaves[:1]), l.priv, l.pub, time.Now())
	if _, err := w.Cosign(small, nil); err == nil {
		t.Fatal("witness cosigned a rollback")
	}

	// Growth without a valid consistency proof.
	if _, err := l.Append([]byte("4")); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Cosign(l.TreeHead(), nil); err == nil {
		t.Fatal("witness cosigned growth without a consistency proof")
	}
	// With the right proof it succeeds.
	if _, err := w.Cosign(l.TreeHead(), consistencyHashes(t, l, 3)); err != nil {
		t.Fatalf("cosign with proof: %v", err)
	}
}

func TestWitnessStatePersists(t *testing.T) {
	dir := t.TempDir()
	l := mustOpen(t, t.TempDir())
	w, err := OpenWitness(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Append([]byte("persisted")); err != nil {
		t.Fatal(err)
	}
	c, err := w.Cosign(l.TreeHead(), nil)
	if err != nil {
		t.Fatal(err)
	}

	w2, err := OpenWitness(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, ok, err := w2.State()
	if err != nil || !ok {
		t.Fatalf("state ok=%v err=%v", ok, err)
	}
	if st.Cosignature.Signature != c.Signature || st.TreeHead.TreeSize != 1 {
		t.Fatalf("state = %+v", st)
	}
	// A forked head is still refused after reopening.
	fork := SignTreeHead(1, Hash{0xbb}, l.priv, l.pub, time.Now())
	if _, err := w2.Cosign(fork, nil); err == nil {
		t.Fatal("reopened witness accepted a fork")
	}
}

func TestCosignatureTamper(t *testing.T) {
	l := mustOpen(t, t.TempDir())
	w, err := OpenWitness(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	c, err := w.Cosign(l.TreeHead(), nil)
	if err != nil {
		t.Fatal(err)
	}
	c.RootHash = "00"
	if err := VerifyCosignature(c); err == nil {
		t.Fatal("tampered cosignature verified")
	}
}

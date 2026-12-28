package translog

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func mustOpen(t *testing.T, dir string) *Log {
	t.Helper()
	l, err := Open(dir)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	return l
}

func TestLogAppendAndPersist(t *testing.T) {
	dir := t.TempDir()
	l := mustOpen(t, dir)
	if l.Size() != 0 {
		t.Fatalf("fresh log size = %d", l.Size())
	}
	sth := l.TreeHead()
	empty := EmptyRoot()
	if sth.TreeSize != 0 || sth.RootHash != hex.EncodeToString(empty[:]) {
		t.Fatalf("empty tree head = %+v", sth)
	}
	if err := VerifyTreeHead(sth); err != nil {
		t.Fatalf("empty head does not verify: %v", err)
	}

	for _, d := range []string{"alpha", "beta", "gamma"} {
		if _, err := l.Append([]byte(d)); err != nil {
			t.Fatalf("append %q: %v", d, err)
		}
	}
	if l.Size() != 3 {
		t.Fatalf("size = %d, want 3", l.Size())
	}
	rootBefore := l.Root()
	headBefore := l.TreeHead()

	// Reopen: the log must replay to the same size and root.
	l2 := mustOpen(t, dir)
	if l2.Size() != 3 {
		t.Fatalf("reopened size = %d", l2.Size())
	}
	if l2.Root() != rootBefore {
		t.Fatalf("reopened root changed")
	}
	if got := l2.TreeHead(); got.TreeSize != headBefore.TreeSize || got.RootHash != headBefore.RootHash {
		t.Fatalf("reopened head differs")
	}
}

func TestLogProofs(t *testing.T) {
	l := mustOpen(t, t.TempDir())
	for i := 0; i < 7; i++ {
		if _, err := l.Append([]byte{byte('a' + i)}); err != nil {
			t.Fatal(err)
		}
	}
	r := l.Root()
	for i := int64(0); i < 7; i++ {
		p, err := l.InclusionProof(i)
		if err != nil {
			t.Fatalf("proof %d: %v", i, err)
		}
		var leaf Hash
		b, _ := hex.DecodeString(p.LeafHash)
		copy(leaf[:], b)
		var proof []Hash
		for _, s := range p.AuditPath {
			var h Hash
			hb, _ := hex.DecodeString(s)
			copy(h[:], hb)
			proof = append(proof, h)
		}
		if !VerifyInclusion(int(i), p.TreeSize, leaf, proof, r) {
			t.Fatalf("inclusion %d does not verify", i)
		}
	}

	for _, oldSize := range []int64{0, 1, 3, 6, 7} {
		c, err := l.ConsistencyProof(oldSize)
		if err != nil {
			t.Fatalf("consistency %d: %v", oldSize, err)
		}
		var fr, sr Hash
		fb, _ := hex.DecodeString(c.FirstRoot)
		copy(fr[:], fb)
		sb, _ := hex.DecodeString(c.SecondRoot)
		copy(sr[:], sb)
		var proof []Hash
		for _, s := range c.Proof {
			var h Hash
			hb, _ := hex.DecodeString(s)
			copy(h[:], hb)
			proof = append(proof, h)
		}
		if !VerifyConsistency(c.FirstSize, c.SecondSize, fr, sr, proof) {
			t.Fatalf("consistency %d->%d does not verify", oldSize, c.SecondSize)
		}
	}

	if _, err := l.InclusionProof(7); err == nil {
		t.Fatal("proof for out-of-range index should fail")
	}
	if _, err := l.ConsistencyProof(8); err == nil {
		t.Fatal("consistency for size > log should fail")
	}
}

func TestTreeHeadSignatureTamper(t *testing.T) {
	l := mustOpen(t, t.TempDir())
	if _, err := l.Append([]byte("x")); err != nil {
		t.Fatal(err)
	}
	h := l.TreeHead()
	if err := VerifyTreeHead(h); err != nil {
		t.Fatalf("fresh head: %v", err)
	}

	// Change the root: the signature no longer covers the bytes.
	er := EmptyRoot()
	h.RootHash = hex.EncodeToString(er[:])
	if err := VerifyTreeHead(h); err == nil {
		t.Fatal("tampered head verified")
	}

	// Pin the wrong key.
	otherPub, _, _ := ed25519.GenerateKey(nil)
	if err := VerifyTreeHeadWithKey(l.TreeHead(), otherPub); err == nil {
		t.Fatal("head verified against the wrong pinned key")
	}
	if err := VerifyTreeHeadWithKey(l.TreeHead(), l.PublicKey()); err != nil {
		t.Fatalf("head did not verify against its own key: %v", err)
	}
}

func TestLogDetectsTampering(t *testing.T) {
	dir := t.TempDir()
	l := mustOpen(t, dir)
	for _, d := range []string{"one", "two", "three"} {
		if _, err := l.Append([]byte(d)); err != nil {
			t.Fatal(err)
		}
	}

	path := filepath.Join(dir, "translog.jsonl")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// Rewrite the first entry's data payload while keeping the metadata.
	lines := bytesSplitLines(raw)
	var e entry
	if err := json.Unmarshal(lines[0], &e); err != nil {
		t.Fatal(err)
	}
	e.Data = "QUJD" // different base64 payload
	mod, _ := json.Marshal(e)
	newRaw := append(append(mod, '\n'), joinWithNewline(lines[1:])...)
	if err := os.WriteFile(path, newRaw, 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := Open(dir); err == nil {
		t.Fatal("a tampered log opened without error")
	}
}

func TestLogConcurrentAppend(t *testing.T) {
	l := mustOpen(t, t.TempDir())
	const workers, perWorker = 16, 8
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				if _, err := l.Append([]byte{byte(w), byte(i)}); err != nil {
					t.Errorf("append: %v", err)
				}
			}
		}(w)
	}
	wg.Wait()
	if got, want := l.Size(), int64(workers*perWorker); got != want {
		t.Fatalf("size = %d, want %d (lost updates)", got, want)
	}
	// The tree must still verify all inclusions after concurrent writes.
	r := l.Root()
	for i := int64(0); i < l.Size(); i++ {
		p, err := l.InclusionProof(i)
		if err != nil {
			t.Fatal(err)
		}
		var leaf Hash
		b, _ := hex.DecodeString(p.LeafHash)
		copy(leaf[:], b)
		var proof []Hash
		for _, s := range p.AuditPath {
			var h Hash
			hb, _ := hex.DecodeString(s)
			copy(h[:], hb)
			proof = append(proof, h)
		}
		if !VerifyInclusion(int(i), p.TreeSize, leaf, proof, r) {
			t.Fatalf("inclusion %d fails after concurrency", i)
		}
	}
}

// TestTwoInstancesAppendSafely models the CLI and the dashboard writing to the
// same log at once: two independently opened Log values (separate in-memory
// state, separate file descriptors) must serialize on the file lock instead of
// forking the hash chain.
func TestTwoInstancesAppendSafely(t *testing.T) {
	dir := t.TempDir()
	a := mustOpen(t, dir)
	b := mustOpen(t, dir)

	const perWriter = 25
	var wg sync.WaitGroup
	appendAll := func(l *Log, tag byte) {
		defer wg.Done()
		for i := 0; i < perWriter; i++ {
			if _, err := l.Append([]byte{tag, byte(i)}); err != nil {
				t.Errorf("append: %v", err)
			}
		}
	}
	wg.Add(2)
	go appendAll(a, 'a')
	go appendAll(b, 'b')
	wg.Wait()

	// Reopen from disk: the chain must be intact and hold every entry.
	c := mustOpen(t, dir)
	if got, want := c.Size(), int64(2*perWriter); got != want {
		t.Fatalf("size = %d, want %d (lost or forked entries)", got, want)
	}
	r := c.Root()
	for i := int64(0); i < c.Size(); i++ {
		p, err := c.InclusionProof(i)
		if err != nil {
			t.Fatal(err)
		}
		var leaf Hash
		lb, _ := hex.DecodeString(p.LeafHash)
		copy(leaf[:], lb)
		var proof []Hash
		for _, s := range p.AuditPath {
			var h Hash
			hb, _ := hex.DecodeString(s)
			copy(h[:], hb)
			proof = append(proof, h)
		}
		if !VerifyInclusion(int(i), p.TreeSize, leaf, proof, r) {
			t.Fatalf("inclusion %d fails after two-writer append", i)
		}
	}
}

// TestRecoverPartialTail proves a crash that left half a line does not wedge
// the log: the next open truncates it and appends continue cleanly.
func TestRecoverPartialTail(t *testing.T) {
	dir := t.TempDir()
	l := mustOpen(t, dir)
	if _, err := l.Append([]byte("complete")); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "translog.jsonl")
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"index":1,"data":"half`); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	l2 := mustOpen(t, dir)
	if l2.Size() != 1 {
		t.Fatalf("size after recovery = %d, want 1", l2.Size())
	}
	if _, err := l2.Append([]byte("after")); err != nil {
		t.Fatalf("append after recovery: %v", err)
	}
	l3 := mustOpen(t, dir)
	if l3.Size() != 2 {
		t.Fatalf("final size = %d, want 2", l3.Size())
	}
}

func bytesSplitLines(b []byte) [][]byte {
	var out [][]byte
	start := 0
	for i := 0; i < len(b); i++ {
		if b[i] == '\n' {
			out = append(out, b[start:i])
			start = i + 1
		}
	}
	if start < len(b) {
		out = append(out, b[start:])
	}
	return out
}

func joinWithNewline(lines [][]byte) []byte {
	var out []byte
	for _, l := range lines {
		out = append(out, l...)
		out = append(out, '\n')
	}
	return out
}

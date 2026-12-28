package translog

import (
	"strings"
	"testing"
)

// TestVerifyBundlePinnedRefusesTOFU pins audit P1-B: a self-signed tree
// head (no pinned log key) verifies under VerifyBundle but must be refused
// by VerifyBundlePinned, which is the entry point for trust decisions.
func TestVerifyBundlePinnedRefusesTOFU(t *testing.T) {
	l := mustOpen(t, t.TempDir())
	artifact := []byte("pinned bundle payload")
	idx, _, err := l.Anchor("certificate", "c1", artifact)
	if err != nil {
		t.Fatal(err)
	}
	b, err := l.Bundle(idx, nil, nil)
	if err != nil {
		t.Fatalf("Bundle: %v", err)
	}

	// Integrity-only path still works (unchanged contract).
	if err := VerifyBundle(b, artifact, nil, nil, false); err != nil {
		t.Fatalf("VerifyBundle (TOFU, integrity-only): %v", err)
	}
	// Trust path refuses TOFU.
	err = VerifyBundlePinned(b, artifact, nil, nil)
	if err == nil {
		t.Fatal("VerifyBundlePinned accepted an unpinned log key; want TOFU refusal")
	}
	if !strings.Contains(err.Error(), "TOFU") {
		t.Fatalf("error = %v, want TOFU refusal naming the reason", err)
	}
	// Pinned happy path.
	if err := VerifyBundlePinned(b, artifact, l.PublicKey(), nil); err != nil {
		t.Fatalf("VerifyBundlePinned with pinned log key: %v", err)
	}
	// Wrong pinned key refused.
	other := mustOpen(t, t.TempDir())
	if err := VerifyBundlePinned(b, artifact, other.PublicKey(), nil); err == nil {
		t.Fatal("VerifyBundlePinned accepted a wrong log key")
	}
}

// TestVerifyBundlePinnedRequiresPinnedWitness: when the bundle carries a
// witness cosignature, pinned verification requires the witness key too.
func TestVerifyBundlePinnedRequiresPinnedWitness(t *testing.T) {
	l := mustOpen(t, t.TempDir())
	w, err := OpenWitness(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	artifact := []byte("witnessed payload")
	idx, _, err := l.Anchor("audit360", "r1", artifact)
	if err != nil {
		t.Fatal(err)
	}
	head := l.TreeHead()
	cosig, err := w.Cosign(head, nil)
	if err != nil {
		t.Fatalf("Cosign: %v", err)
	}
	b, err := l.Bundle(idx, &head, &cosig)
	if err != nil {
		t.Fatalf("Bundle: %v", err)
	}
	if !b.Witnessed() {
		t.Fatal("expected witness cosignature attached")
	}
	if err := VerifyBundlePinned(b, artifact, l.PublicKey(), nil); err == nil {
		t.Fatal("VerifyBundlePinned accepted unpinned witness; want refusal")
	}
	if err := VerifyBundlePinned(b, artifact, l.PublicKey(), w.PublicKey()); err != nil {
		t.Fatalf("VerifyBundlePinned fully pinned: %v", err)
	}
}

package translog

import (
	"crypto/ed25519"
	"testing"
)

func TestBundleRoundTrip(t *testing.T) {
	l := mustOpen(t, t.TempDir())
	artifact := []byte(`canonical certificate payload`)
	if _, err := l.Append([]byte("noise")); err != nil {
		t.Fatal(err)
	}
	idx, _, err := l.Anchor("certificate", "c1", artifact)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := l.Anchor("certificate", "c2", []byte("other")); err != nil {
		t.Fatal(err)
	}

	b, err := l.Bundle(idx, nil, nil)
	if err != nil {
		t.Fatalf("Bundle: %v", err)
	}
	if b.Version != BundleVersion || b.LeafIndex != idx || b.Anchor.ID != "c1" {
		t.Fatalf("bundle = %+v", b)
	}
	if err := VerifyBundle(b, artifact, l.PublicKey(), nil, false); err != nil {
		t.Fatalf("VerifyBundle: %v", err)
	}

	// Without the log key it still verifies against the head's own key.
	if err := VerifyBundle(b, artifact, nil, nil, false); err != nil {
		t.Fatalf("self-signed verify: %v", err)
	}

	// A different artifact must not match the anchor.
	if err := VerifyBundle(b, []byte("different"), l.PublicKey(), nil, false); err == nil {
		t.Fatal("bundle verified for a different artifact")
	}

	// Any flipped byte of the audit path breaks the inclusion proof.
	tampered := b
	tampered.AuditPath = append([]string(nil), b.AuditPath...)
	if len(tampered.AuditPath) == 0 {
		t.Fatal("expected a non-empty audit path")
	}
	tampered.AuditPath[0] = flipHex(tampered.AuditPath[0])
	if err := VerifyBundle(tampered, artifact, l.PublicKey(), nil, false); err == nil {
		t.Fatal("tampered audit path verified")
	}

	// A tampered root invalidates both the proof and the head signature.
	badRoot := b
	badRoot.TreeHead.RootHash = flipHex(b.TreeHead.RootHash)
	if err := VerifyBundle(badRoot, artifact, l.PublicKey(), nil, false); err == nil {
		t.Fatal("tampered root verified")
	}

	// Unknown versions and out-of-tree indices are refused.
	badVersion := b
	badVersion.Version = "v0"
	if err := VerifyBundle(badVersion, artifact, l.PublicKey(), nil, false); err == nil {
		t.Fatal("unknown version verified")
	}
}

func TestBundleWithWitness(t *testing.T) {
	l := mustOpen(t, t.TempDir())
	w, err := OpenWitness(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	artifact := []byte("anchored payload")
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
		t.Fatal("witness cosignature was not attached")
	}
	if err := VerifyBundle(b, artifact, l.PublicKey(), w.PublicKey(), true); err != nil {
		t.Fatalf("VerifyBundle: %v", err)
	}

	// Requiring a witness fails when the bundle has none.
	plain, err := l.Bundle(idx, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyBundle(plain, artifact, l.PublicKey(), nil, true); err == nil {
		t.Fatal("required witness accepted a bundle without one")
	}

	// A cosignature for another (genuinely signed) head is refused.
	if _, err := l.Append([]byte("grow")); err != nil {
		t.Fatal(err)
	}
	otherHead := l.TreeHead()
	other, err := w.Cosign(otherHead, consistencyHashes(t, l, head.TreeSize))
	if err != nil {
		t.Fatalf("Cosign other: %v", err)
	}
	mismatch := b
	mismatch.Witness = &other
	if err := VerifyBundle(mismatch, artifact, l.PublicKey(), w.PublicKey(), true); err == nil {
		t.Fatal("cosignature for a different head verified")
	}

	// A pinned witness key that is not the signer is refused.
	wrongWitness := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	if err := VerifyBundle(b, artifact, l.PublicKey(), wrongWitness, true); err == nil {
		t.Fatal("wrong pinned witness key verified")
	}
}

func TestBundleRejectsNonAnchor(t *testing.T) {
	l := mustOpen(t, t.TempDir())
	idx, err := l.Append([]byte("ordinary entry"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Bundle(idx, nil, nil); err == nil {
		t.Fatal("bundled a non-anchor entry")
	}
	if _, err := l.Bundle(99, nil, nil); err == nil {
		t.Fatal("bundled an out-of-range index")
	}
}

func flipHex(s string) string {
	b := []byte(s)
	if b[0] == '0' {
		b[0] = '1'
	} else {
		b[0] = '0'
	}
	return string(b)
}

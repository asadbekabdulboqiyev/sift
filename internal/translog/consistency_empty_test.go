package translog

import "testing"

// TestVerifyConsistencyEmptyFirstIsTrivial pins the documented semantics
// (audit P2-E): an empty first tree is trivially a prefix of any tree, so
// VerifyConsistency(0, n) accepts exactly an empty proof and binds
// nothing about secondRoot. Callers must not present this as evidence of
// log extension — it is the vacuous base case, now pinned so a future
// "hardening" that silently changed it would be a deliberate decision.
func TestVerifyConsistencyEmptyFirstIsTrivial(t *testing.T) {
	l := mustOpen(t, t.TempDir())
	if _, err := l.Append([]byte("entry")); err != nil {
		t.Fatal(err)
	}
	head := l.TreeHead()
	rootHash := hashFromHex(t, head.RootHash)

	if !VerifyConsistency(0, 1, EmptyRoot(), rootHash, nil) {
		t.Fatal("empty-first consistency with empty proof should be trivially true")
	}
	if VerifyConsistency(0, 1, EmptyRoot(), rootHash, []Hash{rootHash}) {
		t.Fatal("empty-first consistency accepted a non-empty proof; want strict empty")
	}
	if VerifyConsistency(0, 0, EmptyRoot(), EmptyRoot(), nil) != true {
		t.Fatal("empty-to-empty consistency should be trivially true")
	}
}

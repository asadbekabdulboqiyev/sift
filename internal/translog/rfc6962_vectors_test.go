package translog

// rfc6962_vectors_test.go — external test vectors for the RFC 6962 Merkle
// construction (audit P2-F). Expected values were computed with an
// INDEPENDENT implementation (python3 hashlib, formulas per RFC 6962
// §2.1: leaf = SHA256(0x00||data), node = SHA256(0x01||L||R), split at
// largest power of two < n) — not by running this package. If a future
// refactor changes the hashing domain separation or split rule, these
// pins fail even though self-consistent round-trip tests still pass.

import (
	"encoding/hex"
	"testing"
)

func hashFromHex(t *testing.T, s string) Hash {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != HashSize {
		t.Fatalf("bad test hash %q: %v", s, err)
	}
	var h Hash
	copy(h[:], b)
	return h
}

func TestRFC6962LeafHashVectors(t *testing.T) {
	cases := []struct {
		data string
		want string
	}{
		{"", "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"},
		{"a", "022a6979e6dab7aa5ae4c3e5e45f7e977112a7e63593820dbec1ec738a24f93c"},
		{"hello", "8a2a5c9b768827de5a9552c38a044c66959c68f6d2f21b5260af54d2f87db827"},
		{"world", "aea3cbb336f4d494d8b5a157aedfc480a45a6de7c0968e085433b214f9b41ef7"},
		{"!", "1321e1ca91757e8c23c934ff4047d69657e9caeed9ce5a29e5fcf94e7e648ca6"},
	}
	for _, c := range cases {
		got := LeafHash([]byte(c.data))
		if hex.EncodeToString(got[:]) != c.want {
			t.Errorf("LeafHash(%q) = %x, want %s (RFC6962 independent vector)", c.data, got, c.want)
		}
	}
}

func TestRFC6962MerkleRootVectors(t *testing.T) {
	leaves := [][]byte{[]byte(""), []byte("a"), []byte("hello"), []byte("world"), []byte("!")}
	wantRoots := map[int]string{
		1: "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
		2: "688dc6244b041199e7ab4990df6340ce3dc14caa5cd5a0e1131addaa1209e1a6",
		3: "7ce1b0ef0892b452c9c43cdbcb98cc68c560c56423994961fb1c59260f073f69",
		4: "98dbda92f94bf28081f60fa4afea03be8d0ad508ac842828c5d3eaef52a4b967",
		5: "d8ffe4df2c01429dd36feba72d831c87a19cab2511adf18ab85c84d8fc89199c",
	}
	hashes := make([]Hash, len(leaves))
	for i, d := range leaves {
		hashes[i] = LeafHash(d)
	}
	for n, want := range wantRoots {
		got := root(hashes[:n])
		if hex.EncodeToString(got[:]) != want {
			t.Errorf("MTH(n=%d) = %x, want %s (RFC6962 independent vector)", n, got, want)
		}
	}
	// Empty tree root is SHA-256("").
	if got := root(nil); got != EmptyRoot() {
		t.Errorf("empty root = %x, want EmptyRoot %x", got, EmptyRoot())
	}
}

func TestRFC6962InclusionPathVector(t *testing.T) {
	leaves := [][]byte{[]byte(""), []byte("a"), []byte("hello"), []byte("world"), []byte("!")}
	hashes := make([]Hash, len(leaves))
	for i, d := range leaves {
		hashes[i] = LeafHash(d)
	}
	// Independent (python) audit path for index 2 in a 5-leaf tree.
	wantPath := []string{
		"aea3cbb336f4d494d8b5a157aedfc480a45a6de7c0968e085433b214f9b41ef7", // leaf(world)
		"688dc6244b041199e7ab4990df6340ce3dc14caa5cd5a0e1131addaa1209e1a6", // MTH(first 2)
		"1321e1ca91757e8c23c934ff4047d69657e9caeed9ce5a29e5fcf94e7e648ca6", // leaf(!)
	}
	gotPath := inclusionPath(2, 5, hashes)
	if len(gotPath) != len(wantPath) {
		t.Fatalf("path len = %d, want %d", len(gotPath), len(wantPath))
	}
	for i, w := range wantPath {
		if hex.EncodeToString(gotPath[i][:]) != w {
			t.Errorf("path[%d] = %x, want %s", i, gotPath[i], w)
		}
	}
	root5 := hashFromHex(t, "d8ffe4df2c01429dd36feba72d831c87a19cab2511adf18ab85c84d8fc89199c")
	if !VerifyInclusion(2, 5, hashes[2], gotPath, root5) {
		t.Fatal("VerifyInclusion rejected the RFC6962 vector path/root")
	}
	// Negative control: same proof against a different leaf must fail.
	if VerifyInclusion(2, 5, hashes[1], gotPath, root5) {
		t.Fatal("VerifyInclusion accepted vector proof for the wrong leaf")
	}
}

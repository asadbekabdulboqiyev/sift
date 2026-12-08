package trustkernel

import (
	"encoding/hex"
	"testing"
)

// TestCanonicalJSONGolden: same input/output pair as the bounty golden
// (the migration source) — bytes must be identical by construction.
func TestCanonicalJSONGolden(t *testing.T) {
	raw := []byte(`{"b":1,"a":[true,null,"x\n",2],"n":{"z":0,"y":"s"},"s":"é\"q"}`)
	got, err := CanonicalJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"a":[true,null,"x\n",2],"b":1,"n":{"y":"s","z":0},"s":"é\"q"}`
	if string(got) != want {
		t.Fatalf("canonical changed.\n got: %s\nwant: %s", got, want)
	}
	if _, err := CanonicalJSON([]byte(`{"f":1.5}`)); err == nil {
		t.Fatal("float accepted; canonical contract requires rejection")
	}
	if _, err := CanonicalJSON([]byte(`{"a":1} {"b":2}`)); err == nil {
		t.Fatal("trailing data accepted; canonical contract requires rejection")
	}
}

// TestMerkleRFC6962Vectors: independent python-hashlib vectors (same
// oracle values as translog/rfc6962_vectors_test.go).
func TestMerkleRFC6962Vectors(t *testing.T) {
	lh0 := LeafHash([]byte(""))
	if got := hex.EncodeToString(lh0[:]); got != "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d" {
		t.Fatalf("LeafHash(empty) = %s", got)
	}
	leaves := []Hash{LeafHash([]byte("")), LeafHash([]byte("a")), LeafHash([]byte("hello"))}
	want := "7ce1b0ef0892b452c9c43cdbcb98cc68c560c56423994961fb1c59260f073f69"
	root3 := MerkleRoot(leaves)
	if got := hex.EncodeToString(root3[:]); got != want {
		t.Fatalf("MerkleRoot(3 leaves) = %s, want %s", got, want)
	}
	if MerkleRoot(nil) != EmptyRoot() {
		t.Fatal("empty MerkleRoot != EmptyRoot")
	}
}

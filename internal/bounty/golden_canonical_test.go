package bounty

// golden_canonical_test.go — frozen canonical JSON encoding (audit W7).
// Captured 2026-12-08 from canonicalizeJSON; digests over bounty packages
// depend on these exact bytes.

import "testing"

func TestGoldenCanonicalizeJSON(t *testing.T) {
	raw := []byte(`{"b":1,"a":[true,null,"x\n",2],"n":{"z":0,"y":"s"},"s":"é\"q"}`)
	got, err := canonicalizeJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"a":[true,null,"x\n",2],"b":1,"n":{"y":"s","z":0},"s":"é\"q"}`
	if string(got) != want {
		t.Fatalf("canonical JSON changed.\n got: %s\nwant: %s", got, want)
	}
	// Floats remain rejected (part of the frozen contract).
	if _, err := canonicalizeJSON([]byte(`{"f":1.5}`)); err == nil {
		t.Fatal("float accepted; canonical contract requires rejection")
	}
}

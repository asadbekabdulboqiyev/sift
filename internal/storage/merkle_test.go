package storage

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/trustkernel"
)

// TestMerkleStateMatchesRFC6962Root proves the incremental accumulator returns
// exactly what the reference implementation computes over the full leaf list,
// for every size from 0 to 64 (covers every peak configuration).
func TestMerkleStateMatchesRFC6962Root(t *testing.T) {
	var st merkleState
	var hashes []trustkernel.Hash
	for i := 0; i <= 64; i++ {
		if got, want := st.Root(), trustkernel.MerkleRoot(hashes); got != want {
			t.Fatalf("size %d: root mismatch\n got %x\nwant %x", i, got, want)
		}
		if st.Size != int64(len(hashes)) {
			t.Fatalf("size %d: state size %d", len(hashes), st.Size)
		}
		// Every state must survive a JSON round trip unchanged.
		raw, err := json.Marshal(st)
		if err != nil {
			t.Fatalf("size %d: marshal: %v", i, err)
		}
		var back merkleState
		if err := json.Unmarshal(raw, &back); err != nil {
			t.Fatalf("size %d: unmarshal: %v", i, err)
		}
		if back.Size != st.Size || back.Root() != st.Root() {
			t.Fatalf("size %d: round trip changed the state", i)
		}
		h := trustkernel.LeafHash([]byte(fmt.Sprintf("leaf-%d", i)))
		hashes = append(hashes, h)
		st.Append(h)
	}
}

func TestMerkleStateRejectsCorruptJSON(t *testing.T) {
	cases := []string{
		`{"size":-1,"peaks":[]}`,
		`{"size":3,"peaks":[]}`,                                  // peak count does not match popcount(3)
		`{"size":1,"peaks":["zz"]}`,                              // not hex
		`{"size":1,"peaks":["0011"]}`,                            // wrong length
		`{"size":3,"peaks":["` + fmt.Sprintf("%064x", 0) + `"]}`, // one peak for size 3
	}
	for _, c := range cases {
		var st merkleState
		if err := json.Unmarshal([]byte(c), &st); err == nil {
			t.Errorf("corrupt state %q was accepted", c)
		}
	}
}

package storage

// merkle.go — the compact append-only Merkle state shared by FileStore and
// PostgresStore.
//
// RFC 6962 defines the tree root over the full leaf list, which would make
// every append O(n). Instead the state keeps the binary decomposition of the
// tree size as "peaks" (complete subtree roots, left to right). Appending a
// leaf merges equal-sized siblings, exactly like incrementing a binary
// counter, so append and root are O(log n) and the root is bit-for-bit the
// RFC 6962 root (verified against trustkernel.MerkleRoot in tests).

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/bits"

	"github.com/asadbekabdulboqiyev/sift/internal/trustkernel"
)

// merkleState is the serializable append-only tree state.
type merkleState struct {
	Size  int64              `json:"size"`
	Peaks []trustkernel.Hash `json:"-"`
}

// Append adds one leaf hash and restores the peak invariant.
func (m *merkleState) Append(leaf trustkernel.Hash) {
	// #nosec G115 -- Size is validated non-negative on load and only grows.
	n := uint64(m.Size) + 1
	peaks := append(append([]trustkernel.Hash(nil), m.Peaks...), leaf)
	for len(peaks) > bits.OnesCount64(n) {
		k := len(peaks)
		parent := trustkernel.NodeHash(peaks[k-2], peaks[k-1])
		peaks = append(peaks[:k-2], parent)
	}
	// #nosec G115 -- n is a leaf count far below math.MaxInt64.
	m.Size = int64(n)
	m.Peaks = peaks
}

// Root returns the RFC 6962 root of the current state.
func (m *merkleState) Root() trustkernel.Hash {
	if len(m.Peaks) == 0 {
		return trustkernel.EmptyRoot()
	}
	root := m.Peaks[len(m.Peaks)-1]
	for i := len(m.Peaks) - 2; i >= 0; i-- {
		root = trustkernel.NodeHash(m.Peaks[i], root)
	}
	return root
}

// MarshalJSON stores the peaks as lowercase hex.
func (m merkleState) MarshalJSON() ([]byte, error) {
	type stateJSON struct {
		Size  int64    `json:"size"`
		Peaks []string `json:"peaks"`
	}
	out := stateJSON{Size: m.Size, Peaks: make([]string, len(m.Peaks))}
	for i, p := range m.Peaks {
		out.Peaks[i] = hex.EncodeToString(p[:])
	}
	return json.Marshal(out)
}

// UnmarshalJSON restores the state, rejecting a peak count that cannot match
// the size (a corrupt or edited state file must not silently produce a wrong
// root).
func (m *merkleState) UnmarshalJSON(b []byte) error {
	type stateJSON struct {
		Size  int64    `json:"size"`
		Peaks []string `json:"peaks"`
	}
	var in stateJSON
	if err := json.Unmarshal(b, &in); err != nil {
		return err
	}
	if in.Size < 0 {
		return errors.New("storage: merkle state has a negative size")
	}
	if len(in.Peaks) != bits.OnesCount64(uint64(in.Size)) {
		return fmt.Errorf("storage: merkle state has %d peaks for size %d", len(in.Peaks), in.Size)
	}
	peaks := make([]trustkernel.Hash, len(in.Peaks))
	for i, s := range in.Peaks {
		raw, err := hex.DecodeString(s)
		if err != nil || len(raw) != len(peaks[i]) {
			return fmt.Errorf("storage: merkle state peak %d is malformed", i)
		}
		copy(peaks[i][:], raw)
	}
	m.Size = in.Size
	m.Peaks = peaks
	return nil
}

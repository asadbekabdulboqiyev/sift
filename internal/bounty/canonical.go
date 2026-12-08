package bounty

// canonical.go — the deterministic JSON encoding used for package digests.
//
// The encoding itself lives in internal/trustkernel (consolidated
// 2026-12-08, audit W7): object members in ascending byte order
// (recursively), minimal RFC 8259 string escaping, integers only.
// This wrapper keeps the bounty error prefix and the package's public
// behavior identical; golden_canonical_test.go pins the bytes.

import (
	"fmt"

	"github.com/asadbekabdulboqiyev/sift/internal/trustkernel"
)

// canonicalizeJSON re-encodes raw JSON canonically. It rejects floats and
// trailing data so a hostile document cannot have two readings.
func canonicalizeJSON(raw []byte) ([]byte, error) {
	out, err := trustkernel.CanonicalJSON(raw)
	if err != nil {
		return nil, fmt.Errorf("bounty: canonicalize: %w", err)
	}
	return out, nil
}

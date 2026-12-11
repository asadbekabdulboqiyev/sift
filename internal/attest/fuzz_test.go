package attest

// fuzz_test.go - the verifier is the trust boundary of the invention: it
// consumes bundle documents from parties we do not trust. Every malformed
// document must come back as an error, never as a panic, and Verify must
// never report a hostile document as valid.

import (
	"encoding/json"
	"testing"
)

// FuzzVerifyBundle feeds arbitrary bytes to the bundle parser and then to
// every verification entry point.
func FuzzVerifyBundle(f *testing.F) {
	b, _, _ := newFixture(f, false)
	seed, err := json.Marshal(b)
	if err != nil {
		f.Fatalf("marshal seed bundle: %v", err)
	}
	f.Add(seed)
	for _, hostile := range []string{
		`{}`,
		`null`,
		`[]`,
		`{"format":"vpmp/v1"}`,
		`{"format":"vpmp/v1","workers":[{}],"aggregate":{}}`,
		`{"format":"vpmp/v1","workers":[{"id":"w","commit":{},"aggregate":{}}],"aggregate":{"p50_ns":-1}}`,
		`{"format":"vpmp/v1","aggregate":{"rps":"not-a-decimal"}}`,
		`{"format":"vpmp/v1","integrity":{"schedule_accuracy_ppm":999999999}}`,
	} {
		f.Add([]byte(hostile))
	}

	f.Fuzz(func(t *testing.T, raw []byte) {
		b, err := ParseBundle(raw)
		if err != nil {
			return
		}
		if err := b.Validate(); err != nil {
			// A structurally invalid bundle must be rejected before any
			// deeper check; that is the documented order.
			return
		}
		_ = Verify(b, nil)
		_ = VerifyStrict(b, nil, nil)
		_ = VerifyWith(b, nil, VerifyOptions{})
	})
}

package attest

// fuzz_test.go - the verifier is the trust boundary of the invention: it
// consumes bundle documents from parties we do not trust. Every malformed
// document must come back as an error, never as a panic, and Verify must
// never report a hostile document as valid.

import (
	"bytes"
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
		// Two independent code paths must agree: if the verifier calls this
		// bundle valid, the standalone signature check must too.
		if res := Verify(b, nil); res.Valid {
			if err := b.VerifyCoordinatorSig(); err != nil {
				t.Fatalf("Verify reported valid, but the coordinator signature does not verify: %v", err)
			}
		}
		_ = VerifyStrict(b, nil, nil)
		_ = VerifyWith(b, nil, VerifyOptions{})
	})
}

// FuzzLoadSamples feeds arbitrary sidecar bytes to the samples loader, the
// other half of a hostile evidence pack: a record line is JSON from a party we
// do not trust, and the loader must reject it with an error, never a panic.
func FuzzLoadSamples(f *testing.F) {
	_, samples, _ := newFixture(f, false)
	for _, recs := range samples {
		for _, rec := range recs {
			line, err := json.Marshal(rec)
			if err != nil {
				f.Fatalf("marshal seed record: %v", err)
			}
			f.Add(line)
		}
	}
	for _, hostile := range []string{
		"",
		"{}",
		"null",
		"[]",
		`{"worker":"w","seq":1}`,
		`{"worker":"w","seq":-1,"start_ns":1,"latency_ns":1}`,
		`{"worker":"w","seq":1,"start_ns":1,"latency_ns":1} trailing`,
		"\xff\xfe",
	} {
		f.Add([]byte(hostile))
	}

	f.Fuzz(func(t *testing.T, raw []byte) {
		_, _, _ = loadSamples(bytes.NewReader(raw), SampleLoadOptions{})
		_, _ = VerifyReader(bytes.NewReader(raw), SampleLoadOptions{})
	})
}

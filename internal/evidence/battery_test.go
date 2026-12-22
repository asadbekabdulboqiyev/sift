package evidence

// battery_test.go - pins the pooled-sample adapter and the target-witness
// fetch: an unverifiable witness must fail, and a target that issued no codes
// must cost no request.

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/engine"
)

// TestEmitPtrDereferencesWithoutRetaining: the engine reuses the sample after
// EmitPtr returns, so later mutation of the pointed-to struct must not change
// the collected record; nil is a no-op.
func TestEmitPtrDereferencesWithoutRetaining(t *testing.T) {
	c, err := NewCollector("ptr")
	if err != nil {
		t.Fatal(err)
	}
	s := &engine.Sample{
		Seq:       0,
		Step:      "health",
		StartNS:   1_700_000_000_000_000_000,
		LatencyNS: 1_500_000,
		Status:    http.StatusOK,
		Bytes:     100,
	}
	c.EmitPtr(s)
	if c.Count() != 1 {
		t.Fatalf("collected %d records, want 1", c.Count())
	}
	before := c.Records()[0]

	// The pooled sample is handed back: the collector must have copied it.
	s.Status = http.StatusTeapot
	s.Bytes = 999
	after := c.Records()[0]
	if after.Status != before.Status || after.Bytes != before.Bytes {
		t.Errorf("the collector retained the pooled sample: %+v -> %+v", before, after)
	}

	c.EmitPtr(nil)
	if c.Count() != 1 {
		t.Errorf("a nil sample added a record (count %d)", c.Count())
	}
	if err := c.Err(); err != nil {
		t.Errorf("unexpected collector error: %v", err)
	}
}

// signedWitness builds a genuinely signed target witness for the fetch tests.
func signedWitness(t *testing.T) attest.Witness {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	w := attest.Witness{
		Key:    hex.EncodeToString(pub),
		Epochs: []attest.WitnessEpoch{{Epoch: 1, Nonce: "0123456789abcdef", Count: 3}},
	}
	w.Sig = hex.EncodeToString(ed25519.Sign(priv, w.SignedBytes()))
	if err := w.VerifySig(); err != nil {
		t.Fatalf("the test witness does not verify: %v", err)
	}
	return w
}

// TestFetchTargetWitnessFailsClosed: no witness code means no request; a code
// means the published list must be readable and signed, or the run is an
// error.
func TestFetchTargetWitnessFailsClosed(t *testing.T) {
	var hits atomic.Int64
	witness := signedWitness(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path != WitnessEndpoint {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(witness)
	}))
	defer srv.Close()

	// No nonce anywhere: nil, and the target is never contacted.
	got, err := FetchTargetWitness(srv.URL, []attest.Record{{Nonce: ""}, {}}, nil)
	if got != nil || err != nil {
		t.Errorf("no-nonce fetch = %v, %v; want nil, nil", got, err)
	}
	if hits.Load() != 0 {
		t.Errorf("%d requests were sent although no sample carried a nonce", hits.Load())
	}

	// A nonce with a usable target: the signed list comes back verified.
	got, err = FetchTargetWitness(srv.URL+"/api", []attest.Record{{Nonce: "0123456789abcdef"}}, nil)
	if err != nil || got == nil {
		t.Fatalf("fetch = %v, %v", got, err)
	}
	if err := got.VerifySig(); err != nil {
		t.Errorf("the fetched witness does not verify: %v", err)
	}

	// An unusable target URL is an error, not a silent nil.
	if _, err := FetchTargetWitness("://bad", []attest.Record{{Nonce: "x"}}, nil); err == nil {
		t.Error("an unusable target URL was accepted")
	}

	// Non-200, garbage JSON and a bad signature are all errors.
	for name, handler := range map[string]http.HandlerFunc{
		"http error": func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusInternalServerError) },
		"bad json":   func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{`)) },
		"bad signature": func(w http.ResponseWriter, r *http.Request) {
			bad := witness
			if bad.Sig[0] == '0' {
				bad.Sig = "1" + bad.Sig[1:]
			} else {
				bad.Sig = "0" + bad.Sig[1:]
			}
			_ = json.NewEncoder(w).Encode(bad)
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := httptest.NewServer(handler)
			defer s.Close()
			if _, err := FetchTargetWitness(s.URL, []attest.Record{{Nonce: "0123456789abcdef"}}, nil); err == nil {
				t.Error("a broken witness was accepted")
			}
		})
	}
}

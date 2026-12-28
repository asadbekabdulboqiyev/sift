package baseline

// golden_canonical_test.go — frozen signed-envelope encoding (audit W7).
// Captured 2026-12-08; any drift invalidates signed baselines silently,
// so it must fail here first.

import (
	"testing"
	"time"
)

func TestGoldenCanonicalEnvelope(t *testing.T) {
	env := &Envelope{
		Version: 1,
		Snapshot: Snapshot{
			Name:              "base",
			BaseURL:           "https://example.test",
			LoadProfile:       "steady",
			TotalRequests:     60000,
			TotalErrors:       60,
			ErrorRatePct:      0.1,
			RPS:               1000,
			P50:               15 * time.Millisecond,
			P95:               40 * time.Millisecond,
			P99:               60 * time.Millisecond,
			Avg:               20 * time.Millisecond,
			SecurityFindings:  3,
			SecurityAvailable: true,
			CreatedAt:         time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
			ReportDigest:      "deadbeef",
		},
		PublicKeyHex: "a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0",
		Signature:    []byte{1, 2, 3}, // must NOT appear in canonical bytes
	}
	got, err := Canonical(env)
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"version":1,"snapshot":{"name":"base","base_url":"https://example.test","load_profile":"steady","total_requests":60000,"total_errors":60,"error_rate_pct":0.1,"rps":1000,"p50_ns":15000000,"p95_ns":40000000,"p99_ns":60000000,"avg_ns":20000000,"security_findings":3,"security_available":true,"created_at":"2026-01-02T03:04:05Z","report_digest":"deadbeef"},"public_key_hex":"a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0"}`
	if string(got) != want {
		t.Fatalf("canonical envelope changed.\n got: %s\nwant: %s", got, want)
	}
}

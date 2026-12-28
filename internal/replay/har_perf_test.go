package replay

import (
	"strings"
	"testing"
	"time"
)

// TestParseHARManyQueryParamsIsLinear pins the joinStrings fix: building the
// replay URL from tens of thousands of query parameters must stay linear.
// The old accumulator-concatenation loop was quadratic and showed up in CI
// fuzzing as a deadline-exceeding slow input.
func TestParseHARManyQueryParamsIsLinear(t *testing.T) {
	const n = 30000
	var b strings.Builder
	b.WriteString(`{"log":{"version":"1.2","entries":[{"request":{"method":"GET","url":"https://example.com/","queryString":[`)
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"name":"a","value":"b"}`)
	}
	b.WriteString(`]},"response":{"status":200}}]}}`)

	start := time.Now()
	capture, err := ParseHARBytes([]byte(b.String()), "perf.har")
	if err != nil {
		t.Fatalf("ParseHARBytes: %v", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("parse took %v for %d query params (quadratic join regression)", d, n)
	}
	if len(capture.Packets) != 1 {
		t.Fatalf("packets = %d, want 1", len(capture.Packets))
	}
	if got := strings.Count(capture.Packets[0].URL, "a=b"); got != n {
		t.Fatalf("url query count = %d, want %d", got, n)
	}
}

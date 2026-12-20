package report

// report_tail_test.go - the tail percentiles and jitter travel through the
// report struct and its JSON exactly once.

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/metrics"
)

func TestStepReportCarriesTailPercentilesAndJitter(t *testing.T) {
	t.Parallel()
	st := metrics.NewStepStats("tail")
	for i := 1; i <= 1000; i++ {
		st.Record(time.Duration(i)*time.Microsecond, 200, "")
	}
	r := fromStepStats("tail", st)
	if r.P90 == 0 || r.P999 == 0 || r.Jitter == 0 {
		t.Fatalf("missing tail metrics: p90=%v p99.9=%v jitter=%v", r.P90, r.P999, r.Jitter)
	}
	if r.P90 > r.P95 || r.P95 > r.P99 || r.P99 > r.P999 {
		t.Fatalf("percentiles are not monotone: %v %v %v %v", r.P90, r.P95, r.P99, r.P999)
	}
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"p90"`, `"p99_9"`, `"jitter"`} {
		if !strings.Contains(string(raw), field) {
			t.Fatalf("JSON missing %s: %s", field, raw)
		}
	}
}

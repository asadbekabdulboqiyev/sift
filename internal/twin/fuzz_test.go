package twin

// fuzz_test.go - a report is operator-supplied JSON: its numbers are hostile
// until validated. The fitter must reject impossible evidence with an error,
// never panic, never return a model that Validate rejects, and never let NaN
// leak into a capacity number.

import (
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/report"
)

// FuzzFit feeds arbitrary report numbers to the fitter and, when it accepts
// them, to validation and simulation.
func FuzzFit(f *testing.F) {
	f.Add(int64(10*time.Second), uint64(1000), uint64(0),
		int64(6*time.Millisecond), int64(60*time.Millisecond), int64(90*time.Millisecond), int64(15*time.Millisecond), 100.0)
	f.Add(int64(time.Second), uint64(100), uint64(5),
		int64(time.Millisecond), int64(2*time.Millisecond), int64(3*time.Millisecond), int64(2*time.Millisecond), 100.0)
	f.Add(int64(-time.Second), uint64(0), uint64(0), int64(0), int64(0), int64(0), int64(0), -1.0)

	f.Fuzz(func(t *testing.T, durNS int64, requests, errors uint64, p50, p95, p99, avg int64, rps float64) {
		// Bound only the run length: the fitter is O(1), but a multi-year
		// duration is not a real report and would skew the exploration.
		if durNS <= 0 || durNS > int64(24*time.Hour) {
			t.Skip()
		}
		rep := report.Report{
			Name:          "fuzzed",
			BaseURL:       "http://127.0.0.1:1/",
			Duration:      time.Duration(durNS),
			TotalRequests: requests,
			TotalErrors:   errors,
			RPS:           rps,
			Overall: report.StepReport{
				Requests: requests,
				Errors:   errors,
				P50:      time.Duration(p50),
				P95:      time.Duration(p95),
				P99:      time.Duration(p99),
				Avg:      time.Duration(avg),
			},
		}

		m, err := Fit(rep, FitOptions{})
		if err != nil {
			return
		}
		if verr := m.Validate(); verr != nil {
			t.Fatalf("Fit returned a model Validate rejects: %v\nreport: %+v", verr, rep)
		}
		// A fitted model goes straight into a scenario in the product, so
		// simulation must survive whatever Fit accepted.
		if sc, perr := Preset("likely", m); perr == nil {
			_, _ = Simulate(m, sc, 42)
		}
	})
}

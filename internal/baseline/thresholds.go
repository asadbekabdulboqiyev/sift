package baseline

// Thresholds.go — the hard limits a new run must stay inside.
//
// Values are percentage points or percentages, all expressed as positive
// numbers: e.g. MaxP95IncreasePct=10 fails when p95 is more than 10% slower.

// Thresholds defines the CI gate for a baseline comparison.
type Thresholds struct {
	MaxP95IncreasePct     float64
	MaxP99IncreasePct     float64
	MaxErrorRateAbsPct    float64
	MinRPSDropPct         float64
	MaxRequestDropPct     float64
	MaxSeverityRegression int
}

// DefaultThresholds returns the production gate: modest latency drift is
// tolerated, but throughput, error rate and request-volume regressions fail.
func DefaultThresholds() Thresholds {
	return Thresholds{
		MaxP95IncreasePct:     10,
		MaxP99IncreasePct:     20,
		MaxErrorRateAbsPct:    1.0,
		MinRPSDropPct:         10,
		MaxRequestDropPct:     20,
		MaxSeverityRegression: 0,
	}
}

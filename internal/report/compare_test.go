package report

import (
	"math"
	"strings"
	"testing"
	"time"
)

func baseReport() *Report {
	return &Report{
		Name:          "baseline",
		TotalRequests: 50000,
		TotalErrors:   50,
		ErrorRatePct:  0.1,
		RPS:           5000,
		Overall: StepReport{
			Name: "overall", Requests: 50000, Errors: 50,
			Avg: 12 * time.Millisecond, P50: 10 * time.Millisecond,
			P95: 30 * time.Millisecond, P99: 45 * time.Millisecond,
			Max: 200 * time.Millisecond,
		},
	}
}

func TestCountDiffSaturatesWithoutWrapping(t *testing.T) {
	tests := []struct {
		name              string
		current, baseline uint64
		want              int64
	}{
		{"equal", 42, 42, 0},
		{"increase", 50, 20, 30},
		{"decrease", 20, 50, -30},
		{"max int64 delta", math.MaxInt64, 0, math.MaxInt64},
		{"over max int64 delta", math.MaxInt64 + 1, 0, math.MaxInt64},
		{"max uint64 delta", math.MaxUint64, 0, math.MaxInt64},
		{"negative max int64 delta", 0, math.MaxInt64, -math.MaxInt64},
		{"under min int64 delta", 0, math.MaxInt64 + 1, math.MinInt64},
		{"negative max uint64 delta", 0, math.MaxUint64, math.MinInt64},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := countDiff(tc.current, tc.baseline); got != tc.want {
				t.Errorf("countDiff(%d, %d) = %d, want %d", tc.current, tc.baseline, got, tc.want)
			}
		})
	}
}

func TestCompareIdentical(t *testing.T) {
	base := baseReport()
	cur := baseReport()
	result := Compare(cur, base)

	if result.Regression {
		t.Error("Regression = true for identical reports")
	}
	if result.Grade != "A" {
		t.Errorf("Grade = %q, want A for identical reports", result.Grade)
	}
	if result.RequestDiff != 0 {
		t.Errorf("RequestDiff = %d, want 0", result.RequestDiff)
	}
	if result.P99Diff != 0 {
		t.Errorf("P99Diff = %f, want 0", result.P99Diff)
	}
	if result.RPSDiff != 0 {
		t.Errorf("RPSDiff = %f, want 0", result.RPSDiff)
	}
}

func TestCompareImproved(t *testing.T) {
	base := baseReport()
	cur := baseReport()
	cur.Overall.P99 = 30 * time.Millisecond // -33%
	cur.Overall.P50 = 7 * time.Millisecond  // -30%
	cur.Overall.Avg = 8 * time.Millisecond  // -33%
	cur.RPS = 7000                          // +40%
	cur.TotalErrors = 10                    // -80%
	cur.ErrorRatePct = 0.02

	result := Compare(cur, base)

	if result.Regression {
		t.Error("Regression = true for improved report")
	}
	if result.Grade != "A" {
		t.Errorf("Grade = %q, want A", result.Grade)
	}
	if result.P99Diff >= 0 {
		t.Errorf("P99Diff = %f, want negative (improved)", result.P99Diff)
	}
	if result.RPSDiff <= 0 {
		t.Errorf("RPSDiff = %f, want positive (improved)", result.RPSDiff)
	}
}

func TestCompareRegressed(t *testing.T) {
	base := baseReport()
	cur := baseReport()
	cur.Overall.P99 = 90 * time.Millisecond // +100%
	cur.RPS = 2500                          // -50%
	cur.TotalErrors = 200                   // +300%
	cur.ErrorRatePct = 0.4

	result := Compare(cur, base)

	if !result.Regression {
		t.Error("Regression = false for regressed report")
	}
	if result.RegressionPct <= 0 {
		t.Errorf("RegressionPct = %f, want positive", result.RegressionPct)
	}
}

func TestGradeCalculation(t *testing.T) {
	tests := []struct {
		worstPct float64
		want     string
	}{
		{0, "A"},
		{2, "A"},
		{5, "A"},
		{5.1, "B"},
		{10, "B"},
		{10.1, "C"},
		{20, "C"},
		{20.1, "D"},
		{30, "D"},
		{30.1, "F"},
		{100, "F"},
	}
	for _, tt := range tests {
		got := gradeForRegression(tt.worstPct)
		if got != tt.want {
			t.Errorf("gradeForRegression(%.1f) = %q, want %q", tt.worstPct, got, tt.want)
		}
	}
}

func TestCompareZeroBaseline(t *testing.T) {
	base := baseReport()
	base.TotalRequests = 0
	base.Overall.P99 = 0
	base.Overall.Avg = 0
	base.RPS = 0
	cur := baseReport()

	result := Compare(cur, base)
	if result.Regression {
		t.Error("Regression should not trigger when baseline is zero")
	}
}

func TestRenderOutput(t *testing.T) {
	base := baseReport()
	cur := baseReport()
	cur.Overall.P99 = 50 * time.Millisecond
	cur.RPS = 4500
	result := Compare(cur, base)
	out := result.Render()

	if !strings.Contains(out, "BASELINE COMPARISON") {
		t.Error("Render output missing header")
	}
	if !strings.Contains(out, "Metric") {
		t.Error("Render output missing column headers")
	}
	if !strings.Contains(out, "Requests") {
		t.Error("Render output missing Requests row")
	}
	if !strings.Contains(out, "P99 Latency") {
		t.Error("Render output missing P99 Latency row")
	}
	if !strings.Contains(out, "RPS") {
		t.Error("Render output missing RPS row")
	}
	if !strings.Contains(out, "VERDICT") {
		t.Error("Render output missing VERDICT")
	}
}

func TestRenderRegressed(t *testing.T) {
	base := baseReport()
	cur := baseReport()
	cur.Overall.P99 = 100 * time.Millisecond // +122%
	cur.RPS = 1000                           // -80%
	result := Compare(cur, base)
	out := result.Render()

	if !strings.Contains(out, "REGRESSED") {
		t.Error("Render should show REGRESSED verdict")
	}
}

func TestRenderImproved(t *testing.T) {
	base := baseReport()
	cur := baseReport()
	cur.Overall.P99 = 20 * time.Millisecond
	cur.RPS = 8000
	result := Compare(cur, base)
	out := result.Render()

	if !strings.Contains(out, "IMPROVED") {
		t.Error("Render should show IMPROVED verdict")
	}
}

// Sub-millisecond latencies keep their unit. "0s" for a measured microsecond
// reads as "nothing was measured", and the table exists to be believed.
func TestRenderKeepsSubMillisecondLatency(t *testing.T) {
	base := baseReport()
	base.Overall.Avg = 900 * time.Nanosecond
	base.Overall.P99 = 1200 * time.Nanosecond
	cur := baseReport()
	cur.Overall.Avg = 950 * time.Nanosecond
	cur.Overall.P99 = 1300 * time.Nanosecond

	out := Compare(cur, base).Render()
	if strings.Contains(out, " 0s ") {
		t.Fatalf("sub-millisecond latency rendered as 0s:\n%s", out)
	}
	if !strings.Contains(out, "µs") && !strings.Contains(out, "ns") {
		t.Fatalf("sub-millisecond latency lost its unit:\n%s", out)
	}
}

// Two identical runs are UNCHANGED, not IMPROVED.
func TestRenderIdenticalSaysUnchanged(t *testing.T) {
	base := baseReport()
	out := Compare(baseReport(), base).Render()
	if !strings.Contains(out, "UNCHANGED") {
		t.Fatalf("identical runs should report UNCHANGED:\n%s", out)
	}
	if strings.Contains(out, "IMPROVED") {
		t.Fatalf("identical runs must not be called IMPROVED:\n%s", out)
	}
}

func isFiniteCompareValue(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0)
}

// F-03: `pct > worstPct` is false for NaN, so a non-finite RPS arriving from
// JSON/YAML silently erased the regression signal and left the gate open.
func TestCompareNonFiniteRPSFailsClosed(t *testing.T) {
	tests := []struct {
		name        string
		currentRPS  float64
		baselineRPS float64
	}{
		{"current NaN", math.NaN(), 5000},
		{"current +Inf", math.Inf(1), 5000},
		{"current -Inf", math.Inf(-1), 5000},
		{"baseline NaN", 5000, math.NaN()},
		{"baseline Inf", 5000, math.Inf(1)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// Arrange
			base := baseReport()
			cur := baseReport()
			cur.RPS = tc.currentRPS
			base.RPS = tc.baselineRPS

			// Act
			result := Compare(cur, base)

			// Assert: a non-finite measurement is a regression, never silence.
			if !result.Regression {
				t.Fatalf("Regression = false for RPS %v -> %v; gate is fail-open", tc.baselineRPS, tc.currentRPS)
			}
			if !isFiniteCompareValue(result.RegressionPct) || result.RegressionPct <= 0 {
				t.Errorf("RegressionPct = %v; want a finite positive fail-closed value", result.RegressionPct)
			}
			if result.Grade != "F" {
				t.Errorf("Grade = %q, want F for a non-finite regression", result.Grade)
			}
		})
	}
}

// The error-rate fallback compares raw float rates. NaN answers false to both
// `<` and `>`, so no candidate was appended at all — an even quieter drop.
func TestCompareNonFiniteErrorRateFailsClosed(t *testing.T) {
	tests := []struct {
		name           string
		currentErrPct  float64
		baselineErrPct float64
	}{
		{"current NaN", math.NaN(), 0.1},
		{"current +Inf", math.Inf(1), 0.1},
		{"baseline NaN", 0.1, math.NaN()},
		{"baseline +Inf", 0.1, math.Inf(1)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// Arrange: zero counters force the raw-rate fallback branch.
			base := baseReport()
			cur := baseReport()
			base.TotalErrors = 0
			cur.TotalErrors = 0
			base.ErrorRatePct = tc.baselineErrPct
			cur.ErrorRatePct = tc.currentErrPct

			// Act
			result := Compare(cur, base)

			// Assert
			if !result.Regression {
				t.Fatalf("Regression = false for error rate %v -> %v", tc.baselineErrPct, tc.currentErrPct)
			}
			if !isFiniteCompareValue(result.RegressionPct) || result.RegressionPct <= 0 {
				t.Errorf("RegressionPct = %v; want a finite positive fail-closed value", result.RegressionPct)
			}
		})
	}
}

// Non-finite inputs must not clamp an honest finite regression: the exact
// percentage and grade still come from the measured metrics.
func TestCompareFiniteRegressionKeepsExactPercent(t *testing.T) {
	// Arrange: P99 45ms -> 50ms is exactly 11.111...%, every other metric flat.
	base := baseReport()
	cur := baseReport()
	cur.Overall.P99 = 50 * time.Millisecond

	// Act
	result := Compare(cur, base)

	// Assert
	want := (50.0 - 45.0) / 45.0 * 100
	if math.Abs(result.RegressionPct-want) > 1e-9 {
		t.Errorf("RegressionPct = %v, want %v (finite path changed)", result.RegressionPct, want)
	}
	if result.Grade != "C" {
		t.Errorf("Grade = %q, want C for an 11.11%% regression", result.Grade)
	}
}

func TestRenderNonFiniteRegressionSaysRegressed(t *testing.T) {
	// Arrange
	base := baseReport()
	cur := baseReport()
	cur.RPS = math.NaN()

	// Act
	out := Compare(cur, base).Render()

	// Assert: the verdict exists and its regression percentage stays finite.
	if !strings.Contains(out, "REGRESSED") {
		t.Fatalf("non-finite regression must render REGRESSED:\n%s", out)
	}
	for _, line := range strings.Split(out, "\n") {
		if !strings.Contains(line, "VERDICT:") {
			continue
		}
		if strings.Contains(line, "NaN") || strings.Contains(line, "+Inf") {
			t.Fatalf("non-finite percentage leaked into the verdict: %s", line)
		}
	}
}

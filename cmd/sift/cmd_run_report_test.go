package main

import (
	"math"
	"strings"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/report"
)

// TestRenderRunReportRejectsInvalidRegressionThreshold pins the second layer
// of F-01: even if a bad threshold reached the report stage (programmatic
// caller, future refactor), the run must fail instead of printing a green
// verdict. The guard runs before reports are written.
// TestRegressionGateBreached pins the comparison itself: a non-finite
// regression percentage must also fail closed, and equality must not trip the
// gate (only values above the threshold do).
func TestRegressionGateBreached(t *testing.T) {
	cases := []struct {
		name      string
		threshold float64
		actual    float64
		want      bool
	}{
		{"above threshold", 20, 20.1, true},
		{"below threshold", 20, 5, false},
		{"at threshold", 20, 20, false},
		{"NaN actual", 20, math.NaN(), true},
		{"Inf actual", 20, math.Inf(1), true},
		{"NaN threshold", math.NaN(), 50, true},
		{"Inf threshold", math.Inf(1), 50, true},
		{"zero threshold", 0, 0.1, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := regressionGateBreached(tc.threshold, tc.actual); got != tc.want {
				t.Errorf("regressionGateBreached(%v, %v) = %t, want %t", tc.threshold, tc.actual, got, tc.want)
			}
		})
	}
}

func TestRenderRunReportRejectsInvalidRegressionThreshold(t *testing.T) {
	cases := []struct {
		name string
		v    float64
	}{
		{"NaN", math.NaN()},
		{"+Inf", math.Inf(1)},
		{"-Inf", math.Inf(-1)},
		{"zero", 0},
		{"negative", -1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Arrange: a report stage reached with an unusable threshold.
			// Act
			res := runCommandFn(t, func() {
				o := &runOptions{regressPct: tc.v, reportDir: t.TempDir()}
				renderRunReport(o, &report.Report{}, nil, nil)
			})
			// Assert
			if res.code != 2 {
				t.Errorf("exit = %d, want 2; stderr = %s", res.code, res.stderr)
			}
			if !strings.Contains(res.stderr, "--regress-pct must be finite") {
				t.Errorf("stderr = %q; want an explicit finite-threshold error", res.stderr)
			}
		})
	}
}

package main

import (
	"math"
	"strings"
	"testing"
)

// TestValidateRunFloatFlags pins the shared rule for every `run` float flag:
// NaN and Inf are never accepted, and thresholds keep their existing sign
// contract (--regress-pct > 0, SLA flags >= 0).
func TestValidateRunFloatFlags(t *testing.T) {
	t.Run("defaults are valid", func(t *testing.T) {
		o := &runOptions{regressPct: 20}
		if err := validateRunFloatFlags(o); err != nil {
			t.Errorf("default flags rejected: %v", err)
		}
	})

	cases := []struct {
		name string
		flag string
		set  func(*runOptions, float64)
		want string
	}{
		{"regress NaN", "--regress-pct", func(o *runOptions, v float64) { o.regressPct = v }, "finite"},
		{"regress +Inf", "--regress-pct", func(o *runOptions, v float64) { o.regressPct = v }, "finite"},
		{"regress -Inf", "--regress-pct", func(o *runOptions, v float64) { o.regressPct = v }, "finite"},
		{"regress zero", "--regress-pct", func(o *runOptions, v float64) { o.regressPct = v }, "greater than 0"},
		{"regress negative", "--regress-pct", func(o *runOptions, v float64) { o.regressPct = v }, "greater than 0"},
		{"p99 NaN", "--expect-p99-ms", func(o *runOptions, v float64) { o.expectP99 = v }, "finite"},
		{"p99 +Inf", "--expect-p99-ms", func(o *runOptions, v float64) { o.expectP99 = v }, "finite"},
		{"avg NaN", "--expect-avg-ms", func(o *runOptions, v float64) { o.expectAvg = v }, "finite"},
		{"error rate NaN", "--expect-error-rate", func(o *runOptions, v float64) { o.expectErrRate = v }, "finite"},
		{"min rps +Inf", "--expect-min-rps", func(o *runOptions, v float64) { o.expectMinRPS = v }, "finite"},
		{"min rps negative", "--expect-min-rps", func(o *runOptions, v float64) { o.expectMinRPS = v }, "non-negative"},
	}
	values := map[string]float64{
		"regress NaN": math.NaN(), "regress +Inf": math.Inf(1), "regress -Inf": math.Inf(-1),
		"regress zero": 0, "regress negative": -1,
		"p99 NaN": math.NaN(), "p99 +Inf": math.Inf(1),
		"avg NaN": math.NaN(), "error rate NaN": math.NaN(),
		"min rps +Inf": math.Inf(1), "min rps negative": -5,
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// Arrange: one bad flag, everything else at its default.
			o := &runOptions{regressPct: 20}
			c.set(o, values[c.name])
			// Act
			err := validateRunFloatFlags(o)
			// Assert
			if err == nil {
				t.Fatalf("%s=%v accepted; want an error", c.flag, values[c.name])
			}
			if !strings.Contains(err.Error(), c.flag) {
				t.Errorf("error = %q; want it to name %q", err.Error(), c.flag)
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("error = %q; want it to explain %q", err.Error(), c.want)
			}
		})
	}
}

// TestRunCLIRejectsNonFiniteThresholdFlags pins the end-to-end flag path:
// validation must abort before authorization or traffic, so no server is
// needed and the operator gets an actionable error on stderr.
func TestRunCLIRejectsNonFiniteThresholdFlags(t *testing.T) {
	home := scanCLIHome(t)
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"regress NaN", []string{"--regress-pct", "NaN"}, "--regress-pct must be a finite number greater than 0"},
		{"regress Inf", []string{"--regress-pct", "+Inf"}, "--regress-pct must be a finite number greater than 0"},
		{"p99 NaN", []string{"--expect-p99-ms", "NaN"}, "--expect-p99-ms must be a finite non-negative number"},
		{"avg Inf", []string{"--expect-avg-ms", "+Inf"}, "--expect-avg-ms must be a finite non-negative number"},
		{"error rate NaN", []string{"--expect-error-rate", "NaN"}, "--expect-error-rate must be a finite non-negative number"},
		{"min rps negative", []string{"--expect-min-rps", "-5"}, "--expect-min-rps must be a finite non-negative number"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := runArgs(home, append([]string{
				"--url", "http://127.0.0.1:1/", "--users", "1", "--duration", "1",
				"--report-dir", t.TempDir(),
			}, tc.args...)...)
			res := runCLIInProcess(t, args...)
			if res.code == 0 {
				t.Fatalf("exit = 0; want a usage error, stdout = %s", res.stdout)
			}
			if !strings.Contains(res.stderr, tc.want) {
				t.Errorf("stderr = %q; want %q", res.stderr, tc.want)
			}
		})
	}
}

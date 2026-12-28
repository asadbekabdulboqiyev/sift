package twin

// extrapolation_test.go - the distance between a scenario and the evidence
// the model was fitted on is part of the estimate's meaning: beyond twice the
// observed load the M/M/1 shape is an assumption, not a fit.

import (
	"strings"
	"testing"
	"time"
)

func TestExtrapolationTier(t *testing.T) {
	cases := []struct {
		ratio float64
		want  string
	}{
		{0, ExtrapolationInterpolated}, // unknown observed load: treated as in-distribution
		{0.5, ExtrapolationInterpolated},
		{1, ExtrapolationInterpolated},
		{1.01, ExtrapolationExtended},
		{2, ExtrapolationExtended},
		{2.01, ExtrapolationOOD},
		{100, ExtrapolationOOD},
	}
	for _, tc := range cases {
		if got := ExtrapolationTier(tc.ratio); got != tc.want {
			t.Errorf("ExtrapolationTier(%v) = %q, want %q", tc.ratio, got, tc.want)
		}
	}
}

// TestExtrapolationScalesJitter: the noise scale is 1 inside the evidence,
// grows with distance and is capped.
func TestExtrapolationScalesJitter(t *testing.T) {
	if got := extrapolationJitterScale(0.5); got != 1 {
		t.Errorf("scale at 0.5x = %v, want 1", got)
	}
	prev := extrapolationJitterScale(1)
	for _, ratio := range []float64{2, 4, 8} {
		got := extrapolationJitterScale(ratio)
		if got <= prev {
			t.Errorf("scale at %vx = %v, not wider than at the previous tier %v", ratio, got, prev)
		}
		prev = got
	}
	if got := extrapolationJitterScale(1e9); got != 4 {
		t.Errorf("scale at a huge ratio = %v, want the cap 4", got)
	}
}

// TestSimulateReportsExtrapolation pins the honest labeling of a far-future
// prediction: the same model simulated at its observed load is interpolated,
// ten times beyond it is out of distribution with a note saying so - and the
// run stays deterministic.
func TestSimulateReportsExtrapolation(t *testing.T) {
	rep := deterministicReport("extrapolation", 12000, 0, 90*time.Second, 200,
		20*time.Millisecond, 40*time.Millisecond, 60*time.Millisecond, 25*time.Millisecond, nil)
	m, err := Fit(rep, FitOptions{})
	if err != nil {
		t.Fatalf("Fit: %v", err)
	}
	observed := m.Workload.RPS
	if observed <= 0 {
		t.Fatalf("fixture has no observed load: %+v", m.Workload)
	}

	in := Scenario{Name: "at-evidence", Mode: LoopOpen, TargetRPS: observed, DurationSeconds: 60, Iterations: 100}
	resIn, err := Simulate(m, in, 42)
	if err != nil {
		t.Fatalf("Simulate at evidence: %v", err)
	}
	if resIn.Summary.OutOfDistribution || resIn.Summary.ExtrapolationTier != ExtrapolationInterpolated {
		t.Fatalf("at the observed load: tier=%q ood=%v, want interpolated", resIn.Summary.ExtrapolationTier, resIn.Summary.OutOfDistribution)
	}

	far := in
	far.Name = "ten-times"
	far.TargetRPS = observed * 10
	resFar, err := Simulate(m, far, 42)
	if err != nil {
		t.Fatalf("Simulate far: %v", err)
	}
	if !resFar.Summary.OutOfDistribution || resFar.Summary.ExtrapolationTier != ExtrapolationOOD {
		t.Fatalf("10x beyond: tier=%q ood=%v, want out-of-distribution", resFar.Summary.ExtrapolationTier, resFar.Summary.OutOfDistribution)
	}
	if r := resFar.Summary.ExtrapolationRatio; r < 9.9 || r > 10.1 {
		t.Errorf("extrapolation ratio = %v, want ~10", r)
	}
	note := false
	for _, n := range resFar.Notes {
		if strings.Contains(n, "OUT OF DISTRIBUTION") {
			note = true
		}
	}
	if !note {
		t.Errorf("out-of-distribution result carries no warning note: %v", resFar.Notes)
	}

	// Same seed, same input: the widened jitter must stay deterministic.
	again, err := Simulate(m, far, 42)
	if err != nil {
		t.Fatalf("Simulate again: %v", err)
	}
	if again.Summary.P99MS != resFar.Summary.P99MS || again.Summary.RiskLevel != resFar.Summary.RiskLevel {
		t.Errorf("same seed produced a different summary: %+v vs %+v", again.Summary.P99MS, resFar.Summary.P99MS)
	}
}

func TestTQuantile975(t *testing.T) {
	if got := tQuantile975(0); got != 12.706 {
		t.Errorf("df=0 = %v, want the df=1 entry (clamped)", got)
	}
	prev := tQuantile975(1)
	for df := 2; df <= 10; df++ {
		got := tQuantile975(df)
		if got >= prev {
			t.Errorf("df=%d = %v, not below df=%d (%v): the t quantile must shrink", df, got, df-1, prev)
		}
		prev = got
	}
	if got := tQuantile975(1000); got != 1.96 {
		t.Errorf("df=1000 = %v, want the normal limit 1.96", got)
	}
}

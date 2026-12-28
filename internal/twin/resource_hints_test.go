package twin

// resource_hints_test.go - a scenario's resource hints must change the
// numbers they claim to model, and the result must say they are assumptions.

import (
	"math"
	"strings"
	"testing"
	"time"
)

func TestResourceHintFactors(t *testing.T) {
	cases := []struct {
		name    string
		hints   map[string]string
		wantCap float64
		wantLat float64
	}{
		{"none", nil, 1, 1},
		{"cpu", map[string]string{"cpu": "degraded"}, 0.8, 1},
		{"cpu+memory", map[string]string{"cpu": "degraded", "memory": "degraded"}, 0.72, 1},
		{"network", map[string]string{"network_latency": "elevated"}, 1, 1.2},
		{"network high", map[string]string{"network_latency": "high"}, 1, 1.5},
		{"unknown is ignored", map[string]string{"gpu": "melted", "cpu": "fine"}, 1, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			capF, latF := resourceHintFactors(tc.hints)
			// Products of percentages carry float rounding (0.8*0.9).
			if math.Abs(capF-tc.wantCap) > 1e-9 || math.Abs(latF-tc.wantLat) > 1e-9 {
				t.Errorf("resourceHintFactors(%v) = (%v, %v), want (%v, %v)", tc.hints, capF, latF, tc.wantCap, tc.wantLat)
			}
		})
	}
}

// TestResourceDegradationPresetChangesTheNumbers: the preset used to be
// decoration (a hint map nothing read). With the same target load, applying
// the hints must raise utilisation and predicted latency, and the notes must
// state that they are assumptions.
func TestResourceDegradationPresetChangesTheNumbers(t *testing.T) {
	rep := deterministicReport("resource-hints", 12000, 0, 90*time.Second, 200,
		20*time.Millisecond, 40*time.Millisecond, 60*time.Millisecond, 25*time.Millisecond, nil)
	m, err := Fit(rep, FitOptions{})
	if err != nil {
		t.Fatalf("Fit: %v", err)
	}

	degraded, err := Preset("resource-degradation", m)
	if err != nil {
		t.Fatalf("Preset: %v", err)
	}
	if len(degraded.ResourceHint) == 0 {
		t.Fatal("the preset no longer carries resource hints")
	}
	plain := degraded
	plain.Name = "plain-same-load"
	plain.ResourceHint = nil

	resDegraded, err := Simulate(m, degraded, 42)
	if err != nil {
		t.Fatalf("Simulate degraded: %v", err)
	}
	resPlain, err := Simulate(m, plain, 42)
	if err != nil {
		t.Fatalf("Simulate plain: %v", err)
	}

	if resDegraded.Summary.Utilization.P50 <= resPlain.Summary.Utilization.P50 {
		t.Errorf("resource hints did not raise utilisation: degraded %v vs plain %v",
			resDegraded.Summary.Utilization.P50, resPlain.Summary.Utilization.P50)
	}
	if resDegraded.Summary.P99MS.P50 <= resPlain.Summary.P99MS.P50 {
		t.Errorf("resource hints did not raise predicted p99: degraded %v vs plain %v",
			resDegraded.Summary.P99MS.P50, resPlain.Summary.P99MS.P50)
	}

	stated := false
	for _, n := range resDegraded.Notes {
		if strings.Contains(n, "resource hints applied as ASSUMPTIONS") {
			stated = true
		}
	}
	if !stated {
		t.Errorf("degraded result does not state the assumption: %v", resDegraded.Notes)
	}
}

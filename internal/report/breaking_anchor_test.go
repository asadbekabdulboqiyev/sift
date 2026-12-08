package report

import (
	"math"
	"testing"
	"time"
)

// TestForecastAnchorsLikeTwin pins the 2026-12-08 unification (audit C1):
// Forecast must anchor utilisation exactly as internal/twin does —
// queueScale = p50/ln2, u0 = 1 - queueScale/p99 (twin model.go) — instead
// of the old p50-as-service-time anchoring that disagreed with the twin by
// >10x on this synthetic point (1,564 rps twin vs 20,000 rps old breaking).
func TestForecastAnchorsLikeTwin(t *testing.T) {
	// Same operating point as twin's syntheticReport: 1000 rps, p50 15ms,
	// p99 60ms, 0.1% errors, 20 users.
	r := Report{
		ActiveUsers:   20,
		TotalRequests: 60_000,
		RPS:           1000,
		ErrorRatePct:  0.1,
		Overall: StepReport{
			P50: 15 * time.Millisecond,
			P95: 40 * time.Millisecond,
			P99: 60 * time.Millisecond,
		},
	}
	bp := Forecast(r)
	if bp.Status != "measurable" {
		t.Fatalf("status = %q (%s), want measurable", bp.Status, bp.Reason)
	}

	// Twin capacity for this point: rps / clamp(1-(p50/ln2)/p99).
	u0 := 1 - (15/math.Ln2)/60
	twinCapacity := 1000 / u0 // ≈1565

	// The breaking forecast's crash point sits just below capacity
	// (crashRho<1), so it must land within 20% of the twin capacity —
	// the old anchoring put it at ~19,300 (12x off).
	if bp.EstimatedCrashRPS < 0.8*twinCapacity || bp.EstimatedCrashRPS > 1.2*twinCapacity {
		t.Fatalf("EstimatedCrashRPS = %.1f, twin capacity = %.1f (u0=%.3f): forecasts diverged again",
			bp.EstimatedCrashRPS, twinCapacity, u0)
	}

	// The projected curve must pass through the observed point: at the
	// current load (1000 rps) the curve p99 should be near the measured
	// 60ms, not near the old model's floor.
	found := false
	for _, c := range bp.Curve {
		if math.Abs(c.RPS-1000) <= 60 {
			found = true
			if c.P99MS < 40 || c.P99MS > 90 {
				t.Fatalf("curve near observed load: rps=%.1f p99=%.1fms, want near measured 60ms", c.RPS, c.P99MS)
			}
		}
	}
	if !found {
		t.Fatal("curve has no point near the observed 1000 rps")
	}
}

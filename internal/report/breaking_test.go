package report

import (
	"testing"
	"time"
)

func forecastSample() Report {
	return Report{
		ActiveUsers:   50,
		RPS:           500,
		ErrorRatePct:  0.2,
		TotalRequests: 20000,
		Overall: StepReport{
			P50: 40 * time.Millisecond,
			P99: 300 * time.Millisecond,
		},
	}
}

// TestForecastIsMeasurableAndOrdered pins the core promise: a healthy run
// yields a safe limit below the crash point, both above zero, with headroom
// above 1x and a curve to draw.
func TestForecastIsMeasurableAndOrdered(t *testing.T) {
	bp := Forecast(forecastSample())
	if bp.Status != "measurable" {
		t.Fatalf("status = %q (%s)", bp.Status, bp.Reason)
	}
	if bp.MaxSafeUsers <= 0 || bp.EstimatedCrashUsers <= bp.MaxSafeUsers {
		t.Fatalf("safe %d, crash %d", bp.MaxSafeUsers, bp.EstimatedCrashUsers)
	}
	if bp.EstimatedCrashUsers <= bp.CurrentUsers {
		t.Fatalf("crash %d is not above the current load %d", bp.EstimatedCrashUsers, bp.CurrentUsers)
	}
	if bp.HeadroomMultiplier <= 1 {
		t.Fatalf("headroom = %v", bp.HeadroomMultiplier)
	}
	if bp.MaxSafeRPS <= 0 || bp.EstimatedCrashRPS <= bp.MaxSafeRPS {
		t.Fatalf("safe rps %v, crash rps %v", bp.MaxSafeRPS, bp.EstimatedCrashRPS)
	}
	if len(bp.Curve) == 0 {
		t.Fatal("no projected curve")
	}
	for i := 1; i < len(bp.Curve); i++ {
		if bp.Curve[i].P99MS < bp.Curve[i-1].P99MS {
			t.Fatalf("curve p99 decreases at %d: %v -> %v", i, bp.Curve[i-1].P99MS, bp.Curve[i].P99MS)
		}
	}
}

// TestForecastHonestWhenUnmeasurable: with no requests there is no curve to
// fit, and the result must say so instead of inventing numbers.
func TestForecastHonestWhenUnmeasurable(t *testing.T) {
	r := forecastSample()
	r.TotalRequests = 5
	bp := Forecast(r)
	if bp.Status != "not_measurable" || bp.Reason == "" {
		t.Fatalf("status = %q, reason = %q", bp.Status, bp.Reason)
	}
	if bp.MaxSafeUsers != 0 || bp.EstimatedCrashUsers != 0 || bp.HeadroomMultiplier != 0 {
		t.Fatalf("unmeasurable run carries numbers: %+v", bp)
	}
}

// TestForecastErrorRateCapsSafeLoad: an error rate already above the safe
// threshold must cap the safe limit at the current load, and a high error rate
// must make the crash point the current load with an error bottleneck.
func TestForecastErrorRateCapsSafeLoad(t *testing.T) {
	r := forecastSample()
	r.ErrorRatePct = 2
	bp := Forecast(r)
	if bp.MaxSafeUsers > bp.CurrentUsers {
		t.Fatalf("safe %d exceeds the current load %d at 2%% errors", bp.MaxSafeUsers, bp.CurrentUsers)
	}
	r.ErrorRatePct = 8
	bp = Forecast(r)
	if bp.EstimatedCrashUsers > bp.CurrentUsers {
		t.Fatalf("crash %d exceeds the current load %d at 8%% errors", bp.EstimatedCrashUsers, bp.CurrentUsers)
	}
	if bp.BottleneckSignal != "Error rate spike" {
		t.Fatalf("bottleneck = %q", bp.BottleneckSignal)
	}
	if bp.HeadroomMultiplier > 1 {
		t.Fatalf("headroom = %v at 8%% errors", bp.HeadroomMultiplier)
	}
}

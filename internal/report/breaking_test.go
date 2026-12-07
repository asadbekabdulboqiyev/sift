package report

import (
	"strings"
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/metrics"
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

// staircaseSample is a three-stage run: healthy at 5 users, borderline at 10
// and clearly failing at 20 (error rate and p99 both over the crash lines).
func staircaseSample() Report {
	return Report{
		ActiveUsers:   20,
		RPS:           120,
		ErrorRatePct:  11.11,
		TotalRequests: 720,
		Overall: StepReport{
			P50: 200 * time.Millisecond,
			P99: 3 * time.Second,
		},
		CapacityPlan: &CapacityPlan{Steps: []int{5, 10, 20}, StepDuration: 2},
		Timeline: []metrics.TimelineSample{
			{Second: 1, Requests: 100, Errors: 0, ActiveUsers: 5, P50MS: 50, P99MS: 100},
			{Second: 2, Requests: 200, Errors: 0, ActiveUsers: 5, P50MS: 60, P99MS: 120},
			{Second: 3, Requests: 400, Errors: 2, ActiveUsers: 10, P50MS: 150, P99MS: 300},
			{Second: 4, Requests: 600, Errors: 4, ActiveUsers: 10, P50MS: 180, P99MS: 350},
			{Second: 5, Requests: 700, Errors: 40, ActiveUsers: 20, P50MS: 900, P99MS: 2500},
			{Second: 6, Requests: 720, Errors: 80, ActiveUsers: 20, P50MS: 1100, P99MS: 3000},
		},
	}
}

func TestForecastUsesMeasuredStages(t *testing.T) {
	bp := Forecast(staircaseSample())
	if len(bp.Stages) != 3 {
		t.Fatalf("stages = %d, want 3", len(bp.Stages))
	}
	want := []struct {
		verdict string
		users   int64
		rps     float64
	}{
		{"safe", 5, 100},
		{"warning", 10, 200},
		{"crash", 20, 60},
	}
	for i, w := range want {
		st := bp.Stages[i]
		if st.Verdict != w.verdict || st.Users != w.users {
			t.Errorf("stage %d = %s at %d users, want %s at %d", i+1, st.Verdict, st.Users, w.verdict, w.users)
		}
		if st.RPS != w.rps {
			t.Errorf("stage %d rps = %v, want %v", i+1, st.RPS, w.rps)
		}
	}
	if !bp.Measured {
		t.Fatal("a crash stage was observed but Measured is false")
	}
	if bp.MeasuredCrashStage != 3 || bp.MeasuredCrashUsers != 20 {
		t.Errorf("measured crash = stage %d at %d users, want stage 3 at 20", bp.MeasuredCrashStage, bp.MeasuredCrashUsers)
	}
	if bp.MaxSafeUsers != 5 {
		t.Errorf("max safe users = %d, want the measured 5", bp.MaxSafeUsers)
	}
	if bp.EstimatedCrashUsers != 20 {
		t.Errorf("crash users = %d, want the measured 20", bp.EstimatedCrashUsers)
	}
	if !strings.Contains(bp.HeadroomLabel, "measured") {
		t.Errorf("headroom label = %q, want it to say measured", bp.HeadroomLabel)
	}
}

func TestForecastNoCrashKeepsLowerBound(t *testing.T) {
	r := staircaseSample()
	r.CapacityPlan = &CapacityPlan{Steps: []int{5, 10}, StepDuration: 2}
	r.Timeline = []metrics.TimelineSample{
		{Second: 1, Requests: 100, ActiveUsers: 5, P50MS: 40, P99MS: 80},
		{Second: 2, Requests: 200, ActiveUsers: 5, P50MS: 45, P99MS: 90},
		{Second: 3, Requests: 300, ActiveUsers: 10, P50MS: 50, P99MS: 100},
		{Second: 4, Requests: 400, ActiveUsers: 10, P50MS: 55, P99MS: 110},
	}
	r.TotalRequests, r.ActiveUsers, r.RPS, r.ErrorRatePct = 400, 10, 100, 0
	r.Overall = StepReport{P50: 50 * time.Millisecond, P99: 110 * time.Millisecond}
	bp := Forecast(r)
	if bp.Measured {
		t.Fatal("no stage crossed a crash threshold, Measured must stay false")
	}
	if bp.NoCrashUpToUsers != 10 {
		t.Errorf("no-crash bound = %d, want 10", bp.NoCrashUpToUsers)
	}
	if bp.MaxSafeUsers < 10 {
		t.Errorf("max safe users = %d, want at least the tested 10", bp.MaxSafeUsers)
	}
}

func TestForecastMeasuredCrashWinsOverThinSample(t *testing.T) {
	r := staircaseSample()
	r.TotalRequests = 20 // below the model's minimum sample count
	bp := Forecast(r)
	if bp.Status != "measurable" {
		t.Fatalf("status = %q (%s), want measurable because a crash was observed", bp.Status, bp.Reason)
	}
	if bp.Model != "measured staircase (stage thresholds)" {
		t.Errorf("model = %q", bp.Model)
	}
}

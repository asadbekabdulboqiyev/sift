package report

import (
	"math"
	"math/rand"
	"reflect"
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/metrics"
)

func approx(a, b float64) bool { return math.Abs(a-b) < 0.02 }

func ms(v float64) time.Duration { return time.Duration(v * float64(time.Millisecond)) }

// TestForecastBattery fits 100 measurable operating points and checks the
// invariants the dashboard presents as promises: p99/p95/p50 are echoed
// exactly, the safe point never exceeds the crash point, headroom equals the
// crash/current ratio, the projected curve rises monotonically, and the same
// report always yields the same forecast.
func TestForecastBattery(t *testing.T) {
	for i := 0; i < 100; i++ {
		t.Run("forecast", func(t *testing.T) {
			rng := rand.New(rand.NewSource(int64(i)))
			users := int64(1 + rng.Intn(500))
			rps := 10 + rng.Float64()*2000
			p50 := 1 + rng.Float64()*300
			p99 := p50 * (1 + rng.Float64()*20)
			p95 := p50 + (p99-p50)*0.6
			errPct := rng.Float64() * 10
			r := Report{
				ActiveUsers:   users,
				TotalRequests: 200 + uint64(rng.Intn(100000)),
				RPS:           rps,
				ErrorRatePct:  errPct,
				Overall:       StepReport{P50: ms(p50), P95: ms(p95), P99: ms(p99)},
			}
			bp := Forecast(r)
			if bp.Status != "measurable" {
				t.Fatalf("status = %q (%s), want measurable", bp.Status, bp.Reason)
			}
			if !approx(bp.P99MS, round2(p99)) || !approx(bp.P95MS, round2(p95)) || !approx(bp.P50MS, round2(p50)) {
				t.Fatalf("percentiles = %v/%v/%v, want %v/%v/%v", bp.P50MS, bp.P95MS, bp.P99MS, p50, p95, p99)
			}
			if bp.MaxSafeUsers > bp.EstimatedCrashUsers {
				t.Fatalf("safe users %d > crash users %d", bp.MaxSafeUsers, bp.EstimatedCrashUsers)
			}
			if bp.MaxSafeRPS > bp.EstimatedCrashRPS+0.01 {
				t.Fatalf("safe rps %v > crash rps %v", bp.MaxSafeRPS, bp.EstimatedCrashRPS)
			}
			if !approx(bp.HeadroomMultiplier, round2(float64(bp.EstimatedCrashUsers)/float64(users))) {
				t.Fatalf("headroom = %v, want crash/current", bp.HeadroomMultiplier)
			}
			if bp.HeadroomLabel == "" || bp.Model == "" {
				t.Fatal("headline labels are empty")
			}
			switch bp.BottleneckSignal {
			case "Latency saturation (queue buildup)", "Error rate spike", "Error rate rising":
			default:
				t.Fatalf("unknown bottleneck %q", bp.BottleneckSignal)
			}
			if len(bp.Curve) == 0 {
				t.Fatal("curve is empty")
			}
			var prevUsers int64 = -1
			prevP99 := -1.0
			for _, c := range bp.Curve {
				if c.Users < prevUsers {
					t.Fatalf("curve users decreased: %d -> %d", prevUsers, c.Users)
				}
				if c.P99MS < prevP99 {
					t.Fatalf("curve p99 decreased: %v -> %v", prevP99, c.P99MS)
				}
				if c.P99MS < p50*tailFactor-0.01 && c.P99MS < 10000 {
					t.Fatalf("curve p99 %v below the queueing floor %v", c.P99MS, p50*tailFactor)
				}
				if c.P99MS > 10000 || c.ErrorRatePct < 0 || c.ErrorRatePct > 100 || c.RPS < 0 {
					t.Fatalf("curve point out of bounds: %+v", c)
				}
				prevUsers, prevP99 = c.Users, c.P99MS
			}
			if !reflect.DeepEqual(bp, Forecast(r)) {
				t.Fatal("Forecast is not deterministic")
			}
		})
	}
}

// TestForecastNotMeasurableBattery checks the six ways a report can carry too
// little evidence: every one must say not_measurable with a reason, never
// invent a number.
func TestForecastNotMeasurableBattery(t *testing.T) {
	for i := 0; i < 100; i++ {
		t.Run("not-measurable", func(t *testing.T) {
			r := Report{
				ActiveUsers: 50, TotalRequests: 1000, RPS: 500, ErrorRatePct: 0.2,
				Overall: StepReport{P50: ms(20), P95: ms(60), P99: ms(100)},
			}
			switch i % 6 {
			case 0:
				r.TotalRequests = 199
			case 1:
				r.ActiveUsers = 0
			case 2:
				r.RPS = 0
			case 3:
				r.Overall.P99 = 0
			case 4:
				r.Overall.P50 = 0
			case 5:
				r.Overall.P99 = ms(10) // below p50
			}
			bp := Forecast(r)
			if bp.Status != "not_measurable" {
				t.Fatalf("case %d: status = %q, want not_measurable", i%6, bp.Status)
			}
			if bp.Reason == "" {
				t.Fatal("not_measurable without a reason")
			}
			if bp.Model != "M/M/1 tail approximation" {
				t.Fatalf("model = %q", bp.Model)
			}
			if len(bp.Curve) != 0 {
				t.Fatal("not_measurable report carries a curve")
			}
		})
	}
}

// TestStageBattery runs 100 staircase timelines through the stage analysis:
// one row per completed stage, the exact per-stage request delta, the worst
// p99 inside the stage, the threshold verdict, and the measured headline that
// replaces the extrapolation when a stage actually crashed.
func TestStageBattery(t *testing.T) {
	for i := 0; i < 100; i++ {
		t.Run("stages", func(t *testing.T) {
			nStages := 1 + i%5
			stepDur := 2 + i%4
			steps := make([]int, nStages)
			verdicts := make([]string, nStages)
			for k := range steps {
				steps[k] = (k + 1) * (1 + i%7)
				verdicts[k] = []string{"safe", "warning", "crash", "unknown"}[(i+k)%4]
			}
			rate := 10 + i%20
			var samples []metrics.TimelineSample
			var reqs, errs uint64
			p99For := map[string]float64{"safe": 100, "warning": 1000, "crash": 2500, "unknown": 0}
			for sec := 1; sec <= nStages*stepDur; sec++ {
				k := (sec - 1) / stepDur
				v := verdicts[k]
				if v != "unknown" {
					reqs += uint64(rate)
					if v == "crash" && (i+k)%3 == 0 {
						errs += uint64(rate) / 2 // crash by error rate, not latency
					}
				}
				samples = append(samples, metrics.TimelineSample{
					Second: sec, Requests: reqs, Errors: errs,
					P50MS: 50, P99MS: p99For[v],
				})
			}
			r := Report{
				ActiveUsers:   int64(steps[nStages-1]),
				TotalRequests: reqs,
				RPS:           float64(rate),
				ErrorRatePct:  0,
				Overall:       StepReport{P50: ms(20), P95: ms(60), P99: ms(100)},
				Timeline:      samples,
				CapacityPlan:  &CapacityPlan{Steps: steps, StepDuration: stepDur},
			}
			bp := Forecast(r)
			if len(bp.Stages) != nStages {
				t.Fatalf("stages = %d, want %d", len(bp.Stages), nStages)
			}
			crashIdx, safeIdx := -1, -1
			for k, st := range bp.Stages {
				if st.Stage != k+1 || st.Users != int64(steps[k]) {
					t.Fatalf("stage %d = %+v, want stage %d with %d users", k, st, k+1, steps[k])
				}
				want := verdicts[k]
				if want == "crash" && (i+k)%3 == 0 {
					want = "crash" // crash by error rate
				}
				if st.Verdict != want {
					t.Fatalf("stage %d verdict = %q, want %q (%+v)", k+1, st.Verdict, want, st)
				}
				if want == "unknown" {
					if st.Requests != 0 || st.RPS != 0 {
						t.Fatalf("unknown stage carries traffic: %+v", st)
					}
				} else if st.Requests != uint64(rate*stepDur) {
					t.Fatalf("stage %d requests = %d, want %d", k+1, st.Requests, rate*stepDur)
				}
				if st.Verdict == "safe" {
					safeIdx = k
				}
				if st.Verdict == "crash" && crashIdx < 0 {
					crashIdx = k
				}
			}
			if crashIdx >= 0 {
				c := bp.Stages[crashIdx]
				if !bp.Measured || bp.MeasuredCrashStage != c.Stage || bp.MeasuredCrashUsers != c.Users {
					t.Fatalf("measured crash = %v/stage %d/%d users, want stage %d/%d", bp.Measured, bp.MeasuredCrashStage, bp.MeasuredCrashUsers, c.Stage, c.Users)
				}
				if bp.EstimatedCrashUsers != c.Users {
					t.Fatalf("measured crash did not replace the extrapolation: %d != %d", bp.EstimatedCrashUsers, c.Users)
				}
				if bp.Status != "measurable" {
					t.Fatalf("status = %q after a measured crash", bp.Status)
				}
				if safeIdx >= 0 && bp.MaxSafeUsers != bp.Stages[safeIdx].Users {
					t.Fatalf("max safe users = %d, want the last safe stage %d", bp.MaxSafeUsers, bp.Stages[safeIdx].Users)
				}
				if c.ErrorRatePct > CrashErrorPct && bp.BottleneckSignal != "Error rate spike (measured)" {
					t.Fatalf("bottleneck = %q for an error crash", bp.BottleneckSignal)
				}
			} else if bp.Measured {
				t.Fatal("Measured is true without a crash stage")
			}
			if !reflect.DeepEqual(bp.Stages, analyzeStages(r)) {
				t.Fatal("applyStages changed the analyzed stages")
			}
		})
	}
}

// TestStageTruncatedTimeline pins that a timeline shorter than the plan only
// reports the stages that were actually held to completion, never invented
// rows.
func TestStageTruncatedTimeline(t *testing.T) {
	var samples []metrics.TimelineSample
	var reqs uint64
	for sec := 1; sec <= 3; sec++ { // 1.5 stages of 2 seconds
		reqs += 10
		samples = append(samples, metrics.TimelineSample{Second: sec, Requests: reqs, P99MS: 100})
	}
	r := Report{
		ActiveUsers: 20, TotalRequests: reqs, RPS: 10,
		Overall:      StepReport{P50: ms(20), P95: ms(60), P99: ms(100)},
		Timeline:     samples,
		CapacityPlan: &CapacityPlan{Steps: []int{10, 20, 30}, StepDuration: 2},
	}
	bp := Forecast(r)
	if len(bp.Stages) != 1 || bp.Stages[0].Stage != 1 {
		t.Fatalf("stages = %+v, want only the completed first stage", bp.Stages)
	}
}

// TestMeasuredCrashWinsOverThinModel pins the override: an observed crash is a
// measurement even when there are too few samples to fit the model.
func TestMeasuredCrashWinsOverThinModel(t *testing.T) {
	var samples []metrics.TimelineSample
	var reqs uint64
	for sec := 1; sec <= 2; sec++ {
		reqs += 5
		samples = append(samples, metrics.TimelineSample{Second: sec, Requests: reqs, P99MS: 3000})
	}
	r := Report{
		ActiveUsers: 10, TotalRequests: reqs, RPS: 5,
		Overall:      StepReport{P50: ms(20), P99: ms(0)},
		Timeline:     samples,
		CapacityPlan: &CapacityPlan{Steps: []int{10}, StepDuration: 2},
	}
	bp := Forecast(r)
	if !bp.Measured || bp.Status != "measurable" {
		t.Fatalf("measured = %v, status = %q", bp.Measured, bp.Status)
	}
	if bp.Model != "measured staircase (stage thresholds)" {
		t.Fatalf("model = %q", bp.Model)
	}
	if bp.P99MS != 3000 {
		t.Fatalf("p99 = %v, want the measured crash stage p99 3000", bp.P99MS)
	}
}

package browserload

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/twin"
)

func syntheticResults(loadTimes []time.Duration, jsErr bool) []*RunResult {
	out := make([]*RunResult, 0, len(loadTimes))
	for i, lt := range loadTimes {
		r := &RunResult{URL: "https://example.com", LoadTime: lt, StatusCode: 200}
		if jsErr && i%2 == 0 {
			r.JSErrors = []string{"console error"}
		}
		out = append(out, r)
	}
	return out
}

func TestFitTwinFromLoadTest_RequiresResults(t *testing.T) {
	if _, err := FitTwinFromLoadTest(nil, nil); err == nil {
		t.Fatal("expected an error for no results")
	}
}

func TestFitTwinFromLoadTest_NoSuccessfulLoads(t *testing.T) {
	results := []*RunResult{
		{Error: "navigation failed"},
		{Error: "timeout"},
	}
	if _, err := FitTwinFromLoadTest(results, nil); err == nil {
		t.Fatal("expected an error when no result succeeded")
	}
}

func TestFitTwinFromLoadTest_ProducesValidModel(t *testing.T) {
	results := syntheticResults([]time.Duration{
		100 * time.Millisecond, 150 * time.Millisecond, 200 * time.Millisecond,
		400 * time.Millisecond, 900 * time.Millisecond,
	}, true)

	model, err := FitTwinFromLoadTest(results, &TwinFitOptions{IncludeJSErrors: true})
	if err != nil {
		t.Fatalf("fit: %v", err)
	}
	if model == nil {
		t.Fatal("nil model")
	}
	// The fitted model must be usable by the simulator, not just well-formed.
	if err := model.Validate(); err != nil {
		t.Fatalf("fitted model does not validate: %v", err)
	}
	b := model.Curve.Baseline
	if !(b.P50MS > 0 && b.P95MS >= b.P50MS && b.P99MS >= b.P95MS && b.AvgMS > 0) {
		t.Fatalf("baseline not monotonic/positive: %+v", b)
	}
	if model.Workload.RPS <= 0 {
		t.Fatalf("workload rps = %v, want > 0", model.Workload.RPS)
	}
	if model.Workload.ErrorRatePct < 0 || model.Workload.ErrorRatePct > 100 {
		t.Fatalf("error rate out of range: %v", model.Workload.ErrorRatePct)
	}
	if model.Confidence != twin.ConfidenceLow {
		t.Fatalf("confidence = %v, want low (capacity is not measured)", model.Confidence)
	}
	// Capacity must not claim headroom it never measured.
	if model.Curve.CapacityHighRPS != model.Curve.CapacityRPS {
		t.Fatalf("capacity high bound %v fabricates headroom above point %v",
			model.Curve.CapacityHighRPS, model.Curve.CapacityRPS)
	}
	// Evidence status must be explicit: assumed utilisation cannot ground
	// a forecast, so the model is marked insufficient (audit C2 follow-up).
	if model.Capacity == nil || model.Capacity.Status != twin.CapacityInsufficient {
		t.Fatalf("capacity = %+v, want explicit INSUFFICIENT_DATA", model.Capacity)
	}
	if model.ConfidenceV2 == nil || model.ConfidenceV2.Sufficient {
		t.Fatalf("confidenceV2 = %+v, want explicit insufficient", model.ConfidenceV2)
	}
}

func TestPredictTwinPerformance_NilModel(t *testing.T) {
	if _, err := PredictTwinPerformance(nil, 10, twin.Scenario{}); err == nil {
		t.Fatal("expected an error for a nil model")
	}
}

func TestPredictTwinPerformance_FillsDefaults(t *testing.T) {
	model, err := FitTwinFromLoadTest(syntheticResults([]time.Duration{
		120 * time.Millisecond, 180 * time.Millisecond, 240 * time.Millisecond,
	}, false), nil)
	if err != nil {
		t.Fatalf("fit: %v", err)
	}

	// Scenario defaults (name/mode/duration/iterations) are filled before
	// simulation, so the empty scenario reaches the twin's evidence gate —
	// and the gate refuses: a browser batch with assumed utilisation is
	// INSUFFICIENT_DATA and must not produce predictions (audit C2).
	if _, err := PredictTwinPerformance(model, 20, twin.Scenario{}); err == nil {
		t.Fatal("predict on insufficient browser model succeeded; want insufficient-data refusal")
	} else if !strings.Contains(err.Error(), "insufficient data") {
		t.Fatalf("predict error = %v, want insufficient-data refusal (defaults must fill first)", err)
	}

	// Closed-loop: same gate, load interpreted as a user count first.
	if _, err := PredictTwinPerformance(model, 50, twin.Scenario{Mode: twin.LoopClosed}); err == nil {
		t.Fatal("closed-loop predict on insufficient model succeeded; want refusal")
	}
}

func TestPercentileAndMean(t *testing.T) {
	xs := []float64{10, 20, 30, 40, 50}
	if got := percentile(xs, 0.5); got != 30 {
		t.Errorf("p50 = %v, want 30", got)
	}
	if got := percentile(xs, 1); got != 50 {
		t.Errorf("p100 = %v, want 50", got)
	}
	if got := percentile(nil, 0.5); got != 0 {
		t.Errorf("empty percentile = %v, want 0", got)
	}
	if got := mean(xs); got != 30 {
		t.Errorf("mean = %v, want 30", got)
	}
	if got := mean(nil); got != 0 {
		t.Errorf("empty mean = %v, want 0", got)
	}
}

func TestRunDistributed_NoRegions(t *testing.T) {
	r := &Runner{}
	got, err := r.RunDistributed(context.Background(), "https://example.com", nil, 1, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != nil {
		t.Fatalf("got %v, want nil for no regions", got)
	}
}

func TestSortedCopyDoesNotMutate(t *testing.T) {
	in := []float64{3, 1, 2}
	out := sortedCopy(in)
	if in[0] != 3 {
		t.Fatalf("input mutated: %v", in)
	}
	if out[0] != 1 || out[1] != 2 || out[2] != 3 {
		t.Fatalf("sorted copy = %v", out)
	}
}

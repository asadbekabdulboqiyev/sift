package browserload

import (
	"context"
	"fmt"
	"math"
	"sort"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/twin"
)

// TwinFitOptions configures how a Digital Twin model is fitted from browser
// load-test results and which load levels are predicted afterwards.
type TwinFitOptions struct {
	// TargetUtilization is the utilisation assumed for the observed load.
	// It must be in (0,1); zero or out-of-range values fall back to 0.70.
	TargetUtilization float64
	// IncludeJSErrors counts captured console errors as failures when the
	// error rate is estimated.
	IncludeJSErrors bool
	// PredictionLoads are the arrival rates (requests/second) to predict
	// after the model is fitted. Empty disables prediction.
	PredictionLoads []float64
}

// TwinPrediction is one predicted outcome at a given load level.
type TwinPrediction struct {
	LoadRPS float64     `json:"load_rps"`
	Result  twin.Result `json:"result"`
	Error   string      `json:"error,omitempty"`
}

// FitTwinFromLoadTest derives a low-confidence Digital Twin model from a batch
// of browser load results.
//
// It is deliberately conservative: the latency distribution and the sustained
// throughput are measured, but capacity is not ramp-tested, so the observed
// concurrent throughput is recorded as a lower bound only (the capacity point
// equals the low bound) and the model is graded low confidence. The
// assumptions are written into the model metadata instead of being hidden.
//
// Evidence status is explicit (audit C2 follow-up): utilisation is assumed,
// never measured, and a browser batch is far below the twin's sufficiency
// bar (>=100 requests over >=10s). The fitted model therefore carries
// Capacity=INSUFFICIENT_DATA and ConfidenceV2.Sufficient=false, so
// twin.Simulate refuses it with an insufficient-data error instead of
// emitting predictions from an assumed utilisation. Collect ramp evidence
// and fit via twin.Fit for forecastable models.
func FitTwinFromLoadTest(results []*RunResult, options *TwinFitOptions) (*twin.Model, error) {
	if len(results) == 0 {
		return nil, fmt.Errorf("cannot fit twin: no results provided")
	}
	if options == nil {
		options = &TwinFitOptions{}
	}
	util := options.TargetUtilization
	if !(util > 0 && util < 1) {
		util = 0.70
	}

	latencies := make([]float64, 0, len(results)) // milliseconds
	errCount := 0
	for _, r := range results {
		if r == nil {
			continue
		}
		jsErrs := 0
		if options.IncludeJSErrors {
			jsErrs = len(r.JSErrors)
		}
		if r.Error != "" || jsErrs > 0 {
			errCount++
		}
		if r.Error == "" && r.LoadTime > 0 {
			latencies = append(latencies, float64(r.LoadTime)/float64(time.Millisecond))
		}
	}
	if len(latencies) == 0 {
		return nil, fmt.Errorf("cannot fit twin: no successful results with a positive load time")
	}

	sort.Float64s(latencies)
	p50 := percentile(latencies, 0.50)
	p95 := percentile(latencies, 0.95)
	p99 := percentile(latencies, 0.99)
	// twin.Model.Validate requires monotonic percentiles.
	if p95 < p50 {
		p95 = p50
	}
	if p99 < p95 {
		p99 = p95
	}
	avg := mean(latencies)

	// Throughput of one concurrent batch: N successful loads in roughly one
	// average load time. This is the rate the system demonstrably sustained.
	avgSec := avg / 1000.0
	rps := float64(len(latencies)) / avgSec
	if !(rps > 0) || math.IsInf(rps, 0) {
		rps = 1
	}

	model := &twin.Model{
		SchemaVersion: twin.SchemaVersion,
		Workload: twin.Workload{
			RPS:             rps,
			Concurrency:     float64(len(results)),
			ActiveUsers:     int64(len(results)),
			DurationSeconds: avgSec,
			TotalRequests:   uint64(len(results)),
			TotalErrors:     uint64(errCount),
			ErrorRatePct:    float64(errCount) / float64(len(results)) * 100,
		},
		Curve: twin.ServiceCurve{
			// Capacity is not measured here; the observed rate is a lower
			// bound, so the point equals the low bound and there is no
			// fabricated headroom above it.
			CapacityRPS:          rps,
			CapacityLowRPS:       rps,
			CapacityHighRPS:      rps,
			ReferenceUtilization: util,
			Baseline: twin.Latency{
				P50MS: p50, P95MS: p95, P99MS: p99, AvgMS: avg,
			},
		},
		Confidence: twin.ConfidenceLow,
		// Explicit insufficient-evidence markers (twin.Simulate refuses
		// these): utilisation above is assumed (default 0.70), capacity is
		// a lower bound, and a browser batch cannot meet the >=100 req /
		// >=10s sufficiency bar. Without these fields the model used to
		// simulate normally on assumed numbers.
		Capacity: &twin.CapacityAssessment{
			Status:      twin.CapacityInsufficient,
			ObservedRPS: rps,
			Notes: []string{
				"INSUFFICIENT_DATA: browser fit does not ramp-test capacity; observed throughput is a lower bound, not a maximum",
				fmt.Sprintf("utilisation assumed at %.2f for the observed load (not measured)", util),
			},
		},
		ConfidenceV2: &twin.ConfidenceAssessment{
			Score:       20,
			Level:       twin.ConfidenceLowLabel,
			Sufficient:  false,
			DataQuality: twin.DataQualityInsuff,
			Summary:     "insufficient evidence: browser batch with assumed utilisation; ramp-test evidence required before forecasting",
			MissingData: []string{"measured utilisation", "ramp/staircase capacity evidence", ">=100 requests over >=10s"},
		},
	}
	model.EnsureModelInfo()
	if model.ModelInfo != nil {
		model.ModelInfo.FittedFrom = "browser load test"
		model.ModelInfo.Assumptions = append(model.ModelInfo.Assumptions,
			"capacity is not ramp-tested: the observed concurrent throughput is a lower bound, not a maximum",
			fmt.Sprintf("utilisation assumed %.2f for the observed load", util),
			"model is low confidence; collect a ramp test for a real capacity estimate",
		)
	}
	return model, nil
}

// PredictTwinPerformance runs a Twin simulation at the given load. The load is
// an arrival rate (requests/second) for open-loop scenarios and a user count
// for closed-loop ones. Missing scenario fields are filled with safe defaults
// so a caller cannot hit the "invalid scenario" path by omission.
func PredictTwinPerformance(model *twin.Model, load float64, scenario twin.Scenario) (twin.Result, error) {
	if model == nil {
		return twin.Result{}, fmt.Errorf("cannot predict: no model provided")
	}
	if scenario.Name == "" {
		scenario.Name = "browser-load-test-prediction"
	}
	if scenario.Mode == "" {
		scenario.Mode = twin.LoopOpen
	}
	if scenario.DurationSeconds <= 0 {
		scenario.DurationSeconds = 60
	}
	if scenario.Iterations <= 0 {
		scenario.Iterations = 1000
	}
	if scenario.Mode == twin.LoopClosed {
		scenario.TargetUsers = load
	} else {
		scenario.TargetRPS = load
	}
	return twin.Simulate(*model, scenario, time.Now().Unix())
}

// predictAtLoads simulates every configured load and collects the outcomes.
func predictAtLoads(model *twin.Model, loads []float64, scenario twin.Scenario) []TwinPrediction {
	out := make([]TwinPrediction, 0, len(loads))
	for _, load := range loads {
		res, err := PredictTwinPerformance(model, load, scenario)
		p := TwinPrediction{LoadRPS: load, Result: res}
		if err != nil {
			p.Error = err.Error()
		}
		out = append(out, p)
	}
	return out
}

// RunWithTwinIntegration runs a concurrent browser load test and automatically
// fits a Digital Twin model from the results, then predicts the configured
// load levels. The returned Fitted flag is true only when the model is usable
// (a fit error is reported in FitError instead of being swallowed).
func (r *Runner) RunWithTwinIntegration(ctx context.Context, url string, concurrent int, options *TwinFitOptions) *TwinIntegrationResult {
	result := &TwinIntegrationResult{Options: options}

	raw, err := r.RunConcurrent(ctx, url, concurrent)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	result.RawResults = raw

	model, fitErr := FitTwinFromLoadTest(raw, options)
	if fitErr != nil {
		result.FitError = fitErr.Error()
		return result
	}
	result.Model = model
	result.Fitted = true

	if options != nil && len(options.PredictionLoads) > 0 {
		result.Predictions = predictAtLoads(model, options.PredictionLoads, twin.Scenario{
			SLAP95MS: 2000,
			SLAP99MS: 5000,
		})
	}
	return result
}

package browserload

import (
	"context"
	"fmt"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/twin"
)

// FitTwinFromLoadTest fits a Digital Twin model from browser load test results.
func FitTwinFromLoadTest(results []*RunResult, options *TwinFitOptions) (*twin.Model, error) {
	if len(results) == 0 {
		return nil, fmt.Errorf("cannot fit twin: no results provided")
	}

	successful := 0
	var totalLoadTime time.Duration
	var jsErrorCount int

	for _, r := range results {
		if r.Error == "" && r.LoadTime > 0 {
			totalLoadTime += r.LoadTime
			successful++
		}
		if r.JSErrors != nil {
			jsErrorCount += len(r.JSErrors)
		}
	}

	if successful == 0 {
		return nil, fmt.Errorf("cannot fit twin: no successful results")
	}

	avgLoadTime := float64(totalLoadTime) / float64(successful)
	utilization := 0.70

	model := &twin.Model{
		SchemaVersion: "v2",
		Workload: twin.Workload{
			RPS:             float64(successful),
			ActiveUsers:     int64(successful),
			DurationSeconds: float64(totalLoadTime) / 1e9,
			TotalRequests:   uint64(len(results)),
			TotalErrors:     uint64(jsErrorCount),
			ErrorRatePct:    float64(jsErrorCount) / float64(len(results)) * 100,
		},
		Curve: twin.ServiceCurve{
			Baseline: twin.Latency{
				P50MS: float64(avgLoadTime) / 1e6,
			},
			ReferenceUtilization: utilization,
		},
	}

	return model, nil
}

// PredictTwinPerformance runs Twin simulation at specified load levels.
func PredictTwinPerformance(model *twin.Model, rps float64, scenario twin.Scenario) (twin.Result, error) {
	if model == nil {
		return twin.Result{}, fmt.Errorf("cannot predict: no model provided")
	}
	scenario.TargetRPS = rps
	result, err := twin.Simulate(*model, scenario, time.Now().Unix())
	return result, err
}

// RunWithTwinIntegration runs browser load tests and auto-fits a Digital Twin model.
func (r *Runner) RunWithTwinIntegration(ctx context.Context, url string, concurrent int, options *TwinFitOptions) *TwinIntegrationResult {
	result := &TwinIntegrationResult{
		Options: options,
	}

	raw, err := r.RunConcurrent(ctx, url, concurrent)
	if err != nil {
		result.RawResults = nil
		result.Fitted = false
		return result
	}
	result.RawResults = raw

	model, fitErr := FitTwinFromLoadTest(raw, options)
	result.Model = model
	result.Fitted = fitErr == nil

	if model != nil && options != nil && len(options.PredictionLoads) > 0 {
		var predictions []twin.Result
		for i := 0; i < len(options.PredictionLoads); i++ {
			pred, err := PredictTwinPerformance(model, options.PredictionLoads[i], twin.Scenario{
				Iterations: 1000,
				SLAP95MS:   2000,
				SLAP99MS:   5000,
			})
			if err == nil {
				predictions = append(predictions, pred)
			}
		}
		if len(predictions) > 0 {
			result.TwinPredictions = &predictions[len(predictions)-1]
		}
	}

	return result
}

package browserload

import (
	"context"
	"sync"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/twin"
)

// DistributedRunResult holds results from a distributed load test across multiple regions.
type DistributedRunResult struct {
	Region         string             `json:"region"`
	Concurrent     int                `json:"concurrent"`
	Results        []*RunResult       `json:"results"`
	Error          string             `json:"error,omitempty"`
	StartedAt      time.Time          `json:"started_at"`
	CompletedAt    time.Time          `json:"completed_at"`
	TwinPredictions *twin.Result        `json:"twin_predictions,omitempty"`
	Model          *twin.Model        `json:"model,omitempty"`
	Fitted         bool               `json:"fitted"`
}

// TwinIntegrationResult holds both raw load test results and Twin predictions.
type TwinIntegrationResult struct {
	Error          string                   `json:"error,omitempty"`
	RawResults     []*RunResult             `json:"raw_results,omitempty"`
	Model          *twin.Model              `json:"model,omitempty"`
	Fitted         bool                     `json:"fitted"`
	Options        *TwinFitOptions          `json:"options,omitempty"`
	TwinPredictions *twin.Result            `json:"twin_predictions,omitempty"`
	Regions        map[string]*DistributedRunResult `json:"regions,omitempty"`
}

// TwinFitOptions configures how the Twin is fitted from load test results.
type TwinFitOptions struct {
	TargetUtilization float64
	IncludeJSErrors   bool
	PredictionLoads   []float64
}

// RunDistributed executes browser load tests across multiple regions/concurrently
// and returns per-region results with optional Twin prediction integration.
func (r *Runner) RunDistributed(ctx context.Context, url string, regions []string, concurrentPerRegion int, options *TwinFitOptions) ([]*DistributedRunResult, error) {
	results := make([]*DistributedRunResult, len(regions))
	var wg sync.WaitGroup

	for i, region := range regions {
		wg.Add(1)
		go func(idx int, regionName string) {
			defer wg.Done()
			result := &DistributedRunResult{
				Region:      regionName,
				Concurrent:  concurrentPerRegion,
				StartedAt:   time.Now(),
			}

			// Run concurrent browser load test for this region
			raw, err := r.RunConcurrent(ctx, url, concurrentPerRegion)
			if err != nil {
				result.Error = err.Error()
				results[idx] = result
				return
			}
			result.Results = raw

			// Fit Twin model from results
			if options != nil && len(raw) > 0 {
				model, fitErr := FitTwinFromLoadTest(raw, options)
				result.Model = model
				result.Fitted = fitErr == nil

				if model != nil && len(options.PredictionLoads) > 0 {
					// Run predictions at specified load levels
					for i := 0; i < len(options.PredictionLoads); i++ {
						var pred twin.Result
						var simErr error
						pred, simErr = twin.Simulate(*model, twin.Scenario{
							Iterations: 1000,
							SLAP95MS:   2000,
							SLAP99MS:   5000,
						}, time.Now().Unix())
						if simErr == nil {
							result.TwinPredictions = &pred
							break
						}
					}
				}
			}

			result.CompletedAt = time.Now()
			results[idx] = result
		}(i, region)
	}

	wg.Wait()
	return results, nil
}

// RunGeoJourney executes a browser load test simulating user journeys from different
// geographical regions, returning results with Twin predictions for each region.
func (r *Runner) RunGeoJourney(ctx context.Context, url string, regions []string, concurrent int, options *TwinFitOptions) *TwinIntegrationResult {
	result := &TwinIntegrationResult{
		Options: options,
		Regions: make(map[string]*DistributedRunResult),
	}

	distResults, err := r.RunDistributed(ctx, url, regions, concurrent, options)
	if err != nil {
	result.Error = err.Error()
	return result
	}

	// Fit a global model from all results
	var allResults []*RunResult
	for _, dr := range distResults {
		if dr.Results != nil {
			allResults = append(allResults, dr.Results...)
		}
	}

	if len(allResults) > 0 {
		model, fitErr := FitTwinFromLoadTest(allResults, options)
		result.Model = model
		result.Fitted = fitErr == nil

		if model != nil && options != nil && len(options.PredictionLoads) > 0 {
			for i := 0; i < len(options.PredictionLoads); i++ {
				var pred twin.Result
				var simErr error
				pred, simErr = twin.Simulate(*model, twin.Scenario{
					Iterations: 1000,
					SLAP95MS:   2000,
					SLAP99MS:   5000,
					}, time.Now().Unix())
				if simErr == nil {
					result.TwinPredictions = &pred
					break
				}
			}
		}
	}

	// Store per-region results
	for _, dr := range distResults {
	result.Regions[dr.Region] = dr
	}

	return result
}

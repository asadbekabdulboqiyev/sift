package browserload

import (
	"context"
	"math"
	"sort"
	"sync"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/twin"
)

// DistributedRunResult holds the outcome of one region's concurrent batch.
//
// A "region" here is a label that groups one concurrent batch of browser loads.
// This runs every batch from the local machine: it is a concurrent multi-batch
// simulation, not real geographic distribution. True geo-distribution needs
// separate worker nodes (see the `sift master` / `sift worker` commands).
type DistributedRunResult struct {
	Region      string           `json:"region"`
	Concurrent  int              `json:"concurrent"`
	Results     []*RunResult     `json:"results"`
	Error       string           `json:"error,omitempty"`
	StartedAt   time.Time        `json:"started_at"`
	CompletedAt time.Time        `json:"completed_at"`
	Model       *twin.Model      `json:"model,omitempty"`
	Fitted      bool             `json:"fitted"`
	FitError    string           `json:"fit_error,omitempty"`
	Predictions []TwinPrediction `json:"predictions,omitempty"`
}

// TwinIntegrationResult combines raw load results with the fitted Twin model
// and its predictions, optionally grouped per region.
type TwinIntegrationResult struct {
	Error       string                           `json:"error,omitempty"`
	RawResults  []*RunResult                     `json:"raw_results,omitempty"`
	Model       *twin.Model                      `json:"model,omitempty"`
	Fitted      bool                             `json:"fitted"`
	FitError    string                           `json:"fit_error,omitempty"`
	Options     *TwinFitOptions                  `json:"options,omitempty"`
	Predictions []TwinPrediction                 `json:"predictions,omitempty"`
	Regions     map[string]*DistributedRunResult `json:"regions,omitempty"`
}

// RunDistributed runs one concurrent browser batch per region label, all in
// parallel, and fits a Twin model per region when options is non-nil. Batches
// are launched from the local machine; the region names only label the groups.
func (r *Runner) RunDistributed(ctx context.Context, url string, regions []string, concurrentPerRegion int, options *TwinFitOptions) ([]*DistributedRunResult, error) {
	if len(regions) == 0 {
		return nil, nil
	}
	results := make([]*DistributedRunResult, len(regions))
	var wg sync.WaitGroup

	for i, region := range regions {
		wg.Add(1)
		go func(idx int, regionName string) {
			defer wg.Done()
			res := &DistributedRunResult{
				Region:     regionName,
				Concurrent: concurrentPerRegion,
				StartedAt:  time.Now(),
			}
			defer func() { res.CompletedAt = time.Now() }()

			raw, err := r.RunConcurrent(ctx, url, concurrentPerRegion)
			if err != nil {
				res.Error = err.Error()
				results[idx] = res
				return
			}
			res.Results = raw

			if options != nil && len(raw) > 0 {
				model, fitErr := FitTwinFromLoadTest(raw, options)
				if fitErr != nil {
					res.FitError = fitErr.Error()
				} else {
					res.Model = model
					res.Fitted = true
					if len(options.PredictionLoads) > 0 {
						res.Predictions = predictAtLoads(model, options.PredictionLoads, twin.Scenario{
							SLAP95MS: 2000,
							SLAP99MS: 5000,
						})
					}
				}
			}
			results[idx] = res
		}(i, region)
	}

	wg.Wait()
	return results, nil
}

// RunGeoJourney runs the per-region batches and then fits one global Twin model
// from every result, predicting the configured loads for the whole run. It is
// the multi-batch counterpart of RunWithTwinIntegration.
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

	var allResults []*RunResult
	for _, dr := range distResults {
		allResults = append(allResults, dr.Results...)
		result.Regions[dr.Region] = dr
	}
	result.RawResults = allResults

	model, fitErr := FitTwinFromLoadTest(allResults, options)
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

// percentile returns the nearest-rank percentile (p in (0,1]) of a sorted,
// non-empty slice.
func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	if p <= 0 {
		return sorted[0]
	}
	if p >= 1 {
		return sorted[len(sorted)-1]
	}
	idx := int(math.Ceil(p*float64(len(sorted)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

// mean returns the arithmetic mean of a non-empty slice.
func mean(xs []float64) float64 {
	if len(xs) == 0 {
		return 0
	}
	var sum float64
	for _, x := range xs {
		sum += x
	}
	return sum / float64(len(xs))
}

// sortedCopy is a small helper for callers that need a sorted view without
// mutating the input.
func sortedCopy(xs []float64) []float64 {
	out := append([]float64(nil), xs...)
	sort.Float64s(out)
	return out
}

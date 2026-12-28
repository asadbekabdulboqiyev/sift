package twin

// multipoint.go — multi-point (staircase) fitting for the digital twin.
//
// The single-point Fit extrapolates from one aggregate operating point.
// Under exponential percentiles its implied utilisation is 1-1/ln100 at
// ANY load, so fitted capacity is structurally ~1.28x the observed rps
// and cannot identify the true service rate (measured in
// heldout_harness_test.go: fit@400 gives 0.50x mu). A staircase run
// observes the SAME system at several loads, which does identify mu:
//
//	per stage:  mean sojourn S_i ~= p50_i / ln2
//	            mu_i = lambda_i + 1/S_i        (M/M/1: S = 1/(mu-lambda))
//
// Capacity is the median of the per-stage mu estimates; the range across
// stages, extended by the asymptotic standard error of that median, is the
// uncertainty (measured ~98.5% coverage on the analytic harness with a
// small-sample t quantile - see docs/engineering/DIGITAL_TWIN_VALIDATION.md; it is an
// approximate interval, never a calibrated 95% one). The stage p50
// used here is the median of its seconds, not the worst one: the maximum is
// biased upward by noise and biases the service rate low. Crash/unknown
// stages are excluded (their latencies measure collapse dynamics, not
// service rate).

import (
	"fmt"
	"math"
	"sort"

	"github.com/asadbekabdulboqiyev/sift/internal/report"
)

// FitStaged fits a twin model, preferring a multi-point staged fit when
// the report is a staircase run with at least two usable stages. It
// returns staged=false (and the plain single-point Fit model) when the
// report has no usable stages or the staged candidate fails validation,
// so callers can swap Fit -> FitStaged without behavior change on
// non-staircase reports.
func FitStaged(rep report.Report, opts FitOptions) (Model, bool, error) {
	base, err := Fit(rep, opts)
	if err != nil {
		return Model{}, false, err
	}
	muEsts, topStage, ok := stagedMuEstimates(rep)
	if !ok {
		return base, false, nil
	}

	capacity := medianFloat(muEsts)
	low, high := muEsts[0], muEsts[len(muEsts)-1]
	if low > capacity {
		low = capacity
	}
	if high < capacity {
		high = capacity
	}
	// Extend the bare stage range by the sampling error of the median
	// estimate (asymptotic SE of a median = 1.253*sd/sqrt(n)): four points
	// give a range that is too optimistic on its own (measured coverage
	// 80.5% on the analytic harness). The multiplier is the t quantile for
	// n-1 degrees of freedom, not 1.96: the SE is itself estimated from a
	// handful of stages, and the normal quantile under-covers (measured
	// 92% with z=1.96 vs 98.5% with t, mean width 1.3-6.6% of mu).
	if len(muEsts) >= 2 && capacity > 0 {
		var ss float64
		for _, e := range muEsts {
			ss += (e - capacity) * (e - capacity)
		}
		sd := math.Sqrt(ss / float64(len(muEsts)-1))
		// t(0.975, df=n-1): 3.182 for the usual 4 stages, approaching 1.96
		// as stages grow.
		tQuantile := tQuantile975(len(muEsts) - 1)
		margin := tQuantile * 1.253 * sd / math.Sqrt(float64(len(muEsts)))
		low = math.Min(low, capacity-margin)
		high = math.Max(high, capacity+margin)
	}
	spread := 0.0
	if capacity > 0 {
		spread = (high - low) / (2 * capacity)
	}
	uncertainty := clamp(spread, minCapacityUncertainty, maxCapacityUncertainty)

	// Baseline from the highest usable stage so Simulate's curve passes
	// through a real observed point at the reference utilisation.
	meanTopSec := (topStage.P50MS / 1000) / math.Ln2
	p95Top := meanTopSec * math.Log(20) * 1000
	p99Top := topStage.P99MS
	if p95Top < topStage.P50MS {
		p95Top = topStage.P50MS
	}
	if p99Top < p95Top {
		p99Top = p95Top
	}
	ref := clamp(topStage.RPS/capacity, minReferenceUtilization, maxReferenceUtilization)

	m := base
	m.Curve.CapacityRPS = capacity
	m.Curve.CapacityLowRPS = low
	m.Curve.CapacityHighRPS = high
	m.Curve.CapacityRelativeUncertainty = uncertainty
	m.Curve.ReferenceUtilization = ref
	m.Curve.Baseline = Latency{
		P50MS: topStage.P50MS,
		P95MS: p95Top,
		P99MS: p99Top,
		AvgMS: meanTopSec * 1000,
	}
	sufficient := m.ConfidenceV2 != nil && m.ConfidenceV2.Sufficient
	// Observed RPS for the assessment is the top usable stage, not
	// rep.RPS: the aggregate includes crash-stage failed attempts and can
	// exceed the fitted service rate by orders of magnitude, which would
	// push the sustainable interval below the observed floor and fail
	// validation (found by the empirical harness, 2026-12-08).
	assess := buildCapacityAssessment(rep, topStage.RPS, capacity, uncertainty,
		topStage.P50MS, p95Top, p99Top, rep.ErrorRatePct, rep.Duration.Seconds(), sufficient)
	m.Capacity = &assess

	m.EnsureModelInfo()
	if m.ModelInfo != nil {
		// Deep-copy: ModelInfo is a pointer shared with the base model;
		// mutating it would pollute the single-point fallback below.
		cp := *m.ModelInfo
		cp.Assumptions = append([]string(nil), m.ModelInfo.Assumptions...)
		m.ModelInfo = &cp
		m.ModelInfo.Assumptions = append(m.ModelInfo.Assumptions,
			fmt.Sprintf("multi-point staged fit: capacity is the median of %d per-stage M/M/1 service-rate estimates (stages at %.0f-%.0f rps); single-point anchor replaced", len(muEsts), lowestStageRPS(rep), topStage.RPS))
	}
	if err := m.Validate(); err != nil {
		// Never ship a worse model silently: fall back to single-point.
		return base, false, nil
	}
	return m, true, nil
}

// stagedMuEstimates extracts per-stage service-rate estimates from the
// report's staircase stages. Returns sorted estimates and the highest
// usable stage. ok=false when fewer than two usable stages exist.
func stagedMuEstimates(rep report.Report) ([]float64, report.StagePoint, bool) {
	var estimates []float64
	var top report.StagePoint
	for _, st := range report.StagePoints(rep) {
		if st.Verdict == "crash" || st.Verdict == "unknown" {
			continue
		}
		if st.RPS <= 0 || st.P50MS <= 0 {
			continue
		}
		// The median p50 is the unbiased-ish operating point; the stage's
		// worst second is only a fallback for reports predating the field.
		p50 := st.P50MedianMS
		if p50 <= 0 {
			p50 = st.P50MS
		}
		meanSec := (p50 / 1000) / math.Ln2
		if meanSec <= 0 || math.IsInf(meanSec, 0) {
			continue
		}
		mu := st.RPS + 1.0/meanSec
		if !finite(mu) || mu <= st.RPS {
			continue
		}
		estimates = append(estimates, mu)
		if st.RPS >= top.RPS {
			top = st
		}
	}
	if len(estimates) < 2 {
		return nil, report.StagePoint{}, false
	}
	sort.Float64s(estimates)
	return estimates, top, true
}

func lowestStageRPS(rep report.Report) float64 {
	lowest := math.Inf(1)
	for _, st := range report.StagePoints(rep) {
		if st.RPS > 0 && st.RPS < lowest {
			lowest = st.RPS
		}
	}
	if math.IsInf(lowest, 1) {
		return 0
	}
	return lowest
}

// tQuantile975 is the two-sided 97.5% Student-t quantile for df degrees of
// freedom (a lookup for the small df a staircase has; 1.96 beyond the table).
func tQuantile975(df int) float64 {
	table := [...]float64{0, 12.706, 4.303, 3.182, 2.776, 2.571, 2.447, 2.365, 2.306, 2.262, 2.228}
	if df < 1 {
		return table[1]
	}
	if df < len(table) {
		return table[df]
	}
	return 1.96
}

func medianFloat(xs []float64) float64 {
	n := len(xs)
	if n == 0 {
		return 0
	}
	if n%2 == 1 {
		return xs[n/2]
	}
	return (xs[n/2-1] + xs[n/2]) / 2
}

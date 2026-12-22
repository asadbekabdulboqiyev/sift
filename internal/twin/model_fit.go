package twin

import (
	"fmt"
	"math"

	"github.com/asadbekabdulboqiyev/sift/internal/metrics"
	"github.com/asadbekabdulboqiyev/sift/internal/report"
)

// model_fit.go - deriving a Model from a report: the fit itself, the
// evidence-based confidence and capacity assessments, and the scoring
// helpers they share. The model types and validation stay in model.go.

// Fit derives a Model from a completed Sift report.
//
// It fails closed on invalid core timing/latency/request evidence but returns
// an evidence-driven model with INSUFFICIENT_DATA capacity semantics when
// sustainable capacity cannot be responsibly estimated.
func Fit(rep report.Report, opts FitOptions) (Model, error) {
	durationSec := rep.Duration.Seconds()
	if math.IsNaN(durationSec) || math.IsInf(durationSec, 0) || durationSec <= 0 {
		return Model{}, fmt.Errorf("twin: report duration must be a positive number, got %s", rep.Duration)
	}
	if durationSec > maxFitDurationSeconds {
		return Model{}, fmt.Errorf("twin: report duration %.0fs exceeds the %.0fs sanity limit", durationSec, float64(maxFitDurationSeconds))
	}
	if rep.TotalRequests == 0 {
		return Model{}, fmt.Errorf("twin: report %q contains no completed requests; nothing to fit", reportName(rep))
	}
	if rep.TotalRequests > maxFitRequests {
		return Model{}, fmt.Errorf("twin: report request count %d exceeds the %d sanity limit", rep.TotalRequests, uint64(maxFitRequests))
	}

	overall := rep.Overall
	p50 := durationMS(overall.P50)
	p95 := durationMS(overall.P95)
	p99 := durationMS(overall.P99)
	avg := durationMS(overall.Avg)
	switch {
	case p50 <= 0 || p95 <= 0 || p99 <= 0:
		return Model{}, fmt.Errorf("twin: report latency percentiles must all be positive (p50=%.3fms p95=%.3fms p99=%.3fms)", p50, p95, p99)
	case p95 < p50 || p99 < p95:
		return Model{}, fmt.Errorf("twin: report latency percentiles are not monotonic (p50=%.3fms p95=%.3fms p99=%.3fms)", p50, p95, p99)
	}
	meanMissing := avg <= 0
	if meanMissing {
		avg = p50
	}

	errPct := float64(rep.TotalErrors) / float64(rep.TotalRequests) * 100
	if math.IsNaN(errPct) || math.IsInf(errPct, 0) || errPct < 0 || errPct > 100 {
		return Model{}, fmt.Errorf("twin: report error rate is not in [0,100]%% (errors=%d requests=%d)", rep.TotalErrors, rep.TotalRequests)
	}

	rps := float64(rep.TotalRequests) / durationSec
	if math.IsNaN(rps) || math.IsInf(rps, 0) || rps <= 0 {
		return Model{}, fmt.Errorf("twin: derived throughput is not a positive finite number (requests=%d duration=%.3fs)", rep.TotalRequests, durationSec)
	}

	concurrency := rps * (avg / 1000)
	if concurrency <= 0 {
		return Model{}, fmt.Errorf("twin: derived concurrency is not positive (rps=%.3f avg=%.3fms)", rps, avg)
	}

	notes := make([]string, 0, 10)
	if rep.RPS > 0 {
		if rel := math.Abs(rep.RPS-rps) / rps; rel > 0.05 {
			notes = append(notes, fmt.Sprintf("report rps %.2f differs from requests/duration %.2f by %.1f%%; the derived value is used", rep.RPS, rps, rel*100))
		}
	}
	if rep.ErrorRatePct > 0 && math.Abs(rep.ErrorRatePct-errPct) > 0.01 {
		notes = append(notes, fmt.Sprintf("report error rate %.3f%% differs from counts-derived %.3f%%; the counts-derived value is used", rep.ErrorRatePct, errPct))
	}
	if meanMissing {
		notes = append(notes, "average latency missing in report; p50 used as conservative stand-in for mean-based concurrency (uncertainty increased)")
	}

	// M/M/1 tail approximation anchored at measured point.
	queueScale := p50 / math.Ln2
	rawRef := 1 - queueScale/p99
	ref := clamp(rawRef, minReferenceUtilization, maxReferenceUtilization)
	capacity := rps / ref
	uncertainty := capacityUncertainty(rep.TotalRequests, durationSec, errPct)
	clamped := rawRef != ref
	if clamped {
		uncertainty = math.Min(uncertainty+0.05, maxCapacityUncertainty)
		notes = append(notes, fmt.Sprintf("reference utilisation %.3f was clamped to %.3f: measured tail does not follow the M/M/1 shape; extrapolation uncertainty increased", rawRef, ref))
	}

	target := opts.TargetP99MS
	if target <= 0 {
		target = math.Max(p99*1.5, p99+50)
		notes = append(notes, fmt.Sprintf("no --target-p99-ms supplied; defaulting to %.2fms (max(1.5x observed p99, observed p99 + 50ms))", target))
	}

	openLoop := rep.LoadProfile == openLoopProfile
	if openLoop {
		notes = append(notes, "open-loop run: generator enforced arrival rate, measured latency includes queueing delay")
	} else {
		notes = append(notes, "closed-loop run: virtual users paced load; throughput/concurrency reflect client-side pacing")
	}

	producer := opts.Producer
	if producer == "" {
		producer = "sift"
	}
	fittedAt := rep.EndedAt
	if fittedAt.IsZero() {
		fittedAt = rep.StartedAt
	}

	// Evidence-based confidence (P0).
	confLegacy := confidenceGrade(durationSec, rep.TotalRequests, errPct, clamped)
	confV2 := buildConfidenceAssessment(rep, durationSec, rps, errPct, uncertainty, clamped, meanMissing, rawRef)
	// Never assign HIGH without sufficient evidence.
	if !confV2.Sufficient && confV2.Level == ConfidenceHighLabel {
		confV2.Level = ConfidenceMediumLabel
		confV2.Summary += " High label downgraded because sufficient evidence is not present."
	}
	if confV2.Level == ConfidenceHighLabel && confLegacy == ConfidenceLow {
		// Defensive: keep label consistent with evidence thresholds.
		confV2.Level = ConfidenceMediumLabel
	}

	// Sustainable capacity assessment (P0): observed != max, degradation-aware, may be INSUFFICIENT_DATA.
	capAssess := buildCapacityAssessment(rep, rps, capacity, uncertainty, p50, p95, p99, errPct, durationSec, confV2.Sufficient)

	// Keep legacy curve fields populated for compatibility with existing
	// simulators/consumers (raw M/M/1 modeled capacity estimate and uncertainty).
	legacyCap := capacity
	legacyLow := capacity * (1 - uncertainty)
	legacyHigh := capacity * (1 + uncertainty)
	legacyUncertainty := uncertainty
	// When sustainable capacity is insufficient, still retain modeled bounds but
	// CapacityAssessment clearly reports INSUFFICIENT_DATA (no fabricated certainty).
	// The modeled legacy fields above are intentionally left as-is in that case.
	_ = legacyUncertainty

	m := Model{
		SchemaVersion: SchemaVersion,
		Source: Source{
			ReportName:      rep.Name,
			TargetURL:       rep.BaseURL,
			LoadProfile:     rep.LoadProfile,
			StartedAt:       rep.StartedAt,
			EndedAt:         rep.EndedAt,
			DurationSeconds: durationSec,
			Producer:        producer,
		},
		Workload: Workload{
			RPS:             rps,
			Concurrency:     concurrency,
			ActiveUsers:     rep.ActiveUsers,
			DurationSeconds: durationSec,
			OpenLoop:        openLoop,
			TotalRequests:   rep.TotalRequests,
			TotalErrors:     rep.TotalErrors,
			ErrorRatePct:    errPct,
		},
		Curve: ServiceCurve{
			Baseline:                    Latency{P50MS: p50, P95MS: p95, P99MS: p99, AvgMS: avg},
			CapacityRPS:                 legacyCap,
			CapacityLowRPS:              legacyLow,
			CapacityHighRPS:             legacyHigh,
			CapacityRelativeUncertainty: legacyUncertainty,
			ReferenceUtilization:        ref,
			DegradationShape:            "mm1-tail",
			QueueScaleMS:                queueScale,
		},
		Confidence:   confLegacy,
		ConfidenceV2: &confV2,
		Capacity:     &capAssess,
		ModelInfo: &ModelVersion{
			Version:         "twin-model/2.0",
			Algorithm:       "little-law+mm1-tail+evidence-heuristics",
			Parameters:      map[string]string{"tail_fraction": "0.01", "ref_util_min": "0.10", "ref_util_max": "0.98"},
			Assumptions:     []string{"steady-state", "single dominant bottleneck", "no autoscaling/cache warm-up modeled", "traffic mix similar to source run", "model-based estimate, not a guarantee"},
			FittedFrom:      "report",
			BacktestStatus:  "NOT_RUN",
			DriftStatus:     "UNKNOWN",
			ValidationNotes: []string{"Prediction-vs-actual backtesting/drift analysis requires historical observed runs and is reported separately when available."},
		},
		Calibration: Calibration{
			Method:      "little-law + mm1-tail + evidence-based confidence/capacity assessment",
			FittedAt:    fittedAt,
			TargetP99MS: target,
			Notes:       append(notes, capAssess.Notes...),
		},
	}
	if err := m.Validate(); err != nil {
		return Model{}, fmt.Errorf("twin: fitted model failed validation: %w", err)
	}
	return m, nil
}

func buildConfidenceAssessment(rep report.Report, durationSec, rps, errPct, modelUncertainty float64, clamped, meanMissing bool, rawRef float64) ConfidenceAssessment {
	var factors []EvidenceFactor
	var missing []string
	var uncertainties []string

	// Sample size
	tailSamples := float64(rep.TotalRequests) * tailFraction
	sampleScore := scoreFromRanges(tailSamples, []rangeScore{{0, 10, 5}, {10, 100, 35}, {100, 1000, 65}, {1000, 1e18, 95}})
	sampleStatus := "OK"
	if rep.TotalRequests < 100 {
		sampleStatus = "INSUFFICIENT"
		uncertainties = append(uncertainties, "Very small sample size increases quantile estimation uncertainty")
	} else if rep.TotalRequests < 1000 {
		sampleStatus = "WARN"
		uncertainties = append(uncertainties, "Limited sample size increases tail-latency uncertainty")
	}
	factors = append(factors, EvidenceFactor{
		Name: "sample_size", Score: sampleScore, Weight: 0.25, Status: sampleStatus,
		Evidence:    fmt.Sprintf("requests=%d, estimated_tail_samples=%.0f", rep.TotalRequests, tailSamples),
		Impact:      "Controls reliability of latency percentiles and capacity extrapolation",
		Uncertainty: ternaryStr(sampleStatus == "OK", "Sampling uncertainty bounded by available observations", "Tail percentiles are uncertain due to limited observations"),
	})

	// Duration
	durScore := scoreFromRanges(durationSec, []rangeScore{{0, 5, 10}, {5, 20, 40}, {20, 60, 70}, {60, 1e18, 95}})
	durStatus := "OK"
	if durationSec < 10 {
		durStatus = "INSUFFICIENT"
		uncertainties = append(uncertainties, "Short run duration reduces confidence in steady-state behavior")
	} else if durationSec < 30 {
		durStatus = "WARN"
		uncertainties = append(uncertainties, "Moderate run duration may not capture stability over time")
	}
	factors = append(factors, EvidenceFactor{
		Name: "duration", Score: durScore, Weight: 0.20, Status: durStatus,
		Evidence:    fmt.Sprintf("duration=%.3fs", durationSec),
		Impact:      "Longer runs better capture steady-state and variability",
		Uncertainty: ternaryStr(durStatus == "OK", "Duration sufficient for basic steady-state estimation", "Steady-state/stability uncertainty remains due to run length"),
	})

	// Distribution/stability (from p50/p95/p99 spread and timeline variability if available)
	spread := 0.0
	if rep.Overall.P50 > 0 {
		spread = float64(rep.Overall.P99) / float64(rep.Overall.P50)
	}
	distScore := 90.0
	distStatus := "OK"
	if spread >= 10 {
		distScore = 35
		distStatus = "WARN"
		uncertainties = append(uncertainties, "Very heavy tail (high p99/p50 spread) increases model uncertainty")
	} else if spread >= 5 {
		distScore = 60
		distStatus = "WARN"
		uncertainties = append(uncertainties, "Heavy latency tail increases extrapolation uncertainty")
	}
	// Timeline stability (coefficient-like signal from RPS variation)
	if len(rep.Timeline) >= 3 {
		cv := timelineRPSCV(rep.Timeline)
		if cv > 0.5 {
			distScore = math.Min(distScore, 40)
			distStatus = "WARN"
			uncertainties = append(uncertainties, fmt.Sprintf("Observed throughput variability is high (timeline RPS CV≈%.2f)", cv))
		} else if cv > 0.25 {
			distScore = math.Min(distScore, 65)
			if distStatus == "OK" {
				distStatus = "WARN"
			}
			uncertainties = append(uncertainties, fmt.Sprintf("Moderate throughput variability observed (timeline RPS CV≈%.2f)", cv))
		}
	} else {
		uncertainties = append(uncertainties, "Timeline data limited; stability over time cannot be fully assessed (uncertainty, not necessarily missing execution evidence)")
	}
	factors = append(factors, EvidenceFactor{
		Name: "distribution_stability", Score: distScore, Weight: 0.20, Status: distStatus,
		Evidence:    fmt.Sprintf("p50=%.3fms p95=%.3fms p99=%.3fms spread_p99_p50=%.2f timeline_points=%d", durationMS(rep.Overall.P50), durationMS(rep.Overall.P95), durationMS(rep.Overall.P99), spread, len(rep.Timeline)),
		Impact:      "Heavy tails and instability reduce confidence in point estimates and extrapolation",
		Uncertainty: ternaryStr(distStatus == "OK", "Distribution appears reasonably stable for model assumptions", "Distribution/stability uncertainty present"),
	})

	// Missing metrics
	missingScore := 95.0
	missingStatus := "OK"
	if meanMissing {
		missing = append(missing, "overall.avg_latency")
		missingScore -= 15
		missingStatus = "WARN"
	}
	if len(rep.Timeline) == 0 {
		missing = append(missing, "timeline_samples")
		missingScore -= 10
		if missingStatus == "OK" {
			missingStatus = "WARN"
		}
	}
	// No resource monitoring in base report
	missing = append(missing, "resource_cpu", "resource_memory", "resource_network", "resource_connections")
	missingScore = math.Max(missingScore-20, 20)
	if missingStatus == "OK" {
		missingStatus = "WARN"
	}
	factors = append(factors, EvidenceFactor{
		Name: "missing_metrics", Score: missingScore, Weight: 0.15, Status: missingStatus,
		Evidence:    fmt.Sprintf("avg_present=%t timeline=%d resource_metrics_in_report=false", !meanMissing, len(rep.Timeline)),
		Impact:      "Missing metrics limit attribution and can hide saturation/resource constraints",
		Uncertainty: "Missing metrics are treated as missing data (not measured), distinct from statistical uncertainty",
	})

	// Model uncertainty
	muScore := clamp((1-modelUncertainty)*100, 5, 95)
	muStatus := "OK"
	if clamped || rawRef <= 0 {
		muStatus = "WARN"
	}
	if modelUncertainty > 0.35 {
		muStatus = "WARN"
	}
	factors = append(factors, EvidenceFactor{
		Name: "model_uncertainty", Score: muScore, Weight: 0.10, Status: muStatus,
		Evidence:    fmt.Sprintf("relative_uncertainty=%.3f clamped=%t raw_ref_util=%.4f", modelUncertainty, clamped, rawRef),
		Impact:      "Model assumptions and tail-shape mismatch increase extrapolation uncertainty",
		Uncertainty: "Uncertainty from model fit/assumptions (not missing measurements)",
	})

	// Data quality
	dqScore := 95.0
	dqStatus := DataQualityOK
	if errPct >= 5 {
		dqScore -= 30
		dqStatus = DataQualityWarn
		uncertainties = append(uncertainties, fmt.Sprintf("Elevated error rate (%.2f%%) indicates degraded/unstable measurement conditions", errPct))
	} else if errPct >= 1 {
		dqScore -= 10
		// dqStatus is still DataQualityOK here: the branch above is its only
		// other writer and the two conditions are exclusive.
		dqStatus = DataQualityWarn
	}
	if rep.TotalErrors == rep.TotalRequests && rep.TotalRequests > 0 {
		dqScore = 10
		dqStatus = DataQualityInsuff
		uncertainties = append(uncertainties, "All requests failed; observed latency/throughput may not represent healthy service behavior")
	}
	if !rep.StartedAt.IsZero() && !rep.EndedAt.IsZero() && rep.StartedAt.Equal(rep.EndedAt) && rep.Duration > 0 {
		dqScore -= 5
	}
	factors = append(factors, EvidenceFactor{
		Name: "data_quality", Score: clamp(dqScore, 0, 100), Weight: 0.10, Status: ternaryStr(dqStatus == DataQualityOK, "OK", "WARN"),
		Evidence:    fmt.Sprintf("error_rate=%.3f%% errors=%d/%d", errPct, rep.TotalErrors, rep.TotalRequests),
		Impact:      "Data quality issues can bias observed and derived metrics",
		Uncertainty: ternaryStr(dqStatus == DataQualityOK, "No major data-quality issues detected from available evidence", "Data-quality uncertainty present"),
	})

	score := 0.0
	weightSum := 0.0
	for _, f := range factors {
		score += f.Score * f.Weight
		weightSum += f.Weight
	}
	if weightSum > 0 {
		score /= weightSum
	}
	score = clamp(score, 0, 100)

	// Sufficiency gates: must have minimum evidence for responsible estimation.
	sufficient := rep.TotalRequests >= 100 && durationSec >= 10 && (rep.TotalErrors != rep.TotalRequests || rep.TotalRequests <= 0)
	if !sufficient {
		dqStatus = DataQualityInsuff
		score = math.Min(score, 45)
	}
	level := confidenceLevel(score)
	if !sufficient && level == ConfidenceHighLabel {
		level = ConfidenceMediumLabel
		score = math.Min(score, 69)
	}
	if clamped && level == ConfidenceHighLabel {
		level = ConfidenceMediumLabel
		score = math.Min(score, 79)
	}

	summary := fmt.Sprintf("Evidence-based confidence %s (%.1f/100). Based on %d requests over %.2fs at %.2f rps with %.3f%% errors; %d structured factors evaluated.",
		level, score, rep.TotalRequests, durationSec, rps, errPct, len(factors))
	if len(missing) > 0 {
		summary += " Missing metrics are reported explicitly and treated separately from uncertainty."
	}

	return ConfidenceAssessment{
		Score:         round2(score),
		Level:         level,
		Summary:       summary,
		Factors:       factors,
		MissingData:   uniqueStrings(missing),
		Uncertainties: uniqueStrings(uncertainties),
		DataQuality:   dqStatus,
		Sufficient:    sufficient,
	}
}

func buildCapacityAssessment(rep report.Report, observedRPS, capacity, uncertainty, p50, p95, p99, errPct, durationSec float64, sufficient bool) CapacityAssessment {
	assess := CapacityAssessment{
		Status:        CapacitySufficient,
		ObservedRPS:   observedRPS,
		ObservedIsMax: false,
	}
	if observedRPS <= 0 {
		assess.Status = CapacityInsufficient
		assess.Uncertainty = "Observed throughput is not positive; sustainable capacity cannot be estimated."
		assess.Notes = append(assess.Notes, "INSUFFICIENT_DATA: no positive observed throughput evidence")
		return assess
	}

	// Degradation signals from available evidence.
	signals := []string{}
	if errPct >= 1 {
		assess.ErrorPressure = true
		signals = append(signals, fmt.Sprintf("error pressure detected (%.3f%% errors)", errPct))
	}
	if p50 > 0 && p99/p50 >= 4 {
		assess.LatencyDegradation = true
		signals = append(signals, fmt.Sprintf("latency degradation/tail spread signal (p99/p50=%.2f)", p99/p50))
	}
	if p95 > 0 && p99 > p95*1.8 {
		assess.SaturationObserved = true
		signals = append(signals, "saturation-like tail amplification signal (p99 materially above p95)")
	}
	assess.DegradationSignals = uniqueStrings(signals)

	// Insufficient evidence gate (P0): do not fabricate.
	if !sufficient || rep.TotalRequests < 100 || durationSec < 10 {
		assess.Status = CapacityInsufficient
		assess.Uncertainty = "Insufficient evidence to estimate sustainable capacity responsibly (sample size/duration/data quality)."
		assess.Notes = append(assess.Notes, "INSUFFICIENT_DATA: sustainable capacity estimate withheld; observed RPS is reported but never treated as maximum")
		return assess
	}
	if !finite(capacity) || capacity <= 0 {
		assess.Status = CapacityInsufficient
		assess.Uncertainty = "Capacity model could not produce a finite estimate from available evidence."
		assess.Notes = append(assess.Notes, "INSUFFICIENT_DATA: invalid or non-finite capacity derivation")
		return assess
	}

	// Sustainable capacity heuristic: start from modeled capacity, apply
	// degradation/error pressure penalties. This is an estimate, not a guarantee.
	penalty := 1.0
	switch {
	case errPct >= 5:
		penalty *= 0.80
	case errPct >= 1:
		penalty *= 0.90
	case errPct > 0.1:
		penalty *= 0.97
	}
	if p50 > 0 {
		ratio := p99 / p50
		if ratio >= 8 {
			penalty *= 0.85
		} else if ratio >= 4 {
			penalty *= 0.92
		}
	}
	if assess.SaturationObserved {
		penalty *= 0.93
	}
	penalty = clamp(penalty, 0.5, 1.0)

	sustainable := capacity * penalty
	// Never treat observed as max; sustainable may be above or below observed depending on evidence.
	low := sustainable * (1 - uncertainty)
	high := sustainable * (1 + math.Min(uncertainty*1.2, 0.8))
	if low > sustainable {
		low = sustainable * 0.9
	}
	if high < sustainable {
		high = sustainable * 1.1
	}
	// Keep interval sane and positive.
	low = math.Max(low, observedRPS*0.1)
	high = math.Max(high, sustainable)

	if assess.ErrorPressure || assess.LatencyDegradation || assess.SaturationObserved {
		assess.Status = CapacityDegraded
	}
	assess.SustainableRPS = &sustainable
	// No Level: this is a heuristic band, not a calibrated confidence
	// interval (coverage is unmeasured until the held-out harness lands).
	// Reporting "95%" here claimed a statistical guarantee the method
	// never earned — audit C3, 2026-12-08.
	assess.SustainableInterval = &Interval{Low: round2(low), High: round2(high), Method: "heuristic evidence-based interval (not a calibrated confidence interval) from model uncertainty and degradation signals"}
	assess.Uncertainty = fmt.Sprintf("Model-based estimate with %.1f%% relative uncertainty; adjusted for observed degradation/error/saturation signals when present.", clamp(uncertainty*100, 0, 100))
	assess.Notes = append(assess.Notes,
		"Observed RPS is measured evidence and is never treated as maximum capacity.",
		"Sustainable capacity is an estimate with uncertainty, not a guarantee.",
	)
	if penalty < 1.0 {
		assess.Notes = append(assess.Notes, fmt.Sprintf("Sustainability penalty applied (%.2fx) due to latency degradation/error pressure/saturation signals.", penalty))
	}
	return assess
}

func legacyConfidenceAssessment(m Model) ConfidenceAssessment {
	score := 40.0
	level := ConfidenceLowLabel
	switch m.Confidence {
	case ConfidenceHigh:
		score = 85
		level = ConfidenceHighLabel
	case ConfidenceMedium:
		score = 65
		level = ConfidenceMediumLabel
	}
	sufficient := level != ConfidenceLowLabel
	return ConfidenceAssessment{
		Score: score, Level: level, Sufficient: sufficient, DataQuality: ternaryStr(sufficient, DataQualityWarn, DataQualityInsuff),
		Summary:       "Legacy model upgraded in-memory; detailed evidence factors unavailable in v1 artifact.",
		Factors:       []EvidenceFactor{{Name: "legacy_artifact", Score: score, Weight: 1, Status: "WARN", Evidence: "v1 model without structured evidence", Impact: "Limited explainability", Uncertainty: "Upgraded legacy artifact"}},
		Uncertainties: []string{"Legacy artifact lacks structured evidence factors"},
	}
}

func legacyCapacityAssessment(m Model) CapacityAssessment {
	obs := m.Workload.RPS
	s := m.Curve.CapacityRPS
	low := m.Curve.CapacityLowRPS
	high := m.Curve.CapacityHighRPS
	if !finite(obs) || obs <= 0 {
		return CapacityAssessment{Status: CapacityInsufficient, ObservedRPS: 0, ObservedIsMax: false, Uncertainty: "Legacy artifact missing observed throughput", Notes: []string{"INSUFFICIENT_DATA"}}
	}
	if !finite(s) || s <= 0 {
		return CapacityAssessment{Status: CapacityInsufficient, ObservedRPS: obs, ObservedIsMax: false, Uncertainty: "Legacy artifact missing sustainable estimate", Notes: []string{"INSUFFICIENT_DATA"}}
	}
	return CapacityAssessment{
		Status: CapacityDegraded, ObservedRPS: obs, ObservedIsMax: false, SustainableRPS: &s,
		SustainableInterval: &Interval{Low: low, High: high, Method: "legacy interval"}, Uncertainty: "Upgraded from legacy model; evidence-based reassessment unavailable.",
		Notes: []string{"Observed RPS is never treated as maximum capacity."},
	}
}

type rangeScore struct{ lo, hi, score float64 }

func scoreFromRanges(v float64, ranges []rangeScore) float64 {
	for _, r := range ranges {
		if v >= r.lo && v < r.hi {
			return r.score
		}
	}
	if len(ranges) > 0 {
		return ranges[len(ranges)-1].score
	}
	return 0
}

func confidenceLevel(score float64) string {
	switch {
	case score >= 80:
		return ConfidenceHighLabel
	case score >= 55:
		return ConfidenceMediumLabel
	default:
		return ConfidenceLowLabel
	}
}

func timelineRPSCV(samples []metrics.TimelineSample) float64 {
	if len(samples) < 2 {
		return 0
	}
	// Convert cumulative timeline to per-interval RPS-like deltas if possible.
	vals := make([]float64, 0, len(samples))
	prevReq := uint64(0)
	prevSec := 0
	for i, s := range samples {
		sec := s.Second
		if sec <= 0 {
			sec = i + 1
		}
		dReq := float64(s.Requests - prevReq)
		dSec := float64(sec - prevSec)
		if i == 0 {
			// first sample may be cumulative from 0
			if dSec <= 0 {
				dSec = 1
			}
			vals = append(vals, dReq/dSec)
		} else if dSec > 0 && s.Requests >= prevReq {
			vals = append(vals, dReq/dSec)
		}
		prevReq = s.Requests
		prevSec = sec
	}
	if len(vals) < 2 {
		return 0
	}
	mean := 0.0
	for _, v := range vals {
		mean += v
	}
	mean /= float64(len(vals))
	if mean <= 0 {
		return 0
	}
	var sum float64
	for _, v := range vals {
		d := v - mean
		sum += d * d
	}
	std := math.Sqrt(sum / float64(len(vals)))
	return std / mean
}

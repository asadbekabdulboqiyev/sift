package baseline

// check.go — threshold evaluation on top of report.Compare.
//
// report.Compare remains the single source of request/error/RPS/latency deltas
// and of the regression grade. This file only applies policy: which deltas are
// hard CI failures, which are warnings, and why.

import (
	"errors"
	"fmt"
	"math"

	"github.com/asadbekabdulboqiyev/sift/internal/report"
)

// Verdict statuses.
const (
	StatusPass = "PASS"
	StatusWarn = "WARN"
	StatusFail = "FAIL"
)

// nearLimitRatio marks a tolerated-but-dangerous delta as a warning.
const nearLimitRatio = 0.8

// MetricResult is one row of the rendered drift table.
type MetricResult struct {
	Name     string
	Baseline string
	Current  string
	Change   string
	Limit    string
	Status   string
}

// Verdict is the outcome of one baseline comparison.
//
// The additional context fields are populated by Check so RenderVerdict can
// show every metric without re-deriving the comparison.
type Verdict struct {
	Status  string
	Reasons []string
	Compare *report.CompareResult
	Signed  bool

	Baseline   Snapshot
	Current    Snapshot
	Thresholds Thresholds
	Metrics    []MetricResult
	SignerKey  string

	// SignatureLabel overrides the rendered signature status when a failure
	// happened before (or independently of) signature verification. Without
	// it, a bad threshold or a key-pin mismatch is reported as "INVALID",
	// which wrongly blames the cryptographic signature.
	SignatureLabel string
}

// Check verifies the baseline, reuses report.Compare for the raw diff, and
// applies thresholds to the result. FAIL is a hard CI gate; WARN is visible
// but does not block unless the caller opts into strict mode.
func Check(current *report.Report, baseline *Envelope, th Thresholds) Verdict {
	v := Verdict{
		Status:     StatusPass,
		Thresholds: th,
		Metrics:    make([]MetricResult, 0, 6),
	}
	if current == nil {
		return failWith(v, "current report is missing")
	}
	if baseline == nil {
		return failWith(v, "baseline is missing")
	}
	// Reject non-finite limits here as well as in the CLI: a library caller
	// passing NaN would otherwise disable every threshold by comparison.
	if err := validateThresholds(th); err != nil {
		v.SignatureLabel = LabelNotChecked
		return failWith(v, err.Error())
	}
	if err := Verify(baseline); err != nil {
		v.SignatureLabel = IntegrityLabel(err)
		if errors.Is(err, ErrMalformedBaseline) {
			return failWith(v, fmt.Sprintf("baseline integrity check failed: %v", err))
		}
		return failWith(v, fmt.Sprintf("baseline signature invalid: %v", err))
	}
	v.Signed = true
	v.SignerKey = baseline.PublicKeyHex
	v.Baseline = baseline.Snapshot
	v.Current = FromReport(current)

	base := baselineReport(baseline.Snapshot)
	cr := report.Compare(current, base)
	v.Compare = cr

	passed := make([]string, 0, 6)

	// Percentile deltas come straight from CompareResult (positive = slower).
	p95Change := increasePct(ms(baseline.Snapshot.P95), cr.P95Diff)
	p99Change := increasePct(ms(baseline.Snapshot.P99), cr.P99Diff)
	v.metric(MetricResult{
		Name:     "p95 latency",
		Baseline: formatDuration(baseline.Snapshot.P95),
		Current:  formatDuration(current.Overall.P95),
		Change:   fmt.Sprintf("%+.1f%%", p95Change),
		Limit:    fmt.Sprintf("increase <= %.1f%%", th.MaxP95IncreasePct),
		Status:   classify(p95Change, th.MaxP95IncreasePct),
	}, p95Change, th.MaxP95IncreasePct, func(status string) string {
		return fmt.Sprintf("p95 %+.1f%% %s %.1f%% limit (%s -> %s)", p95Change,
			limitVerb(status), th.MaxP95IncreasePct,
			formatDuration(baseline.Snapshot.P95), formatDuration(current.Overall.P95))
	}, &passed, "p95")

	v.metric(MetricResult{
		Name:     "p99 latency",
		Baseline: formatDuration(baseline.Snapshot.P99),
		Current:  formatDuration(current.Overall.P99),
		Change:   fmt.Sprintf("%+.1f%%", p99Change),
		Limit:    fmt.Sprintf("increase <= %.1f%%", th.MaxP99IncreasePct),
		Status:   classify(p99Change, th.MaxP99IncreasePct),
	}, p99Change, th.MaxP99IncreasePct, func(status string) string {
		return fmt.Sprintf("p99 %+.1f%% %s %.1f%% limit (%s -> %s)", p99Change,
			limitVerb(status), th.MaxP99IncreasePct,
			formatDuration(baseline.Snapshot.P99), formatDuration(current.Overall.P99))
	}, &passed, "p99")

	// Error rate uses absolute percentage points, not relative change: a jump
	// from 0.1% to 1.1% is a full point regardless of the baseline size.
	errDelta := current.ErrorRatePct - baseline.Snapshot.ErrorRatePct
	v.metric(MetricResult{
		Name:     "error rate",
		Baseline: fmt.Sprintf("%.2f%%", baseline.Snapshot.ErrorRatePct),
		Current:  fmt.Sprintf("%.2f%%", current.ErrorRatePct),
		Change:   fmt.Sprintf("%+.2f pp", errDelta),
		Limit:    fmt.Sprintf("increase <= %.2f pp", th.MaxErrorRateAbsPct),
		Status:   classify(errDelta, th.MaxErrorRateAbsPct),
	}, errDelta, th.MaxErrorRateAbsPct, func(status string) string {
		return fmt.Sprintf("error rate %+.2f pp %s %.2f pp limit (%.2f%% -> %.2f%%)", errDelta,
			limitVerb(status), th.MaxErrorRateAbsPct,
			baseline.Snapshot.ErrorRatePct, current.ErrorRatePct)
	}, &passed, "error rate")

	rpsDrop := dropFromChange(cr.RPSChangePct, baseline.Snapshot.RPS > 0)
	v.metric(MetricResult{
		Name:     "throughput",
		Baseline: fmt.Sprintf("%.1f", baseline.Snapshot.RPS),
		Current:  fmt.Sprintf("%.1f", current.RPS),
		Change:   fmt.Sprintf("%+.1f%%", cr.RPSChangePct),
		Limit:    fmt.Sprintf("drop <= %.1f%%", th.MinRPSDropPct),
		Status:   classify(rpsDrop, th.MinRPSDropPct),
	}, rpsDrop, th.MinRPSDropPct, func(status string) string {
		return fmt.Sprintf("RPS dropped %.1f%% %s %.1f%% limit (%.1f -> %.1f)", rpsDrop,
			limitVerb(status), th.MinRPSDropPct, baseline.Snapshot.RPS, current.RPS)
	}, &passed, "RPS")

	requestDrop := dropFromChange(cr.RequestChangePct, baseline.Snapshot.TotalRequests > 0)
	v.metric(MetricResult{
		Name:     "requests",
		Baseline: fmt.Sprintf("%d", baseline.Snapshot.TotalRequests),
		Current:  fmt.Sprintf("%d", current.TotalRequests),
		Change:   fmt.Sprintf("%+.1f%%", cr.RequestChangePct),
		Limit:    fmt.Sprintf("drop <= %.1f%%", th.MaxRequestDropPct),
		Status:   classify(requestDrop, th.MaxRequestDropPct),
	}, requestDrop, th.MaxRequestDropPct, func(status string) string {
		return fmt.Sprintf("requests dropped %.1f%% %s %.1f%% limit (%d -> %d)", requestDrop,
			limitVerb(status), th.MaxRequestDropPct, baseline.Snapshot.TotalRequests, current.TotalRequests)
	}, &passed, "requests")

	// Security findings do not exist in the current Report schema. Keep the
	// rule ready for a future schema instead of fabricating a clean result.
	securityStatus := "N/A"
	if baseline.Snapshot.SecurityAvailable && v.Current.SecurityAvailable {
		securityDelta := v.Current.SecurityFindings - baseline.Snapshot.SecurityFindings
		securityStatus = classify(float64(securityDelta), float64(th.MaxSeverityRegression))
		v.metric(MetricResult{
			Name:     "security findings",
			Baseline: fmt.Sprintf("%d", baseline.Snapshot.SecurityFindings),
			Current:  fmt.Sprintf("%d", v.Current.SecurityFindings),
			Change:   fmt.Sprintf("%+d", securityDelta),
			Limit:    fmt.Sprintf("increase <= %d", th.MaxSeverityRegression),
			Status:   securityStatus,
		}, float64(securityDelta), float64(th.MaxSeverityRegression), func(status string) string {
			return fmt.Sprintf("security findings %+d %s %d limit (%d -> %d)", securityDelta,
				limitVerb(status), th.MaxSeverityRegression,
				baseline.Snapshot.SecurityFindings, v.Current.SecurityFindings)
		}, &passed, "security findings")
	} else {
		v.Metrics = append(v.Metrics, MetricResult{
			Name:     "security findings",
			Baseline: "n/a",
			Current:  "n/a",
			Change:   "n/a",
			Limit:    fmt.Sprintf("increase <= %d (skipped)", th.MaxSeverityRegression),
			Status:   securityStatus,
		})
	}

	// Compare's own verdict is advisory: it catches drift in metrics that have
	// no dedicated threshold (e.g. p50/avg), but never overrides a hard limit.
	if v.Status != StatusFail && cr != nil && (cr.Regression || cr.Grade == "D" || cr.Grade == "F") {
		v.setStatus(StatusWarn)
		v.Reasons = append(v.Reasons, fmt.Sprintf(
			"comparison grade %s: worst regression %.1f%% is within the hard limits", cr.Grade, cr.RegressionPct))
	}
	if v.Status == StatusPass && len(passed) > 0 {
		v.Reasons = append(v.Reasons, "all thresholds passed ("+joinWithComma(passed)+")")
	}
	return v
}

// baselineReport rebuilds the minimal report that report.Compare needs.
// Comparisons are intentionally delegated to report.Compare, not reimplemented.
func baselineReport(s Snapshot) *report.Report {
	return &report.Report{
		Name:          s.Name,
		TotalRequests: s.TotalRequests,
		TotalErrors:   s.TotalErrors,
		ErrorRatePct:  s.ErrorRatePct,
		RPS:           s.RPS,
		Overall: report.StepReport{
			Name: "overall",
			P50:  s.P50,
			P95:  s.P95,
			P99:  s.P99,
			Avg:  s.Avg,
		},
	}
}

// metric records one row and turns a breach or near-limit into a reason.
func (v *Verdict) metric(m MetricResult, worse, limit float64, reason func(string) string, passed *[]string, label string) {
	m.Status = classify(worse, limit)
	v.Metrics = append(v.Metrics, m)
	switch m.Status {
	case StatusFail:
		v.setStatus(StatusFail)
		v.Reasons = append(v.Reasons, reason(StatusFail))
	case StatusWarn:
		v.setStatus(StatusWarn)
		v.Reasons = append(v.Reasons, reason(StatusWarn))
	default:
		*passed = append(*passed, fmt.Sprintf("%s %+.1f/%.1f", label, worse, limit))
	}
}

// setStatus applies the rule that FAIL dominates WARN and PASS.
func (v *Verdict) setStatus(s string) {
	if s == StatusFail || (s == StatusWarn && v.Status != StatusFail) {
		v.Status = s
	}
}

// failWith produces a verdict for inputs that cannot be compared at all.
func failWith(v Verdict, reason string) Verdict {
	v.Status = StatusFail
	v.Reasons = []string{reason}
	if v.SignatureLabel == "" {
		v.SignatureLabel = LabelNotChecked
	}
	return v
}

// validateThresholds keeps non-finite or negative limits out of comparisons.
// NaN never compares greater than anything, so accepting it here would turn
// every hard CI limit into a silent PASS.
func validateThresholds(th Thresholds) error {
	for _, value := range []float64{
		th.MaxP95IncreasePct, th.MaxP99IncreasePct, th.MaxErrorRateAbsPct,
		th.MinRPSDropPct, th.MaxRequestDropPct,
	} {
		if math.IsNaN(value) || math.IsInf(value, 0) || value < 0 {
			return fmt.Errorf("thresholds must be finite non-negative numbers")
		}
	}
	return nil
}

// classify maps a worsening delta to a status. A zero limit makes any positive
// delta a hard failure; near-limit warnings only apply to positive limits.
// Non-finite inputs fail closed instead of falling through to PASS.
func classify(worse, limit float64) string {
	if math.IsNaN(worse) || math.IsInf(worse, 0) || math.IsNaN(limit) || math.IsInf(limit, 0) {
		return StatusFail
	}
	if worse > limit {
		return StatusFail
	}
	if limit > 0 && worse >= limit*nearLimitRatio {
		return StatusWarn
	}
	return StatusPass
}

func limitVerb(status string) string {
	if status == StatusFail {
		return "exceeds"
	}
	return "approaches"
}

// increasePct converts CompareResult's millisecond delta into a percentage.
// A zero baseline with a positive delta is treated as a 100% increase rather
// than silently dividing by zero.
func increasePct(baseMS, deltaMS float64) float64 {
	if math.IsNaN(baseMS) || math.IsNaN(deltaMS) || math.IsInf(baseMS, 0) || math.IsInf(deltaMS, 0) {
		return math.Inf(1)
	}
	if baseMS > 0 {
		return deltaMS / baseMS * 100
	}
	if deltaMS > 0 {
		return 100
	}
	return 0
}

// dropFromChange turns CompareResult's signed percent change into a positive
// "worse" value. A zero baseline cannot drop, so it is never penalised.
func dropFromChange(changePct float64, measurable bool) float64 {
	if math.IsNaN(changePct) || math.IsInf(changePct, 0) {
		return math.Inf(1)
	}
	if !measurable || changePct >= 0 {
		return 0
	}
	return math.Abs(changePct)
}

func joinWithComma(parts []string) string {
	out := ""
	for i, part := range parts {
		if i > 0 {
			out += ", "
		}
		out += part
	}
	return out
}

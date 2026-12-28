package report

import (
	"fmt"
	"math"

	"github.com/asadbekabdulboqiyev/sift/internal/config"
)

// SLAResult is the outcome of a single service-level check.
type SLAResult struct {
	Metric string `json:"metric"`
	Target string `json:"target"`
	Actual string `json:"actual"`
	Pass   bool   `json:"pass"`
	Fix    string `json:"fix,omitempty"`
}

// usableSLAThreshold reports whether v can be evaluated as an SLA limit.
// NaN answers false to both `> 0` and `<= 0`, and Inf converts to a huge
// implementation-defined time.Duration: neither may be treated as a real
// budget. A zero value is handled separately as "check disabled".
func usableSLAThreshold(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0) && v > 0
}

// invalidSLATarget renders a visible, self-explaining failing check instead of
// letting a malformed threshold disappear from the report.
func invalidSLATarget(op string, v float64) string {
	return fmt.Sprintf("%s %v (invalid threshold: must be finite and positive)", op, v)
}

// EvaluateSLA checks the run against configured thresholds and returns one
// result per configured threshold, in a stable display order. A non-finite or
// negative threshold yields a failing check so the CI gate cannot be skipped.
func EvaluateSLA(r *Report, sla *config.SLA) []SLAResult {
	if sla == nil || sla.Empty() {
		return nil
	}
	var out []SLAResult

	if sla.MaxP99Ms != 0 {
		check := SLAResult{Metric: "p99 latency", Actual: r.Overall.P99.String()}
		if usableSLAThreshold(sla.MaxP99Ms) {
			limit := msDuration(sla.MaxP99Ms)
			check.Target = fmt.Sprintf("<= %s", limit)
			check.Pass = r.Overall.P99 <= limit
			if !check.Pass {
				check.Fix = "Reduce tail latency: profile slow endpoints, add caching/DB indexes, tune timeouts/pools, and scale the bottleneck service."
			}
		} else {
			check.Target = invalidSLATarget("<=", sla.MaxP99Ms)
		}
		out = append(out, check)
	}
	if sla.MaxAvgMs != 0 {
		check := SLAResult{Metric: "avg latency", Actual: r.Overall.Avg.String()}
		if usableSLAThreshold(sla.MaxAvgMs) {
			limit := msDuration(sla.MaxAvgMs)
			check.Target = fmt.Sprintf("<= %s", limit)
			check.Pass = r.Overall.Avg <= limit
			if !check.Pass {
				check.Fix = "Reduce average latency: optimize hot path handlers/queries, enable keep-alive, and remove unnecessary per-request work."
			}
		} else {
			check.Target = invalidSLATarget("<=", sla.MaxAvgMs)
		}
		out = append(out, check)
	}
	if sla.MaxErrorRatePct != 0 {
		check := SLAResult{Metric: "error rate", Actual: fmt.Sprintf("%.2f%%", r.ErrorRatePct)}
		if usableSLAThreshold(sla.MaxErrorRatePct) {
			check.Target = fmt.Sprintf("<= %.2f%%", sla.MaxErrorRatePct)
			check.Pass = r.ErrorRatePct <= sla.MaxErrorRatePct
			if !check.Pass {
				check.Fix = "Investigate 5xx/timeouts: check upstream logs, add circuit breakers/retries with backoff, and fix failing dependency or saturation point."
			}
		} else {
			check.Target = invalidSLATarget("<=", sla.MaxErrorRatePct)
		}
		out = append(out, check)
	}
	if sla.MinRPS != 0 {
		check := SLAResult{Metric: "throughput", Actual: formatRPS(r.RPS) + " rps"}
		if usableSLAThreshold(sla.MinRPS) {
			check.Target = fmt.Sprintf(">= %.1f rps", sla.MinRPS)
			check.Pass = r.RPS >= sla.MinRPS
			if !check.Pass {
				check.Fix = "Increase throughput: profile CPU/lock contention, reuse connections, add horizontal replicas, and remove blocking I/O on hot paths."
			}
		} else {
			check.Target = invalidSLATarget(">=", sla.MinRPS)
		}
		out = append(out, check)
	}
	return out
}

// SLAPassed reports whether every evaluated check passed.
func SLAPassed(results []SLAResult) bool {
	for _, res := range results {
		if !res.Pass {
			return false
		}
	}
	return true
}

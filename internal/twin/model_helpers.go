package twin

import (
	"math"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/report"
)

// model_helpers.go - small numeric and string helpers shared by the fit,
// the simulation and the CLI rendering.

func uniqueStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func ternaryStr(cond bool, a, b string) string {
	if cond {
		return a
	}
	return b
}

func round2(v float64) float64 { return math.Round(v*100) / 100 }

// capacityUncertainty is a coarse, documented heuristic, not a confidence
// interval: it combines the standard error of a tail quantile (1/sqrt of the
// effective tail sample count), a short-run penalty, and a penalty for noisy
// runs. It is deliberately conservative because the alternatives imply a
// distribution the report does not carry.
func capacityUncertainty(requests uint64, durationSec, errPct float64) float64 {
	tail := math.Max(float64(requests)*tailFraction, 1)
	base := 1 / math.Sqrt(tail)
	runPenalty := 0.10 / math.Sqrt(math.Max(durationSec/60, 1))
	errPenalty := math.Min(errPct/100*0.5, 0.25)
	return clamp(base+runPenalty+errPenalty, minCapacityUncertainty, maxCapacityUncertainty)
}

// confidenceGrade maps run size, duration and noise onto a three-level grade.
// The thresholds are round numbers chosen so an operator can reason about them
// without a statistics background: a minute, ten thousand requests and one
// percent errors buys a "high".
func confidenceGrade(durationSec float64, requests uint64, errPct float64, clamped bool) Confidence {
	grade := ConfidenceLow
	switch {
	case durationSec >= 60 && requests >= 10_000 && errPct <= 1:
		grade = ConfidenceHigh
	case durationSec >= 20 && requests >= 1_000 && errPct <= 5:
		grade = ConfidenceMedium
	}
	// A clamp means the tail did not fit the assumed shape; the fit is still
	// usable but cannot deserve the top grade.
	if clamped && grade == ConfidenceHigh {
		grade = ConfidenceMedium
	}
	return grade
}

func reportName(rep report.Report) string {
	if rep.Name != "" {
		return rep.Name
	}
	return "unnamed"
}

func durationMS(d time.Duration) float64 {
	return float64(d) / float64(time.Millisecond)
}

func finite(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0)
}

func clamp(v, lo, hi float64) float64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

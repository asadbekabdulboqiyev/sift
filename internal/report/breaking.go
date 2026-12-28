package report

// breaking.go — the automatic breaking-point forecast.
//
// Every completed load test measures exactly one operating point: how many
// users, how many requests per second, a latency distribution and an error
// rate. That point says nothing directly about how much headroom is left, so
// an operator reads "p99 340 ms" and still has to guess whether the next
// hundred users are fine or fatal.
//
// This file turns the measured point into an explicit, bounded forecast using
// the same tail approximation the digital twin uses (an M/M/1-style queue),
// with the SAME anchoring as internal/twin (unified 2026-12-08, audit C1):
// the mean-sojourn scale is estimated from the median, queueScale =
// p50/ln(2), and utilisation follows as u0 = 1 - queueScale/p99, so the
// curve passes through the point that was actually observed. Previously this
// file treated p50 itself as the service time (u0 = 1 - ln(100)*p50/p99),
// which disagreed with the twin by >10x on identical input. The forecast is
// an estimate, never a guarantee, and it is labelled as one.
//
// Thresholds (the ones the dashboard and the product promise):
//
//	safe   p99 < 500 ms and error rate < 1%
//	crash  p99 > 2000 ms or error rate > 5%
//
// When the run carries too little evidence the result is NOT_MEASURABLE with
// a reason, never an invented number.

import (
	"fmt"
	"math"
	"sort"
	"time"
)

// queueScaleFor converts a measured median into the mean-sojourn scale of
// the same exponential approximation the twin fits (internal/twin
// model.go: queueScale = p50/ln2). Keeping one anchoring in one place is
// what makes the twin capacity and this forecast agree by construction.
func queueScaleFor(p50MS float64) float64 { return p50MS / math.Ln2 }

// Breaking thresholds, in milliseconds / percent.
const (
	SafeP99MS      = 500.0
	CrashP99MS     = 2000.0
	SafeErrorPct   = 1.0
	CrashErrorPct  = 5.0
	minSampleCount = 200
)

// CurvePoint is one point of the projected load-to-crash curve.
type CurvePoint struct {
	Users        int64   `json:"users"`
	RPS          float64 `json:"rps"`
	P99MS        float64 `json:"p99_ms"`
	ErrorRatePct float64 `json:"error_rate_pct"`
}

// BreakingPoint is the automatic crash forecast attached to a run report.
type BreakingPoint struct {
	Status string `json:"status"` // measurable | not_measurable
	Reason string `json:"reason,omitempty"`

	CurrentUsers int64   `json:"current_users"`
	CurrentRPS   float64 `json:"current_rps"`
	P99MS        float64 `json:"p99_ms"`
	P95MS        float64 `json:"p95_ms"`
	P50MS        float64 `json:"p50_ms"`
	ErrorRatePct float64 `json:"error_rate_pct"`

	MaxSafeUsers        int64   `json:"max_safe_users"`
	MaxSafeRPS          float64 `json:"max_safe_rps"`
	EstimatedCrashUsers int64   `json:"estimated_crash_users"`
	EstimatedCrashRPS   float64 `json:"estimated_crash_rps"`

	HeadroomMultiplier float64 `json:"headroom_multiplier"`
	HeadroomLabel      string  `json:"headroom_label"`
	BottleneckSignal   string  `json:"bottleneck_signal"`
	// Verdict is the one-sentence, plain-language summary the dashboard shows
	// above the numbers: safe limit, crash point and whether either was
	// measured or extrapolated.
	Verdict string `json:"verdict,omitempty"`

	// Curve is the projected response curve, for the dashboard graph.
	Curve []CurvePoint `json:"curve,omitempty"`

	// Model names the approximation so a reader never mistakes it for a
	// measurement.
	Model string `json:"model"`

	// Measured staircase results. They are present only when the run used
	// the step profile: Stages holds one row per held stage, and Measured is
	// true when a stage actually crossed a crash threshold, so the headline
	// crash point is an observation rather than an extrapolation.
	Stages             []StagePoint `json:"stages,omitempty"`
	Measured           bool         `json:"measured,omitempty"`
	MeasuredSafeUsers  int64        `json:"measured_safe_users,omitempty"`
	MeasuredSafeRPS    float64      `json:"measured_safe_rps,omitempty"`
	MeasuredCrashUsers int64        `json:"measured_crash_users,omitempty"`
	MeasuredCrashRPS   float64      `json:"measured_crash_rps,omitempty"`
	MeasuredCrashStage int          `json:"measured_crash_stage,omitempty"`
	NoCrashUpToUsers   int64        `json:"no_crash_up_to_users,omitempty"`
	// Inflection records the AIMD+binary-search convergence result when a
	// breaking-point search was used. It carries the exact observed inflection
	// telemetry that is sealed into ss-cert/v7-pqc evidence.
	Inflection *CapacityInflection `json:"inflection,omitempty"`
}

// CapacityPlan is the staircase a run followed. It is copied into the
// report so the stage breakdown can be recomputed from the timeline alone.
type CapacityPlan struct {
	Steps        []int `json:"steps"`
	StepDuration int   `json:"step_duration"`
}

// CapacityInflection is the exact breaking-point inflection found by the
// AIMD+binary-search capacity convergence mode. It is reported as measured
// telemetry (not a model extrapolation) and is sealed into ss-cert/v7-pqc
// run evidence when present.
type CapacityInflection struct {
	Mode               string  `json:"mode"` // aimd_binary_search
	Converged          bool    `json:"converged"`
	AccuracyTarget     float64 `json:"accuracy_target"`
	Accuracy           float64 `json:"accuracy"`
	Iterations         int     `json:"iterations"`
	SafeUsers          int64   `json:"safe_users"`
	BrokenUsers        int64   `json:"broken_users"`
	InflectionUsers    int64   `json:"inflection_users"`
	InflectionRPS      float64 `json:"inflection_rps"`
	InflectionP99MS    float64 `json:"inflection_p99_ms"`
	InflectionErrorPct float64 `json:"inflection_error_rate_pct"`
	Reason             string  `json:"reason,omitempty"`
}

// StagePoint is one held stage of a staircase run.
type StagePoint struct {
	Stage int     `json:"stage"`
	Users int64   `json:"users"`
	RPS   float64 `json:"rps"`
	P50MS float64 `json:"p50_ms"`
	// P50MedianMS is the median per-second p50 of the stage, where P50MS is
	// its worst second. Capacity estimation wants the median (the maximum is
	// biased upward by measurement noise and makes the derived service rate
	// biased low); crash verdicts keep using the worst p99.
	P50MedianMS  float64 `json:"p50_median_ms,omitempty"`
	P99MS        float64 `json:"p99_ms"`
	ErrorRatePct float64 `json:"error_rate_pct"`
	Requests     uint64  `json:"requests"`
	Errors       uint64  `json:"errors"`
	// Verdict is safe, warning, crash or unknown, using the same thresholds
	// as the forecast.
	Verdict string `json:"verdict"`
}

// StagePoints returns the held stages of a staircase run (one consistent
// stage per completed step: achieved RPS, worst latencies, verdict).
// Exported for the digital twin's multi-point fit, which estimates the
// service rate from several operating points instead of extrapolating a
// single one (audit C4). Non-staircase reports return nil.
func StagePoints(r Report) []StagePoint { return analyzeStages(r) }

// Forecast computes the breaking-point block for a completed report: the
// queueing-model extrapolation plus, for staircase runs, the stage results
// that were actually observed.
func Forecast(r Report) *BreakingPoint {
	bp := forecastModel(r)
	bp.applyStages(analyzeStages(r))
	if bp.Measured && bp.Status != "measurable" {
		// A crash that was observed is a measurement even when there are too
		// few samples to fit the model.
		bp.Status = "measurable"
		bp.Reason = ""
		bp.Model = "measured staircase (stage thresholds)"
		if bp.P99MS == 0 {
			bp.P99MS = round2(bp.Stages[bp.MeasuredCrashStage-1].P99MS)
		}
	}
	// Every report carries a sentence, even when there was too little evidence
	// to estimate a limit or the staircase ended on a warning stage.
	if bp.Verdict == "" {
		switch {
		case bp.Status != "measurable":
			bp.Verdict = "Not enough data to estimate a limit yet"
			if bp.Reason != "" {
				bp.Verdict += ": " + bp.Reason
			}
			bp.Verdict += "."
		case len(bp.Stages) > 0:
			last := bp.Stages[len(bp.Stages)-1]
			bp.Verdict = fmt.Sprintf("Measured: no crash up to %d users (last stage was %s).", last.Users, last.Verdict)
		default:
			bp.Verdict = "No limit could be estimated from this run."
		}
	}
	return bp
}

// forecastModel is the single-point extrapolation half of Forecast.
func forecastModel(r Report) *BreakingPoint {
	reqs := r.TotalRequests
	if reqs < minSampleCount {
		return &BreakingPoint{
			Status:       "not_measurable",
			Reason:       fmt.Sprintf("only %d requests were sampled; at least %d are needed to fit a curve", reqs, minSampleCount),
			CurrentUsers: r.ActiveUsers, CurrentRPS: round2(r.RPS), ErrorRatePct: round2(r.ErrorRatePct),
			Model: "M/M/1 tail approximation",
		}
	}
	p99 := float64(r.Overall.P99) / float64(time.Millisecond)
	p50 := float64(r.Overall.P50) / float64(time.Millisecond)
	users := r.ActiveUsers
	rps := r.RPS
	switch {
	case users <= 0:
		return notMeasurable(r, p99, p50, "the run recorded no concurrent users")
	case rps <= 0:
		return notMeasurable(r, p99, p50, "the run recorded no throughput")
	case p99 <= 0 || p50 <= 0:
		return notMeasurable(r, p99, p50, "latency percentiles are missing")
	case p99 < p50:
		return notMeasurable(r, p99, p50, "p99 is below p50; the latency sample is inconsistent")
	}

	errPct := r.ErrorRatePct
	queueScale := queueScaleFor(p50)
	u0 := 1 - queueScale/p99
	if u0 < 0.05 {
		u0 = 0.05
	}
	if u0 > 0.95 {
		u0 = 0.95
	}
	capUsers := float64(users) / u0
	capRPS := rps / u0

	// Utilisation at which the latency crosses a threshold.
	rhoForP99 := func(ms float64) float64 {
		rho := 1 - queueScale/ms
		if rho < 0 {
			return 0
		}
		if rho > 0.999 {
			return 0.999
		}
		return rho
	}
	// Utilisation at which the error rate crosses a threshold, assuming the
	// error rate grows with queue length the way latency does.
	rhoForErr := func(pct float64) float64 {
		if errPct <= 0 {
			return 0.999
		}
		rho := 1 - (1-u0)*errPct/pct
		if rho < 0 {
			return 0
		}
		if rho > 0.999 {
			return 0.999
		}
		return rho
	}

	safeRhoLat := rhoForP99(SafeP99MS)
	crashRhoLat := rhoForP99(CrashP99MS)
	safeRhoErr := rhoForErr(SafeErrorPct)
	crashRhoErr := rhoForErr(CrashErrorPct)

	safeRho := math.Min(safeRhoLat, safeRhoErr)
	if errPct >= SafeErrorPct {
		safeRho = math.Min(safeRho, u0)
	}
	crashRho := math.Min(crashRhoLat, crashRhoErr)
	if errPct >= CrashErrorPct {
		// Already past the crash threshold: the crash point is where we are,
		// not an extrapolated zero.
		crashRho = u0
	}
	if crashRho <= safeRho {
		crashRho = safeRho + 0.01
	}

	safeUsers := int64(math.Floor(capUsers * safeRho))
	if safeUsers < 0 {
		safeUsers = 0
	}
	crashUsers := int64(math.Floor(capUsers * crashRho))
	if crashUsers < 0 {
		crashUsers = 0
	}

	bottleneck := "Latency saturation (queue buildup)"
	if crashRhoErr < crashRhoLat || errPct >= CrashErrorPct {
		bottleneck = "Error rate spike"
	} else if errPct >= SafeErrorPct {
		bottleneck = "Error rate rising"
	}

	headroom := float64(crashUsers) / float64(users)
	label := fmt.Sprintf("%.1fx current load before crash", headroom)
	if crashUsers <= users {
		label = "at or past the breaking point"
	}

	bp := &BreakingPoint{
		Status:              "measurable",
		CurrentUsers:        users,
		CurrentRPS:          round2(rps),
		P99MS:               round2(p99),
		P95MS:               round2(float64(r.Overall.P95) / float64(time.Millisecond)),
		P50MS:               round2(p50),
		ErrorRatePct:        round2(errPct),
		MaxSafeUsers:        safeUsers,
		MaxSafeRPS:          round2(capRPS * safeRho),
		EstimatedCrashUsers: crashUsers,
		EstimatedCrashRPS:   round2(capRPS * crashRho),
		HeadroomMultiplier:  round2(headroom),
		HeadroomLabel:       label,
		BottleneckSignal:    bottleneck,
		Model:               "M/M/1 tail approximation",
	}
	bp.Curve = projectCurve(capUsers, capRPS, queueScale, u0, errPct, crashUsers)
	if crashUsers <= users {
		bp.Verdict = fmt.Sprintf("Already at or past the breaking point at %d users.", users)
	} else {
		bp.Verdict = fmt.Sprintf("Safe up to %d users; the model breaks around %d (%.1fx headroom).", safeUsers, crashUsers, headroom)
	}
	return bp
}

func notMeasurable(r Report, p99, p50 float64, reason string) *BreakingPoint {
	return &BreakingPoint{
		Status: "not_measurable", Reason: reason,
		CurrentUsers: r.ActiveUsers, CurrentRPS: round2(r.RPS),
		P99MS: round2(p99), P50MS: round2(p50), ErrorRatePct: round2(r.ErrorRatePct),
		Model: "M/M/1 tail approximation",
	}
}

// projectCurve samples the fitted model from a light load to past the crash
// point so the dashboard can draw the safe, warning and crash zones.
func projectCurve(capUsers, capRPS, queueScaleMS, u0, errPct float64, crashUsers int64) []CurvePoint {
	if capUsers <= 0 || queueScaleMS <= 0 {
		return nil
	}
	maxUsers := float64(crashUsers) * 1.25
	if maxUsers < 10 {
		maxUsers = 10
	}
	const points = 28
	out := make([]CurvePoint, 0, points)
	for i := 1; i <= points; i++ {
		u := maxUsers * float64(i) / points
		rho := u / capUsers
		if rho > 0.995 {
			rho = 0.995
		}
		p99 := queueScaleMS / (1 - rho)
		if p99 > 10000 {
			p99 = 10000
		}
		err := 0.0
		if errPct > 0 {
			err = errPct * (1 - u0) / (1 - rho)
			if err > 100 {
				err = 100
			}
		}
		out = append(out, CurvePoint{
			Users:        int64(math.Round(u)),
			RPS:          round2(capRPS * rho),
			P99MS:        round2(p99),
			ErrorRatePct: round2(err),
		})
	}
	return out
}

func round2(v float64) float64 { return math.Round(v*100) / 100 }

// analyzeStages turns the per-second timeline into one row per staircase
// stage. Requests and errors are cumulative, so a stage is the difference
// between its boundary samples. Latency fields are per-second percentiles, so
// a stage keeps the worst p99 and p50 it observed.
func analyzeStages(r Report) []StagePoint {
	plan := r.CapacityPlan
	if plan == nil || len(plan.Steps) == 0 || plan.StepDuration <= 0 || len(r.Timeline) == 0 {
		return nil
	}
	samples := r.Timeline
	// at returns the index of the last sample at or before sec, or -1.
	at := func(sec int) int {
		idx := -1
		for i, s := range samples {
			if s.Second <= sec {
				// The synthetic final sample is not a held second.
				if !s.Partial {
					idx = i
				}
			} else {
				break
			}
		}
		return idx
	}
	out := make([]StagePoint, 0, len(plan.Steps))
	for k, users := range plan.Steps {
		start := k * plan.StepDuration
		end := start + plan.StepDuration
		afterIdx := at(end)
		if afterIdx < 0 || samples[afterIdx].Second < end {
			// The stage was not held to completion; a partial hold would
			// understate its latency and invent a verdict for a stage that
			// never ran.
			break
		}
		after := samples[afterIdx]
		var baseReq, baseErr uint64
		baseSec := 0
		if k > 0 {
			if b := at(start); b >= 0 {
				baseReq, baseErr = samples[b].Requests, samples[b].Errors
				baseSec = samples[b].Second
			}
		}
		reqs := after.Requests - baseReq
		errs := after.Errors - baseErr
		secs := after.Second - baseSec
		if secs <= 0 {
			secs = plan.StepDuration
		}
		st := StagePoint{Stage: k + 1, Users: int64(users), Requests: reqs, Errors: errs}
		if reqs > 0 {
			st.RPS = round2(float64(reqs) / float64(secs))
			st.ErrorRatePct = round2(float64(errs) / float64(reqs) * 100)
		}
		var p50s []float64
		for _, s := range samples {
			if s.Second <= start || s.Second > end || s.Partial {
				continue
			}
			if s.P99MS > st.P99MS {
				st.P99MS = s.P99MS
			}
			if s.P50MS > st.P50MS {
				st.P50MS = s.P50MS
			}
			if s.P50MS > 0 {
				p50s = append(p50s, s.P50MS)
			}
		}
		if len(p50s) > 0 {
			sort.Float64s(p50s)
			st.P50MedianMS = p50s[len(p50s)/2]
		}
		switch {
		case reqs == 0:
			st.Verdict = "unknown"
		case st.ErrorRatePct > CrashErrorPct || (st.P99MS > 0 && st.P99MS > CrashP99MS):
			st.Verdict = "crash"
		case st.P99MS > 0 && st.P99MS < SafeP99MS && st.ErrorRatePct < SafeErrorPct:
			st.Verdict = "safe"
		default:
			st.Verdict = "warning"
		}
		out = append(out, st)
	}
	return out
}

// applyStages folds observed staircase results into the forecast. A measured
// crash replaces the extrapolated headline numbers; without one, the highest
// safe stage only raises the lower bound.
func (bp *BreakingPoint) applyStages(stages []StagePoint) {
	if len(stages) == 0 {
		return
	}
	bp.Stages = stages
	crashIdx, safeIdx := -1, -1
	for i, st := range stages {
		if st.Verdict == "safe" {
			safeIdx = i
		}
		if st.Verdict == "crash" && crashIdx < 0 {
			crashIdx = i
		}
	}
	if safeIdx >= 0 {
		bp.MeasuredSafeUsers = stages[safeIdx].Users
		bp.MeasuredSafeRPS = stages[safeIdx].RPS
	}
	if crashIdx >= 0 {
		c := stages[crashIdx]
		bp.Measured = true
		bp.MeasuredCrashStage = c.Stage
		bp.MeasuredCrashUsers = c.Users
		bp.MeasuredCrashRPS = c.RPS
		// An observed failure beats the model extrapolation.
		bp.EstimatedCrashUsers = c.Users
		bp.EstimatedCrashRPS = c.RPS
		bp.MaxSafeUsers = bp.MeasuredSafeUsers
		bp.MaxSafeRPS = bp.MeasuredSafeRPS
		bp.HeadroomMultiplier = round2(float64(c.Users) / math.Max(1, float64(bp.CurrentUsers)))
		bp.HeadroomLabel = fmt.Sprintf("measured crash at stage %d (%d users, %.1f req/s)", c.Stage, c.Users, c.RPS)
		bp.Verdict = fmt.Sprintf("Measured: breaks at stage %d (%d users); safe up to %d.", c.Stage, c.Users, bp.MeasuredSafeUsers)
		switch {
		case c.ErrorRatePct > CrashErrorPct:
			bp.BottleneckSignal = "Error rate spike (measured)"
		case c.P99MS > CrashP99MS:
			bp.BottleneckSignal = "Latency saturation (measured)"
		}
		return
	}
	last := stages[len(stages)-1]
	if last.Verdict == "safe" {
		bp.NoCrashUpToUsers = last.Users
		bp.Verdict = fmt.Sprintf("Measured: no crash up to %d users.", last.Users)
		if bp.MaxSafeUsers < last.Users {
			bp.MaxSafeUsers = last.Users
			bp.MaxSafeRPS = last.RPS
		}
	}
}
